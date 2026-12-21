// SPDX-License-Identifier: AGPL-3.0-only

//! Release automation helpers invoked by `kat0-pipeline` sub-workflows.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use sha2::{Digest, Sha256};

const RELEASE_ROOT: &str = "target/kat0-release";
const DIST_DIR: &str = "target/kat0-release/dist";
const REPORTS_DIR: &str = "target/kat0-release/reports";
const RELEASE_NOTES_PATH: &str = "target/kat0-release/release-notes.md";
const TOOL_VERSIONS_PATH: &str = "target/kat0-release/reports/tool-versions.json";
const SHA256SUMS_NAME: &str = "SHA256SUMS.txt";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("xtask error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let subcommand = args.next().ok_or_else(|| {
        "usage: xtask <verify-release|build-release|gate-release|publish-draft|promote-release>"
            .to_owned()
    })?;

    match subcommand.as_str() {
        "verify-release" => verify_release(),
        "build-release" => build_release(),
        "gate-release" => gate_release(),
        "publish-draft" => publish_draft(),
        "promote-release" => promote_release(),
        other => Err(format!("unknown xtask subcommand '{other}'")),
    }
}

fn read_workspace_version(cargo_toml_path: &Path) -> Result<String, String> {
    let raw = fs::read_to_string(cargo_toml_path)
        .map_err(|err| format!("failed reading {}: {err}", cargo_toml_path.display()))?;
    let parsed: toml::Table = raw
        .parse()
        .map_err(|err| format!("failed parsing {}: {err}", cargo_toml_path.display()))?;
    parsed
        .get("workspace")
        .and_then(|v| v.get("package"))
        .and_then(|v| v.get("version"))
        .and_then(toml::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "missing [workspace.package].version in Cargo.toml".to_owned())
}

fn is_prerelease_version(version: &str) -> bool {
    version
        .split('+')
        .next()
        .is_some_and(|core| core.contains('-'))
}

fn extract_changelog_section(changelog: &str, version: &str) -> Result<String, String> {
    let exact_heading = format!("## [{version}]");
    let dated_prefix = format!("## [{version}] - ");

    let mut active = false;
    let mut matches = 0usize;
    let mut lines = Vec::new();

    for line in changelog.lines() {
        if line.starts_with("## ") {
            active = line == exact_heading || line.starts_with(&dated_prefix);
            if active {
                matches += 1;
            }
            continue;
        }
        if active {
            lines.push(line);
        }
    }

    let body = lines.join("\n").trim().to_owned();
    if matches != 1 || !body.chars().any(char::is_alphanumeric) {
        return Err(format!(
            "expected exactly one non-empty CHANGELOG.md section for v{version} (found {matches})"
        ));
    }
    Ok(format!("{body}\n"))
}

fn capture_tool_version(program: &str, args: &[&str]) -> String {
    Command::new(program)
        .args(args)
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "unavailable".to_owned())
}

fn read_registry_json(root: &Path, relative: &str) -> Result<serde_json::Value, String> {
    let raw = fs::read_to_string(root.join(relative))
        .map_err(|err| format!("failed reading {relative}: {err}"))?;
    serde_json::from_str(&raw).map_err(|err| format!("failed parsing {relative}: {err}"))
}

fn verify_registry(root: &Path, version: &str) -> Result<(), String> {
    let mut agent = read_registry_json(root, "registry/kat0-nexus/agent.json")?;
    let icon = agent["icon"]
        .as_str()
        .ok_or_else(|| "agent manifest is missing icon".to_owned())?;
    // The same icon is relative to a different directory in the aggregate registry.
    agent["icon"] = format!("kat0-nexus/{icon}").into();
    let registry = read_registry_json(root, "registry/registry.json")?;
    let mut entries = registry["agents"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|entry| entry["id"] == "kat0-nexus");
    if agent["id"] != "kat0-nexus" || entries.next() != Some(&agent) || entries.next().is_some() {
        return Err(
            "expected one kat0-nexus registry entry matching registry/kat0-nexus/agent.json".into(),
        );
    }
    verify_registry_distribution(
        &agent,
        version,
        &read_expected_targets(&root.join("release.toml"))?,
    )
}

fn verify_registry_distribution(
    agent: &serde_json::Value,
    version: &str,
    targets: &[(String, String)],
) -> Result<(), String> {
    const REPOSITORY: &str = "https://github.com/luapenguin/kat0-nexus";
    if agent["version"] != version || agent["repository"] != REPOSITORY {
        return Err(format!(
            "registry must refer to kat0-nexus v{version} in {REPOSITORY}"
        ));
    }
    let binaries = agent["distribution"]["binary"]
        .as_object()
        .ok_or_else(|| "registry is missing distribution.binary".to_owned())?;
    let mut expected = BTreeMap::new();
    for (triple, archive) in targets {
        let (arch, platform) = triple
            .split_once('-')
            .ok_or_else(|| format!("invalid release target {triple}"))?;
        let os = match platform {
            "apple-darwin" => "darwin",
            "unknown-linux-gnu" => "linux",
            _ => return Err(format!("unsupported registry target {triple}")),
        };
        if expected.insert(format!("{os}-{arch}"), format!(
            "{REPOSITORY}/releases/download/v{version}/kat0-nexus-v{version}-{triple}.{archive}"
        )).is_some() {
            return Err(format!("duplicate registry target {triple}"));
        }
    }
    if binaries.len() != expected.len()
        || expected.iter().any(|(platform, url)| {
            binaries
                .get(platform)
                .and_then(|entry| entry["archive"].as_str())
                != Some(url.as_str())
        })
    {
        return Err(format!(
            "registry binaries must match the release.toml targets and v{version} archive URLs"
        ));
    }
    Ok(())
}

fn verify_release() -> Result<(), String> {
    let version = read_workspace_version(Path::new("Cargo.toml"))?;
    let expected_tag = format!("v{version}");

    if let Ok(ref_type) = env::var("GITHUB_REF_TYPE")
        && ref_type == "tag"
        && let Ok(ref_name) = env::var("GITHUB_REF_NAME")
        && ref_name != expected_tag
    {
        return Err(format!(
            "release tag '{ref_name}' must match Cargo.toml workspace version '{expected_tag}'"
        ));
    }

    let changelog = fs::read_to_string("CHANGELOG.md")
        .map_err(|err| format!("failed reading CHANGELOG.md: {err}"))?;
    let notes = extract_changelog_section(&changelog, &version)?;
    verify_registry(Path::new("."), &version)?;

    fs::create_dir_all(REPORTS_DIR)
        .map_err(|err| format!("failed creating {REPORTS_DIR}: {err}"))?;
    fs::write(RELEASE_NOTES_PATH, notes)
        .map_err(|err| format!("failed writing {RELEASE_NOTES_PATH}: {err}"))?;

    let kat0_bin = if Path::new("target/kat0-release/bin/kat0-pipeline").is_file() {
        "target/kat0-release/bin/kat0-pipeline"
    } else {
        "kat0-pipeline"
    };

    let metadata = serde_json::json!({
        "version": version,
        "tag": expected_tag,
        "is_prerelease": is_prerelease_version(&version),
        "rustc": capture_tool_version("rustc", &["--version"]),
        "cargo": capture_tool_version("cargo", &["--version"]),
        "cargo_deny": capture_tool_version("cargo", &["deny", "--version"]),
        "kat0_pipeline": capture_tool_version(kat0_bin, &["--version"]),
    });
    let json = serde_json::to_string_pretty(&metadata)
        .map_err(|err| format!("failed serializing tool versions: {err}"))?;
    fs::write(TOOL_VERSIONS_PATH, format!("{json}\n"))
        .map_err(|err| format!("failed writing {TOOL_VERSIONS_PATH}: {err}"))?;

    println!("Verified release {expected_tag} and wrote {RELEASE_NOTES_PATH}");
    Ok(())
}

fn run_checked(cmd: &mut Command, context: &str) -> Result<(), String> {
    let status = cmd
        .status()
        .map_err(|err| format!("failed spawning {context}: {err}"))?;
    if !status.success() {
        return Err(format!("{context} failed with status {status}"));
    }
    Ok(())
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file =
        File::open(path).map_err(|err| format!("failed opening {}: {err}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| format!("failed reading {}: {err}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

fn build_release() -> Result<(), String> {
    let version = read_workspace_version(Path::new("Cargo.toml"))?;
    let tag = format!("v{version}");
    let target = env::var("KAT0_RELEASE_TARGET")
        .map_err(|_| "KAT0_RELEASE_TARGET environment variable is required".to_owned())?;
    let archive_kind = env::var("KAT0_RELEASE_ARCHIVE").unwrap_or_else(|_| "tar.gz".to_owned());
    let native_smoke = env::var("KAT0_RELEASE_NATIVE_SMOKE")
        .map(|val| val.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    if archive_kind != "tar.gz" {
        return Err(format!(
            "unsupported KAT0_RELEASE_ARCHIVE '{archive_kind}' (expected 'tar.gz')"
        ));
    }

    let mut build_cmd = Command::new("cargo");
    build_cmd.args([
        "build",
        "--release",
        "--locked",
        "--package",
        "kat0-nexus",
        "--bin",
        "kat0-nexus",
        "--target",
        &target,
    ]);

    if cfg!(all(target_os = "linux", target_arch = "x86_64"))
        && target == "aarch64-unknown-linux-gnu"
    {
        build_cmd
            .env(
                "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER",
                "aarch64-linux-gnu-gcc",
            )
            .env("CC_aarch64_unknown_linux_gnu", "aarch64-linux-gnu-gcc")
            .env("CXX_aarch64_unknown_linux_gnu", "aarch64-linux-gnu-g++")
            .env("AR_aarch64_unknown_linux_gnu", "aarch64-linux-gnu-ar");
    }

    run_checked(&mut build_cmd, &format!("cargo build for {target}"))?;

    let bin_path = PathBuf::from("target")
        .join(&target)
        .join("release")
        .join("kat0-nexus");
    if !bin_path.is_file() {
        return Err(format!("expected built binary at {}", bin_path.display()));
    }

    if native_smoke {
        run_checked(
            Command::new(&bin_path).arg("--version"),
            "smoke test --version",
        )?;
        run_checked(
            Command::new(&bin_path).args(["acp", "--help"]),
            "smoke test acp --help",
        )?;
    }

    let stage_dir = PathBuf::from(RELEASE_ROOT).join("stage").join(&target);
    if stage_dir.exists() {
        fs::remove_dir_all(&stage_dir)
            .map_err(|err| format!("failed cleaning {}: {err}", stage_dir.display()))?;
    }
    fs::create_dir_all(&stage_dir)
        .map_err(|err| format!("failed creating {}: {err}", stage_dir.display()))?;
    fs::create_dir_all(DIST_DIR).map_err(|err| format!("failed creating {DIST_DIR}: {err}"))?;

    fs::copy(&bin_path, stage_dir.join("kat0-nexus"))
        .map_err(|err| format!("failed staging binary: {err}"))?;
    fs::copy("LICENSE", stage_dir.join("LICENSE"))
        .map_err(|err| format!("failed staging LICENSE: {err}"))?;
    fs::copy("README.md", stage_dir.join("README.md"))
        .map_err(|err| format!("failed staging README.md: {err}"))?;

    let archive_name = format!("kat0-nexus-{tag}-{target}.{archive_kind}");
    let archive_path = Path::new(DIST_DIR).join(&archive_name);

    let mut tar_cmd = Command::new("tar");
    tar_cmd
        .arg("-C")
        .arg(&stage_dir)
        .arg("-czf")
        .arg(&archive_path)
        .args(["kat0-nexus", "LICENSE", "README.md"]);
    run_checked(&mut tar_cmd, &format!("tar packaging {archive_name}"))?;

    let digest = sha256_file(&archive_path)?;
    let sidecar_path = Path::new(DIST_DIR).join(format!("{archive_name}.sha256"));
    fs::write(&sidecar_path, format!("{digest}  {archive_name}\n"))
        .map_err(|err| format!("failed writing {}: {err}", sidecar_path.display()))?;

    println!("Packaged {} ({digest})", archive_path.display());
    Ok(())
}

fn read_expected_targets(release_toml_path: &Path) -> Result<Vec<(String, String)>, String> {
    let raw = fs::read_to_string(release_toml_path)
        .map_err(|err| format!("failed reading {}: {err}", release_toml_path.display()))?;
    let parsed: toml::Table = raw
        .parse()
        .map_err(|err| format!("failed parsing {}: {err}", release_toml_path.display()))?;
    let targets = parsed
        .get("ci")
        .and_then(|v| v.get("release"))
        .and_then(|v| v.get("targets"))
        .and_then(toml::Value::as_array)
        .ok_or_else(|| "missing [[ci.release.targets]] in release.toml".to_owned())?;

    let mut out = Vec::with_capacity(targets.len());
    for entry in targets {
        let triple = entry
            .get("triple")
            .and_then(toml::Value::as_str)
            .ok_or_else(|| "target entry missing 'triple'".to_owned())?;
        let archive = entry
            .get("archive")
            .and_then(toml::Value::as_str)
            .unwrap_or("tar.gz");
        out.push((triple.to_owned(), archive.to_owned()));
    }
    Ok(out)
}

fn release_archive_names(tag: &str) -> Result<Vec<String>, String> {
    let targets = read_expected_targets(Path::new("release.toml"))?;

    let mut archive_names: Vec<String> = targets
        .into_iter()
        .map(|(triple, archive)| format!("kat0-nexus-{tag}-{triple}.{archive}"))
        .collect();
    archive_names.sort();
    Ok(archive_names)
}

fn gate_release() -> Result<(), String> {
    let version = read_workspace_version(Path::new("Cargo.toml"))?;
    let archive_names = release_archive_names(&format!("v{version}"))?;

    let mut manifest = String::new();
    for name in &archive_names {
        let archive_path = Path::new(DIST_DIR).join(name);
        let meta = fs::metadata(&archive_path)
            .map_err(|err| format!("missing release archive {}: {err}", archive_path.display()))?;
        if meta.len() == 0 {
            return Err(format!("empty release archive {}", archive_path.display()));
        }

        let actual = sha256_file(&archive_path)?;
        let sidecar_path = Path::new(DIST_DIR).join(format!("{name}.sha256"));
        let sidecar = fs::read_to_string(&sidecar_path)
            .map_err(|err| format!("missing sidecar digest {}: {err}", sidecar_path.display()))?;
        let expected_line = format!("{actual}  {name}");
        if sidecar.trim() != expected_line {
            return Err(format!(
                "digest mismatch for {name}: sidecar='{}' actual='{expected_line}'",
                sidecar.trim()
            ));
        }

        let _ = writeln!(&mut manifest, "{expected_line}");
        if let Err(err) = fs::remove_file(&sidecar_path)
            && err.kind() != io::ErrorKind::NotFound
        {
            return Err(format!(
                "failed removing sidecar {}: {err}",
                sidecar_path.display()
            ));
        }
    }

    let sums_path = Path::new(DIST_DIR).join(SHA256SUMS_NAME);
    fs::write(&sums_path, manifest)
        .map_err(|err| format!("failed writing {}: {err}", sums_path.display()))?;

    verify_sha256sums(&sums_path, &archive_names)?;
    println!(
        "Verified {} archives and wrote {}",
        archive_names.len(),
        sums_path.display()
    );
    Ok(())
}

fn verify_sha256sums(sums_path: &Path, expected: &[String]) -> Result<(), String> {
    let raw = fs::read_to_string(sums_path)
        .map_err(|err| format!("failed reading {}: {err}", sums_path.display()))?;
    let base_dir = sums_path
        .parent()
        .ok_or_else(|| "SHA256SUMS.txt has no parent directory".to_owned())?;

    for (expected_hex, filename) in parse_checksum_manifest(&raw, expected)? {
        let actual_hex = sha256_file(&base_dir.join(filename))?;
        if actual_hex != expected_hex {
            return Err(format!(
                "checksum mismatch for {filename}: expected {expected_hex}, got {actual_hex}"
            ));
        }
    }
    Ok(())
}

fn parse_checksum_manifest<'a>(
    raw: &'a str,
    expected: &[String],
) -> Result<Vec<(&'a str, &'a str)>, String> {
    let mut missing: BTreeSet<&str> = expected.iter().map(String::as_str).collect();
    if missing.is_empty() || missing.len() != expected.len() {
        return Err("expected release archive names must be nonempty and unique".to_owned());
    }
    let mut entries = Vec::with_capacity(expected.len());
    for (index, line) in raw
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
    {
        let (digest, name) = line
            .split_once("  ")
            .ok_or_else(|| format!("malformed SHA256SUMS.txt line {}", index + 1))?;
        if name.is_empty()
            || name == "."
            || name.contains("..")
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        {
            return Err(format!(
                "invalid archive filename on SHA256SUMS.txt line {}",
                index + 1
            ));
        }
        if !missing.remove(name) {
            let reason = if entries.iter().any(|&(_, seen)| seen == name) {
                "duplicate"
            } else {
                "unexpected"
            };
            return Err(format!("{reason} archive '{name}' in SHA256SUMS.txt"));
        }
        entries.push((digest, name));
    }
    if let Some(name) = missing.first() {
        return Err(format!("missing archive '{name}' in SHA256SUMS.txt"));
    }
    Ok(entries)
}

fn publish_draft() -> Result<(), String> {
    let version = read_workspace_version(Path::new("Cargo.toml"))?;
    let tag = format!("v{version}");
    let sums_path = Path::new(DIST_DIR).join(SHA256SUMS_NAME);
    let assets = release_archive_names(&tag)?;
    verify_sha256sums(&sums_path, &assets)?;

    let mut upload_paths: Vec<PathBuf> = assets
        .iter()
        .map(|name| Path::new(DIST_DIR).join(name))
        .collect();
    upload_paths.push(sums_path);

    let exists = Command::new("gh")
        .args(["release", "view", &tag])
        .output()
        .is_ok_and(|out| out.status.success());

    let title = format!("kat0-nexus {tag}");
    if exists {
        let mut upload = Command::new("gh");
        upload.args(["release", "upload", &tag]);
        for path in &upload_paths {
            upload.arg(path);
        }
        upload.arg("--clobber");
        run_checked(&mut upload, "gh release upload")?;

        let mut edit = Command::new("gh");
        edit.args([
            "release",
            "edit",
            &tag,
            "--title",
            &title,
            "--notes-file",
            RELEASE_NOTES_PATH,
        ]);
        run_checked(&mut edit, "gh release edit")?;
    } else {
        let mut create = Command::new("gh");
        create.args(["release", "create", &tag]);
        for path in &upload_paths {
            create.arg(path);
        }
        create.args([
            "--draft",
            "--verify-tag",
            "--title",
            &title,
            "--notes-file",
            RELEASE_NOTES_PATH,
        ]);
        if is_prerelease_version(&version) {
            create.arg("--prerelease");
        }
        run_checked(&mut create, "gh release create --draft")?;
    }

    println!("Staged draft GitHub Release {tag}");
    Ok(())
}

fn promote_release() -> Result<(), String> {
    let version = read_workspace_version(Path::new("Cargo.toml"))?;
    let tag = format!("v{version}");
    let mut cmd = Command::new("gh");
    cmd.args(["release", "edit", &tag, "--draft=false"]);
    run_checked(&mut cmd, "gh release edit --draft=false")?;
    println!("Promoted GitHub Release {tag} to public");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_manifest_accepts_exact_set_in_any_order() -> Result<(), String> {
        let expected = ["a.tar.gz".to_owned(), "b.tar.gz".to_owned()];
        let entries = parse_checksum_manifest("bb  b.tar.gz\n\naa  a.tar.gz\n", &expected)?;
        assert_eq!(entries, [("bb", "b.tar.gz"), ("aa", "a.tar.gz")]);
        Ok(())
    }

    #[test]
    fn checksum_manifest_rejects_unsafe_or_incomplete_asset_sets() {
        let expected = ["a.tar.gz".to_owned(), "b.tar.gz".to_owned()];
        for (raw, reason) in [
            ("aa  /a.tar.gz", "invalid archive filename"),
            ("aa  ../a.tar.gz", "invalid archive filename"),
            (r"aa  dir\a.tar.gz", "invalid archive filename"),
            ("aa  dir/a.tar.gz", "invalid archive filename"),
            ("aa  a..tar.gz", "invalid archive filename"),
            (
                "aa  a.tar.gz\naa  a.tar.gz\nbb  b.tar.gz",
                "duplicate archive",
            ),
            ("aa  a.tar.gz", "missing archive"),
            (
                "aa  a.tar.gz\nbb  b.tar.gz\ncc  c.tar.gz",
                "unexpected archive",
            ),
            ("aa a.tar.gz", "malformed"),
        ] {
            let outcome = parse_checksum_manifest(raw, &expected);
            assert!(
                matches!(outcome, Err(ref error) if error.contains(reason)),
                "{outcome:?}"
            );
        }
    }

    #[test]
    fn extracts_exact_and_dated_changelog_sections() {
        let sample = "# Changelog\n\n## [0.1.3] - 2026-12-19\n\n- Fix release hang\n\n## [0.1.2] - 2026-12-18\n\n- Old\n";
        let notes = extract_changelog_section(sample, "0.1.3");
        assert_eq!(notes.as_deref(), Ok("- Fix release hang\n"));
        assert!(extract_changelog_section(sample, "0.9.9").is_err());
    }

    #[test]
    fn detects_prerelease_versions() {
        assert!(!is_prerelease_version("0.1.3"));
        assert!(!is_prerelease_version("0.1.3+build.1"));
        assert!(is_prerelease_version("0.1.4-rc.1"));
    }

    #[test]
    fn verifies_registry_version_and_rejects_stale_assets() -> Result<(), String> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .ok_or_else(|| "missing workspace root".to_owned())?;
        let version = read_workspace_version(&root.join("Cargo.toml"))?;
        verify_registry(root, &version)?;
        assert!(verify_registry(root, "0.0.0").is_err());
        let targets = read_expected_targets(&root.join("release.toml"))?;
        let mut agent = read_registry_json(root, "registry/kat0-nexus/agent.json")?;
        agent["distribution"]["binary"]["linux-x86_64"]["archive"] = "stale".into();
        assert!(verify_registry_distribution(&agent, &version, &targets).is_err());
        Ok(())
    }

    #[test]
    fn parses_workspace_version_and_release_targets() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir.parent().unwrap_or_else(|| Path::new("."));
        let version = read_workspace_version(&root.join("Cargo.toml"));
        assert!(version.is_ok(), "expected Cargo.toml version: {version:?}");
        let targets = read_expected_targets(&root.join("release.toml"));
        assert!(
            targets.as_ref().is_ok_and(|t| t.len() == 4),
            "expected 4 release targets: {targets:?}"
        );
    }
}
