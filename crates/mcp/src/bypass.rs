// SPDX-License-Identifier: AGPL-3.0-only

//! Read-only detector for duplicate global MCP server registrations across
//! `~/.codex/config.toml`, `~/.gemini/config/mcp_config.json`, and Zed
//! `settings.json` (`context_servers`).
//!
//! Never modifies any global runtime or editor configuration file.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use directories::BaseDirs;
use kat0_nexus_core::config::McpServerConfig;
use serde_json::Value as JsonValue;

/// Diagnostic warning describing a global MCP entry that overlaps with a local
/// MCP server managed by `kat0-nexus`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateMcpWarning {
    /// Human-readable source label (`codex`, `antigravity`, or `zed`).
    pub runtime_or_editor: &'static str,
    /// Path to the global config file inspected (read-only).
    pub config_path: PathBuf,
    /// Configured entry name found in the external file.
    pub entry_name: String,
    /// Matching server name from `kat0-nexus.toml` (or `"mcphub"` if detected heuristically).
    pub managed_server: String,
    /// Concise remediation advice without mutating user files.
    pub detail: String,
}

/// Inspects standard user global config paths (read-only) for MCP entries that
/// duplicate servers managed by `kat0-nexus.toml`.
#[must_use]
pub fn detect_duplicate_mcp_configs(
    managed_servers: &BTreeMap<String, McpServerConfig>,
    codex_config: Option<&Path>,
) -> Vec<DuplicateMcpWarning> {
    let Some(base) = BaseDirs::new() else {
        return Vec::new();
    };
    let home = base.home_dir();
    let default_codex = home.join(".codex").join("config.toml");
    let codex_path = codex_config.unwrap_or(&default_codex);
    let gemini_path = home.join(".gemini").join("config").join("mcp_config.json");
    let zed_path = base.config_dir().join("zed").join("settings.json");

    detect_duplicate_mcp_configs_in_paths(managed_servers, codex_path, &gemini_path, &zed_path)
}

/// Path-injectable version of [`detect_duplicate_mcp_configs`] for deterministic testing.
#[must_use]
fn detect_duplicate_mcp_configs_in_paths(
    managed_servers: &BTreeMap<String, McpServerConfig>,
    codex_config: &Path,
    gemini_mcp_config: &Path,
    zed_settings: &Path,
) -> Vec<DuplicateMcpWarning> {
    if managed_servers.is_empty() {
        return Vec::new();
    }

    let mut warnings = Vec::new();
    scan_codex_toml(managed_servers, codex_config, &mut warnings);
    scan_json_mcp_map(
        managed_servers,
        "antigravity",
        gemini_mcp_config,
        "mcpServers",
        &mut warnings,
    );
    scan_json_mcp_map(
        managed_servers,
        "zed",
        zed_settings,
        "context_servers",
        &mut warnings,
    );
    warnings
}

const MAX_EXTERNAL_CONFIG_BYTES: u64 = 2 * 1024 * 1024;

fn read_external_config(path: &Path) -> io::Result<Option<zeroize::Zeroizing<String>>> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file",
        ));
    }
    let too_large = || io::Error::new(io::ErrorKind::InvalidData, "file exceeds 2 MiB");
    if metadata.len() > MAX_EXTERNAL_CONFIG_BYTES {
        return Err(too_large());
    }
    let mut raw = zeroize::Zeroizing::new(String::new());
    file.take(MAX_EXTERNAL_CONFIG_BYTES + 1)
        .read_to_string(&mut raw)?;
    if raw.len() as u64 > MAX_EXTERNAL_CONFIG_BYTES {
        return Err(too_large());
    }
    Ok(Some(raw))
}

fn scan_config<T>(
    path: &Path,
    parse: impl FnOnce(&str) -> Option<T>,
    invalid_syntax: &'static str,
) -> Option<T> {
    match read_external_config(path) {
        Ok(Some(raw)) => {
            let parsed = parse(&raw);
            if parsed.is_none() {
                tracing::warn!(path = %path.display(), reason = invalid_syntax, "external MCP configuration ignored");
            }
            parsed
        }
        Ok(None) => None,
        Err(error) => {
            tracing::warn!(path = %path.display(), reason = %error, "external MCP configuration ignored");
            None
        }
    }
}

fn scan_codex_toml(
    managed_servers: &BTreeMap<String, McpServerConfig>,
    path: &Path,
    warnings: &mut Vec<DuplicateMcpWarning>,
) {
    let Some(parsed) = scan_config(
        path,
        |raw| toml::from_str::<toml::Value>(raw).ok(),
        "invalid TOML",
    ) else {
        return;
    };
    let Some(table) = parsed.get("mcp_servers").and_then(toml::Value::as_table) else {
        return;
    };

    for (entry_name, entry_val) in table {
        let entry_url = entry_val.get("url").and_then(toml::Value::as_str);
        let entry_cmd = entry_val.get("command").and_then(toml::Value::as_str);
        if let Some(matched) =
            find_matching_managed(managed_servers, entry_name, entry_url, entry_cmd)
        {
            warnings.push(DuplicateMcpWarning {
                runtime_or_editor: "codex",
                config_path: path.to_path_buf(),
                entry_name: entry_name.clone(),
                managed_server: matched,
                detail: "duplicate global MCP registration may bypass kat0-nexus local policy; consider isolating or removing the duplicate entry manually".to_owned(),
            });
        }
    }
}

fn scan_json_mcp_map(
    managed_servers: &BTreeMap<String, McpServerConfig>,
    source_label: &'static str,
    path: &Path,
    top_key: &str,
    warnings: &mut Vec<DuplicateMcpWarning>,
) {
    let Some(parsed) = scan_config(
        path,
        |raw| serde_json::from_str::<JsonValue>(raw).ok(),
        "invalid JSON",
    ) else {
        return;
    };
    let Some(map) = parsed.get(top_key).and_then(JsonValue::as_object) else {
        return;
    };

    for (entry_name, entry_val) in map {
        let entry_url = entry_val
            .get("url")
            .or_else(|| entry_val.get("serverUrl"))
            .and_then(JsonValue::as_str);
        let entry_cmd = entry_val.get("command").and_then(|c| {
            c.as_str()
                .or_else(|| c.get("path").and_then(JsonValue::as_str))
        });
        if let Some(matched) =
            find_matching_managed(managed_servers, entry_name, entry_url, entry_cmd)
        {
            warnings.push(DuplicateMcpWarning {
                runtime_or_editor: source_label,
                config_path: path.to_path_buf(),
                entry_name: entry_name.clone(),
                managed_server: matched,
                detail: "duplicate global MCP registration may bypass kat0-nexus local policy; kat0-nexus will not edit global files automatically".to_owned(),
            });
        }
    }
}

fn find_matching_managed(
    managed_servers: &BTreeMap<String, McpServerConfig>,
    entry_name: &str,
    entry_url: Option<&str>,
    entry_cmd: Option<&str>,
) -> Option<String> {
    for (managed_name, cfg) in managed_servers {
        if !cfg.enabled {
            continue;
        }
        if entry_name.eq_ignore_ascii_case(managed_name) {
            return Some(managed_name.clone());
        }
        if let (Some(u1), Some(u2)) = (entry_url, cfg.url.as_deref())
            && u1
                .trim_end_matches('/')
                .eq_ignore_ascii_case(u2.trim_end_matches('/'))
        {
            return Some(managed_name.clone());
        }
        if let (Some(c1), Some(c2)) = (entry_cmd, cfg.command.as_deref())
            && !c1.is_empty()
            && c1 == c2
        {
            return Some(managed_name.clone());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use kat0_nexus_core::config::McpServerRole;
    use tempfile::TempDir;

    use super::*;

    #[cfg(unix)]
    #[test]
    fn external_config_open_is_bounded_and_rejects_non_regular_files()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let fifo = dir.path().join("fifo");
        let status = std::process::Command::new("mkfifo").arg(&fifo).status()?;
        assert!(status.success());

        let directory = dir.path().to_path_buf();
        let large = dir.path().join("large.toml");
        std::fs::File::create(&large)?.set_len(MAX_EXTERNAL_CONFIG_BYTES + 1)?;
        let missing = dir.path().join("missing");

        // A regression that blocks on the FIFO must fail within the timeout.
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        let reader = std::thread::spawn(move || {
            sender.send((
                read_external_config(&fifo),
                read_external_config(&directory),
                read_external_config(&large),
                read_external_config(&missing),
            ))
        });
        let (fifo, directory, large, missing) =
            receiver.recv_timeout(std::time::Duration::from_secs(2))?;
        reader
            .join()
            .map_err(|_| "external config reader thread failed")?
            .map_err(|_| "external config reader could not deliver results")?;
        for result in [fifo, directory] {
            assert!(matches!(result, Err(err) if err.kind() == io::ErrorKind::InvalidData));
        }
        assert!(matches!(large, Err(err) if err.to_string().contains("exceeds 2 MiB")));
        assert!(missing?.is_none());
        Ok(())
    }

    #[test]
    fn detects_duplicate_individual_and_broker_entries_without_modifying_files()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let codex = dir.path().join("codex.toml");
        let gemini = dir.path().join("mcp_config.json");
        let zed = dir.path().join("settings.json");

        let codex_raw = r#"
[mcp_servers.mcphub]
url = "http://127.0.0.1:3000/mcp"

[mcp_servers.rust_code]
command = "rust-code-mcp"
"#;
        let gemini_raw = r#"{
  "mcpServers": {
    "my-hub": { "serverUrl": "http://127.0.0.1:3000/mcp/" }
  }
}"#;
        let zed_raw = r#"{
  "context_servers": {
    "rust-code": { "command": { "path": "rust-code-mcp" } }
  }
}"#;

        std::fs::write(&codex, codex_raw)?;
        std::fs::write(&gemini, gemini_raw)?;
        std::fs::write(&zed, zed_raw)?;

        let mut servers = BTreeMap::new();
        servers.insert(
            "mcphub".to_owned(),
            McpServerConfig {
                enabled: true,
                role: McpServerRole::Broker,
                transport: "streamable-http".to_owned(),
                url: Some("http://127.0.0.1:3000/mcp".to_owned()),
                command: None,
                args: Vec::new(),
                env: BTreeMap::new(),
                token_env: None,
                token_file: None,
                keyring_service: None,
                keyring_account: None,
                token_command: None,
            },
        );
        servers.insert(
            "rust-code".to_owned(),
            McpServerConfig {
                enabled: true,
                role: McpServerRole::Individual,
                transport: "stdio".to_owned(),
                url: None,
                command: Some("rust-code-mcp".to_owned()),
                args: Vec::new(),
                env: BTreeMap::new(),
                token_env: None,
                token_file: None,
                keyring_service: None,
                keyring_account: None,
                token_command: None,
            },
        );

        let warnings = detect_duplicate_mcp_configs_in_paths(&servers, &codex, &gemini, &zed);
        assert_eq!(warnings.len(), 4);
        assert_eq!(std::fs::read_to_string(&codex)?, codex_raw);
        assert_eq!(std::fs::read_to_string(&gemini)?, gemini_raw);
        assert_eq!(std::fs::read_to_string(&zed)?, zed_raw);
        Ok(())
    }
}
