// SPDX-License-Identifier: AGPL-3.0-only

//! Path resolution, configuration loading with permission checks, secret
//! redactor/tracer setup, and workspace canonicalization for the CLI.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use directories::BaseDirs;
use kat0_nexus_core::config::NexusConfig;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, ProtectedCredentialRoots};
use kat0_nexus_core::redaction::{SecretRedactor, SharedRedactor, WireTracer};
use kat0_nexus_core::traits::CredentialProvider;

pub(crate) struct AppPaths {
    pub(crate) config_path: PathBuf,
    pub(crate) db_path: PathBuf,
    pub(crate) traces_dir: PathBuf,
}

pub(crate) struct ExternalAgentPaths {
    pub(crate) credential_roots: ProtectedCredentialRoots,
    pub(crate) codex_config: PathBuf,
    pub(crate) claude_config: PathBuf,
    pub(crate) claude_settings: PathBuf,
    pub(crate) claude_override: Option<String>,
}

impl ExternalAgentPaths {
    pub(crate) async fn resolve() -> Result<Self, CoreError> {
        let base = BaseDirs::new().ok_or_else(|| {
            CoreError::InvalidPath("could not resolve user base directories".into())
        })?;
        let cwd = std::env::current_dir().map_err(|err| CoreError::InvalidPath(err.to_string()))?;
        let home = tokio::fs::canonicalize(base.home_dir())
            .await
            .unwrap_or_else(|_| base.home_dir().to_path_buf());
        let mut roots = Vec::with_capacity(4);
        let mut codex_config = home.join(".codex/config.toml");
        let mut claude_config = home.join(".claude.json");
        let mut claude_settings = home.join(".claude/settings.json");
        let mut claude_override = None;
        for (variable, default) in [("CODEX_HOME", ".codex"), ("CLAUDE_CONFIG_DIR", ".claude")] {
            let override_path = std::env::var_os(variable).filter(|path| !path.is_empty());
            let overridden = override_path.is_some();
            let input = override_path.map_or_else(
                || home.join(default),
                |path| resolve_agent_override(&path, &home, &cwd),
            );
            let resolved = resolve_agent_root(&input).await;
            if resolved == Path::new("/") || home.starts_with(&resolved) {
                tracing::warn!(variable, path = %resolved.display(), "agent configuration root is broad; protecting known credential files");
            }
            if variable == "CODEX_HOME" {
                codex_config = resolved.join("config.toml");
            } else {
                (claude_config, claude_settings) = claude_paths(&home, &resolved, overridden);
                if overridden {
                    let path = resolved.to_str().ok_or_else(|| {
                        CoreError::InvalidPath("Claude config directory must be UTF-8".into())
                    })?;
                    claude_override = Some(path.to_owned());
                }
            }
            if input != resolved {
                roots.push(input);
            }
            roots.push(resolved);
        }
        Ok(Self {
            credential_roots: ProtectedCredentialRoots::new(Some(home), roots),
            codex_config,
            claude_config,
            claude_settings,
            claude_override,
        })
    }
}

fn claude_paths(home: &Path, config_dir: &Path, overridden: bool) -> (PathBuf, PathBuf) {
    let json_home = if overridden { config_dir } else { home };
    (
        json_home.join(".claude.json"),
        config_dir.join("settings.json"),
    )
}

fn resolve_agent_override(override_path: &OsStr, home: &Path, cwd: &Path) -> PathBuf {
    if let Some(raw) = override_path.to_str()
        && let Some(rest) = raw.strip_prefix('~')
        && (rest.is_empty() || rest.starts_with('/'))
    {
        return home.join(rest.trim_start_matches('/'));
    }
    cwd.join(override_path)
}

async fn resolve_agent_root(path: &Path) -> PathBuf {
    for ancestor in path.ancestors() {
        match tokio::fs::canonicalize(ancestor).await {
            Ok(resolved) => {
                if let Ok(suffix) = path.strip_prefix(ancestor) {
                    return resolved.join(suffix);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                tracing::warn!(path = %path.display(), reason = %error, "could not canonicalize agent configuration root");
                break;
            }
        }
    }
    path.to_path_buf()
}

pub(crate) fn resolve_paths(
    explicit_config: Option<PathBuf>,
    explicit_db: Option<PathBuf>,
) -> Result<AppPaths, CoreError> {
    let base = BaseDirs::new()
        .ok_or_else(|| CoreError::InvalidPath("could not resolve user base directories".into()))?;
    let config_path = explicit_config
        .unwrap_or_else(|| base.config_dir().join("kat0-nexus").join("kat0-nexus.toml"));
    let db_path = explicit_db.unwrap_or_else(|| {
        base.data_local_dir()
            .join("kat0-nexus")
            .join("kat0-nexus.db")
    });
    let traces_dir = base.data_local_dir().join("kat0-nexus").join("traces");
    Ok(AppPaths {
        config_path,
        db_path,
        traces_dir,
    })
}

pub(crate) fn load_config(path: &Path) -> Result<(NexusConfig, bool), CoreError> {
    if !path.exists() {
        let cfg = NexusConfig::default();
        cfg.validate()?;
        return Ok((cfg, false));
    }
    let raw = std::fs::read_to_string(path).map_err(|err| {
        CoreError::InvalidConfig(format!("failed to read '{}': {err}", path.display()))
    })?;
    let cfg = NexusConfig::from_toml_str(&raw)?;
    if cfg.has_any_token_command() {
        verify_config_not_group_or_world_writable(path)?;
    }
    Ok((cfg, true))
}

#[cfg(unix)]
fn verify_config_not_group_or_world_writable(path: &Path) -> Result<(), CoreError> {
    use std::os::unix::fs::PermissionsExt;

    let meta = std::fs::metadata(path).map_err(|err| {
        CoreError::InvalidConfig(format!(
            "failed to inspect permissions on config '{}': {err}",
            path.display()
        ))
    })?;
    let mode = meta.permissions().mode();
    if (mode & 0o022) != 0 {
        return Err(CoreError::InvalidConfig(format!(
            "config '{}' defines token_command but is group/world-writable (mode {:04o}); restrict to 0600 or 0644",
            path.display(),
            mode & 0o7777
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_config_not_group_or_world_writable(_path: &Path) -> Result<(), CoreError> {
    Ok(())
}

pub(crate) fn build_redactor_and_tracer(
    config: &NexusConfig,
    enabled: bool,
    creds: &dyn CredentialProvider,
) -> Result<(SharedRedactor, WireTracer), CoreError> {
    let mut redactor = SecretRedactor::new();
    for server in config.mcp.servers.values() {
        if let Some(env_key) = &server.token_env
            && let Ok(secret) = creds.resolve(env_key)
        {
            redactor.register(secret);
        }
    }
    let shared = SharedRedactor::new(redactor);
    let tracer = WireTracer::new(enabled, config.limits.max_trace_line_bytes, shared.clone())?;
    Ok((shared, tracer))
}

pub(crate) fn canonicalize_workspace(path: &Path) -> Result<CanonicalWorkspaceRoot, CoreError> {
    let canonical = std::fs::canonicalize(path).map_err(|err| {
        CoreError::InvalidPath(format!(
            "failed to canonicalize '{}': {err}",
            path.display()
        ))
    })?;
    if !canonical.is_dir() {
        return Err(CoreError::InvalidPath(format!(
            "'{}' is not a directory",
            canonical.display()
        )));
    }
    let as_str = canonical
        .to_str()
        .ok_or_else(|| CoreError::InvalidPath("workspace path is not valid UTF-8".into()))?;
    CanonicalWorkspaceRoot::new(as_str)
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;
    use tempfile::TempDir;

    use super::*;

    struct StaticCredentialProvider {
        expected_key: &'static str,
        secret: &'static str,
    }

    impl CredentialProvider for StaticCredentialProvider {
        fn resolve(&self, key: &str) -> Result<SecretString, CoreError> {
            if key == self.expected_key {
                Ok(SecretString::from(self.secret))
            } else {
                Err(CoreError::Credential("missing".to_owned()))
            }
        }

        fn is_available(&self, key: &str) -> bool {
            key == self.expected_key
        }
    }

    #[test]
    fn canonicalize_workspace_accepts_existing_dir_and_rejects_file()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let root = canonicalize_workspace(dir.path())?;
        assert!(root.as_str().starts_with('/'));

        let file = dir.path().join("sample.txt");
        std::fs::write(&file, b"hello")?;
        assert!(canonicalize_workspace(&file).is_err());
        Ok(())
    }

    #[test]
    fn wire_tracer_redacts_configured_mcp_secret() -> Result<(), Box<dyn std::error::Error>> {
        use std::collections::BTreeMap;

        use kat0_nexus_core::config::{McpServerConfig, McpServerRole};
        use kat0_nexus_core::redaction::WireDirection;

        let mut cfg = NexusConfig::default();
        cfg.mcp.servers.insert(
            "mcphub".to_owned(),
            McpServerConfig {
                enabled: true,
                role: McpServerRole::Broker,
                transport: "streamable-http".to_owned(),
                url: Some("http://127.0.0.1:3000/mcp".to_owned()),
                command: None,
                args: Vec::new(),
                env: BTreeMap::new(),
                token_env: Some("MCPHUB_TOKEN".to_owned()),
                token_file: None,
                keyring_service: None,
                keyring_account: None,
                token_command: None,
            },
        );
        let creds = StaticCredentialProvider {
            expected_key: "MCPHUB_TOKEN",
            secret: "tok_live_mcphub_secret_999",
        };
        let (_redactor, tracer) = build_redactor_and_tracer(&cfg, true, &creds)?;
        let line = tracer
            .format_frame(
                "mcp",
                WireDirection::Inbound,
                "Bearer tok_live_mcphub_secret_999",
            )
            .ok_or("expected formatted wire trace")?;
        assert!(!line.contains("tok_live_mcphub_secret_999"));
        assert!(line.contains("[REDACTED]"));
        Ok(())
    }

    #[test]
    fn resolve_paths_defaults_to_kat0_nexus_config_and_db() -> Result<(), Box<dyn std::error::Error>>
    {
        let paths = resolve_paths(None, None)?;
        assert!(paths.config_path.ends_with("kat0-nexus/kat0-nexus.toml"));
        assert!(paths.db_path.ends_with("kat0-nexus/kat0-nexus.db"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn stage1_load_config_rejects_world_writable_config_with_token_command()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new()?;
        let cfg_path = dir.path().join("kat0-nexus.toml");
        std::fs::write(
            &cfg_path,
            r#"
schema_version = 2
[mcp.servers.hub]
transport = "streamable-http"
url = "http://127.0.0.1:3000/mcp"
token_command = ["pass", "show", "hub/token"]
"#,
        )?;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o666))?;
        assert!(
            load_config(&cfg_path).is_err(),
            "group/world-writable config with token_command must be rejected"
        );

        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600))?;
        let (cfg, existed) = load_config(&cfg_path)?;
        assert!(existed);
        assert!(cfg.has_any_token_command());
        Ok(())
    }

    #[test]
    fn resolve_agent_override_expands_home_prefix_without_touching_other_users() {
        let home = Path::new("/home/user");
        let cwd = Path::new("/work/project");

        assert_eq!(
            resolve_agent_override(OsStr::new("~/codex-alt"), home, cwd),
            PathBuf::from("/home/user/codex-alt")
        );
        assert_eq!(
            resolve_agent_override(OsStr::new("~"), home, cwd),
            PathBuf::from("/home/user")
        );
        assert_eq!(
            resolve_agent_override(OsStr::new("~/"), home, cwd),
            PathBuf::from("/home/user")
        );
        assert_eq!(
            resolve_agent_override(OsStr::new("~other/codex-alt"), home, cwd),
            PathBuf::from("/work/project/~other/codex-alt")
        );
        assert_eq!(
            resolve_agent_override(OsStr::new("/opt/codex"), home, cwd),
            PathBuf::from("/opt/codex")
        );
        assert_eq!(
            resolve_agent_override(OsStr::new("relative/codex"), home, cwd),
            PathBuf::from("/work/project/relative/codex")
        );
    }
}

#[cfg(test)]
#[test]
fn claude_settings_and_global_mcp_paths_are_distinct() {
    let home = Path::new("/home/developer");
    assert_eq!(
        claude_paths(home, &home.join(".claude"), false),
        (
            home.join(".claude.json"),
            home.join(".claude/settings.json")
        )
    );
    let override_dir = Path::new("/tmp/claude-config");
    assert_eq!(
        claude_paths(home, override_dir, true),
        (
            override_dir.join(".claude.json"),
            override_dir.join("settings.json")
        )
    );
}
