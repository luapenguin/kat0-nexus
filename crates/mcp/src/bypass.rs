// SPDX-License-Identifier: AGPL-3.0-only

//! Read-only detector for duplicate global MCP server registrations across
//! `~/.codex/config.toml`, `~/.gemini/config/mcp_config.json`, and Zed
//! `settings.json` (`context_servers`).
//!
//! Never modifies any global runtime or editor configuration file.

use std::collections::BTreeMap;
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
) -> Vec<DuplicateMcpWarning> {
    let Some(base) = BaseDirs::new() else {
        return Vec::new();
    };
    let home = base.home_dir();
    let codex_path = home.join(".codex").join("config.toml");
    let gemini_path = home.join(".gemini").join("config").join("mcp_config.json");
    let zed_path = base.config_dir().join("zed").join("settings.json");

    detect_duplicate_mcp_configs_in_paths(managed_servers, &codex_path, &gemini_path, &zed_path)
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

fn scan_codex_toml(
    managed_servers: &BTreeMap<String, McpServerConfig>,
    path: &Path,
    warnings: &mut Vec<DuplicateMcpWarning>,
) {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return;
    };
    let Ok(parsed) = toml::from_str::<toml::Value>(&raw) else {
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
    let Ok(raw) = std::fs::read_to_string(path) else {
        return;
    };
    let Ok(parsed) = serde_json::from_str::<JsonValue>(&raw) else {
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
