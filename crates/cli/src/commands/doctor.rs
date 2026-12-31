// SPDX-License-Identifier: AGPL-3.0-only

//! `kat0-nexus doctor` diagnostic command handler.

use std::path::Path;
use std::process::ExitCode;

use kat0_nexus_core::config::{RuntimeType, SUPPORTED_SCHEMA_VERSION, ToolDiscoveryMode};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::NativeSandboxPolicy;
use kat0_nexus_core::permissions::PermissionDecision;
use kat0_nexus_mcp::{
    BrokerBindTarget, BrokerCredentialResolver, EnvCredentialProvider, McpPolicyEvaluator,
    PROGRESSIVE_CALL_TOOL, PROGRESSIVE_DESCRIBE_TOOL, PROGRESSIVE_SEARCH_TOOL,
    detect_duplicate_mcp_configs, detect_workspace_mcp_duplicates,
};
use kat0_nexus_runtimes::{RuntimeProbeReport, probe_configured_runtimes};
use kat0_nexus_store::{AsyncSqliteStore, StoreHealth};

use crate::paths::{AppPaths, ExternalAgentPaths, build_redactor_and_tracer, load_config};

pub(crate) async fn run_doctor_cmd(
    paths: &AppPaths,
    trace_wire: bool,
) -> Result<ExitCode, CoreError> {
    let healthy = run_doctor(paths, trace_wire).await?;
    if healthy {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(2))
    }
}

async fn run_doctor(paths: &AppPaths, trace_wire: bool) -> Result<bool, CoreError> {
    println!("kat0-nexus doctor");
    println!("----------------");

    let (config, from_file) = load_config(&paths.config_path)?;
    if from_file {
        println!(
            "[ok]   config: {} (schema v{}/{SUPPORTED_SCHEMA_VERSION})",
            paths.config_path.display(),
            config.schema_version
        );
    } else {
        println!(
            "[info] config: {} not found; using validated defaults (schema v{}/{SUPPORTED_SCHEMA_VERSION})",
            paths.config_path.display(),
            config.schema_version
        );
    }
    println!(
        "[ok]   limits: max_message_bytes={}, max_tool_output_bytes={}, max_trace_line_bytes={}",
        config.limits.max_message_bytes,
        config.limits.max_tool_output_bytes,
        config.limits.max_trace_line_bytes,
    );

    let creds = EnvCredentialProvider;
    let (_redactor, tracer) = build_redactor_and_tracer(&config, trace_wire, &creds)?;
    println!(
        "[ok]   trace:  wire={}",
        if tracer.is_enabled() {
            "enabled (redacted)"
        } else {
            "disabled"
        }
    );

    let store = AsyncSqliteStore::open(&paths.db_path).await?;
    let health = store.health_check().await?;
    print_store_health(&paths.db_path, &health);

    let compression = &config.context.compression;
    println!(
        "[ok]   context: strategy={}, max_handoff_tokens={}, compression={}, fallback={}",
        config.context.strategy,
        config.context.max_handoff_tokens,
        compression.backend_for(compression.enabled).as_str(),
        compression.fallback,
    );
    let policy = NativeSandboxPolicy::from_config(&config.permissions, false);
    println!(
        "[ok]   permissions: profile={}, approval={}, scope={}, mcp_scope={}",
        policy.profile,
        policy.approval_policy,
        config.permissions.scope,
        config.permissions.mcp.scope,
    );

    print_mcp_doctor_summary(&config);
    let external = ExternalAgentPaths::resolve().await?;
    let claude_settings = external.claude_settings;
    let audit = tokio::task::spawn_blocking(move || {
        kat0_nexus_runtimes::audit_claude_settings(&claude_settings)
    })
    .await;
    match audit {
        Ok(Ok(audit)) => {
            if let Some(warning) = audit.warning() {
                println!("       [warn] {warning}");
            }
        }
        _ => println!("       [warn] Claude user settings could not be inspected."),
    }
    if !config.mcp.servers.is_empty() {
        let servers = config.mcp.servers.clone();
        let duplicates = tokio::task::spawn_blocking(move || {
            let mut duplicates = detect_duplicate_mcp_configs(
                &servers,
                Some(&external.codex_config),
                Some(&external.claude_config),
            );
            if let Ok(cwd) = std::env::current_dir() {
                duplicates.extend(detect_workspace_mcp_duplicates(&servers, &cwd));
            }
            duplicates
        })
        .await
        .map_err(|error| CoreError::Runtime(format!("external MCP scan task failed: {error}")))?;
        for dup in duplicates {
            println!(
                "       [warn] duplicate global MCP '{}' in {} ({}): {}",
                tracer.redact(&dup.entry_name),
                dup.runtime_or_editor,
                dup.config_path.display(),
                dup.detail
            );
        }
    }

    let reports = probe_configured_runtimes(&config).await;
    let any_enabled_available = print_runtime_reports(&reports);
    if from_file
        && !config
            .agents
            .values()
            .any(|agent| agent.runtime_type == RuntimeType::ClaudeCode)
    {
        println!("       [info] Explicit [agents] has no Claude Code ('claude-code') entry.");
    }
    let official = [
        RuntimeType::CodexAppServer,
        RuntimeType::Acp,
        RuntimeType::ClaudeCode,
    ];
    let commands = quoted_list(official.map(|runtime| runtime.official_command().to_owned()));
    let logins =
        quoted_list(official.map(|runtime| runtime.login_command(runtime.official_command())));
    println!(
        "[info] prerequisites: ACP Registry installs 'kat0-nexus' only — external runtimes ({commands}) must be installed and authenticated separately via their official CLIs ({logins})."
    );
    for report in &reports {
        if report.enabled && !report.available {
            println!(
                "       [hint] install '{}' on PATH and run '{}' to enable the '{}' runtime",
                report.command,
                report.runtime_type.login_command(&report.command),
                report.name
            );
        }
    }

    Ok(health.fts5_ready && health.permissions_restricted && any_enabled_available)
}

fn quoted_list<const N: usize>(items: [String; N]) -> String {
    items.map(|item| format!("'{item}'")).join(", ")
}

fn print_mcp_doctor_summary(config: &kat0_nexus_core::config::NexusConfig) {
    let broker_bind = BrokerBindTarget::ephemeral_loopback();
    let cred_resolver = BrokerCredentialResolver::default();
    let policy_eval = McpPolicyEvaluator::new(config.permissions.mcp.clone());
    let default_unknown =
        policy_eval.evaluate_call("unknown", false, false, PermissionDecision::Allow);
    println!(
        "[ok]   mcp:    enabled={}, mode={}, broker={broker_bind:?}, discovery={}, unknown_tool={default_unknown:?}",
        config.mcp.enabled,
        config.mcp.access_mode.as_str(),
        config.mcp.tool_discovery,
    );
    if config.mcp.tool_discovery == ToolDiscoveryMode::Progressive {
        println!(
            "       progressive tools: {PROGRESSIVE_SEARCH_TOOL}, {PROGRESSIVE_DESCRIBE_TOOL}, {PROGRESSIVE_CALL_TOOL}"
        );
    }
    if config.mcp.servers.is_empty() {
        println!("       servers: none configured (local MCPs and MCPHub are optional)");
        return;
    }
    for (name, server) in &config.mcp.servers {
        let cred_status = cred_resolver.describe_sources(server);
        let target = server
            .url
            .as_deref()
            .or(server.command.as_deref())
            .unwrap_or("(unconfigured)");
        println!(
            "       server '{name}': role={}, transport={}, target={target}, enabled={}, creds=[{cred_status}]",
            server.role.as_str(),
            server.transport,
            server.enabled,
        );
    }
}

fn print_store_health(db_path: &Path, health: &StoreHealth) {
    let perms = if health.permissions_restricted {
        "owner-only"
    } else {
        "unrestricted-warn"
    };
    println!(
        "[ok]   store:  {} (journal={}, fts5={}, fts_readers={}, schema=v{}, perms={perms})",
        db_path.display(),
        health.journal_mode,
        health.fts5_ready,
        health.fts_readers,
        health.schema_version,
    );
}

fn print_runtime_reports(reports: &[RuntimeProbeReport]) -> bool {
    let mut any_enabled_available = false;
    println!("[info] runtimes:");
    for report in reports {
        if report.available {
            any_enabled_available = true;
            println!(
                "       [ok]   {:<12} ({:?}) -> {} [{}]",
                report.name,
                report.runtime_type,
                report.command,
                report.version.as_deref().unwrap_or("unknown version")
            );
        } else if !report.enabled {
            println!(
                "       [skip] {:<12} ({:?}) -> disabled",
                report.name, report.runtime_type
            );
        } else {
            println!(
                "       [warn] {:<12} ({:?}) -> {} ({})",
                report.name,
                report.runtime_type,
                report.command,
                report.detail.as_deref().unwrap_or("unavailable")
            );
        }
    }
    any_enabled_available
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describe_server_credentials_lists_gui_sources_without_leaking_values() {
        use std::collections::BTreeMap;

        use kat0_nexus_core::config::{McpServerConfig, McpServerRole};

        let server = McpServerConfig {
            enabled: true,
            role: McpServerRole::Broker,
            transport: "streamable-http".to_owned(),
            url: Some("http://127.0.0.1:3000/mcp".to_owned()),
            command: None,
            args: Vec::new(),
            env: BTreeMap::new(),
            token_env: Some("MCPHUB_TOKEN".to_owned()),
            token_file: None,
            keyring_service: Some("kat0-nexus".to_owned()),
            keyring_account: Some("mcphub".to_owned()),
            token_command: Some(vec!["pass".to_owned(), "show".to_owned()]),
        };
        let resolver = BrokerCredentialResolver::default();
        let summary = resolver.describe_sources(&server);
        assert!(summary.contains("env:MCPHUB_TOKEN="));
        assert!(summary.contains("keyring:kat0-nexus/mcphub=configured"));
        assert!(summary.contains("token_command:pass=configured"));
    }
}
