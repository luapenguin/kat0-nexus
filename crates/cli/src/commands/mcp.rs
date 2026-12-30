// SPDX-License-Identifier: AGPL-3.0-only

//! `kat0-nexus mcp` and internal `mcp-bridge` subcommand handlers.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Subcommand;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::redaction::SharedRedactor;
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_mcp::{
    BrokerCredentialResolver, DenyOnAskPermissionGate, McpBrokerService, McpBrokerServiceConfig,
    McpBrokerStores, NoopToolEventRecorder, ToolRegistry, build_local_upstream_client,
    serve_stdio_bridge,
};
use kat0_nexus_store::AsyncSqliteStore;

use crate::paths::{AppPaths, canonicalize_workspace, load_config};

#[derive(Debug, Subcommand)]
pub(crate) enum McpAction {
    /// List configured local MCP servers and access mode.
    List,
    /// List persisted MCP tool grants for a workspace.
    Grants {
        /// Path to the workspace directory.
        #[arg(long)]
        workspace: PathBuf,
    },
    /// Revoke persisted MCP tool grants for a workspace.
    Revoke {
        /// Path to the workspace directory.
        #[arg(long)]
        workspace: PathBuf,
        /// Specific tool name to revoke (required unless --all is passed).
        #[arg(long)]
        tool: Option<String>,
        /// Revoke every persisted MCP tool grant for the workspace.
        #[arg(long)]
        all: bool,
    },
}

pub(crate) async fn run_mcp(paths: &AppPaths, action: McpAction) -> Result<ExitCode, CoreError> {
    let (config, _) = load_config(&paths.config_path)?;
    match action {
        McpAction::List => {
            let cred_resolver = BrokerCredentialResolver::default();
            println!(
                "mode={}\tenabled={}\tdiscovery={}",
                config.mcp.access_mode.as_str(),
                config.mcp.enabled,
                config.mcp.tool_discovery
            );
            if config.mcp.servers.is_empty() {
                println!("No local MCP servers configured.");
            } else {
                for (name, server) in &config.mcp.servers {
                    let target = server
                        .url
                        .as_deref()
                        .or(server.command.as_deref())
                        .unwrap_or("-");
                    println!(
                        "{name}\trole={}\ttransport={}\tenabled={}\t{target}\tcreds={}",
                        server.role.as_str(),
                        server.transport,
                        server.enabled,
                        cred_resolver.describe_sources(server)
                    );
                }
            }
        }
        McpAction::Grants { workspace } => {
            let store = AsyncSqliteStore::open(&paths.db_path).await?;
            let root = canonicalize_workspace(&workspace)?;
            let grants = store.list_mcp_tool_grants(root.clone()).await?;
            if grants.is_empty() {
                println!("No MCP tool grants stored for {}.", root.as_str());
            } else {
                for grant in grants {
                    println!(
                        "{}\t{}\t{}",
                        grant.tool_name,
                        grant.decision.as_str(),
                        grant.workspace_root.as_str()
                    );
                }
            }
        }
        McpAction::Revoke {
            workspace,
            tool,
            all,
        } => {
            let store = AsyncSqliteStore::open(&paths.db_path).await?;
            let root = canonicalize_workspace(&workspace)?;
            if all {
                let count = store
                    .revoke_all_mcp_tool_grants(root.clone(), now_epoch_ms())
                    .await?;
                println!("Revoked {count} MCP tool grant(s) for {}.", root.as_str());
            } else if let Some(tool_name) = tool {
                let removed = store
                    .revoke_mcp_tool_grant(root.clone(), tool_name.clone(), now_epoch_ms())
                    .await?;
                if removed {
                    println!(
                        "Revoked MCP tool grant '{tool_name}' for {}.",
                        root.as_str()
                    );
                } else {
                    println!(
                        "No MCP tool grant '{tool_name}' found for {}.",
                        root.as_str()
                    );
                }
            } else {
                return Err(CoreError::InvalidConfig(
                    "specify either --tool <name> or --all".to_owned(),
                ));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) async fn run_mcp_bridge(paths: &AppPaths) -> Result<ExitCode, CoreError> {
    let (config, _) = load_config(&paths.config_path)?;
    let store = AsyncSqliteStore::open(&paths.db_path).await?;
    let cred_resolver = BrokerCredentialResolver::default();
    let redactor = SharedRedactor::default();

    let mut clients = Vec::new();
    for (name, server_cfg) in &config.mcp.servers {
        if !server_cfg.enabled {
            continue;
        }
        let client = build_local_upstream_client(
            name,
            server_cfg,
            config.limits.max_message_bytes,
            &cred_resolver,
            &redactor,
        )
        .await?;
        clients.push(client);
    }

    let registry = ToolRegistry::new(clients);
    if config.mcp.auto_discover {
        let _ = registry.refresh().await;
    }

    let service = McpBrokerService::new(
        registry.clone(),
        McpBrokerServiceConfig {
            broker_budget: kat0_nexus_core::timeouts::derive_timeouts(
                std::time::Duration::from_secs(config.orchestrator.turn_idle_timeout_secs),
                std::time::Duration::from_secs(config.orchestrator.turn_max_timeout_secs),
            )
            .broker_budget,
            discovery_mode: config.mcp.tool_discovery,
            permissions: config.permissions.mcp.clone(),
            read_only: config.permissions.profile == "read-only",
            limits: config.limits,
        },
        redactor,
        McpBrokerStores::shared(Arc::new(store)),
        None,
        Arc::new(DenyOnAskPermissionGate),
        Arc::new(NoopToolEventRecorder),
    );
    let res = serve_stdio_bridge(service).await;
    registry.shutdown_all().await;
    res?;
    Ok(ExitCode::SUCCESS)
}
