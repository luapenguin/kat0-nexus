// SPDX-License-Identifier: AGPL-3.0-only

//! High-level lifecycle manager for `kat0-nexus`'s strictly local MCP layer.
//!
//! Coordinates zero, one, or many local MCP servers (individual local STDIO /
//! loopback HTTP servers and/or a local centralized broker/hub such as MCPHub)
//! without making MCPHub mandatory and without ever connecting to remote hosts.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use kat0_nexus_core::config::{McpAccessMode, McpServerConfig, NexusConfig, ToolDiscoveryMode};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::mcp::{LOCAL_BROKER_SERVER_NAME, McpServerInjection, validate_local_http_url};
use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
use kat0_nexus_core::redaction::SharedRedactor;
use kat0_nexus_core::session::SessionId;
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_core::traits::{McpBrokerStore, McpSessionIdentity};
use tokio::sync::Mutex;

use crate::broker::{
    LocalHttpBroker, McpBrokerService, McpBrokerServiceConfig, McpBrokerStores, McpCallGate,
    ToolEventRecorder,
};
use crate::client::{
    McpDiscoveryWarning, McpUpstreamClient, StdioMcpClient, StreamableHttpMcpClient, ToolRegistry,
};
use crate::credentials::BrokerCredentialResolver;
use crate::{BrokerBindTarget, DuplicateMcpWarning, detect_duplicate_mcp_configs};

/// Startup summary returned by [`LocalMcpManager::start`].
#[derive(Debug, Clone, Default)]
pub struct LocalMcpStartupReport {
    /// Non-fatal upstream discovery diagnostics (for example an offline local server).
    pub discovery_warnings: Vec<McpDiscoveryWarning>,
    /// Non-fatal warnings about duplicate global MCP entries in Codex/Antigravity/Zed.
    pub duplicate_warnings: Vec<DuplicateMcpWarning>,
    /// Number of enabled local upstream MCP servers managed.
    pub enabled_servers: usize,
    /// Number of discovered tools cached in the registry.
    pub discovered_tools: usize,
}

struct ManagedBroker {
    server_name: String,
    broker: LocalHttpBroker,
}

/// Startup parameters for [`LocalMcpManager::start`].
pub struct LocalMcpStartOptions<'a> {
    /// Validated orchestrator configuration.
    pub config: &'a NexusConfig,
    /// Resolved Codex config to inspect for duplicate MCP registrations.
    pub codex_config: Option<&'a std::path::Path>,
    /// Resolved Claude config to inspect for duplicate MCP registrations.
    pub claude_config: Option<&'a std::path::Path>,
    /// Optional grant/recall persistence store.
    pub store: Option<Arc<dyn McpBrokerStore>>,
    /// Live shared secret redactor populated with resolved upstream credentials.
    pub redactor: &'a SharedRedactor,
    /// Local credential resolver (`token_env`, `token_file`, `keyring`, `token_command`).
    pub credential_resolver: &'a BrokerCredentialResolver,
    /// Permission gate for brokered calls.
    pub gate: Arc<dyn McpCallGate>,
    /// Event recorder sink for authorized MCP tool calls and results.
    pub recorder: Arc<dyn ToolEventRecorder>,
    /// Optional path to the `kat0-nexus` executable (used by the STDIO bridge transport).
    pub self_binary: Option<PathBuf>,
    /// Optional path to `kat0-nexus.toml` forwarded to the STDIO bridge.
    pub config_path: Option<PathBuf>,
    /// Optional path to the SQLite database forwarded to the STDIO bridge.
    pub db_path: Option<PathBuf>,
}

impl std::fmt::Debug for LocalMcpStartOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalMcpStartOptions")
            .field("has_store", &self.store.is_some())
            .field("self_binary", &self.self_binary)
            .field("config_path", &self.config_path)
            .field("db_path", &self.db_path)
            .finish()
    }
}

/// Manages strictly local MCP clients, optional local HTTP/STDIO broker(s),
/// ephemeral runtime injections, workspace binding, central revocation, and
/// graceful shutdown.
pub struct LocalMcpManager {
    brokers: Mutex<Vec<ManagedBroker>>,
    workspace_generation: Arc<AtomicU64>,
    gate: Arc<dyn McpCallGate>,
    registries: Vec<ToolRegistry>,
    injections: Vec<McpServerInjection>,
    discovered_tools: usize,
    store: Option<Arc<dyn McpBrokerStore>>,
}

impl std::fmt::Debug for LocalMcpManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalMcpManager")
            .field("injections", &self.injections)
            .field("registries_count", &self.registries.len())
            .finish()
    }
}

impl LocalMcpManager {
    /// Builds and starts local MCP management from validated `options.config`.
    ///
    /// - When `!config.mcp.enabled` or no enabled servers are configured in
    ///   `config.mcp.servers`, returns an idle manager with zero injections
    ///   (MCP / MCPHub is completely optional).
    /// - In [`McpAccessMode::LocalBroker`], aggregates all enabled local MCP
    ///   servers (individual local STDIO/HTTP and/or local hub/broker) behind
    ///   `kat0-nexus`'s hardened local loopback HTTP broker (or isolated STDIO
    ///   bridge when `broker.transport == "stdio"`).
    /// - In [`McpAccessMode::LocalIndividual`], exposes each enabled local MCP
    ///   server individually (strictly local STDIO or loopback HTTP), wrapping
    ///   any server that carries resolved credentials behind a dedicated local
    ///   loopback proxy so upstream credentials STILL never enter child runtimes.
    pub async fn start(
        options: LocalMcpStartOptions<'_>,
    ) -> Result<(Self, LocalMcpStartupReport), CoreError> {
        let LocalMcpStartOptions {
            config,
            codex_config,
            claude_config,
            store,
            redactor,
            credential_resolver,
            gate,
            recorder,
            self_binary,
            config_path,
            db_path,
        } = options;
        let workspace_generation = Arc::new(AtomicU64::new(0));
        let mut report = LocalMcpStartupReport::default();

        if !config.mcp.enabled || !config.mcp.auto_inject {
            return Ok((
                Self {
                    brokers: Mutex::new(Vec::new()),
                    workspace_generation,
                    gate,
                    registries: Vec::new(),
                    injections: Vec::new(),
                    discovered_tools: 0,
                    store,
                },
                report,
            ));
        }

        let enabled_servers: BTreeMap<String, McpServerConfig> = config
            .mcp
            .servers
            .iter()
            .filter(|(_, cfg)| cfg.enabled)
            .map(|(name, cfg)| (name.clone(), cfg.clone()))
            .collect();

        if enabled_servers.is_empty() {
            return Ok((
                Self {
                    brokers: Mutex::new(Vec::new()),
                    workspace_generation,
                    gate,
                    registries: Vec::new(),
                    injections: Vec::new(),
                    discovered_tools: 0,
                    store,
                },
                report,
            ));
        }

        report.enabled_servers = enabled_servers.len();
        let codex_config = codex_config.map(std::path::Path::to_path_buf);
        let claude_config = claude_config.map(std::path::Path::to_path_buf);
        let (enabled_servers, warnings) = tokio::task::spawn_blocking(move || {
            let warnings = detect_duplicate_mcp_configs(
                &enabled_servers,
                codex_config.as_deref(),
                claude_config.as_deref(),
            );
            (enabled_servers, warnings)
        })
        .await
        .map_err(|error| CoreError::Runtime(format!("external MCP scan task failed: {error}")))?;
        report.duplicate_warnings = warnings;

        let broker_budget = kat0_nexus_core::timeouts::derive_timeouts(
            std::time::Duration::from_secs(config.orchestrator.turn_idle_timeout_secs),
            std::time::Duration::from_secs(config.orchestrator.turn_max_timeout_secs),
        )
        .broker_budget;
        let discovery_mode = config.mcp.tool_discovery;
        let service_cfg = McpBrokerServiceConfig {
            broker_budget,
            discovery_mode,
            permissions: config.permissions.mcp.clone(),
            read_only: config.permissions.profile == "read-only",
            limits: config.limits,
        };

        match config.mcp.access_mode {
            McpAccessMode::LocalBroker => {
                let mut clients: Vec<Arc<dyn McpUpstreamClient>> = Vec::new();
                for (name, server_cfg) in &enabled_servers {
                    let client = build_local_upstream_client(
                        name,
                        server_cfg,
                        config.limits.max_message_bytes,
                        credential_resolver,
                        redactor,
                    )
                    .await?;
                    clients.push(client);
                }

                let registry = ToolRegistry::new(clients);
                if config.mcp.auto_discover {
                    report.discovery_warnings = registry.refresh().await;
                    report.discovered_tools = registry.list_all().await.len();
                }

                let mut brokers = Vec::new();
                let mut injections = Vec::new();

                if config.mcp.broker.transport == "stdio" {
                    let binary = self_binary
                        .or_else(|| std::env::current_exe().ok())
                        .ok_or_else(|| {
                            CoreError::Runtime(
                                "cannot resolve kat0-nexus binary path for STDIO MCP bridge"
                                    .to_owned(),
                            )
                        })?;
                    let mut args = Vec::new();
                    if let Some(cfg_p) = config_path {
                        args.push("--config".to_owned());
                        args.push(cfg_p.to_string_lossy().into_owned());
                    }
                    if let Some(db_p) = db_path {
                        args.push("--db".to_owned());
                        args.push(db_p.to_string_lossy().into_owned());
                    }
                    args.push("mcp-bridge".to_owned());

                    injections.push(McpServerInjection::Stdio {
                        name: LOCAL_BROKER_SERVER_NAME.to_owned(),
                        command: binary.to_string_lossy().into_owned(),
                        args,
                        env: BTreeMap::new(),
                    });
                } else {
                    let service = McpBrokerService::new(
                        registry.clone(),
                        service_cfg,
                        redactor.clone(),
                        store
                            .clone()
                            .map(McpBrokerStores::shared)
                            .unwrap_or_default(),
                        None,
                        Arc::clone(&gate),
                        recorder,
                    )
                    .with_workspace_generation(Arc::clone(&workspace_generation));
                    let broker = LocalHttpBroker::start_scoped(
                        BrokerBindTarget::ephemeral_loopback(),
                        config.mcp.broker.require_session_auth,
                        service,
                    )
                    .await?;
                    injections.push(McpServerInjection::LoopbackHttp {
                        name: LOCAL_BROKER_SERVER_NAME.to_owned(),
                        url: broker.endpoint_url().to_owned(),
                        ephemeral_session_token: None,
                    });
                    brokers.push(ManagedBroker {
                        server_name: LOCAL_BROKER_SERVER_NAME.to_owned(),
                        broker,
                    });
                }

                Ok((
                    Self {
                        brokers: Mutex::new(brokers),
                        workspace_generation,
                        gate,
                        registries: vec![registry],
                        injections,
                        discovered_tools: report.discovered_tools,
                        store,
                    },
                    report,
                ))
            }
            McpAccessMode::LocalIndividual => {
                let mut brokers = Vec::new();
                let mut registries = Vec::new();
                let mut injections = Vec::new();

                for (name, server_cfg) in &enabled_servers {
                    if service_cfg.read_only || server_cfg.has_credential_source() {
                        // Mediate read-only tool calls and keep upstream credentials
                        // in the dedicated loopback proxy.
                        let client = build_local_upstream_client(
                            name,
                            server_cfg,
                            config.limits.max_message_bytes,
                            credential_resolver,
                            redactor,
                        )
                        .await?;
                        let registry = ToolRegistry::new(vec![client]);
                        if config.mcp.auto_discover {
                            report.discovery_warnings.extend(registry.refresh().await);
                            report.discovered_tools += registry.list_all().await.len();
                        }
                        let service = McpBrokerService::new(
                            registry.clone(),
                            McpBrokerServiceConfig {
                                broker_budget,
                                discovery_mode: ToolDiscoveryMode::Direct,
                                permissions: config.permissions.mcp.clone(),
                                read_only: config.permissions.profile == "read-only",
                                limits: config.limits,
                            },
                            redactor.clone(),
                            store
                                .clone()
                                .map(McpBrokerStores::shared)
                                .unwrap_or_default(),
                            None,
                            Arc::clone(&gate),
                            Arc::clone(&recorder),
                        )
                        .with_workspace_generation(Arc::clone(&workspace_generation));
                        let broker = LocalHttpBroker::start_scoped(
                            BrokerBindTarget::ephemeral_loopback(),
                            config.mcp.broker.require_session_auth,
                            service,
                        )
                        .await?;
                        injections.push(McpServerInjection::LoopbackHttp {
                            name: name.clone(),
                            url: broker.endpoint_url().to_owned(),
                            ephemeral_session_token: None,
                        });
                        brokers.push(ManagedBroker {
                            server_name: name.clone(),
                            broker,
                        });
                        registries.push(registry);
                    } else if server_cfg.transport == "stdio" {
                        let cmd = server_cfg.command.clone().ok_or_else(|| {
                            CoreError::InvalidConfig(format!(
                                "mcp.servers.{name}.command is required for stdio"
                            ))
                        })?;
                        injections.push(McpServerInjection::Stdio {
                            name: name.clone(),
                            command: cmd,
                            args: server_cfg.args.clone(),
                            env: server_cfg.env.clone(),
                        });
                    } else {
                        let raw_url = server_cfg.url.as_deref().ok_or_else(|| {
                            CoreError::InvalidConfig(format!(
                                "mcp.servers.{name}.url is required for streamable-http"
                            ))
                        })?;
                        let validated = validate_local_http_url(raw_url)?;
                        injections.push(McpServerInjection::LoopbackHttp {
                            name: name.clone(),
                            url: validated.to_string(),
                            ephemeral_session_token: None,
                        });
                    }
                }

                Ok((
                    Self {
                        brokers: Mutex::new(brokers),
                        workspace_generation,
                        gate,
                        registries,
                        injections,
                        discovered_tools: report.discovered_tools,
                        store,
                    },
                    report,
                ))
            }
        }
    }

    /// Returns the strictly local MCP server injections to deliver into runtime sessions.
    #[must_use]
    pub fn injections(&self) -> &[McpServerInjection] {
        &self.injections
    }

    /// Returns the number of upstream local MCP tools discovered at startup.
    #[must_use]
    pub const fn discovered_tool_count(&self) -> usize {
        self.discovered_tools
    }

    /// Builds session-scoped MCP server injections where every managed local
    /// HTTP broker carries a dedicated ephemeral Bearer token permanently bound
    /// to `(session_id, workspace_root)` (`S-H7`).
    pub async fn injections_for_session(
        &self,
        session_id: SessionId,
        workspace_root: CanonicalWorkspaceRoot,
    ) -> Result<Vec<McpServerInjection>, CoreError> {
        let brokers = self.brokers.lock().await;
        if brokers.is_empty() {
            return Ok(self.injections.clone());
        }
        let mut scoped = Vec::with_capacity(self.injections.len());
        for inj in &self.injections {
            match inj {
                McpServerInjection::LoopbackHttp { name, url, .. } => {
                    if let Some(managed) = brokers.iter().find(|b| &b.server_name == name) {
                        let token = match managed
                            .broker
                            .issue_session_token(session_id.clone(), workspace_root.clone())
                        {
                            Ok(token) => token,
                            Err(err) => {
                                for broker in brokers.iter() {
                                    broker.broker.revoke_session_tokens(&session_id);
                                }
                                return Err(err);
                            }
                        };
                        scoped.push(McpServerInjection::LoopbackHttp {
                            name: name.clone(),
                            url: url.clone(),
                            ephemeral_session_token: Some(token),
                        });
                    } else {
                        scoped.push(inj.clone());
                    }
                }
                McpServerInjection::Stdio { .. } => scoped.push(inj.clone()),
            }
        }
        Ok(scoped)
    }

    /// Relays an in-process SDK message to the session-bound progressive broker.
    pub async fn sdk_message(
        &self,
        identity: McpSessionIdentity,
        message: serde_json::Value,
    ) -> Result<serde_json::Value, CoreError> {
        let (service, binding) = {
            let brokers = self.brokers.lock().await;
            let broker = brokers
                .iter()
                .find(|broker| broker.server_name == LOCAL_BROKER_SERVER_NAME)
                .ok_or_else(|| CoreError::PermissionDenied("SDK broker unavailable".into()))?;
            (
                broker.broker.service().clone(),
                broker.broker.sdk_binding(&identity)?,
            )
        };
        service.sdk_message(&binding, message).await
    }

    /// Reports whether this manager issues scoped HTTP broker credentials.
    pub async fn has_scoped_brokers(&self) -> bool {
        !self.brokers.lock().await.is_empty()
    }

    /// Revokes per-session HTTP broker tokens issued to `session_id` (invoked on `session/close`).
    pub async fn revoke_session(&self, session_id: &SessionId) {
        let brokers = self.brokers.lock().await;
        self.gate.revoke_session(session_id);
        for managed in brokers.iter() {
            managed.broker.revoke_session_tokens(session_id);
        }
    }

    /// Revokes broker tokens and persisted MCP tool grants for one workspace.
    pub async fn revoke_workspace(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
    ) -> Result<(), CoreError> {
        {
            let brokers = self.brokers.lock().await;
            self.workspace_generation.fetch_add(1, Ordering::AcqRel);
            for managed in brokers.iter() {
                managed.broker.revoke_workspace_tokens(workspace_root);
            }
        }
        if let Some(store) = &self.store {
            store
                .revoke_all_mcp_tool_grants(workspace_root.clone(), now_epoch_ms())
                .await?;
        }
        Ok(())
    }

    /// Cleanly shuts down all local HTTP brokers and STDIO upstream child processes.
    pub async fn shutdown(&self) {
        {
            let mut brokers = self.brokers.lock().await;
            for managed in brokers.iter_mut() {
                managed.broker.shutdown().await;
            }
        }
        for registry in &self.registries {
            registry.shutdown_all().await;
        }
    }
}

/// Constructs a validated strictly local [`McpUpstreamClient`] from `server_cfg`.
pub async fn build_local_upstream_client(
    server_name: &str,
    server_cfg: &McpServerConfig,
    max_message_bytes: usize,
    credential_resolver: &BrokerCredentialResolver,
    redactor: &SharedRedactor,
) -> Result<Arc<dyn McpUpstreamClient>, CoreError> {
    server_cfg.validate(server_name)?;
    let resolved_cred = credential_resolver
        .resolve_optional(server_name, server_cfg, redactor)
        .await?;

    match server_cfg.transport.as_str() {
        "streamable-http" => {
            let url = server_cfg.url.as_deref().ok_or_else(|| {
                CoreError::InvalidConfig(format!(
                    "mcp.servers.{server_name}.url missing for streamable-http"
                ))
            })?;
            let client = StreamableHttpMcpClient::new(
                server_name,
                url,
                resolved_cred.map(|c| c.secret),
                redactor.clone(),
            )?;
            Ok(Arc::new(client))
        }
        "stdio" => {
            let command = server_cfg.command.as_deref().ok_or_else(|| {
                CoreError::InvalidConfig(format!(
                    "mcp.servers.{server_name}.command missing for stdio"
                ))
            })?;
            let client = StdioMcpClient::new(
                server_name,
                command,
                server_cfg.args.clone(),
                server_cfg.env.clone(),
                max_message_bytes,
                redactor.clone(),
            )?;
            Ok(Arc::new(client))
        }
        other => Err(CoreError::InvalidConfig(format!(
            "unsupported local MCP transport '{other}' for server '{server_name}'"
        ))),
    }
}
