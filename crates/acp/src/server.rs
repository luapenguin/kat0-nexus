// SPDX-License-Identifier: AGPL-3.0-only

//! Frontend ACP v1 server over STDIO (and generic `AsyncBufRead`/`AsyncWrite`
//! transports for deterministic contract tests).

mod catalog;
mod config_and_cancel;
mod dispatch;
mod prompt_content;
mod response_label;
mod session_handlers;
mod state;
mod turn;
pub(crate) use turn::permission_card;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use kat0_nexus_core::config::NexusConfig;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::{
    ERR_METHOD_NOT_FOUND, JsonRpcError, build_response_err, build_response_ok,
};
use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
use kat0_nexus_core::redaction::{SharedRedactor, WireTracer};
use kat0_nexus_core::traits::PromptCompressor;
use kat0_nexus_mcp::{BrokerCredentialResolver, LocalMcpManager, LocalMcpStartOptions};
use kat0_nexus_runtimes::AgentRegistry;
use kat0_nexus_runtimes::jsonrpc::write_bounded_frame;
use kat0_nexus_store::AsyncSqliteStore;
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncWrite, BufReader};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinSet;

use crate::elicitation::ElicitationBroker;
use crate::fs_bridge::ClientFsBridge;
use crate::mcp_bridge::AcpMcpGate;
use crate::outbound_rpc::OutboundClientRpc;
use crate::permissions::{PermissionManagerInit, WorkspacePermissionManager};
use crate::session_lifecycle::{
    handle_session_close, handle_session_fork, handle_session_list, handle_session_resume,
    handle_session_set_title,
};
use crate::subagents::handle_subagent_spawn;

pub(crate) use prompt_content::{canonicalize_cwd, random_id_nonce, resolve_resource_path};
pub(crate) use session_handlers::process_client_forwarded_mcp_state;
#[cfg(test)]
pub(crate) use state::ActiveTurn;
pub(crate) use state::{LogicalSessionState, ServerState, TurnLifecycle};

use self::config_and_cancel::{handle_set_config_option, handle_set_mode, revoke_workspace_hot};
use self::session_handlers::{
    handle_auth_status, handle_initialize, handle_session_load, handle_session_new,
};
use self::state::{Services, build_configured_compressor};

/// Upper bound on queued outbound ACP frames to provide backpressure.
const OUTBOUND_QUEUE_CAPACITY: usize = 128;
const SERVICE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);
const WRITER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

/// Caller-resolved external configuration paths used exclusively for read-only diagnostics.
#[derive(Debug, Default)]
pub struct ExternalAgentConfigPaths {
    /// Global Codex configuration path.
    pub codex_config: Option<PathBuf>,
    /// Global Claude MCP and project registration path.
    pub claude_config: Option<PathBuf>,
    /// Claude user settings path.
    pub claude_settings: Option<PathBuf>,
}

/// Frontend ACP v1 server bridging Zed (or any ACP client) to `kat0-nexus`'s
/// shared session store, local MCP manager, and native runtime adapters.
#[derive(Debug)]
pub struct AcpServer {
    state: Arc<ServerState>,
    tracer: WireTracer,
    external_configs: ExternalAgentConfigPaths,
    revocation: Mutex<()>,
    #[cfg(test)]
    prompt_task_peak: std::sync::atomic::AtomicUsize,
}

impl AcpServer {
    /// Creates a new [`AcpServer`] wired to `config`, `store`, `registry`,
    /// `redactor`, and `tracer`.
    #[must_use]
    pub fn new(
        config: NexusConfig,
        store: AsyncSqliteStore,
        registry: AgentRegistry,
        redactor: impl Into<SharedRedactor>,
        tracer: WireTracer,
    ) -> Self {
        Self::with_mcp_paths(config, store, registry, redactor, tracer, None, None)
    }

    /// Creates a new [`AcpServer`] carrying explicit `config_path` and `db_path`
    /// for STDIO MCP bridge spawning when `mcp.broker.transport = "stdio"`.
    #[must_use]
    pub fn with_mcp_paths(
        config: NexusConfig,
        store: AsyncSqliteStore,
        registry: AgentRegistry,
        redactor: impl Into<SharedRedactor>,
        tracer: WireTracer,
        config_path: Option<PathBuf>,
        db_path: Option<PathBuf>,
    ) -> Self {
        let compressor = build_configured_compressor(&config);
        let shared_redactor = tracer.shared_redactor();
        let initial_redactor: SharedRedactor = redactor.into();
        shared_redactor.merge_from(&initial_redactor.snapshot());
        Self {
            state: Arc::new(ServerState::new(
                config,
                store,
                registry,
                compressor,
                shared_redactor,
                config_path,
                db_path,
            )),
            tracer,
            external_configs: ExternalAgentConfigPaths::default(),
            revocation: Mutex::new(()),
            #[cfg(test)]
            prompt_task_peak: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Injects the resolved credential roots and external configuration paths before serving ACP.
    pub fn with_external_agent_paths(
        mut self,
        credential_roots: kat0_nexus_core::permissions::ProtectedCredentialRoots,
        external_configs: ExternalAgentConfigPaths,
    ) -> Result<Self, CoreError> {
        let state = Arc::get_mut(&mut self.state).ok_or_else(|| {
            CoreError::Runtime("credential roots must be set before serving ACP".into())
        })?;
        state.credential_roots = credential_roots;
        state.claude_settings = external_configs.claude_settings.clone();
        self.external_configs = external_configs;
        Ok(self)
    }

    /// Overrides the injected [`PromptCompressor`] used for non-critical handoff
    /// narrative compression (for custom backends or deterministic tests).
    #[must_use]
    pub fn with_compressor(mut self, compressor: Arc<dyn PromptCompressor>) -> Self {
        if let Some(state) = Arc::get_mut(&mut self.state) {
            state.compressor = compressor;
        }
        self
    }

    /// Serves ACP JSON-RPC 2.0 over process `stdin` / `stdout` until `EOF`,
    /// cleanly shutting down all supervised child process groups before exit.
    pub async fn serve_stdio(&self) -> Result<(), CoreError> {
        let stdin = BufReader::new(tokio::io::stdin());
        let stdout = tokio::io::stdout();
        self.serve_io(stdin, stdout).await
    }

    /// Serves ACP JSON-RPC 2.0 over arbitrary `reader` and `writer` streams
    /// until `EOF` on `reader`, cleaning up child process groups and shutting
    /// down the shared SQLite worker on exit.
    pub async fn serve_io<R, W>(&self, reader: R, mut writer: W) -> Result<(), CoreError>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        if let Err(err) = self.state.store.optimize_on_open().await {
            let error = self.state.redactor.redact(&err.to_string());
            tracing::warn!(%error, "ACP SQLite startup optimization failed");
        }

        let limits = self.state.config.limits;
        let (out_tx, mut out_rx) = mpsc::channel::<Value>(OUTBOUND_QUEUE_CAPACITY);
        let writer_tracer = self.tracer.clone();

        let mut writer_tasks = JoinSet::new();
        writer_tasks.spawn(async move {
            while let Some(frame) = out_rx.recv().await {
                if let Err(err) =
                    write_bounded_frame(&mut writer, &frame, "acp", limits, &writer_tracer).await
                {
                    tracing::error!("failed writing ACP frame: {err}");
                    break;
                }
            }
        });

        let outbound_rpc = Arc::new(OutboundClientRpc::new(out_tx.clone()));
        let services = self
            .start_connection_services(&out_tx, Arc::clone(&outbound_rpc))
            .await;
        self.state.set_services(services);

        self.dispatch_connection(reader, &out_tx, &outbound_rpc)
            .await;

        if let Some(services) = self.state.take_services() {
            services
                .revocation_watcher
                .shutdown(SERVICE_SHUTDOWN_TIMEOUT)
                .await;
            if let Some(mcp_mgr) = &services.mcp_manager
                && tokio::time::timeout(SERVICE_SHUTDOWN_TIMEOUT, mcp_mgr.shutdown())
                    .await
                    .is_err()
            {
                tracing::warn!("ACP MCP shutdown exceeded its deadline");
            }
        }
        if tokio::time::timeout(SERVICE_SHUTDOWN_TIMEOUT, self.state.registry.shutdown_all())
            .await
            .is_err()
        {
            tracing::warn!("ACP runtime shutdown exceeded its deadline");
        }

        drop(outbound_rpc);
        drop(out_tx);
        if tokio::time::timeout(WRITER_SHUTDOWN_TIMEOUT, writer_tasks.join_next())
            .await
            .is_err()
        {
            tracing::warn!("ACP writer shutdown exceeded its deadline");
            writer_tasks.shutdown().await;
        }
        if let Err(err) = self.state.store.shutdown(SERVICE_SHUTDOWN_TIMEOUT).await {
            let error = self.state.redactor.redact(&err.to_string());
            tracing::warn!(%error, "ACP SQLite shutdown reported an error");
        }
        Ok(())
    }

    /// Runs the same cancellation handler as the ACP reader for a single test session.
    #[cfg(test)]
    pub(crate) async fn cancel_session_for_test(&self, id: &kat0_nexus_core::session::SessionId) {
        config_and_cancel::cancel_session(&self.state, std::slice::from_ref(id)).await;
    }

    #[cfg(test)]
    pub(crate) fn state(&self) -> &Arc<ServerState> {
        &self.state
    }

    pub(crate) async fn start_connection_services(
        &self,
        out_tx: &mpsc::Sender<Value>,
        outbound_rpc: Arc<OutboundClientRpc>,
    ) -> Arc<Services> {
        let elicitation_broker = Arc::new(ElicitationBroker::new(
            Arc::clone(&outbound_rpc),
            out_tx.clone(),
            Arc::clone(&self.state.client_capabilities),
            self.state.redactor.clone(),
        ));
        let fs_bridge = Arc::new(ClientFsBridge::new(
            Arc::clone(&outbound_rpc),
            Arc::clone(&self.state.client_capabilities),
            self.state.config.limits,
            self.state.redactor.clone(),
        ));
        let timeouts = kat0_nexus_core::timeouts::derive_timeouts(
            Duration::from_secs(self.state.config.orchestrator.turn_idle_timeout_secs),
            Duration::from_secs(self.state.config.orchestrator.turn_max_timeout_secs),
        );
        let permission_manager = Arc::new(WorkspacePermissionManager::new(PermissionManagerInit {
            command_timeout: timeouts.command_timeout,
            permissions_cfg: self.state.config.permissions.clone(),
            credential_roots: self.state.credential_roots.clone(),
            workspace_cfg: self.state.config.workspace.clone(),
            limits: self.state.config.limits,
            store: self.state.store.clone(),
            redactor: self.state.redactor.clone(),
            tracer: Some(self.tracer.clone()),
            rpc: Arc::clone(&outbound_rpc),
            client_capabilities: Arc::clone(&self.state.client_capabilities),
            client_fs: Some(fs_bridge),
            elicitation_broker: Arc::clone(&elicitation_broker),
        }));

        permission_manager
            .authority
            .bind_server_state(Arc::downgrade(&self.state));

        let gate = Arc::new(AcpMcpGate::new(
            Arc::clone(&outbound_rpc),
            Arc::downgrade(&self.state),
            permission_manager.authority(),
        ));
        let recorder = permission_manager.authority();
        let cred_resolver = BrokerCredentialResolver::default();
        let mcp_manager = match LocalMcpManager::start(LocalMcpStartOptions {
            config: &self.state.config,
            codex_config: self.external_configs.codex_config.as_deref(),
            claude_config: self.external_configs.claude_config.as_deref(),
            store: Some(Arc::new(self.state.store.clone())),
            redactor: &self.state.redactor,
            credential_resolver: &cred_resolver,
            gate,
            recorder,
            self_binary: None,
            config_path: self.state.config_path.clone(),
            db_path: self.state.db_path.clone(),
        })
        .await
        {
            Ok((manager, report)) => {
                for dup in &report.duplicate_warnings {
                    tracing::warn!(
                        "duplicate global MCP entry '{}' in {} ({}): {}",
                        self.state.redactor.redact(&dup.entry_name),
                        dup.runtime_or_editor,
                        dup.config_path.display(),
                        dup.detail
                    );
                }
                for warn in &report.discovery_warnings {
                    tracing::warn!(
                        "local MCP server '{}' discovery warning: {}",
                        warn.server_name,
                        warn.reason
                    );
                }
                Some(Arc::new(manager))
            }
            Err(err) => {
                tracing::warn!("local MCP manager initialization degraded cleanly: {err}");
                None
            }
        };

        if let Some(manager) = &mcp_manager {
            let _ = permission_manager.mcp_manager.set(Arc::downgrade(manager));
        }

        let revocation_watcher = crate::permissions::revocation::RevocationWatcher::spawn(
            permission_manager.authority(),
        );

        Arc::new(Services {
            mcp_manager,
            permission_manager,
            elicitation_broker,
            revocation_watcher,
        })
    }

    async fn handle_sync_request(
        &self,
        out_tx: &mpsc::Sender<Value>,
        id: Value,
        method: &str,
        params: Value,
    ) -> (Value, Vec<Value>) {
        let mut post_notifications = Vec::new();
        let outcome = match method {
            "initialize" => handle_initialize(&self.state, &params).await,
            "auth/status" => handle_auth_status(&self.state).await,
            "session/new" => match handle_session_new(&self.state, params).await {
                Ok((val, post)) => {
                    post_notifications = post;
                    Ok(val)
                }
                Err(err) => Err(err),
            },
            "session/load" => match handle_session_load(&self.state, out_tx, params).await {
                Ok((val, post)) => {
                    post_notifications = post;
                    Ok(val)
                }
                Err(err) => Err(err),
            },
            "session/list" => handle_session_list(&self.state, params).await,
            "session/resume" => {
                let catalog = self.state.catalog.latest(&self.state.registry).await;
                match handle_session_resume(&self.state, out_tx, params, catalog).await {
                    Ok((val, post)) => {
                        post_notifications = post;
                        Ok(val)
                    }
                    Err(err) => Err(err),
                }
            }
            "session/close" => handle_session_close(&self.state, params).await,
            "session/fork" => {
                let catalog = self.state.catalog.latest(&self.state.registry).await;
                match handle_session_fork(&self.state, params, catalog).await {
                    Ok((val, post)) => {
                        post_notifications = post;
                        Ok(val)
                    }
                    Err(err) => Err(err),
                }
            }
            "session/set_title" => handle_session_set_title(&self.state, out_tx, params).await,
            "session/set_config_option" => {
                handle_set_config_option(&self.state, out_tx, params).await
            }
            "session/set_mode" => handle_set_mode(&self.state, out_tx, params).await,
            "_nexus/subagent/spawn" => {
                let catalog = self.state.catalog.latest(&self.state.registry).await;
                match handle_subagent_spawn(&self.state, out_tx, params, catalog).await {
                    Ok((val, post)) => {
                        post_notifications = post;
                        Ok(val)
                    }
                    Err(err) => Err(err),
                }
            }
            other => Err(JsonRpcError::new(
                ERR_METHOD_NOT_FOUND,
                format!("unsupported ACP method '{other}'"),
            )),
        };

        let response = match outcome {
            Ok(result) => build_response_ok(id, result),
            Err(err) => build_response_err(id, &err),
        };
        (response, post_notifications)
    }

    /// Hot-revokes workspace trust (in-memory session trust + persisted SQLite
    /// trust), revokes active MCP grants for `root`, and cancels any active
    /// runtime turn currently executing inside `root`.
    pub async fn revoke_workspace_hot(
        &self,
        root: &CanonicalWorkspaceRoot,
    ) -> Result<bool, CoreError> {
        let _revoking = self.revocation.lock().await;
        revoke_workspace_hot(&self.state, root).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
    use kat0_nexus_core::redaction::SecretRedactor;
    use kat0_nexus_core::session::SessionId;
    use serde_json::json;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    use super::state::LogicalSessionState;
    use super::*;
    use crate::config_options::SessionSelection;

    #[tokio::test]
    async fn sustained_connection_reaps_completed_prompt_tasks()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut config = NexusConfig::default();
        config.mcp.enabled = false;
        let server = Arc::new(AcpServer::new(
            config,
            AsyncSqliteStore::open_in_memory().await?,
            AgentRegistry::with_adapters(Vec::new(), 0, None),
            SecretRedactor::default(),
            WireTracer::new(false, 512, SecretRedactor::default())?,
        ));
        let temp = tempfile::tempdir()?;
        let cwd = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
        let session_id = SessionId::new("prompt-stress")?;
        server.state.sessions.lock().await.insert(
            session_id.clone(),
            LogicalSessionState::new(
                cwd,
                SessionSelection::initial(&Default::default(), "test", false),
                false,
                &server.state.cancellation,
            ),
        );

        let (client, connection) = tokio::io::duplex(64 * 1024);
        let (server_rx, server_tx) = tokio::io::split(connection);
        let serve = Arc::clone(&server);
        let serving =
            tokio::spawn(async move { serve.serve_io(BufReader::new(server_rx), server_tx).await });
        let (rx, mut tx) = tokio::io::split(client);
        let mut lines = BufReader::new(rx).lines();
        for id in 1..=500 {
            let frame = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "session/prompt",
                "params": {
                    "sessionId": session_id.as_str(),
                    "prompt": [{"type": "text", "text": "/nexus-unknown"}]
                }
            });
            tx.write_all(format!("{frame}\n").as_bytes()).await?;
            loop {
                let line = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
                    .await??
                    .ok_or_else(|| std::io::Error::other("server closed the connection"))?;
                let response: Value = serde_json::from_str(&line)?;
                if response["id"] == id {
                    assert_eq!(response["result"]["stopReason"], "end_turn");
                    break;
                }
            }
        }
        tx.shutdown().await?;
        tokio::time::timeout(Duration::from_secs(5), serving).await???;
        assert!(server.prompt_task_peak.load(Ordering::Relaxed) <= 1);
        Ok(())
    }
}
