// SPDX-License-Identifier: AGPL-3.0-only

//! Frontend ACP v1 server over STDIO (and generic `AsyncBufRead`/`AsyncWrite`
//! transports for deterministic contract tests).

mod config_and_cancel;
mod prompt_content;
mod session_handlers;
mod state;
mod turn;

use std::path::PathBuf;
use std::sync::Arc;

use kat0_nexus_core::config::NexusConfig;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::{
    ERR_INVALID_PARAMS, ERR_METHOD_NOT_FOUND, InboundFrame, JsonRpcError, build_response_err,
    build_response_ok, parse_frame,
};
use kat0_nexus_core::mcp::scrub_inbound_acp_line_for_trace;
use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
use kat0_nexus_core::redaction::{SharedRedactor, WireDirection, WireTracer};
use kat0_nexus_core::traits::PromptCompressor;
use kat0_nexus_mcp::{BrokerCredentialResolver, LocalMcpManager, LocalMcpStartOptions};
use kat0_nexus_runtimes::AgentRegistry;
use kat0_nexus_runtimes::jsonrpc::{read_bounded_line, write_bounded_frame};
use kat0_nexus_store::AsyncSqliteStore;
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncWrite, BufReader};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

use crate::elicitation::ElicitationBroker;
use crate::fs_bridge::ClientFsBridge;
use crate::mcp_bridge::{AcpMcpEventRecorder, AcpMcpPrompter, OutboundClientRpc};
use crate::permissions::{PermissionManagerInit, WorkspacePermissionManager};
use crate::session_lifecycle::{
    handle_session_close, handle_session_fork, handle_session_list, handle_session_resume,
    handle_session_set_title,
};
use crate::subagents::handle_subagent_spawn;

pub(crate) use prompt_content::{
    canonicalize_cwd, random_id_nonce, resolve_resource_path, spill_large_output,
};
pub(crate) use session_handlers::process_client_forwarded_mcp_state;
pub(crate) use state::{LogicalSessionState, ServerState, TurnLifecycle};

use self::config_and_cancel::{
    handle_session_cancel, handle_set_config_option, handle_set_mode,
    handle_workspace_revoke_notification, revoke_workspace_hot,
};
use self::session_handlers::{
    ensure_catalog, handle_auth_status, handle_initialize, handle_session_load, handle_session_new,
};
use self::state::{Services, build_configured_compressor};
use self::turn::handle_session_prompt;

/// Upper bound on queued outbound ACP frames to provide backpressure.
const OUTBOUND_QUEUE_CAPACITY: usize = 128;

/// Frontend ACP v1 server bridging Zed (or any ACP client) to `kat0-nexus`'s
/// shared session store, local MCP manager, and native runtime adapters.
#[derive(Debug)]
pub struct AcpServer {
    state: Arc<ServerState>,
    tracer: WireTracer,
    codex_config: Option<PathBuf>,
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
            codex_config: None,
            #[cfg(test)]
            prompt_task_peak: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Injects the resolved credential roots and external Codex config before serving ACP.
    pub fn with_external_agent_paths(
        mut self,
        credential_roots: kat0_nexus_core::permissions::ProtectedCredentialRoots,
        codex_config: PathBuf,
    ) -> Result<Self, CoreError> {
        let state = Arc::get_mut(&mut self.state).ok_or_else(|| {
            CoreError::Runtime("credential roots must be set before serving ACP".into())
        })?;
        state.credential_roots = credential_roots;
        self.codex_config = Some(codex_config);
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
    /// until `EOF` on `reader`, always cleaning up child process groups on exit.
    pub async fn serve_io<R, W>(&self, mut reader: R, mut writer: W) -> Result<(), CoreError>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let limits = self.state.config.limits;
        let (out_tx, mut out_rx) = mpsc::channel::<Value>(OUTBOUND_QUEUE_CAPACITY);
        let writer_tracer = self.tracer.clone();

        let writer_task = tokio::spawn(async move {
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

        let mut prompt_tasks: JoinSet<()> = JoinSet::new();

        loop {
            while let Some(result) = prompt_tasks.try_join_next() {
                self.report_prompt_join(result);
            }
            #[cfg(test)]
            self.prompt_task_peak
                .fetch_max(prompt_tasks.len(), std::sync::atomic::Ordering::Relaxed);
            // Keep this read alive while reaping tasks: it may have consumed a partial frame.
            let read = read_bounded_line(&mut reader, limits);
            tokio::pin!(read);
            let frame_bytes = loop {
                tokio::select! {
                    result = prompt_tasks.join_next(), if !prompt_tasks.is_empty() => {
                        if let Some(result) = result {
                            self.report_prompt_join(result);
                        }
                    }
                    result = &mut read => break result,
                }
            };
            let line = match frame_bytes {
                Ok(Some(line)) => line,
                Ok(None) => {
                    tracing::info!("ACP stdin reached EOF; initiating clean shutdown");
                    break;
                }
                Err(CoreError::BudgetExceeded { requested, limit }) => {
                    let err = JsonRpcError::new(
                        ERR_INVALID_PARAMS,
                        format!("ACP frame size {requested} exceeds limit {limit}"),
                    );
                    let _ = out_tx.send(build_response_err(Value::Null, &err)).await;
                    continue;
                }
                Err(err) => {
                    tracing::error!("ACP read error: {err}");
                    break;
                }
            };

            if line.trim().is_empty() {
                continue;
            }
            if self.tracer.is_enabled() || self.tracer.has_sink() {
                let scrubbed_line = scrub_inbound_acp_line_for_trace(&line);
                if let Some(trace_line) =
                    self.tracer
                        .format_frame("acp", WireDirection::Inbound, &scrubbed_line)
                {
                    eprintln!("{trace_line}");
                }
            }

            let frame = match parse_frame(&line) {
                Ok(frame) => frame,
                Err(rpc_err) => {
                    let _ = out_tx.send(build_response_err(Value::Null, &rpc_err)).await;
                    continue;
                }
            };

            if !self
                .dispatch_frame(frame, &out_tx, &outbound_rpc, &mut prompt_tasks)
                .await
            {
                break;
            }
        }

        // Reap or abort in-flight turn tasks, shut down local MCP brokers/servers,
        // drop outbound RPC holders, and terminate every supervised runtime process group.
        prompt_tasks.abort_all();
        while let Some(result) = prompt_tasks.join_next().await {
            if result
                .as_ref()
                .is_err_and(tokio::task::JoinError::is_cancelled)
            {
                continue;
            }
            self.report_prompt_join(result);
        }
        if let Some(services) = self.state.take_services()
            && let Some(mcp_mgr) = &services.mcp_manager
        {
            mcp_mgr.shutdown().await;
        }
        self.state.registry.shutdown_all().await;

        drop(outbound_rpc);
        drop(out_tx);
        let _ = writer_task.await;
        Ok(())
    }

    async fn start_connection_services(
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
        let permission_manager = Arc::new(WorkspacePermissionManager::new(PermissionManagerInit {
            permissions_cfg: self.state.config.permissions.clone(),
            credential_roots: self.state.credential_roots.clone(),
            workspace_cfg: self.state.config.workspace.clone(),
            limits: self.state.config.limits,
            store: self.state.store.clone(),
            redactor: self.state.redactor.clone(),
            rpc: Arc::clone(&outbound_rpc),
            out_tx: out_tx.clone(),
            client_capabilities: Arc::clone(&self.state.client_capabilities),
            client_fs: Some(fs_bridge),
            elicitation_broker: Arc::clone(&elicitation_broker),
        }));

        let prompter = Arc::new(AcpMcpPrompter::new(Arc::clone(&outbound_rpc)));
        let recorder = Arc::new(AcpMcpEventRecorder::new(
            self.state.store.clone(),
            self.state.redactor.clone(),
            self.state.config.limits,
            Arc::downgrade(&self.state),
        ));
        let cred_resolver = BrokerCredentialResolver::default();
        let mcp_manager = match LocalMcpManager::start(LocalMcpStartOptions {
            config: &self.state.config,
            codex_config: self.codex_config.as_deref(),
            store: Some(Arc::new(self.state.store.clone())),
            redactor: &self.state.redactor,
            credential_resolver: &cred_resolver,
            prompter,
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
                        dup.entry_name,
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

        Arc::new(Services {
            mcp_manager,
            permission_manager,
            elicitation_broker,
        })
    }

    fn report_prompt_join(&self, result: Result<(), tokio::task::JoinError>) {
        if let Err(err) = result {
            tracing::warn!(error = %self.state.redactor.redact(&err.to_string()), "ACP prompt task failed to join");
        }
    }

    async fn dispatch_frame(
        &self,
        frame: InboundFrame,
        out_tx: &mpsc::Sender<Value>,
        outbound_rpc: &Arc<OutboundClientRpc>,
        prompt_tasks: &mut JoinSet<()>,
    ) -> bool {
        match frame {
            InboundFrame::Request { id, method, params } => {
                if method == "session/prompt" {
                    let state = Arc::clone(&self.state);
                    let tx = out_tx.clone();
                    let (registered, wait_for_registration) = oneshot::channel();
                    prompt_tasks.spawn(async move {
                        handle_session_prompt(state, tx, id, params, registered).await;
                    });
                    // Preserve wire order without waiting for queued turns to execute.
                    let _ = wait_for_registration.await;
                    return true;
                }
                let (response, post_notifications) =
                    self.handle_sync_request(out_tx, id, &method, params).await;
                if out_tx.send(response).await.is_err() {
                    return false;
                }
                for notif in post_notifications {
                    if out_tx.send(notif).await.is_err() {
                        return false;
                    }
                }
                true
            }
            InboundFrame::Notification { method, params } => {
                if method == "session/cancel" {
                    handle_session_cancel(&self.state, params).await;
                } else if method == "_nexus/workspace/revoke" {
                    handle_workspace_revoke_notification(&self.state, params).await;
                } else if method == "nexus/workspace/revoke" {
                    tracing::warn!(
                        "deprecated ACP extension notification 'nexus/workspace/revoke' received; use '_nexus/workspace/revoke'"
                    );
                    handle_workspace_revoke_notification(&self.state, params).await;
                }
                true
            }
            InboundFrame::Response { id, result, error } => {
                outbound_rpc.resolve_response(id, result, error).await;
                true
            }
        }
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
                let catalog = ensure_catalog(&self.state).await;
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
                let catalog = ensure_catalog(&self.state).await;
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
                let catalog = ensure_catalog(&self.state).await;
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
