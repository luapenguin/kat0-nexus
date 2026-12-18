// SPDX-License-Identifier: AGPL-3.0-only

//! ACP runtime adapter (initially Google Antigravity CLI: `agy acp --process-per-session`,
//! and future ACP runtimes such as `opencode acp`).
//!
//! Uses official `agent-client-protocol` v1 schema types over bounded,
//! secret-redacted STDIO framing without modifying `~/.gemini/config/mcp_config.json`
//! or extracting Google OAuth credentials.

mod callbacks;
mod catalog;
mod config;
mod events;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use agent_client_protocol::schema::ProtocolVersion;
use agent_client_protocol::v1::schema::{
    CancelNotification, ClientCapabilities, FileSystemCapabilities, Implementation,
    InitializeRequest, McpServer, NewSessionRequest,
};
use kat0_nexus_core::config::{AgentConfig, PayloadLimits};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::mcp::McpServerInjection;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, NativeSandboxPolicy};
use kat0_nexus_core::redaction::WireTracer;
use kat0_nexus_core::runtime::{
    BoxFuture, ConfirmedSessionConfig, MediatedCommandOutput, NativeSessionHandle, PromptInput,
    RuntimeAdapter, RuntimeCapabilities, RuntimeCatalog, SessionConfigRequest, TurnEventSink,
    TurnOutcome,
};
use kat0_nexus_core::session::{RuntimeId, SessionId};
use kat0_nexus_core::time::now_epoch_ms;
use serde_json::json;
use tokio::sync::Mutex;

use crate::adapters::common::{
    DEFAULT_TURN_IDLE_TIMEOUT, DEFAULT_TURN_MAX_TIMEOUT, classify_session_error,
    probe_binary_version,
};
use crate::jsonrpc::{
    ChildJsonRpcClient, ChildJsonRpcSpawn, ChildStdinHandle, TurnTimeouts, is_runtime_timeout_error,
};
use crate::supervisor::DEFAULT_SHUTDOWN_GRACE;

use self::callbacks::{AcpCallbackContext, handle_acp_client_callback};
use self::catalog::{parse_acp_session_models, parse_init_capabilities, resolve_default_mode};
use self::config::{
    AppliedAcpSessionConfig, apply_acp_session_config, parse_acp_config_snapshot,
    record_initial_session_snapshot,
};
use self::events::{
    build_acp_prompt_params, extract_acp_session_id, handle_acp_session_update,
    parse_prompt_stop_state, to_acp_mcp_server,
};

const ACP_RPC_TIMEOUT: Duration = Duration::from_secs(20);
const ACP_LOST_SESSION_NEEDLES: &[&str] =
    &["session not found", "unknown session", "invalid session"];

#[derive(Debug)]
struct ActiveAcpState {
    client: ChildJsonRpcClient,
    capabilities: RuntimeCapabilities,
    model_config_id: Option<String>,
    reasoning_config_id: Option<String>,
    mode_config_id: Option<String>,
    uses_legacy_set_model: bool,
    uses_legacy_set_mode: bool,
    applied_configs: HashMap<String, AppliedAcpSessionConfig>,
}

/// Generic ACP v1 client adapter (used for `agy acp --process-per-session`
/// and future ACP runtimes like `opencode acp`).
#[derive(Debug)]
pub(crate) struct AntigravityAcpAdapter {
    runtime_id: RuntimeId,
    config: AgentConfig,
    limits: PayloadLimits,
    tracer: WireTracer,
    turn_timeouts: TurnTimeouts,
    blocked_env_vars: Vec<String>,
    state: Arc<Mutex<Option<ActiveAcpState>>>,
    cancel_stdin: Arc<Mutex<Option<ChildStdinHandle>>>,
}

impl AntigravityAcpAdapter {
    /// Creates a new ACP client adapter bound to `config`.
    #[must_use]
    pub fn new(
        runtime_id: RuntimeId,
        config: AgentConfig,
        limits: PayloadLimits,
        tracer: WireTracer,
    ) -> Self {
        Self {
            runtime_id,
            config,
            limits,
            tracer,
            turn_timeouts: TurnTimeouts::new(DEFAULT_TURN_IDLE_TIMEOUT, DEFAULT_TURN_MAX_TIMEOUT),
            blocked_env_vars: Vec::new(),
            state: Arc::new(Mutex::new(None)),
            cancel_stdin: Arc::new(Mutex::new(None)),
        }
    }

    /// Overrides the per-turn activity-aware timeout budget.
    #[must_use]
    pub const fn with_turn_timeouts(mut self, timeouts: TurnTimeouts) -> Self {
        self.turn_timeouts = timeouts;
        self
    }

    /// Configures environment variable names stripped from the child process environment.
    #[must_use]
    pub fn with_blocked_env_vars(mut self, vars: Vec<String>) -> Self {
        self.blocked_env_vars = vars;
        self
    }

    async fn recycle_state(&self, guard: &mut Option<ActiveAcpState>) {
        *self.cancel_stdin.lock().await = None;
        if let Some(mut stale) = guard.take() {
            let _ = stale.client.shutdown(DEFAULT_SHUTDOWN_GRACE).await;
        }
    }

    async fn spawn_and_initialize(&self) -> Result<ActiveAcpState, CoreError> {
        let mut client = ChildJsonRpcClient::spawn_with_env(ChildJsonRpcSpawn {
            channel: "acp-child",
            program: &self.config.command,
            args: &self.config.args,
            extra_env: &[],
            blocked_env_vars: &self.blocked_env_vars,
            limits: self.limits,
            tracer: self.tracer.clone(),
        })
        .await?;

        let client_caps = ClientCapabilities::new()
            .fs(FileSystemCapabilities::new()
                .read_text_file(true)
                .write_text_file(true))
            .terminal(true);
        let init_req = InitializeRequest::new(ProtocolVersion::V1)
            .client_info(Implementation::new("kat0-nexus", env!("CARGO_PKG_VERSION")))
            .client_capabilities(client_caps);
        let init_params = serde_json::to_value(&init_req).map_err(|err| {
            CoreError::Runtime(format!("failed to serialize ACP initialize request: {err}"))
        })?;

        let raw_resp = client
            .send_request("initialize", init_params, ACP_RPC_TIMEOUT, |_, _| {})
            .await?;

        let capabilities = parse_init_capabilities(&raw_resp);
        Ok(ActiveAcpState {
            client,
            capabilities,
            model_config_id: None,
            reasoning_config_id: None,
            mode_config_id: None,
            uses_legacy_set_model: false,
            uses_legacy_set_mode: false,
            applied_configs: HashMap::new(),
        })
    }

    async fn ensure_state<'a>(
        &'a self,
        guard: &'a mut Option<ActiveAcpState>,
    ) -> Result<&'a mut ActiveAcpState, CoreError> {
        if guard.is_none() {
            let initialized = self.spawn_and_initialize().await?;
            let cancel_handle = initialized.client.stdin_handle();
            *self.cancel_stdin.lock().await = Some(cancel_handle);
            *guard = Some(initialized);
        }
        guard
            .as_mut()
            .ok_or_else(|| CoreError::Runtime("ACP child failed to initialize".to_owned()))
    }
}

impl RuntimeAdapter for AntigravityAcpAdapter {
    fn runtime_id(&self) -> &RuntimeId {
        &self.runtime_id
    }

    fn binary_version(&self) -> BoxFuture<'_, Result<String, CoreError>> {
        Box::pin(async move {
            probe_binary_version(&self.runtime_id, &self.config, &self.blocked_env_vars).await
        })
    }

    fn discover_models(&self) -> BoxFuture<'_, Result<RuntimeCatalog, CoreError>> {
        Box::pin(async move {
            let version = self.binary_version().await?;
            let mut active = self.spawn_and_initialize().await?;

            let probe_cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/tmp"));
            let new_req = NewSessionRequest::new(probe_cwd);
            let params = serde_json::to_value(&new_req).map_err(|err| {
                CoreError::Runtime(format!(
                    "failed to serialize ACP session/new request: {err}"
                ))
            })?;

            let raw_session = active
                .client
                .send_request("session/new", params, ACP_RPC_TIMEOUT, |_, _| {})
                .await;

            // Always tear down the ephemeral discovery subprocess cleanly.
            let _ = active.client.shutdown(DEFAULT_SHUTDOWN_GRACE).await;
            let raw_session = raw_session?;

            let (models, reasoning_config_id) =
                parse_acp_session_models(&self.runtime_id, &raw_session);
            let snapshot = parse_acp_config_snapshot(&raw_session);
            let default_mode = resolve_default_mode(&snapshot.modes, snapshot.current_mode);
            let mut caps = active.capabilities;
            caps.reasoning_options = reasoning_config_id.is_some()
                || models.iter().any(|m| !m.reasoning_options.is_empty());

            Ok(RuntimeCatalog {
                runtime_id: self.runtime_id.clone(),
                binary_version: version,
                capabilities: caps,
                models,
                modes: snapshot.modes,
                default_mode,
                discovered_at_ms: now_epoch_ms(),
            })
        })
    }

    fn start_session(
        &self,
        _logical_session_id: &SessionId,
        cwd: &CanonicalWorkspaceRoot,
        model_id: &str,
        reasoning_effort: Option<&str>,
        mcp_servers: &[McpServerInjection],
        sandbox: &NativeSandboxPolicy,
    ) -> BoxFuture<'_, Result<NativeSessionHandle, CoreError>> {
        let cwd_path = PathBuf::from(cwd.as_str());
        let model_id = model_id.to_owned();
        let reasoning_effort = reasoning_effort.map(str::to_owned);
        let injected_mcp: Vec<McpServer> = mcp_servers.iter().map(to_acp_mcp_server).collect();
        let sandbox_profile = sandbox.profile.clone();

        Box::pin(async move {
            let mut guard = self.state.lock().await;
            let active = self.ensure_state(&mut guard).await?;

            let mut new_req = NewSessionRequest::new(cwd_path);
            if !injected_mcp.is_empty() {
                new_req = new_req.mcp_servers(injected_mcp);
            }
            let mut params = serde_json::to_value(&new_req).map_err(|err| {
                CoreError::Runtime(format!("failed to serialize ACP session/new: {err}"))
            })?;
            if let Some(obj) = params.as_object_mut() {
                obj.insert(
                    "_meta".to_owned(),
                    json!({ "sandboxProfile": sandbox_profile }),
                );
            }
            let raw = active
                .client
                .send_request("session/new", params, ACP_RPC_TIMEOUT, |_, _| {})
                .await?;

            let session_id = extract_acp_session_id(&raw)?;
            record_initial_session_snapshot(active, &session_id, &raw);

            if !model_id.is_empty() || reasoning_effort.is_some() {
                apply_acp_session_config(
                    active,
                    &session_id,
                    &model_id,
                    reasoning_effort.as_deref(),
                    None,
                )
                .await?;
            }

            Ok(NativeSessionHandle {
                runtime_id: self.runtime_id.clone(),
                native_session_id: session_id,
            })
        })
    }

    fn configure_session(
        &self,
        native_session: &NativeSessionHandle,
        config: SessionConfigRequest<'_>,
    ) -> BoxFuture<'_, Result<ConfirmedSessionConfig, CoreError>> {
        let native_session_id = native_session.native_session_id.clone();
        let model_id = config.model_id.to_owned();
        let reasoning_effort = config.reasoning_effort.map(str::to_owned);
        let mode_id = config.mode_id.map(str::to_owned);
        Box::pin(async move {
            let mut guard = self.state.lock().await;
            let active = self.ensure_state(&mut guard).await?;
            apply_acp_session_config(
                active,
                &native_session_id,
                &model_id,
                reasoning_effort.as_deref(),
                mode_id.as_deref(),
            )
            .await
        })
    }

    fn run_turn(
        &self,
        input: PromptInput,
        mut sink: TurnEventSink,
    ) -> BoxFuture<'_, Result<TurnOutcome, CoreError>> {
        Box::pin(async move {
            let mut guard = self.state.lock().await;
            let active = self.ensure_state(&mut guard).await?;

            let confirmed_config = if !input.model_id.is_empty()
                || input.reasoning_effort.is_some()
                || input.mode_id.is_some()
            {
                Some(
                    apply_acp_session_config(
                        active,
                        &input.native_session.native_session_id,
                        &input.model_id,
                        input.reasoning_effort.as_deref(),
                        input.mode_id.as_deref(),
                    )
                    .await?,
                )
            } else {
                None
            };

            let params = build_acp_prompt_params(&input)?;
            let session_id = input.session_id.clone();
            let workspace_root = input.workspace_root.clone();
            let runtime_id = self.runtime_id.clone();
            let mediator = input.host_mediator.clone();
            let terminals: Arc<Mutex<HashMap<String, MediatedCommandOutput>>> =
                Arc::new(Mutex::new(HashMap::new()));
            let next_term_seq = Arc::new(AtomicU64::new(1));

            let mut accumulated = String::new();
            let raw_resp_res = active
                .client
                .send_request_with_handler(
                    "session/prompt",
                    params,
                    self.turn_timeouts,
                    |method, notif| {
                        if method == "session/update" {
                            handle_acp_session_update(notif, &mut accumulated, sink.as_mut());
                        }
                    },
                    move |req_method, req_params| {
                        handle_acp_client_callback(
                            AcpCallbackContext {
                                session_id: session_id.clone(),
                                workspace_root: workspace_root.clone(),
                                runtime_id: runtime_id.clone(),
                                mediator: mediator.clone(),
                                terminals: Arc::clone(&terminals),
                                next_term_seq: Arc::clone(&next_term_seq),
                            },
                            req_method,
                            req_params,
                        )
                    },
                )
                .await;

            let raw_resp = match raw_resp_res {
                Ok(resp) => resp,
                Err(err) => {
                    if is_runtime_timeout_error(&err) {
                        self.recycle_state(&mut guard).await;
                    }
                    return Err(classify_acp_session_error(err));
                }
            };

            let state = parse_prompt_stop_state(&raw_resp);
            let confirmed_model_id = confirmed_config
                .map(|cfg| cfg.model_id)
                .or_else(|| {
                    active
                        .applied_configs
                        .get(&input.native_session.native_session_id)
                        .map(|cfg| cfg.model_id.clone())
                })
                .or_else(|| (!input.model_id.is_empty()).then_some(input.model_id));

            Ok(TurnOutcome {
                state,
                final_text: accumulated,
                real_input_tokens: None,
                real_output_tokens: None,
                confirmed_model_id,
            })
        })
    }

    fn cancel_turn(
        &self,
        native_session: &NativeSessionHandle,
    ) -> BoxFuture<'_, Result<(), CoreError>> {
        let session_id = native_session.native_session_id.clone();
        Box::pin(async move {
            let writer = self.cancel_stdin.lock().await.clone();
            if let Some(stdin) = writer {
                let notif = CancelNotification::new(session_id);
                if let Ok(params) = serde_json::to_value(&notif)
                    && let Err(err) = stdin.send_notification("session/cancel", params).await
                {
                    tracing::warn!("failed sending ACP session/cancel notification: {err}");
                    return Err(err);
                }
            }
            Ok(())
        })
    }

    fn shutdown(&self) -> BoxFuture<'_, Result<(), CoreError>> {
        Box::pin(async move {
            let mut guard = self.state.lock().await;
            self.recycle_state(&mut guard).await;
            Ok(())
        })
    }
}

pub(super) fn classify_acp_session_error(err: CoreError) -> CoreError {
    classify_session_error("antigravity", err, ACP_LOST_SESSION_NEEDLES)
}
