// SPDX-License-Identifier: AGPL-3.0-only

//! OpenAI Codex CLI App Server adapter (`codex app-server` over STDIO JSON-RPC).
//!
//! Invokes the official `codex` binary directly without shell interpolation,
//! preserving official OpenAI authentication and never reading OAuth tokens or
//! modifying `~/.codex/config.toml`.

mod approvals;
mod catalog;
mod events;
mod launch;

use std::sync::Arc;
use std::time::Duration;

use kat0_nexus_core::config::{AgentConfig, PayloadLimits};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::mcp::McpServerInjection;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, NativeSandboxPolicy};
use kat0_nexus_core::redaction::WireTracer;
use kat0_nexus_core::runtime::{
    BoxFuture, ConfirmedSessionConfig, NativeSessionHandle, PromptInput, RuntimeAdapter,
    RuntimeCapabilities, RuntimeCatalog, SessionConfigRequest, TurnEvent, TurnEventSink,
    TurnOutcome,
};
use kat0_nexus_core::session::{RuntimeId, SessionId, TurnState};
use kat0_nexus_core::time::now_epoch_ms;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::adapters::common::{
    DEFAULT_TURN_IDLE_TIMEOUT, DEFAULT_TURN_MAX_TIMEOUT, classify_session_error,
    extract_string_field, probe_binary_version,
};
use crate::jsonrpc::{
    ChildJsonRpcClient, ChildJsonRpcSpawn, ChildStdinHandle, TurnTimeouts, is_runtime_timeout_error,
};
use crate::supervisor::DEFAULT_SHUTDOWN_GRACE;

use self::approvals::handle_codex_server_request;
use self::catalog::{parse_codex_collaboration_modes, parse_codex_models};
use self::events::{extract_codex_model, extract_usage, handle_codex_notification};
use self::launch::{
    build_codex_ephemeral_args, build_codex_prompt_items, build_codex_turn_start_params,
    codex_launch_fingerprint, effective_codex_sandbox_mode, map_codex_approval_policy,
};

const CODEX_RPC_TIMEOUT: Duration = Duration::from_secs(15);
const CODEX_MODES_TIMEOUT: Duration = Duration::from_secs(5);
const CODEX_LOST_SESSION_NEEDLES: &[&str] =
    &["thread not found", "unknown thread", "session not found"];

/// Adapter for `codex app-server` implementing [`RuntimeAdapter`].
#[derive(Debug)]
pub(crate) struct CodexAppServerAdapter {
    runtime_id: RuntimeId,
    config: AgentConfig,
    limits: PayloadLimits,
    tracer: WireTracer,
    turn_timeouts: TurnTimeouts,
    blocked_env_vars: Vec<String>,
    client: Arc<Mutex<Option<ChildJsonRpcClient>>>,
    injected_mcp_key: Arc<Mutex<Option<String>>>,
    cancel_stdin: Arc<Mutex<Option<ChildStdinHandle>>>,
    active_turn_id: Arc<Mutex<Option<String>>>,
}

impl CodexAppServerAdapter {
    /// Creates a new Codex App Server adapter bound to `config`.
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
            client: Arc::new(Mutex::new(None)),
            injected_mcp_key: Arc::new(Mutex::new(None)),
            cancel_stdin: Arc::new(Mutex::new(None)),
            active_turn_id: Arc::new(Mutex::new(None)),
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

    async fn recycle_client(&self, guard: &mut Option<ChildJsonRpcClient>) {
        {
            let mut writer_slot = self.cancel_stdin.lock().await;
            *writer_slot = None;
        }
        if let Some(mut stale) = guard.take() {
            let _ = stale.shutdown(DEFAULT_SHUTDOWN_GRACE).await;
        }
    }

    async fn spawn_and_handshake(
        &self,
        mcp_servers: &[McpServerInjection],
        sandbox: Option<&NativeSandboxPolicy>,
    ) -> Result<ChildJsonRpcClient, CoreError> {
        let (mut args, extra_env) = build_codex_ephemeral_args(mcp_servers, sandbox);
        args.extend(self.config.args.iter().cloned());

        let mut spawned = ChildJsonRpcClient::spawn_with_env(ChildJsonRpcSpawn {
            channel: "codex",
            program: &self.config.command,
            args: &args,
            extra_env: &extra_env,
            blocked_env_vars: &self.blocked_env_vars,
            limits: self.limits,
            tracer: self.tracer.clone(),
        })
        .await?;

        let init_params = json!({
            "clientInfo": {
                "name": "kat0-nexus",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "capabilities": {
                "experimentalApi": true,
            },
        });
        if let Err(err) = spawned
            .send_request("initialize", init_params, CODEX_RPC_TIMEOUT, |_, _| {})
            .await
        {
            let msg = err.to_string().to_ascii_lowercase();
            if msg.contains("-32602") || msg.contains("invalid params") {
                let legacy_init = json!({
                    "clientInfo": {
                        "name": "kat0-nexus",
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                });
                let _ = spawned
                    .send_request("initialize", legacy_init, CODEX_RPC_TIMEOUT, |_, _| {})
                    .await?;
            } else {
                return Err(err);
            }
        }
        let _ = spawned.send_notification("initialized", json!({})).await;
        Ok(spawned)
    }

    async fn ensure_initialized<'a>(
        &'a self,
        guard: &'a mut Option<ChildJsonRpcClient>,
        mcp_servers: &[McpServerInjection],
        sandbox: Option<&NativeSandboxPolicy>,
    ) -> Result<&'a mut ChildJsonRpcClient, CoreError> {
        let desired_key = codex_launch_fingerprint(mcp_servers, sandbox);
        let should_respawn = if guard.is_some() {
            let current_key = self.injected_mcp_key.lock().await;
            (!mcp_servers.is_empty() || sandbox.is_some())
                && current_key.as_deref() != Some(desired_key.as_str())
        } else {
            false
        };

        if should_respawn && let Some(mut old) = guard.take() {
            let _ = old.shutdown(DEFAULT_SHUTDOWN_GRACE).await;
        }

        if guard.is_none() {
            let spawned = self.spawn_and_handshake(mcp_servers, sandbox).await?;
            let cancel_handle = spawned.stdin_handle();
            *self.cancel_stdin.lock().await = Some(cancel_handle);
            *self.injected_mcp_key.lock().await = Some(desired_key);
            *guard = Some(spawned);
        }
        guard
            .as_mut()
            .ok_or_else(|| CoreError::Runtime("codex client failed to initialize".to_owned()))
    }
}

impl RuntimeAdapter for CodexAppServerAdapter {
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
            let mut guard = self.client.lock().await;
            let client = self.ensure_initialized(&mut guard, &[], None).await?;
            let result = client
                .send_request("model/list", json!({}), CODEX_RPC_TIMEOUT, |_, _| {})
                .await?;

            let models = parse_codex_models(&self.runtime_id, &result);
            let has_reasoning = models.iter().any(|m| !m.reasoning_options.is_empty());

            let (modes, default_mode) = match client
                .send_request(
                    "collaborationMode/list",
                    json!({}),
                    CODEX_MODES_TIMEOUT,
                    |_, _| {},
                )
                .await
            {
                Ok(raw_modes) => parse_codex_collaboration_modes(&raw_modes),
                Err(err) => {
                    tracing::debug!(
                        "codex collaborationMode/list unavailable (degrading to no modes): {err}"
                    );
                    if is_runtime_timeout_error(&err) {
                        self.recycle_client(&mut guard).await;
                    }
                    (Vec::new(), None)
                }
            };

            Ok(RuntimeCatalog {
                runtime_id: self.runtime_id.clone(),
                binary_version: version,
                capabilities: RuntimeCapabilities {
                    load_session: true,
                    resume_session: true,
                    reasoning_options: has_reasoning,
                    mcp_injection: true,
                },
                models,
                modes,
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
        let cwd_str = cwd.as_str().to_owned();
        let model = model_id.to_owned();
        let effort = reasoning_effort.map(str::to_owned);
        let injected = mcp_servers.to_vec();
        let sandbox = sandbox.clone();
        Box::pin(async move {
            let mut guard = self.client.lock().await;
            let client = self
                .ensure_initialized(&mut guard, &injected, Some(&sandbox))
                .await?;

            let mut params = json!({
                "cwd": cwd_str,
                "model": model,
                "sandbox": effective_codex_sandbox_mode(&sandbox),
                "approvalPolicy": map_codex_approval_policy(&sandbox),
            });
            if let Some(eff) = effort
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("reasoningEffort".to_owned(), Value::String(eff));
            }

            let result = client
                .send_request("thread/start", params, CODEX_RPC_TIMEOUT, |_, _| {})
                .await?;

            let native_id = extract_string_field(&result, &["threadId", "id"])
                .or_else(|| {
                    result
                        .get("thread")
                        .and_then(|t| extract_string_field(t, &["id", "threadId"]))
                })
                .ok_or_else(|| {
                    CoreError::Runtime("codex thread/start response missing thread id".to_owned())
                })?;

            Ok(NativeSessionHandle {
                runtime_id: self.runtime_id.clone(),
                native_session_id: native_id,
            })
        })
    }

    fn configure_session(
        &self,
        _native_session: &NativeSessionHandle,
        config: SessionConfigRequest<'_>,
    ) -> BoxFuture<'_, Result<ConfirmedSessionConfig, CoreError>> {
        // Codex app-server applies `model`, `effort`, and `collaborationMode` per
        // `turn/start` request, so updating configuration on an open thread needs no RPC.
        let model_id = config.model_id.to_owned();
        let reasoning_effort = config.reasoning_effort.map(str::to_owned);
        let confirmed_mode_id = config.mode_id.map(str::to_owned);
        Box::pin(async move {
            Ok(ConfirmedSessionConfig {
                model_id,
                reasoning_effort,
                confirmed_mode_id,
                verified_by_runtime: false,
            })
        })
    }

    fn run_turn(
        &self,
        input: PromptInput,
        mut sink: TurnEventSink,
    ) -> BoxFuture<'_, Result<TurnOutcome, CoreError>> {
        Box::pin(async move {
            let mut guard = self.client.lock().await;
            let client = self.ensure_initialized(&mut guard, &[], None).await?;

            let params = build_codex_turn_start_params(
                &input.native_session.native_session_id,
                &input.model_id,
                input.reasoning_effort.as_deref(),
                input.mode_id.as_deref(),
                build_codex_prompt_items(&input),
            );

            let session_id = input.session_id.clone();
            let workspace_root = input.workspace_root.clone();
            let runtime_id = self.runtime_id.clone();
            let mediator = input.host_mediator.clone();

            let mut accumulated = String::new();
            let mut streamed_completion: Option<(TurnState, Option<u64>, Option<u64>)> = None;

            let start_res = client
                .send_request_with_handler(
                    "turn/start",
                    params,
                    TurnTimeouts::fixed(CODEX_RPC_TIMEOUT),
                    |method, notif| {
                        handle_codex_notification(
                            method,
                            notif,
                            &mut accumulated,
                            &mut streamed_completion,
                            sink.as_mut(),
                        );
                    },
                    {
                        let session_id = session_id.clone();
                        let workspace_root = workspace_root.clone();
                        let runtime_id = runtime_id.clone();
                        let mediator = mediator.clone();
                        move |req_method, req_params| {
                            handle_codex_server_request(
                                session_id.clone(),
                                workspace_root.clone(),
                                runtime_id.clone(),
                                mediator.clone(),
                                req_method,
                                req_params,
                            )
                        }
                    },
                )
                .await;

            let start_result = match start_res {
                Ok(res) => res,
                Err(err) => {
                    if is_runtime_timeout_error(&err) {
                        self.recycle_client(&mut guard).await;
                    }
                    return Err(classify_codex_session_error(err));
                }
            };

            let turn_id = extract_string_field(&start_result, &["turnId", "id"]).or_else(|| {
                start_result
                    .get("turn")
                    .and_then(|t| extract_string_field(t, &["id", "turnId"]))
            });
            *self.active_turn_id.lock().await = turn_id;

            let confirmed_model_id = extract_codex_model(&start_result)
                .or_else(|| (!input.model_id.is_empty()).then_some(input.model_id.clone()));

            if let Some(direct_text) = extract_string_field(&start_result, &["text", "output"])
                && !direct_text.is_empty()
            {
                if accumulated.is_empty() {
                    sink(TurnEvent::TextDelta(direct_text.clone()));
                    accumulated.push_str(&direct_text);
                }
                let (real_in, real_out) = extract_usage(&start_result);
                *self.active_turn_id.lock().await = None;
                return Ok(TurnOutcome {
                    state: TurnState::Completed,
                    final_text: accumulated,
                    real_input_tokens: real_in,
                    real_output_tokens: real_out,
                    confirmed_model_id,
                });
            }

            let completion_res = match streamed_completion {
                Some(done) => Ok(done),
                None => {
                    client
                        .read_notifications_until_with_handler(
                            self.turn_timeouts,
                            |method, notif| {
                                let mut done = None;
                                handle_codex_notification(
                                    method,
                                    notif,
                                    &mut accumulated,
                                    &mut done,
                                    sink.as_mut(),
                                );
                                done
                            },
                            move |req_method, req_params| {
                                handle_codex_server_request(
                                    session_id.clone(),
                                    workspace_root.clone(),
                                    runtime_id.clone(),
                                    mediator.clone(),
                                    req_method,
                                    req_params,
                                )
                            },
                        )
                        .await
                }
            };

            *self.active_turn_id.lock().await = None;
            let (state, real_in, real_out) = match completion_res {
                Ok(done) => done,
                Err(err) => {
                    if is_runtime_timeout_error(&err) {
                        self.recycle_client(&mut guard).await;
                    }
                    return Err(classify_codex_session_error(err));
                }
            };

            Ok(TurnOutcome {
                state,
                final_text: accumulated,
                real_input_tokens: real_in,
                real_output_tokens: real_out,
                confirmed_model_id,
            })
        })
    }

    fn cancel_turn(
        &self,
        native_session: &NativeSessionHandle,
    ) -> BoxFuture<'_, Result<(), CoreError>> {
        let thread_id = native_session.native_session_id.clone();
        Box::pin(async move {
            let turn_id = self.active_turn_id.lock().await.clone();
            let writer = self.cancel_stdin.lock().await.clone();
            if let Some(stdin) = writer {
                let mut params = json!({ "threadId": thread_id });
                if let Some(tid) = turn_id
                    && let Some(obj) = params.as_object_mut()
                {
                    obj.insert("turnId".to_owned(), Value::String(tid));
                }
                if let Err(err) = stdin.send_notification("turn/cancel", params).await {
                    tracing::warn!("failed sending codex turn/cancel notification: {err}");
                    return Err(err);
                }
            }
            Ok(())
        })
    }

    fn shutdown(&self) -> BoxFuture<'_, Result<(), CoreError>> {
        Box::pin(async move {
            let mut guard = self.client.lock().await;
            self.recycle_client(&mut guard).await;
            Ok(())
        })
    }
}

fn classify_codex_session_error(err: CoreError) -> CoreError {
    classify_session_error("codex", err, CODEX_LOST_SESSION_NEEDLES)
}
