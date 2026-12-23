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
mod turn;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::time::Duration;

use kat0_nexus_core::config::{AgentConfig, McpAccessMode, PayloadLimits};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::mcp::{LOCAL_BROKER_SERVER_NAME, McpServerInjection};
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, NativeSandboxPolicy, SessionPermissionMode,
};
use kat0_nexus_core::redaction::WireTracer;
use kat0_nexus_core::runtime::{
    BoxFuture, ConfirmedSessionConfig, NativeSessionHandle, PromptInput, RuntimeAdapter,
    RuntimeCapabilities, RuntimeCatalog, SessionConfigRequest, TurnEvent, TurnEventSink,
    TurnOutcome,
};
use kat0_nexus_core::session::{RuntimeId, SessionId};
use kat0_nexus_core::time::now_epoch_ms;
use serde_json::{Value, json};

use super::sessions::{SessionSlot, SessionSlots};
use crate::adapters::common::{
    DEFAULT_TURN_IDLE_TIMEOUT, DEFAULT_TURN_MAX_TIMEOUT, classify_discovery_error,
    classify_session_error, extract_string_field, is_clean_rpc_rejection, probe_binary_version,
    restrict_session_retry,
};
use crate::jsonrpc::{ChildJsonRpcClient, ChildJsonRpcSpawn, ChildStdinHandle, TurnTimeouts};
use crate::supervisor::DEFAULT_SHUTDOWN_GRACE;

use self::approvals::handle_codex_server_request;
use self::catalog::{parse_codex_collaboration_modes, parse_codex_models};
use self::events::{extract_codex_model, handle_codex_notification};
use self::launch::{
    build_codex_ephemeral_args, build_codex_prompt_items, build_codex_turn_sandbox_policy,
    build_codex_turn_start_params, effective_codex_sandbox_mode, map_codex_approval_policy,
    resolve_codex_turn_service_tier,
};

use self::turn::{TurnCompletion, TurnNotifications};

const CODEX_RPC_TIMEOUT: Duration = Duration::from_secs(15);
const CODEX_MODES_TIMEOUT: Duration = Duration::from_secs(5);
const CODEX_LOST_SESSION_NEEDLES: &[&str] =
    &["thread not found", "unknown thread", "session not found"];

#[derive(Debug, Default)]
enum CodexTurn {
    #[default]
    Idle,
    Starting,
    PendingCancel,
    Running(String),
}

#[derive(Debug, Default)]
struct CodexControl {
    thread_id: String,
    sandbox: Option<NativeSandboxPolicy>,
    sandbox_downgraded_for_ask: bool,
    fast_tier_active: bool,
    broker_alias: Option<Arc<str>>,
    supports_interrupt: bool,
    stdin: Option<ChildStdinHandle>,
    turn: CodexTurn,
}

struct ResetTurn<'a>(&'a StdMutex<CodexControl>);

impl Drop for ResetTurn<'_> {
    fn drop(&mut self) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).turn = CodexTurn::Idle;
    }
}

type CodexSlot = SessionSlot<ChildJsonRpcClient, CodexControl>;

async fn close_slot(slot: &CodexSlot) {
    if let Some(mut client) = slot.take().await {
        client.shutdown(DEFAULT_SHUTDOWN_GRACE).await;
    }
}

async fn cancel_codex_turn(
    stdin: &ChildStdinHandle,
    thread_id: &str,
    turn_id: &str,
    supports_interrupt: bool,
) -> Result<(), CoreError> {
    let params = json!({ "threadId": thread_id, "turnId": turn_id });
    let send = async {
        if supports_interrupt {
            stdin
                .write_frame(&json!({
                    "jsonrpc": "2.0",
                    "id": format!("interrupt-{turn_id}"),
                    "method": "turn/interrupt",
                    "params": params,
                }))
                .await
        } else {
            stdin.send_notification("turn/cancel", params).await
        }
    };
    tokio::time::timeout(DEFAULT_SHUTDOWN_GRACE, send)
        .await
        .map_err(|_| {
            CoreError::RuntimeTimedOut("timed out writing Codex turn cancellation".to_owned())
        })?
}

/// Adapter for `codex app-server` implementing [`RuntimeAdapter`].
#[derive(Debug)]
pub(crate) struct CodexAppServerAdapter {
    runtime_id: RuntimeId,
    config: AgentConfig,
    limits: PayloadLimits,
    tracer: WireTracer,
    turn_timeouts: TurnTimeouts,
    blocked_env_vars: Vec<String>,
    mcp_access_mode: McpAccessMode,
    sessions: SessionSlots<ChildJsonRpcClient, CodexControl>,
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
            mcp_access_mode: McpAccessMode::LocalBroker,
            sessions: SessionSlots::default(),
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

    pub(crate) const fn with_mcp_access_mode(mut self, mode: McpAccessMode) -> Self {
        self.mcp_access_mode = mode;
        self
    }

    async fn discover_catalog(&self) -> Result<RuntimeCatalog, CoreError> {
        let version = self.binary_version().await?;
        let (mut client, _) = self.spawn_and_handshake(&[], None).await?;
        let result = client
            .send_request("model/list", json!({}), CODEX_RPC_TIMEOUT, |_, _| {})
            .await?;

        let mut models = parse_codex_models(&self.runtime_id, &result);
        // The per-turn field is verified against the 0.179.0 schema.
        if !supports_per_turn_service_tier(&version) {
            for model in &mut models {
                model.fast_mode = None;
            }
        }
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
                (Vec::new(), None)
            }
        };

        client.shutdown(DEFAULT_SHUTDOWN_GRACE).await;
        Ok(RuntimeCatalog {
            catalog_format: kat0_nexus_core::runtime::CURRENT_CATALOG_FORMAT,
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
    }

    async fn spawn_and_handshake(
        &self,
        mcp_servers: &[McpServerInjection],
        sandbox: Option<&NativeSandboxPolicy>,
    ) -> Result<(ChildJsonRpcClient, bool), CoreError> {
        let (mut args, extra_env) = build_codex_ephemeral_args(mcp_servers, sandbox);
        args.extend(self.config.args.iter().cloned());

        let mut spawned = ChildJsonRpcClient::spawn_with_env(ChildJsonRpcSpawn {
            channel: "codex",
            program: &self.config.command,
            args: &args,
            extra_env: &extra_env,
            blocked_env_vars: &self.blocked_env_vars,
            limits: self.limits,
            tracer: self.tracer.retaining_ephemeral_tokens(
                mcp_servers
                    .iter()
                    .filter_map(McpServerInjection::ephemeral_token),
            )?,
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
        let initialized = match spawned
            .send_request("initialize", init_params, CODEX_RPC_TIMEOUT, |_, _| {})
            .await
        {
            Ok(response) => response,
            Err(err) => {
                let msg = err.to_string().to_ascii_lowercase();
                if !msg.contains("-32602") && !msg.contains("invalid params") {
                    return Err(err);
                }
                let legacy_init = json!({
                    "clientInfo": {
                        "name": "kat0-nexus",
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                });
                spawned
                    .send_request("initialize", legacy_init, CODEX_RPC_TIMEOUT, |_, _| {})
                    .await?
            }
        };
        let _ = spawned.send_notification("initialized", json!({})).await;
        // The official initialize response has a userAgent. Legacy shims
        // using turn/cancel return serverInfo or an empty response instead.
        let supports_interrupt = initialized["userAgent"].is_string();
        Ok((spawned, supports_interrupt))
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
            self.discover_catalog()
                .await
                .map_err(|err| classify_discovery_error(&self.runtime_id, err))
        })
    }

    fn start_session(
        &self,
        logical_session_id: &SessionId,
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
        let broker_alias = (self.mcp_access_mode == McpAccessMode::LocalBroker)
            .then(|| {
                injected
                    .iter()
                    .find(|server| server.name() == LOCAL_BROKER_SERVER_NAME)
                    .map(|server| Arc::from(launch::sanitize_codex_key(server.name())))
            })
            .flatten();
        let sandbox = sandbox.clone();
        let logical_id = logical_session_id.clone();
        Box::pin(async move {
            let slot = self.sessions.open(logical_id.clone())?;
            let result = slot
                .run(async {
                    let mut guard = slot.state.lock().await;
                    if let Some(mut old) = guard.take() {
                        *slot.control.lock().unwrap_or_else(PoisonError::into_inner) =
                            CodexControl::default();
                        old.shutdown(DEFAULT_SHUTDOWN_GRACE).await;
                    }
                    let (mut client, supports_interrupt) =
                        self.spawn_and_handshake(&injected, Some(&sandbox)).await?;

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
                            CoreError::Runtime(
                                "codex thread/start response missing thread id".to_owned(),
                            )
                        })?;

                    *slot.control.lock().unwrap_or_else(PoisonError::into_inner) = CodexControl {
                        thread_id: native_id.clone(),
                        sandbox: Some(sandbox),
                        sandbox_downgraded_for_ask: false,
                        fast_tier_active: false,
                        broker_alias,
                        supports_interrupt,
                        stdin: Some(client.stdin_handle()),
                        turn: CodexTurn::Idle,
                    };
                    *guard = Some(client);
                    Ok(NativeSessionHandle {
                        runtime_id: self.runtime_id.clone(),
                        native_session_id: native_id,
                    })
                })
                .await;
            if result.is_err() {
                self.sessions.discard_empty(&logical_id, &slot);
            }
            result
        })
    }

    fn configure_session(
        &self,
        logical_session_id: &SessionId,
        native_session: &NativeSessionHandle,
        config: SessionConfigRequest<'_>,
    ) -> BoxFuture<'_, Result<ConfirmedSessionConfig, CoreError>> {
        // Codex app-server applies `model`, `effort`, and `collaborationMode` per
        // `turn/start` request, so updating configuration on an open thread needs no RPC.
        let model_id = config.model_id.to_owned();
        let reasoning_effort = config.reasoning_effort.map(str::to_owned);
        let confirmed_mode_id = config.mode_id.map(str::to_owned);
        let slot = self.sessions.get(logical_session_id);
        let thread_id = native_session.native_session_id.clone();
        let sandbox = config.sandbox.cloned();
        Box::pin(async move {
            let slot = slot?;
            let control = slot.control.lock().unwrap_or_else(PoisonError::into_inner);
            if control.stdin.is_none() || control.thread_id != thread_id {
                return Err(CoreError::NativeSessionLost(
                    "Codex thread has no local subprocess".to_owned(),
                ));
            }
            if sandbox
                .as_ref()
                .is_some_and(|sandbox| Some(sandbox) != control.sandbox.as_ref())
            {
                return Err(CoreError::NativeSessionLost(
                    "Codex workspace policy changed".to_owned(),
                ));
            }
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
            let slot = self.sessions.get(&input.session_id)?;
            slot.run(async {
                let mut guard = slot.state.lock().await;
                let client = guard.as_mut().ok_or_else(|| {
                    CoreError::NativeSessionLost("Codex subprocess is unavailable".to_owned())
                })?;
                let permission_mode = match &input.host_mediator {
                    Some(mediator) => {
                        mediator
                            .session_permission_mode(input.session_id.clone())
                            .await
                    }
                    None => SessionPermissionMode::Auto,
                };
                let (broker_alias, baseline_sandbox, previously_downgraded, previously_fast) = {
                    let mut control = slot.control.lock().unwrap_or_else(PoisonError::into_inner);
                    if control.thread_id != input.native_session.native_session_id {
                        return Err(CoreError::NativeSessionLost(
                            "Codex thread changed".to_owned(),
                        ));
                    }
                    control.turn = CodexTurn::Starting;
                    (
                        control.broker_alias.clone(),
                        control.sandbox.clone(),
                        control.sandbox_downgraded_for_ask,
                        control.fast_tier_active,
                    )
                };
                let _reset_turn = ResetTurn(&slot.control);

                let (turn_sandbox_policy, next_downgraded) = build_codex_turn_sandbox_policy(
                    baseline_sandbox.as_ref(),
                    &input.workspace_root,
                    permission_mode,
                    previously_downgraded,
                );
                let (effective_service_tier, next_fast_tier_active) =
                    resolve_codex_turn_service_tier(
                        input.service_tier_for_turn.as_deref(),
                        previously_fast,
                    );
                let params = build_codex_turn_start_params(
                    &input.native_session.native_session_id,
                    &input.model_id,
                    input.reasoning_effort.as_deref(),
                    input.mode_id.as_deref(),
                    build_codex_prompt_items(&input),
                    turn_sandbox_policy,
                    effective_service_tier,
                );

                let session_id = input.session_id.clone();
                let workspace_root = input.workspace_root.clone();
                let runtime_id = self.runtime_id.clone();
                let mediator = input.host_mediator.clone();

                let mut accumulated = String::new();
                let mut notifications = TurnNotifications::new(
                    &input.native_session.native_session_id,
                    self.runtime_id.as_str(),
                    &self.tracer,
                );

                let callback_started = AtomicBool::new(false);
                let callback_started_ref = &callback_started;
                let pause_observer = mediator
                    .as_ref()
                    .and_then(|mediator| mediator.human_wait_observer(&session_id));
                let start_res = client
                    .send_request_with_pause_handler(
                        "turn/start",
                        params,
                        TurnTimeouts::fixed(CODEX_RPC_TIMEOUT),
                        pause_observer.clone(),
                        |method, notif| {
                            if !notifications.observe(method, notif) {
                                handle_codex_notification(
                                    method,
                                    notif,
                                    &mut accumulated,
                                    sink.as_mut(),
                                );
                            }
                        },
                        {
                            let session_id = session_id.clone();
                            let workspace_root = workspace_root.clone();
                            let runtime_id = runtime_id.clone();
                            let mediator = mediator.clone();
                            let broker_alias = broker_alias.clone();
                            move |req_method, req_params| {
                                callback_started_ref.store(true, Ordering::Relaxed);
                                handle_codex_server_request(
                                    session_id.clone(),
                                    workspace_root.clone(),
                                    runtime_id.clone(),
                                    mediator.clone(),
                                    broker_alias.clone(),
                                    req_method,
                                    req_params,
                                )
                            }
                        },
                    )
                    .await;

                let start_result = match start_res {
                    Ok(res) => {
                        let mut control =
                            slot.control.lock().unwrap_or_else(PoisonError::into_inner);
                        control.sandbox_downgraded_for_ask = next_downgraded;
                        control.fast_tier_active = next_fast_tier_active;
                        res
                    }
                    Err(err) => {
                        if matches!(err, CoreError::RuntimeTimedOut(_)) {
                            slot.control
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .stdin = None;
                            if let Some(mut client) = guard.take() {
                                client.shutdown(DEFAULT_SHUTDOWN_GRACE).await;
                            }
                        }
                        let may_retry = !callback_started.load(Ordering::Relaxed)
                            && is_clean_rpc_rejection(&err, "codex", "turn/start");
                        return Err(restrict_session_retry(
                            classify_codex_session_error(err),
                            may_retry,
                        ));
                    }
                };

                let turn_id =
                    extract_string_field(&start_result, &["turnId", "id"]).or_else(|| {
                        start_result
                            .get("turn")
                            .and_then(|t| extract_string_field(t, &["id", "turnId"]))
                    });
                if let Some(turn_id) = turn_id.as_deref() {
                    let pending_writer = {
                        let mut control =
                            slot.control.lock().unwrap_or_else(PoisonError::into_inner);
                        let pending = matches!(control.turn, CodexTurn::PendingCancel);
                        control.turn = if pending {
                            CodexTurn::PendingCancel
                        } else {
                            CodexTurn::Running(turn_id.to_owned())
                        };
                        if pending {
                            control
                                .stdin
                                .clone()
                                .map(|stdin| (stdin, control.supports_interrupt))
                        } else {
                            None
                        }
                    };
                    if let Some((stdin, supports_interrupt)) = pending_writer {
                        cancel_codex_turn(
                            &stdin,
                            &input.native_session.native_session_id,
                            turn_id,
                            supports_interrupt,
                        )
                        .await?;
                    }
                }

                notifications.confirm_turn(turn_id);

                let confirmed_model_id = extract_codex_model(&start_result)
                    .or_else(|| (!input.model_id.is_empty()).then_some(input.model_id.clone()));

                let direct_completion = extract_string_field(&start_result, &["text", "output"])
                    .filter(|text| !text.is_empty())
                    .map(|text| {
                        if accumulated.is_empty() {
                            accumulated.push_str(&text);
                            sink(TurnEvent::TextDelta(text));
                        }
                        TurnCompletion::direct_response(&start_result)
                    });
                let completion_res =
                    if let Some(done) = notifications.take_completion().or(direct_completion) {
                        Ok(done)
                    } else {
                        client
                            .read_notifications_until_with_pause_handler(
                                self.turn_timeouts,
                                pause_observer,
                                |method, notif| {
                                    if !notifications.observe(method, notif) {
                                        handle_codex_notification(
                                            method,
                                            notif,
                                            &mut accumulated,
                                            sink.as_mut(),
                                        );
                                    }
                                    notifications.take_completion()
                                },
                                move |req_method, req_params| {
                                    handle_codex_server_request(
                                        session_id.clone(),
                                        workspace_root.clone(),
                                        runtime_id.clone(),
                                        mediator.clone(),
                                        broker_alias.clone(),
                                        req_method,
                                        req_params,
                                    )
                                },
                            )
                            .await
                    };

                let completion = match completion_res {
                    Ok(done) => done,
                    Err(err) => {
                        if matches!(err, CoreError::RuntimeTimedOut(_)) {
                            slot.control
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .stdin = None;
                            if let Some(mut client) = guard.take() {
                                client.shutdown(DEFAULT_SHUTDOWN_GRACE).await;
                            }
                        }
                        return Err(notifications.take_error().unwrap_or_else(|| {
                            restrict_session_retry(classify_codex_session_error(err), false)
                        }));
                    }
                };

                Ok(notifications.finish(completion, accumulated, confirmed_model_id))
            })
            .await
        })
    }

    fn cancel_turn(
        &self,
        logical_session_id: &SessionId,
        native_session: &NativeSessionHandle,
    ) -> BoxFuture<'_, Result<(), CoreError>> {
        let slot = self.sessions.get(logical_session_id);
        let thread_id = native_session.native_session_id.clone();
        Box::pin(async move {
            let Ok(slot) = slot else {
                return Ok(());
            };
            let request = {
                let mut control = slot.control.lock().unwrap_or_else(PoisonError::into_inner);
                if control.thread_id != thread_id {
                    return Ok(());
                }
                match std::mem::replace(&mut control.turn, CodexTurn::PendingCancel) {
                    CodexTurn::Running(turn_id) => control
                        .stdin
                        .clone()
                        .map(|stdin| (stdin, turn_id, control.supports_interrupt)),
                    CodexTurn::Idle => {
                        control.turn = CodexTurn::Idle;
                        None
                    }
                    CodexTurn::Starting | CodexTurn::PendingCancel => None,
                }
            };
            if let Some((stdin, turn_id, supports_interrupt)) = request {
                cancel_codex_turn(&stdin, &thread_id, &turn_id, supports_interrupt).await?;
            }
            Ok(())
        })
    }

    fn close_session(&self, session_id: &SessionId) -> BoxFuture<'_, ()> {
        let slot = self.sessions.remove(session_id);
        Box::pin(async move {
            if let Some(slot) = slot {
                close_slot(&slot).await;
            }
        })
    }

    fn shutdown(&self) -> BoxFuture<'_, Result<(), CoreError>> {
        Box::pin(async move {
            let mut tasks = tokio::task::JoinSet::new();
            for slot in self.sessions.shutdown() {
                tasks.spawn(async move {
                    close_slot(&slot).await;
                });
            }
            while let Some(result) = tasks.join_next().await {
                if let Err(err) = result {
                    tracing::warn!("failed to join Codex shutdown: {err}");
                }
            }
            Ok(())
        })
    }
}

fn classify_codex_session_error(err: CoreError) -> CoreError {
    classify_session_error("codex", err, CODEX_LOST_SESSION_NEEDLES)
}

fn supports_per_turn_service_tier(version: &str) -> bool {
    version.split_whitespace().any(|token| {
        let trimmed = token.trim_start_matches('v');
        let Some((major, rest)) = trimmed.split_once('.') else {
            return false;
        };
        let Some(minor_raw) = rest.split(['.', '-', '+']).next() else {
            return false;
        };
        matches!(
            (major.parse::<u64>(), minor_raw.parse::<u64>()),
            (Ok(maj), Ok(min)) if (maj, min) >= (0, 179)
        )
    })
}

#[cfg(test)]
mod tests {
    use super::supports_per_turn_service_tier;

    #[test]
    fn codex_per_turn_tier_version_gate_handles_real_and_prerelease_strings() {
        for accepted in [
            "codex-cli 0.179.0",
            "codex-cli 0.179.0-alpha.1",
            "codex-cli v0.180.2 (build 12)",
            "1.0.0",
        ] {
            assert!(
                supports_per_turn_service_tier(accepted),
                "should accept '{accepted}'"
            );
        }
        for rejected in [
            "codex-cli 0.178.9",
            "codex-cli 0.175.0",
            "codex-cli unknown",
            "",
        ] {
            assert!(
                !supports_per_turn_service_tier(rejected),
                "should reject '{rejected}'"
            );
        }
    }
}
