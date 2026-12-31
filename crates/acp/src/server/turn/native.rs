// SPDX-License-Identifier: AGPL-3.0-only

//! Native runtime session lifecycle, conservative single reconstruction,
//! active-model banner emission, and turn execution.

use std::sync::{Arc, Mutex, PoisonError};

use agent_client_protocol::v1::schema::{
    ContentBlock, ContentChunk, SessionId as AcpSessionId, SessionNotification, SessionUpdate,
    TextContent,
};
use kat0_nexus_core::capabilities::{NegotiatedClientCapabilities, TraceParent};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::{
    ERR_INTERNAL, ERR_INVALID_PARAMS, JsonRpcError, build_notification,
};
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, NativeSandboxPolicy};
use kat0_nexus_core::redaction::SecretRedactor;
use kat0_nexus_core::runtime::{
    BoxFuture, ModelDescriptor, NativeSessionHandle, PromptImage, PromptInput, PromptResource,
    RuntimeAdapter, RuntimeHostMediator, SessionConfigRequest, ToolCallEventStatus, TurnOutcome,
};
use kat0_nexus_core::session::{
    EventId, HandoffPackage, RuntimeId, RuntimeSessionStatus, SessionId, TurnId, TurnState,
    WorkspaceSnapshot,
};
use kat0_nexus_core::time::now_epoch_ms;
use serde_json::Value;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::notices::emit_runtime_turn_error_notice;
use crate::errors::{core_to_rpc, core_to_rpc_with_config};
use crate::terminal_stream::{MEDIATED_TERMINAL_CONTEXT, MediatedTerminalContext};
use crate::updates::emit_notice_if_supported;

use super::super::response_label::{PendingLabel, format_response_label};
use super::super::state::{ActiveTurn, AnnouncedSessionState, ServerState};
use super::delivery::{DeliveryFailure, TurnDelivery};
use super::handoff::{HandoffBuildRequest, build_handoff_if_needed, persist_handoff_event};
use super::reserve::ReservedTurnPlan;
use super::sink::{TurnActivityTracker, TurnSinkContext, make_turn_sink};

pub(super) struct PreparedNativeSession {
    pub(super) native_session: NativeSessionHandle,
    pub(super) verified_by_runtime: bool,
    /// Model the runtime session is set to, as recorded for the turn.
    pub(super) effective_model_id: String,
    pub(super) effective_reasoning: Option<String>,
    pub(super) effective_mode: Option<String>,
}

pub(super) struct TurnExecutionRequest<'a> {
    pub(super) workspace_roots: &'a kat0_nexus_core::permissions::WorkspaceRootSet,
    pub(super) state: &'a Arc<ServerState>,
    pub(super) out_tx: &'a mpsc::Sender<Value>,
    pub(super) adapter: &'a dyn RuntimeAdapter,
    pub(super) session_id: &'a SessionId,
    pub(super) turn_id: &'a TurnId,
    pub(super) model: &'a ModelDescriptor,
    pub(super) reasoning: Option<String>,
    pub(super) service_tier_for_turn: Option<String>,
    pub(super) context_window: Option<String>,
    pub(super) effective_mode: Option<String>,
    pub(super) compression_enabled: bool,
    pub(super) active_workspace: Option<&'a WorkspaceSnapshot>,
    pub(super) user_prompt_event_id: EventId,
    pub(super) stream_message_id: String,
    pub(super) label: PendingLabel,
    pub(super) prompt_text: String,
    pub(super) prompt_images: Arc<[PromptImage]>,
    pub(super) prompt_resources: Arc<[PromptResource]>,
    pub(super) traceparent: Option<TraceParent>,
    pub(super) turn_redactor: &'a SecretRedactor,
    pub(super) native_session: NativeSessionHandle,
}

async fn native_sandbox_policy(
    state: &ServerState,
    session_id: &SessionId,
    cwd: &CanonicalWorkspaceRoot,
) -> NativeSandboxPolicy {
    match state.permission_manager() {
        Some(manager) => manager.native_sandbox_policy(session_id, cwd).await,
        None => NativeSandboxPolicy::from_config(&state.config.permissions, false),
    }
}

async fn start_and_register_native_session(
    state: &Arc<ServerState>,
    out_tx: &mpsc::Sender<Value>,
    adapter: &dyn RuntimeAdapter,
    session_id: &SessionId,
    cwd: &CanonicalWorkspaceRoot,
    model_id: &str,
    reasoning: Option<&str>,
) -> Result<NativeSessionHandle, JsonRpcError> {
    let injections = match state.mcp_manager() {
        Some(mgr) => {
            let cancellation = state
                .session_registry
                .with_session(session_id, |session| session.cancellation.clone())
                .ok_or_else(|| JsonRpcError::new(ERR_INVALID_PARAMS, "Unknown sessionId"))?;
            match mgr
                .injections_for_session(session_id.clone(), cwd.clone(), &cancellation)
                .await
            {
                Ok(scoped) => scoped,
                Err(err) => {
                    tracing::warn!(
                        session_id = %session_id,
                        "failed issuing session MCP credentials: {}", state.redactor.redact(&err.to_string())
                    );
                    let caps = *state.client_capabilities.read().await;
                    let notice = crate::updates::build_ephemeral_notice(
                        caps,
                        session_id,
                        "warning",
                        "MCP unavailable for this session",
                        "Session credentials could not be issued. This runtime was started without MCP servers.",
                        &state.redactor.snapshot(),
                    );
                    let _ = out_tx.send(notice).await;
                    Vec::new()
                }
            }
        }
        None => Vec::new(),
    };
    if let Some(mgr) = state.mcp_manager()
        && mgr.has_scoped_brokers().await
    {
        let other_runtimes = {
            state
                .session_registry
                .with_session(session_id, |session| {
                    let mut runtimes = Vec::new();
                    session.native_sessions.retain(|runtime, _| {
                        let keep = runtime == adapter.runtime_id();
                        if !keep {
                            runtimes.push(runtime.clone());
                        }
                        keep
                    });
                    runtimes
                })
                .unwrap_or_default()
        };
        for runtime in other_runtimes {
            if let Some(other) = state.registry.adapter(&runtime) {
                other.close_session(session_id).await;
            }
        }
    }
    let sandbox = native_sandbox_policy(state, session_id, cwd).await;
    let started = match adapter
        .start_session(session_id, cwd, model_id, reasoning, &injections, &sandbox)
        .await
    {
        Ok(started) => started,
        Err(err) => {
            state.catalog.observe_turn_error(adapter.runtime_id(), &err);
            // A closed or missing session counts as cancelling: no client
            // session remains to receive the notice.
            let cancelling = state
                .session_registry
                .with_session(session_id, |session| session.lifecycle.is_cancelling())
                .unwrap_or(true);
            if !cancelling {
                let negotiated_caps = *state.client_capabilities.read().await;
                let redactor = state.redactor.snapshot();
                emit_runtime_turn_error_notice(
                    negotiated_caps,
                    out_tx,
                    session_id,
                    &state.config,
                    &err,
                    &redactor,
                )
                .await;
            }
            cleanup_failed_start(state, adapter, session_id).await;
            return Err(core_to_rpc_with_config(
                &err,
                &state.config,
                &state.redactor,
            ));
        }
    };
    if let Err(err) = persist_started_session(state, session_id, &started).await {
        cleanup_failed_start(state, adapter, session_id).await;
        return Err(core_to_rpc(&err, &state.redactor));
    }
    if state
        .session_registry
        .with_session(session_id, |session| {
            if !session.lifecycle.is_cancelling() {
                session
                    .native_sessions
                    .insert(started.runtime_id.clone(), started.clone());
            }
        })
        .is_some()
    {
        return Ok(started);
    }
    cleanup_failed_start(state, adapter, session_id).await;
    Err(JsonRpcError::new(
        ERR_INVALID_PARAMS,
        "session was closed during runtime startup",
    ))
}

/// Records `started` as the active native session. It knows nothing about the
/// history confirmed by its predecessor, so that checkpoint is discarded.
async fn persist_started_session(
    state: &ServerState,
    session_id: &SessionId,
    started: &NativeSessionHandle,
) -> Result<(), CoreError> {
    state
        .store
        .reset_checkpoint(session_id.clone(), started.runtime_id.clone())
        .await?;
    state
        .store
        .upsert_runtime_session(
            session_id.clone(),
            started.clone(),
            RuntimeSessionStatus::Active,
            now_epoch_ms(),
        )
        .await
}

async fn cleanup_failed_start(
    state: &ServerState,
    adapter: &dyn RuntimeAdapter,
    session_id: &SessionId,
) {
    adapter.close_session(session_id).await;
    if let Some(manager) = state.mcp_manager() {
        manager.revoke_session(session_id).await;
    }
}

async fn start_and_configure_native_session(
    state: &Arc<ServerState>,
    out_tx: &mpsc::Sender<Value>,
    adapter: &dyn RuntimeAdapter,
    session_id: &SessionId,
    plan: &ReservedTurnPlan,
) -> Result<PreparedNativeSession, JsonRpcError> {
    let started = start_and_register_native_session(
        state,
        out_tx,
        adapter,
        session_id,
        plan.workspace_roots.primary(),
        &plan.model.model_id,
        plan.reasoning.as_deref(),
    )
    .await?;
    let confirmed = adapter
        .configure_session(
            session_id,
            &started,
            SessionConfigRequest {
                sandbox: None,
                model_id: &plan.model.model_id,
                reasoning_effort: plan.reasoning.as_deref(),
                mode_id: plan.mode.as_deref(),
            },
        )
        .await
        .inspect_err(|err| state.catalog.observe_turn_error(adapter.runtime_id(), err))
        .ok();
    let verified = confirmed.as_ref().is_some_and(|c| c.verified_by_runtime);
    let effective_model_id = confirmed
        .as_ref()
        .map_or_else(|| plan.model.model_id.clone(), |c| c.model_id.clone());
    let eff_reasoning = confirmed
        .as_ref()
        .filter(|c| c.verified_by_runtime)
        .map(|c| c.reasoning_effort.clone())
        .unwrap_or_else(|| plan.reasoning.clone());
    let eff_mode = confirmed
        .as_ref()
        .filter(|c| c.verified_by_runtime)
        .map(|c| c.confirmed_mode_id.clone())
        .unwrap_or_else(|| plan.mode.clone());
    Ok(PreparedNativeSession {
        native_session: started,
        verified_by_runtime: verified,
        effective_model_id,
        effective_reasoning: eff_reasoning,
        effective_mode: eff_mode,
    })
}

pub(super) struct PrepareNativeSessionRequest<'a> {
    pub(super) state: &'a Arc<ServerState>,
    pub(super) out_tx: &'a mpsc::Sender<Value>,
    pub(super) adapter: &'a dyn RuntimeAdapter,
    pub(super) session_id: &'a SessionId,
    pub(super) turn_id: &'a TurnId,
    pub(super) plan: &'a ReservedTurnPlan,
    pub(super) prompt_text: &'a str,
    pub(super) active_workspace: Option<&'a WorkspaceSnapshot>,
    pub(super) user_prompt_event_id: EventId,
}

pub(super) async fn ensure_or_reconstruct_native_session(
    req: PrepareNativeSessionRequest<'_>,
    active_handoff: &mut Option<(HandoffPackage, String)>,
) -> Result<PreparedNativeSession, JsonRpcError> {
    let PrepareNativeSessionRequest {
        state,
        out_tx,
        adapter,
        session_id,
        turn_id,
        plan,
        prompt_text,
        active_workspace,
        user_prompt_event_id,
    } = req;
    let Some(handle) = plan.existing_native.clone() else {
        return start_and_configure_native_session(state, out_tx, adapter, session_id, plan).await;
    };

    let sandbox = native_sandbox_policy(state, session_id, plan.workspace_roots.primary()).await;
    match adapter
        .configure_session(
            session_id,
            &handle,
            SessionConfigRequest {
                sandbox: Some(&sandbox),
                model_id: &plan.model.model_id,
                reasoning_effort: plan.reasoning.as_deref(),
                mode_id: plan.mode.as_deref(),
            },
        )
        .await
    {
        Ok(confirmed) => {
            let eff_reasoning = if confirmed.verified_by_runtime {
                confirmed.reasoning_effort
            } else {
                plan.reasoning.clone()
            };
            let eff_mode = if confirmed.verified_by_runtime {
                confirmed.confirmed_mode_id
            } else {
                plan.mode.clone()
            };
            Ok(PreparedNativeSession {
                native_session: handle,
                verified_by_runtime: confirmed.verified_by_runtime,
                effective_model_id: confirmed.model_id,
                effective_reasoning: eff_reasoning,
                effective_mode: eff_mode,
            })
        }
        Err(CoreError::NativeSessionLost(reason)) => {
            let safe_reason = state.redactor.redact(&reason);
            tracing::warn!(
                "native session '{}' lost before turn for runtime '{}': {}; reconstructing conservatively",
                handle.native_session_id,
                plan.model.runtime_id,
                safe_reason
            );
            state
                .store
                .upsert_runtime_session(
                    session_id.clone(),
                    handle,
                    RuntimeSessionStatus::Lost,
                    now_epoch_ms(),
                )
                .await
                .map_err(|err| core_to_rpc(&err, &state.redactor))?;

            let prepared =
                start_and_configure_native_session(state, out_tx, adapter, session_id, plan)
                    .await?;
            let reconstructed = build_handoff_if_needed(
                state,
                out_tx,
                HandoffBuildRequest {
                    roots: Some(&plan.workspace_roots),
                    session_id,
                    runtime_id: &plan.model.runtime_id,
                    prompt_text,
                    active_workspace,
                    force_reconstruct: true,
                    ignore_checkpoint: true,
                    compression_enabled: plan.compression_enabled,
                    exclude_event_id: Some(user_prompt_event_id),
                },
            )
            .await?;
            if let Some((pkg, _)) = &reconstructed {
                persist_handoff_event(
                    state,
                    session_id,
                    turn_id,
                    &plan.model.runtime_id,
                    &plan.model.model_id,
                    pkg,
                )
                .await?;
            }
            *active_handoff = reconstructed;
            Ok(prepared)
        }
        Err(err) => {
            state.catalog.observe_turn_error(adapter.runtime_id(), &err);
            Err(JsonRpcError::new(
                ERR_INTERNAL,
                format!("failed to confirm active model/mode on runtime: {err}"),
            ))
        }
    }
}

/// Installs the active turn and binds the step output exception to its native
/// session. Returns whether the turn must stop instead of running.
pub(super) fn set_active_turn(
    state: &Arc<ServerState>,
    session_id: &SessionId,
    model: &ModelDescriptor,
    native_session: &NativeSessionHandle,
) -> bool {
    state
        .session_registry
        .with_session(session_id, |session| {
            let Some(cancelled) = session.reserved_cancellation.clone() else {
                return true;
            };
            if session.lifecycle.is_cancelling() {
                cancelled.cancel();
            }
            let is_cancelling = cancelled.is_cancelled();
            session.active_turn = Some(ActiveTurn {
                model_id: model.model_id.clone(),
                runtime_id: model.runtime_id.clone(),
                native_session: native_session.clone(),
                cancelled,
            });
            // Holding the session lock orders this with closures and workspace revocations.
            if let Some(perm_mgr) = state.permission_manager() {
                if is_cancelling {
                    perm_mgr.revoke_step_outputs(session_id);
                } else {
                    perm_mgr.bind_step_outputs(session_id, native_session);
                }
            }
            is_cancelling
        })
        .unwrap_or(true)
}

pub(super) async fn emit_model_banner_if_changed(
    state: &Arc<ServerState>,
    out_tx: &mpsc::Sender<Value>,
    session_id: &SessionId,
    model: &ModelDescriptor,
    prepared: &PreparedNativeSession,
    handoff_reconstructed: Option<bool>,
    turn_redactor: &SecretRedactor,
) {
    if !state.config.session.announce_active_model {
        return;
    }
    let next_key = AnnouncedSessionState {
        runtime_id: model.runtime_id.clone(),
        model_id: model.model_id.clone(),
        reasoning: prepared.effective_reasoning.clone(),
        mode: prepared.effective_mode.clone(),
    };
    let prev_announced = {
        state
            .session_registry
            .with_session(session_id, |s| {
                if s.last_announced_model.as_ref() == Some(&next_key) {
                    None
                } else {
                    Some(s.last_announced_model.replace(next_key.clone()))
                }
            })
            .flatten()
    };
    let Some(prev_opt) = prev_announced else {
        return;
    };
    let banner = format_active_model_banner(
        prev_opt.as_ref(),
        &model.runtime_id,
        &model.model_id,
        prepared.effective_reasoning.as_deref(),
        prepared.effective_mode.as_deref(),
        handoff_reconstructed,
        prepared.verified_by_runtime,
    );
    let safe_banner = turn_redactor.redact(&banner);
    let notif = SessionNotification::new(
        AcpSessionId::new(session_id.as_str()),
        SessionUpdate::AgentThoughtChunk(ContentChunk::new(ContentBlock::Text(TextContent::new(
            safe_banner,
        )))),
    );
    if let Ok(notif_val) = serde_json::to_value(&notif) {
        let _ = out_tx
            .send(build_notification("session/update", notif_val))
            .await;
    }
}

/// Builds the label of the turn, or an empty one when announcements are disabled.
pub(super) async fn turn_response_label(
    state: &Arc<ServerState>,
    runtime_id: &RuntimeId,
    effective_model_id: &str,
    turn_redactor: &SecretRedactor,
) -> PendingLabel {
    if !state.config.session.announce_active_model {
        return PendingLabel::default();
    }
    let catalog = state.catalog.current(&state.registry).await;
    PendingLabel::new(format_response_label(
        &catalog,
        runtime_id,
        Some(effective_model_id),
        turn_redactor,
    ))
}

fn format_active_model_banner(
    previous: Option<&AnnouncedSessionState>,
    runtime_id: &RuntimeId,
    model_id: &str,
    reasoning: Option<&str>,
    mode: Option<&str>,
    handoff_reconstructed: Option<bool>,
    verified_by_runtime: bool,
) -> String {
    let status = if verified_by_runtime {
        "confirmed by runtime"
    } else {
        "applied"
    };
    let reasoning_suffix = reasoning
        .filter(|r| !r.is_empty())
        .map(|r| format!(", reasoning: {r}"))
        .unwrap_or_default();
    let mode_suffix = mode
        .filter(|m| !m.is_empty())
        .map(|m| format!(", mode: {m}"))
        .unwrap_or_default();

    if let (Some(prev), Some(reconstructed)) = (previous, handoff_reconstructed)
        && &prev.runtime_id != runtime_id
    {
        let handoff_mode = if reconstructed {
            "reconstructed"
        } else {
            "incremental"
        };
        return format!(
            "[kat0-nexus] handoff: {}/{} → {runtime_id}/{model_id} ({handoff_mode}{reasoning_suffix}{mode_suffix}, {status})\n",
            prev.runtime_id, prev.model_id
        );
    }

    format!(
        "[kat0-nexus] active: {runtime_id} · {model_id} ({status}{reasoning_suffix}{mode_suffix})\n"
    )
}

/// Result of a turn whose streamed updates were already drained to the client.
pub(super) struct ExecutedTurn {
    pub(super) outcome: TurnOutcome,
    pub(super) activity: TurnActivityTracker,
    pub(super) delivery: Result<(), DeliveryFailure>,
}

/// Runs one adapter turn, returning only after every update it streamed was
/// delivered, whatever its outcome.
async fn run_turn_delivering_updates(
    req: &TurnExecutionRequest<'_>,
    caps: NegotiatedClientCapabilities,
    input: PromptInput,
    redactor: &SecretRedactor,
    tracker: &TurnActivityTracker,
) -> (
    Result<TurnOutcome, CoreError>,
    Result<(), DeliveryFailure>,
    bool,
    bool,
) {
    let limits = req.state.config.limits;
    let delivery = TurnDelivery::new(
        req.out_tx.clone(),
        req.session_id,
        req.stream_message_id.clone(),
        req.label.clone(),
        limits,
        redactor,
    );
    let (sink, forwarder) = make_turn_sink(TurnSinkContext {
        caps,
        session_id: req.session_id,
        roots: req.workspace_roots.clone(),
        credentials: req.state.credential_roots.clone(),
        limits,
        redactor,
        tracker,
        outbox: delivery.outbox(),
    })
    .into_shared();
    let mediated = Arc::clone(&forwarder);
    let mediated_sink: kat0_nexus_core::runtime::TurnEventSink = Box::new(move |event| {
        mediated
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .forward(event);
    });
    let cancelled = req
        .state
        .session_registry
        .with_session(req.session_id, |session| {
            session
                .active_turn
                .as_ref()
                .map(|turn| turn.cancelled.clone())
        })
        .flatten()
        .unwrap_or_else(|| {
            let token = CancellationToken::new();
            token.cancel();
            token
        });
    let permission_manager = req.state.permission_manager();
    let attempt = permission_manager
        .as_ref()
        .map(|manager| manager.begin_permission_attempt(req.session_id, &cancelled));
    let scoped: BoxFuture<'_, Result<TurnOutcome, CoreError>> =
        Box::pin(MEDIATED_TERMINAL_CONTEXT.scope(
            MediatedTerminalContext {
                sink: Mutex::new(mediated_sink),
                cancelled: cancelled.clone(),
            },
            req.adapter.run_turn(input, sink),
        ));
    let result = delivery
        .drive(super::sink::with_permission_cards(
            req.session_id,
            &req.model.runtime_id,
            Arc::clone(&forwarder),
            scoped,
        ))
        .await;
    let prompted = attempt.as_ref().is_some_and(|attempt| attempt.prompted());
    drop(attempt);
    let reported_error = match &result {
        Ok(outcome) => outcome.error.as_ref(),
        Err(err) => Some(err),
    };
    if let Some(err) = reported_error {
        req.state
            .catalog
            .observe_turn_error(&req.model.runtime_id, err);
    }
    let status = match &result {
        Ok(outcome)
            if outcome.state == TurnState::Completed
                && outcome.error.is_none()
                && !cancelled.is_cancelled() =>
        {
            ToolCallEventStatus::Completed
        }
        _ => ToolCallEventStatus::Failed,
    };
    let observed_activity = forwarder
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .finish(status);
    let delivered = delivery.finish().await;
    let cancelled = cancelled.is_cancelled();
    let may_replay = may_replay(observed_activity, prompted, cancelled, delivered.is_ok());
    (result, delivered, may_replay, cancelled)
}

/// Rule 15 / O-50: an attempt may be replayed on a fresh native session only
/// if it left no visible trace: no observed activity, no permission dialog
/// (`prompted`), no cancellation, and a successful delivery.
const fn may_replay(
    observed_activity: bool,
    prompted: bool,
    cancelled: bool,
    delivered: bool,
) -> bool {
    !observed_activity && !prompted && !cancelled && delivered
}

/// Runs the turn once, and on `CoreError::NativeSessionLost` performs a single
/// conservative session reconstruction and retry if the attempt emitted no
/// events and was not cancelled. Returns `Ok(None)` if the
/// turn was cancelled before the retry began.
pub(super) async fn run_turn_with_single_reconstruction(
    req: TurnExecutionRequest<'_>,
    active_handoff: &mut Option<(HandoffPackage, String)>,
) -> Result<Option<ExecutedTurn>, JsonRpcError> {
    let host_mediator: Option<Arc<dyn RuntimeHostMediator>> = req
        .state
        .permission_manager()
        .map(|mgr| mgr as Arc<dyn RuntimeHostMediator>);
    let negotiated_caps = *req.state.client_capabilities.read().await;

    let input = PromptInput {
        service_tier_for_turn: req.service_tier_for_turn.clone(),
        context_window: req.context_window.clone(),
        session_id: req.session_id.clone(),
        workspace_root: req.workspace_roots.primary().clone(),
        turn_id: req.turn_id.clone(),
        native_session: req.native_session.clone(),
        model_id: req.model.model_id.clone(),
        reasoning_effort: req.reasoning.clone(),
        mode_id: req.effective_mode.clone(),
        handoff_context: active_handoff.as_ref().map(|(pkg, _)| pkg.rendered.clone()),
        prompt: req.prompt_text.clone(),
        images: Arc::clone(&req.prompt_images),
        embedded_resources: Arc::clone(&req.prompt_resources),
        host_mediator: host_mediator.clone(),
        traceparent: req.traceparent.clone(),
    };

    let activity = TurnActivityTracker::default();
    let (first_res, delivery, may_replay, cancelled) =
        run_turn_delivering_updates(&req, negotiated_caps, input, req.turn_redactor, &activity)
            .await;

    match first_res {
        Ok(outcome) => Ok(Some(ExecutedTurn {
            outcome,
            activity,
            delivery,
        })),
        Err(CoreError::NativeSessionLost(reason)) if may_replay => {
            reconstruct_and_retry_turn(req, negotiated_caps, host_mediator, reason, active_handoff)
                .await
        }
        Err(err) => {
            if !cancelled {
                emit_runtime_turn_error_notice(
                    negotiated_caps,
                    req.out_tx,
                    req.session_id,
                    &req.state.config,
                    &err,
                    req.turn_redactor,
                )
                .await;
            }
            Err(core_to_rpc_with_config(
                &err,
                &req.state.config,
                &req.state.redactor,
            ))
        }
    }
}

async fn reconstruct_and_retry_turn(
    req: TurnExecutionRequest<'_>,
    negotiated_caps: NegotiatedClientCapabilities,
    host_mediator: Option<Arc<dyn RuntimeHostMediator>>,
    reason: String,
    active_handoff: &mut Option<(HandoffPackage, String)>,
) -> Result<Option<ExecutedTurn>, JsonRpcError> {
    tracing::warn!(
        "native session '{}' lost for runtime '{}': {}; reconstructing conservatively",
        req.native_session.native_session_id,
        req.model.runtime_id,
        req.turn_redactor.redact(&reason)
    );
    emit_notice_if_supported(
        negotiated_caps,
        req.out_tx,
        req.session_id,
        "info",
        "Native runtime session reconstructed",
        &format!(
            "Native session on '{}' expired; conservatively rebuilding context on a fresh runtime session.",
            req.model.runtime_id
        ),
        req.turn_redactor,
    )
    .await;
    req.state
        .store
        .upsert_runtime_session(
            req.session_id.clone(),
            req.native_session.clone(),
            RuntimeSessionStatus::Lost,
            now_epoch_ms(),
        )
        .await
        .map_err(|err| core_to_rpc(&err, &req.state.redactor))?;

    let restarted = start_and_register_native_session(
        req.state,
        req.out_tx,
        req.adapter,
        req.session_id,
        req.workspace_roots.primary(),
        &req.model.model_id,
        req.reasoning.as_deref(),
    )
    .await?;
    if set_active_turn(req.state, req.session_id, req.model, &restarted) {
        let _ = req.adapter.cancel_turn(req.session_id, &restarted).await;
        return Ok(None);
    }

    let reconstructed = build_handoff_if_needed(
        req.state,
        req.out_tx,
        HandoffBuildRequest {
            roots: Some(req.workspace_roots),
            session_id: req.session_id,
            runtime_id: &req.model.runtime_id,
            prompt_text: &req.prompt_text,
            active_workspace: req.active_workspace,
            force_reconstruct: true,
            ignore_checkpoint: true,
            compression_enabled: req.compression_enabled,
            exclude_event_id: Some(req.user_prompt_event_id),
        },
    )
    .await?;
    if let Some((pkg, _)) = &reconstructed {
        persist_handoff_event(
            req.state,
            req.session_id,
            req.turn_id,
            &req.model.runtime_id,
            &req.model.model_id,
            pkg,
        )
        .await?;
    }
    let retry_handoff_context = reconstructed.as_ref().map(|(pkg, _)| pkg.rendered.clone());
    *active_handoff = reconstructed;

    let retry_input = PromptInput {
        service_tier_for_turn: req.service_tier_for_turn.clone(),
        context_window: req.context_window.clone(),
        session_id: req.session_id.clone(),
        workspace_root: req.workspace_roots.primary().clone(),
        turn_id: req.turn_id.clone(),
        native_session: restarted,
        model_id: req.model.model_id.clone(),
        reasoning_effort: req.reasoning.clone(),
        mode_id: req.effective_mode.clone(),
        handoff_context: retry_handoff_context,
        prompt: req.prompt_text.clone(),
        images: Arc::clone(&req.prompt_images),
        embedded_resources: Arc::clone(&req.prompt_resources),
        host_mediator,
        traceparent: req.traceparent.clone(),
    };

    let retry_redactor = req.state.redactor.snapshot();
    let retry_activity = TurnActivityTracker::default();
    let (retry_res, delivery, _, cancelled) = run_turn_delivering_updates(
        &req,
        negotiated_caps,
        retry_input,
        &retry_redactor,
        &retry_activity,
    )
    .await;
    let outcome = match retry_res {
        Ok(outcome) => outcome,
        Err(err) => {
            if !cancelled {
                emit_runtime_turn_error_notice(
                    negotiated_caps,
                    req.out_tx,
                    req.session_id,
                    &req.state.config,
                    &err,
                    &retry_redactor,
                )
                .await;
            }
            return Err(core_to_rpc_with_config(
                &err,
                &req.state.config,
                &req.state.redactor,
            ));
        }
    };
    Ok(Some(ExecutedTurn {
        outcome,
        activity: retry_activity,
        delivery,
    }))
}

#[cfg(test)]
mod tests {
    use super::may_replay;

    #[test]
    fn only_a_traceless_attempt_may_be_replayed() {
        assert!(may_replay(false, false, false, true));
        // A permission dialog was shown: replaying could ask the user twice.
        assert!(!may_replay(false, true, false, true));
        assert!(!may_replay(true, false, false, true));
        assert!(!may_replay(false, false, true, true));
        assert!(!may_replay(false, false, false, false));
    }
}
