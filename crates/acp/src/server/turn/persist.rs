// SPDX-License-Identifier: AGPL-3.0-only

//! Workspace drift snapshotting, prompt attachment spilling, turn outcome
//! persistence, conservative checkpoint advancement, and token telemetry.

use std::sync::Arc;

use kat0_nexus_context::read_peak_rss_kb;
use kat0_nexus_core::jsonrpc::JsonRpcError;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, TrustScope};
use kat0_nexus_core::redaction::SecretRedactor;
use kat0_nexus_core::runtime::{ModelDescriptor, PlanStep, TurnOutcome};
use kat0_nexus_core::session::{
    Checkpoint, Criticality, EventId, EventKind, HandoffPackage, PayloadBlob, RuntimeId,
    SessionEvent, SessionId, TaskItem, TaskStatus, TokenMetricRecord, TokenSavingsBreakdown,
    TurnId, TurnState, WorkspaceSnapshot,
};
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_core::traits::NewSessionEvent;
use kat0_nexus_runtimes::capture_workspace_snapshot;
use serde_json::Value;
use tokio::sync::mpsc;

use crate::errors::core_to_rpc;
use crate::updates::emit_usage_update;

use kat0_nexus_core::text::truncate_utf8;

use super::super::state::ServerState;
use super::reserve::PromptPayload;
use super::sink::{MAX_COMPACT_PREVIEW_BYTES, TurnActivityTracker};
use crate::payload_spill::spill_large_output;
use crate::redaction::redact_async;

/// Embedded text resources larger than this threshold are spilled to
/// `payload_blobs` (`blake3`) when persisting `UserPrompt` in `session_events`.
const RESOURCE_SPILL_THRESHOLD_BYTES: usize = 4_096;
/// Maximum plan steps persisted per session.
const MAX_PLAN_STEPS: usize = 24;
/// Maximum UTF-8 byte length of a persisted plan step.
const MAX_PLAN_TITLE_BYTES: usize = 240;

pub(super) async fn capture_and_record_workspace_drift(
    state: &Arc<ServerState>,
    session_id: &SessionId,
    turn_id: &TurnId,
    runtime_id: &RuntimeId,
    model_id: Option<&str>,
    cwd: &CanonicalWorkspaceRoot,
) -> Result<Option<WorkspaceSnapshot>, JsonRpcError> {
    // Never invoke `git` inside an untrusted repository (even hardened probes stay
    // disabled until the user explicitly authorizes the workspace root).
    let is_trusted = match state.permission_manager() {
        Some(mgr) => matches!(
            mgr.effective_trust(session_id, cwd).await.ok().flatten(),
            Some(TrustScope::Session | TrustScope::Persistent)
        ),
        None => false,
    };
    if !is_trusted {
        return Ok(None);
    }

    let latest_snap =
        capture_workspace_snapshot(session_id.clone(), turn_id.clone(), cwd, now_epoch_ms()).await;
    let prev_snap = state
        .store
        .latest_workspace_snapshot(session_id.clone())
        .await
        .map_err(|err| core_to_rpc(&err, &state.redactor))?;

    let drifted = prev_snap
        .as_ref()
        .is_some_and(|prev| prev.content_hash != latest_snap.content_hash);

    let effective_snap = if prev_snap.is_none() || drifted {
        state
            .store
            .record_workspace_snapshot(latest_snap)
            .await
            .map_err(|err| core_to_rpc(&err, &state.redactor))?
    } else {
        latest_snap
    };

    if drifted {
        let diff_summary =
            redact_async(state.redactor.snapshot(), effective_snap.render_summary()).await;
        state
            .store
            .append_event(NewSessionEvent {
                session_id: session_id.clone(),
                turn_id: turn_id.clone(),
                runtime_id: runtime_id.clone(),
                model_id: model_id.map(str::to_owned),
                kind: EventKind::WorkspaceDiff,
                criticality: Criticality::Critical,
                content: diff_summary,
                created_at_ms: now_epoch_ms(),
            })
            .await
            .map_err(|err| core_to_rpc(&err, &state.redactor))?;
    }

    let has_git_info = effective_snap.git_head.is_some()
        || !effective_snap.git_status_summary.trim().is_empty()
        || !effective_snap.diff_stat.trim().is_empty();
    Ok(has_git_info.then_some(effective_snap))
}

pub(super) async fn persist_user_prompt_with_attachments(
    state: &Arc<ServerState>,
    session_id: &SessionId,
    turn_id: &TurnId,
    model: &ModelDescriptor,
    payload: &PromptPayload,
) -> Result<SessionEvent, JsonRpcError> {
    let mut attachment_refs = Vec::with_capacity(payload.images.len() + payload.resources.len());
    let mut blobs = Vec::new();
    for img in &payload.images {
        let blob = PayloadBlob::from_bytes(img.data().as_bytes().to_vec(), now_epoch_ms());
        attachment_refs.push(format!(
            "[image: {}, ~{} bytes, payload_ref:{}]",
            img.mime_type(),
            img.approx_decoded_bytes(),
            blob.blob_hash.as_str()
        ));
        blobs.push(blob);
    }
    for res in &payload.resources {
        match res.text() {
            Some(body) if body.len() > RESOURCE_SPILL_THRESHOLD_BYTES => {
                let blob = PayloadBlob::from_bytes(body.as_bytes().to_vec(), now_epoch_ms());
                attachment_refs.push(format!(
                    "[embedded_resource: {}, {} bytes, payload_ref:{}]",
                    res.uri(),
                    res.byte_len(),
                    blob.blob_hash.as_str()
                ));
                blobs.push(blob);
            }
            Some(_) => {
                attachment_refs.push(format!(
                    "[embedded_resource: {}, {} bytes]",
                    res.uri(),
                    res.byte_len()
                ));
            }
            None => {
                attachment_refs.push(format!(
                    "[resource_link: {} ({})]",
                    res.name().unwrap_or(res.uri()),
                    res.uri()
                ));
            }
        }
    }

    let redacted_prompt = redact_async(state.redactor.snapshot(), payload.text.clone()).await;
    let stored_prompt_content = if attachment_refs.is_empty() {
        redacted_prompt
    } else if redacted_prompt.trim().is_empty() {
        attachment_refs.join("\n")
    } else {
        format!("{redacted_prompt}\n{}", attachment_refs.join("\n"))
    };

    state
        .store
        .append_event_with_blobs(
            NewSessionEvent {
                session_id: session_id.clone(),
                turn_id: turn_id.clone(),
                runtime_id: model.runtime_id.clone(),
                model_id: Some(model.model_id.clone()),
                kind: EventKind::UserPrompt,
                criticality: Criticality::Critical,
                content: stored_prompt_content,
                created_at_ms: now_epoch_ms(),
            },
            blobs,
        )
        .await
        .map_err(|err| core_to_rpc(&err, &state.redactor))
}

pub(super) struct TurnOutcomePersistence<'a> {
    pub(super) root: &'a CanonicalWorkspaceRoot,
    pub(super) workspace: Option<&'a WorkspaceSnapshot>,
    pub(super) state: &'a Arc<ServerState>,
    pub(super) session_id: &'a SessionId,
    pub(super) turn_id: &'a TurnId,
    pub(super) runtime_id: &'a RuntimeId,
    pub(super) effective_model_id: &'a str,
    pub(super) user_prompt_event: &'a SessionEvent,
    pub(super) outcome: &'a TurnOutcome,
    pub(super) activity: &'a TurnActivityTracker,
    pub(super) turn_redactor: &'a Arc<SecretRedactor>,
}

pub(super) async fn persist_turn_outcomes(
    req: TurnOutcomePersistence<'_>,
) -> Result<(), JsonRpcError> {
    let TurnOutcomePersistence {
        root,
        workspace,
        state,
        session_id,
        turn_id,
        runtime_id,
        effective_model_id,
        user_prompt_event,
        outcome,
        activity,
        turn_redactor,
    } = req;
    let mut last_event_id = user_prompt_event.event_id;
    if !outcome.final_text.is_empty() {
        let redacted_reply =
            redact_async(Arc::clone(turn_redactor), outcome.final_text.clone()).await;
        let (stored_content, blob) =
            spill_large_output(redacted_reply, state.config.limits.max_tool_output_bytes);
        let assistant_event = state
            .store
            .append_event_with_blobs(
                NewSessionEvent {
                    session_id: session_id.clone(),
                    turn_id: turn_id.clone(),
                    runtime_id: runtime_id.clone(),
                    model_id: Some(effective_model_id.to_owned()),
                    kind: EventKind::AssistantMessage,
                    criticality: Criticality::Compressible,
                    content: stored_content,
                    created_at_ms: now_epoch_ms(),
                },
                blob.into_iter().collect(),
            )
            .await
            .map_err(|err| core_to_rpc(&err, &state.redactor))?;
        last_event_id = assistant_event.event_id;
    }

    let snapshot = activity.snapshot();
    if let Some((summary_text, had_failure)) = snapshot.render_tool_summary() {
        let redacted_summary = redact_async(Arc::clone(turn_redactor), summary_text).await;
        let tool_summary_event = state
            .store
            .append_event(NewSessionEvent {
                session_id: session_id.clone(),
                turn_id: turn_id.clone(),
                runtime_id: runtime_id.clone(),
                model_id: Some(effective_model_id.to_owned()),
                kind: EventKind::ToolResult,
                criticality: if had_failure {
                    Criticality::Critical
                } else {
                    Criticality::Compressible
                },
                content: redacted_summary,
                created_at_ms: now_epoch_ms(),
            })
            .await
            .map_err(|err| core_to_rpc(&err, &state.redactor))?;
        last_event_id = tool_summary_event.event_id;
        let batch = snapshot.file_activity(&tool_summary_event);
        let memory = state.config.context.workspace_memory;
        if memory.enabled
            && outcome.state == TurnState::Completed
            && !batch.is_empty()
            && super::file_verify::trusted(state, session_id, root).await
        {
            let head = super::file_verify::revision(state, session_id, root, workspace).await;
            if let Err(err) = state
                .store
                .remember_workspace(
                    root.clone(),
                    head,
                    batch.clone(),
                    Arc::clone(turn_redactor),
                    memory.max_tracked_files,
                )
                .await
            {
                tracing::warn!(
                    error = %turn_redactor.redact(&err.to_string()),
                    "workspace memory update failed"
                );
            }
        }
        if !batch.is_empty()
            && let Err(err) = state
                .store
                .append_file_activity(batch, super::sink::MAX_FILE_ACTIVITY)
                .await
        {
            tracing::warn!(error = %turn_redactor.redact(&err.to_string()), "failed to persist session file activity");
        }
    }

    let made_plan = snapshot
        .latest_plan
        .as_ref()
        .is_some_and(|steps| !steps.is_empty());
    if let Some(steps) = snapshot.latest_plan {
        replace_session_plan(state, session_id, last_event_id, steps, turn_redactor).await;
    }
    if !made_plan && outcome.state != TurnState::Completed {
        record_blocked_turn(state, session_id, turn_id, user_prompt_event, last_event_id).await;
    }

    // Conservative checkpoint advancement: ONLY confirmed Completed turns advance checkpoints.
    if state.config.session.checkpoint && outcome.state.may_advance_checkpoint() {
        state
            .store
            .set_checkpoint(Checkpoint {
                session_id: session_id.clone(),
                runtime_id: runtime_id.clone(),
                last_confirmed_event_id: last_event_id,
                updated_at_ms: now_epoch_ms(),
            })
            .await
            .map_err(|err| core_to_rpc(&err, &state.redactor))?;
    }
    Ok(())
}

/// Replaces the session plan with `steps`; an empty plan retires every step.
async fn replace_session_plan(
    state: &ServerState,
    session_id: &SessionId,
    source_event_id: EventId,
    steps: Vec<PlanStep>,
    turn_redactor: &SecretRedactor,
) {
    let safe_steps = steps
        .into_iter()
        .take(MAX_PLAN_STEPS)
        .map(|step| PlanStep {
            content: truncate_utf8(&turn_redactor.redact(&step.content), MAX_PLAN_TITLE_BYTES)
                .to_owned(),
            ..step
        })
        .filter(|step| !step.content.trim().is_empty())
        .collect();
    if let Err(err) = state
        .store
        .replace_plan(
            session_id.clone(),
            source_event_id,
            safe_steps,
            now_epoch_ms(),
        )
        .await
    {
        tracing::warn!(error = %state.redactor.redact(&err.to_string()), "failed to persist session plan");
    }
}

/// Tracks an unfinished turn that left no plan describing the pending work.
async fn record_blocked_turn(
    state: &ServerState,
    session_id: &SessionId,
    turn_id: &TurnId,
    user_prompt_event: &SessionEvent,
    source_event_id: EventId,
) {
    let single_line = user_prompt_event.content.replace(['\r', '\n'], " ");
    let title = truncate_utf8(single_line.trim(), MAX_COMPACT_PREVIEW_BYTES).to_owned();
    if title.is_empty() {
        return;
    }
    let task = TaskItem {
        task_id: format!("open-{}", turn_id.as_str()),
        session_id: session_id.clone(),
        title,
        status: TaskStatus::Blocked,
        updated_at_ms: now_epoch_ms(),
    };
    if let Err(err) = state.store.record_blocked_task(task, source_event_id).await {
        tracing::warn!(error = %state.redactor.redact(&err.to_string()), "failed to persist blocked task");
    }
}

pub(super) async fn record_turn_token_metrics(
    state: &Arc<ServerState>,
    session_id: &SessionId,
    turn_id: TurnId,
    runtime_id: &RuntimeId,
    effective_model_id: String,
    active_handoff: Option<(HandoffPackage, String)>,
    outcome: &TurnOutcome,
) {
    let tokens = &state.config.telemetry.tokens;
    if !tokens.enabled || !tokens.track_per_agent || !tokens.track_per_session {
        return;
    }
    let compression = &state.config.context.compression;
    let metric = match active_handoff {
        Some((pkg, backend)) => TokenMetricRecord {
            metric_id: None,
            session_id: session_id.clone(),
            runtime_id: runtime_id.clone(),
            model_id: Some(effective_model_id),
            turn_id,
            estimated_original_bytes: pkg.estimated_original_bytes,
            estimated_final_bytes: pkg.estimated_final_bytes,
            estimated_original_tokens: pkg.estimated_original_tokens,
            estimated_final_tokens: pkg.estimated_final_tokens,
            savings: pkg.savings,
            real_input_tokens: outcome.real_input_tokens,
            real_output_tokens: outcome.real_output_tokens,
            cache_tokens: outcome.cache_tokens,
            compression_ms: pkg.compression_ms,
            peak_rss_kb: read_peak_rss_kb(),
            used_fallback: pkg.used_fallback,
            compressor_backend: backend,
            recorded_at_ms: now_epoch_ms(),
        },
        None => TokenMetricRecord {
            metric_id: None,
            session_id: session_id.clone(),
            runtime_id: runtime_id.clone(),
            model_id: Some(effective_model_id),
            turn_id,
            estimated_original_bytes: 0,
            estimated_final_bytes: 0,
            estimated_original_tokens: 0,
            estimated_final_tokens: 0,
            savings: TokenSavingsBreakdown::default(),
            real_input_tokens: outcome.real_input_tokens,
            real_output_tokens: outcome.real_output_tokens,
            cache_tokens: outcome.cache_tokens,
            compression_ms: 0,
            peak_rss_kb: read_peak_rss_kb(),
            used_fallback: false,
            compressor_backend: compression
                .backend_for(compression.enabled)
                .as_str()
                .to_owned(),
            recorded_at_ms: now_epoch_ms(),
        },
    };
    if let Err(err) = state.store.record_token_metric(metric).await {
        tracing::warn!("failed to persist token_metrics telemetry: {err}");
    }
}

pub(super) async fn emit_turn_usage_update(
    out_tx: &mpsc::Sender<Value>,
    session_id: &SessionId,
    model: &ModelDescriptor,
    selected_context_window: Option<&str>,
    outcome: &TurnOutcome,
) {
    let selected_window_tokens = selected_context_window.and_then(|id| {
        model
            .context_window_options
            .iter()
            .find(|option| option.id == id)
            .map(|option| option.tokens)
    });
    if let (Some(real_used), Some(window_size)) = (
        outcome.context_used_tokens,
        outcome
            .context_window_tokens
            .or(selected_window_tokens)
            .or(model.context_window_tokens)
            .filter(|s| *s > 0),
    ) {
        emit_usage_update(out_tx, session_id, real_used, window_size).await;
    }
}
