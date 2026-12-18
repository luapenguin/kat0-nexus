// SPDX-License-Identifier: AGPL-3.0-only

//! Exclusive per-session turn slot reservation with bounded "Send now"
//! cancel-drain waiting and optional FIFO prompt queuing.

use std::sync::Arc;
use std::time::Duration;

use kat0_nexus_core::capabilities::TraceParent;
use kat0_nexus_core::jsonrpc::{ERR_INTERNAL, ERR_INVALID_PARAMS, JsonRpcError};
use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
use kat0_nexus_core::runtime::{ModelDescriptor, NativeSessionHandle, PromptImage, PromptResource};
use kat0_nexus_core::session::{SessionId, TurnId};

use super::super::state::{ServerState, TurnLifecycle};

/// Bounded drain window for "Send now" (`session/cancel` -> immediate `session/prompt`).
const CANCEL_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

pub(super) struct ReservedTurnPlan {
    pub(super) cwd: CanonicalWorkspaceRoot,
    pub(super) model: ModelDescriptor,
    pub(super) reasoning: Option<String>,
    pub(super) mode: Option<String>,
    pub(super) compression_enabled: bool,
    pub(super) force_fresh_handoff: bool,
    pub(super) existing_native: Option<NativeSessionHandle>,
}

pub(super) struct PromptPayload {
    pub(super) text: String,
    pub(super) images: Vec<PromptImage>,
    pub(super) resources: Vec<PromptResource>,
    pub(super) traceparent: Option<TraceParent>,
}

enum SlotAttempt {
    Claimed(Box<ReservedTurnPlan>),
    Wait {
        notify: Arc<tokio::sync::Notify>,
        deadline: tokio::time::Instant,
    },
}

fn try_claim_or_wait_slot(
    session: &mut super::super::state::LogicalSessionState,
    turn_id: &TurnId,
    max_queued: usize,
    queue_timeout: Duration,
    queued_slot_held: &mut bool,
    drain_deadline: &mut Option<tokio::time::Instant>,
) -> Result<SlotAttempt, JsonRpcError> {
    if !session.lifecycle.is_active() && session.active_turn.is_none() {
        if *queued_slot_held {
            session.queued_prompts = session.queued_prompts.saturating_sub(1);
        }
        let Some(model) = session.selection.model.clone() else {
            return Err(JsonRpcError::new(
                ERR_INTERNAL,
                "no available runtime models discovered for this session",
            ));
        };
        session.lifecycle = TurnLifecycle::Running {
            turn_id: turn_id.clone(),
        };
        let existing = session.native_sessions.get(&model.runtime_id).cloned();
        let fresh = session.selection.force_fresh_handoff;
        session.selection.force_fresh_handoff = false;
        return Ok(SlotAttempt::Claimed(Box::new(ReservedTurnPlan {
            cwd: session.cwd.clone(),
            model,
            reasoning: session.selection.reasoning.clone(),
            mode: session.selection.mode.clone(),
            compression_enabled: session.selection.compression_enabled,
            force_fresh_handoff: fresh,
            existing_native: existing,
        })));
    }

    if session.lifecycle.is_cancelling() {
        let deadline = *drain_deadline
            .get_or_insert_with(|| tokio::time::Instant::now() + CANCEL_DRAIN_TIMEOUT);
        return Ok(SlotAttempt::Wait {
            notify: Arc::clone(&session.turn_released),
            deadline,
        });
    }

    if max_queued == 0 {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            "a turn is already running for this session",
        ));
    }

    if !*queued_slot_held {
        if session.queued_prompts >= max_queued {
            return Err(JsonRpcError::new(
                ERR_INVALID_PARAMS,
                format!("session prompt queue is full (max_queued_prompts = {max_queued})"),
            ));
        }
        session.queued_prompts = session.queued_prompts.saturating_add(1);
        *queued_slot_held = true;
    }
    let deadline =
        *drain_deadline.get_or_insert_with(|| tokio::time::Instant::now() + queue_timeout);
    Ok(SlotAttempt::Wait {
        notify: Arc::clone(&session.turn_released),
        deadline,
    })
}

async fn release_queued_slot_on_timeout(
    state: &ServerState,
    session_id: &SessionId,
    queued_slot_held: bool,
) {
    if !queued_slot_held {
        return;
    }
    let mut sessions = state.sessions.lock().await;
    if let Some(session) = sessions.get_mut(session_id) {
        session.queued_prompts = session.queued_prompts.saturating_sub(1);
    }
}

/// Acquires the exclusive turn slot for `session_id` with bounded "Send now"
/// cancel-drain waiting (`CANCEL_DRAIN_TIMEOUT`) and optional bounded FIFO
/// prompt queuing (`session.max_queued_prompts`).
pub(super) async fn reserve_turn_slot(
    state: &Arc<ServerState>,
    session_id: &SessionId,
    turn_id: &TurnId,
) -> Result<ReservedTurnPlan, JsonRpcError> {
    let max_queued = state.config.session.max_queued_prompts;
    let queue_timeout = Duration::from_secs(state.config.orchestrator.turn_max_timeout_secs);
    let mut queued_slot_held = false;
    let mut drain_deadline: Option<tokio::time::Instant> = None;

    loop {
        let attempt = {
            let mut sessions = state.sessions.lock().await;
            let Some(session) = sessions.get_mut(session_id) else {
                return Err(JsonRpcError::new(
                    ERR_INVALID_PARAMS,
                    format!("unknown sessionId '{session_id}'"),
                ));
            };
            try_claim_or_wait_slot(
                session,
                turn_id,
                max_queued,
                queue_timeout,
                &mut queued_slot_held,
                &mut drain_deadline,
            )?
        };

        let (wait_notify, wait_deadline) = match attempt {
            SlotAttempt::Claimed(plan) => return Ok(*plan),
            SlotAttempt::Wait { notify, deadline } => (notify, deadline),
        };

        let notified = wait_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let already_idle = {
            let sessions = state.sessions.lock().await;
            sessions
                .get(session_id)
                .is_some_and(|s| !s.lifecycle.is_active() && s.active_turn.is_none())
        };
        if already_idle {
            continue;
        }

        if tokio::time::timeout_at(wait_deadline, notified)
            .await
            .is_err()
        {
            release_queued_slot_on_timeout(state, session_id, queued_slot_held).await;
            return Err(JsonRpcError::new(
                ERR_INVALID_PARAMS,
                "previous turn did not finish draining before timeout; please retry",
            ));
        }
    }
}

/// Releases the per-session turn lock and wakes any bounded waiter.
pub(super) async fn release_turn_slot(state: &Arc<ServerState>, session_id: &SessionId) {
    let mut sessions = state.sessions.lock().await;
    if let Some(session) = sessions.get_mut(session_id) {
        session.lifecycle = TurnLifecycle::Idle;
        session.active_turn = None;
        session.turn_released.notify_waiters();
    }
}
