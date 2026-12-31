// SPDX-License-Identifier: AGPL-3.0-only

//! Exclusive per-session turn slot reservation with bounded "Send now"
//! cancel-drain waiting and optional FIFO prompt queuing.

use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

use kat0_nexus_core::capabilities::TraceParent;
use kat0_nexus_core::jsonrpc::{ERR_INTERNAL, ERR_INVALID_PARAMS, JsonRpcError};
use kat0_nexus_core::permissions::WorkspaceRootSet;
use kat0_nexus_core::runtime::{ModelDescriptor, NativeSessionHandle, PromptImage, PromptResource};
use kat0_nexus_core::session::{SessionId, TurnId};
use tokio::sync::oneshot;
use tokio::time::Instant;

use super::super::state::{LogicalSessionState, QueuedPrompt, ServerState, TurnLifecycle};

/// Bounded drain window for "Send now" (`session/cancel` -> immediate `session/prompt`).
const CANCEL_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

pub(super) struct ReservedTurnPlan {
    pub(super) workspace_roots: WorkspaceRootSet,
    pub(super) model: ModelDescriptor,
    pub(super) service_tier_for_turn: Option<String>,
    pub(super) context_window: Option<String>,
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

fn is_idle(session: &LogicalSessionState) -> bool {
    !session.lifecycle.is_active() && session.active_turn.is_none()
}

fn claim_slot(
    session: &mut LogicalSessionState,
    turn_id: &TurnId,
    cancelled: &CancellationToken,
) -> Result<ReservedTurnPlan, JsonRpcError> {
    let Some(model) = session.selection.model.clone() else {
        wake_next_prompt(session);
        return Err(JsonRpcError::new(
            ERR_INTERNAL,
            "no available runtime models discovered for this session",
        ));
    };
    let workspace_roots =
        WorkspaceRootSet::new(session.cwd.clone(), session.additional_roots.clone()).map_err(
            |_| {
                wake_next_prompt(session);
                JsonRpcError::new(ERR_INTERNAL, "invalid workspace roots")
            },
        )?;
    session.reserved_cancellation = Some(cancelled.clone());
    session.lifecycle = TurnLifecycle::Running {
        turn_id: turn_id.clone(),
    };
    Ok(ReservedTurnPlan {
        workspace_roots,
        existing_native: session.native_sessions.get(&model.runtime_id).cloned(),
        service_tier_for_turn: session
            .selection
            .fast_mode
            .then(|| model.fast_mode.as_ref().map(|cap| cap.tier_id.clone()))
            .flatten(),
        context_window: session.selection.context_window.clone().filter(|value| {
            model
                .context_window_options
                .iter()
                .any(|window| &window.id == value)
        }),
        model,
        reasoning: session.selection.reasoning.clone(),
        mode: session.selection.mode.clone(),
        compression_enabled: session.selection.compression_enabled,
        force_fresh_handoff: std::mem::take(&mut session.selection.force_fresh_handoff),
    })
}

fn enqueue_prompt(
    session: &mut LogicalSessionState,
    turn_id: &TurnId,
    max_queued: usize,
    queue_timeout: Duration,
) -> Result<(oneshot::Receiver<()>, Instant), JsonRpcError> {
    let cancelling = session.lifecycle.is_cancelling();
    if max_queued == 0 && !cancelling {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            "a turn is already running for this session",
        ));
    }
    // Keep the immediate follow-up to session/cancel available with queuing disabled.
    if session.queued_prompts.len() >= max_queued.max(1) {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            format!("session prompt queue is full (max_queued_prompts = {max_queued})"),
        ));
    }
    let timeout = if cancelling {
        CANCEL_DRAIN_TIMEOUT
    } else {
        queue_timeout
    };
    let (ready, wait) = oneshot::channel();
    session.queued_prompts.push_back(QueuedPrompt {
        turn_id: turn_id.clone(),
        ready: Some(ready),
    });
    Ok((wait, Instant::now() + timeout))
}

fn wake_next_prompt(session: &mut LogicalSessionState) {
    while let Some(prompt) = session.queued_prompts.front_mut() {
        let Some(ready) = prompt.ready.take() else {
            return; // The head already has permission to claim the slot.
        };
        if ready.send(()).is_ok() {
            return;
        }
        session.queued_prompts.pop_front();
    }
}

fn unknown_session(session_id: &SessionId) -> JsonRpcError {
    JsonRpcError::new(
        ERR_INVALID_PARAMS,
        format!("unknown sessionId '{session_id}'"),
    )
}

/// Registers the prompt in request order, then waits for the exclusive turn slot.
pub(super) async fn reserve_turn_slot(
    state: &Arc<ServerState>,
    session_id: &SessionId,
    turn_id: &TurnId,
    registered: oneshot::Sender<()>,
    cancelled: Arc<CancellationToken>,
) -> Result<Option<ReservedTurnPlan>, JsonRpcError> {
    let mut claimed = None;
    let queued = state.session_registry.with_session(session_id, |session| {
        if cancelled.is_cancelled() {
            return Ok(None);
        }
        if is_idle(session) && session.queued_prompts.is_empty() {
            claimed = Some(claim_slot(session, turn_id, &cancelled)?);
            let _ = registered.send(());
            return Ok(None);
        }
        let queued = enqueue_prompt(
            session,
            turn_id,
            state.config.session.max_queued_prompts,
            Duration::from_secs(state.config.orchestrator.turn_max_timeout_secs),
        )?;
        let _ = registered.send(());
        Ok::<_, JsonRpcError>(Some(queued))
    });
    let Some(queued) = queued else {
        return if cancelled.is_cancelled() {
            Ok(None)
        } else {
            Err(unknown_session(session_id))
        };
    };
    let Some((wait, deadline)) = queued? else {
        return Ok(claimed);
    };

    let ready = tokio::select! {
        biased;
        () = cancelled.cancelled() => None,
        ready = tokio::time::timeout_at(deadline, wait) => Some(ready),
    };
    let result = state.session_registry.with_session(session_id, |session| {
        if cancelled.is_cancelled() {
            session
                .queued_prompts
                .retain(|prompt| &prompt.turn_id != turn_id);
            if is_idle(session) {
                wake_next_prompt(session);
            }
            return Ok(None);
        }
        match ready {
            Some(Ok(Ok(())))
                if session
                    .queued_prompts
                    .front()
                    .is_some_and(|head| &head.turn_id == turn_id) =>
            {
                session.queued_prompts.pop_front();
                claim_slot(session, turn_id, &cancelled).map(Some)
            }
            Some(Ok(_)) => Err(unknown_session(session_id)),
            Some(Err(_)) | None => {
                session
                    .queued_prompts
                    .retain(|prompt| &prompt.turn_id != turn_id);
                if is_idle(session) {
                    wake_next_prompt(session);
                }
                Err(JsonRpcError::new(
                    ERR_INVALID_PARAMS,
                    "previous turn did not finish draining before timeout; please retry",
                ))
            }
        }
    });
    result.unwrap_or_else(|| {
        if cancelled.is_cancelled() {
            Ok(None)
        } else {
            Err(unknown_session(session_id))
        }
    })
}

/// Releases the per-session turn lock and wakes the head of the prompt queue.
pub(super) fn release_turn_slot(
    state: &Arc<ServerState>,
    session_id: &SessionId,
    finished_turn: &TurnId,
) {
    state.session_registry.with_session(session_id, |session| {
        if matches!(&session.lifecycle,
            TurnLifecycle::Running { turn_id } | TurnLifecycle::Cancelling { turn_id }
            if turn_id == finished_turn
        ) {
            session.lifecycle = TurnLifecycle::Idle;
            if let Some(active) = session.active_turn.take() {
                active.cancelled.cancel();
            }
            session.reserved_cancellation = None;
            wake_next_prompt(session);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AcpServer;
    use crate::config_options::SessionSelection;
    use kat0_nexus_core::config::NexusConfig;
    use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
    use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
    use kat0_nexus_core::session::RuntimeId;
    use kat0_nexus_runtimes::AgentRegistry;
    use kat0_nexus_store::AsyncSqliteStore;
    use tokio::sync::mpsc;

    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn concurrent_waiters_claim_the_slot_in_registration_order()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut config = NexusConfig::default();
        config.session.max_queued_prompts = 3;
        let tracer = WireTracer::new(false, 512, SecretRedactor::default())?;
        let server = AcpServer::new(
            config,
            AsyncSqliteStore::open_in_memory().await?,
            AgentRegistry::with_adapters(Vec::new(), 0, None),
            SecretRedactor::default(),
            tracer,
        );
        let state = &server.state;
        let session_id = SessionId::new("fifo-session")?;
        let root = tempfile::tempdir()?;
        let cwd = CanonicalWorkspaceRoot::new(root.path().canonicalize()?.to_string_lossy())?;
        let mut session = LogicalSessionState::new(
            cwd,
            SessionSelection {
                model: Some(ModelDescriptor {
                    fast_mode: None,
                    context_window_options: Vec::new(),
                    runtime_id: RuntimeId::new("test")?,
                    provider: "test".to_owned(),
                    model_id: "test".to_owned(),
                    display_name: "test".to_owned(),
                    reasoning_options: Vec::new(),
                    default_reasoning: None,
                    context_window_tokens: None,
                }),
                reasoning: None,
                mode: None,
                permission_mode: Default::default(),
                fast_mode: false,
                context_window: None,
                compression_enabled: false,
                force_fresh_handoff: false,
            },
            false,
            &state.cancellation,
        );
        session.lifecycle = TurnLifecycle::Running {
            turn_id: TurnId::new("initial")?,
        };
        state
            .register_test_session(session_id.clone(), session)
            .await
            .map_err(|err| err.message)?;

        let (claimed, mut order) = mpsc::channel(3);
        let mut tasks = Vec::new();
        for position in 1..=3 {
            let turn_id = TurnId::new(format!("turn-{position}"))?;
            let (registered, registration) = oneshot::channel();
            let (advance, released) = oneshot::channel();
            let (state, session_id, claimed) =
                (Arc::clone(state), session_id.clone(), claimed.clone());
            let task = tokio::spawn(async move {
                assert!(
                    reserve_turn_slot(
                        &state,
                        &session_id,
                        &turn_id,
                        registered,
                        Arc::new(CancellationToken::new())
                    )
                    .await
                    .is_ok()
                );
                assert!(claimed.send(position).await.is_ok());
                assert!(released.await.is_ok());
                release_turn_slot(&state, &session_id, &turn_id);
            });
            registration.await?;
            tasks.push((advance, task));
        }
        release_turn_slot(state, &session_id, &TurnId::new("initial")?);
        for (position, (advance, task)) in tasks.into_iter().enumerate() {
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), order.recv()).await?,
                Some(position + 1),
            );
            assert!(advance.send(()).is_ok());
            task.await?;
        }
        Ok(())
    }

    // E4 P-7 (C): a finished turn cuts the MCP calls and elicitations that
    // still hold its token, while the session and its MCP binding survive.
    #[tokio::test]
    async fn releasing_the_slot_cancels_the_finished_turn_but_not_its_session()
    -> Result<(), Box<dyn std::error::Error>> {
        let server = AcpServer::new(
            NexusConfig::default(),
            AsyncSqliteStore::open_in_memory().await?,
            AgentRegistry::with_adapters(Vec::new(), 0, None),
            SecretRedactor::default(),
            WireTracer::new(false, 512, SecretRedactor::default())?,
        );
        let state = &server.state;
        let session_id = SessionId::new("finished-turn")?;
        let root = tempfile::tempdir()?;
        let cwd = CanonicalWorkspaceRoot::new(root.path().canonicalize()?.to_string_lossy())?;
        let mut session = LogicalSessionState::new(
            cwd,
            SessionSelection::initial(&Default::default(), "codex", false),
            false,
            &state.cancellation,
        );
        let runtime_id = RuntimeId::new("codex")?;
        let turn = CancellationToken::new();
        let mcp_call = turn.child_token();
        let binding = session.cancellation.child_token();
        session.lifecycle = TurnLifecycle::Running {
            turn_id: TurnId::new("turn-1")?,
        };
        session.active_turn = Some(crate::server::ActiveTurn {
            model_id: "test".to_owned(),
            runtime_id: runtime_id.clone(),
            native_session: NativeSessionHandle {
                runtime_id,
                native_session_id: "native-1".to_owned(),
            },
            cancelled: turn.clone(),
        });
        state
            .register_test_session(session_id.clone(), session)
            .await
            .map_err(|err| err.message)?;

        // A stale turn from a closed and reopened id must not release the current one.
        release_turn_slot(state, &session_id, &TurnId::new("stale-turn")?);
        assert!(!turn.is_cancelled());
        {
            state
                .session_registry
                .with_session(&session_id, |session| {
                    assert!(session.active_turn.is_some());
                    assert!(matches!(
                        &session.lifecycle,
                        TurnLifecycle::Running { turn_id } if turn_id.as_str() == "turn-1"
                    ));
                })
                .ok_or("missing session")?;
        }

        release_turn_slot(state, &session_id, &TurnId::new("turn-1")?);

        assert!(turn.is_cancelled());
        assert!(mcp_call.is_cancelled());
        assert!(!binding.is_cancelled());
        state
            .session_registry
            .with_session(&session_id, |session| {
                assert!(session.active_turn.is_none());
                assert!(!session.cancellation.is_cancelled());
                assert!(matches!(session.lifecycle, TurnLifecycle::Idle));
            })
            .ok_or("missing session")?;
        Ok(())
    }
}
