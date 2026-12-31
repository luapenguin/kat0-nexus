// SPDX-License-Identifier: AGPL-3.0-only

//! Turn orchestration pipeline for ACP `session/prompt`:
//! reservation → drift snapshot → handoff → prompt persistence → native execution
//! (with conservative single reconstruction) → outcome & metrics persistence.

mod delivery;
mod file_verify;
mod handoff;
mod native;
mod notices;
mod persist;
mod reserve;
mod sink;
pub(crate) use sink::permission_card;

use std::sync::Arc;
use tokio_util::sync::CancellationToken;

use agent_client_protocol::v1::schema::{PromptRequest, PromptResponse, StopReason};
use kat0_nexus_core::capabilities::TraceParent;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::{
    ERR_INTERNAL, ERR_INVALID_PARAMS, JsonRpcError, build_response_err, build_response_ok,
};
use kat0_nexus_core::permissions::WorkspaceRootSet;
use kat0_nexus_core::runtime::{PromptImage, PromptResource};
use kat0_nexus_core::session::{SessionId, TurnId, TurnState};
use kat0_nexus_core::time::now_epoch_ms;
use serde_json::{Map, Value};
use tokio::sync::{mpsc, oneshot};

use crate::commands::{execute_local_command, parse_local_command};
use crate::errors::{core_to_rpc, core_to_rpc_with_config};
use crate::session_lifecycle::maybe_auto_title_session;
use crate::updates::emit_state_update;

use super::prompt_content::{extract_prompt_content, random_id_nonce};
use super::state::ServerState;

use self::handoff::{HandoffBuildRequest, build_handoff_if_needed, persist_handoff_event};
use self::native::{
    ExecutedTurn, PrepareNativeSessionRequest, TurnExecutionRequest, emit_model_banner_if_changed,
    ensure_or_reconstruct_native_session, run_turn_with_single_reconstruction, set_active_turn,
    turn_response_label,
};
use self::notices::emit_runtime_turn_error_notice;
use self::persist::{
    TurnOutcomePersistence, capture_and_record_workspace_drift, emit_turn_usage_update,
    persist_turn_outcomes, persist_user_prompt_with_attachments, record_turn_token_metrics,
};
use self::reserve::{PromptPayload, ReservedTurnPlan, release_turn_slot, reserve_turn_slot};

pub(super) async fn handle_session_prompt(
    state: Arc<ServerState>,
    out_tx: mpsc::Sender<Value>,
    id: Value,
    params: Value,
    registered: oneshot::Sender<()>,
    cancelled: Arc<CancellationToken>,
) {
    let result = execute_session_prompt(&state, &out_tx, params, registered, cancelled).await;
    let frame = match result {
        Ok(val) => build_response_ok(id, val),
        Err(err) => build_response_err(id, &err),
    };
    let _ = out_tx.send(frame).await;
}

async fn execute_session_prompt(
    state: &Arc<ServerState>,
    out_tx: &mpsc::Sender<Value>,
    params: Value,
    registered: oneshot::Sender<()>,
    cancelled: Arc<CancellationToken>,
) -> Result<Value, JsonRpcError> {
    if cancelled.is_cancelled() {
        return cancelled_response();
    }
    let traceparent = TraceParent::from_meta_params(&params);
    let req: PromptRequest = serde_json::from_value(params).map_err(|err| {
        JsonRpcError::new(ERR_INVALID_PARAMS, format!("invalid session/prompt: {err}"))
    })?;

    let session_id = SessionId::new(req.session_id.0.as_ref())
        .map_err(|err| JsonRpcError::new(ERR_INVALID_PARAMS, err.to_string()))?;

    let workspace_roots = state
        .session_registry
        .with_session(&session_id, |session| {
            WorkspaceRootSet::new(session.cwd.clone(), session.additional_roots.clone())
        })
        .ok_or_else(|| {
            JsonRpcError::new(
                ERR_INVALID_PARAMS,
                format!("unknown sessionId '{session_id}'"),
            )
        })?
        .map_err(|err| core_to_rpc(&err, &state.redactor))?;

    let prompt_redactor = state.redactor.snapshot();
    let (prompt_text, prompt_images, prompt_resources) = extract_prompt_content(
        &req.prompt,
        &workspace_roots,
        &state.credential_roots,
        &prompt_redactor,
    )
    .await?;
    if prompt_text.trim().is_empty() && prompt_images.is_empty() && prompt_resources.is_empty() {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            "prompt must contain at least one non-empty text, image, or embedded resource block",
        ));
    }
    let total_prompt_bytes = prompt_images
        .iter()
        .fold(prompt_text.len(), |acc, img| {
            acc.saturating_add(img.base64_len())
        })
        .saturating_add(
            prompt_resources
                .iter()
                .fold(0usize, |acc, res| acc.saturating_add(res.byte_len())),
        );
    state
        .config
        .limits
        .check_message_bytes(total_prompt_bytes)
        .map_err(|err| JsonRpcError::new(ERR_INVALID_PARAMS, err.to_string()))?;

    // Intercept local `/nexus-*` slash commands in 0 LLM tokens without touching
    // `session_events`, checkpoints, or external runtime adapters.
    if prompt_images.is_empty()
        && prompt_resources.is_empty()
        && let Some(local_cmd) = parse_local_command(&prompt_text)
    {
        if cancelled.is_cancelled() {
            return cancelled_response();
        }
        drop(cancelled);
        let result = execute_local_command(state, out_tx, &session_id, local_cmd).await;
        let _ = registered.send(());
        return result;
    }

    let turn_id = new_turn_id().map_err(|err| core_to_rpc(&err, &state.redactor))?;

    let Some(reserved) = reserve_turn_slot(
        state,
        &session_id,
        &turn_id,
        registered,
        Arc::clone(&cancelled),
    )
    .await?
    else {
        return cancelled_response();
    };
    let negotiated_caps = *state.client_capabilities.read().await;
    emit_state_update(negotiated_caps, out_tx, &session_id, "running").await;

    let result = execute_reserved_prompt(
        state,
        out_tx,
        session_id.clone(),
        turn_id.clone(),
        reserved,
        PromptPayload {
            text: prompt_text,
            images: prompt_images,
            resources: prompt_resources,
            traceparent,
        },
    )
    .await;

    release_turn_slot(state, &session_id, &turn_id);
    emit_state_update(negotiated_caps, out_tx, &session_id, "idle").await;
    result
}

fn cancelled_response() -> Result<Value, JsonRpcError> {
    serde_json::to_value(PromptResponse::new(StopReason::Cancelled))
        .map_err(|err| JsonRpcError::new(ERR_INTERNAL, format!("serialize error: {err}")))
}

/// Creates a turn identifier that stays unique across restarts and processes
/// sharing the store.
fn new_turn_id() -> Result<TurnId, CoreError> {
    TurnId::new(format!("turn-{}-{}", now_epoch_ms(), random_id_nonce()?))
}

async fn execute_reserved_prompt(
    state: &Arc<ServerState>,
    out_tx: &mpsc::Sender<Value>,
    session_id: SessionId,
    turn_id: TurnId,
    plan: ReservedTurnPlan,
    payload: PromptPayload,
) -> Result<Value, JsonRpcError> {
    let Some(adapter) = state.registry.adapter(&plan.model.runtime_id) else {
        return Err(JsonRpcError::new(
            ERR_INTERNAL,
            format!(
                "runtime adapter '{}' is not registered",
                plan.model.runtime_id
            ),
        ));
    };

    if let Some(ref tp) = payload.traceparent {
        tracing::debug!(
            session_id = %session_id,
            turn_id = turn_id.as_str(),
            runtime = %plan.model.runtime_id,
            traceparent = %tp,
            "starting ACP turn with propagated W3C traceparent"
        );
    }

    // 1. Capture workspace drift snapshot at turn boundary and record WorkspaceDiff on change.
    let active_workspace = capture_and_record_workspace_drift(
        state,
        &session_id,
        &turn_id,
        &plan.model.runtime_id,
        Some(&plan.model.model_id),
        plan.workspace_roots.primary(),
    )
    .await?;

    // 2. Build incremental handoff from confirmed checkpoint BEFORE appending current prompt.
    let mut active_handoff = build_handoff_if_needed(
        state,
        out_tx,
        HandoffBuildRequest {
            roots: Some(&plan.workspace_roots),
            session_id: &session_id,
            runtime_id: &plan.model.runtime_id,
            prompt_text: &payload.text,
            active_workspace: active_workspace.as_ref(),
            force_reconstruct: plan.force_fresh_handoff,
            ignore_checkpoint: plan.existing_native.is_none() || plan.force_fresh_handoff,
            compression_enabled: plan.compression_enabled,
            exclude_event_id: None,
        },
    )
    .await?;
    if let Some((pkg, _)) = &active_handoff {
        persist_handoff_event(
            state,
            &session_id,
            &turn_id,
            &plan.model.runtime_id,
            &plan.model.model_id,
            pkg,
        )
        .await?;
    }

    // 3. Persist attached images/resources and redacted UserPrompt event.
    let user_prompt_event =
        persist_user_prompt_with_attachments(state, &session_id, &turn_id, &plan.model, &payload)
            .await?;
    maybe_auto_title_session(state, out_tx, &session_id, &payload.text).await;
    let stream_message_id = format!("msg-ev-{}", user_prompt_event.event_id.0);

    #[cfg(feature = "acp-unstable-v2")]
    {
        let caps = *state.client_capabilities.read().await;
        if let Some(cursor_id) = crate::unstable_v2::emit_fork_cursor_update(
            caps,
            out_tx,
            &session_id,
            user_prompt_event.event_id,
            &stream_message_id,
        )
        .await
        {
            state.session_registry.with_session(&session_id, |session| {
                session
                    .fork_cursors
                    .insert(cursor_id, user_prompt_event.event_id);
            });
        }
    }

    // 4. Obtain or start the native runtime session and confirm active model/reasoning/mode.
    let prepared = ensure_or_reconstruct_native_session(
        PrepareNativeSessionRequest {
            state,
            out_tx,
            adapter: adapter.as_ref(),
            session_id: &session_id,
            turn_id: &turn_id,
            plan: &plan,
            prompt_text: &payload.text,
            active_workspace: active_workspace.as_ref(),
            user_prompt_event_id: user_prompt_event.event_id,
        },
        &mut active_handoff,
    )
    .await?;

    if set_active_turn(state, &session_id, &plan.model, &prepared.native_session) {
        let _ = adapter
            .cancel_turn(&session_id, &prepared.native_session)
            .await;
        return cancelled_response();
    }

    let turn_redactor = state.redactor.snapshot();
    emit_model_banner_if_changed(
        state,
        out_tx,
        &session_id,
        &plan.model,
        &prepared,
        active_handoff.as_ref().map(|(pkg, _)| pkg.reconstructed),
        &turn_redactor,
    )
    .await;

    let label = turn_response_label(
        state,
        &plan.model.runtime_id,
        &prepared.effective_model_id,
        &turn_redactor,
    )
    .await;

    // 5. Execute turn with conservative single reconstruction on NativeSessionLost.
    let prompt_images: Arc<[PromptImage]> = Arc::from(payload.images);
    let prompt_resources: Arc<[PromptResource]> = Arc::from(payload.resources);
    let selected_context_window = plan.context_window.clone();
    let exec_result = run_turn_with_single_reconstruction(
        TurnExecutionRequest {
            state,
            out_tx,
            adapter: adapter.as_ref(),
            session_id: &session_id,
            turn_id: &turn_id,
            workspace_roots: &plan.workspace_roots,
            model: &plan.model,
            reasoning: plan.reasoning,
            service_tier_for_turn: plan.service_tier_for_turn,
            context_window: plan.context_window,
            effective_mode: prepared.effective_mode,
            compression_enabled: plan.compression_enabled,
            active_workspace: active_workspace.as_ref(),
            user_prompt_event_id: user_prompt_event.event_id,
            stream_message_id,
            label,
            prompt_text: payload.text,
            prompt_images,
            prompt_resources,
            traceparent: payload.traceparent,
            turn_redactor: &turn_redactor,
            native_session: prepared.native_session,
        },
        &mut active_handoff,
    )
    .await?;

    let Some(ExecutedTurn {
        outcome,
        activity,
        delivery,
    }) = exec_result
    else {
        return cancelled_response();
    };

    let effective_model_id = outcome
        .confirmed_model_id
        .clone()
        .unwrap_or_else(|| plan.model.model_id.clone());

    // 6–9. Persist reply/tool/task outcomes, advance checkpoints conservatively,
    //      record disaggregated token telemetry, and emit real usage updates.
    //      Re-snapshot the redactor so any ephemeral token minted during a
    //      mid-turn native reconstruction is guaranteed to be redacted.
    let persist_redactor = state.redactor.snapshot();
    persist_turn_outcomes(TurnOutcomePersistence {
        root: plan.workspace_roots.primary(),
        workspace: active_workspace.as_ref(),
        state,
        session_id: &session_id,
        turn_id: &turn_id,
        runtime_id: &plan.model.runtime_id,
        effective_model_id: &effective_model_id,
        user_prompt_event: &user_prompt_event,
        outcome: &outcome,
        activity: &activity,
        turn_redactor: &persist_redactor,
    })
    .await?;

    record_turn_token_metrics(
        state,
        &session_id,
        turn_id,
        &plan.model.runtime_id,
        effective_model_id,
        active_handoff,
        &outcome,
    )
    .await;

    emit_turn_usage_update(
        out_tx,
        &session_id,
        &plan.model,
        selected_context_window.as_deref(),
        &outcome,
    )
    .await;

    let stop_reason = match outcome.state {
        TurnState::Completed => StopReason::EndTurn,
        TurnState::Cancelled => StopReason::Cancelled,
        TurnState::Failed | TurnState::Uncertain | TurnState::Running => StopReason::Refusal,
    };
    // The outcome is already persisted, but the client must never take truncated
    // output for a finished turn. ACP requires `cancelled` to win after a cancel.
    if stop_reason != StopReason::Cancelled {
        delivery?;
    }

    let mut response = PromptResponse::new(stop_reason);
    if let Some(error) = outcome.error {
        if stop_reason != StopReason::Cancelled {
            let negotiated_caps = *state.client_capabilities.read().await;
            emit_runtime_turn_error_notice(
                negotiated_caps,
                out_tx,
                &session_id,
                &state.config,
                &error,
                &persist_redactor,
            )
            .await;
            return Err(core_to_rpc_with_config(
                &error,
                &state.config,
                &state.redactor,
            ));
        }
        response.meta = Some(Map::from_iter([(
            "kat0-nexus/runtimeError".to_owned(),
            Value::String(persist_redactor.redact(&error.to_string())),
        )]));
    }
    serde_json::to_value(response)
        .map_err(|err| JsonRpcError::new(ERR_INTERNAL, format!("serialize error: {err}")))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use kat0_nexus_core::config::{CompressionBackend, NexusConfig};
    use kat0_nexus_core::error::CoreError;
    use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, ProtectedCredentialRoots};
    use kat0_nexus_core::redaction::{SharedRedactor, WireTracer};
    use kat0_nexus_core::runtime::{ModelDescriptor, NativeSessionHandle};
    use kat0_nexus_core::session::{Criticality, EventKind, RuntimeId, TokenBudget};
    use kat0_nexus_core::traits::{NewSessionEvent, PromptCompressor};
    use kat0_nexus_runtimes::AgentRegistry;
    use kat0_nexus_store::AsyncSqliteStore;

    use crate::AcpServer;
    use crate::config_options::SessionSelection;
    use crate::outbound_rpc::OutboundClientRpc;
    use crate::server::LogicalSessionState;
    use crate::session_lifecycle::handle_session_close;

    use super::*;

    #[tokio::test]
    async fn workspace_memory_requires_opt_in_trust_and_existing_files()
    -> Result<(), Box<dyn std::error::Error>> {
        use kat0_nexus_core::permissions::{TrustScope, WorkspaceRootSet};
        use kat0_nexus_core::session::files::{
            FileTouchKind, FileTouchOutcome, SessionFileTouch, WorkspaceRelPath,
        };
        let dir = tempfile::tempdir()?;
        let root = CanonicalWorkspaceRoot::new(dir.path().canonicalize()?.to_string_lossy())?;
        let roots = WorkspaceRootSet::new(root.clone(), vec![])?;
        let store = AsyncSqliteStore::open_in_memory().await?;
        let redactor = SharedRedactor::default();
        let sid = SessionId::new("cold")?;
        let rt = RuntimeId::new("codex")?;
        store
            .ensure_session(sid.clone(), Some(root.clone()), 1)
            .await?;
        let file = dir.path().join("source.rs");
        std::fs::write(&file, "")?;
        store
            .remember_workspace(
                root.clone(),
                Some("abc".into()),
                vec![SessionFileTouch {
                    session_id: SessionId::new("previous")?,
                    event_id: None,
                    turn_id: TurnId::new("t")?,
                    runtime_id: rt.clone(),
                    rel_path: WorkspaceRelPath::new("source.rs")?,
                    line: None,
                    touch_kind: FileTouchKind::Edit,
                    status: FileTouchOutcome::Completed,
                    created_at_ms: now_epoch_ms(),
                }],
                redactor.snapshot(),
                32,
            )
            .await?;
        for (enabled, trust, present) in [
            (true, false, true),
            (false, true, true),
            (true, true, true),
            (true, true, false),
        ] {
            if trust {
                store
                    .set_workspace_trust(root.clone(), TrustScope::Persistent, 1)
                    .await?;
            }
            if !present {
                std::fs::remove_file(&file)?;
            }
            let mut config = NexusConfig::default();
            config.mcp.enabled = false;
            config.context.workspace_memory.enabled = enabled;
            let server = AcpServer::new(
                config,
                store.clone(),
                AgentRegistry::with_adapters(Vec::new(), 0, None),
                redactor.clone(),
                WireTracer::new(false, 512, redactor.clone())?,
            );
            let (tx, _rx) = mpsc::channel(16);
            let rpc = Arc::new(OutboundClientRpc::new(tx.clone()));
            server
                .state
                .set_services(server.start_connection_services(&tx, rpc).await);
            let result = build_handoff_if_needed(
                &server.state,
                &tx,
                HandoffBuildRequest {
                    roots: Some(&roots),
                    session_id: &sid,
                    runtime_id: &rt,
                    prompt_text: "start",
                    active_workspace: None,
                    force_reconstruct: false,
                    ignore_checkpoint: false,
                    compression_enabled: false,
                    exclude_event_id: None,
                },
            )
            .await
            .map_err(|e| e.message)?;
            assert_eq!(
                result
                    .as_ref()
                    .is_some_and(|p| p.0.rendered.contains("source.rs")),
                enabled && trust && present
            );
        }
        Ok(())
    }

    struct CountingCompressor {
        calls: Arc<AtomicUsize>,
    }

    impl PromptCompressor for CountingCompressor {
        fn compress(&self, text: &str, _budget: TokenBudget) -> Result<String, CoreError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(format!("[injected] {text}"))
        }
    }

    #[tokio::test]
    async fn acp_server_uses_injected_prompt_compressor_in_handoffs()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = AsyncSqliteStore::open_in_memory().await?;
        let registry = AgentRegistry::with_adapters(Vec::new(), 300, Some(Arc::new(store.clone())));
        let redactor = SharedRedactor::default();
        let tracer = WireTracer::new(false, 2048, redactor.clone())?;
        let calls = Arc::new(AtomicUsize::new(0));
        let mut config = NexusConfig::default();
        config.context.compression.backend = CompressionBackend::Lexical;
        let server = AcpServer::new(config, store.clone(), registry, redactor, tracer)
            .with_compressor(Arc::new(CountingCompressor {
                calls: Arc::clone(&calls),
            }));

        let sid = SessionId::new("sess-injected-comp")?;
        let rt = RuntimeId::new("codex")?;
        store.ensure_session(sid.clone(), None, 1_000).await?;
        store
            .append_event(NewSessionEvent {
                session_id: sid.clone(),
                turn_id: TurnId::new("t-1")?,
                runtime_id: rt.clone(),
                model_id: None,
                kind: EventKind::AssistantMessage,
                criticality: Criticality::Compressible,
                content: "Verbose narrative context ".repeat(40),
                created_at_ms: 1_001,
            })
            .await?;

        let (out_tx, _out_rx) = mpsc::channel::<Value>(16);
        let built = build_handoff_if_needed(
            &server.state,
            &out_tx,
            HandoffBuildRequest {
                roots: None,
                session_id: &sid,
                runtime_id: &rt,
                prompt_text: "continue",
                active_workspace: None,
                force_reconstruct: true,
                ignore_checkpoint: true,
                compression_enabled: true,
                exclude_event_id: None,
            },
        )
        .await
        .map_err(|e| e.message)?
        .ok_or("expected handoff package")?;

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(built.0.rendered.contains("[injected]"));
        Ok(())
    }

    #[tokio::test]
    async fn step_outputs_follow_the_native_session_until_it_is_revoked_or_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let redactor = SharedRedactor::default();
        let mut config = NexusConfig::default();
        config.mcp.enabled = false;
        let server = AcpServer::new(
            config,
            AsyncSqliteStore::open_in_memory().await?,
            AgentRegistry::with_adapters(Vec::new(), 0, None),
            redactor.clone(),
            WireTracer::new(false, 512, redactor)?,
        )
        .with_external_agent_paths(
            ProtectedCredentialRoots::new(Some("/home/dev".into()), Vec::new()),
            crate::ExternalAgentConfigPaths {
                codex_config: Some("/home/dev/.codex/config.toml".into()),
                ..Default::default()
            },
        )?;
        let state = &server.state;
        let (out_tx, _out_rx) = mpsc::channel::<Value>(16);
        let rpc = Arc::new(OutboundClientRpc::new(out_tx.clone()));
        state.set_services(server.start_connection_services(&out_tx, rpc).await);
        let permissions = state.permission_manager().ok_or("missing services")?;

        let temp = tempfile::tempdir()?;
        let cwd = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
        let sid = SessionId::new("sess-steps")?;
        let agy = RuntimeId::new("antigravity")?;
        let open_session = async || {
            let selection = SessionSelection::initial(&Default::default(), "test", false);
            let mut session =
                LogicalSessionState::new(cwd.clone(), selection, false, &state.cancellation);
            session.reserved_cancellation = Some(session.cancellation.child_token());
            state
                .register_test_session(sid.clone(), session)
                .await
                .map_err(|err| err.message)
        };
        let activate = async |runtime: &str, native_session: &str| {
            let runtime_id = RuntimeId::new(runtime)?;
            let model = ModelDescriptor {
                fast_mode: None,
                context_window_options: Vec::new(),
                runtime_id: runtime_id.clone(),
                provider: "Test".to_owned(),
                model_id: "test".to_owned(),
                display_name: "Test".to_owned(),
                reasoning_options: Vec::new(),
                default_reasoning: None,
                context_window_tokens: None,
            };
            let native_session = NativeSessionHandle {
                runtime_id,
                native_session_id: native_session.to_owned(),
            };
            Ok::<_, CoreError>(set_active_turn(state, &sid, &model, &native_session))
        };
        let directory = async || {
            let scope = permissions.step_output_scope(&sid, &agy).await;
            scope.map(|scope| scope.directory().to_owned())
        };

        open_session().await?;
        for native_session in ["first", "second"] {
            assert!(!activate("antigravity", native_session).await?);
            let active = directory().await.ok_or("missing scope")?;
            assert!(active.contains(&format!("/brain/{native_session}/")));
        }
        assert!(!activate("codex", "second").await?);
        assert_eq!(directory().await, None);

        activate("antigravity", "second").await?;
        crate::server::revoke_workspace_hot(state, &cwd).await?;
        assert_eq!(directory().await, None);

        state
            .session_registry
            .with_session(&sid, |session| {
                session.lifecycle = crate::server::TurnLifecycle::Idle;
                session.reserved_cancellation = Some(session.cancellation.child_token());
            })
            .ok_or("missing session")?;
        activate("antigravity", "third").await?;
        assert!(directory().await.is_some());
        handle_session_close(state, serde_json::json!({"sessionId": sid.as_str()}), None)
            .await
            .map_err(|err| err.message)?;
        assert_eq!(directory().await, None);
        assert!(activate("antigravity", "third").await?);
        assert_eq!(directory().await, None);
        Ok(())
    }
}
