// SPDX-License-Identifier: AGPL-3.0-only

//! Session configuration mutations (`session/set_config_option`, `session/set_mode`),
//! cascading cancellation (`session/cancel`), and hot workspace revocation.

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, PoisonError};

use agent_client_protocol::v1::schema::{
    CurrentModeUpdate, SessionId as AcpSessionId, SessionNotification, SessionUpdate,
};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::{
    ERR_INTERNAL, ERR_INVALID_PARAMS, JsonRpcError, build_notification,
};
use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
use kat0_nexus_core::runtime::{NativeSessionHandle, SessionConfigRequest};
use kat0_nexus_core::session::{RuntimeId, RuntimeSessionStatus, SessionId};
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_runtimes::UnifiedCatalog;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::config_options::{
    CONFIG_ID_COMPRESSION, CONFIG_ID_CONTEXT_WINDOW, CONFIG_ID_FAST_MODE, CONFIG_ID_FRESH_HANDOFF,
    CONFIG_ID_MODE, CONFIG_ID_PERMISSION_MODE, SessionSelection, build_config_options_json,
};
use crate::errors::core_to_rpc;

use super::prompt_content::canonicalize_cwd;
use super::state::ServerState;

#[derive(Debug, Clone, Copy)]
enum ConfigMutationValue<'a> {
    Str(&'a str),
    Bool(bool),
}

pub(super) async fn handle_set_config_option(
    state: &Arc<ServerState>,
    out_tx: &mpsc::Sender<Value>,
    params: Value,
) -> Result<Value, JsonRpcError> {
    let raw_session_id = require_string_param(&params, "sessionId")?;
    let config_id = require_string_param(&params, "configId")?;
    let value = match params.get("value") {
        Some(Value::String(s)) => ConfigMutationValue::Str(s.as_str()),
        Some(Value::Bool(b)) => ConfigMutationValue::Bool(*b),
        _ => {
            return Err(JsonRpcError::new(
                ERR_INVALID_PARAMS,
                "missing string or boolean 'value'",
            ));
        }
    };

    let updated_options =
        apply_config_option_mutation(state, out_tx, raw_session_id, config_id, value).await?;
    Ok(json!({ "configOptions": updated_options }))
}

pub(super) async fn handle_set_mode(
    state: &Arc<ServerState>,
    out_tx: &mpsc::Sender<Value>,
    params: Value,
) -> Result<Value, JsonRpcError> {
    let raw_session_id = require_string_param(&params, "sessionId")?;
    let mode_id = require_string_param(&params, "modeId")?;

    let _ = apply_config_option_mutation(
        state,
        out_tx,
        raw_session_id,
        CONFIG_ID_MODE,
        ConfigMutationValue::Str(mode_id),
    )
    .await?;
    Ok(json!({}))
}

fn require_string_param<'a>(params: &'a Value, field: &str) -> Result<&'a str, JsonRpcError> {
    params
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| JsonRpcError::new(ERR_INVALID_PARAMS, format!("missing string '{field}'")))
}

async fn validate_config_candidate(
    state: &ServerState,
    catalog: &UnifiedCatalog,
    session_id: &SessionId,
    config_id: &str,
    value: ConfigMutationValue<'_>,
) -> Result<(SessionSelection, Option<NativeSessionHandle>), JsonRpcError> {
    let is_local_toggle = matches!(
        config_id,
        CONFIG_ID_COMPRESSION
            | CONFIG_ID_FRESH_HANDOFF
            | CONFIG_ID_PERMISSION_MODE
            | CONFIG_ID_FAST_MODE
            | CONFIG_ID_CONTEXT_WINDOW
    );
    let sessions = state.sessions.lock().await;
    let Some(session) = sessions.get(session_id) else {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            format!("unknown sessionId '{session_id}'"),
        ));
    };
    if session.lifecycle.is_active() || session.active_turn.is_some() {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            "cannot switch model, mode, or runtime while a turn is active; cancel first",
        ));
    }
    let mut candidate = session.selection.clone();
    match value {
        ConfigMutationValue::Str(s) => candidate.apply(catalog, config_id, s),
        ConfigMutationValue::Bool(b) => candidate.apply_bool(config_id, b),
    }
    .map_err(|msg| JsonRpcError::new(ERR_INVALID_PARAMS, msg))?;
    let native = if is_local_toggle {
        None
    } else {
        candidate
            .model
            .as_ref()
            .and_then(|m| session.native_sessions.get(&m.runtime_id))
            .cloned()
    };
    Ok((candidate, native))
}

async fn sync_config_to_existing_native(
    state: &Arc<ServerState>,
    session_id: &SessionId,
    candidate_selection: &mut SessionSelection,
    existing_native: Option<&NativeSessionHandle>,
) -> Result<Option<NativeSessionHandle>, JsonRpcError> {
    let (Some(target_model), Some(native_handle)) =
        (candidate_selection.model.as_ref(), existing_native)
    else {
        return Ok(None);
    };
    let Some(adapter) = state.registry.adapter(&target_model.runtime_id) else {
        return Ok(None);
    };

    match adapter
        .configure_session(
            session_id,
            native_handle,
            SessionConfigRequest {
                sandbox: None,
                model_id: &target_model.model_id,
                reasoning_effort: candidate_selection.reasoning.as_deref(),
                mode_id: candidate_selection.mode.as_deref(),
            },
        )
        .await
    {
        Ok(confirmed) => {
            if confirmed.verified_by_runtime {
                candidate_selection.reasoning = confirmed.reasoning_effort;
                candidate_selection.mode = confirmed.confirmed_mode_id;
            }
            Ok(None)
        }
        Err(CoreError::NativeSessionLost(reason)) => {
            let safe_reason = state.redactor.redact(&reason);
            tracing::warn!(
                "native session '{}' lost during config switch for runtime '{}': {}; evicting stale handle for next-turn reconstruction",
                native_handle.native_session_id,
                target_model.runtime_id,
                safe_reason
            );
            state
                .store
                .upsert_runtime_session(
                    session_id.clone(),
                    native_handle.clone(),
                    RuntimeSessionStatus::Lost,
                    now_epoch_ms(),
                )
                .await
                .map_err(|err| core_to_rpc(&err, &state.redactor))?;
            Ok(Some(native_handle.clone()))
        }
        Err(err) => Err(JsonRpcError::new(
            ERR_INTERNAL,
            format!("runtime rejected model/reasoning/mode switch: {err}"),
        )),
    }
}

async fn commit_config_candidate(
    state: &ServerState,
    catalog: &UnifiedCatalog,
    session_id: &SessionId,
    config_id: &str,
    candidate_selection: SessionSelection,
    lost_native: Option<&NativeSessionHandle>,
) -> Result<(Vec<Value>, Option<String>, Option<String>), JsonRpcError> {
    let negotiated_caps = *state.client_capabilities.read().await;
    let mut sessions = state.sessions.lock().await;
    let Some(session) = sessions.get_mut(session_id) else {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            format!("unknown sessionId '{session_id}'"),
        ));
    };
    if session.lifecycle.is_active() || session.active_turn.is_some() {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            "cannot switch model, mode, or runtime while a turn is active; cancel first",
        ));
    }
    if let Some(lost) = lost_native
        && session
            .native_sessions
            .get(&lost.runtime_id)
            .is_some_and(|h| h.native_session_id == lost.native_session_id)
    {
        session.native_sessions.remove(&lost.runtime_id);
        session.last_announced_model = None;
        if let Some(perm_mgr) = state.permission_manager() {
            perm_mgr.revoke_step_outputs(session_id).await;
        }
    }
    let prev_mode = session.selection.mode.clone();
    let next_mode = candidate_selection.mode.clone();
    tracing::info!(
        session_id = %session_id,
        config_id = %config_id,
        mode = ?candidate_selection.mode,
        model = ?candidate_selection.model.as_ref().map(|m| m.qualified_id()),
        "applied ACP session config option"
    );
    if config_id == CONFIG_ID_PERMISSION_MODE
        && let Some(manager) = state.permission_manager()
    {
        manager
            .authority
            .set_session_mode(session_id.clone(), candidate_selection.permission_mode);
    }
    session.selection = candidate_selection;
    Ok((
        build_config_options_json(catalog, &session.selection, negotiated_caps),
        prev_mode,
        next_mode,
    ))
}

async fn emit_config_updates(
    out_tx: &mpsc::Sender<Value>,
    session_id: &SessionId,
    config_id: &str,
    updated_options: &[Value],
    previous_mode: Option<&str>,
    active_mode: Option<String>,
) {
    let _ = out_tx
        .send(build_notification(
            "session/update",
            json!({
                "sessionId": session_id.as_str(),
                "update": {
                    "sessionUpdate": "config_option_update",
                    "configOptions": updated_options,
                }
            }),
        ))
        .await;

    if (config_id == CONFIG_ID_MODE || active_mode.as_deref() != previous_mode)
        && let Some(mode_id) = active_mode
    {
        let mode_notif = SessionNotification::new(
            AcpSessionId::new(session_id.as_str()),
            SessionUpdate::CurrentModeUpdate(CurrentModeUpdate::new(mode_id)),
        );
        if let Ok(mode_val) = serde_json::to_value(&mode_notif) {
            let _ = out_tx
                .send(build_notification("session/update", mode_val))
                .await;
        }
    }
}

async fn apply_config_option_mutation(
    state: &Arc<ServerState>,
    out_tx: &mpsc::Sender<Value>,
    raw_session_id: &str,
    config_id: &str,
    value: ConfigMutationValue<'_>,
) -> Result<Vec<Value>, JsonRpcError> {
    let session_id = SessionId::new(raw_session_id)
        .map_err(|err| JsonRpcError::new(ERR_INVALID_PARAMS, err.to_string()))?;
    let catalog = state.catalog.current(&state.registry).await;

    let (mut candidate_selection, existing_native) =
        validate_config_candidate(state, &catalog, &session_id, config_id, value).await?;
    let lost_native = sync_config_to_existing_native(
        state,
        &session_id,
        &mut candidate_selection,
        existing_native.as_ref(),
    )
    .await?;
    let (updated_options, previous_mode, active_mode) = commit_config_candidate(
        state,
        &catalog,
        &session_id,
        config_id,
        candidate_selection,
        lost_native.as_ref(),
    )
    .await?;

    emit_config_updates(
        out_tx,
        &session_id,
        config_id,
        &updated_options,
        previous_mode.as_deref(),
        active_mode,
    )
    .await;
    Ok(updated_options)
}

async fn cancel_sessions_and_handles(
    state: &ServerState,
    session_ids: &[SessionId],
    active_handles: Vec<(SessionId, RuntimeId, NativeSessionHandle)>,
) {
    if let Some(broker) = state.elicitation_broker() {
        for sid in session_ids {
            broker.cancel_session_elicitations(sid).await;
        }
    }
    for (sid, runtime_id, native_session) in active_handles {
        if let Some(adapter) = state.registry.adapter(&runtime_id) {
            let _ = adapter.cancel_turn(&sid, &native_session).await;
        }
    }
}

/// Cancels prompts read for `targets` but not yet registered in their session.
///
/// Callers hold the sessions lock, so a prompt read concurrently is either
/// already listed here or will observe the post-cancellation session state.
fn cancel_pending_prompts(state: &ServerState, targets: &[SessionId]) {
    let mut pending = state
        .pending_prompts
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    pending.retain(|(id, token)| {
        let Some(token) = token.upgrade() else {
            return false;
        };
        if targets.contains(id) {
            token.cancel();
            return false;
        }
        true
    });
}

pub(super) async fn cancel_session(state: &ServerState, target_ids: &[SessionId]) {
    let active_handles: Vec<(SessionId, RuntimeId, NativeSessionHandle)> = {
        let mut sessions = state.sessions.lock().await;
        cancel_pending_prompts(state, target_ids);
        let mut handles = Vec::new();
        for sid in target_ids {
            if let Some(manager) = state.permission_manager() {
                manager.cancel_session_permissions(sid);
            }
            if let Some(s) = sessions.get_mut(sid) {
                s.lifecycle.mark_cancelling();
                s.queued_prompts.clear();
                if let Some(token) = &s.reserved_cancellation {
                    token.cancel();
                }
                if let Some(t) = s.active_turn.as_ref() {
                    t.cancelled.cancel();
                    handles.push((sid.clone(), t.runtime_id.clone(), t.native_session.clone()));
                }
            }
        }
        handles
    };

    cancel_sessions_and_handles(state, target_ids, active_handles).await;
}

pub(super) async fn handle_workspace_revoke_notification(
    state: &Arc<ServerState>,
    params: Value,
) -> bool {
    let Some(raw_path) = params
        .get("workspaceRoot")
        .or_else(|| params.get("path"))
        .and_then(Value::as_str)
    else {
        return true;
    };
    let Ok(root) = canonicalize_cwd(Path::new(raw_path)).await else {
        return true;
    };
    if let Err(err) = revoke_workspace_hot(state, &root).await {
        tracing::warn!(
            "workspace hot revocation failed for '{}': {}",
            root.as_str(),
            state.redactor.redact(&err.to_string())
        );
        return false;
    }
    true
}

pub(super) async fn revoke_workspace_hot(
    state: &Arc<ServerState>,
    root: &CanonicalWorkspaceRoot,
) -> Result<bool, CoreError> {
    let permission_manager = state.permission_manager();
    if let Some(manager) = &permission_manager {
        manager.cancel_root_permissions(root);
    }
    let (revoked_sessions, active_handles): (
        Vec<SessionId>,
        Vec<(SessionId, RuntimeId, NativeSessionHandle)>,
    ) = {
        let mut sessions = state.sessions.lock().await;
        let affected_ids: HashSet<_> = sessions
            .iter()
            .filter(|(_, session)| {
                std::iter::once(&session.cwd)
                    .chain(&session.additional_roots)
                    .any(|cwd| cwd == root || root.strictly_contains_lexical(cwd.as_str()))
            })
            .flat_map(|(sid, _)| {
                std::iter::once(sid.clone()).chain(state.subagents.descendants_of(sid))
            })
            .collect();
        let sids: Vec<_> = affected_ids.into_iter().collect();
        cancel_pending_prompts(state, &sids);
        let mut handles = Vec::new();
        for sid in &sids {
            if let Some(session) = sessions.get_mut(sid) {
                // Native adapters apply the sandbox at session startup. Force a new
                // native session so a queued prompt cannot reuse the old policy.
                session.native_sessions.clear();
                session.lifecycle.mark_cancelling();
                session.queued_prompts.clear();
                if let Some(token) = &session.reserved_cancellation {
                    token.cancel();
                }
                if let Some(manager) = &permission_manager {
                    manager.cancel_session_permissions(sid);
                }
                if let Some(turn) = &session.active_turn {
                    turn.cancelled.cancel();
                    handles.push((
                        sid.clone(),
                        turn.runtime_id.clone(),
                        turn.native_session.clone(),
                    ));
                }
            }
        }
        (sids, handles)
    };
    let revoked = match state.permission_manager() {
        Some(perm_mgr) => perm_mgr.revoke_workspace_hot(root).await,
        None => Ok(false),
    };
    let mcp_revoked = match state.mcp_manager() {
        Some(mcp_mgr) => mcp_mgr.revoke_workspace(root).await,
        None => Ok(()),
    };

    if let Some(manager) = &permission_manager {
        for sid in &revoked_sessions {
            manager.revoke_step_outputs(sid).await;
        }
    }
    if let Some(mcp_mgr) = state.mcp_manager() {
        for sid in &revoked_sessions {
            mcp_mgr.revoke_session(sid).await;
        }
    }
    cancel_sessions_and_handles(state, &revoked_sessions, active_handles).await;
    // Reopening a logical session can load persisted native handles. Retire the
    // corresponding runtime slots so none of those handles can regain the old sandbox.
    for sid in &revoked_sessions {
        state.registry.close_session(sid).await;
    }
    mcp_revoked?;
    revoked
}
