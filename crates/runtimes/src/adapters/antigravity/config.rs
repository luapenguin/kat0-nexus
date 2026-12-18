// SPDX-License-Identifier: AGPL-3.0-only

//! Session configuration synchronization (`model`, `thought_level`, and `mode`)
//! for ACP v1 runtimes, with explicit verification and legacy fallbacks.

use agent_client_protocol::v1::schema::{
    NewSessionResponse, SessionConfigKind, SessionConfigOption,
};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::runtime::{ConfirmedSessionConfig, ModeOption};
use serde_json::{Value, json};

use super::catalog::{
    extract_legacy_modes, extract_modes_from_config_option, extract_reasoning_from_config_option,
    is_mode_option, is_model_option, is_reasoning_option,
};
use super::{ACP_RPC_TIMEOUT, ActiveAcpState, classify_acp_session_error};

#[derive(Debug, Clone)]
pub(super) struct AppliedAcpSessionConfig {
    pub(super) model_id: String,
    pub(super) reasoning_effort: Option<String>,
    pub(super) available_reasoning_values: Vec<String>,
    pub(super) reasoning_option_absent: bool,
    pub(super) mode_id: Option<String>,
    pub(super) mode_option_absent: bool,
    pub(super) verified_by_runtime: bool,
}

#[derive(Debug, Default, Clone)]
pub(super) struct AcpConfigSnapshot {
    pub(super) has_config_options: bool,
    pub(super) model_config_id: Option<String>,
    pub(super) current_model: Option<String>,
    pub(super) reasoning_config_id: Option<String>,
    pub(super) current_reasoning: Option<String>,
    pub(super) reasoning_values: Vec<String>,
    pub(super) mode_config_id: Option<String>,
    pub(super) current_mode: Option<String>,
    pub(super) modes: Vec<ModeOption>,
    pub(super) has_legacy_models: bool,
    pub(super) has_legacy_modes: bool,
}

#[derive(Debug, Default)]
struct PendingConfigState {
    model_id: String,
    reasoning_effort: Option<String>,
    available_reasoning: Vec<String>,
    reasoning_option_absent: bool,
    mode_id: Option<String>,
    mode_option_absent: bool,
    verified_by_runtime: bool,
}

impl PendingConfigState {
    fn from_applied(existing: Option<&AppliedAcpSessionConfig>) -> Self {
        let Some(applied) = existing else {
            return Self::default();
        };
        Self {
            model_id: applied.model_id.clone(),
            reasoning_effort: applied.reasoning_effort.clone(),
            available_reasoning: applied.available_reasoning_values.clone(),
            reasoning_option_absent: applied.reasoning_option_absent,
            mode_id: applied.mode_id.clone(),
            mode_option_absent: applied.mode_option_absent,
            verified_by_runtime: applied.verified_by_runtime,
        }
    }

    fn into_applied(self) -> AppliedAcpSessionConfig {
        AppliedAcpSessionConfig {
            model_id: self.model_id,
            reasoning_effort: self.reasoning_effort,
            available_reasoning_values: self.available_reasoning,
            reasoning_option_absent: self.reasoning_option_absent,
            mode_id: self.mode_id,
            mode_option_absent: self.mode_option_absent,
            verified_by_runtime: self.verified_by_runtime,
        }
    }

    fn apply_mode_snapshot(&mut self, active: &mut ActiveAcpState, snap: &AcpConfigSnapshot) {
        if snap.mode_config_id.is_some() {
            active.mode_config_id = snap.mode_config_id.clone();
        }
        if snap.current_mode.is_some() {
            self.mode_id = snap.current_mode.clone();
        }
        self.mode_option_absent =
            snap.mode_config_id.is_none() && !snap.has_legacy_modes && !active.uses_legacy_set_mode;
    }
}

pub(super) fn record_initial_session_snapshot(
    active: &mut ActiveAcpState,
    session_id: &str,
    raw: &Value,
) {
    let snapshot = parse_acp_config_snapshot(raw);
    if snapshot.model_config_id.is_some() {
        active.model_config_id = snapshot.model_config_id.clone();
    }
    if snapshot.reasoning_config_id.is_some() {
        active.reasoning_config_id = snapshot.reasoning_config_id.clone();
    }
    if snapshot.mode_config_id.is_some() {
        active.mode_config_id = snapshot.mode_config_id.clone();
    }
    if !snapshot.has_config_options && snapshot.has_legacy_models {
        active.uses_legacy_set_model = true;
    }
    if snapshot.mode_config_id.is_none() && snapshot.has_legacy_modes {
        active.uses_legacy_set_mode = true;
    }

    if snapshot.current_model.is_some() || snapshot.current_mode.is_some() {
        active.applied_configs.insert(
            session_id.to_owned(),
            AppliedAcpSessionConfig {
                model_id: snapshot.current_model.unwrap_or_default(),
                reasoning_effort: snapshot.current_reasoning,
                available_reasoning_values: snapshot.reasoning_values,
                reasoning_option_absent: snapshot.has_config_options
                    && snapshot.reasoning_config_id.is_none(),
                mode_id: snapshot.current_mode,
                mode_option_absent: snapshot.has_config_options
                    && snapshot.mode_config_id.is_none()
                    && !snapshot.has_legacy_modes,
                verified_by_runtime: snapshot.has_config_options,
            },
        );
    }
}

fn is_method_not_found_error(err: &CoreError) -> bool {
    match err {
        CoreError::Runtime(msg) => {
            let lower = msg.to_ascii_lowercase();
            lower.contains("-32601") || lower.contains("method not found")
        }
        _ => false,
    }
}

fn is_config_already_applied(
    applied: &AppliedAcpSessionConfig,
    requested_model_id: &str,
    requested_reasoning: Option<&str>,
    requested_mode: Option<&str>,
) -> bool {
    let model_matches = requested_model_id.is_empty() || applied.model_id == requested_model_id;
    let reasoning_matches = match requested_reasoning {
        None => true,
        Some(_) if applied.reasoning_option_absent => true,
        Some(req) if applied.reasoning_effort.as_deref() == Some(req) => true,
        Some(req)
            if !applied.available_reasoning_values.is_empty()
                && !applied.available_reasoning_values.iter().any(|v| v == req) =>
        {
            true
        }
        Some(_) => false,
    };
    let mode_matches = match requested_mode {
        None | Some("") => true,
        Some(_) if applied.mode_option_absent => true,
        Some(req) => applied.mode_id.as_deref() == Some(req),
    };
    model_matches && reasoning_matches && mode_matches
}

/// Applies `model_id` first, then a compatible `reasoning_effort`, and finally
/// `mode_id` to an open ACP native session, verifying the runtime's response
/// instead of ignoring errors.
pub(super) async fn apply_acp_session_config(
    active: &mut ActiveAcpState,
    native_session_id: &str,
    requested_model_id: &str,
    requested_reasoning: Option<&str>,
    requested_mode: Option<&str>,
) -> Result<ConfirmedSessionConfig, CoreError> {
    let existing = active.applied_configs.get(native_session_id).cloned();

    if let Some(ref applied) = existing
        && is_config_already_applied(
            applied,
            requested_model_id,
            requested_reasoning,
            requested_mode,
        )
    {
        return Ok(ConfirmedSessionConfig {
            model_id: applied.model_id.clone(),
            reasoning_effort: applied.reasoning_effort.clone(),
            confirmed_mode_id: applied.mode_id.clone(),
            verified_by_runtime: applied.verified_by_runtime,
        });
    }

    let mut state = PendingConfigState::from_applied(existing.as_ref());

    // 1. Apply model change FIRST so the runtime updates model-specific thought_level options.
    sync_model_option(active, native_session_id, requested_model_id, &mut state).await?;
    // 2. Apply reasoning effort SECOND, respecting dynamic per-model option clamping.
    if let Some(req_effort) = requested_reasoning {
        sync_reasoning_option(active, native_session_id, req_effort, &mut state).await?;
    }
    // 3. Apply native mode THIRD (modern `session/set_config_option` with legacy fallback).
    if let Some(req_mode) = requested_mode.filter(|m| !m.is_empty()) {
        sync_mode_option(active, native_session_id, req_mode, &mut state).await?;
    }

    let confirmed = ConfirmedSessionConfig {
        model_id: state.model_id.clone(),
        reasoning_effort: state.reasoning_effort.clone(),
        confirmed_mode_id: state.mode_id.clone(),
        verified_by_runtime: state.verified_by_runtime,
    };
    active
        .applied_configs
        .insert(native_session_id.to_owned(), state.into_applied());
    Ok(confirmed)
}

async fn send_config_or_legacy(
    active: &mut ActiveAcpState,
    native_session_id: &str,
    config_id: &str,
    value: &str,
    legacy_method: &str,
    legacy_field: &str,
    use_legacy: &mut bool,
) -> Result<Value, CoreError> {
    if *use_legacy {
        return active
            .client
            .send_request(
                legacy_method,
                json!({ "sessionId": native_session_id, legacy_field: value }),
                ACP_RPC_TIMEOUT,
                |_, _| {},
            )
            .await
            .map_err(classify_acp_session_error);
    }

    let set_opt = json!({
        "sessionId": native_session_id,
        "configId": config_id,
        "value": value,
    });
    match active
        .client
        .send_request(
            "session/set_config_option",
            set_opt,
            ACP_RPC_TIMEOUT,
            |_, _| {},
        )
        .await
    {
        Ok(resp) => Ok(resp),
        Err(err) if is_method_not_found_error(&err) => {
            let fallback_resp = active
                .client
                .send_request(
                    legacy_method,
                    json!({ "sessionId": native_session_id, legacy_field: value }),
                    ACP_RPC_TIMEOUT,
                    |_, _| {},
                )
                .await
                .map_err(classify_acp_session_error)?;
            *use_legacy = true;
            Ok(fallback_resp)
        }
        Err(err) => Err(classify_acp_session_error(err)),
    }
}

async fn sync_model_option(
    active: &mut ActiveAcpState,
    native_session_id: &str,
    requested_model_id: &str,
    state: &mut PendingConfigState,
) -> Result<(), CoreError> {
    if requested_model_id.is_empty() || state.model_id == requested_model_id {
        if state.model_id.is_empty() && !requested_model_id.is_empty() {
            state.model_id = requested_model_id.to_owned();
        }
        return Ok(());
    }

    let model_cfg_id = active
        .model_config_id
        .clone()
        .unwrap_or_else(|| "model".to_owned());
    let mut use_legacy = active.uses_legacy_set_model;
    let model_resp = send_config_or_legacy(
        active,
        native_session_id,
        &model_cfg_id,
        requested_model_id,
        "session/set_model",
        "modelId",
        &mut use_legacy,
    )
    .await?;
    active.uses_legacy_set_model = use_legacy;

    let snap = parse_acp_config_snapshot(&model_resp);
    if snap.model_config_id.is_some() {
        active.model_config_id = snap.model_config_id.clone();
    }
    if snap.reasoning_config_id.is_some() {
        active.reasoning_config_id = snap.reasoning_config_id.clone();
    }

    if let Some(actual_model) = snap.current_model.clone() {
        if actual_model != requested_model_id {
            return Err(CoreError::Runtime(format!(
                "ACP runtime did not confirm model switch to '{requested_model_id}'; active model remains '{actual_model}'"
            )));
        }
        state.model_id = actual_model;
        state.verified_by_runtime = true;
    } else {
        state.model_id = requested_model_id.to_owned();
        state.verified_by_runtime = false;
    }

    if snap.has_config_options {
        state.reasoning_effort = snap.current_reasoning.clone();
        state.available_reasoning = snap.reasoning_values.clone();
        state.reasoning_option_absent = snap.reasoning_config_id.is_none();
        state.apply_mode_snapshot(active, &snap);
    }
    Ok(())
}

async fn sync_reasoning_option(
    active: &mut ActiveAcpState,
    native_session_id: &str,
    req_effort: &str,
    state: &mut PendingConfigState,
) -> Result<(), CoreError> {
    if state.reasoning_option_absent {
        tracing::info!(
            "ACP model '{}' exposes no reasoning/thought_level option; omitting '{}'",
            state.model_id,
            req_effort
        );
        state.reasoning_effort = None;
        return Ok(());
    }
    if !state.available_reasoning.is_empty()
        && !state.available_reasoning.iter().any(|v| v == req_effort)
    {
        tracing::info!(
            "ACP model '{}' does not support reasoning '{}'; keeping runtime value {:?}",
            state.model_id,
            req_effort,
            state.reasoning_effort
        );
        return Ok(());
    }
    if state.reasoning_effort.as_deref() == Some(req_effort) {
        return Ok(());
    }

    let reasoning_cfg_id = active
        .reasoning_config_id
        .as_deref()
        .unwrap_or("thought_level");
    let effort_resp = active
        .client
        .send_request(
            "session/set_config_option",
            json!({
                "sessionId": native_session_id,
                "configId": reasoning_cfg_id,
                "value": req_effort,
            }),
            ACP_RPC_TIMEOUT,
            |_, _| {},
        )
        .await
        .map_err(classify_acp_session_error)?;

    let snap = parse_acp_config_snapshot(&effort_resp);
    if let Some(actual_model) = snap.current_model.as_deref()
        && !state.model_id.is_empty()
        && actual_model != state.model_id
    {
        return Err(CoreError::Runtime(format!(
            "ACP runtime changed active model unexpectedly to '{actual_model}' while applying reasoning '{req_effort}'"
        )));
    }
    if snap.has_config_options {
        state.reasoning_effort = snap
            .current_reasoning
            .clone()
            .or_else(|| Some(req_effort.to_owned()));
        if !snap.reasoning_values.is_empty() {
            state.available_reasoning = snap.reasoning_values.clone();
        }
        state.reasoning_option_absent = snap.reasoning_config_id.is_none();
        state.apply_mode_snapshot(active, &snap);
    } else {
        state.reasoning_effort = Some(req_effort.to_owned());
    }
    Ok(())
}

async fn sync_mode_option(
    active: &mut ActiveAcpState,
    native_session_id: &str,
    req_mode: &str,
    state: &mut PendingConfigState,
) -> Result<(), CoreError> {
    if state.mode_option_absent {
        tracing::info!(
            "ACP runtime exposes no mode option; omitting requested mode '{}'",
            req_mode
        );
        state.mode_id = None;
        return Ok(());
    }
    if state.mode_id.as_deref() == Some(req_mode) {
        return Ok(());
    }

    let mode_cfg_id = active
        .mode_config_id
        .clone()
        .unwrap_or_else(|| "mode".to_owned());
    let mut use_legacy = active.uses_legacy_set_mode;
    let mode_resp = send_config_or_legacy(
        active,
        native_session_id,
        &mode_cfg_id,
        req_mode,
        "session/set_mode",
        "modeId",
        &mut use_legacy,
    )
    .await?;
    active.uses_legacy_set_mode = use_legacy;

    let snap = parse_acp_config_snapshot(&mode_resp);
    if snap.mode_config_id.is_some() {
        active.mode_config_id = snap.mode_config_id.clone();
    }
    if let Some(actual_model) = snap.current_model.as_deref()
        && !state.model_id.is_empty()
        && actual_model != state.model_id
    {
        return Err(CoreError::Runtime(format!(
            "ACP runtime changed active model unexpectedly to '{actual_model}' while applying mode '{req_mode}'"
        )));
    }
    if let Some(actual_mode) = snap.current_mode {
        if actual_mode != req_mode {
            return Err(CoreError::Runtime(format!(
                "ACP runtime did not confirm mode switch to '{req_mode}'; active mode remains '{actual_mode}'"
            )));
        }
        state.mode_id = Some(actual_mode);
        state.verified_by_runtime = true;
    } else {
        state.mode_id = Some(req_mode.to_owned());
    }
    Ok(())
}

pub(super) fn parse_acp_config_snapshot(raw: &Value) -> AcpConfigSnapshot {
    let mut snapshot = AcpConfigSnapshot {
        has_legacy_models: raw
            .get("models")
            .and_then(|m| m.get("availableModels"))
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty()),
        has_legacy_modes: raw
            .get("modes")
            .and_then(|m| m.get("availableModes"))
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty()),
        ..AcpConfigSnapshot::default()
    };

    let options: Vec<SessionConfigOption> = raw
        .get("configOptions")
        .and_then(|v| serde_json::from_value::<Vec<SessionConfigOption>>(v.clone()).ok())
        .or_else(|| {
            serde_json::from_value::<NewSessionResponse>(raw.clone())
                .ok()
                .and_then(|parsed| parsed.config_options)
        })
        .unwrap_or_default();

    snapshot.has_config_options = !options.is_empty();
    for opt in &options {
        if is_model_option(opt) {
            snapshot.model_config_id = Some(opt.id.0.to_string());
            if let SessionConfigKind::Select(select) = &opt.kind {
                snapshot.current_model = Some(select.current_value.0.to_string());
            }
        } else if is_reasoning_option(opt) {
            snapshot.reasoning_config_id = Some(opt.id.0.to_string());
            let mut extracted = Vec::new();
            extract_reasoning_from_config_option(
                opt,
                &mut extracted,
                &mut snapshot.current_reasoning,
            );
            snapshot.reasoning_values = extracted.into_iter().map(|r| r.id).collect();
        } else if is_mode_option(opt) {
            snapshot.mode_config_id = Some(opt.id.0.to_string());
            extract_modes_from_config_option(opt, &mut snapshot.modes, &mut snapshot.current_mode);
        }
    }

    if snapshot.current_model.is_none()
        && let Some(cur) = raw
            .get("models")
            .and_then(|m| m.get("currentModelId"))
            .and_then(Value::as_str)
    {
        snapshot.current_model = Some(cur.to_owned());
    }

    if snapshot.modes.is_empty() && snapshot.has_legacy_modes {
        let (legacy_modes, legacy_current) = extract_legacy_modes(raw);
        snapshot.modes = legacy_modes;
        if snapshot.current_mode.is_none() {
            snapshot.current_mode = legacy_current;
        }
    } else if snapshot.current_mode.is_none()
        && let Some(cur) = raw
            .get("modes")
            .and_then(|m| m.get("currentModeId"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
    {
        snapshot.current_mode = Some(cur.to_owned());
    }

    snapshot
}

#[cfg(test)]
mod tests {
    use super::super::catalog::resolve_default_mode;
    use super::*;

    #[test]
    fn parse_acp_config_snapshot_extracts_modes_from_config_options() {
        let payload = json!({
            "sessionId": "00000000-0000-4000-8000-000000000001",
            "configOptions": [
                {
                    "id": "model",
                    "name": "Model",
                    "category": "model",
                    "type": "select",
                    "currentValue": "gemini-4-neon",
                    "options": [
                        { "value": "gemini-4-neon", "name": "Gemini 4 Neon" },
                        { "value": "claude-opus-5-5", "name": "Claude Opus 5.5" }
                    ]
                },
                {
                    "id": "mode",
                    "name": "Mode",
                    "category": "mode",
                    "type": "select",
                    "currentValue": "default",
                    "options": [
                        {
                            "value": "default",
                            "name": "Default",
                            "description": "Ask before edits and commands, per your permission settings."
                        },
                        {
                            "value": "accept-edits",
                            "name": "Accept edits",
                            "description": "Approve file edits in the workspace without asking."
                        },
                        {
                            "value": "auto",
                            "name": "Auto",
                            "description": "Approve edits and safe commands; ask before irreversible actions."
                        },
                        {
                            "value": "plan",
                            "name": "Plan",
                            "description": "Plan carefully before executing a task."
                        }
                    ]
                }
            ]
        });

        let snap = parse_acp_config_snapshot(&payload);
        assert!(snap.has_config_options);
        assert_eq!(snap.mode_config_id.as_deref(), Some("mode"));
        assert_eq!(snap.current_mode.as_deref(), Some("default"));
        assert_eq!(snap.modes.len(), 4);
        assert_eq!(snap.modes[0].id, "default");
        assert_eq!(snap.modes[1].id, "accept-edits");
        assert_eq!(snap.modes[1].label, "Accept edits");
        assert_eq!(snap.modes[3].id, "plan");
        assert_eq!(
            resolve_default_mode(&snap.modes, snap.current_mode.clone()).as_deref(),
            Some("default")
        );
    }

    #[test]
    fn parse_acp_config_snapshot_falls_back_to_legacy_modes_and_handles_absence() {
        let legacy = json!({
            "sessionId": "00000000-0000-4000-8000-000000000002",
            "modes": {
                "currentModeId": "plan",
                "availableModes": [
                    { "id": "default", "name": "Default", "description": "Standard mode." },
                    { "id": "plan", "name": "Plan", "description": "Plan before acting." }
                ]
            }
        });
        let snap = parse_acp_config_snapshot(&legacy);
        assert!(snap.has_legacy_modes);
        assert_eq!(snap.mode_config_id, None);
        assert_eq!(snap.current_mode.as_deref(), Some("plan"));
        assert_eq!(snap.modes.len(), 2);
        assert_eq!(
            resolve_default_mode(&snap.modes, snap.current_mode).as_deref(),
            Some("plan")
        );

        let no_modes = json!({
            "sessionId": "00000000-0000-4000-8000-000000000003",
            "configOptions": [
                {
                    "id": "model",
                    "name": "Model",
                    "category": "model",
                    "type": "select",
                    "currentValue": "gemini-4-neon",
                    "options": [{ "value": "gemini-4-neon", "name": "Gemini 4 Neon" }]
                }
            ]
        });
        let absent = parse_acp_config_snapshot(&no_modes);
        assert!(!absent.has_legacy_modes);
        assert!(absent.modes.is_empty());
        assert_eq!(
            resolve_default_mode(&absent.modes, absent.current_mode),
            None
        );
    }
}
