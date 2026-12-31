// SPDX-License-Identifier: AGPL-3.0-only

//! Synchronous ACP `initialize`, `auth/status`, `session/new`, `session/load`,
//! and forwarded MCP notification handlers.

mod images;

use std::sync::Arc;
use std::sync::atomic::Ordering;

#[cfg(not(feature = "acp-unstable-v2"))]
use agent_client_protocol::schema::ProtocolVersion;
use agent_client_protocol::v1::schema::{
    AgentCapabilities, ContentBlock, ContentChunk, Implementation, InitializeResponse,
    LoadSessionRequest, NewSessionRequest, PromptCapabilities, SessionId as AcpSessionId,
    SessionNotification, SessionUpdate, TextContent,
};
use kat0_nexus_core::capabilities::{ClientIdentity, NegotiatedClientCapabilities, TraceParent};
use kat0_nexus_core::config::{ClientForwardedMcpPolicy, RuntimeType};
use kat0_nexus_core::jsonrpc::{
    ERR_INTERNAL, ERR_INVALID_PARAMS, JsonRpcError, build_notification,
};
use kat0_nexus_core::mcp::summarize_client_mcp_server_names;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, WorkspaceRootSet};
use kat0_nexus_core::session::{EventKind, RuntimeSessionStatus, SessionEvent, SessionId};
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_runtimes::{
    DiscoveryFailureKind, UnifiedCatalog, probe_configured_runtimes, resolve_linked_git_worktree,
};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::commands::build_available_commands_notification;
use crate::config_options::{SessionSelection, build_config_options_json};
use crate::errors::core_to_rpc;
use crate::session_lifecycle::emit_latest_real_usage_if_known;
use crate::updates::build_ephemeral_notice;

use super::prompt_content::{canonicalize_cwd, random_id_nonce};
use super::response_label::{format_response_label, has_visible_text};
use super::state::{LogicalSessionState, ServerState};

enum InitialConfigVal {
    Str(String),
    Bool(bool),
}

pub(super) async fn handle_initialize(
    state: &Arc<ServerState>,
    params: &Value,
) -> Result<Value, JsonRpcError> {
    let negotiated = NegotiatedClientCapabilities::from_initialize_params(params);
    let identity = ClientIdentity::from_initialize_params(params);
    if !state.initialized.swap(true, Ordering::SeqCst) {
        *state.client_capabilities.write().await = negotiated;
        *state.client_identity.write().await = identity.clone();
        log_negotiated_capabilities(identity.as_ref(), negotiated);
    }

    let mut resp_val = build_initialize_response_value(params)?;
    attach_session_capabilities(&mut resp_val);
    if negotiated.auth_terminal {
        let auth_methods = build_terminal_auth_methods(state);
        if !auth_methods.is_empty()
            && let Some(obj) = resp_val.as_object_mut()
        {
            obj.insert("authMethods".to_owned(), Value::Array(auth_methods));
        }
    }
    Ok(resp_val)
}

fn log_negotiated_capabilities(
    identity: Option<&ClientIdentity>,
    negotiated: NegotiatedClientCapabilities,
) {
    tracing::info!(
        client_name = identity.map(|i| i.name.as_str()).unwrap_or("unknown"),
        client_version = identity.map(|i| i.version.as_str()).unwrap_or(""),
        fs_read = negotiated.fs_read_text_file,
        fs_write = negotiated.fs_write_text_file,
        notices = negotiated.session_notices,
        compaction = negotiated.session_compaction,
        auth_terminal = negotiated.auth_terminal,
        boolean_opts = negotiated.config_options_boolean,
        "negotiated ACP client capabilities"
    );
}

fn build_initialize_response_value(params: &Value) -> Result<Value, JsonRpcError> {
    let mut agent_meta = serde_json::Map::new();
    agent_meta.insert("nexus".to_owned(), json!({ "workspaceRevoke": 1 }));
    let caps = AgentCapabilities::new()
        .load_session(true)
        .prompt_capabilities(PromptCapabilities::new().image(true).embedded_context(true))
        .meta(agent_meta);
    #[cfg(feature = "acp-unstable-v2")]
    let protocol_version = crate::unstable_v2::negotiate_protocol_version(params);
    #[cfg(not(feature = "acp-unstable-v2"))]
    let protocol_version = {
        let _ = params;
        ProtocolVersion::V1
    };

    let resp = InitializeResponse::new(protocol_version)
        .agent_info(Implementation::new("kat0-nexus", env!("CARGO_PKG_VERSION")))
        .agent_capabilities(caps);
    serde_json::to_value(&resp)
        .map_err(|err| JsonRpcError::new(ERR_INTERNAL, format!("serialize error: {err}")))
}

fn attach_session_capabilities(resp_val: &mut Value) {
    if let Some(agent_caps) = resp_val
        .get_mut("agentCapabilities")
        .and_then(Value::as_object_mut)
    {
        agent_caps.insert(
            "sessionCapabilities".to_owned(),
            json!({
                "list": {},
                "resume": {},
                "title": {},
                "close": {},
                "fork": {},
                "additionalDirectories": {},
            }),
        );
    }
}

fn build_terminal_auth_methods(state: &ServerState) -> Vec<Value> {
    let mut methods = Vec::new();
    for (name, cfg) in &state.config.agents {
        if !cfg.enabled {
            continue;
        }
        let login_command = cfg.runtime_type.login_command(&cfg.command);
        let login_args = cfg.runtime_type.login_args();
        let label = format!("Log in to {name} ({login_command})");
        methods.push(json!({
            "id": RuntimeType::login_method_id(name),
            "name": label,
            "description": format!(
                "Run official '{login_command}' directly in the editor terminal (kat0-nexus never reads OAuth tokens)"
            ),
            "type": "terminal",
            "args": login_args,
            "_meta": {
                "terminal-auth": {
                    "command": cfg.command,
                    "args": login_args,
                    "label": label,
                }
            }
        }));
    }
    methods
}

pub(super) async fn handle_auth_status(state: &Arc<ServerState>) -> Result<Value, JsonRpcError> {
    let probes = probe_configured_runtimes(&state.config).await;
    let catalog = state.catalog.retry_failed(&state.registry).await;
    let redactor = state.redactor.snapshot();

    let mut runtimes = Vec::with_capacity(probes.len());
    let mut any_ready = false;
    for probe in probes {
        if !probe.enabled {
            continue;
        }
        let discovery_failure = catalog.as_ref().and_then(|cat| {
            cat.failures
                .iter()
                .find(|f| f.runtime_id.as_str() == probe.name)
        });
        let auth_failed =
            discovery_failure.is_some_and(|f| f.kind == DiscoveryFailureKind::AuthRequired);
        let authenticated = probe.available && !auth_failed;
        any_ready |= authenticated;
        let detail = discovery_failure
            .map(|f| f.reason.as_str())
            .or(probe.detail.as_deref())
            .map(|reason| redactor.redact(reason));
        runtimes.push(json!({
            "runtimeId": probe.name,
            "available": probe.available,
            "authenticated": authenticated,
            "version": probe.version,
            "loginMethodId": RuntimeType::login_method_id(&probe.name),
            "loginCommand": probe.runtime_type.login_command(&probe.command),
            "detail": detail,
        }));
    }

    Ok(json!({
        "authenticated": any_ready,
        "runtimes": runtimes,
    }))
}

fn parse_initial_config_options(
    params: &Value,
) -> Result<Vec<(String, InitialConfigVal)>, JsonRpcError> {
    let Some(Value::Array(arr)) = params.get("configOptions") else {
        return Ok(Vec::new());
    };
    let mut parsed = Vec::with_capacity(arr.len());
    for entry in arr {
        let Some(config_id) = entry.get("configId").and_then(Value::as_str) else {
            return Err(JsonRpcError::new(
                ERR_INVALID_PARAMS,
                "configOptions entry missing string 'configId'",
            ));
        };
        let val = match entry.get("value") {
            Some(Value::String(s)) => InitialConfigVal::Str(s.clone()),
            Some(Value::Bool(b)) => InitialConfigVal::Bool(*b),
            _ => {
                return Err(JsonRpcError::new(
                    ERR_INVALID_PARAMS,
                    "configOptions entry missing string or boolean 'value'",
                ));
            }
        };
        parsed.push((config_id.to_owned(), val));
    }
    Ok(parsed)
}

async fn log_linked_git_worktree(cwd: &CanonicalWorkspaceRoot) {
    let cwd_owned = cwd.clone();
    if let Ok(Some(worktree)) =
        tokio::task::spawn_blocking(move || resolve_linked_git_worktree(&cwd_owned)).await
    {
        tracing::debug!(
            worktree = worktree.worktree_root.as_str(),
            gitdir_readonly = worktree.gitdir_readonly.as_str(),
            "detected linked Git worktree with strictly read-only gitdir"
        );
    }
}

async fn bind_session_services(
    state: &ServerState,
    session_id: &SessionId,
    root_set: &WorkspaceRootSet,
) {
    if let Some(perm_mgr) = state.permission_manager() {
        perm_mgr
            .register_session_roots(session_id.clone(), root_set.clone())
            .await;
    }
}

fn attach_config_options(mut body: Value, config_options: Vec<Value>) -> Value {
    if !config_options.is_empty()
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert("configOptions".to_owned(), Value::Array(config_options));
    }
    body
}

async fn build_post_session_notifications(
    state: &Arc<ServerState>,
    session_id: &SessionId,
    forwarded_mcp_names: &[String],
) -> Vec<Value> {
    let mut post_notifs = vec![build_available_commands_notification(session_id)];
    if let Some(mcp_notif) =
        process_client_forwarded_mcp_state(state, session_id, forwarded_mcp_names).await
    {
        post_notifs.push(mcp_notif);
    }
    post_notifs
}

async fn append_claude_session_notices(
    state: &ServerState,
    session_id: &SessionId,
    cwd: &CanonicalWorkspaceRoot,
    caps: NegotiatedClientCapabilities,
    notices: &mut Vec<Value>,
) {
    let claude_enabled = state.config.agents.values().any(|agent| {
        agent.enabled && agent.runtime_type == kat0_nexus_core::config::RuntimeType::ClaudeCode
    });
    if claude_enabled && let Some(path) = state.claude_settings.clone() {
        let warning = match tokio::task::spawn_blocking(move || {
            kat0_nexus_runtimes::audit_claude_settings(&path)
        })
        .await
        {
            Ok(Ok(audit)) => audit.warning(),
            _ => Some("Claude user settings could not be inspected."),
        };
        if let Some(warning) = warning {
            notices.push(build_ephemeral_notice(
                caps,
                session_id,
                "warning",
                "Claude user settings",
                warning,
                &state.redactor.snapshot(),
            ));
        }
    }
    if !state.config.mcp.servers.is_empty() {
        let servers = state.config.mcp.servers.clone();
        let path = std::path::PathBuf::from(cwd.as_str());
        if let Ok(duplicates) = tokio::task::spawn_blocking(move || {
            kat0_nexus_mcp::detect_workspace_mcp_duplicates(&servers, &path)
        })
        .await
            && !duplicates.is_empty()
        {
            let detail = format!(
                "Found {} workspace MCP registrations that match locally managed servers.",
                duplicates.len()
            );
            notices.push(build_ephemeral_notice(
                caps,
                session_id,
                "warning",
                "Duplicate workspace MCP registrations",
                &detail,
                &state.redactor.snapshot(),
            ));
        }
    }
}

pub(super) async fn handle_session_new(
    state: &Arc<ServerState>,
    params: Value,
) -> Result<(Value, Vec<Value>), JsonRpcError> {
    let traceparent = TraceParent::from_meta_params(&params);
    let forwarded_mcp_names = summarize_client_mcp_server_names(&params);
    let initial_opts = parse_initial_config_options(&params)?;
    let raw_additional_params = params.get("additionalDirectories").cloned();
    let req: NewSessionRequest = serde_json::from_value(params).map_err(|err| {
        JsonRpcError::new(ERR_INVALID_PARAMS, format!("invalid session/new: {err}"))
    })?;

    let cwd = canonicalize_cwd(&req.cwd).await?;
    let root_set = crate::session_lifecycle::parse_additional_directories(
        &json!({ "additionalDirectories": raw_additional_params }),
        &cwd,
    )
    .await?;
    log_linked_git_worktree(&cwd).await;

    let catalog = state.catalog.latest(&state.registry).await;
    let mut selection = SessionSelection::initial(
        &catalog,
        &state.config.orchestrator.default_agent,
        state.config.context.compression.is_active(),
    );
    for (config_id, val) in &initial_opts {
        let _ = match val {
            InitialConfigVal::Str(s) => selection.apply(&catalog, config_id, s),
            InitialConfigVal::Bool(b) => selection.apply_bool(config_id, *b),
        };
    }

    let seq = state.next_session_seq.fetch_add(1, Ordering::Relaxed);
    let nonce = random_id_nonce().map_err(|err| core_to_rpc(&err, &state.redactor))?;
    let session_id = SessionId::new(format!("nexus-s{seq}-{}-{nonce}", now_epoch_ms()))
        .map_err(|err| core_to_rpc(&err, &state.redactor))?;
    if let Some(ref tp) = traceparent {
        tracing::debug!(session_id = %session_id, traceparent = %tp, "created ACP session with propagated W3C traceparent");
    }

    let mut reservation = state.session_registry.reserve(&session_id).await?;
    state
        .store
        .ensure_session(session_id.clone(), Some(cwd.clone()), now_epoch_ms())
        .await
        .map_err(|err| core_to_rpc(&err, &state.redactor))?;

    let negotiated_caps = *state.client_capabilities.read().await;
    let config_options = build_config_options_json(&catalog, &selection, negotiated_caps);
    bind_session_services(state, &session_id, &root_set).await;
    let notice_cwd = cwd.clone();

    {
        let mut sessions = state.sessions.lock().await;
        let mut session_state =
            LogicalSessionState::new(cwd, selection, false, &state.cancellation);
        session_state.additional_roots = root_set.additional().to_vec();
        reservation.publish(&session_state.cancellation);
        sessions.insert(session_id.clone(), session_state);
    }

    let mut post_notifs =
        build_post_session_notifications(state, &session_id, &forwarded_mcp_names).await;
    append_claude_session_notices(
        state,
        &session_id,
        &notice_cwd,
        negotiated_caps,
        &mut post_notifs,
    )
    .await;
    let body = attach_config_options(json!({ "sessionId": session_id.as_str() }), config_options);
    Ok((body, post_notifs))
}

async fn replay_persisted_events(
    state: &ServerState,
    catalog: &UnifiedCatalog,
    out_tx: &mpsc::Sender<Value>,
    session_id: &SessionId,
    events: Vec<SessionEvent>,
    images: &mut images::ImageReplayBudget,
) {
    let label_redactor = state
        .config
        .session
        .announce_active_model
        .then(|| state.redactor.snapshot());
    for event in events {
        let update = match event.kind {
            EventKind::UserPrompt => {
                for block in images.blocks(state, session_id, event.content).await {
                    if !emit_replayed_update(
                        out_tx,
                        session_id,
                        SessionUpdate::UserMessageChunk(ContentChunk::new(block)),
                    )
                    .await
                    {
                        return;
                    }
                }
                None
            }
            EventKind::AssistantMessage => {
                let mut text = event.content;
                if let Some(redactor) = &label_redactor
                    && has_visible_text(&text)
                {
                    let model_id = event.model_id.as_deref();
                    text.insert_str(
                        0,
                        &format_response_label(catalog, &event.runtime_id, model_id, redactor),
                    );
                }
                Some(SessionUpdate::AgentMessageChunk(ContentChunk::new(
                    ContentBlock::Text(TextContent::new(text)),
                )))
            }
            _ => None,
        };
        if let Some(update) = update
            && !emit_replayed_update(out_tx, session_id, update).await
        {
            return;
        }
    }
}

async fn emit_replayed_update(
    out_tx: &mpsc::Sender<Value>,
    session_id: &SessionId,
    update: SessionUpdate,
) -> bool {
    let notification = SessionNotification::new(AcpSessionId::new(session_id.as_str()), update);
    if let Ok(value) = serde_json::to_value(notification) {
        return out_tx
            .send(build_notification("session/update", value))
            .await
            .is_ok();
    }
    true
}

pub(super) async fn handle_session_load(
    state: &Arc<ServerState>,
    out_tx: &mpsc::Sender<Value>,
    params: Value,
) -> Result<(Value, Vec<Value>), JsonRpcError> {
    let traceparent = TraceParent::from_meta_params(&params);
    let forwarded_mcp_names = summarize_client_mcp_server_names(&params);
    let raw_additional_params = params.get("additionalDirectories").cloned();
    let req: LoadSessionRequest = serde_json::from_value(params).map_err(|err| {
        JsonRpcError::new(ERR_INVALID_PARAMS, format!("invalid session/load: {err}"))
    })?;

    let session_id = SessionId::new(req.session_id.0.as_ref())
        .map_err(|err| JsonRpcError::new(ERR_INVALID_PARAMS, err.to_string()))?;
    let cwd = canonicalize_cwd(&req.cwd).await?;
    let root_set = crate::session_lifecycle::parse_additional_directories(
        &json!({ "additionalDirectories": raw_additional_params }),
        &cwd,
    )
    .await?;
    log_linked_git_worktree(&cwd).await;
    if let Some(ref tp) = traceparent {
        tracing::debug!(session_id = %session_id, traceparent = %tp, "loading ACP session with propagated W3C traceparent");
    }

    let mut reservation = state.session_registry.reserve(&session_id).await?;
    let summary = state
        .store
        .get_session_summary(session_id.clone())
        .await
        .map_err(|err| core_to_rpc(&err, &state.redactor))?
        .ok_or_else(|| {
            JsonRpcError::new(
                ERR_INVALID_PARAMS,
                format!("unknown sessionId '{session_id}'"),
            )
        })?;
    crate::session_lifecycle::verify_session_workspace_root(&summary, &cwd)?;

    // The replayed labels need the model names before the history is sent.
    let catalog = state.catalog.latest(&state.registry).await;
    let mut pages = state
        .store
        .event_pages(session_id.clone(), None)
        .await
        .map_err(|err| core_to_rpc(&err, &state.redactor))?;
    let mut images = images::ImageReplayBudget::default();
    while let Some(events) = pages
        .next_page()
        .await
        .map_err(|err| core_to_rpc(&err, &state.redactor))?
    {
        replay_persisted_events(state, &catalog, out_tx, &session_id, events, &mut images).await;
    }

    let persisted_runtime_sessions = state
        .store
        .list_runtime_sessions(session_id.clone())
        .await
        .map_err(|err| core_to_rpc(&err, &state.redactor))?;
    let has_existing_title = summary.title.is_some();

    bind_session_services(state, &session_id, &root_set).await;

    let negotiated_caps = *state.client_capabilities.read().await;
    let (config_options, active_model, notice_cwd) = {
        let mut sessions = state.sessions.lock().await;
        let entry = sessions.entry(session_id.clone()).or_insert_with(|| {
            LogicalSessionState::new(
                cwd.clone(),
                SessionSelection::initial(
                    &catalog,
                    &state.config.orchestrator.default_agent,
                    state.config.context.compression.is_active(),
                ),
                has_existing_title,
                &state.cancellation,
            )
        });
        let notice_cwd = cwd.clone();
        entry.cwd = cwd;
        entry.additional_roots = root_set.additional().to_vec();
        reservation.publish(&entry.cancellation);
        for (handle, status) in persisted_runtime_sessions {
            if status == RuntimeSessionStatus::Active {
                entry
                    .native_sessions
                    .entry(handle.runtime_id.clone())
                    .or_insert(handle);
            }
        }
        (
            build_config_options_json(&catalog, &entry.selection, negotiated_caps),
            entry.selection.model.clone(),
            notice_cwd,
        )
    };

    emit_latest_real_usage_if_known(state, out_tx, &session_id, active_model.as_ref()).await;
    let mut post_notifs =
        build_post_session_notifications(state, &session_id, &forwarded_mcp_names).await;
    append_claude_session_notices(
        state,
        &session_id,
        &notice_cwd,
        negotiated_caps,
        &mut post_notifs,
    )
    .await;
    let body = attach_config_options(json!({}), config_options);
    Ok((body, post_notifs))
}

pub(crate) async fn process_client_forwarded_mcp_state(
    state: &Arc<ServerState>,
    session_id: &SessionId,
    forwarded_names: &[String],
) -> Option<Value> {
    if forwarded_names.is_empty() {
        return None;
    }

    let policy = state.config.mcp.client_forwarded;
    let caps = *state.client_capabilities.read().await;
    let redactor = state.redactor.snapshot();
    let safe_names = redactor.redact(&forwarded_names.join(", "));

    match policy {
        ClientForwardedMcpPolicy::Ignore => None,
        ClientForwardedMcpPolicy::Notify => {
            let title = "Client-forwarded MCP servers ignored";
            let description = format!(
                "Ignored client-forwarded MCP server(s): {safe_names}. Configure local MCP servers in ~/.config/kat0-nexus/kat0-nexus.toml under [mcp.servers.*] (or set mcp.client_forwarded = \"import-with-consent\")."
            );
            Some(build_ephemeral_notice(
                caps,
                session_id,
                "info",
                title,
                &description,
                &redactor,
            ))
        }
        ClientForwardedMcpPolicy::ImportWithConsent => {
            state
                .pending_forwarded_mcp_consent
                .lock()
                .await
                .insert(session_id.clone(), forwarded_names.to_vec());
            let title = "Client-forwarded MCP servers require explicit consent";
            let description = format!(
                "Staged client-forwarded MCP server(s) awaiting explicit consent before local import: {safe_names}. Client env/headers are never persisted or logged."
            );
            Some(build_ephemeral_notice(
                caps,
                session_id,
                "info",
                title,
                &description,
                &redactor,
            ))
        }
    }
}
