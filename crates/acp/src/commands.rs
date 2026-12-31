// SPDX-License-Identifier: AGPL-3.0-only

//! Local zero-LLM-token slash commands (`/nexus-*`) for `kat0-nexus-acp`.
//!
//! Commands live exclusively under the `/nexus-*` prefix so they never collide
//! with native slash commands owned by external runtimes (`codex`, `agy`).
//! Executing a local command emits a redacted `agent_message_chunk`, returns
//! `StopReason::EndTurn`, and NEVER writes to SQLite `session_events` or
//! advances runtime checkpoints.

use std::sync::Arc;

use agent_client_protocol::v1::schema::{
    AvailableCommand, AvailableCommandInput, AvailableCommandsUpdate, ContentBlock, ContentChunk,
    PromptResponse, SessionId as AcpSessionId, SessionNotification, SessionUpdate, StopReason,
    TextContent, UnstructuredCommandInput,
};
use kat0_nexus_context::count_tokens;
use kat0_nexus_core::config::FsBackend;
use kat0_nexus_core::jsonrpc::{
    ERR_INTERNAL, ERR_INVALID_PARAMS, JsonRpcError, build_notification,
};
use kat0_nexus_core::mcp::McpServerInjection;
use kat0_nexus_core::permissions::TrustScope;
use kat0_nexus_core::session::{EventKind, SessionId};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::errors::core_to_rpc;
use crate::server::ServerState;

/// Maximum number of FTS5 matches returned by `/nexus-recall`.
const RECALL_MAX_RESULTS: usize = 5;
/// Maximum excerpt bytes per match returned by `/nexus-recall`.
const RECALL_EXCERPT_BYTES: usize = 240;

/// Parsed local `/nexus-*` slash command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LocalCommand<'a> {
    /// `/nexus-status`: active runtime, model, mode, checkpoints, and token metrics.
    Status,
    /// `/nexus-recall <query>`: bounded local FTS5 search over persisted events.
    Recall(&'a str),
    /// `/nexus-handoff [fresh]`: inspect pending handoff delta or arm fresh rebuild.
    Handoff {
        /// Whether the user requested forcing a conservative fresh handoff on next switch.
        mark_fresh: bool,
    },
    /// `/nexus-mcp`: summarize active local MCP servers and forwarding policy.
    Mcp,
    /// `/nexus-trust`: display workspace trust status, profile, and `fs_backend`.
    Trust,
    /// Unrecognized `/nexus-*` subcommand.
    Unknown(&'a str),
}

/// Builds the ACP `available_commands_update` notification announcing all
/// local `/nexus-*` slash commands after `session/new`, `session/load`, or
/// `session/resume`.
#[must_use]
pub(crate) fn build_available_commands_notification(session_id: &SessionId) -> Value {
    let commands = vec![
        AvailableCommand::new(
            "nexus-status",
            "Show active runtime, model, mode, checkpoints, and token metrics (0 LLM tokens)",
        ),
        AvailableCommand::new(
            "nexus-recall",
            "Search persisted session history via local SQLite FTS5 (0 LLM tokens)",
        )
        .input(AvailableCommandInput::Unstructured(
            UnstructuredCommandInput::new("search query"),
        )),
        AvailableCommand::new(
            "nexus-handoff",
            "Inspect pending cross-runtime handoff delta or pass 'fresh' to force clean rebuild",
        )
        .input(AvailableCommandInput::Unstructured(
            UnstructuredCommandInput::new("optional: fresh"),
        )),
        AvailableCommand::new(
            "nexus-mcp",
            "List active local MCP servers/brokers and client-forwarded MCP policy (0 LLM tokens)",
        ),
        AvailableCommand::new(
            "nexus-trust",
            "Inspect workspace trust scope, permission profile, and fs_backend (0 LLM tokens)",
        ),
    ];

    let notif = SessionNotification::new(
        AcpSessionId::new(session_id.as_str()),
        SessionUpdate::AvailableCommandsUpdate(AvailableCommandsUpdate::new(commands)),
    );
    let payload = serde_json::to_value(&notif).unwrap_or_else(|_| json!({}));
    build_notification("session/update", payload)
}

/// Attempts to parse `prompt_text` as a local `/nexus-*` slash command.
///
/// Returns `None` for normal prompts and for non-`/nexus-*` slash commands so
/// native runtime slash commands pass straight through untouched.
#[must_use]
pub(crate) fn parse_local_command(prompt_text: &str) -> Option<LocalCommand<'_>> {
    let trimmed = prompt_text.trim();
    if !trimmed.starts_with("/nexus-") {
        return None;
    }

    let (cmd, rest) = match trimmed.find(char::is_whitespace) {
        Some(idx) => (&trimmed[..idx], trimmed[idx..].trim()),
        None => (trimmed, ""),
    };

    Some(match cmd {
        "/nexus-status" => LocalCommand::Status,
        "/nexus-recall" => LocalCommand::Recall(rest),
        "/nexus-handoff" => {
            let mark_fresh = matches!(
                rest.to_ascii_lowercase().as_str(),
                "fresh" | "reset" | "rebuild"
            );
            LocalCommand::Handoff { mark_fresh }
        }
        "/nexus-mcp" => LocalCommand::Mcp,
        "/nexus-trust" => LocalCommand::Trust,
        other => LocalCommand::Unknown(other),
    })
}

/// Executes a local `/nexus-*` slash command without invoking any runtime adapter,
/// without appending to `session_events`, and without advancing checkpoints.
pub(crate) async fn execute_local_command(
    state: &Arc<ServerState>,
    out_tx: &mpsc::Sender<Value>,
    session_id: &SessionId,
    command: LocalCommand<'_>,
) -> Result<Value, JsonRpcError> {
    let body = match command {
        LocalCommand::Status => render_status(state, session_id).await?,
        LocalCommand::Recall(query) => render_recall(state, session_id, query).await?,
        LocalCommand::Handoff { mark_fresh } => {
            render_handoff(state, session_id, mark_fresh).await?
        }
        LocalCommand::Mcp => render_mcp(state).await,
        LocalCommand::Trust => render_trust(state, session_id).await?,
        LocalCommand::Unknown(name) => format!(
            "Unknown local command '{name}'. Available kat0-nexus commands:\n\
             - /nexus-status\n\
             - /nexus-recall <query>\n\
             - /nexus-handoff [fresh]\n\
             - /nexus-mcp\n\
             - /nexus-trust\n"
        ),
    };

    let safe_body = crate::redaction::redact_async(state.redactor.snapshot(), body).await;
    let notif = SessionNotification::new(
        AcpSessionId::new(session_id.as_str()),
        SessionUpdate::AgentMessageChunk(ContentChunk::new(ContentBlock::Text(TextContent::new(
            safe_body,
        )))),
    );
    if let Ok(notif_val) = serde_json::to_value(&notif) {
        let _ = out_tx
            .send(build_notification("session/update", notif_val))
            .await;
    }

    serde_json::to_value(PromptResponse::new(StopReason::EndTurn))
        .map_err(|err| JsonRpcError::new(ERR_INTERNAL, format!("serialize error: {err}")))
}

async fn render_status(
    state: &Arc<ServerState>,
    session_id: &SessionId,
) -> Result<String, JsonRpcError> {
    let active_count = state.session_registry.ids().len();
    let (
        cwd,
        runtime_label,
        model_label,
        reasoning,
        mode,
        compression,
        fresh_handoff,
        active_sessions,
    ) = state
        .session_registry
        .with_session(session_id, |session| {
            let (rt, model) = match &session.selection.model {
                Some(m) => (m.runtime_id.as_str().to_owned(), m.model_id.clone()),
                None => ("none".to_owned(), "none".to_owned()),
            };
            (
                session.cwd.as_str().to_owned(),
                rt,
                model,
                session
                    .selection
                    .reasoning
                    .clone()
                    .unwrap_or_else(|| "default".to_owned()),
                session
                    .selection
                    .mode
                    .clone()
                    .unwrap_or_else(|| "none".to_owned()),
                session.selection.compression_enabled,
                session.selection.force_fresh_handoff,
                active_count,
            )
        })
        .ok_or_else(|| {
            JsonRpcError::new(
                ERR_INVALID_PARAMS,
                format!("unknown sessionId '{session_id}'"),
            )
        })?;

    let checkpoints = state
        .store
        .list_checkpoints(session_id.clone())
        .await
        .map_err(|err| core_to_rpc(&err, &state.redactor))?;
    let latest_metric = state
        .store
        .latest_token_metric(session_id.clone())
        .await
        .map_err(|err| core_to_rpc(&err, &state.redactor))?;

    let mut out = format!(
        "[kat0-nexus status]\n\
         - session: {session_id} (active_in_memory={active_sessions})\n\
         - workspace: {cwd}\n\
         - active runtime/model: {runtime_label}:{model_label} (reasoning={reasoning}, mode={mode})\n\
         - toggles: compression={compression}, fresh_handoff={fresh_handoff}\n"
    );

    if checkpoints.is_empty() {
        out.push_str("- checkpoints: none confirmed yet\n");
    } else {
        let cp_list: Vec<String> = checkpoints
            .iter()
            .map(|cp| {
                format!(
                    "{}=#{}",
                    cp.runtime_id.as_str(),
                    cp.last_confirmed_event_id.0
                )
            })
            .collect();
        out.push_str(&format!("- checkpoints: {}\n", cp_list.join(", ")));
    }

    if let Some(last) = latest_metric {
        let real_in = last
            .real_input_tokens
            .map(|v| v.to_string())
            .unwrap_or_else(|| "unavailable".to_owned());
        let real_out = last
            .real_output_tokens
            .map(|v| v.to_string())
            .unwrap_or_else(|| "unavailable".to_owned());
        let cache = last.cache_tokens.map_or_else(String::new, |cache| {
            let creation = cache
                .creation
                .map_or_else(|| "n/a".to_owned(), |v| v.to_string());
            let read = cache
                .read
                .map_or_else(|| "n/a".to_owned(), |v| v.to_string());
            format!(", cache_creation={creation}, cache_read={read}")
        });
        out.push_str(&format!(
            "- latest metrics (turn {}): real_tokens(in={real_in}, out={real_out}{cache}); estimated_handoff({} -> {} tokens, backend={})\n",
            last.turn_id.as_str(),
            last.estimated_original_tokens,
            last.estimated_final_tokens,
            last.compressor_backend
        ));
    } else {
        out.push_str("- latest metrics: no turns recorded yet\n");
    }

    Ok(out)
}

async fn render_recall(
    state: &Arc<ServerState>,
    session_id: &SessionId,
    query: &str,
) -> Result<String, JsonRpcError> {
    if query.trim().is_empty() {
        return Ok("Usage: /nexus-recall <search query>\n".to_owned());
    }

    let hits = state
        .store
        .search_events(
            session_id.clone(),
            query.to_owned(),
            RECALL_MAX_RESULTS,
            None,
        )
        .await
        .map_err(|err| core_to_rpc(&err, &state.redactor))?;

    if hits.is_empty() {
        return Ok(format!(
            "[kat0-nexus recall] No persisted session events matched '{query}'.\n"
        ));
    }

    let mut out = format!(
        "[kat0-nexus recall] {} match(es) for '{query}':\n",
        hits.len()
    );
    for ev in hits {
        let snippet = truncate_excerpt(&ev.content, RECALL_EXCERPT_BYTES);
        out.push_str(&format!(
            "- #{} [{} | {}]: {}\n",
            ev.event_id.0,
            ev.kind.as_str(),
            ev.runtime_id.as_str(),
            snippet
        ));
    }
    Ok(out)
}

async fn render_handoff(
    state: &Arc<ServerState>,
    session_id: &SessionId,
    mark_fresh: bool,
) -> Result<String, JsonRpcError> {
    let (active_runtime, fresh_armed) = state
        .session_registry
        .with_session(session_id, |session| {
            if mark_fresh {
                session.selection.force_fresh_handoff = true;
            }
            (
                session
                    .selection
                    .model
                    .as_ref()
                    .map(|m| m.runtime_id.clone()),
                session.selection.force_fresh_handoff,
            )
        })
        .ok_or_else(|| {
            JsonRpcError::new(
                ERR_INVALID_PARAMS,
                format!("unknown sessionId '{session_id}'"),
            )
        })?;

    let tasks = state
        .store
        .list_tasks(session_id.clone())
        .await
        .map_err(|err| core_to_rpc(&err, &state.redactor))?;
    let checkpoint = match &active_runtime {
        Some(rt) => state
            .store
            .get_checkpoint(session_id.clone(), rt.clone())
            .await
            .map_err(|err| core_to_rpc(&err, &state.redactor))?,
        None => None,
    };

    let confirmed_through = checkpoint.as_ref().map(|cp| cp.last_confirmed_event_id);
    let min_confirmed = confirmed_through.map_or(0, |event_id| event_id.0);
    let pending_contents: Vec<String> = state
        .store
        .list_events_after(session_id.clone(), confirmed_through)
        .await
        .map_err(|err| core_to_rpc(&err, &state.redactor))?
        .into_iter()
        .filter(|ev| !matches!(ev.kind, EventKind::Handoff | EventKind::PermissionDecision))
        .map(|ev| ev.content)
        .collect();
    let pending_count = pending_contents.len();
    let est_tokens: usize = tokio::task::spawn_blocking(move || {
        pending_contents
            .iter()
            .map(|content| count_tokens(content))
            .sum()
    })
    .await
    .unwrap_or(0);

    let mut out = String::from("[kat0-nexus handoff]\n");
    if mark_fresh {
        out.push_str(
            "- action: armed fresh_handoff=true (next runtime switch will rebuild conservatively)\n",
        );
    }
    out.push_str(&format!(
        "- active runtime: {}\n\
         - confirmed checkpoint: #{min_confirmed}\n\
         - pending delta events: {pending_count} (~{est_tokens} estimated tokens)\n\
         - tracked tasks: {}\n\
         - fresh_handoff armed: {fresh_armed}\n",
        active_runtime
            .as_ref()
            .map(|r| r.as_str())
            .unwrap_or("none"),
        tasks.len()
    ));
    Ok(out)
}

async fn render_mcp(state: &Arc<ServerState>) -> String {
    let configured_count = state.config.mcp.servers.len();
    let forwarding_policy = state.config.mcp.client_forwarded.as_str();
    let discovery_mode = state.config.mcp.tool_discovery.as_str();
    let broker_transport = state.config.mcp.broker.transport.as_str();

    let mut out = format!(
        "[kat0-nexus mcp]\n\
         - configured local servers: {configured_count} (tool_discovery={discovery_mode}, broker_transport={broker_transport})\n\
         - client_forwarded policy: {forwarding_policy}\n"
    );

    if let Some(mgr) = state.mcp_manager() {
        let injections = mgr.injections();
        if injections.is_empty() {
            out.push_str("- active runtime injections: none\n");
        } else {
            out.push_str(&format!(
                "- active runtime injections ({}):\n",
                injections.len()
            ));
            for inj in injections {
                match inj {
                    McpServerInjection::LoopbackHttp { name, .. } => {
                        out.push_str(&format!("  * {name} (loopback-http)\n"));
                    }
                    McpServerInjection::Stdio { name, .. } => {
                        out.push_str(&format!("  * {name} (stdio)\n"));
                    }
                }
            }
        }
    } else {
        out.push_str("- active runtime injections: manager not active\n");
    }

    out
}

async fn render_trust(
    state: &Arc<ServerState>,
    session_id: &SessionId,
) -> Result<String, JsonRpcError> {
    let cwd = state
        .session_registry
        .with_session(session_id, |session| session.cwd.clone())
        .ok_or_else(|| {
            JsonRpcError::new(
                ERR_INVALID_PARAMS,
                format!("unknown sessionId '{session_id}'"),
            )
        })?;

    let scope_label = if let Some(perm_mgr) = state.permission_manager() {
        match perm_mgr
            .effective_trust(session_id, &cwd)
            .await
            .map_err(|err| core_to_rpc(&err, &state.redactor))?
        {
            Some(TrustScope::Session) => "session",
            Some(TrustScope::Persistent) => "persistent",
            Some(TrustScope::Denied) => "denied",
            None => "untrusted (lazy prompt on first mediated operation)",
        }
    } else {
        "unavailable"
    };

    let fs_backend = match state.config.permissions.fs_backend {
        FsBackend::Sandbox => "sandbox (cap-std)",
        FsBackend::Client => "client (opt-in editor buffer delegation with cap-std fallback)",
    };

    Ok(format!(
        "[kat0-nexus trust]\n\
         - workspace: {}\n\
         - trust scope: {scope_label}\n\
         - permission profile: {} (approval={})\n\
         - fs_backend: {fs_backend}\n",
        cwd.as_str(),
        state.config.permissions.profile,
        state.config.permissions.approval,
    ))
}

fn truncate_excerpt(text: &str, max_bytes: usize) -> String {
    let single_line = text.replace(['\r', '\n'], " ");
    if single_line.len() <= max_bytes {
        return single_line;
    }
    format!(
        "{}...",
        kat0_nexus_core::text::truncate_utf8(&single_line, max_bytes)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_local_command_matches_only_nexus_prefix() {
        assert_eq!(
            parse_local_command("/nexus-status"),
            Some(LocalCommand::Status)
        );
        assert_eq!(
            parse_local_command("  /nexus-recall sqlite fts5  "),
            Some(LocalCommand::Recall("sqlite fts5"))
        );
        assert_eq!(
            parse_local_command("/nexus-handoff"),
            Some(LocalCommand::Handoff { mark_fresh: false })
        );
        assert_eq!(
            parse_local_command("/nexus-handoff fresh"),
            Some(LocalCommand::Handoff { mark_fresh: true })
        );
        assert_eq!(parse_local_command("/nexus-mcp"), Some(LocalCommand::Mcp));
        assert_eq!(
            parse_local_command("/nexus-trust"),
            Some(LocalCommand::Trust)
        );
        assert_eq!(
            parse_local_command("/nexus-unknown arg"),
            Some(LocalCommand::Unknown("/nexus-unknown"))
        );
        // Must never hijack native runtime slash commands or normal prompts.
        assert_eq!(parse_local_command("/compact"), None);
        assert_eq!(parse_local_command("/plan"), None);
        assert_eq!(parse_local_command("Explain /nexus-status"), None);
    }
}
