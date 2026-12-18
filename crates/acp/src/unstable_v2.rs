// SPDX-License-Identifier: AGPL-3.0-only

//! Opt-in unstable ACP v2 protocol preparation (`--features acp-unstable-v2`).
//!
//! This module is **disabled by default**. Even when compiled in, ACP v2
//! negotiation and `cursor_update` / `cursorId` fork semantics activate ONLY
//! when the connected client explicitly requests them during `initialize`.

use agent_client_protocol::schema::ProtocolVersion;
use kat0_nexus_core::capabilities::NegotiatedClientCapabilities;
use kat0_nexus_core::jsonrpc::{ERR_INVALID_PARAMS, JsonRpcError, build_notification};
use kat0_nexus_core::session::{EventId, SessionId};
use serde_json::{Value, json};
use tokio::sync::mpsc;

/// Negotiates `ProtocolVersion::V2` strictly when the client explicitly
/// requested protocol version `2` during `initialize`; otherwise stays on
/// stable `ProtocolVersion::V1`.
#[must_use]
pub(crate) fn negotiate_protocol_version(params: &Value) -> ProtocolVersion {
    match params.get("protocolVersion") {
        Some(Value::Number(n)) if n.as_u64() == Some(2) => ProtocolVersion::V2,
        Some(Value::String(s)) if s == "2" || s.eq_ignore_ascii_case("v2") => ProtocolVersion::V2,
        _ => ProtocolVersion::V1,
    }
}

/// Constructs a deterministic, session-scoped fork cursor identifier for
/// `event_id` and emits a `cursor_update` notification when the client
/// negotiated `session.cursors`.
pub(crate) async fn emit_fork_cursor_update(
    caps: NegotiatedClientCapabilities,
    out_tx: &mpsc::Sender<Value>,
    session_id: &SessionId,
    event_id: EventId,
    message_id: &str,
) -> Option<String> {
    if !caps.session_cursors {
        return None;
    }
    let cursor_id = format!("cur-ev-{}", event_id.0);
    let notif = build_notification(
        "session/update",
        json!({
            "sessionId": session_id.as_str(),
            "update": {
                "sessionUpdate": "cursor_update",
                "cursorId": cursor_id,
                "capabilities": {
                    "fork": {}
                },
                "anchor": {
                    "type": "user_message",
                    "messageId": message_id,
                    "position": "after"
                }
            }
        }),
    );
    let _ = out_tx.send(notif).await;
    Some(cursor_id)
}

/// Validates and decodes an optional `cursorId` (`"cur-ev-<u64>"`) passed to
/// `session/fork` when `acp-unstable-v2` is active.
pub(crate) fn resolve_fork_cursor_event_id(
    params: &Value,
    known_cursors: &std::collections::HashMap<String, EventId>,
) -> Result<Option<EventId>, JsonRpcError> {
    let Some(raw) = params.get("cursorId") else {
        return Ok(None);
    };
    if raw.is_null() {
        return Ok(None);
    }
    let Some(cursor_id) = raw.as_str() else {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            "session/fork 'cursorId' must be a string",
        ));
    };
    if let Some(&ev_id) = known_cursors.get(cursor_id) {
        return Ok(Some(ev_id));
    }
    Err(JsonRpcError::new(
        ERR_INVALID_PARAMS,
        format!("unknown or non-forkable cursorId '{cursor_id}'"),
    ))
}
