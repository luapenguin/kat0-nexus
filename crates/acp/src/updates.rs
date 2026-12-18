// SPDX-License-Identifier: AGPL-3.0-only

//! Capability-gated ephemeral ACP `session/update` emitters (`usage_update`,
//! `compaction_update`, `notice`, and `state_update`).
//!
//! None of these notifications are ever written to SQLite `session_events` or
//! presented as user prompts; every text payload passes through `SecretRedactor`.

use agent_client_protocol::v1::schema::{
    ContentBlock, ContentChunk, SessionId as AcpSessionId, SessionNotification, SessionUpdate,
    TextContent,
};
use kat0_nexus_core::capabilities::NegotiatedClientCapabilities;
use kat0_nexus_core::jsonrpc::build_notification;
use kat0_nexus_core::redaction::SecretRedactor;
use kat0_nexus_core::session::SessionId;
use serde_json::{Value, json};
use tokio::sync::mpsc;

/// Emits `usage_update` using strictly real runtime token metrics and a known
/// positive context window size (`cost` is intentionally omitted for personal
/// subscriptions).
pub(crate) async fn emit_usage_update(
    out_tx: &mpsc::Sender<Value>,
    session_id: &SessionId,
    used: u64,
    size: u64,
) {
    if size == 0 {
        return;
    }
    let notif = build_notification(
        "session/update",
        json!({
            "sessionId": session_id.as_str(),
            "update": {
                "sessionUpdate": "usage_update",
                "used": used,
                "size": size,
            }
        }),
    );
    let _ = out_tx.send(notif).await;
}

/// Emits `compaction_update` (`status: "in_progress"`) when the client
/// negotiated `session.compaction`.
pub(crate) async fn emit_compaction_in_progress(
    caps: NegotiatedClientCapabilities,
    out_tx: &mpsc::Sender<Value>,
    session_id: &SessionId,
    compaction_id: &str,
) {
    if !caps.session_compaction {
        return;
    }
    let notif = build_notification(
        "session/update",
        json!({
            "sessionId": session_id.as_str(),
            "update": {
                "sessionUpdate": "compaction_update",
                "compactionId": compaction_id,
                "status": "in_progress",
            }
        }),
    );
    let _ = out_tx.send(notif).await;
}

/// Emits `compaction_update` (`status: "completed"`) carrying a concise,
/// secret-redacted summary with explicitly labeled **estimated** token counts.
pub(crate) async fn emit_compaction_completed(
    caps: NegotiatedClientCapabilities,
    out_tx: &mpsc::Sender<Value>,
    session_id: &SessionId,
    compaction_id: &str,
    summary: &str,
    redactor: &SecretRedactor,
) {
    if !caps.session_compaction {
        return;
    }
    let safe_summary = redactor.redact(summary);
    let notif = build_notification(
        "session/update",
        json!({
            "sessionId": session_id.as_str(),
            "update": {
                "sessionUpdate": "compaction_update",
                "compactionId": compaction_id,
                "status": "completed",
                "summary": [
                    {
                        "type": "text",
                        "text": safe_summary,
                    }
                ],
            }
        }),
    );
    let _ = out_tx.send(notif).await;
}

/// Emits `compaction_update` (`status: "failed"`) when local compression
/// degraded to `fallback = "uncompressed"`.
pub(crate) async fn emit_compaction_failed(
    caps: NegotiatedClientCapabilities,
    out_tx: &mpsc::Sender<Value>,
    session_id: &SessionId,
    compaction_id: &str,
    error_detail: &str,
    redactor: &SecretRedactor,
) {
    if !caps.session_compaction {
        return;
    }
    let safe_err = redactor.redact(error_detail);
    let notif = build_notification(
        "session/update",
        json!({
            "sessionId": session_id.as_str(),
            "update": {
                "sessionUpdate": "compaction_update",
                "compactionId": compaction_id,
                "status": "failed",
                "error": safe_err,
            }
        }),
    );
    let _ = out_tx.send(notif).await;
}

/// Builds an ephemeral redacted notice frame (`notice` when the client
/// negotiated `session.notices`, degrading to an `agent_thought_chunk` banner
/// on minimal ACP v1 clients).
#[must_use]
pub(crate) fn build_ephemeral_notice(
    caps: NegotiatedClientCapabilities,
    session_id: &SessionId,
    severity: &str,
    title: &str,
    description: &str,
    redactor: &SecretRedactor,
) -> Value {
    let safe_title = redactor.redact(title);
    let safe_desc = redactor.redact(description);

    if caps.session_notices {
        build_notification(
            "session/update",
            json!({
                "sessionId": session_id.as_str(),
                "update": {
                    "sessionUpdate": "notice",
                    "severity": severity,
                    "title": safe_title,
                    "description": safe_desc,
                }
            }),
        )
    } else {
        let notif = SessionNotification::new(
            AcpSessionId::new(session_id.as_str()),
            SessionUpdate::AgentThoughtChunk(ContentChunk::new(ContentBlock::Text(
                TextContent::new(format!("[kat0-nexus] {safe_title}: {safe_desc}\n")),
            ))),
        );
        build_notification(
            "session/update",
            serde_json::to_value(&notif).unwrap_or_else(|_| json!({})),
        )
    }
}

/// Emits a structured `notice` frame strictly when the client negotiated
/// `session.notices` (avoiding extra thought banners on minimal clients).
pub(crate) async fn emit_notice_if_supported(
    caps: NegotiatedClientCapabilities,
    out_tx: &mpsc::Sender<Value>,
    session_id: &SessionId,
    severity: &str,
    title: &str,
    description: &str,
    redactor: &SecretRedactor,
) {
    if !caps.session_notices {
        return;
    }
    let frame = build_ephemeral_notice(caps, session_id, severity, title, description, redactor);
    let _ = out_tx.send(frame).await;
}

/// Emits `state_update` (`"running"`, `"idle"`, `"requires_action"`, `"background"`)
/// strictly when the client negotiated `session.state`.
pub(crate) async fn emit_state_update(
    caps: NegotiatedClientCapabilities,
    out_tx: &mpsc::Sender<Value>,
    session_id: &SessionId,
    state: &str,
) {
    if !caps.session_state {
        return;
    }
    let notif = build_notification(
        "session/update",
        json!({
            "sessionId": session_id.as_str(),
            "update": {
                "sessionUpdate": "state_update",
                "state": state,
            }
        }),
    );
    let _ = out_tx.send(notif).await;
}
