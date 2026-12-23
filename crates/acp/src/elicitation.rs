// SPDX-License-Identifier: AGPL-3.0-only

//! Outbound ACP `elicitation/create` (`form` / `url`) and `elicitation/complete`
//! broker with per-session tracking and immediate cancellation on `session/cancel`.
//!
//! Enforces Layer-0 [`validate_elicitation_request`] before any frame is sent:
//! - Rejects schemas exceeding `16 KiB` or `32` properties.
//! - Rejects `form` schemas attempting to harvest passwords, API keys, or OAuth tokens.
//! - Restricts `url` mode to `https://` or strictly loopback `http://`.
//! - Redacts user-facing messages through [`SecretRedactor`].

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use kat0_nexus_core::capabilities::NegotiatedClientCapabilities;
use kat0_nexus_core::elicitation::{
    ElicitationMode, redact_elicitation_params, validate_elicitation_request,
};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::build_notification;
use kat0_nexus_core::redaction::SharedRedactor;
use kat0_nexus_core::session::SessionId;
use serde_json::{Value, json};
use tokio::sync::{Mutex, RwLock, mpsc, oneshot};

use crate::outbound_rpc::OutboundClientRpc;
use crate::updates::emit_state_update;

const ELICITATION_TIMEOUT: Duration = Duration::from_secs(120);

struct PendingElicitation {
    tracking_id: u64,
    elicitation_id: Option<String>,
    mode: ElicitationMode,
    cancel_tx: oneshot::Sender<()>,
}

/// Manages active ACP `elicitation/create` requests per logical session,
/// enforcing capability gates, validation, redaction, and clean cancellation
/// on `session/cancel`.
pub(crate) struct ElicitationBroker {
    rpc: Arc<OutboundClientRpc>,
    out_tx: mpsc::Sender<Value>,
    client_capabilities: Arc<RwLock<NegotiatedClientCapabilities>>,
    redactor: SharedRedactor,
    active: Mutex<HashMap<SessionId, Vec<PendingElicitation>>>,
    next_tracking_id: AtomicU64,
}

impl std::fmt::Debug for ElicitationBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElicitationBroker").finish()
    }
}

impl ElicitationBroker {
    /// Creates a new [`ElicitationBroker`] bound to the live ACP client connection.
    #[must_use]
    pub(crate) fn new(
        rpc: Arc<OutboundClientRpc>,
        out_tx: mpsc::Sender<Value>,
        client_capabilities: Arc<RwLock<NegotiatedClientCapabilities>>,
        redactor: SharedRedactor,
    ) -> Self {
        Self {
            rpc,
            out_tx,
            client_capabilities,
            redactor,
            active: Mutex::new(HashMap::new()),
            next_tracking_id: AtomicU64::new(1),
        }
    }

    /// Validates, redacts, and mediates an `elicitation/create` (`form` or `url`)
    /// request to the frontend ACP client, aborting immediately if `session/cancel`
    /// arrives for `session_id`.
    pub(crate) async fn create_elicitation(
        &self,
        session_id: &SessionId,
        mut params: Value,
    ) -> Result<Value, CoreError> {
        let validated = validate_elicitation_request(&params)?;
        let caps = *self.client_capabilities.read().await;
        match validated.mode {
            ElicitationMode::Form if !caps.elicitation_form => {
                return Err(CoreError::PermissionDenied(
                    "ACP client did not negotiate elicitation.form capability".to_owned(),
                ));
            }
            ElicitationMode::Url if !caps.elicitation_url => {
                return Err(CoreError::PermissionDenied(
                    "ACP client did not negotiate elicitation.url capability".to_owned(),
                ));
            }
            _ => {}
        }

        // Redact user-facing message, requestedSchema fields, and URL query/fragment
        // values (L10), then stamp authoritative logical sessionId.
        if let Some(obj) = params.as_object_mut() {
            obj.insert(
                "sessionId".to_owned(),
                Value::String(session_id.as_str().to_owned()),
            );
            obj.insert("message".to_owned(), Value::String(validated.message));
        }
        redact_elicitation_params(&mut params, &self.redactor);

        let tracking_id = self.next_tracking_id.fetch_add(1, Ordering::Relaxed);
        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        {
            let mut guard = self.active.lock().await;
            guard
                .entry(session_id.clone())
                .or_default()
                .push(PendingElicitation {
                    tracking_id,
                    elicitation_id: validated.elicitation_id.clone(),
                    mode: validated.mode,
                    cancel_tx,
                });
        }

        emit_state_update(caps, &self.out_tx, session_id, "requires_action").await;

        let rpc_future = self
            .rpc
            .send_request("elicitation/create", params, ELICITATION_TIMEOUT);
        let result = tokio::select! {
            resp = rpc_future => resp.map_err(|err| CoreError::PermissionDenied(err.to_string())),
            _ = cancel_rx => {
                // `cancel_session_elicitations` already emitted `elicitation/complete`
                // once for cancelled URL elicitations (avoiding duplicate notifications).
                Err(CoreError::PermissionDenied(
                    "elicitation cancelled by session/cancel".to_owned(),
                ))
            }
        };

        self.remove_tracking(session_id, tracking_id).await;
        if result.is_ok()
            && validated.mode == ElicitationMode::Url
            && let Some(ref eid) = validated.elicitation_id
        {
            self.complete_url_elicitation(eid).await;
        }
        result
    }

    /// Emits the ACP `elicitation/complete` notification for a finished or
    /// cancelled out-of-band `url` elicitation.
    pub(crate) async fn complete_url_elicitation(&self, elicitation_id: &str) {
        let notif = build_notification(
            "elicitation/complete",
            json!({
                "elicitationId": elicitation_id,
            }),
        );
        let _ = self.out_tx.send(notif).await;
    }

    /// Cancels every pending elicitation bound to `session_id` (invoked on
    /// `session/cancel` and hot workspace revocation).
    pub(crate) async fn cancel_session_elicitations(&self, session_id: &SessionId) {
        let pending = {
            let mut guard = self.active.lock().await;
            guard.remove(session_id).unwrap_or_default()
        };
        for item in pending {
            let _ = item.cancel_tx.send(());
            if item.mode == ElicitationMode::Url
                && let Some(eid) = item.elicitation_id
            {
                self.complete_url_elicitation(&eid).await;
            }
        }
    }

    async fn remove_tracking(&self, session_id: &SessionId, tracking_id: u64) {
        let mut guard = self.active.lock().await;
        if let Some(entries) = guard.get_mut(session_id) {
            entries.retain(|e| e.tracking_id != tracking_id);
            if entries.is_empty() {
                guard.remove(session_id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kat0_nexus_core::redaction::SecretRedactor;

    #[tokio::test]
    async fn cancelling_url_elicitation_emits_complete_notification_exactly_once()
    -> Result<(), Box<dyn std::error::Error>> {
        let (out_tx, mut out_rx) = mpsc::channel::<Value>(16);
        let rpc = Arc::new(OutboundClientRpc::new(out_tx.clone()));
        let caps = Arc::new(RwLock::new(NegotiatedClientCapabilities {
            elicitation_url: true,
            ..NegotiatedClientCapabilities::default()
        }));
        let broker = Arc::new(ElicitationBroker::new(
            Arc::clone(&rpc),
            out_tx,
            caps,
            SharedRedactor::new(SecretRedactor::new()),
        ));

        let sid = SessionId::new("sess-elicit-once")?;
        let broker_task = Arc::clone(&broker);
        let sid_task = sid.clone();
        let req_task = tokio::spawn(async move {
            broker_task
                .create_elicitation(
                    &sid_task,
                    json!({
                        "mode": "url",
                        "elicitationId": "elicit-42",
                        "url": "https://example.com/authorize",
                        "message": "Complete authorization in browser."
                    }),
                )
                .await
        });

        // Wait until `elicitation/create` hits the outbound channel.
        let mut create_id = None;
        while let Some(frame) = out_rx.recv().await {
            if frame.get("method").and_then(Value::as_str) == Some("elicitation/create") {
                create_id = frame.get("id").cloned();
                break;
            }
        }
        let create_id = create_id.ok_or("missing elicitation/create request id")?;

        broker.cancel_session_elicitations(&sid).await;
        let outcome = req_task.await?;
        assert!(outcome.is_err());
        assert_eq!(rpc.pending_len(), 0);

        let mut complete_count = 0usize;
        let mut cancel_request_count = 0usize;
        while let Ok(frame) = out_rx.try_recv() {
            match frame.get("method").and_then(Value::as_str) {
                Some("elicitation/complete") if frame["params"]["elicitationId"] == "elicit-42" => {
                    complete_count += 1;
                }
                Some("$/cancel_request") if frame["params"]["requestId"] == create_id => {
                    cancel_request_count += 1;
                }
                _ => {}
            }
        }
        assert_eq!(
            complete_count, 1,
            "expected exactly one elicitation/complete notification on cancel"
        );
        assert_eq!(
            cancel_request_count, 1,
            "expected exactly one $/cancel_request notification on abandoned elicitation"
        );
        Ok(())
    }
}
