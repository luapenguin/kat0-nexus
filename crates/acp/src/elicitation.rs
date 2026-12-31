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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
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
use tokio::sync::{RwLock, mpsc};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::outbound_rpc::{OutboundClientRpc, OutboundRpcError};
use crate::updates::emit_state_update;

const ELICITATION_TIMEOUT: Duration = Duration::from_secs(120);

struct PendingElicitation {
    tracking_id: u64,
    cancellation: CancellationToken,
}

struct TrackingGuard<'a> {
    broker: &'a ElicitationBroker,
    session_id: &'a SessionId,
    tracking_id: u64,
}

impl Drop for TrackingGuard<'_> {
    fn drop(&mut self) {
        let mut active = self
            .broker
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(entries) = active.get_mut(self.session_id) {
            entries.retain(|entry| entry.tracking_id != self.tracking_id);
            if entries.is_empty() {
                active.remove(self.session_id);
            }
        }
    }
}

pub(super) fn elicitation_cancelled() -> CoreError {
    CoreError::PermissionDenied("elicitation cancelled with its turn".into())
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
    /// request to the frontend ACP client until the originating turn is cancelled.
    pub(crate) async fn create_elicitation(
        &self,
        session_id: &SessionId,
        mut params: Value,
        cancellation: CancellationToken,
    ) -> Result<Value, CoreError> {
        if cancellation.is_cancelled() {
            return Err(elicitation_cancelled());
        }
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
        self.active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(session_id.clone())
            .or_default()
            .push(PendingElicitation {
                tracking_id,
                cancellation: cancellation.clone(),
            });
        let _tracking = TrackingGuard {
            broker: self,
            session_id,
            tracking_id,
        };

        tokio::select! {
            biased;
            () = cancellation.cancelled() => return Err(elicitation_cancelled()),
            () = emit_state_update(caps, &self.out_tx, session_id, "requires_action") => {}
        }

        let deadline = Instant::now() + ELICITATION_TIMEOUT;
        let mut enqueued = false;
        let result = self
            .rpc
            .request_with_enqueue(
                "elicitation/create",
                params,
                ELICITATION_TIMEOUT,
                Some(&cancellation),
                || {
                    enqueued = true;
                    Ok(Some(deadline))
                },
            )
            .await;

        if enqueued
            && (result.is_ok() || matches!(result, Err(OutboundRpcError::Cancelled)))
            && validated.mode == ElicitationMode::Url
            && let Some(ref eid) = validated.elicitation_id
        {
            self.complete_url_elicitation(eid).await;
        }
        result.map_err(|err| match err {
            OutboundRpcError::Cancelled => elicitation_cancelled(),
            other => CoreError::PermissionDenied(other.to_string()),
        })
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
        self.rpc.deliver_cleanup(notif).await;
    }

    /// Cancels every pending elicitation bound to a closing session.
    pub(crate) fn cancel_session_elicitations(&self, session_id: &SessionId) {
        let pending = self
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(session_id)
            .unwrap_or_default();
        for item in pending {
            item.cancellation.cancel();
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
                    CancellationToken::new(),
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

        broker.cancel_session_elicitations(&sid);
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
