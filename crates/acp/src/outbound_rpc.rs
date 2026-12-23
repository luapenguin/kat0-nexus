// SPDX-License-Identifier: AGPL-3.0-only

//! Outbound ACP request correlation and cancellation.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use agent_client_protocol::v1::schema::{CancelRequestNotification, RequestId};
use kat0_nexus_core::jsonrpc::{JsonRpcError, build_notification, build_request};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

use crate::permissions::pending::PendingPermissionRegistry;

const CLEANUP_SEND_TIMEOUT: Duration = Duration::from_millis(100);

/// A typed client RPC failure. Client-provided error text is discarded at ingress.
#[derive(Debug)]
pub(crate) enum OutboundRpcError {
    ClientRejected { code: i64 },
    Disconnected,
    ChannelClosed,
    QueueTimedOut,
    ApprovalWaitCapExceeded,
    TimedOut,
    Cancelled,
    IdRangeExhausted,
    Serialization,
    PermissionCapacity,
    MalformedPermission,
    UnknownOption,
}

impl std::fmt::Display for OutboundRpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ClientRejected { code } => {
                write!(f, "the ACP client returned an RPC error ({code})")
            }
            Self::Disconnected => f.write_str("the ACP client disconnected"),
            Self::ChannelClosed => {
                f.write_str("the ACP outbound channel closed before sending the request")
            }
            Self::ApprovalWaitCapExceeded => {
                f.write_str("the cumulative interactive approval wait cap was exceeded")
            }
            Self::QueueTimedOut => {
                f.write_str("the ACP outbound queue did not accept the request before its deadline")
            }
            Self::TimedOut => f.write_str("the ACP client did not answer before the deadline"),
            Self::Cancelled => f.write_str("the ACP request was cancelled"),
            Self::IdRangeExhausted => f.write_str("the ACP request ID range is exhausted"),
            Self::Serialization => f.write_str("could not serialize the ACP request"),
            Self::PermissionCapacity => {
                f.write_str("the session reached its concurrent permission limit")
            }
            Self::MalformedPermission => {
                f.write_str("the ACP client returned a malformed permission response")
            }
            Self::UnknownOption => {
                f.write_str("the ACP client selected a permission option that was not offered")
            }
        }
    }
}

impl std::error::Error for OutboundRpcError {}

struct CleanupFrame<'a> {
    rpc: &'a OutboundClientRpc,
    frame: Option<Value>,
}

impl CleanupFrame<'_> {
    fn send(mut self, permit: mpsc::Permit<'_, Value>) {
        if let Some(frame) = self.frame.take() {
            permit.send(frame);
        }
    }
}

impl Drop for CleanupFrame<'_> {
    fn drop(&mut self) {
        if let Some(frame) = self.frame.take() {
            self.rpc.try_cleanup(frame);
        }
    }
}

/// Shared outbound-request registry for server -> client ACP RPCs such as
/// `session/request_permission`.
#[derive(Debug)]
pub(crate) struct OutboundClientRpc {
    out_tx: mpsc::Sender<Value>,
    pending: Mutex<Correlation>,
    disconnected: watch::Sender<bool>,
    /// Registry of permission decisions associated with this connection.
    pub(crate) permissions: PendingPermissionRegistry,
}

#[derive(Debug)]
struct Correlation {
    next_id: u64,
    requests: Option<HashMap<u64, PendingRequest>>,
}

#[derive(Debug)]
struct PendingRequest {
    response: oneshot::Sender<Result<Value, OutboundRpcError>>,
    enqueued: bool,
}

struct PendingRequestGuard<'a> {
    rpc: &'a OutboundClientRpc,
    id: u64,
    cancel_frame: Option<Value>,
}

impl PendingRequestGuard<'_> {
    fn abandon(&mut self) -> Option<Value> {
        let request = self.rpc.lock().requests.as_mut()?.remove(&self.id)?;
        if request.enqueued {
            self.cancel_frame.take()
        } else {
            None
        }
    }
}

impl Drop for PendingRequestGuard<'_> {
    fn drop(&mut self) {
        if let Some(frame) = self.abandon() {
            self.rpc.try_cleanup(frame);
        }
    }
}

impl OutboundClientRpc {
    pub(crate) fn new(out_tx: mpsc::Sender<Value>) -> Self {
        Self {
            out_tx,
            pending: Mutex::new(Correlation {
                next_id: 1,
                requests: Some(HashMap::new()),
            }),
            disconnected: watch::Sender::new(false),
            permissions: PendingPermissionRegistry::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Correlation> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Correlates a client request with its single terminal response.
    ///
    /// Enqueue and response waits share a single absolute deadline so
    /// conventional client RPCs (`fs/*`, `elicitation/create`) never exceed
    /// their configured timeout under queue backpressure.
    pub(crate) async fn send_request(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, OutboundRpcError> {
        let now = Instant::now();
        let deadline = now.checked_add(timeout);
        self.request_with_enqueue(method, params, timeout, None, move || Ok(deadline))
            .await
    }

    /// Sends a request whose enqueue wait is bounded by `enqueue_timeout` and
    /// whose response deadline is computed atomically inside `on_enqueue` once
    /// the outbound slot is acquired.
    pub(crate) async fn request_with_enqueue(
        &self,
        method: &str,
        params: Value,
        enqueue_timeout: Duration,
        cancellation: Option<&watch::Sender<bool>>,
        on_enqueue: impl FnOnce() -> Result<Option<Instant>, OutboundRpcError>,
    ) -> Result<Value, OutboundRpcError> {
        let mut disconnected = self.disconnected.subscribe();
        let (response, rx) = oneshot::channel();
        let (id, request_id) = {
            let mut state = self.lock();
            let id = state.next_id;
            let request_id = i64::try_from(id).map_err(|_| OutboundRpcError::IdRangeExhausted)?;
            state
                .requests
                .as_mut()
                .ok_or(OutboundRpcError::Disconnected)?
                .insert(
                    id,
                    PendingRequest {
                        response,
                        enqueued: false,
                    },
                );
            state.next_id += 1;
            (id, request_id)
        };
        let mut cleanup = PendingRequestGuard {
            rpc: self,
            id,
            cancel_frame: None,
        };

        let cancel = serde_json::to_value(CancelRequestNotification::new(RequestId::Number(
            request_id,
        )))
        .map_err(|_| OutboundRpcError::Serialization)?;
        cleanup.cancel_frame = Some(build_notification("$/cancel_request", cancel));

        let frame = build_request(id, method, params);
        let cancelled = async {
            if let Some(signal) = cancellation {
                let _ = signal.subscribe().wait_for(|value| *value).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::pin!(cancelled);
        let enqueue_deadline = Instant::now().checked_add(enqueue_timeout);
        let permit = tokio::select! {
            biased;
            _ = &mut cancelled => return Err(OutboundRpcError::Cancelled),
            _ = disconnected.wait_for(|closed| *closed) => return Err(OutboundRpcError::Disconnected),
            _ = async {
                if let Some(deadline) = enqueue_deadline {
                    tokio::time::sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => return Err(OutboundRpcError::QueueTimedOut),
            permit = self.out_tx.reserve() => permit.map_err(|_| OutboundRpcError::ChannelClosed)?,
        };
        let response_deadline = {
            let mut pending = self.lock();
            let request = pending
                .requests
                .as_mut()
                .and_then(|map| map.get_mut(&id))
                .ok_or(OutboundRpcError::Disconnected)?;
            let cancelled = cancellation.map(watch::Sender::borrow);
            if cancelled.as_ref().is_some_and(|value| **value) {
                return Err(OutboundRpcError::Cancelled);
            }
            if *self.disconnected.borrow() {
                return Err(OutboundRpcError::Disconnected);
            }
            let deadline = on_enqueue()?;
            permit.send(frame);
            request.enqueued = true;
            deadline
        };
        tokio::pin!(rx);
        let outcome = tokio::select! {
            biased;
            result = &mut rx => return result.unwrap_or(Err(OutboundRpcError::Disconnected)),
            _ = &mut cancelled => OutboundRpcError::Cancelled,
            _ = async {
                if let Some(deadline) = response_deadline {
                    tokio::time::sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => OutboundRpcError::TimedOut,
        };
        if let Some(frame) = cleanup.abandon() {
            self.deliver_cleanup(frame).await;
            Err(outcome)
        } else {
            // A response or EOF acquired the correlation lock first.
            rx.await.unwrap_or(Err(OutboundRpcError::Disconnected))
        }
    }

    /// Attempts ordered cleanup without holding up turn cancellation.
    pub(crate) async fn deliver_cleanup(&self, frame: Value) {
        let delivery = CleanupFrame {
            rpc: self,
            frame: Some(frame),
        };
        if let Ok(Ok(permit)) =
            tokio::time::timeout(CLEANUP_SEND_TIMEOUT, self.out_tx.reserve()).await
        {
            delivery.send(permit);
        }
    }

    /// Attempts synchronous notification from a dropped waiter.
    pub(crate) fn try_cleanup(&self, frame: Value) {
        if !*self.disconnected.borrow() && self.out_tx.try_send(frame).is_err() {
            tracing::warn!("could not queue abandoned ACP request cleanup");
        }
    }

    /// Sends a notification, waiting at most `timeout` for room in the bounded
    /// outbound queue. Returns `false` when it could not be queued.
    pub(crate) async fn send_notification(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> bool {
        self.out_tx
            .send_timeout(build_notification(method, params), timeout)
            .await
            .is_ok()
    }

    #[cfg(test)]
    pub(crate) fn pending_len(&self) -> usize {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .requests
            .as_ref()
            .map_or(0, HashMap::len)
    }

    /// Closes correlation and wakes permission, filesystem and elicitation waiters at EOF.
    pub(crate) fn disconnect(&self) {
        self.disconnected.send_replace(true);
        self.permissions.cancel_all();
        let pending = self.lock().requests.take();
        drop(pending);
    }

    pub(crate) fn resolve_response(
        &self,
        id: Value,
        result: Option<Value>,
        error: Option<JsonRpcError>,
    ) {
        let Some(num_id) = id.as_u64() else {
            return;
        };
        let waiter = {
            let mut guard = self.lock();
            guard.requests.as_mut().and_then(|pending| {
                pending.get(&num_id).filter(|request| request.enqueued)?;
                pending.remove(&num_id)
            })
        };
        if let Some(request) = waiter {
            let outcome = match error {
                Some(err) if err.code == -32800 => Err(OutboundRpcError::Cancelled),
                Some(err) => Err(OutboundRpcError::ClientRejected { code: err.code }),
                None => Ok(result.unwrap_or(Value::Null)),
            };
            let _ = request.response.send(outcome);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use tokio::sync::{mpsc, oneshot};

    use super::*;

    #[tokio::test]
    async fn outbound_client_rpc_cleans_up_pending_entry_on_select_cancellation()
    -> Result<(), Box<dyn std::error::Error>> {
        let (tx, mut rx) = mpsc::channel::<Value>(8);
        let rpc = Arc::new(OutboundClientRpc::new(tx));

        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        let rpc_clone = Arc::clone(&rpc);
        let task = tokio::spawn(async move {
            tokio::select! {
                res = rpc_clone.send_request("elicitation/create", serde_json::json!({}), Duration::from_secs(30)) => res,
                _ = cancel_rx => Err(OutboundRpcError::Cancelled),
            }
        });

        // Wait until the outbound request frame is actually enqueued so `pending` holds the entry.
        let frame = rx.recv().await.ok_or("expected outbound request frame")?;
        assert_eq!(frame["method"], "elicitation/create");
        assert_eq!(rpc.pending_len(), 1);

        let _ = cancel_tx.send(());
        let outcome = task.await?;
        assert!(outcome.is_err());
        assert_eq!(rpc.pending_len(), 0);
        assert_eq!(
            rx.recv().await.ok_or("missing cancellation")?,
            serde_json::json!({
                "jsonrpc":"2.0", "method":"$/cancel_request", "params":{"requestId":frame["id"]}
            })
        );
        Ok(())
    }

    #[tokio::test]
    async fn send_request_shares_single_absolute_deadline_across_enqueue_and_response()
    -> Result<(), Box<dyn std::error::Error>> {
        let (tx, mut rx) = mpsc::channel::<Value>(1);
        // Saturate the single outbound slot to induce enqueue backpressure.
        tx.send(serde_json::json!({"filler": true})).await?;
        let rpc = OutboundClientRpc::new(tx);

        let started = Instant::now();
        let req = rpc.send_request(
            "fs/read_text_file",
            serde_json::json!({"path": "a.txt"}),
            Duration::from_millis(120),
        );
        tokio::pin!(req);

        // Hold queue backpressure for 70ms, then free the slot so the request enqueues
        // with only ~50ms remaining on its single absolute deadline.
        tokio::select! {
            biased;
            res = &mut req => return Err(format!("unexpected early completion: {res:?}").into()),
            () = tokio::time::sleep(Duration::from_millis(70)) => {}
        }
        let _filler = rx.recv().await.ok_or("missing filler")?;
        let frame = tokio::select! {
            frame = rx.recv() => frame.ok_or("missing request frame")?,
            res = &mut req => return Err(format!("unexpected completion before enqueue: {res:?}").into()),
        };
        assert_eq!(frame["method"], "fs/read_text_file");

        let outcome = req.await;
        let elapsed = started.elapsed();
        assert!(matches!(outcome, Err(OutboundRpcError::TimedOut)));
        assert!(
            elapsed < Duration::from_millis(180),
            "enqueue + response must share one 120ms deadline (elapsed {elapsed:?})"
        );
        Ok(())
    }
}
