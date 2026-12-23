// SPDX-License-Identifier: AGPL-3.0-only

//! Connection-local permission lifetimes shared by native mediation and the MCP broker.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use agent_client_protocol::v1::schema::{
    RequestPermissionOutcome, RequestPermissionRequest, RequestPermissionResponse,
    SessionId as AcpSessionId, SessionNotification, SessionUpdate, ToolCallId, ToolCallStatus,
    ToolCallUpdate, ToolCallUpdateFields,
};
use kat0_nexus_core::jsonrpc::build_notification;
use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
use kat0_nexus_core::session::SessionId;
use serde_json::Value;
use tokio::sync::watch;

use crate::outbound_rpc::{OutboundClientRpc, OutboundRpcError};

const MAX_PENDING_PERMISSIONS_PER_SESSION: usize = 64;

#[derive(Debug)]
struct Entry {
    root: CanonicalWorkspaceRoot,
    cancelled: Arc<watch::Sender<bool>>,
}

#[derive(Debug, Default)]
struct SessionPermissions {
    entries: Vec<Entry>,
    attempt: Option<Arc<Attempt>>,
}

#[derive(Debug, Default)]
struct Attempt {
    cancelled: std::sync::atomic::AtomicBool,
    prompted: std::sync::atomic::AtomicBool,
}

/// Tracks dialog decisions until their caller has finished applying them.
#[derive(Debug, Default)]
pub(crate) struct PendingPermissionRegistry(Mutex<HashMap<SessionId, SessionPermissions>>);

impl PendingPermissionRegistry {
    fn lock(&self) -> MutexGuard<'_, HashMap<SessionId, SessionPermissions>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Begins a runtime attempt and records whether it asks for a permission.
    pub(crate) fn begin_attempt<'a>(&'a self, session: &'a SessionId) -> PermissionAttempt<'a> {
        let attempt = Arc::new(Attempt::default());
        let mut sessions = self.lock();
        let state = sessions.entry(session.clone()).or_default();
        Self::cancel(state);
        state.attempt = Some(Arc::clone(&attempt));
        PermissionAttempt {
            registry: self,
            session,
            attempt,
        }
    }

    /// Registers a native permission before it can enter the outbound queue.
    pub(super) fn register<'a>(
        &'a self,
        session: &SessionId,
        root: &CanonicalWorkspaceRoot,
    ) -> Result<PendingPermission<'a>, OutboundRpcError> {
        self.register_inner(session, root, false)
    }

    /// Registers a broker permission only while its runtime attempt is active.
    pub(crate) fn register_for_attempt<'a>(
        &'a self,
        session: &SessionId,
        root: &CanonicalWorkspaceRoot,
    ) -> Result<PendingPermission<'a>, OutboundRpcError> {
        self.register_inner(session, root, true)
    }

    fn register_inner<'a>(
        &'a self,
        session: &SessionId,
        root: &CanonicalWorkspaceRoot,
        require_attempt: bool,
    ) -> Result<PendingPermission<'a>, OutboundRpcError> {
        use std::sync::atomic::Ordering::Relaxed;
        let mut sessions = self.lock();
        if require_attempt
            && !sessions
                .get(session)
                .is_some_and(|state| state.attempt.is_some())
        {
            return Err(OutboundRpcError::Cancelled);
        }
        let state = sessions.entry(session.clone()).or_default();
        if state
            .attempt
            .as_ref()
            .is_some_and(|attempt| attempt.cancelled.load(Relaxed))
        {
            return Err(OutboundRpcError::Cancelled);
        }
        if state.entries.len() >= MAX_PENDING_PERMISSIONS_PER_SESSION {
            return Err(OutboundRpcError::PermissionCapacity);
        }
        let cancelled = Arc::new(watch::Sender::new(false));
        state.entries.push(Entry {
            root: root.clone(),
            cancelled: Arc::clone(&cancelled),
        });
        Ok(PendingPermission {
            registry: self,
            session: session.clone(),
            cancelled,
            attempt: state.attempt.clone(),
        })
    }

    /// Invalidates all pending decisions for a session and stops its active attempt.
    pub(crate) fn cancel_session(&self, session: &SessionId) {
        if let Some(state) = self.lock().get_mut(session) {
            Self::cancel(state);
        }
    }

    /// Invalidates decisions for the revoked root, including descendant roots.
    pub(crate) fn cancel_root(&self, root: &CanonicalWorkspaceRoot) {
        for state in self.lock().values_mut() {
            if state.entries.iter().any(|entry| {
                &entry.root == root || root.strictly_contains_lexical(entry.root.as_str())
            }) {
                Self::cancel(state);
            }
        }
    }

    /// Invalidates all permissions when the client disconnects.
    pub(crate) fn cancel_all(&self) {
        for state in self.lock().values_mut() {
            Self::cancel(state);
        }
    }

    #[cfg(test)]
    pub(crate) fn pending_count(&self, session: &SessionId) -> usize {
        self.lock()
            .get(session)
            .map_or(0, |state| state.entries.len())
    }

    #[cfg(test)]
    pub(crate) fn total_pending_count(&self) -> usize {
        self.lock().values().map(|state| state.entries.len()).sum()
    }

    fn cancel(state: &mut SessionPermissions) {
        if let Some(attempt) = &state.attempt {
            attempt
                .cancelled
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        for entry in state.entries.drain(..) {
            entry.cancelled.send_replace(true);
        }
    }
}

/// Ends the specific runtime attempt even if the adapter future is dropped.
pub(crate) struct PermissionAttempt<'a> {
    registry: &'a PendingPermissionRegistry,
    session: &'a SessionId,
    attempt: Arc<Attempt>,
}

impl PermissionAttempt<'_> {
    /// A permission interaction makes an automatic replay unsafe.
    pub(crate) fn prompted(&self) -> bool {
        self.attempt
            .prompted
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl Drop for PermissionAttempt<'_> {
    fn drop(&mut self) {
        let mut sessions = self.registry.lock();
        if let Some(state) = sessions.get_mut(self.session)
            && state
                .attempt
                .as_ref()
                .is_some_and(|attempt| Arc::ptr_eq(attempt, &self.attempt))
        {
            PendingPermissionRegistry::cancel(state);
            sessions.remove(self.session);
        }
    }
}

/// Keeps a decision revocable through its final audit or trust write.
pub(crate) struct PendingPermission<'a> {
    registry: &'a PendingPermissionRegistry,
    session: SessionId,
    cancelled: Arc<watch::Sender<bool>>,
    attempt: Option<Arc<Attempt>>,
}

impl PendingPermission<'_> {
    /// Indicates that the decision must not be applied.
    pub(crate) fn is_cancelled(&self) -> bool {
        *self.cancelled.borrow()
    }

    /// Applies a synchronous decision only while its cancellation signal is live.
    pub(super) fn apply_if_current(&self, apply: impl FnOnce()) -> bool {
        let cancelled = self.cancelled.borrow();
        if *cancelled {
            return false;
        }
        apply();
        true
    }

    /// Requests an offered option and returns a synthetic card handle that must
    /// be closed once the caller finishes committing or rejecting the decision.
    pub(crate) async fn ask<'r>(
        &self,
        rpc: &'r OutboundClientRpc,
        request: &RequestPermissionRequest,
        timeout: Duration,
    ) -> Result<(String, SyntheticCard<'r>), OutboundRpcError> {
        let params = serde_json::to_value(request).map_err(|_| OutboundRpcError::Serialization)?;
        let fail_frame =
            card_update_frame(&request.session_id, &request.tool_call.tool_call_id, false);

        // The RPC marks this only after putting the request into the ordered queue.
        let enqueued = std::sync::atomic::AtomicBool::new(false);
        let mut card_guard = EnqueuedCardGuard {
            rpc,
            enqueued: &enqueued,
            frame: fail_frame,
        };
        let raw = rpc
            .request_with_enqueue(
                "session/request_permission",
                params,
                timeout,
                Some(&self.cancelled),
                || {
                    use std::sync::atomic::Ordering::Relaxed;
                    enqueued.store(true, Relaxed);
                    if let Some(attempt) = &self.attempt {
                        attempt.prompted.store(true, Relaxed);
                    }
                },
            )
            .await;
        let decision = raw.and_then(|raw| decode_option(request, raw));
        if !enqueued.load(std::sync::atomic::Ordering::Relaxed) {
            card_guard.frame = None;
            return if self.is_cancelled() {
                Err(OutboundRpcError::Cancelled)
            } else {
                Err(decision.err().unwrap_or(OutboundRpcError::Cancelled))
            };
        }
        let fail_frame = card_guard.frame.take();
        if self.is_cancelled() {
            if let Some(frame) = fail_frame {
                rpc.deliver_cleanup(frame).await;
            }
            return Err(OutboundRpcError::Cancelled);
        }
        match decision {
            Ok(choice) => Ok((
                choice,
                SyntheticCard {
                    rpc,
                    session_id: request.session_id.clone(),
                    tool_call_id: request.tool_call.tool_call_id.clone(),
                    fail_frame,
                },
            )),
            Err(err) => {
                if let Some(frame) = fail_frame {
                    rpc.deliver_cleanup(frame).await;
                }
                Err(err)
            }
        }
    }
}

fn decode_option(
    request: &RequestPermissionRequest,
    raw: Value,
) -> Result<String, OutboundRpcError> {
    let parsed: RequestPermissionResponse =
        serde_json::from_value(raw).map_err(|_| OutboundRpcError::MalformedPermission)?;
    match parsed.outcome {
        RequestPermissionOutcome::Selected(selected) => request
            .options
            .iter()
            .find(|option| option.option_id == selected.option_id)
            .map(|option| option.option_id.0.to_string())
            .ok_or(OutboundRpcError::UnknownOption),
        RequestPermissionOutcome::Cancelled => Err(OutboundRpcError::Cancelled),
        _ => Err(OutboundRpcError::MalformedPermission),
    }
}

impl Drop for PendingPermission<'_> {
    fn drop(&mut self) {
        let mut sessions = self.registry.lock();
        if let Some(state) = sessions.get_mut(&self.session) {
            state
                .entries
                .retain(|entry| !Arc::ptr_eq(&entry.cancelled, &self.cancelled));
            if state.entries.is_empty() && state.attempt.is_none() {
                sessions.remove(&self.session);
            }
        }
    }
}

fn card_update_frame(
    session_id: &AcpSessionId,
    tool_call_id: &ToolCallId,
    granted: bool,
) -> Option<Value> {
    let fields = if granted {
        ToolCallUpdateFields::new()
            .title("Permission granted")
            .status(ToolCallStatus::Completed)
    } else {
        ToolCallUpdateFields::new().status(ToolCallStatus::Failed)
    };
    let update = SessionNotification::new(
        session_id.clone(),
        SessionUpdate::ToolCallUpdate(ToolCallUpdate::new(tool_call_id.clone(), fields)),
    );
    serde_json::to_value(update)
        .ok()
        .map(|params| build_notification("session/update", params))
}

/// Closes a synthetic permission card once the final authorization outcome is known.
///
/// Dropping the handle without calling [`Self::finish`] closes the card as
/// `Failed` via synchronous best-effort cleanup.
#[derive(Debug)]
pub(crate) struct SyntheticCard<'a> {
    rpc: &'a OutboundClientRpc,
    session_id: AcpSessionId,
    tool_call_id: ToolCallId,
    fail_frame: Option<Value>,
}

impl SyntheticCard<'_> {
    /// Emits the single terminal update for this synthetic permission card.
    pub(crate) async fn finish(mut self, granted: bool) {
        let Some(fail_frame) = self.fail_frame.take() else {
            return;
        };
        let frame = if granted {
            card_update_frame(&self.session_id, &self.tool_call_id, true).unwrap_or(fail_frame)
        } else {
            fail_frame
        };
        self.rpc.deliver_cleanup(frame).await;
    }
}

impl Drop for SyntheticCard<'_> {
    fn drop(&mut self) {
        if let Some(frame) = self.fail_frame.take() {
            self.rpc.try_cleanup(frame);
        }
    }
}

struct EnqueuedCardGuard<'a> {
    rpc: &'a OutboundClientRpc,
    enqueued: &'a std::sync::atomic::AtomicBool,
    frame: Option<Value>,
}

impl Drop for EnqueuedCardGuard<'_> {
    fn drop(&mut self) {
        if self.enqueued.load(std::sync::atomic::Ordering::Relaxed)
            && let Some(frame) = self.frame.take()
        {
            self.rpc.try_cleanup(frame);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_client_protocol::v1::schema::{
        PermissionOption, PermissionOptionKind, SessionId as AcpSessionId,
    };
    use serde_json::json;
    use tokio::sync::mpsc;

    fn request(session: &SessionId) -> RequestPermissionRequest {
        RequestPermissionRequest::new(
            AcpSessionId::new(session.as_str()),
            ToolCallUpdate::new("synthetic", ToolCallUpdateFields::new()),
            vec![PermissionOption::new(
                "allow_once",
                "Allow",
                PermissionOptionKind::AllowOnce,
            )],
        )
    }

    #[tokio::test]
    async fn cancellation_retires_only_the_target_attempt() -> Result<(), Box<dyn std::error::Error>>
    {
        let (tx, mut rx) = mpsc::channel(8);
        let rpc = OutboundClientRpc::new(tx);
        let session = SessionId::new("cancelled")?;
        let other_session = SessionId::new("other")?;
        let root = CanonicalWorkspaceRoot::new("/workspace")?;
        let attempt = rpc.permissions.begin_attempt(&session);
        let pending = rpc.permissions.register(&session, &root)?;
        let other = rpc.permissions.register(&other_session, &root)?;
        let request = request(&session);
        let reply = async {
            let frame = rx.recv().await.ok_or("missing permission")?;
            rpc.permissions.cancel_session(&session);
            let cancel = rx.recv().await.ok_or("missing cancellation")?;
            assert_eq!(cancel["method"], "$/cancel_request");
            assert_eq!(cancel["params"]["requestId"], frame["id"]);
            for id in [json!(999), frame["id"].clone(), frame["id"].clone()] {
                rpc.resolve_response(
                    id,
                    Some(json!({"outcome":{"outcome":"selected","optionId":"allow_once"}})),
                    None,
                );
            }
            let close = rx.recv().await.ok_or("missing card closure")?;
            assert_eq!(close["params"]["update"]["status"], "failed");
            assert!(rx.try_recv().is_err());
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        let (decision, reply) =
            tokio::join!(pending.ask(&rpc, &request, Duration::from_secs(1)), reply);
        reply?;
        assert!(matches!(decision, Err(OutboundRpcError::Cancelled)));
        assert_eq!(rpc.pending_len(), 0);
        assert_eq!(rpc.permissions.pending_count(&session), 0);
        assert_eq!(rpc.permissions.pending_count(&other_session), 1);
        assert_eq!(rpc.permissions.total_pending_count(), 1);
        assert!(attempt.prompted());
        assert!(!other.is_cancelled());
        assert!(matches!(
            rpc.permissions.register(&session, &root),
            Err(OutboundRpcError::Cancelled)
        ));
        drop(other);
        assert_eq!(rpc.permissions.total_pending_count(), 0);
        drop(attempt);
        let _next = rpc.permissions.begin_attempt(&session);
        assert!(!rpc.permissions.register(&session, &root)?.is_cancelled());
        Ok(())
    }

    #[tokio::test]
    async fn response_before_cancellation_has_no_second_rpc_outcome()
    -> Result<(), Box<dyn std::error::Error>> {
        let (tx, mut rx) = mpsc::channel(8);
        let rpc = OutboundClientRpc::new(tx);
        let sid = SessionId::new("response-first")?;
        let root = CanonicalWorkspaceRoot::new("/workspace")?;
        let pending = rpc.permissions.register(&sid, &root)?;
        let request = request(&sid);
        let reply = async {
            let frame = rx.recv().await.ok_or("missing permission")?;
            rpc.resolve_response(
                frame["id"].clone(),
                Some(json!({"outcome":{"outcome":"selected","optionId":"allow_once"}})),
                None,
            );
            rpc.permissions.cancel_root(&root);
            let close = rx.recv().await.ok_or("missing card closure")?;
            assert_eq!(close["method"], "session/update");
            assert_eq!(close["params"]["update"]["status"], "failed");
            assert!(rx.try_recv().is_err());
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        let (decision, reply) =
            tokio::join!(pending.ask(&rpc, &request, Duration::from_secs(1)), reply);
        reply?;
        assert!(matches!(decision, Err(OutboundRpcError::Cancelled)));
        assert_eq!(rpc.pending_len(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn saturated_writer_times_out_before_enqueue_and_session_capacity_recovers()
    -> Result<(), Box<dyn std::error::Error>> {
        let (tx, mut rx) = mpsc::channel(1);
        tx.try_send(Value::Null)?;
        let rpc = OutboundClientRpc::new(tx);
        let sid = SessionId::new("full")?;
        let root = CanonicalWorkspaceRoot::new("/workspace")?;
        let mut pending = Vec::new();
        for _ in 0..MAX_PENDING_PERMISSIONS_PER_SESSION {
            pending.push(rpc.permissions.register(&sid, &root)?);
        }
        assert!(matches!(
            rpc.permissions.register(&sid, &root),
            Err(OutboundRpcError::PermissionCapacity)
        ));
        let outcome = pending[0]
            .ask(&rpc, &request(&sid), Duration::from_millis(10))
            .await;
        assert!(matches!(outcome, Err(OutboundRpcError::QueueTimedOut)));
        assert_eq!(rpc.pending_len(), 0);
        assert_eq!(rx.try_recv()?, Value::Null);
        assert!(rx.try_recv().is_err());
        rpc.permissions.cancel_session(&sid);
        assert!(pending.iter().all(PendingPermission::is_cancelled));
        assert_eq!(rpc.permissions.pending_count(&sid), 0);
        assert!(rpc.permissions.register(&sid, &root).is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn eof_disconnect_unblocks_pending_permission_and_closes_card()
    -> Result<(), Box<dyn std::error::Error>> {
        let (tx, mut rx) = mpsc::channel(8);
        let rpc = OutboundClientRpc::new(tx);
        let sid = SessionId::new("eof-disconnect")?;
        let root = CanonicalWorkspaceRoot::new("/workspace")?;
        let pending = rpc.permissions.register(&sid, &root)?;
        let req = request(&sid);
        let disconnect = async {
            let frame = rx.recv().await.ok_or("missing permission request")?;
            assert_eq!(frame["method"], "session/request_permission");
            rpc.disconnect();
            let close = rx.recv().await.ok_or("missing card closure after EOF")?;
            assert_eq!(close["method"], "session/update");
            assert_eq!(close["params"]["update"]["status"], "failed");
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        let (outcome, disconnected) =
            tokio::join!(pending.ask(&rpc, &req, Duration::from_secs(30)), disconnect);
        disconnected?;
        assert!(matches!(
            outcome,
            Err(OutboundRpcError::Cancelled | OutboundRpcError::Disconnected)
        ));
        drop(pending);
        assert_eq!(rpc.pending_len(), 0);
        assert_eq!(rpc.permissions.total_pending_count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn cleanup_with_full_queue_logs_warning_without_blocking()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::{self, Write};
        use tracing::instrument::WithSubscriber;

        #[derive(Clone, Default)]
        struct LogBuf(Arc<Mutex<Vec<u8>>>);
        impl Write for LogBuf {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0
                    .lock()
                    .map_err(|_| io::Error::other("poisoned"))?
                    .write(buf)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let (tx, mut rx) = mpsc::channel(1);
        let rpc = OutboundClientRpc::new(tx.clone());
        let sid = SessionId::new("full-cleanup")?;
        let root = CanonicalWorkspaceRoot::new("/workspace")?;
        let pending = rpc.permissions.register(&sid, &root)?;
        let req = request(&sid);

        let logs = LogBuf::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_writer(move || writer.clone())
            .finish();

        async {
            {
                let ask = pending.ask(&rpc, &req, Duration::from_secs(30));
                tokio::pin!(ask);
                let frame = tokio::select! {
                    frame = rx.recv() => frame.ok_or("missing request")?,
                    res = &mut ask => return Err(format!("unexpected ask completion: {res:?}").into()),
                };
                assert_eq!(frame["method"], "session/request_permission");
                // Saturate the outbound queue before dropping the in-flight waiter.
                tx.try_send(Value::Null)?;
            }
            drop(pending);
            Ok::<_, Box<dyn std::error::Error>>(())
        }
        .with_subscriber(subscriber)
        .await?;

        assert_eq!(rpc.pending_len(), 0);
        assert_eq!(rpc.permissions.total_pending_count(), 0);
        let captured = logs.0.lock().map_err(|_| io::Error::other("poisoned"))?;
        let captured = std::str::from_utf8(&captured)?;
        assert!(
            captured.contains("could not queue abandoned ACP request cleanup"),
            "{captured}"
        );
        Ok(())
    }
}
