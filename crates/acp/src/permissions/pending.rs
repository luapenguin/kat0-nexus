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
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, MAX_PENDING_PERMISSIONS_PER_SESSION};
use kat0_nexus_core::runtime::{BoxFuture, HumanWaitObserver};
use kat0_nexus_core::session::SessionId;
use kat0_nexus_core::timeouts::{HumanWaitTracker, MAX_INTERACTIVE_APPROVAL_WAIT};
use serde_json::Value;
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::outbound_rpc::{OutboundClientRpc, OutboundRpcError};

/// Upper bound on waiting for room in the outbound queue before failing fast.
const PERMISSION_ENQUEUE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
struct Entry {
    root: CanonicalWorkspaceRoot,
    cancelled: Arc<CancellationToken>,
}

#[derive(Debug, Default)]
struct SessionPermissions {
    entries: Vec<Entry>,
    attempt: Option<Arc<Attempt>>,
}

/// Tracks cumulative interactive human-wait intervals for a single attempt.
///
/// Uses a brief synchronous `std::sync::Mutex<HumanWaitTracker>` paired with a
/// `tokio::sync::watch::Sender<u64>` rather than a standalone `AtomicUsize` so
/// exact interval-union accounting (`active_dialogs`, `active_since`, and
/// `closed_paused`) updates atomically without ever holding a lock across `.await`.
#[derive(Debug)]
struct AttemptPause {
    origin: Instant,
    tracker: Mutex<HumanWaitTracker>,
    changed: watch::Sender<u64>,
}

impl AttemptPause {
    fn new(cap: Duration) -> Self {
        Self {
            origin: Instant::now(),
            tracker: Mutex::new(HumanWaitTracker::new(cap)),
            changed: watch::Sender::new(0),
        }
    }

    fn now_offset(&self) -> Duration {
        Instant::now().saturating_duration_since(self.origin)
    }

    /// Enters a human-wait interval only when defensive cap remains, returning
    /// the remaining budget measured at the exact entry instant.
    fn enter_and_remaining(&self) -> Duration {
        let now = self.now_offset();
        let remaining = {
            let mut tracker = self.tracker.lock().unwrap_or_else(PoisonError::into_inner);
            let remaining = tracker.remaining_cap(now);
            if remaining.is_zero() {
                return Duration::ZERO;
            }
            tracker.enter(now);
            remaining
        };
        self.changed.send_modify(|ver| *ver = ver.wrapping_add(1));
        remaining
    }

    fn leave(&self) {
        let now = self.now_offset();
        self.tracker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .leave(now);
        self.changed.send_modify(|ver| *ver = ver.wrapping_add(1));
    }

    fn remaining_cap(&self) -> Duration {
        let now = self.now_offset();
        self.tracker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remaining_cap(now)
    }
}

impl HumanWaitObserver for AttemptPause {
    fn pause_state(&self) -> (bool, Duration, u64) {
        let now = self.now_offset();
        let tracker = self.tracker.lock().unwrap_or_else(PoisonError::into_inner);
        let version = *self.changed.borrow();
        (tracker.is_active(), tracker.paused_total(now), version)
    }

    fn wait_for_change(&self, since_version: u64) -> BoxFuture<'_, ()> {
        let mut rx = self.changed.subscribe();
        Box::pin(async move {
            let _ = rx.wait_for(|&ver| ver != since_version).await;
        })
    }
}

struct HumanWaitGuard {
    pause: Option<Arc<AttemptPause>>,
}

impl HumanWaitGuard {
    fn inactive() -> Self {
        Self { pause: None }
    }

    fn activate_checked(&mut self, pause: Arc<AttemptPause>) -> Result<Duration, OutboundRpcError> {
        if self.pause.is_some() {
            return Ok(pause.remaining_cap());
        }
        let remaining = pause.enter_and_remaining();
        if remaining.is_zero() {
            return Err(OutboundRpcError::ApprovalWaitCapExceeded);
        }
        self.pause = Some(pause);
        Ok(remaining)
    }
}

impl Drop for HumanWaitGuard {
    fn drop(&mut self) {
        if let Some(pause) = self.pause.take() {
            pause.leave();
        }
    }
}

#[derive(Debug)]
pub(super) struct Attempt {
    cancelled: CancellationToken,
    prompted: std::sync::atomic::AtomicBool,
    pause: Arc<AttemptPause>,
}

impl Attempt {
    pub(super) fn is_cancelled(&self) -> bool {
        self.cancelled.is_cancelled()
    }

    fn new(cap: Duration, cancelled: CancellationToken) -> Self {
        Self {
            cancelled,
            prompted: std::sync::atomic::AtomicBool::new(false),
            pause: Arc::new(AttemptPause::new(cap)),
        }
    }
}

/// Tracks dialog decisions until their caller has finished applying them.
#[derive(Debug, Default)]
pub(crate) struct PendingPermissionRegistry {
    sessions: Mutex<HashMap<SessionId, SessionPermissions>>,
    pending_added: Arc<tokio::sync::Notify>,
}

impl PendingPermissionRegistry {
    fn lock(&self) -> MutexGuard<'_, HashMap<SessionId, SessionPermissions>> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns a notification handle signaled whenever a pending dialog is registered.
    pub(super) fn pending_notify(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.pending_added)
    }

    /// Begins a runtime attempt and records whether it asks for a permission.
    #[cfg(test)]
    pub(crate) fn begin_attempt<'a>(&'a self, session: &'a SessionId) -> PermissionAttempt<'a> {
        self.begin_attempt_with_cap(session, MAX_INTERACTIVE_APPROVAL_WAIT)
    }

    /// Begins a runtime attempt with an explicit cumulative human-wait cap.
    #[cfg(test)]
    fn begin_attempt_with_cap<'a>(
        &'a self,
        session: &'a SessionId,
        approval_wait_cap: Duration,
    ) -> PermissionAttempt<'a> {
        self.begin_turn_attempt(session, CancellationToken::new(), approval_wait_cap)
    }

    /// Begins an attempt with cancellation inherited from the turn.
    pub(crate) fn begin_turn_attempt<'a>(
        &'a self,
        session: &'a SessionId,
        cancelled: CancellationToken,
        approval_wait_cap: Duration,
    ) -> PermissionAttempt<'a> {
        let attempt = Arc::new(Attempt::new(approval_wait_cap, cancelled));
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

    pub(super) fn current_attempt(&self, session: &SessionId) -> Option<Arc<Attempt>> {
        self.lock().get(session)?.attempt.clone()
    }

    /// Returns the human-wait pause observer for the active attempt of `session`.
    pub(crate) fn human_wait_observer(
        &self,
        session: &SessionId,
    ) -> Option<Arc<dyn HumanWaitObserver>> {
        self.lock()
            .get(session)
            .and_then(|state| state.attempt.as_ref())
            .map(|attempt| Arc::clone(&attempt.pause) as Arc<dyn HumanWaitObserver>)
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
            .is_some_and(|attempt| attempt.is_cancelled())
        {
            return Err(OutboundRpcError::Cancelled);
        }
        if state.entries.len() >= MAX_PENDING_PERMISSIONS_PER_SESSION {
            return Err(OutboundRpcError::PermissionCapacity);
        }
        let cancelled = Arc::new(
            state
                .attempt
                .as_ref()
                .map_or_else(CancellationToken::new, |attempt| {
                    attempt.cancelled.child_token()
                }),
        );
        state.entries.push(Entry {
            root: root.clone(),
            cancelled: Arc::clone(&cancelled),
        });
        self.pending_added.notify_one();
        Ok(PendingPermission {
            registry: self,
            session: session.clone(),
            cancelled,
            attempt: state.attempt.clone(),
            is_synthetic_tool_call: true,
        })
    }

    /// Invalidates all pending decisions for a session and stops its active attempt.
    pub(crate) fn cancel_session(&self, session: &SessionId) {
        if let Some(state) = self.lock().get_mut(session) {
            Self::cancel(state);
        }
    }

    /// Invalidates decisions for the revoked root, including descendant roots.
    /// Returns the number of pending dialogs cancelled.
    pub(crate) fn cancel_root(&self, root: &CanonicalWorkspaceRoot) -> usize {
        let mut cancelled_entries = 0usize;
        for state in self.lock().values_mut() {
            if state.entries.iter().any(|entry| {
                &entry.root == root || root.strictly_contains_lexical(entry.root.as_str())
            }) {
                cancelled_entries += state.entries.len();
                Self::cancel(state);
            }
        }
        cancelled_entries
    }

    /// Invalidates all permissions when the client disconnects.
    pub(crate) fn cancel_all(&self) {
        for state in self.lock().values_mut() {
            Self::cancel(state);
        }
    }

    /// Returns the number of currently pending permission dialogs for `session`.
    pub(crate) fn pending_count(&self, session: &SessionId) -> usize {
        self.lock()
            .get(session)
            .map_or(0, |state| state.entries.len())
    }

    /// Returns the total number of pending permission dialogs across all sessions.
    pub(crate) fn total_pending_count(&self) -> usize {
        self.lock().values().map(|state| state.entries.len()).sum()
    }

    fn cancel(state: &mut SessionPermissions) {
        if let Some(attempt) = &state.attempt {
            attempt.cancelled.cancel();
        }
        for entry in state.entries.drain(..) {
            entry.cancelled.cancel();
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
    pub(super) is_synthetic_tool_call: bool,
    cancelled: Arc<CancellationToken>,
    attempt: Option<Arc<Attempt>>,
}

impl PendingPermission<'_> {
    /// Indicates that the decision must not be applied.
    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.is_cancelled()
    }

    /// Returns a shareable cancellation signal for synchronous liveness checks.
    pub(crate) fn cancellation_signal(&self) -> Arc<CancellationToken> {
        Arc::clone(&self.cancelled)
    }

    /// Applies a synchronous decision only while its cancellation signal is live.
    ///
    /// The check and `apply` run under the registry lock, so they are atomic
    /// with respect to the registry cancellation paths (`cancel_session`,
    /// `cancel_root` and `cancel_all`), which cancel attempts while holding the
    /// same lock. A cancellation that only reaches the attempt through its
    /// parent turn or session token does not take this lock and is ordered
    /// before or after the whole decision. Callers hold the authority state
    /// lock, so the lock order is authority state → permission registry; never
    /// take the authority lock while holding the registry lock.
    pub(super) fn apply_if_current(&self, apply: impl FnOnce()) -> bool {
        let _entries = self.registry.lock();
        if self.cancelled.is_cancelled() {
            return false;
        }
        apply();
        true
    }

    /// Returns the remaining defensive human-wait budget for this attempt.
    pub(crate) fn remaining_approval_wait(&self) -> Duration {
        self.attempt
            .as_ref()
            .map_or(MAX_INTERACTIVE_APPROVAL_WAIT, |attempt| {
                attempt.pause.remaining_cap()
            })
    }

    /// Requests an offered option waiting until the user answers, the session
    /// is cancelled/disconnected, or the attempt's defensive human-wait cap elapses.
    pub(crate) async fn ask_interactive<'r>(
        &self,
        rpc: &'r OutboundClientRpc,
        request: &RequestPermissionRequest,
    ) -> Result<(String, SyntheticCard<'r>), OutboundRpcError> {
        let remaining = self.remaining_approval_wait();
        if remaining.is_zero() {
            return Err(OutboundRpcError::ApprovalWaitCapExceeded);
        }
        let enqueue_timeout = PERMISSION_ENQUEUE_TIMEOUT.min(remaining);
        self.ask_bounded(rpc, request, enqueue_timeout, None, true)
            .await
    }

    /// Requests an offered option and returns a synthetic card handle that must
    /// be closed once the caller finishes committing or rejecting the decision.
    #[cfg(test)]
    pub(crate) async fn ask<'r>(
        &self,
        rpc: &'r OutboundClientRpc,
        request: &RequestPermissionRequest,
        timeout: Duration,
    ) -> Result<(String, SyntheticCard<'r>), OutboundRpcError> {
        let deadline = Instant::now().checked_add(timeout);
        self.ask_bounded(rpc, request, timeout, deadline, false)
            .await
    }

    async fn ask_bounded<'r>(
        &self,
        rpc: &'r OutboundClientRpc,
        request: &RequestPermissionRequest,
        enqueue_timeout: Duration,
        fixed_deadline: Option<Instant>,
        use_attempt_cap: bool,
    ) -> Result<(String, SyntheticCard<'r>), OutboundRpcError> {
        let params = serde_json::to_value(request).map_err(|_| OutboundRpcError::Serialization)?;
        // Runtime cards are finalized exclusively by the turn sink, including
        // cancellation, malformed replies and dropped permission futures.
        let fail_frame = if self.is_synthetic_tool_call {
            card_update_frame(&request.session_id, &request.tool_call.tool_call_id, false)
        } else {
            None
        };

        // The RPC marks this only after putting the request into the ordered queue.
        let enqueued = std::sync::atomic::AtomicBool::new(false);
        let mut wait_guard = HumanWaitGuard::inactive();
        let mut card_guard = EnqueuedCardGuard {
            rpc,
            enqueued: &enqueued,
            frame: fail_frame,
        };
        let raw = rpc
            .request_with_enqueue(
                "session/request_permission",
                params,
                enqueue_timeout,
                Some(&self.cancelled),
                || {
                    use std::sync::atomic::Ordering::Relaxed;
                    let response_deadline = if let Some(attempt) = &self.attempt {
                        let remaining = wait_guard.activate_checked(Arc::clone(&attempt.pause))?;
                        let cap_deadline = Instant::now().checked_add(remaining);
                        if use_attempt_cap {
                            cap_deadline
                        } else {
                            match (fixed_deadline, cap_deadline) {
                                (Some(a), Some(b)) => Some(a.min(b)),
                                (Some(a), None) => Some(a),
                                (None, Some(b)) => Some(b),
                                (None, None) => None,
                            }
                        }
                    } else if use_attempt_cap {
                        Instant::now().checked_add(MAX_INTERACTIVE_APPROVAL_WAIT)
                    } else {
                        fixed_deadline
                    };
                    enqueued.store(true, Relaxed);
                    if let Some(attempt) = &self.attempt {
                        attempt.prompted.store(true, Relaxed);
                    }
                    Ok(response_deadline)
                },
            )
            .await;

        let cap_exhausted = use_attempt_cap
            && self
                .attempt
                .as_ref()
                .is_some_and(|attempt| attempt.pause.remaining_cap().is_zero());
        drop(wait_guard);

        let mut cap_exceeded = false;
        let raw = match raw {
            Ok(_) if cap_exhausted => {
                cap_exceeded = true;
                self.registry.cancel_session(&self.session);
                Err(OutboundRpcError::ApprovalWaitCapExceeded)
            }
            Err(OutboundRpcError::TimedOut) if use_attempt_cap => {
                cap_exceeded = true;
                self.registry.cancel_session(&self.session);
                Err(OutboundRpcError::ApprovalWaitCapExceeded)
            }
            Err(OutboundRpcError::ApprovalWaitCapExceeded) => {
                cap_exceeded = true;
                self.registry.cancel_session(&self.session);
                Err(OutboundRpcError::ApprovalWaitCapExceeded)
            }
            other => other,
        };
        let decision = raw.and_then(|raw| decode_option(request, raw));
        if !enqueued.load(std::sync::atomic::Ordering::Relaxed) {
            card_guard.frame = None;
            return if cap_exceeded {
                Err(OutboundRpcError::ApprovalWaitCapExceeded)
            } else if self.is_cancelled() {
                Err(OutboundRpcError::Cancelled)
            } else {
                Err(decision.err().unwrap_or(OutboundRpcError::Cancelled))
            };
        }
        let fail_frame = card_guard.frame.take();
        if cap_exceeded {
            if let Some(frame) = fail_frame {
                rpc.deliver_cleanup(frame).await;
            }
            return Err(OutboundRpcError::ApprovalWaitCapExceeded);
        }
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
        let turn = CancellationToken::new();
        let attempt = rpc.permissions.begin_turn_attempt(
            &session,
            turn.child_token(),
            MAX_INTERACTIVE_APPROVAL_WAIT,
        );
        let pending = rpc.permissions.register(&session, &root)?;
        let other = rpc.permissions.register(&other_session, &root)?;
        let request = request(&session);
        let reply = async {
            let frame = rx.recv().await.ok_or("missing permission")?;
            turn.cancel();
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
        drop(pending);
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
    async fn cleanup_with_full_queue_never_blocks_and_releases_pending_state()
    -> Result<(), Box<dyn std::error::Error>> {
        let (tx, mut rx) = mpsc::channel(1);
        let rpc = OutboundClientRpc::new(tx.clone());
        let sid = SessionId::new("full-cleanup")?;
        let root = CanonicalWorkspaceRoot::new("/workspace")?;
        let pending = rpc.permissions.register(&sid, &root)?;
        let req = request(&sid);

        // Saturate the 1-slot outbound queue before dropping the in-flight waiter.
        // Drop cleanup must return immediately without blocking and without
        // evicting the queued filler frame.
        let started = Instant::now();
        {
            let ask = pending.ask(&rpc, &req, Duration::from_secs(30));
            tokio::pin!(ask);
            let frame = tokio::select! {
                frame = rx.recv() => frame.ok_or("missing request")?,
                res = &mut ask => return Err(format!("unexpected ask completion: {res:?}").into()),
            };
            assert_eq!(frame["method"], "session/request_permission");
            tx.try_send(Value::Null)?;
        }
        drop(pending);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "full-queue cleanup must never block"
        );

        assert_eq!(rpc.pending_len(), 0);
        assert_eq!(rpc.permissions.total_pending_count(), 0);
        // Only the filler frame is in the saturated queue (no $/cancel_request could be queued).
        assert_eq!(rx.try_recv()?, Value::Null);
        assert!(rx.try_recv().is_err());
        Ok(())
    }

    #[tokio::test]
    async fn attempt_approval_wait_cap_emits_cancel_request_closes_card_and_returns_cap_exceeded()
    -> Result<(), Box<dyn std::error::Error>> {
        let (tx, mut rx) = mpsc::channel(16);
        let rpc = OutboundClientRpc::new(tx);
        let sid = SessionId::new("wait-cap")?;
        let root = CanonicalWorkspaceRoot::new("/workspace")?;
        let _attempt = rpc
            .permissions
            .begin_attempt_with_cap(&sid, Duration::from_millis(60));
        let observer = rpc
            .permissions
            .human_wait_observer(&sid)
            .ok_or("expected human wait observer for active attempt")?;
        let req = request(&sid);
        let (req_id, outcome) = {
            let pending = rpc.permissions.register(&sid, &root)?;
            let ask = pending.ask_interactive(&rpc, &req);
            tokio::pin!(ask);
            let first_frame = tokio::select! {
                frame = rx.recv() => frame.ok_or("missing permission request")?,
                res = &mut ask => return Err(format!("unexpected early completion: {res:?}").into()),
            };
            assert_eq!(first_frame["method"], "session/request_permission");
            let req_id = first_frame["id"].clone();
            assert!(
                observer.pause_state().0,
                "observer must be paused while dialog is open"
            );
            (req_id, ask.await)
        };
        assert!(
            matches!(outcome, Err(OutboundRpcError::ApprovalWaitCapExceeded)),
            "expected ApprovalWaitCapExceeded, got {outcome:?}"
        );
        assert!(
            !observer.pause_state().0,
            "observer must resume after cap expires"
        );
        assert_eq!(rpc.pending_len(), 0);
        assert_eq!(rpc.permissions.total_pending_count(), 0);

        let mut frames = Vec::new();
        while let Ok(frame) = rx.try_recv() {
            frames.push(frame);
        }
        assert!(
            frames
                .iter()
                .any(|f| f["method"] == "$/cancel_request" && f["params"]["requestId"] == req_id),
            "expected $/cancel_request in {frames:?}"
        );
        assert!(
            frames.iter().any(|f| {
                f["method"] == "session/update"
                    && f["params"]["update"]["sessionUpdate"] == "tool_call_update"
                    && f["params"]["update"]["status"] == "failed"
            }),
            "expected failed card closure in {frames:?}"
        );

        let denial = super::super::denial::PolicyDenial::approval_failure(
            "escalation",
            &OutboundRpcError::ApprovalWaitCapExceeded,
        );
        let debug = format!("{denial:?}");
        assert!(debug.contains("approval_wait_cap_exceeded"), "{debug}");
        assert!(debug.contains("ApprovalFailed"), "{debug}");
        Ok(())
    }

    #[tokio::test]
    async fn overlapping_approvals_under_backpressure_share_cumulative_cap_and_reject_late_answers()
    -> Result<(), Box<dyn std::error::Error>> {
        tokio::time::pause();

        // Channel capacity 1 lets us hold the second approval in queue backpressure.
        let (tx, mut rx) = mpsc::channel(1);
        let rpc = OutboundClientRpc::new(tx);
        let sid = SessionId::new("shared-cap")?;
        let root = CanonicalWorkspaceRoot::new("/workspace")?;
        let _attempt = rpc
            .permissions
            .begin_attempt_with_cap(&sid, Duration::from_secs(60));
        let req1 = request(&sid);
        let req2 = request(&sid);

        let p1 = rpc.permissions.register(&sid, &root)?;
        let p2 = rpc.permissions.register(&sid, &root)?;

        let ask1 = p1.ask_interactive(&rpc, &req1);
        let ask2 = p2.ask_interactive(&rpc, &req2);
        tokio::pin!(ask1);
        tokio::pin!(ask2);

        // Poll ask1 so it enqueues into the 1-slot channel at t = 0s, then poll ask2
        // so it blocks waiting for queue space at t = 0s.
        tokio::select! {
            biased;
            res = &mut ask1 => return Err(format!("unexpected ask1 completion: {res:?}").into()),
            () = tokio::task::yield_now() => {}
        }
        tokio::select! {
            biased;
            res = &mut ask2 => return Err(format!("unexpected ask2 completion: {res:?}").into()),
            () = tokio::task::yield_now() => {}
        }

        // Advance to t = 20s, then drain ask1's frame so ask2 enqueues at t = 20s.
        tokio::time::advance(Duration::from_secs(20)).await;
        let frame1 = rx.recv().await.ok_or("missing frame1")?;
        assert_eq!(frame1["method"], "session/request_permission");
        tokio::select! {
            biased;
            res = &mut ask2 => return Err(format!("unexpected ask2 completion: {res:?}").into()),
            () = tokio::task::yield_now() => {}
        }
        let frame2 = rx.recv().await.ok_or("missing frame2")?;
        assert_eq!(frame2["method"], "session/request_permission");

        // Advance to t = 60s (exact cumulative cap of 60s reached for both).
        tokio::time::advance(Duration::from_secs(40)).await;
        let res1 = tokio::time::timeout(Duration::from_secs(1), &mut ask1).await?;
        let res2 = tokio::time::timeout(Duration::from_secs(1), &mut ask2).await?;
        assert!(
            matches!(res1, Err(OutboundRpcError::ApprovalWaitCapExceeded)),
            "expected ApprovalWaitCapExceeded for first, got {res1:?}"
        );
        assert!(
            matches!(
                res2,
                Err(OutboundRpcError::ApprovalWaitCapExceeded | OutboundRpcError::Cancelled)
            ),
            "expected cap exhaustion/cancellation for second, got {res2:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn pause_observer_is_isolated_between_concurrent_sessions()
    -> Result<(), Box<dyn std::error::Error>> {
        let (tx, mut rx) = mpsc::channel(8);
        let rpc = OutboundClientRpc::new(tx);
        let sid_a = SessionId::new("iso-session-a")?;
        let sid_b = SessionId::new("iso-session-b")?;
        let root = CanonicalWorkspaceRoot::new("/workspace")?;

        let _attempt_a = rpc.permissions.begin_attempt(&sid_a);
        let _attempt_b = rpc.permissions.begin_attempt(&sid_b);
        let obs_a = rpc
            .permissions
            .human_wait_observer(&sid_a)
            .ok_or("missing observer A")?;
        let obs_b = rpc
            .permissions
            .human_wait_observer(&sid_b)
            .ok_or("missing observer B")?;

        let req_a = request(&sid_a);
        {
            let pending_a = rpc.permissions.register(&sid_a, &root)?;
            let ask_a = pending_a.ask_interactive(&rpc, &req_a);
            tokio::pin!(ask_a);
            let frame = tokio::select! {
                frame = rx.recv() => frame.ok_or("missing frame A")?,
                res = &mut ask_a => return Err(format!("unexpected early return: {res:?}").into()),
            };
            assert_eq!(frame["method"], "session/request_permission");
            assert!(obs_a.pause_state().0, "session A must be paused");
            assert!(
                !obs_b.pause_state().0,
                "concurrent session B must not be paused by session A's dialog"
            );
        }
        assert!(!obs_a.pause_state().0);
        assert!(!obs_b.pause_state().0);
        Ok(())
    }
}
