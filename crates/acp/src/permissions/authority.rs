// SPDX-License-Identifier: AGPL-3.0-only

//! Synchronous permission authority (`PermissionAuthority`) coordinating
//! [`PolicyCore`], unified session grants (workspace + MCP), session trust,
//! attempt/pending lifecycles, and active-turn resolution for MCP calls.
//!
//! All in-memory authority state is protected by a single [`std::sync::Mutex`]
//! held strictly across short synchronous critical sections and **never**
//! across `.await` (enforced statically by `clippy::await_holding_lock`).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::Duration;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::mcp::format_untrusted_mcp_output;
use kat0_nexus_core::permissions::{
    AdmissionCancellation, AdmissionOutcome, AdmissionResult, ApprovalScope,
    CanonicalWorkspaceRoot, Command, ExecutionPermit, FsWrite, GateRequest, McpCall,
    OperationFingerprint, OperationKind, PermissionAuditRecord, PermissionDecision, PermitClass,
    PolicyCore, SessionPermissionMode, StepOutputScope, TicketState, TransitionError, TrustScope,
    WorkspaceRootSet, WorkspaceTrustRecord,
};
use kat0_nexus_core::redaction::{REDACT_BLOCKING_THRESHOLD_BYTES, SharedRedactor};
use kat0_nexus_core::runtime::BoxFuture;
use kat0_nexus_core::session::{ContentHash, Criticality, EventKind, RuntimeId, SessionId};
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_core::traits::{McpSessionIdentity, McpTurnContext, NewSessionEvent};
use kat0_nexus_mcp::{
    MAX_MCP_INLINE_BYTES, MAX_MCP_PREVIEW_BYTES, McpCallAdmission, ResolvedTurn, ToolEventRecorder,
};
use kat0_nexus_store::{AsyncSqliteStore, RevocationDelta};
use tokio::time::Instant;

use super::denial::{AUDIT_UNAVAILABLE_CATEGORY, AUDIT_UNAVAILABLE_REASON, STALE_TICKET_CATEGORY};
use super::mediation::STALE_TICKET_REASON;
use super::pending::{Attempt, PendingPermission};
use super::revocation::RevocationCache;
use super::session_grants::{GrantKey, SessionGrants};
use crate::outbound_rpc::OutboundClientRpc;
use crate::payload_spill::spill_output;
use crate::server::{ServerState, TurnLifecycle};

/// Maximum bounded delta pages applied by one revocation refresh; a larger
/// backlog fails closed (ADR-0016).
const MAX_REVOCATION_PAGES: usize = 16;

/// Synchronous in-memory state owned by [`PermissionAuthority`].
#[derive(Default)]
struct AuthorityState {
    session_trusts: HashMap<(SessionId, CanonicalWorkspaceRoot), TrustScope>,
    session_grants: SessionGrants,
    session_roots: HashMap<SessionId, WorkspaceRootSet>,
    session_modes: HashMap<SessionId, SessionPermissionMode>,
    session_parents: HashMap<SessionId, SessionId>,
    step_outputs: HashMap<SessionId, StepOutputScope>,
}

/// Execution classes [`PermissionAuthority`] can admit into a typed
/// [`ExecutionPermit`], dispatching to the matching [`PolicyCore`] admission.
pub(super) trait AdmitClass: PermitClass + Sized {
    /// Finishes admission of `core` and emits a permit of this class.
    fn admit(
        core: PolicyCore,
        outcome: AdmissionOutcome,
    ) -> Result<ExecutionPermit<Self>, TransitionError>;
}

impl AdmitClass for FsWrite {
    fn admit(
        core: PolicyCore,
        outcome: AdmissionOutcome,
    ) -> Result<ExecutionPermit<Self>, TransitionError> {
        core.admit_fs_write(outcome)
    }
}

impl AdmitClass for Command {
    fn admit(
        core: PolicyCore,
        outcome: AdmissionOutcome,
    ) -> Result<ExecutionPermit<Self>, TransitionError> {
        core.admit_command(outcome)
    }
}

impl AdmitClass for McpCall {
    fn admit(
        core: PolicyCore,
        outcome: AdmissionOutcome,
    ) -> Result<ExecutionPermit<Self>, TransitionError> {
        core.admit_mcp_call(outcome)
    }
}

/// Revocation epochs of a ticket, kept after admission consumes it so a sink
/// that awaits a client (the ACP filesystem delegate) can revalidate them
/// before falling back to the sandbox.
pub(super) struct TicketEpochs {
    session_id: SessionId,
    effective_root: CanonicalWorkspaceRoot,
    grant: Option<GrantKey>,
    generation: u64,
    attempt: Option<Arc<Attempt>>,
}

impl TicketEpochs {
    fn is_current(&self, grants: &SessionGrants) -> bool {
        epochs_current(
            grants,
            self.attempt.as_deref(),
            &self.session_id,
            &self.effective_root,
            self.grant.as_ref(),
            self.generation,
        )
    }
}

/// Single epoch check shared by live tickets and post-admission snapshots.
fn epochs_current(
    grants: &SessionGrants,
    attempt: Option<&Attempt>,
    session: &SessionId,
    root: &CanonicalWorkspaceRoot,
    grant: Option<&GrantKey>,
    generation: u64,
) -> bool {
    !attempt.is_some_and(Attempt::is_cancelled)
        && grants.is_current(session, root, grant, generation)
}

/// Active mediated ticket orchestrated by [`PermissionAuthority`] around
/// [`PolicyCore`], replacing the E1 `PermissionTicket`.
pub(super) struct AuthorityTicket {
    pub(super) core: PolicyCore,
    pub(super) step_outputs: Option<StepOutputScope>,
    pub(super) grant: Option<GrantKey>,
    attempt: Option<Arc<Attempt>>,
}

impl AuthorityTicket {
    pub(super) fn id(&self) -> &str {
        self.core.id()
    }

    pub(super) fn session_id(&self) -> &SessionId {
        self.core.fingerprint().session_id()
    }

    pub(super) fn runtime_id(&self) -> &RuntimeId {
        self.core.fingerprint().runtime_id()
    }

    pub(super) fn effective_root(&self) -> &CanonicalWorkspaceRoot {
        self.core.fingerprint().effective_root()
    }

    pub(super) fn operation(&self) -> &OperationKind {
        self.core.fingerprint().operation()
    }

    /// Filesystem path targeted by the operation, if any.
    fn operation_path(&self) -> Option<&str> {
        match self.operation() {
            OperationKind::FilesystemRead { path } | OperationKind::FilesystemWrite { path } => {
                Some(path)
            }
            _ => None,
        }
    }

    pub(super) fn cancellation_probe(
        &self,
        pending: Option<&PendingPermission<'_>>,
        outer: Option<AdmissionCancellation>,
    ) -> AdmissionCancellation {
        let attempt = self.attempt.clone();
        let pending = pending.map(PendingPermission::cancellation_signal);
        Arc::new(move || {
            attempt.as_deref().is_some_and(Attempt::is_cancelled)
                || pending.as_ref().is_some_and(|signal| signal.is_cancelled())
                || outer.as_ref().is_some_and(|probe| probe())
        })
    }

    pub(super) fn finish_failed_admission(&mut self, result: Option<AdmissionResult>) {
        let outcome = AdmissionOutcome {
            mandatory_audit_failed: result.is_none(),
            stale_or_denied: result == Some(AdmissionResult::StaleRejected),
            cancelled_after_commit: matches!(
                result,
                Some(
                    AdmissionResult::CancelledBeforeCommit | AdmissionResult::CancelledAfterCommit
                )
            ),
            ..AdmissionOutcome::admitted()
        };
        let transition = self
            .core
            .begin_admission()
            .and_then(|_| self.core.finish_admission(outcome));
        log_transition(self, "finish_failed_admission", transition);
    }

    /// Snapshots the revocation epochs this ticket was opened and approved under.
    pub(super) fn epochs(&self) -> TicketEpochs {
        TicketEpochs {
            session_id: self.session_id().clone(),
            effective_root: self.effective_root().clone(),
            grant: self.grant.clone(),
            generation: self.core.generation(),
            attempt: self.attempt.clone(),
        }
    }

    fn is_current(&self, grants: &SessionGrants) -> bool {
        epochs_current(
            grants,
            self.attempt.as_deref(),
            self.session_id(),
            self.effective_root(),
            self.grant.as_ref(),
            self.core.generation(),
        )
    }

    fn matches(
        &self,
        session: &SessionId,
        root: &CanonicalWorkspaceRoot,
        runtime: &RuntimeId,
        operation: &OperationKind,
    ) -> bool {
        self.session_id() == session
            && self.effective_root() == root
            && self.runtime_id() == runtime
            && self.operation() == operation
    }
}

/// Logs a rejected [`PolicyCore`] transition; callers keep their fail-closed
/// decision, so the error is diagnostic only.
fn log_transition(
    ticket: &AuthorityTicket,
    event: &str,
    result: Result<TicketState, TransitionError>,
) {
    if let Err(error) = result {
        tracing::warn!(
            ticket = ticket.id(),
            event,
            %error,
            "rejected permission ticket transition"
        );
    }
}

/// Centralized synchronous permission authority for `kat0-nexus-acp`.
///
/// Coordinates [`PolicyCore`] ticket lifecycles, the unified session grant
/// store (workspace + MCP, capped at 128 grants per session), ephemeral
/// session trust, and active-turn resolution for MCP broker calls via
/// [`ToolEventRecorder`].
pub(crate) struct PermissionAuthority {
    state: Mutex<AuthorityState>,
    revocations: RevocationCache,
    /// Serializes SQLite revocation refreshes so one delta is applied once.
    revocation_gate: tokio::sync::Mutex<()>,
    origin: Instant,
    store: AsyncSqliteStore,
    redactor: SharedRedactor,
    rpc: Arc<OutboundClientRpc>,
    server_state: OnceLock<Weak<ServerState>>,
}

impl PermissionAuthority {
    /// Creates a new [`PermissionAuthority`].
    #[must_use]
    pub(crate) fn new(
        store: AsyncSqliteStore,
        redactor: SharedRedactor,
        rpc: Arc<OutboundClientRpc>,
    ) -> Self {
        Self {
            state: Mutex::new(AuthorityState::default()),
            revocations: RevocationCache::default(),
            revocation_gate: tokio::sync::Mutex::new(()),
            origin: Instant::now(),
            store,
            redactor,
            rpc,
            server_state: OnceLock::new(),
        }
    }

    pub(super) fn pending_notify(&self) -> Arc<tokio::sync::Notify> {
        self.rpc.permissions.pending_notify()
    }

    pub(super) fn total_pending_count(&self) -> usize {
        self.rpc.permissions.total_pending_count()
    }

    /// Redacts `text` with the connection redactor before logging it.
    pub(super) fn redact(&self, text: &str) -> String {
        self.redactor.redact(text)
    }

    /// Records the connection baseline on first use so SQLite history older
    /// than this connection is never replayed. Callers hold the refresh gate.
    async fn bootstrap_revocations(&self) -> Result<(), CoreError> {
        if self.revocations.is_bootstrapped() {
            return Ok(());
        }
        let started_at = Instant::now();
        let seq = self.store.revocation_sequence().await?;
        self.revocations.bootstrap(seq, started_at);
        Ok(())
    }

    /// Processes a revocation snapshot read from SQLite, applying newly revoked
    /// roots to memory and pending dialogs **before** publishing the new
    /// sequence watermark (ADR-0016). Roots other than `local_root` were
    /// revoked by another process and audit their cancelled dialogs.
    async fn apply_revocation_delta(
        &self,
        delta: &RevocationDelta,
        started_at: Option<Instant>,
        local_root: Option<&CanonicalWorkspaceRoot>,
    ) {
        let changes = self.revocations.pending_changes(delta);
        if changes.mcp_changed {
            self.lock().session_grants.revoke_mcp_allow_grants();
        }
        for (root, _) in &changes.roots {
            // Cancel dialogs first, like a local hot revoke, so none can be
            // approved against trust that is about to disappear.
            let cancelled = self.rpc.permissions.cancel_root(root);
            self.revoke_workspace_memory(root);
            if cancelled == 0 || local_root == Some(root) {
                continue;
            }
            let record = PermissionAuditRecord {
                audit_id: None,
                workspace_root: root.clone(),
                action: self
                    .redactor
                    .redact(&format!("revoked_remote:pending={cancelled}")),
                scope: "revoked".to_owned(),
                recorded_at_ms: now_epoch_ms(),
            };
            if let Err(error) = self.store.record_permission_audit(record).await {
                tracing::warn!(
                    error = %self.redactor.redact(&error.to_string()),
                    "failed to audit a remote revocation"
                );
            }
        }
        self.revocations
            .publish(delta.seq, &changes.roots, started_at);
    }

    /// Applies `first` (if any) and further bounded delta pages until SQLite
    /// reports no truncation. Callers hold the refresh gate.
    async fn drain_revocations(
        &self,
        mut first: Option<(RevocationDelta, Instant)>,
        local_root: Option<&CanonicalWorkspaceRoot>,
    ) -> Result<(), CoreError> {
        for _ in 0..MAX_REVOCATION_PAGES {
            let (delta, started_at) = match first.take() {
                Some(page) => page,
                None => {
                    let started_at = Instant::now();
                    let since = self.revocations.applied_seq();
                    (self.store.revocation_delta(since).await?, started_at)
                }
            };
            // A partial page must not mark the cache fresh.
            let fresh_at = (!delta.truncated).then_some(started_at);
            self.apply_revocation_delta(&delta, fresh_at, local_root)
                .await;
            if !delta.truncated {
                return Ok(());
            }
        }
        Err(CoreError::Storage(
            "revocation backlog exceeds the refresh bound".to_owned(),
        ))
    }

    /// Refreshes [`RevocationCache`] from SQLite, propagating revocations into
    /// authority memory and pending dialogs. `local_root` names a root this
    /// process has just revoked itself, so it is not audited as remote.
    pub(super) async fn refresh_revocations(
        &self,
        local_root: Option<&CanonicalWorkspaceRoot>,
    ) -> Result<(), CoreError> {
        let _gate = self.revocation_gate.lock().await;
        self.bootstrap_revocations().await?;
        self.drain_revocations(None, local_root).await
    }

    /// Reads the persisted trust of `root` and the newer revocations in one
    /// SQLite worker call, applying them before returning (ADR-0016).
    pub(super) async fn workspace_trust_with_revocations(
        &self,
        root: &CanonicalWorkspaceRoot,
    ) -> Result<Option<WorkspaceTrustRecord>, CoreError> {
        let _gate = self.revocation_gate.lock().await;
        self.bootstrap_revocations().await?;
        let started_at = Instant::now();
        let (record, delta) = self
            .store
            .get_workspace_trust_with_revocations(root.clone(), self.revocations.applied_seq())
            .await?;
        self.drain_revocations(Some((delta, started_at)), None)
            .await?;
        Ok(record)
    }

    /// Ensures the in-memory revocation cache is within the 1 s freshness cap
    /// for policy-allowed operations without mandatory audit. Fails closed on
    /// SQLite error (ADR-0016).
    pub(super) async fn ensure_revocations_fresh(&self) -> Result<(), CoreError> {
        if self.revocations.is_fresh(Instant::now()) {
            return Ok(());
        }
        self.refresh_revocations(None).await
    }

    /// Reads the current revocation sequence for a new ticket, first applying
    /// in memory any revocation it already covers, so trust and grants
    /// resolved for the ticket never predate its sequence (ADR-0016). Fails
    /// closed on SQLite error.
    pub(super) async fn ticket_revocation_sequence(&self) -> Result<u64, CoreError> {
        let started_at = Instant::now();
        let seq = self.store.revocation_sequence().await?;
        self.revocations.bootstrap(seq, started_at);
        if seq > self.revocations.applied_seq() {
            self.refresh_revocations(None).await?;
        }
        Ok(seq)
    }

    /// Returns whether `ticket`'s root, path, or an ancestor was revoked after
    /// the ticket opened, failing closed on an invalid ancestor chain.
    fn revoked_since_open(&self, ticket: &AuthorityTicket) -> bool {
        self.revocations
            .was_revoked_since(
                ticket.effective_root(),
                ticket.operation_path(),
                ticket.core.global_revocation_seq(),
            )
            .unwrap_or(true)
    }

    #[cfg(test)]
    pub(super) fn expire_revocation_cache_for_test(&self) {
        self.revocations.expire_for_test();
    }

    /// Binds the owning [`ServerState`] so [`ToolEventRecorder::resolve_turn`]
    /// can inspect active logical turns without introducing a cycle.
    pub(crate) fn bind_server_state(&self, state: Weak<ServerState>) {
        let _ = self.server_state.set(state);
    }

    pub(super) fn server_state(&self) -> Option<Arc<ServerState>> {
        self.server_state.get().and_then(Weak::upgrade)
    }

    fn lock(&self) -> MutexGuard<'_, AuthorityState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn now_offset(&self) -> Duration {
        Instant::now().saturating_duration_since(self.origin)
    }

    /// Opens a new [`AuthorityTicket`] backed by [`PolicyCore::open`],
    /// snapshotting the effective root, step outputs, revocation generation,
    /// and active runtime attempt in a single synchronous critical section.
    pub(super) async fn open_ticket(
        &self,
        session_id: &SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        runtime_id: &RuntimeId,
        operation: &OperationKind,
        step_output_runtime: &str,
    ) -> Result<AuthorityTicket, CoreError> {
        let opened_seq = self.ticket_revocation_sequence().await?;
        self.open_ticket_at_sequence(
            session_id,
            workspace_root,
            runtime_id,
            operation,
            step_output_runtime,
            opened_seq,
        )
    }

    fn open_ticket_at_sequence(
        &self,
        session_id: &SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        runtime_id: &RuntimeId,
        operation: &OperationKind,
        step_output_runtime: &str,
        opened_seq: u64,
    ) -> Result<AuthorityTicket, CoreError> {
        let attempt = self.rpc.permissions.current_attempt(session_id);
        let (effective_root, step_outputs, generation) = {
            let state = self.lock();
            let effective_root = match operation {
                OperationKind::FilesystemRead { path }
                | OperationKind::FilesystemWrite { path } => resolve_effective_root_in(
                    &state.session_roots,
                    session_id,
                    &workspace_root,
                    path,
                ),
                _ => workspace_root,
            };
            let step_outputs = (runtime_id.as_str() == step_output_runtime)
                .then(|| state.step_outputs.get(session_id).cloned())
                .flatten();
            let generation = state.session_grants.generation();
            (effective_root, step_outputs, generation)
        };
        let id = crate::server::random_id_nonce()?;
        let fingerprint = OperationFingerprint::new(
            session_id.clone(),
            runtime_id.clone(),
            effective_root,
            operation.clone(),
        );
        let core = PolicyCore::open(id, fingerprint, generation, opened_seq, self.now_offset());
        Ok(AuthorityTicket {
            core,
            step_outputs,
            grant: None,
            attempt,
        })
    }

    /// Returns whether `ticket` matches the expected operation identity and its
    /// epochs (including root, path, and ancestor revocations observed in
    /// [`RevocationCache`])
    /// remain current under the synchronous lock.
    pub(super) fn is_ticket_current(
        &self,
        ticket: &AuthorityTicket,
        session: &SessionId,
        root: &CanonicalWorkspaceRoot,
        runtime: &RuntimeId,
        operation: &OperationKind,
    ) -> bool {
        if !ticket.matches(session, root, runtime, operation) {
            return false;
        }
        !self.revoked_since_open(ticket) && ticket.is_current(&self.lock().session_grants)
    }

    /// Starts admission of `ticket`, recording whether it still matches the
    /// requested operation and its epochs remain current.
    fn begin_admission(
        &self,
        ticket: &mut AuthorityTicket,
        session: &SessionId,
        runtime: &RuntimeId,
        operation: &OperationKind,
    ) -> Result<AdmissionOutcome, TransitionError> {
        let epochs_current =
            self.is_ticket_current(ticket, session, ticket.effective_root(), runtime, operation);
        ticket.core.begin_admission()?;
        Ok(AdmissionOutcome {
            epochs_current,
            stale_or_denied: !epochs_current,
            mandatory_audit_failed: false,
            cancelled_after_commit: false,
        })
    }

    /// Transitions a policy-allowed or user-approved ticket through
    /// `Admission → Consumed` and emits an [`ExecutionPermit<K>`].
    pub(super) fn admit<K: AdmitClass>(
        &self,
        mut ticket: AuthorityTicket,
        session: &SessionId,
        runtime: &RuntimeId,
        operation: &OperationKind,
    ) -> Result<ExecutionPermit<K>, TransitionError> {
        let outcome = self.begin_admission(&mut ticket, session, runtime, operation)?;
        K::admit(ticket.core, outcome)
    }

    /// Transitions an untyped (`FilesystemRead` / `NetworkAccess`) ticket
    /// through `Admission → Consumed`.
    pub(super) fn admit_untyped(
        &self,
        mut ticket: AuthorityTicket,
        session: &SessionId,
        runtime: &RuntimeId,
        operation: &OperationKind,
    ) -> Result<OperationFingerprint, TransitionError> {
        let outcome = self.begin_admission(&mut ticket, session, runtime, operation)?;
        ticket.core.admit_untyped(outcome)
    }

    /// Transitions any policy-allowed or user-approved ticket through
    /// `Admission → Consumed` for untyped decision callers (`authorize_decision`).
    pub(super) fn admit_decision(
        &self,
        mut ticket: AuthorityTicket,
        session: &SessionId,
        runtime: &RuntimeId,
        operation: &OperationKind,
    ) -> Result<(), TransitionError> {
        let outcome = self.begin_admission(&mut ticket, session, runtime, operation)?;
        match ticket.core.finish_admission(outcome)? {
            TicketState::Consumed => Ok(()),
            terminal => Err(TransitionError::NotAdmitted { terminal }),
        }
    }

    /// Returns whether epochs captured by [`AuthorityTicket::epochs`] remain current.
    pub(super) fn are_epochs_current(&self, epochs: &TicketEpochs) -> bool {
        epochs.is_current(&self.lock().session_grants)
    }

    /// Applies the initial policy decision to `ticket`'s [`PolicyCore`] state.
    pub(super) fn apply_policy(&self, ticket: &mut AuthorityTicket, decision: PermissionDecision) {
        let pending_in_session = self.rpc.permissions.pending_count(ticket.session_id());
        let result = ticket.core.apply_policy(decision, pending_in_session);
        log_transition(ticket, "apply_policy", result);
    }

    /// Records user approval on a `Pending` ticket.
    pub(super) fn approve_pending(&self, ticket: &mut AuthorityTicket, scope: ApprovalScope) {
        let result = ticket.core.approve(scope);
        log_transition(ticket, "approve", result);
    }

    /// Records user denial on a `Pending` ticket.
    pub(super) fn deny_pending(&self, ticket: &mut AuthorityTicket) {
        let result = ticket.core.deny_by_user();
        log_transition(ticket, "deny_by_user", result);
    }

    /// Closes a `Pending` ticket whose dialog ended without an answer. A local
    /// or remote revocation observed meanwhile prevails (`Revoked`), then the
    /// 8 h interactive cap (`Expired`), otherwise it is a plain cancellation.
    pub(super) fn close_unanswered(&self, ticket: &mut AuthorityTicket) {
        let remote_revoked = self.revoked_since_open(ticket);
        let revocation = {
            let state = self.lock();
            ticket
                .core
                .check_pending_revocation(state.session_grants.revocations(), remote_revoked)
        };
        let result = match revocation {
            Ok(TicketState::Pending) => match ticket.core.expire(self.now_offset()) {
                Err(TransitionError::NotExpiredYet) => ticket.core.cancel_pending(),
                expired => expired,
            },
            other => other,
        };
        log_transition(ticket, "close_unanswered", result);
    }

    // --- Synchronous state accessors (never held across `.await`) ---

    pub(crate) fn set_session_mode(&self, session_id: SessionId, mode: SessionPermissionMode) {
        self.lock().session_modes.insert(session_id, mode);
    }

    pub(crate) fn session_mode(&self, session_id: &SessionId) -> SessionPermissionMode {
        self.lock()
            .session_modes
            .get(session_id)
            .copied()
            .unwrap_or_default()
    }

    pub(super) fn session_mode_opt(&self, session_id: &SessionId) -> Option<SessionPermissionMode> {
        self.lock().session_modes.get(session_id).copied()
    }

    pub(crate) fn register_session_roots(&self, session_id: SessionId, roots: WorkspaceRootSet) {
        self.lock().session_roots.insert(session_id, roots);
    }

    pub(crate) fn register_subagent_parent(
        &self,
        child_session_id: SessionId,
        parent_session_id: SessionId,
    ) {
        self.lock()
            .session_parents
            .insert(child_session_id, parent_session_id);
    }

    pub(super) fn is_subagent(&self, session_id: &SessionId) -> bool {
        self.lock().session_parents.contains_key(session_id)
    }

    pub(super) fn collect_ancestor_chain(&self, session_id: &SessionId) -> Vec<SessionId> {
        let state = self.lock();
        let mut chain = Vec::new();
        let mut visited = HashSet::new();
        visited.insert(session_id.clone());
        let mut cursor = session_id.clone();
        while let Some(pid) = state.session_parents.get(&cursor) {
            if !visited.insert(pid.clone()) {
                break;
            }
            chain.push(pid.clone());
            cursor = pid.clone();
        }
        chain
    }

    pub(super) fn resolve_owning_root(
        &self,
        session_id: &SessionId,
        path: &str,
    ) -> Option<CanonicalWorkspaceRoot> {
        self.lock()
            .session_roots
            .get(session_id)?
            .resolve_owning_root(path)
            .cloned()
    }

    pub(super) fn session_contains_root(
        &self,
        session_id: &SessionId,
        root: &CanonicalWorkspaceRoot,
    ) -> bool {
        self.lock()
            .session_roots
            .get(session_id)
            .is_some_and(|roots| roots.contains_root(root))
    }

    pub(super) fn session_trust(
        &self,
        session_id: &SessionId,
        root: &CanonicalWorkspaceRoot,
    ) -> Option<TrustScope> {
        self.lock()
            .session_trusts
            .get(&(session_id.clone(), root.clone()))
            .copied()
    }

    #[cfg(test)]
    pub(crate) fn insert_session_trust(
        &self,
        session_id: SessionId,
        root: CanonicalWorkspaceRoot,
        scope: TrustScope,
    ) {
        self.lock().session_trusts.insert((session_id, root), scope);
    }

    /// Atomically installs a session-scoped workspace trust decision while
    /// `pending`'s cancellation signal remains live.
    pub(super) fn commit_session_trust(
        &self,
        session_id: SessionId,
        root: CanonicalWorkspaceRoot,
        scope: TrustScope,
        pending: &PendingPermission<'_>,
    ) -> bool {
        let mut state = self.lock();
        pending.apply_if_current(|| {
            state.session_trusts.insert((session_id, root), scope);
        })
    }

    pub(super) fn clear_session(&self, session_id: &SessionId) {
        let mut state = self.lock();
        state.session_trusts.retain(|(sid, _), _| sid != session_id);
        state.session_grants.revoke_session(session_id);
        state.session_roots.remove(session_id);
        state.session_modes.remove(session_id);
        state.session_parents.remove(session_id);
        state.step_outputs.remove(session_id);
    }

    /// Revokes workspace grants and ephemeral session trusts for `root` and any
    /// descendant workspace roots (O-8).
    /// Returns `true` if at least one ephemeral session trust entry was removed.
    pub(super) fn revoke_workspace_memory(&self, root: &CanonicalWorkspaceRoot) -> bool {
        let mut state = self.lock();
        state.session_grants.revoke_workspace(root);
        let before = state.session_trusts.len();
        state
            .session_trusts
            .retain(|(_, ws), _| ws != root && !root.strictly_contains_lexical(ws.as_str()));
        state.session_trusts.len() < before
    }

    /// Advances the revocation generation for `root` in the unified grant store.
    pub(super) fn revoke_workspace_grants(&self, root: &CanonicalWorkspaceRoot) {
        self.lock().session_grants.revoke_workspace(root);
    }

    pub(super) fn lookup_grant(
        &self,
        session_id: &SessionId,
        root: &CanonicalWorkspaceRoot,
        key: &GrantKey,
    ) -> Option<PermissionDecision> {
        self.lock().session_grants.lookup(session_id, root, key)
    }

    /// Atomically verifies `ticket` is current and installs a session-scoped
    /// grant while `pending`'s cancellation signal remains live.
    pub(super) fn commit_session_grant(
        &self,
        ticket: &AuthorityTicket,
        decision: PermissionDecision,
        pending: Option<&PendingPermission<'_>>,
    ) -> bool {
        let mut state = self.lock();
        if !ticket.is_current(&state.session_grants) {
            return false;
        }
        let Some((key, pending)) = ticket.grant.as_ref().zip(pending) else {
            return false;
        };
        pending.apply_if_current(|| {
            state.session_grants.insert(
                ticket.session_id().clone(),
                ticket.effective_root().clone(),
                key.clone(),
                decision,
            );
        })
    }

    pub(crate) fn broker_grant_generation(&self) -> u64 {
        self.lock().session_grants.generation()
    }

    pub(crate) fn broker_session_grant(
        &self,
        session_id: &SessionId,
        root: &CanonicalWorkspaceRoot,
        qualified_tool: &str,
    ) -> Option<PermissionDecision> {
        self.lookup_grant(
            session_id,
            root,
            &GrantKey::BrokerMcpTool(qualified_tool.to_owned()),
        )
    }

    pub(crate) fn commit_broker_session_grant(
        &self,
        identity: &McpSessionIdentity,
        qualified_tool: &str,
        generation: u64,
        decision: PermissionDecision,
    ) -> bool {
        let key = GrantKey::BrokerMcpTool(qualified_tool.to_owned());
        let mut state = self.lock();
        if !state.session_grants.is_current(
            &identity.session_id,
            &identity.workspace_root,
            Some(&key),
            generation,
        ) {
            return false;
        }
        state.session_grants.insert(
            identity.session_id.clone(),
            identity.workspace_root.clone(),
            key,
            decision,
        );
        true
    }

    pub(crate) fn revoke_broker_session(&self, session: &SessionId) {
        self.lock().session_grants.revoke_broker_session(session);
    }

    pub(crate) async fn admit_broker_call(
        &self,
        request: GateRequest<'_>,
    ) -> Result<Option<ExecutionPermit<McpCall>>, CoreError> {
        let opened_seq = self.ticket_revocation_sequence().await?;
        self.admit_broker_tool(McpCallAdmission {
            request,
            store: Some(&self.store),
            opened_seq,
            scope: ApprovalScope::Once,
            prompted: false,
            legacy_tool: "",
            cancelled: Arc::new(|| false),
            redactor: &self.redactor,
        })
        .await
    }

    pub(crate) async fn admit_broker_tool(
        &self,
        admission: McpCallAdmission<'_>,
    ) -> Result<Option<ExecutionPermit<McpCall>>, CoreError> {
        let request = &admission.request;
        let OperationKind::McpTool {
            server_name,
            tool_name,
            ..
        } = request.operation
        else {
            return Ok(None);
        };
        if request.runtime_decision != PermissionDecision::Allow {
            return Ok(None);
        }
        let mut ticket = self.open_ticket_at_sequence(
            request.session_id,
            request.workspace_root.clone(),
            request.runtime_id,
            request.operation,
            super::step_outputs::STEP_OUTPUT_RUNTIME,
            admission.opened_seq,
        )?;
        if admission.prompted {
            // The registry already enforced the pending limit while the dialog was open.
            ticket
                .core
                .apply_policy(PermissionDecision::Ask, 0)
                .and_then(|_| ticket.core.approve(admission.scope))
                .map_err(|err| CoreError::Runtime(err.to_string()))?;
        } else {
            self.apply_policy(&mut ticket, PermissionDecision::Allow);
        }
        ticket.grant = Some(GrantKey::BrokerMcpTool(kat0_nexus_mcp::qualified_tool_key(
            server_name,
            tool_name,
        )));
        let cancelled = ticket.cancellation_probe(None, Some(Arc::clone(&admission.cancelled)));
        if cancelled() {
            return Err(CoreError::PermissionDenied(
                "MCP approval expired with its originating turn.".into(),
            ));
        }
        let mut outcome = self
            .begin_admission(
                &mut ticket,
                request.session_id,
                request.runtime_id,
                request.operation,
            )
            .map_err(|err| CoreError::Runtime(err.to_string()))?;
        let denial_action = |category: &str| {
            self.redactor.redact(&format!(
                "{}:mcp:{server_name}/{tool_name}:{category}:ticket={}",
                request.runtime_id,
                ticket.id(),
            ))
        };
        if !outcome.epochs_current {
            self.audit_denied_mcp_call(
                request.workspace_root.clone(),
                &denial_action(STALE_TICKET_CATEGORY),
            )
            .await;
            return Err(CoreError::StaleRejected(STALE_TICKET_REASON.into()));
        }
        let db_request = admission.persistence_request(ticket.id())?;
        let evaluated_action = db_request.audit.action.clone();
        let result = admission
            .store
            .unwrap_or(&self.store)
            .admit_mcp_permission(db_request, Arc::clone(&cancelled))
            .await;
        match result {
            Ok(AdmissionResult::Committed) => {
                outcome.cancelled_after_commit = cancelled();
                if outcome.cancelled_after_commit {
                    self.audit_denied_mcp_call(
                        request.workspace_root.clone(),
                        &format!("cancelled_after_commit:{evaluated_action}"),
                    )
                    .await;
                } else {
                    outcome.epochs_current = self.is_ticket_grants_current(&ticket);
                }
            }
            Ok(AdmissionResult::StaleRejected) => outcome.stale_or_denied = true,
            Ok(AdmissionResult::CancelledBeforeCommit | AdmissionResult::CancelledAfterCommit) => {
                outcome.cancelled_after_commit = true
            }
            Err(error) => {
                // Without SQLite neither revocations nor the audit can be confirmed: deny.
                tracing::warn!(error = %self.redactor.redact(&error.to_string()), "MCP permission admission failed");
                outcome.mandatory_audit_failed = true;
                self.audit_denied_mcp_call(
                    request.workspace_root.clone(),
                    &denial_action(AUDIT_UNAVAILABLE_CATEGORY),
                )
                .await;
            }
        }
        match McpCall::admit(ticket.core, outcome) {
            Ok(permit) => Ok(Some(permit)),
            Err(_) if outcome.mandatory_audit_failed => Err(CoreError::PermissionDenied(
                AUDIT_UNAVAILABLE_REASON.to_owned(),
            )),
            Err(_) if outcome.cancelled_after_commit => Err(CoreError::PermissionDenied(
                "MCP approval expired with its originating turn.".into(),
            )),
            Err(_) => Err(CoreError::StaleRejected(
                "MCP policy denied or revoked the approval".into(),
            )),
        }
    }

    pub(super) fn is_ticket_grants_current(&self, ticket: &AuthorityTicket) -> bool {
        ticket.is_current(&self.lock().session_grants)
    }

    pub(super) fn set_step_output(&self, session_id: SessionId, scope: Option<StepOutputScope>) {
        let mut state = self.lock();
        match scope {
            Some(scope) => {
                state.step_outputs.insert(session_id, scope);
            }
            None => {
                state.step_outputs.remove(&session_id);
            }
        }
    }

    pub(super) fn step_output_scope(&self, session_id: &SessionId) -> Option<StepOutputScope> {
        self.lock().step_outputs.get(session_id).cloned()
    }

    #[cfg(test)]
    pub(crate) fn clear_session_trusts_for_test(&self) {
        self.lock().session_trusts.clear();
    }

    async fn audit_denied_mcp_call(&self, workspace_root: CanonicalWorkspaceRoot, action: &str) {
        if let Err(err) = self
            .store
            .record_permission_audit(PermissionAuditRecord {
                audit_id: None,
                workspace_root,
                action: action.to_owned(),
                scope: "deny".to_owned(),
                recorded_at_ms: now_epoch_ms(),
            })
            .await
        {
            tracing::warn!(
                "failed recording denied MCP call: {}",
                self.redactor.redact(&err.to_string())
            );
        }
    }
}

fn resolve_effective_root_in(
    roots_map: &HashMap<SessionId, WorkspaceRootSet>,
    session_id: &SessionId,
    fallback_root: &CanonicalWorkspaceRoot,
    candidate_path: &str,
) -> CanonicalWorkspaceRoot {
    if !candidate_path.starts_with('/') {
        return fallback_root.clone();
    }
    if let Some(roots) = roots_map.get(session_id)
        && let Some(owning) = roots.resolve_owning_root(candidate_path)
    {
        return owning.clone();
    }
    fallback_root.clone()
}

impl ToolEventRecorder for PermissionAuthority {
    fn resolve_turn(
        &self,
        identity: Option<&McpSessionIdentity>,
    ) -> BoxFuture<'_, Result<Option<ResolvedTurn>, CoreError>> {
        let identity = identity.cloned();
        Box::pin(async move {
            let Some(identity) = identity else {
                tracing::warn!("denied MCP call without an authenticated session identity");
                // The audit schema requires a root. Use the broker-wide scope
                // and a distinct action for calls that carry no project identity.
                self.audit_denied_mcp_call(
                    CanonicalWorkspaceRoot::new("/")?,
                    "mcp_call_without_session_identity",
                )
                .await;
                return Err(CoreError::PermissionDenied(
                    "MCP call has no authenticated session".to_owned(),
                ));
            };
            if let Some(state) = self.server_state() {
                let active = {
                    let sessions = state.sessions.lock().await;
                    sessions.get(&identity.session_id).and_then(|session| {
                        if session.cwd == identity.workspace_root
                            && let TurnLifecycle::Running { turn_id } = &session.lifecycle
                            && let Some(active) = &session.active_turn
                            && !active.cancelled.is_cancelled()
                        {
                            return Some((
                                turn_id.clone(),
                                active.runtime_id.clone(),
                                active.model_id.clone(),
                                active.cancelled.child_token(),
                            ));
                        }
                        None
                    })
                };
                if let Some((turn_id, runtime_id, model_id, cancel)) = active {
                    let workspace_trusted = if let Some(manager) = state.permission_manager() {
                        manager
                            .native_sandbox_policy(&identity.session_id, &identity.workspace_root)
                            .await
                            .workspace_trusted
                    } else {
                        false
                    };
                    return Ok(Some(ResolvedTurn {
                        context: McpTurnContext {
                            session: identity,
                            turn_id,
                            runtime_id,
                            model_id,
                            workspace_trusted,
                        },
                        cancel,
                    }));
                }
            }
            tracing::warn!(
                session_id = %identity.session_id,
                "denied MCP call without an active turn in the authenticated workspace"
            );
            self.audit_denied_mcp_call(identity.workspace_root, "mcp_call_without_active_turn")
                .await;
            Err(CoreError::PermissionDenied(
                "MCP call has no active turn in the authenticated workspace".to_owned(),
            ))
        })
    }

    fn record_tool_exchange<'a>(
        &'a self,
        turn: Option<McpTurnContext>,
        server_name: String,
        tool_name: String,
        redacted_args: String,
        redacted_output: &'a str,
        is_error: bool,
    ) -> BoxFuture<'a, Option<ContentHash>> {
        Box::pin(async move {
            let attr = turn?;
            let event = |kind, criticality, content| NewSessionEvent {
                session_id: attr.session.session_id.clone(),
                turn_id: attr.turn_id.clone(),
                runtime_id: attr.runtime_id.clone(),
                model_id: Some(attr.model_id.clone()),
                kind,
                criticality,
                content,
                created_at_ms: now_epoch_ms(),
            };
            let call = event(
                EventKind::ToolCall,
                Criticality::Compressible,
                self.redactor.redact(&format!(
                    "mcp_call server={server_name} tool={tool_name} args={redacted_args}"
                )),
            );

            let (output, blob) = if !is_error && redacted_output.len() > MAX_MCP_INLINE_BYTES {
                let text = redacted_output.to_owned();
                let (preview, blob) = if text.len() > REDACT_BLOCKING_THRESHOLD_BYTES {
                    match tokio::task::spawn_blocking(move || {
                        spill_output(text, MAX_MCP_PREVIEW_BYTES)
                    })
                    .await
                    {
                        Ok(spilled) => spilled,
                        Err(err) => {
                            tracing::warn!(
                                "failed to spill MCP payload: {}",
                                self.redactor.redact(&err.to_string())
                            );
                            return None;
                        }
                    }
                } else {
                    spill_output(text, MAX_MCP_PREVIEW_BYTES)
                };
                (
                    format_untrusted_mcp_output(&server_name, &tool_name, &preview),
                    Some(blob),
                )
            } else {
                (
                    format_untrusted_mcp_output(&server_name, &tool_name, redacted_output),
                    None,
                )
            };

            let hash = blob.as_ref().map(|blob| blob.blob_hash.clone());
            let result = event(
                EventKind::ToolResult,
                if is_error {
                    Criticality::Critical
                } else {
                    Criticality::Compressible
                },
                output,
            );
            if let Err(err) = self.store.append_tool_exchange(call, result, blob).await {
                tracing::warn!(
                    "failed to record MCP exchange: {}",
                    self.redactor.redact(&err.to_string())
                );
                return None;
            }
            hash
        })
    }
}
