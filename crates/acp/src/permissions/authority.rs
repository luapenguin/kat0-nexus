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
    AdmissionOutcome, ApprovalScope, CanonicalWorkspaceRoot, Command, ExecutionPermit, FsWrite,
    GateRequest, McpCall, OperationCategory, OperationFingerprint, OperationKind,
    PermissionAuditRecord, PermissionDecision, PermitClass, PolicyCore, SessionPermissionMode,
    StepOutputScope, TicketState, TransitionError, TrustScope, WorkspaceRootSet,
};
use kat0_nexus_core::redaction::{REDACT_BLOCKING_THRESHOLD_BYTES, SharedRedactor};
use kat0_nexus_core::runtime::BoxFuture;
use kat0_nexus_core::session::{ContentHash, Criticality, EventKind, RuntimeId, SessionId};
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_core::traits::{McpSessionIdentity, McpTurnContext, NewSessionEvent};
use kat0_nexus_mcp::{MAX_MCP_INLINE_BYTES, MAX_MCP_PREVIEW_BYTES, ToolEventRecorder};
use kat0_nexus_store::AsyncSqliteStore;
use tokio::time::Instant;

use super::denial::{AUDIT_UNAVAILABLE_CATEGORY, AUDIT_UNAVAILABLE_REASON, STALE_TICKET_CATEGORY};
use super::mediation::{STALE_TICKET_REASON, requires_permission_audit};
use super::pending::{Attempt, PendingPermission};
use super::session_grants::{GrantKey, SessionGrants};
use crate::outbound_rpc::OutboundClientRpc;
use crate::payload_spill::spill_output;
use crate::server::{ServerState, TurnLifecycle};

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

/// `global_revocation_seq` recorded in acp tickets until E3 snapshots the
/// SQLite cross-process sequence; meanwhile only the in-memory revocation ring
/// of [`SessionGrants`] invalidates tickets.
const UNTRACKED_GLOBAL_REVOCATION_SEQ: u64 = 0;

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
            origin: Instant::now(),
            store,
            redactor,
            rpc,
            server_state: OnceLock::new(),
        }
    }

    /// Binds the owning [`ServerState`] so [`ToolEventRecorder::resolve_turn`]
    /// can inspect active logical turns without introducing a cycle.
    pub(crate) fn bind_server_state(&self, state: Weak<ServerState>) {
        let _ = self.server_state.set(state);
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
    pub(super) fn open_ticket(
        &self,
        session_id: &SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        runtime_id: &RuntimeId,
        operation: &OperationKind,
        step_output_runtime: &str,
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
        let core = PolicyCore::open(
            id,
            fingerprint,
            generation,
            UNTRACKED_GLOBAL_REVOCATION_SEQ,
            self.now_offset(),
        );
        Ok(AuthorityTicket {
            core,
            step_outputs,
            grant: None,
            attempt,
        })
    }

    /// Returns whether `ticket` matches the expected operation identity and its
    /// epochs remain current under the synchronous lock.
    pub(super) fn is_ticket_current(
        &self,
        ticket: &AuthorityTicket,
        session: &SessionId,
        root: &CanonicalWorkspaceRoot,
        runtime: &RuntimeId,
        operation: &OperationKind,
    ) -> bool {
        ticket.matches(session, root, runtime, operation)
            && ticket.is_current(&self.lock().session_grants)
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
    /// revocation observed meanwhile prevails (`Revoked`), then the 8 h
    /// interactive cap (`Expired`), otherwise it is a plain cancellation.
    /// Remote revocations are not tracked until E3 (`remote_revoked = false`).
    pub(super) fn close_unanswered(&self, ticket: &mut AuthorityTicket) {
        let revocation = {
            let state = self.lock();
            ticket
                .core
                .check_pending_revocation(state.session_grants.revocations(), false)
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

    /// Revokes workspace grants and ephemeral session trusts for `root`.
    /// Returns `true` if at least one ephemeral session trust entry was removed.
    pub(super) fn revoke_workspace_memory(&self, root: &CanonicalWorkspaceRoot) -> bool {
        let mut state = self.lock();
        state.session_grants.revoke_workspace(root);
        let before = state.session_trusts.len();
        state.session_trusts.retain(|(_, ws), _| ws != root);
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

    /// Opens, audits and admits a broker MCP call the broker already decided
    /// to allow. The evaluation audit precedes admission, as in mediation; a
    /// missing mandatory audit or a stale ticket rejects the admission, which
    /// is audited as a denial with the ticket id.
    pub(crate) async fn admit_broker_call(
        &self,
        request: GateRequest<'_>,
    ) -> Result<Option<ExecutionPermit<McpCall>>, CoreError> {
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
        let mut ticket = self.open_ticket(
            request.session_id,
            request.workspace_root.clone(),
            request.runtime_id,
            request.operation,
            super::step_outputs::STEP_OUTPUT_RUNTIME,
        )?;
        self.apply_policy(&mut ticket, PermissionDecision::Allow);
        let ticket_id = ticket.id().to_owned();
        let label = format!("{}:mcp:{server_name}/{tool_name}", request.runtime_id);
        let audited = match self
            .store
            .record_permission_audit(PermissionAuditRecord {
                audit_id: None,
                workspace_root: request.workspace_root.clone(),
                action: self
                    .redactor
                    .redact(&format!("permission_evaluated:{label}:ticket={ticket_id}")),
                scope: PermissionDecision::Allow.as_str().to_owned(),
                recorded_at_ms: now_epoch_ms(),
            })
            .await
        {
            Ok(_) => true,
            Err(error) => {
                tracing::warn!(
                    "failed recording admitted MCP call: {}",
                    self.redactor.redact(&error.to_string())
                );
                false
            }
        };
        let audit_failed = !audited
            && requires_permission_audit(request.operation, OperationCategory::McpToolCall);
        let admitted = self
            .begin_admission(
                &mut ticket,
                request.session_id,
                request.runtime_id,
                request.operation,
            )
            .and_then(|mut outcome| {
                outcome.mandatory_audit_failed = audit_failed;
                McpCall::admit(ticket.core, outcome)
            });
        let error = match admitted {
            Ok(permit) => return Ok(Some(permit)),
            Err(error) => error,
        };
        tracing::warn!(
            ticket = ticket_id,
            %error,
            "rejected MCP broker admission"
        );
        let (category, denial) = if audit_failed {
            (
                AUDIT_UNAVAILABLE_CATEGORY,
                CoreError::PermissionDenied(AUDIT_UNAVAILABLE_REASON.to_owned()),
            )
        } else {
            (
                STALE_TICKET_CATEGORY,
                CoreError::StaleRejected(STALE_TICKET_REASON.to_owned()),
            )
        };
        self.audit_denied_mcp_call(
            request.workspace_root.clone(),
            &self
                .redactor
                .redact(&format!("{label}:{category}:ticket={ticket_id}")),
        )
        .await;
        Err(denial)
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
    ) -> BoxFuture<'_, Result<Option<McpTurnContext>, CoreError>> {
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
            if let Some(state) = self.server_state.get().and_then(Weak::upgrade) {
                let active = {
                    let sessions = state.sessions.lock().await;
                    sessions.get(&identity.session_id).and_then(|session| {
                        if session.cwd == identity.workspace_root
                            && let TurnLifecycle::Running { turn_id } = &session.lifecycle
                            && let Some(active) = &session.active_turn
                        {
                            return Some((
                                turn_id.clone(),
                                active.runtime_id.clone(),
                                active.model_id.clone(),
                            ));
                        }
                        None
                    })
                };
                if let Some((turn_id, runtime_id, model_id)) = active {
                    let workspace_trusted = if let Some(manager) = state.permission_manager() {
                        manager
                            .native_sandbox_policy(&identity.session_id, &identity.workspace_root)
                            .await
                            .workspace_trusted
                    } else {
                        false
                    };
                    return Ok(Some(McpTurnContext {
                        session: identity,
                        turn_id,
                        runtime_id,
                        model_id,
                        workspace_trusted,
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
