// SPDX-License-Identifier: AGPL-3.0-only

//! Pure permission ticket state machine (`PolicyCore`, Diagram 02, ADR-0015).
//!
//! Operates strictly without I/O or async runtime coupling: callers inject
//! monotonic elapsed [`Duration`] values, revocation snapshots, and admission
//! outcomes as explicit inputs.

use std::collections::VecDeque;
use std::time::Duration;

use thiserror::Error;

use crate::permissions::{
    CanonicalWorkspaceRoot, Command, ExecutionPermit, FsWrite, McpCall, OperationFingerprint,
    OperationKind, PermissionDecision,
};
use crate::session::SessionId;
use crate::timeouts::MAX_INTERACTIVE_APPROVAL_WAIT;

/// Maximum concurrent pending interactive permission dialogs per logical session
/// (non-configurable, Rule 5, ADR-0015).
pub const MAX_PENDING_PERMISSIONS_PER_SESSION: usize = 64;

/// Bounded number of recent revocations retained in memory for epoch checks.
/// A ticket that predates the entire ring fails closed (O-25, ADR-0015).
const MAX_REVOCATION_HISTORY: usize = 64;

/// Target recorded in [`RevocationHistory`].
#[derive(Debug, Clone, PartialEq, Eq)]
enum RevocationTarget {
    /// Every grant and ticket belonging to a logical session was revoked.
    Session(SessionId),
    /// Every grant and ticket targeting a canonical workspace root was revoked.
    Workspace(CanonicalWorkspaceRoot),
}

/// Pure bounded ring of the 64 most recent session and workspace revocations,
/// shared by `PolicyCore` tickets and the ACP session grant store.
#[derive(Debug, Clone, Default)]
pub struct RevocationHistory {
    generation: u64,
    revocations: VecDeque<RevocationTarget>,
}

impl RevocationHistory {
    /// Creates an empty revocation history at generation `0`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the current monotonic revocation generation.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Records a session revocation and advances the generation.
    pub fn record_session(&mut self, session: SessionId) {
        self.record(RevocationTarget::Session(session));
    }

    /// Records a workspace root revocation and advances the generation.
    pub fn record_workspace(&mut self, root: CanonicalWorkspaceRoot) {
        self.record(RevocationTarget::Workspace(root));
    }

    /// Returns `true` if neither `session` nor `root` was revoked since
    /// `since_generation`. Fails closed (`false`) if more revocations occurred
    /// since `since_generation` than the ring retains (64), even if all of them
    /// are unrelated.
    #[must_use]
    pub fn is_current(
        &self,
        session: &SessionId,
        root: &CanonicalWorkspaceRoot,
        since_generation: u64,
    ) -> bool {
        let Ok(since) = usize::try_from(self.generation.wrapping_sub(since_generation)) else {
            return false;
        };
        since <= self.revocations.len()
            && !self
                .revocations
                .iter()
                .rev()
                .take(since)
                .any(|target| match target {
                    RevocationTarget::Session(revoked) => revoked == session,
                    RevocationTarget::Workspace(revoked) => revoked == root,
                })
    }

    fn record(&mut self, target: RevocationTarget) {
        self.generation = self.generation.wrapping_add(1);
        if self.revocations.len() == MAX_REVOCATION_HISTORY {
            self.revocations.pop_front();
        }
        self.revocations.push_back(target);
    }
}

/// Scope chosen by the user when approving a pending permission dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalScope {
    /// Applies only to this single operation.
    Once,
    /// Installs an in-memory grant for the active logical session.
    Session,
    /// Persists a workspace-scoped grant in SQLite.
    Persistent,
}

/// Lifecycle state of a mediated operation ticket (Diagram 02).
///
/// Post-execution results (`Executed`, `Failed`, `Interrupted`) are recorded as
/// audit and turn events rather than retained ticket states (ADR-0015, O-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketState {
    /// Ticket opened with epochs, `global_revocation_seq`, fingerprint, and class.
    Open,
    /// Denied by policy or rejected by the user (terminal).
    Denied,
    /// Allowed by policy without displaying an interactive dialog.
    AllowedByPolicy,
    /// Waiting for interactive user approval (≤ 64 per session, 8 h cap).
    Pending,
    /// Approved by the user in an interactive dialog.
    Approved,
    /// Cancelled by session/turn cancellation or observed after commit (terminal).
    Cancelled,
    /// Exceeded [`MAX_INTERACTIVE_APPROVAL_WAIT`] while pending (terminal).
    Expired,
    /// Invalidated by an applicable epoch change, including remote revocation (terminal).
    Revoked,
    /// Undergoing final epoch, revocation, and mandatory-audit admission checks.
    Admission,
    /// Admitted and consumed to emit an [`ExecutionPermit`] or read receipt (terminal).
    Consumed,
    /// Rejected during admission due to a subsequent revocation or new `Deny` (terminal).
    Rejected,
    /// Mandatory audit persistence failed — fail-closed (terminal).
    AuditFailed,
}

impl TicketState {
    /// Returns `true` if no further transition is valid from this state.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        match self {
            Self::Open
            | Self::AllowedByPolicy
            | Self::Pending
            | Self::Approved
            | Self::Admission => false,
            Self::Denied
            | Self::Cancelled
            | Self::Expired
            | Self::Revoked
            | Self::Consumed
            | Self::Rejected
            | Self::AuditFailed => true,
        }
    }
}

/// Explicit admission evidence supplied to [`PolicyCore`] when leaving
/// [`TicketState::Admission`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionOutcome {
    /// Whether in-memory epochs (revocation ring and active attempt) remain current.
    pub epochs_current: bool,
    /// Whether conditional SQLite admission (or revocation cache) found a
    /// subsequent applicable revocation or persisted `Deny`.
    pub stale_or_denied: bool,
    /// Whether mandatory audit persistence failed (fail-closed).
    pub mandatory_audit_failed: bool,
    /// Whether cancellation was observed during admission, typically after the
    /// transaction committed (diagram 03). A cancellation seen before the
    /// transaction started sets it too: both end the ticket as
    /// [`TicketState::Cancelled`] without executing.
    pub cancelled_after_commit: bool,
}

impl AdmissionOutcome {
    /// Convenience constructor for a clean admission with current epochs, no
    /// revocation/deny, successful audit, and no post-commit cancellation.
    #[must_use]
    pub const fn admitted() -> Self {
        Self {
            epochs_current: true,
            stale_or_denied: false,
            mandatory_audit_failed: false,
            cancelled_after_commit: false,
        }
    }
}

/// Pure domain error returned when a [`PolicyCore`] transition is rejected.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TransitionError {
    /// The attempted transition is not valid from `from`.
    #[error("invalid ticket transition from {from:?} on {event}")]
    InvalidTransition {
        /// Current state of the ticket.
        from: TicketState,
        /// Transition event that was attempted.
        event: &'static str,
    },
    /// The session already has [`MAX_PENDING_PERMISSIONS_PER_SESSION`] pending tickets.
    #[error("pending permission capacity ({limit}) exceeded for session")]
    PendingCapacityExceeded {
        /// Upper bound on pending tickets per session.
        limit: usize,
    },
    /// The elapsed wait has not yet reached [`MAX_INTERACTIVE_APPROVAL_WAIT`].
    #[error("ticket cannot expire before the interactive approval wait cap")]
    NotExpiredYet,
    /// The ticket's operation does not match the requested [`ExecutionPermit`] class `K`.
    #[error("ticket operation does not match requested permit class")]
    PermitClassMismatch,
    /// Admission completed in a non-admitted terminal state instead of [`TicketState::Consumed`].
    #[error("ticket was not admitted (terminal state: {terminal:?})")]
    NotAdmitted {
        /// Terminal state reached during admission.
        terminal: TicketState,
    },
}

/// Pure permission ticket state machine implementing Diagram 02.
///
/// # Authority
///
/// `PolicyCore` is the only issuer of [`ExecutionPermit`]s, but it does not
/// verify *who* drives it: its transitions are public so that the ACP
/// `PermissionAuthority` can own tickets. Only that authority may call
/// [`PolicyCore::open`] and the admission methods; runtimes, MCP, and the
/// bridge receive permits exclusively through [`PermissionGate`]
/// (ADR-0015). Each structural PR verifies this with `who_calls`.
///
/// [`PermissionGate`]: crate::permissions::PermissionGate
#[derive(Debug)]
pub struct PolicyCore {
    id: String,
    fingerprint: OperationFingerprint,
    generation: u64,
    global_revocation_seq: u64,
    opened_at: Duration,
    state: TicketState,
    approval_scope: Option<ApprovalScope>,
    prompted: bool,
}

impl PolicyCore {
    /// Opens a new ticket in [`TicketState::Open`] with its canonical
    /// fingerprint, in-memory revocation generation, SQLite
    /// `global_revocation_seq`, and monotonic open timestamp.
    #[must_use]
    pub fn open(
        id: String,
        fingerprint: OperationFingerprint,
        generation: u64,
        global_revocation_seq: u64,
        opened_at: Duration,
    ) -> Self {
        Self {
            id,
            fingerprint,
            generation,
            global_revocation_seq,
            opened_at,
            state: TicketState::Open,
            approval_scope: None,
            prompted: false,
        }
    }

    /// Correlatable ticket identifier.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Canonical operation fingerprint bound to this ticket.
    #[must_use]
    pub fn fingerprint(&self) -> &OperationFingerprint {
        &self.fingerprint
    }

    /// Current lifecycle state of the ticket.
    #[must_use]
    pub const fn state(&self) -> TicketState {
        self.state
    }

    /// In-memory revocation generation snapshotted when the ticket opened.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Cross-process `global_revocation_seq` snapshotted when the ticket opened.
    #[must_use]
    pub const fn global_revocation_seq(&self) -> u64 {
        self.global_revocation_seq
    }

    /// Monotonic timestamp offset at which the ticket opened.
    #[must_use]
    pub const fn opened_at(&self) -> Duration {
        self.opened_at
    }

    /// Approval scope selected by the user, if the ticket reached [`TicketState::Approved`].
    #[must_use]
    pub const fn approval_scope(&self) -> Option<ApprovalScope> {
        self.approval_scope
    }

    /// Returns `true` if this ticket ever entered [`TicketState::Pending`],
    /// excluding automatic native-session replay (Rule 15, O-50).
    #[must_use]
    pub const fn prompted(&self) -> bool {
        self.prompted
    }

    /// Checks whether this ticket's in-memory epochs (revocation ring and active
    /// attempt) are still current.
    #[must_use]
    pub fn is_epoch_current(&self, history: &RevocationHistory, attempt_cancelled: bool) -> bool {
        !attempt_cancelled
            && history.is_current(
                self.fingerprint.session_id(),
                self.fingerprint.effective_root(),
                self.generation,
            )
    }

    /// Applies the initial policy evaluation (`Deny`, `Allow`, or `Ask`) from
    /// [`TicketState::Open`].
    pub fn apply_policy(
        &mut self,
        decision: PermissionDecision,
        pending_in_session: usize,
    ) -> Result<TicketState, TransitionError> {
        match self.state {
            TicketState::Open => {
                let next = match decision {
                    PermissionDecision::Deny => TicketState::Denied,
                    PermissionDecision::Allow => TicketState::AllowedByPolicy,
                    PermissionDecision::Ask => {
                        if pending_in_session >= MAX_PENDING_PERMISSIONS_PER_SESSION {
                            return Err(TransitionError::PendingCapacityExceeded {
                                limit: MAX_PENDING_PERMISSIONS_PER_SESSION,
                            });
                        }
                        self.prompted = true;
                        TicketState::Pending
                    }
                };
                self.state = next;
                Ok(next)
            }
            from @ (TicketState::Denied
            | TicketState::AllowedByPolicy
            | TicketState::Pending
            | TicketState::Approved
            | TicketState::Cancelled
            | TicketState::Expired
            | TicketState::Revoked
            | TicketState::Admission
            | TicketState::Consumed
            | TicketState::Rejected
            | TicketState::AuditFailed) => Err(TransitionError::InvalidTransition {
                from,
                event: "apply_policy",
            }),
        }
    }

    /// Records user approval from [`TicketState::Pending`].
    pub fn approve(&mut self, scope: ApprovalScope) -> Result<TicketState, TransitionError> {
        match self.state {
            TicketState::Pending => {
                self.approval_scope = Some(scope);
                self.state = TicketState::Approved;
                Ok(TicketState::Approved)
            }
            from @ (TicketState::Open
            | TicketState::Denied
            | TicketState::AllowedByPolicy
            | TicketState::Approved
            | TicketState::Cancelled
            | TicketState::Expired
            | TicketState::Revoked
            | TicketState::Admission
            | TicketState::Consumed
            | TicketState::Rejected
            | TicketState::AuditFailed) => Err(TransitionError::InvalidTransition {
                from,
                event: "approve",
            }),
        }
    }

    /// Records user rejection from [`TicketState::Pending`].
    pub fn deny_by_user(&mut self) -> Result<TicketState, TransitionError> {
        match self.state {
            TicketState::Pending => {
                self.state = TicketState::Denied;
                Ok(TicketState::Denied)
            }
            from @ (TicketState::Open
            | TicketState::Denied
            | TicketState::AllowedByPolicy
            | TicketState::Approved
            | TicketState::Cancelled
            | TicketState::Expired
            | TicketState::Revoked
            | TicketState::Admission
            | TicketState::Consumed
            | TicketState::Rejected
            | TicketState::AuditFailed) => Err(TransitionError::InvalidTransition {
                from,
                event: "deny_by_user",
            }),
        }
    }

    /// Cancels a ticket while it is waiting in [`TicketState::Pending`].
    pub fn cancel_pending(&mut self) -> Result<TicketState, TransitionError> {
        match self.state {
            TicketState::Pending => {
                self.state = TicketState::Cancelled;
                Ok(TicketState::Cancelled)
            }
            from @ (TicketState::Open
            | TicketState::Denied
            | TicketState::AllowedByPolicy
            | TicketState::Approved
            | TicketState::Cancelled
            | TicketState::Expired
            | TicketState::Revoked
            | TicketState::Admission
            | TicketState::Consumed
            | TicketState::Rejected
            | TicketState::AuditFailed) => Err(TransitionError::InvalidTransition {
                from,
                event: "cancel_pending",
            }),
        }
    }

    /// Expires a [`TicketState::Pending`] ticket once `now` reaches or exceeds
    /// `opened_at + MAX_INTERACTIVE_APPROVAL_WAIT` (8 h).
    pub fn expire(&mut self, now: Duration) -> Result<TicketState, TransitionError> {
        match self.state {
            TicketState::Pending => {
                if now.saturating_sub(self.opened_at) < MAX_INTERACTIVE_APPROVAL_WAIT {
                    return Err(TransitionError::NotExpiredYet);
                }
                self.state = TicketState::Expired;
                Ok(TicketState::Expired)
            }
            from @ (TicketState::Open
            | TicketState::Denied
            | TicketState::AllowedByPolicy
            | TicketState::Approved
            | TicketState::Cancelled
            | TicketState::Expired
            | TicketState::Revoked
            | TicketState::Admission
            | TicketState::Consumed
            | TicketState::Rejected
            | TicketState::AuditFailed) => Err(TransitionError::InvalidTransition {
                from,
                event: "expire",
            }),
        }
    }

    /// Evaluates whether a [`TicketState::Pending`] ticket has been revoked by
    /// an applicable local/ring epoch change or a remote revocation.
    ///
    /// Transitions to [`TicketState::Revoked`] when invalidated, or remains in
    /// [`TicketState::Pending`] when unrelated revocations did not overflow the
    /// bounded ring.
    pub fn check_pending_revocation(
        &mut self,
        history: &RevocationHistory,
        remote_revoked: bool,
    ) -> Result<TicketState, TransitionError> {
        match self.state {
            TicketState::Pending => {
                if remote_revoked || !self.is_epoch_current(history, false) {
                    self.state = TicketState::Revoked;
                }
                Ok(self.state)
            }
            from @ (TicketState::Open
            | TicketState::Denied
            | TicketState::AllowedByPolicy
            | TicketState::Approved
            | TicketState::Cancelled
            | TicketState::Expired
            | TicketState::Revoked
            | TicketState::Admission
            | TicketState::Consumed
            | TicketState::Rejected
            | TicketState::AuditFailed) => Err(TransitionError::InvalidTransition {
                from,
                event: "check_pending_revocation",
            }),
        }
    }

    /// Transitions a policy-allowed or user-approved ticket into
    /// [`TicketState::Admission`].
    pub fn begin_admission(&mut self) -> Result<TicketState, TransitionError> {
        match self.state {
            TicketState::AllowedByPolicy | TicketState::Approved => {
                self.state = TicketState::Admission;
                Ok(TicketState::Admission)
            }
            from @ (TicketState::Open
            | TicketState::Denied
            | TicketState::Pending
            | TicketState::Cancelled
            | TicketState::Expired
            | TicketState::Revoked
            | TicketState::Admission
            | TicketState::Consumed
            | TicketState::Rejected
            | TicketState::AuditFailed) => Err(TransitionError::InvalidTransition {
                from,
                event: "begin_admission",
            }),
        }
    }

    /// Completes [`TicketState::Admission`] according to Diagram 02 / Diagram 03
    /// precedence: mandatory audit failure (`AuditFailed`), stale/revoked/deny
    /// (`Rejected`, prevailing over concurrent cancel), post-commit cancellation
    /// (`Cancelled`), or admission (`Consumed`).
    pub fn finish_admission(
        &mut self,
        outcome: AdmissionOutcome,
    ) -> Result<TicketState, TransitionError> {
        match self.state {
            TicketState::Admission => {
                let next = if outcome.mandatory_audit_failed {
                    TicketState::AuditFailed
                } else if !outcome.epochs_current || outcome.stale_or_denied {
                    TicketState::Rejected
                } else if outcome.cancelled_after_commit {
                    TicketState::Cancelled
                } else {
                    TicketState::Consumed
                };
                self.state = next;
                Ok(next)
            }
            from @ (TicketState::Open
            | TicketState::Denied
            | TicketState::AllowedByPolicy
            | TicketState::Pending
            | TicketState::Approved
            | TicketState::Cancelled
            | TicketState::Expired
            | TicketState::Revoked
            | TicketState::Consumed
            | TicketState::Rejected
            | TicketState::AuditFailed) => Err(TransitionError::InvalidTransition {
                from,
                event: "finish_admission",
            }),
        }
    }

    /// Finishes admission and consumes the ticket to emit an
    /// [`ExecutionPermit<FsWrite>`].
    pub fn admit_fs_write(
        mut self,
        outcome: AdmissionOutcome,
    ) -> Result<ExecutionPermit<FsWrite>, TransitionError> {
        if !matches!(
            self.fingerprint.operation(),
            OperationKind::FilesystemWrite { .. }
        ) {
            return Err(TransitionError::PermitClassMismatch);
        }
        let terminal = self.finish_admission(outcome)?;
        if terminal != TicketState::Consumed {
            return Err(TransitionError::NotAdmitted { terminal });
        }
        Ok(ExecutionPermit::issue(self.id, self.fingerprint))
    }

    /// Finishes admission and consumes the ticket to emit an
    /// [`ExecutionPermit<Command>`].
    pub fn admit_command(
        mut self,
        outcome: AdmissionOutcome,
    ) -> Result<ExecutionPermit<Command>, TransitionError> {
        if !matches!(
            self.fingerprint.operation(),
            OperationKind::TerminalCommand { .. }
        ) {
            return Err(TransitionError::PermitClassMismatch);
        }
        let terminal = self.finish_admission(outcome)?;
        if terminal != TicketState::Consumed {
            return Err(TransitionError::NotAdmitted { terminal });
        }
        Ok(ExecutionPermit::issue(self.id, self.fingerprint))
    }

    /// Finishes admission and consumes the ticket to emit an
    /// [`ExecutionPermit<McpCall>`].
    pub fn admit_mcp_call(
        mut self,
        outcome: AdmissionOutcome,
    ) -> Result<ExecutionPermit<McpCall>, TransitionError> {
        if !matches!(self.fingerprint.operation(), OperationKind::McpTool { .. }) {
            return Err(TransitionError::PermitClassMismatch);
        }
        let terminal = self.finish_admission(outcome)?;
        if terminal != TicketState::Consumed {
            return Err(TransitionError::NotAdmitted { terminal });
        }
        Ok(ExecutionPermit::issue(self.id, self.fingerprint))
    }

    /// Finishes admission and consumes an untyped ticket (`FilesystemRead` or
    /// `NetworkAccess`), which has an auditable ticket without a typed
    /// [`ExecutionPermit`] class (ADR-0015): reads carry no side effect, and
    /// network access is only ever performed by the runtime after native
    /// approval, never by `kat0-nexus` itself.
    pub fn admit_untyped(
        mut self,
        outcome: AdmissionOutcome,
    ) -> Result<OperationFingerprint, TransitionError> {
        if !matches!(
            self.fingerprint.operation(),
            OperationKind::FilesystemRead { .. } | OperationKind::NetworkAccess { .. }
        ) {
            return Err(TransitionError::PermitClassMismatch);
        }
        let terminal = self.finish_admission(outcome)?;
        if terminal != TicketState::Consumed {
            return Err(TransitionError::NotAdmitted { terminal });
        }
        Ok(self.fingerprint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::CoreError;
    use crate::session::RuntimeId;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn sample_fingerprint(op: OperationKind) -> Result<OperationFingerprint, CoreError> {
        Ok(OperationFingerprint::new(
            SessionId::new("sess-1")?,
            RuntimeId::new("codex")?,
            CanonicalWorkspaceRoot::new("/workspace/app")?,
            op,
        ))
    }

    fn write_op() -> OperationKind {
        OperationKind::FilesystemWrite {
            path: "src/lib.rs".into(),
        }
    }

    fn cmd_op() -> OperationKind {
        OperationKind::TerminalCommand {
            command: "cargo".into(),
            args: vec!["check".into()],
        }
    }

    fn mcp_op() -> OperationKind {
        OperationKind::McpTool {
            server_name: "local".into(),
            tool_name: "query".into(),
            sensitive: true,
            external_resource: false,
        }
    }

    fn read_op() -> OperationKind {
        OperationKind::FilesystemRead {
            path: "README.md".into(),
        }
    }

    /// Every state of Diagram 02, in declaration order.
    const STATES: [TicketState; 12] = [
        TicketState::Open,
        TicketState::Denied,
        TicketState::AllowedByPolicy,
        TicketState::Pending,
        TicketState::Approved,
        TicketState::Cancelled,
        TicketState::Expired,
        TicketState::Revoked,
        TicketState::Admission,
        TicketState::Consumed,
        TicketState::Rejected,
        TicketState::AuditFailed,
    ];

    /// Every event `PolicyCore` accepts, with the inputs that drive each
    /// Diagram 02 edge.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Event {
        PolicyDeny,
        PolicyAllow,
        PolicyAsk,
        Approve,
        DenyByUser,
        CancelPending,
        Expire,
        RevokeLocal,
        RevokeRemote,
        BeginAdmission,
        AdmitCurrent,
        AdmitStale,
        AdmitCancelledAfterCommit,
        AdmitAuditFailed,
    }

    const EVENTS: [Event; 14] = [
        Event::PolicyDeny,
        Event::PolicyAllow,
        Event::PolicyAsk,
        Event::Approve,
        Event::DenyByUser,
        Event::CancelPending,
        Event::Expire,
        Event::RevokeLocal,
        Event::RevokeRemote,
        Event::BeginAdmission,
        Event::AdmitCurrent,
        Event::AdmitStale,
        Event::AdmitCancelledAfterCommit,
        Event::AdmitAuditFailed,
    ];

    impl Event {
        /// Name reported by [`TransitionError::InvalidTransition`].
        const fn name(self) -> &'static str {
            match self {
                Self::PolicyDeny | Self::PolicyAllow | Self::PolicyAsk => "apply_policy",
                Self::Approve => "approve",
                Self::DenyByUser => "deny_by_user",
                Self::CancelPending => "cancel_pending",
                Self::Expire => "expire",
                Self::RevokeLocal | Self::RevokeRemote => "check_pending_revocation",
                Self::BeginAdmission => "begin_admission",
                Self::AdmitCurrent
                | Self::AdmitStale
                | Self::AdmitCancelledAfterCommit
                | Self::AdmitAuditFailed => "finish_admission",
            }
        }

        /// Applies the event. `revoked` holds a revocation of the ticket's own
        /// session recorded after it opened; `clean` holds none.
        fn apply(
            self,
            ticket: &mut PolicyCore,
            revoked: &RevocationHistory,
            clean: &RevocationHistory,
        ) -> Result<TicketState, TransitionError> {
            let admitted = AdmissionOutcome::admitted();
            match self {
                Self::PolicyDeny => ticket.apply_policy(PermissionDecision::Deny, 0),
                Self::PolicyAllow => ticket.apply_policy(PermissionDecision::Allow, 0),
                Self::PolicyAsk => ticket.apply_policy(PermissionDecision::Ask, 0),
                Self::Approve => ticket.approve(ApprovalScope::Once),
                Self::DenyByUser => ticket.deny_by_user(),
                Self::CancelPending => ticket.cancel_pending(),
                Self::Expire => ticket.expire(MAX_INTERACTIVE_APPROVAL_WAIT),
                Self::RevokeLocal => ticket.check_pending_revocation(revoked, false),
                Self::RevokeRemote => ticket.check_pending_revocation(clean, true),
                Self::BeginAdmission => ticket.begin_admission(),
                Self::AdmitCurrent => ticket.finish_admission(admitted),
                Self::AdmitStale => ticket.finish_admission(AdmissionOutcome {
                    stale_or_denied: true,
                    ..admitted
                }),
                Self::AdmitCancelledAfterCommit => ticket.finish_admission(AdmissionOutcome {
                    cancelled_after_commit: true,
                    ..admitted
                }),
                Self::AdmitAuditFailed => ticket.finish_admission(AdmissionOutcome {
                    mandatory_audit_failed: true,
                    ..admitted
                }),
            }
        }
    }

    /// Histories used by [`Event::apply`]: one with a same-session revocation
    /// recorded after generation `0`, and one without revocations.
    fn histories() -> Result<(RevocationHistory, RevocationHistory), CoreError> {
        let mut revoked = RevocationHistory::new();
        revoked.record_session(SessionId::new("sess-1")?);
        Ok((revoked, RevocationHistory::new()))
    }

    /// Opens a write ticket at generation `0` and drives it into `state` through
    /// valid transitions only.
    fn ticket_in(state: TicketState) -> Result<PolicyCore, Box<dyn std::error::Error>> {
        let (revoked, clean) = histories()?;
        let path: &[Event] = match state {
            TicketState::Open => &[],
            TicketState::Denied => &[Event::PolicyDeny],
            TicketState::AllowedByPolicy => &[Event::PolicyAllow],
            TicketState::Pending => &[Event::PolicyAsk],
            TicketState::Approved => &[Event::PolicyAsk, Event::Approve],
            TicketState::Cancelled => &[Event::PolicyAsk, Event::CancelPending],
            TicketState::Expired => &[Event::PolicyAsk, Event::Expire],
            TicketState::Revoked => &[Event::PolicyAsk, Event::RevokeRemote],
            TicketState::Admission => &[Event::PolicyAllow, Event::BeginAdmission],
            TicketState::Consumed => &[
                Event::PolicyAllow,
                Event::BeginAdmission,
                Event::AdmitCurrent,
            ],
            TicketState::Rejected => {
                &[Event::PolicyAllow, Event::BeginAdmission, Event::AdmitStale]
            }
            TicketState::AuditFailed => &[
                Event::PolicyAllow,
                Event::BeginAdmission,
                Event::AdmitAuditFailed,
            ],
        };
        let mut ticket = PolicyCore::open(
            "t-matrix".into(),
            sample_fingerprint(write_op())?,
            0,
            0,
            Duration::ZERO,
        );
        for event in path {
            event.apply(&mut ticket, &revoked, &clean)?;
        }
        assert_eq!(ticket.state(), state);
        Ok(ticket)
    }

    /// Applies `event` to a ticket in `from` and checks that it lands in `to`.
    fn assert_transition(from: TicketState, event: Event, to: TicketState) -> TestResult {
        let (revoked, clean) = histories()?;
        let mut ticket = ticket_in(from)?;
        assert_eq!(event.apply(&mut ticket, &revoked, &clean)?, to);
        assert_eq!(ticket.state(), to);
        Ok(())
    }

    /// Declares the Diagram 02 transition table once: it becomes both the
    /// `DIAGRAM_TRANSITIONS` constant used by the exhaustive matrix and one
    /// deterministic `#[test]` per valid transition.
    macro_rules! diagram_transitions {
        ($($name:ident: $from:ident + $event:ident => $to:ident;)+) => {
            const DIAGRAM_TRANSITIONS: &[(TicketState, Event, TicketState)] = &[
                $((TicketState::$from, Event::$event, TicketState::$to),)+
            ];
            $(
                #[test]
                fn $name() -> TestResult {
                    assert_transition(TicketState::$from, Event::$event, TicketState::$to)
                }
            )+
        };
    }

    diagram_transitions! {
        open_deny_to_denied: Open + PolicyDeny => Denied;
        open_allow_to_allowed_by_policy: Open + PolicyAllow => AllowedByPolicy;
        open_ask_to_pending: Open + PolicyAsk => Pending;
        pending_approve_to_approved: Pending + Approve => Approved;
        pending_user_deny_to_denied: Pending + DenyByUser => Denied;
        pending_cancel_to_cancelled: Pending + CancelPending => Cancelled;
        pending_wait_cap_to_expired: Pending + Expire => Expired;
        pending_local_epoch_change_to_revoked: Pending + RevokeLocal => Revoked;
        pending_remote_revocation_to_revoked: Pending + RevokeRemote => Revoked;
        allowed_by_policy_to_admission: AllowedByPolicy + BeginAdmission => Admission;
        approved_to_admission: Approved + BeginAdmission => Admission;
        admission_current_to_consumed: Admission + AdmitCurrent => Consumed;
        admission_stale_to_rejected: Admission + AdmitStale => Rejected;
        admission_cancel_after_commit_to_cancelled: Admission + AdmitCancelledAfterCommit => Cancelled;
        admission_audit_failure_to_audit_failed: Admission + AdmitAuditFailed => AuditFailed;
    }

    #[test]
    fn every_state_event_pair_outside_diagram_is_rejected_without_side_effects() -> TestResult {
        let (revoked, clean) = histories()?;
        let mut valid = 0_usize;
        for from in STATES {
            for event in EVENTS {
                let mut ticket = ticket_in(from)?;
                let prompted = ticket.prompted();
                let scope = ticket.approval_scope();
                let result = event.apply(&mut ticket, &revoked, &clean);
                let expected = DIAGRAM_TRANSITIONS
                    .iter()
                    .find(|(f, e, _)| *f == from && *e == event)
                    .map(|(_, _, to)| *to);
                if let Some(to) = expected {
                    valid += 1;
                    assert_eq!(result, Ok(to), "{from:?} + {event:?}");
                    continue;
                }
                assert_eq!(
                    result,
                    Err(TransitionError::InvalidTransition {
                        from,
                        event: event.name(),
                    }),
                    "{from:?} + {event:?} must be rejected"
                );
                assert_eq!(ticket.state(), from, "{from:?} + {event:?} changed state");
                assert_eq!(ticket.prompted(), prompted);
                assert_eq!(ticket.approval_scope(), scope);
            }
        }
        assert_eq!(valid, DIAGRAM_TRANSITIONS.len());
        Ok(())
    }

    #[test]
    fn permits_are_only_minted_from_admission() -> TestResult {
        for from in STATES {
            let result = ticket_in(from)?.admit_fs_write(AdmissionOutcome::admitted());
            match from {
                TicketState::Admission => {
                    assert!(result.is_ok());
                }
                TicketState::Open
                | TicketState::Denied
                | TicketState::AllowedByPolicy
                | TicketState::Pending
                | TicketState::Approved
                | TicketState::Cancelled
                | TicketState::Expired
                | TicketState::Revoked
                | TicketState::Consumed
                | TicketState::Rejected
                | TicketState::AuditFailed => {
                    assert_eq!(
                        result.err(),
                        Some(TransitionError::InvalidTransition {
                            from,
                            event: "finish_admission",
                        }),
                        "{from:?} must not mint a permit"
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn policy_decisions_mark_prompted_only_for_ask_and_cap_pending_at_64() -> TestResult {
        for (decision, prompted) in [
            (PermissionDecision::Deny, false),
            (PermissionDecision::Allow, false),
            (PermissionDecision::Ask, true),
        ] {
            let mut ticket = ticket_in(TicketState::Open)?;
            ticket.apply_policy(decision, 0)?;
            assert_eq!(ticket.prompted(), prompted, "{decision:?}");
        }

        // Ask at capacity (64) fails closed without entering Pending.
        let mut capped = ticket_in(TicketState::Open)?;
        assert_eq!(
            capped.apply_policy(PermissionDecision::Ask, MAX_PENDING_PERMISSIONS_PER_SESSION),
            Err(TransitionError::PendingCapacityExceeded {
                limit: MAX_PENDING_PERMISSIONS_PER_SESSION
            })
        );
        assert_eq!(capped.state(), TicketState::Open);
        assert!(!capped.prompted());

        // Ask below capacity (63) enters Pending and marks prompted (Rule 15).
        assert_eq!(
            capped.apply_policy(
                PermissionDecision::Ask,
                MAX_PENDING_PERMISSIONS_PER_SESSION - 1
            )?,
            TicketState::Pending
        );
        assert!(capped.prompted());
        Ok(())
    }

    #[test]
    fn approval_records_scope_and_expiry_waits_for_the_8h_cap() -> TestResult {
        for scope in [
            ApprovalScope::Once,
            ApprovalScope::Session,
            ApprovalScope::Persistent,
        ] {
            let mut ticket = ticket_in(TicketState::Pending)?;
            assert_eq!(ticket.approve(scope)?, TicketState::Approved);
            assert_eq!(ticket.approval_scope(), Some(scope));
        }

        let opened_at = Duration::from_secs(100);
        let mut ticket = PolicyCore::open(
            "t-exp".into(),
            sample_fingerprint(write_op())?,
            0,
            0,
            opened_at,
        );
        ticket.apply_policy(PermissionDecision::Ask, 0)?;
        let before_cap = opened_at
            .saturating_add(MAX_INTERACTIVE_APPROVAL_WAIT)
            .saturating_sub(Duration::from_nanos(1));
        assert_eq!(
            ticket.expire(before_cap),
            Err(TransitionError::NotExpiredYet)
        );
        assert_eq!(ticket.state(), TicketState::Pending);
        let at_cap = opened_at.saturating_add(MAX_INTERACTIVE_APPROVAL_WAIT);
        assert_eq!(ticket.expire(at_cap)?, TicketState::Expired);

        // A pending ticket with current epochs stays pending.
        let (_, clean) = histories()?;
        let mut ticket = ticket_in(TicketState::Pending)?;
        assert_eq!(
            ticket.check_pending_revocation(&clean, false)?,
            TicketState::Pending
        );
        Ok(())
    }

    #[test]
    fn revocation_ring_ignores_unrelated_up_to_64_and_fails_closed_at_65() -> TestResult {
        let mut history = RevocationHistory::new();
        let mut ticket = PolicyCore::open(
            "t-ring".into(),
            sample_fingerprint(write_op())?,
            history.generation(),
            0,
            Duration::ZERO,
        );
        ticket.apply_policy(PermissionDecision::Ask, 0)?;

        let unrelated = CanonicalWorkspaceRoot::new("/workspace/unrelated")?;
        for _ in 0..MAX_REVOCATION_HISTORY {
            history.record_workspace(unrelated.clone());
            assert!(ticket.is_epoch_current(&history, false));
            assert_eq!(
                ticket.check_pending_revocation(&history, false)?,
                TicketState::Pending
            );
        }

        // 65th unrelated revocation overflows the ring -> fail-closed
        history.record_workspace(unrelated);
        assert!(!ticket.is_epoch_current(&history, false));
        assert_eq!(
            ticket.check_pending_revocation(&history, false)?,
            TicketState::Revoked
        );

        // Same-root revocation immediately invalidates
        let mut root_ticket = PolicyCore::open(
            "t-root".into(),
            sample_fingerprint(write_op())?,
            history.generation(),
            0,
            Duration::ZERO,
        );
        root_ticket.apply_policy(PermissionDecision::Ask, 0)?;
        history.record_workspace(CanonicalWorkspaceRoot::new("/workspace/app")?);
        assert_eq!(
            root_ticket.check_pending_revocation(&history, false)?,
            TicketState::Revoked
        );

        // Same-session revocation immediately invalidates
        let mut sess_ticket = PolicyCore::open(
            "t-sess".into(),
            sample_fingerprint(write_op())?,
            history.generation(),
            0,
            Duration::ZERO,
        );
        sess_ticket.apply_policy(PermissionDecision::Ask, 0)?;
        history.record_session(SessionId::new("sess-1")?);
        assert_eq!(
            sess_ticket.check_pending_revocation(&history, false)?,
            TicketState::Revoked
        );
        Ok(())
    }

    #[test]
    fn admission_precedence_and_typed_permit_issuance() -> TestResult {
        // AllowedByPolicy -> Admission -> Consumed -> ExecutionPermit<FsWrite>
        let mut write_ticket = PolicyCore::open(
            "t-w".into(),
            sample_fingerprint(write_op())?,
            0,
            1,
            Duration::ZERO,
        );
        write_ticket.apply_policy(PermissionDecision::Allow, 0)?;
        assert_eq!(write_ticket.begin_admission()?, TicketState::Admission);
        let permit = write_ticket.admit_fs_write(AdmissionOutcome::admitted())?;
        assert_eq!(permit.ticket_id(), "t-w");
        assert_eq!(permit.consume().operation(), &write_op());

        // Approved -> Admission -> Consumed -> ExecutionPermit<Command>
        let mut cmd_ticket = PolicyCore::open(
            "t-c".into(),
            sample_fingerprint(cmd_op())?,
            0,
            2,
            Duration::ZERO,
        );
        cmd_ticket.apply_policy(PermissionDecision::Ask, 0)?;
        cmd_ticket.approve(ApprovalScope::Once)?;
        cmd_ticket.begin_admission()?;
        let permit = cmd_ticket.admit_command(AdmissionOutcome::admitted())?;
        assert_eq!(permit.ticket_id(), "t-c");
        assert_eq!(permit.consume().operation(), &cmd_op());

        // Approved -> Admission -> Consumed -> ExecutionPermit<McpCall>
        let mut mcp_ticket = PolicyCore::open(
            "t-m".into(),
            sample_fingerprint(mcp_op())?,
            0,
            3,
            Duration::ZERO,
        );
        mcp_ticket.apply_policy(PermissionDecision::Ask, 0)?;
        mcp_ticket.approve(ApprovalScope::Persistent)?;
        mcp_ticket.begin_admission()?;
        let permit = mcp_ticket.admit_mcp_call(AdmissionOutcome::admitted())?;
        assert_eq!(permit.ticket_id(), "t-m");
        assert_eq!(permit.consume().operation(), &mcp_op());

        // FilesystemRead -> admit_untyped
        let mut read_ticket = PolicyCore::open(
            "t-r".into(),
            sample_fingerprint(read_op())?,
            0,
            0,
            Duration::ZERO,
        );
        read_ticket.apply_policy(PermissionDecision::Allow, 0)?;
        read_ticket.begin_admission()?;
        let fp = read_ticket.admit_untyped(AdmissionOutcome::admitted())?;
        assert_eq!(fp.operation(), &read_op());

        // Admission -> AuditFailed (highest precedence, fail-closed)
        let mut t = PolicyCore::open(
            "t-af".into(),
            sample_fingerprint(write_op())?,
            0,
            0,
            Duration::ZERO,
        );
        t.apply_policy(PermissionDecision::Allow, 0)?;
        t.begin_admission()?;
        assert_eq!(
            t.finish_admission(AdmissionOutcome {
                epochs_current: false,
                stale_or_denied: true,
                mandatory_audit_failed: true,
                cancelled_after_commit: true,
            })?,
            TicketState::AuditFailed
        );

        // Admission -> Rejected prevails over concurrent Cancelled (Diagram 02/03)
        let mut t = PolicyCore::open(
            "t-rej".into(),
            sample_fingerprint(write_op())?,
            0,
            0,
            Duration::ZERO,
        );
        t.apply_policy(PermissionDecision::Allow, 0)?;
        t.begin_admission()?;
        assert_eq!(
            t.admit_fs_write(AdmissionOutcome {
                epochs_current: true,
                stale_or_denied: true,
                mandatory_audit_failed: false,
                cancelled_after_commit: true,
            })
            .err(),
            Some(TransitionError::NotAdmitted {
                terminal: TicketState::Rejected
            })
        );

        // Admission -> Cancelled (observed after commit)
        let mut t = PolicyCore::open(
            "t-cac".into(),
            sample_fingerprint(write_op())?,
            0,
            0,
            Duration::ZERO,
        );
        t.apply_policy(PermissionDecision::Allow, 0)?;
        t.begin_admission()?;
        assert_eq!(
            t.finish_admission(AdmissionOutcome {
                epochs_current: true,
                stale_or_denied: false,
                mandatory_audit_failed: false,
                cancelled_after_commit: true,
            })?,
            TicketState::Cancelled
        );

        // PermitClassMismatch when operation class does not match
        let mut wrong = PolicyCore::open(
            "t-mis".into(),
            sample_fingerprint(write_op())?,
            0,
            0,
            Duration::ZERO,
        );
        wrong.apply_policy(PermissionDecision::Allow, 0)?;
        wrong.begin_admission()?;
        assert_eq!(
            wrong.admit_mcp_call(AdmissionOutcome::admitted()).err(),
            Some(TransitionError::PermitClassMismatch)
        );
        Ok(())
    }
}
