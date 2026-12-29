// SPDX-License-Identifier: AGPL-3.0-only

//! Linear, non-cloneable typed execution permits issued exclusively by
//! [`PolicyCore`](super::PolicyCore) upon consuming an admitted ticket.

use std::marker::PhantomData;

use crate::permissions::{CanonicalWorkspaceRoot, OperationKind};
use crate::session::{RuntimeId, SessionId};

mod private {
    /// Prevents external crates from implementing [`super::PermitClass`].
    pub(crate) trait Sealed {}
}

/// Sealed marker trait identifying the execution class of an [`ExecutionPermit`].
#[expect(
    private_bounds,
    reason = "crate-private supertrait seals PermitClass without exporting Sealed"
)]
pub trait PermitClass: private::Sealed {}

/// Marker class for mediated filesystem writes.
#[derive(Debug)]
pub struct FsWrite;

impl private::Sealed for FsWrite {}
impl PermitClass for FsWrite {}

/// Marker class for mediated terminal commands.
#[derive(Debug)]
pub struct Command;

impl private::Sealed for Command {}
impl PermitClass for Command {}

/// Marker class for mediated local MCP tool calls.
#[derive(Debug)]
pub struct McpCall;

impl private::Sealed for McpCall {}
impl PermitClass for McpCall {}

/// Canonical identity of a mediated operation bound to a ticket and its
/// [`ExecutionPermit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationFingerprint {
    session_id: SessionId,
    runtime_id: RuntimeId,
    effective_root: CanonicalWorkspaceRoot,
    operation: OperationKind,
}

impl OperationFingerprint {
    /// Creates a canonical operation fingerprint from already validated domain
    /// identifiers and operation parameters.
    #[must_use]
    pub fn new(
        session_id: SessionId,
        runtime_id: RuntimeId,
        effective_root: CanonicalWorkspaceRoot,
        operation: OperationKind,
    ) -> Self {
        Self {
            session_id,
            runtime_id,
            effective_root,
            operation,
        }
    }

    /// Logical session owning the operation.
    #[must_use]
    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Runtime adapter requesting the operation.
    #[must_use]
    pub fn runtime_id(&self) -> &RuntimeId {
        &self.runtime_id
    }

    /// Canonical workspace root against which the operation was authorized.
    #[must_use]
    pub fn effective_root(&self) -> &CanonicalWorkspaceRoot {
        &self.effective_root
    }

    /// Canonical mediated operation payload.
    #[must_use]
    pub fn operation(&self) -> &OperationKind {
        &self.operation
    }
}

/// Linear, non-cloneable proof that [`PolicyCore`](super::PolicyCore) admitted
/// and consumed a ticket for an operation of class `K`.
///
/// `ExecutionPermit<K>` intentionally does **not** implement `Clone` or `Copy`,
/// has private fields, and can only be constructed inside `kat0-nexus-core` by
/// [`PolicyCore`](super::PolicyCore).
///
/// # Compile-time guarantees
///
/// Permits cannot be cloned:
///
/// ```compile_fail
/// use kat0_nexus_core::permissions::{ExecutionPermit, FsWrite};
///
/// fn cannot_clone(permit: ExecutionPermit<FsWrite>) {
///     let _dup = permit.clone();
/// }
/// ```
///
/// Permits cannot be copied implicitly:
///
/// ```compile_fail
/// use kat0_nexus_core::permissions::{ExecutionPermit, FsWrite};
///
/// fn require_copy<T: Copy>(_: T) {}
///
/// fn cannot_copy(permit: ExecutionPermit<FsWrite>) {
///     require_copy(permit);
/// }
/// ```
///
/// Permits cannot be constructed outside `kat0-nexus-core`:
///
/// ```compile_fail
/// use std::marker::PhantomData;
/// use kat0_nexus_core::permissions::{
///     CanonicalWorkspaceRoot, ExecutionPermit, FsWrite, OperationFingerprint, OperationKind,
/// };
/// use kat0_nexus_core::session::{RuntimeId, SessionId};
///
/// fn cannot_forge() -> Result<(), Box<dyn std::error::Error>> {
///     let fp = OperationFingerprint::new(
///         SessionId::new("s")?,
///         RuntimeId::new("codex")?,
///         CanonicalWorkspaceRoot::new("/workspace")?,
///         OperationKind::FilesystemWrite { path: "a.txt".into() },
///     );
///     let _permit = ExecutionPermit::<FsWrite> {
///         ticket_id: "forged".into(),
///         fingerprint: fp,
///         _class: PhantomData,
///     };
///     Ok(())
/// }
/// ```
///
/// Permits cannot be reused after being moved/consumed:
///
/// ```compile_fail
/// use kat0_nexus_core::permissions::{ExecutionPermit, Command};
///
/// fn execute_once(_permit: ExecutionPermit<Command>) {}
///
/// fn cannot_reuse(permit: ExecutionPermit<Command>) {
///     execute_once(permit);
///     execute_once(permit);
/// }
/// ```
///
/// Permits cannot cross execution classes (for example, passing an `FsWrite`
/// permit to a sink requiring `McpCall`):
///
/// ```compile_fail
/// use kat0_nexus_core::permissions::{ExecutionPermit, FsWrite, McpCall};
///
/// fn invoke_upstream(_permit: ExecutionPermit<McpCall>) {}
///
/// fn cannot_cross_class(permit: ExecutionPermit<FsWrite>) {
///     invoke_upstream(permit);
/// }
/// ```
///
/// Execution classes are sealed: crates outside `kat0-nexus-core` cannot add
/// their own:
///
/// ```compile_fail
/// use kat0_nexus_core::permissions::PermitClass;
///
/// struct Forged;
///
/// impl PermitClass for Forged {}
/// ```
#[derive(Debug)]
pub struct ExecutionPermit<K: PermitClass> {
    ticket_id: String,
    fingerprint: OperationFingerprint,
    _class: PhantomData<K>,
}

impl<K: PermitClass> ExecutionPermit<K> {
    pub(super) fn issue(ticket_id: String, fingerprint: OperationFingerprint) -> Self {
        Self {
            ticket_id,
            fingerprint,
            _class: PhantomData,
        }
    }

    /// Correlatable ticket identifier recorded in `permission_audit`.
    #[must_use]
    pub fn ticket_id(&self) -> &str {
        &self.ticket_id
    }

    /// Canonical operation fingerprint bound to this permit.
    #[must_use]
    pub fn fingerprint(&self) -> &OperationFingerprint {
        &self.fingerprint
    }

    /// Consumes the permit by value, returning its bound operation fingerprint.
    #[must_use]
    pub fn consume(self) -> OperationFingerprint {
        self.fingerprint
    }
}
