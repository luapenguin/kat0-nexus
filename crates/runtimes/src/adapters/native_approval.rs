// SPDX-License-Identifier: AGPL-3.0-only

//! Admission proofs held until the native approval response is built.
//!
//! Runtime adapters answer a native approval with "accept" only by handing a
//! [`NativeApproval`] to the response builder, which consumes it. Without a
//! [`PermissionGate`](kat0_nexus_core::permissions::PermissionGate) every
//! approval fails closed.

use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, Command, ExecutionPermit, FsWrite, GateRequest, McpCall,
    OperationFingerprint, OperationKind, PermissionDecision,
};
use kat0_nexus_core::runtime::RuntimeHostMediator;
use kat0_nexus_core::session::{RuntimeId, SessionId};

/// Proof that the host authority admitted one natively requested operation.
///
/// Writes, commands and MCP calls carry a typed [`ExecutionPermit`] bound to
/// the request's fingerprint. Reads and network access have no permit class
/// and only record an `Allow` decision from the gate.
#[derive(Debug)]
pub(super) enum NativeApproval {
    Write(ExecutionPermit<FsWrite>),
    Command(ExecutionPermit<Command>),
    Mcp(ExecutionPermit<McpCall>),
    Untyped,
}

impl NativeApproval {
    /// Admits `request` through the mediator's permission gate.
    ///
    /// Returns `None` without a gate, on gate errors or denials, and when the
    /// permit's fingerprint does not match the request. A write may resolve to
    /// an authorized additional root, so only its root is not compared.
    pub(super) async fn authorize(
        mediator: &dyn RuntimeHostMediator,
        request: GateRequest<'_>,
    ) -> Option<Self> {
        let gate = mediator.permission_gate()?;
        let approval = match request.operation {
            OperationKind::FilesystemWrite { .. } => {
                Self::Write(gate.authorize_fs_write(request.clone()).await.ok()??)
            }
            OperationKind::TerminalCommand { .. } => {
                Self::Command(gate.authorize_command(request.clone()).await.ok()??)
            }
            OperationKind::McpTool { .. } => {
                Self::Mcp(gate.authorize_mcp_call(request.clone()).await.ok()??)
            }
            OperationKind::FilesystemRead { .. } | OperationKind::NetworkAccess { .. } => {
                if gate.authorize_decision(request.clone()).await.ok()? != PermissionDecision::Allow
                {
                    return None;
                }
                Self::Untyped
            }
        };
        // Defense in depth: the gate intersects the runtime decision and so
        // never admits a runtime denial; the gate still audits that denial.
        if request.runtime_decision == PermissionDecision::Deny {
            return None;
        }
        if let Some(fingerprint) = approval.fingerprint()
            && (fingerprint.session_id() != request.session_id
                || fingerprint.runtime_id() != request.runtime_id
                || fingerprint.operation() != request.operation
                || (!matches!(approval, Self::Write(_))
                    && fingerprint.effective_root() != request.workspace_root))
        {
            return None;
        }
        Some(approval)
    }

    /// Admits every operation of one native approval, in order.
    ///
    /// Returns `None` for an empty list or as soon as one operation fails.
    /// The gate decides and admits in a single step, so permits admitted
    /// before a later denial are dropped unused and stay in the audit trail
    /// as admissions that never executed.
    pub(super) async fn authorize_all(
        mediator: &dyn RuntimeHostMediator,
        operations: &[OperationKind],
        session_id: &SessionId,
        workspace_root: &CanonicalWorkspaceRoot,
        runtime_id: &RuntimeId,
        tool_call_id: Option<&str>,
    ) -> Option<Vec<Self>> {
        let mut approvals = Vec::new();
        for operation in operations {
            let approval = Self::authorize(
                mediator,
                GateRequest {
                    session_id,
                    workspace_root,
                    runtime_id,
                    operation,
                    runtime_decision: PermissionDecision::Allow,
                    tool_call_id,
                },
            )
            .await?;
            approvals.push(approval);
        }
        (!approvals.is_empty()).then_some(approvals)
    }

    fn fingerprint(&self) -> Option<&OperationFingerprint> {
        match self {
            Self::Write(permit) => Some(permit.fingerprint()),
            Self::Command(permit) => Some(permit.fingerprint()),
            Self::Mcp(permit) => Some(permit.fingerprint()),
            Self::Untyped => None,
        }
    }
}

#[cfg(test)]
mod tests;
