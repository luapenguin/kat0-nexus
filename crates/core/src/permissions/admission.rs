// SPDX-License-Identifier: AGPL-3.0-only

//! Persistence contract for conditional permission admission.

use super::{ApprovalScope, CanonicalWorkspaceRoot, PermissionAuditRecord};

/// Operation whose persisted restrictions must be checked before admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionTarget {
    /// A workspace-scoped operation or trust approval.
    Workspace {
        /// Canonical file path if the operation targets a file.
        operation_path: Option<CanonicalWorkspaceRoot>,
    },
    /// An MCP tool invocation.
    Mcp {
        /// Qualified `server/upstream` key used for reads and persistent grants.
        qualified_tool: String,
        /// Previously used exposed name, checked for a persisted denial when distinct.
        legacy_tool: Option<String>,
    },
}

/// Evidence supplied by the permission authority for an approved operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionRequest {
    /// SQLite revocation sequence observed when the ticket was opened.
    pub opened_seq: u64,
    /// Approved scope. Only `Persistent` writes a durable grant.
    pub scope: ApprovalScope,
    /// Operation under review. A persistent workspace approval grants trust to the root.
    pub target: AdmissionTarget,
    /// Redacted audit record. Its root is the effective workspace, and its timestamp
    /// is also used for any durable grant. The store assigns the audit ID.
    pub audit: PermissionAuditRecord,
}

/// Result of a conditional admission request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionResult {
    /// The admission audit and any durable grant were committed.
    Committed,
    /// The stale rejection was audited and committed without a durable grant.
    StaleRejected,
    /// The worker observed cancellation before starting the transaction.
    CancelledBeforeCommit,
    /// The operation was cancelled after the transaction committed.
    CancelledAfterCommit,
}

/// Synchronous, I/O-free probe usable by the persistence worker after committing.
pub type AdmissionCancellation = std::sync::Arc<dyn Fn() -> bool + Send + Sync>;
