// SPDX-License-Identifier: AGPL-3.0-only

//! Focused authorization and permit-issuance boundary (`PermissionGate`).
//!
//! Shared by `kat0-nexus-runtimes`, `kat0-nexus-mcp`, and `mcp-bridge` without
//! exposing host I/O methods (`read_file`, `write_file`, `run_command`,
//! `broker_message`) from [`RuntimeHostMediator`](crate::runtime::RuntimeHostMediator).

use crate::error::CoreError;
use crate::permissions::{
    CanonicalWorkspaceRoot, Command, ExecutionPermit, FsWrite, McpCall, OperationKind,
    PermissionDecision,
};
use crate::runtime::BoxFuture;
use crate::session::{RuntimeId, SessionId};

/// Parameters submitted to a [`PermissionGate`] to evaluate and admit a
/// mediated operation.
#[derive(Debug, Clone)]
pub struct GateRequest<'a> {
    /// Logical session owning the operation.
    pub session_id: &'a SessionId,
    /// Canonical workspace root targeting the operation.
    pub workspace_root: &'a CanonicalWorkspaceRoot,
    /// Runtime adapter requesting the operation.
    pub runtime_id: &'a RuntimeId,
    /// Concrete canonical operation to evaluate and admit.
    pub operation: &'a OperationKind,
    /// Decision already imposed by the runtime layer (intersected fail-closed).
    pub runtime_decision: PermissionDecision,
    /// Optional runtime tool call identifier for permission card reuse.
    pub tool_call_id: Option<&'a str>,
}

/// Focused authorization, admission, and typed permit-issuance contract
/// (ADR-0015).
pub trait PermissionGate: Send + Sync {
    /// Authorizes a mediated filesystem write and returns an
    /// [`ExecutionPermit<FsWrite>`] when admitted, or `Ok(None)` when denied.
    fn authorize_fs_write<'a>(
        &'a self,
        request: GateRequest<'a>,
    ) -> BoxFuture<'a, Result<Option<ExecutionPermit<FsWrite>>, CoreError>>;

    /// Authorizes a mediated terminal command and returns an
    /// [`ExecutionPermit<Command>`] when admitted, or `Ok(None)` when denied.
    fn authorize_command<'a>(
        &'a self,
        request: GateRequest<'a>,
    ) -> BoxFuture<'a, Result<Option<ExecutionPermit<Command>>, CoreError>>;

    /// Authorizes a mediated local MCP tool call and returns an
    /// [`ExecutionPermit<McpCall>`] when admitted, or `Ok(None)` when denied.
    fn authorize_mcp_call<'a>(
        &'a self,
        request: GateRequest<'a>,
    ) -> BoxFuture<'a, Result<Option<ExecutionPermit<McpCall>>, CoreError>>;

    /// Authorizes any mediated operation (including untyped `FilesystemRead`
    /// and `NetworkAccess`), returning the effective [`PermissionDecision`].
    fn authorize_decision<'a>(
        &'a self,
        request: GateRequest<'a>,
    ) -> BoxFuture<'a, Result<PermissionDecision, CoreError>>;
}
