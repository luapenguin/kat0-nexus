// SPDX-License-Identifier: AGPL-3.0-only

//! Permission gate for the isolated STDIO bridge.

use std::time::Duration;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::{
    AdmissionOutcome, Command, ExecutionPermit, FsWrite, GateRequest, McpCall,
    OperationFingerprint, OperationKind, PermissionDecision, PermissionGate, PolicyCore,
};
use kat0_nexus_core::runtime::BoxFuture;

use crate::broker::McpCallGate;

/// Ticket identifier of standalone admissions. Each ticket lives only inside
/// one `authorize_mcp_call` and is never stored, revoked or audited, so it
/// needs no unique id.
const STANDALONE_TICKET_ID: &str = "standalone-mcp";

fn is_mcp_call(request: &GateRequest<'_>) -> bool {
    matches!(request.operation, OperationKind::McpTool { .. })
}

/// Admits policy-allowed MCP calls without an ACP turn or an interactive client.
///
/// It holds no session grants: `authorize_decision` returns the broker's
/// policy decision unchanged, and the default [`McpCallGate::prepare_approval`]
/// denies every `Ask`.
#[derive(Debug, Default, Clone, Copy)]
pub struct DenyOnAskPermissionGate;

impl McpCallGate for DenyOnAskPermissionGate {
    fn permission_gate(&self) -> &dyn PermissionGate {
        self
    }
}

impl PermissionGate for DenyOnAskPermissionGate {
    fn authorize_fs_write<'a>(
        &'a self,
        _request: GateRequest<'a>,
    ) -> BoxFuture<'a, Result<Option<ExecutionPermit<FsWrite>>, CoreError>> {
        Box::pin(async { Ok(None) })
    }

    fn authorize_command<'a>(
        &'a self,
        _request: GateRequest<'a>,
    ) -> BoxFuture<'a, Result<Option<ExecutionPermit<Command>>, CoreError>> {
        Box::pin(async { Ok(None) })
    }

    fn authorize_mcp_call<'a>(
        &'a self,
        request: GateRequest<'a>,
    ) -> BoxFuture<'a, Result<Option<ExecutionPermit<McpCall>>, CoreError>> {
        Box::pin(async move {
            if !is_mcp_call(&request) || request.runtime_decision != PermissionDecision::Allow {
                return Ok(None);
            }
            let fingerprint = OperationFingerprint::new(
                request.session_id.clone(),
                request.runtime_id.clone(),
                request.workspace_root.clone(),
                request.operation.clone(),
            );
            let mut ticket = PolicyCore::open(
                STANDALONE_TICKET_ID.to_owned(),
                fingerprint,
                0,
                0,
                Duration::ZERO,
            );
            let transition_error = |err: kat0_nexus_core::permissions::TransitionError| {
                CoreError::Runtime(err.to_string())
            };
            ticket
                .apply_policy(PermissionDecision::Allow, 0)
                .map_err(transition_error)?;
            ticket.begin_admission().map_err(transition_error)?;
            ticket
                .admit_mcp_call(AdmissionOutcome::admitted())
                .map(Some)
                .map_err(transition_error)
        })
    }

    fn authorize_decision<'a>(
        &'a self,
        request: GateRequest<'a>,
    ) -> BoxFuture<'a, Result<PermissionDecision, CoreError>> {
        Box::pin(async move {
            Ok(if is_mcp_call(&request) {
                request.runtime_decision
            } else {
                PermissionDecision::Deny
            })
        })
    }
}
