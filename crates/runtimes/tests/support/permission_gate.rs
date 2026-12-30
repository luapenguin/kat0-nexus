// SPDX-License-Identifier: AGPL-3.0-only

use std::time::Duration;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::{
    GateRequest, OperationFingerprint, PermissionDecision, PolicyCore, TransitionError,
};

pub(crate) fn admitted_ticket(request: &GateRequest<'_>) -> Result<PolicyCore, TransitionError> {
    let fingerprint = OperationFingerprint::new(
        request.session_id.clone(),
        request.runtime_id.clone(),
        request.workspace_root.clone(),
        request.operation.clone(),
    );
    let mut ticket = PolicyCore::open(
        "test-approval".to_owned(),
        fingerprint,
        0,
        0,
        Duration::ZERO,
    );
    ticket.apply_policy(PermissionDecision::Allow, 0)?;
    ticket.begin_admission()?;
    Ok(ticket)
}

pub(crate) fn permission_error(error: TransitionError) -> CoreError {
    CoreError::Runtime(error.to_string())
}

// The fixtures define only the policy. Typed approvals still go through PolicyCore.
macro_rules! test_permission_gate {
    (
        $mediator:ty;
        $( $method:ident => $class:ty, $admit:ident );+ $(;)?
    ) => {
        impl kat0_nexus_core::permissions::PermissionGate for $mediator {
            $(
                fn $method<'a>(
                    &'a self,
                    request: kat0_nexus_core::permissions::GateRequest<'a>,
                ) -> kat0_nexus_core::runtime::BoxFuture<'a, Result<
                    Option<kat0_nexus_core::permissions::ExecutionPermit<$class>>,
                    kat0_nexus_core::error::CoreError,
                >> {
                    Box::pin(async move {
                        let decision = self.test_decision(request.clone()).await?;
                        if decision != kat0_nexus_core::permissions::PermissionDecision::Allow {
                            return Ok(None);
                        }
                        $crate::test_permission_gate::admitted_ticket(&request)
                            .and_then(|ticket| ticket.$admit(
                                kat0_nexus_core::permissions::AdmissionOutcome::admitted()
                            ))
                            .map(Some)
                            .map_err($crate::test_permission_gate::permission_error)
                    })
                }
            )+

            fn authorize_decision<'a>(
                &'a self,
                request: kat0_nexus_core::permissions::GateRequest<'a>,
            ) -> kat0_nexus_core::runtime::BoxFuture<'a, Result<
                kat0_nexus_core::permissions::PermissionDecision,
                kat0_nexus_core::error::CoreError,
            >> {
                self.test_decision(request)
            }
        }
    };
    ($mediator:ty) => {
        $crate::test_permission_gate::test_permission_gate!(
            $mediator;
            authorize_fs_write => kat0_nexus_core::permissions::FsWrite, admit_fs_write;
            authorize_command => kat0_nexus_core::permissions::Command, admit_command;
            authorize_mcp_call => kat0_nexus_core::permissions::McpCall, admit_mcp_call;
        );
    };
}

pub(crate) use test_permission_gate;
