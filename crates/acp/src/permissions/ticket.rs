// SPDX-License-Identifier: AGPL-3.0-only

//! Operation-local evidence. No registry or retention of command arguments.

use std::sync::Arc;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, OperationKind, StepOutputScope};
use kat0_nexus_core::session::{RuntimeId, SessionId};

use super::WorkspacePermissionManager;
use super::denial::PolicyDenial;
use super::pending::Attempt;
use super::session_grants::{GrantKey, SessionGrants};

/// The borrowed operation keeps its exact parameters immutable until dispatch.
pub(super) struct PermissionTicket<'a> {
    pub(super) id: String,
    pub(super) session: &'a SessionId,
    pub(super) root: CanonicalWorkspaceRoot,
    pub(super) runtime: &'a RuntimeId,
    pub(super) operation: &'a OperationKind,
    // Keep the authorized read scope through dispatch, even if the session ends.
    pub(super) step_outputs: Option<StepOutputScope>,
    pub(super) grant: Option<GrantKey>,
    generation: u64,
    attempt: Option<Arc<Attempt>>,
}

impl<'a> PermissionTicket<'a> {
    pub(super) async fn open(
        manager: &WorkspacePermissionManager,
        session: &'a SessionId,
        root: CanonicalWorkspaceRoot,
        runtime: &'a RuntimeId,
        operation: &'a OperationKind,
    ) -> Result<Self, CoreError> {
        let attempt = manager.rpc.permissions.current_attempt(session);
        let generation = manager.session_grants.read().await.generation();
        let root = match operation {
            OperationKind::FilesystemRead { path } | OperationKind::FilesystemWrite { path } => {
                manager.resolve_effective_root(session, &root, path).await
            }
            _ => root,
        };
        let step_outputs = manager.step_output_scope(session, runtime).await;
        Ok(Self {
            id: crate::server::random_id_nonce()?,
            session,
            root,
            runtime,
            operation,
            step_outputs,
            grant: None,
            generation,
            attempt,
        })
    }

    pub(super) fn is_current(&self, grants: &SessionGrants) -> bool {
        !self
            .attempt
            .as_ref()
            .is_some_and(|attempt| attempt.is_cancelled())
            && grants.is_current(
                self.session,
                &self.root,
                self.grant.as_ref(),
                self.generation,
            )
    }

    pub(super) async fn validate(
        &self,
        manager: &WorkspacePermissionManager,
        session: &SessionId,
        root: &CanonicalWorkspaceRoot,
        runtime: &RuntimeId,
        operation: &OperationKind,
    ) -> Result<(), CoreError> {
        let current = {
            let grants = manager.session_grants.read().await;
            self.session == session
                && &self.root == root
                && self.runtime == runtime
                && self.operation == operation
                && self.is_current(&grants)
        };
        if current {
            return Ok(());
        }
        let reason = "the permission ticket was revoked, cancelled or does not match the operation";
        manager
            .notify_denial(
                session,
                &PolicyDenial::new("stale_permission_ticket", reason),
            )
            .await;
        Err(CoreError::PermissionDenied(reason.into()))
    }
}
