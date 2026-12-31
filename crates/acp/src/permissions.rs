// SPDX-License-Identifier: AGPL-3.0-only

//! Centralized Workspace Permission Manager (`proxy-approver`) for `kat0-nexus-acp`.
//!
//! Enforces explicit per-workspace trust (`Session` / `Persistent` / `Denied`)
//! with zero parent or sibling inheritance, lazy first-operation trust via ACP
//! `session/request_permission`, `cap-std` filesystem containment, hot
//! revocation, and isolated `permission_audit` logging that can never be
//! mutated by agent responses, MCP tool outputs, or compressed prompt text.

pub(crate) mod authority;
pub(crate) mod denial;
mod mediation;
pub(crate) mod pending;
mod prompts;
pub(crate) mod revocation;
mod session_grants;
mod step_outputs;
#[cfg(test)]
mod tests;
mod trust;

use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use kat0_nexus_core::capabilities::NegotiatedClientCapabilities;
use kat0_nexus_core::config::{PayloadLimits, PermissionsConfig, WorkspaceConfig};
#[cfg(test)]
use kat0_nexus_core::permissions::TrustScope;
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, PermissionAuditRecord, ProtectedCredentialRoots,
    WorkspacePolicyEvaluator,
};
use kat0_nexus_core::redaction::{SharedRedactor, WireTracer};
use kat0_nexus_core::session::SessionId;
use kat0_nexus_core::traits::ClientFsDelegate;
use kat0_nexus_store::AsyncSqliteStore;
use tokio::sync::RwLock;

use self::authority::PermissionAuthority;
use crate::elicitation::ElicitationBroker;
use crate::outbound_rpc::OutboundClientRpc;

/// Initialization dependencies for [`WorkspacePermissionManager::new`].
pub(crate) struct PermissionManagerInit {
    pub(crate) command_timeout: Duration,
    pub(crate) permissions_cfg: PermissionsConfig,
    pub(crate) credential_roots: ProtectedCredentialRoots,
    pub(crate) workspace_cfg: WorkspaceConfig,
    pub(crate) limits: PayloadLimits,
    pub(crate) store: AsyncSqliteStore,
    pub(crate) redactor: SharedRedactor,
    pub(crate) tracer: Option<WireTracer>,
    pub(crate) rpc: Arc<OutboundClientRpc>,
    pub(crate) client_capabilities: Arc<RwLock<NegotiatedClientCapabilities>>,
    pub(crate) client_fs: Option<Arc<dyn ClientFsDelegate>>,
    pub(crate) elicitation_broker: Arc<ElicitationBroker>,
}

/// Test-only callback run right before a session grant commits.
#[cfg(test)]
type GrantCommitHook = Box<dyn Fn(&WorkspacePermissionManager) + Send + Sync>;

/// Centralized bidirectional Workspace Permission Manager mediating runtime
/// approval callbacks, `cap-std` filesystem containment, and sandboxed commands.
pub(crate) struct WorkspacePermissionManager {
    pub(crate) mcp_manager: std::sync::OnceLock<std::sync::Weak<kat0_nexus_mcp::LocalMcpManager>>,
    evaluator: WorkspacePolicyEvaluator,
    command_timeout: Duration,
    credential_roots: ProtectedCredentialRoots,
    permissions_cfg: PermissionsConfig,
    workspace_cfg: WorkspaceConfig,
    limits: PayloadLimits,
    store: AsyncSqliteStore,
    redactor: SharedRedactor,
    tracer: Option<WireTracer>,
    rpc: Arc<OutboundClientRpc>,
    client_capabilities: Arc<RwLock<NegotiatedClientCapabilities>>,
    client_fs: Option<Arc<dyn ClientFsDelegate>>,
    elicitation_broker: Arc<ElicitationBroker>,
    pub(crate) authority: Arc<PermissionAuthority>,
    /// Lets a test complete a real server revocation between approval and dispatch.
    #[cfg(test)]
    revoke_after_authorization: std::sync::OnceLock<std::sync::Weak<crate::AcpServer>>,
    /// Lets a test revoke after the dialog and audit but before a session grant commits.
    #[cfg(test)]
    before_session_grant_commit: std::sync::OnceLock<GrantCommitHook>,
    prompt_seq: AtomicU64,
}

impl std::fmt::Debug for WorkspacePermissionManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkspacePermissionManager")
            .field("profile", &self.permissions_cfg.profile)
            .field("persist_trust", &self.workspace_cfg.persist_trust)
            .finish()
    }
}

impl WorkspacePermissionManager {
    async fn record_audit(&self, mut record: PermissionAuditRecord) -> bool {
        record.action = self.redactor.redact(&record.action);
        match self.store.record_permission_audit(record).await {
            Ok(()) => true,
            Err(err) => {
                tracing::warn!(error = %self.redactor.redact(&err.to_string()), "permission audit persistence failed");
                false
            }
        }
    }

    /// Begins a runtime attempt tracked by the connection permission registry.
    pub(crate) fn begin_permission_attempt<'a>(
        &'a self,
        session: &'a SessionId,
        turn: &tokio_util::sync::CancellationToken,
    ) -> pending::PermissionAttempt<'a> {
        self.rpc.permissions.begin_turn_attempt(
            session,
            turn.child_token(),
            kat0_nexus_core::timeouts::MAX_INTERACTIVE_APPROVAL_WAIT,
        )
    }

    /// Cancels all pending permissions for `session` and stops its active attempt.
    pub(crate) fn cancel_session_permissions(&self, session: &SessionId) {
        self.rpc.permissions.cancel_session(session);
    }

    #[cfg(test)]
    pub(crate) async fn record_session_trust_for_test(
        &self,
        session: SessionId,
        root: CanonicalWorkspaceRoot,
        scope: TrustScope,
    ) {
        self.authority.insert_session_trust(session, root, scope);
    }

    /// Returns the shared synchronous [`PermissionAuthority`].
    #[must_use]
    pub(crate) fn authority(&self) -> Arc<PermissionAuthority> {
        Arc::clone(&self.authority)
    }

    /// Cancels all pending permissions targeting `root` or any descendant root.
    pub(crate) fn cancel_root_permissions(&self, root: &CanonicalWorkspaceRoot) {
        self.rpc.permissions.cancel_root(root);
    }

    /// Creates a new [`WorkspacePermissionManager`] backed by `init.store` and `init.rpc`.
    #[must_use]
    pub(crate) fn new(init: PermissionManagerInit) -> Self {
        let PermissionManagerInit {
            command_timeout,
            permissions_cfg,
            credential_roots,
            workspace_cfg,
            limits,
            store,
            redactor,
            tracer,
            rpc,
            client_capabilities,
            client_fs,
            elicitation_broker,
        } = init;
        let authority = Arc::new(PermissionAuthority::new(
            store.clone(),
            redactor.clone(),
            Arc::clone(&rpc),
        ));
        Self {
            mcp_manager: std::sync::OnceLock::new(),
            evaluator: WorkspacePolicyEvaluator::new(permissions_cfg.clone())
                .with_credential_roots(credential_roots.clone()),
            credential_roots,
            command_timeout,
            permissions_cfg,
            workspace_cfg,
            limits,
            store,
            redactor,
            tracer,
            rpc,
            client_capabilities,
            client_fs,
            elicitation_broker,
            authority,
            #[cfg(test)]
            revoke_after_authorization: Default::default(),
            #[cfg(test)]
            before_session_grant_commit: Default::default(),
            prompt_seq: AtomicU64::new(1),
        }
    }
}
