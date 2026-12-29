// SPDX-License-Identifier: AGPL-3.0-only

//! Centralized Workspace Permission Manager (`proxy-approver`) for `kat0-nexus-acp`.
//!
//! Enforces explicit per-workspace trust (`Session` / `Persistent` / `Denied`)
//! with zero parent or sibling inheritance, lazy first-operation trust via ACP
//! `session/request_permission`, `cap-std` filesystem containment, hot
//! revocation, and isolated `permission_audit` logging that can never be
//! mutated by agent responses, MCP tool outputs, or compressed prompt text.

pub(crate) mod denial;
mod mediation;
pub(crate) mod pending;
mod prompts;
mod session_grants;
mod step_outputs;
#[cfg(test)]
mod tests;
mod trust;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use kat0_nexus_core::capabilities::NegotiatedClientCapabilities;
use kat0_nexus_core::config::{PayloadLimits, PermissionsConfig, WorkspaceConfig};
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, PermissionAuditRecord, ProtectedCredentialRoots, SessionPermissionMode,
    StepOutputScope, TrustScope, WorkspacePolicyEvaluator, WorkspaceRootSet,
};
use kat0_nexus_core::redaction::{SharedRedactor, WireTracer};
use kat0_nexus_core::session::SessionId;
use kat0_nexus_core::traits::ClientFsDelegate;
use kat0_nexus_store::AsyncSqliteStore;
use tokio::sync::RwLock;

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
    trust_writes: tokio::sync::Mutex<()>,
    session_trusts: RwLock<HashMap<(SessionId, CanonicalWorkspaceRoot), TrustScope>>,
    session_grants: RwLock<session_grants::SessionGrants>,
    session_roots: RwLock<HashMap<SessionId, WorkspaceRootSet>>,
    pub(crate) session_modes: RwLock<HashMap<SessionId, SessionPermissionMode>>,
    session_parents: RwLock<HashMap<SessionId, SessionId>>,
    /// Step output exception of each session whose active runtime is `agy`.
    step_outputs: RwLock<HashMap<SessionId, StepOutputScope>>,
    /// Test-only hook that revokes the workspace trust after a sandbox write
    /// or command has been authorized, to characterize the window before the
    /// effect runs (plan E0, test (a)).
    #[cfg(test)]
    revoke_after_authorization: bool,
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
    ) -> pending::PermissionAttempt<'a> {
        self.rpc.permissions.begin_attempt(session)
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
        self.session_trusts
            .write()
            .await
            .insert((session, root), scope);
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
            trust_writes: tokio::sync::Mutex::new(()),
            session_trusts: RwLock::new(HashMap::new()),
            session_grants: RwLock::default(),
            session_roots: RwLock::new(HashMap::new()),
            session_modes: RwLock::new(HashMap::new()),
            session_parents: RwLock::new(HashMap::new()),
            step_outputs: RwLock::new(HashMap::new()),
            #[cfg(test)]
            revoke_after_authorization: false,
            prompt_seq: AtomicU64::new(1),
        }
    }
}
