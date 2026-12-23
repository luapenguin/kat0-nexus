// SPDX-License-Identifier: AGPL-3.0-only

//! Workspace roots, trust persistence, and the initial trust negotiation.

use agent_client_protocol::v1::schema::{
    PermissionOption, PermissionOptionId, PermissionOptionKind, RequestPermissionRequest,
    SessionId as AcpSessionId, ToolCallId, ToolCallStatus, ToolCallUpdate, ToolCallUpdateFields,
    ToolKind,
};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, NativeSandboxPolicy, PermissionAuditRecord, PermissionDecision,
    TrustScope, WorkspaceRootSet,
};
use kat0_nexus_core::session::{RuntimeId, SessionId};
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_core::unicode::audit_text_for_confusables;
use std::sync::atomic::Ordering;

use super::denial::{AuthorizationHalt, PolicyDenial};
use super::{PERMISSION_PROMPT_TIMEOUT, WorkspacePermissionManager};

impl WorkspacePermissionManager {
    /// Registers the active multi-root [`WorkspaceRootSet`] for `session_id`.
    ///
    /// Does not grant trust to any root; trust remains explicit and independent
    /// per canonical root.
    pub(crate) async fn register_session_roots(
        &self,
        session_id: SessionId,
        roots: WorkspaceRootSet,
    ) {
        for root in roots.all_roots() {
            if let Some(tracer) = &self.tracer {
                tracer.register_workspace_root(root.as_str());
            }
            if self.credential_roots.overlaps_workspace(root) {
                tracing::warn!(
                    workspace = %self.redactor.redact(root.as_str()),
                    "agent configuration root contains the workspace; protecting known credential files"
                );
            }
        }
        self.session_roots.write().await.insert(session_id, roots);
    }

    /// Registers `parent_session_id` as the policy parent of `child_session_id`
    /// so every operation in the child is bounded by `child_policy ⊆ parent_policy`.
    pub(crate) async fn register_subagent_parent(
        &self,
        child_session_id: SessionId,
        parent_session_id: SessionId,
    ) {
        self.session_parents
            .write()
            .await
            .insert(child_session_id, parent_session_id);
    }

    /// Resolves which canonical root in `session_id`'s registered
    /// [`WorkspaceRootSet`] owns `candidate_path` (falling back to `fallback_root`
    /// for relative paths or paths outside all registered roots).
    pub(crate) async fn resolve_effective_root(
        &self,
        session_id: &SessionId,
        fallback_root: &CanonicalWorkspaceRoot,
        candidate_path: &str,
    ) -> CanonicalWorkspaceRoot {
        if !candidate_path.starts_with('/') {
            return fallback_root.clone();
        }
        let guard = self.session_roots.read().await;
        if let Some(roots) = guard.get(session_id)
            && let Some(owning) = roots.resolve_owning_root(candidate_path)
        {
            return owning.clone();
        }
        fallback_root.clone()
    }

    /// Resolves effective trust strictly for the exact `(session_id, root)` pair
    /// without ever inheriting trust from parent or sibling directories.
    ///
    /// Persisted `Denied` records in SQLite always override in-memory session grants
    /// so revocations from another process take effect immediately.
    pub async fn effective_trust(
        &self,
        session_id: &SessionId,
        root: &CanonicalWorkspaceRoot,
    ) -> Result<Option<TrustScope>, CoreError> {
        let persisted = if self.workspace_cfg.persist_trust {
            self.store
                .get_workspace_trust(root.clone())
                .await?
                .map(|r| r.scope)
        } else {
            None
        };
        if matches!(persisted, Some(TrustScope::Denied)) {
            return Ok(Some(TrustScope::Denied));
        }

        // Check exact session-scoped trust (expires when the session closes).
        if let Some(scope) = self
            .session_trusts
            .read()
            .await
            .get(&(session_id.clone(), root.clone()))
            .copied()
        {
            return Ok(Some(scope));
        }

        Ok(persisted)
    }

    /// Translates the active workspace policy into a [`NativeSandboxPolicy`]
    /// delivered to external runtime adapters.
    pub async fn native_sandbox_policy(
        &self,
        session_id: &SessionId,
        root: &CanonicalWorkspaceRoot,
    ) -> NativeSandboxPolicy {
        let trusted = matches!(
            self.effective_trust(session_id, root).await.ok().flatten(),
            Some(TrustScope::Session | TrustScope::Persistent)
        );
        NativeSandboxPolicy::from_config(&self.permissions_cfg, trusted)
    }

    /// Clears ephemeral session-scoped trust, registered multi-root metadata,
    /// the step output exception, and subagent parent linkage for a closed session without altering
    /// persisted workspace trusts or other active sessions.
    pub(crate) async fn clear_session_trust(&self, session_id: &SessionId) {
        self.rpc.permissions.cancel_session(session_id);
        let _writes = self.trust_writes.lock().await;
        {
            let mut guard = self.session_trusts.write().await;
            guard.retain(|(sid, _), _| sid != session_id);
        }
        self.session_grants.write().await.revoke_session(session_id);
        self.session_roots.write().await.remove(session_id);
        self.session_modes.write().await.remove(session_id);
        self.session_parents.write().await.remove(session_id);
        self.revoke_step_outputs(session_id).await;
    }

    /// Hot-revokes both in-memory session trust and persisted SQLite trust for `root`.
    pub async fn revoke_workspace_hot(
        &self,
        root: &CanonicalWorkspaceRoot,
    ) -> Result<bool, CoreError> {
        // Cancel before acquiring `trust_writes`, again after acquiring it, and once more
        // after SQLite completes so no prompt registered across an await can survive.
        self.rpc.permissions.cancel_root(root);
        let _writes = self.trust_writes.lock().await;
        self.rpc.permissions.cancel_root(root);
        let mut removed_any = false;
        self.session_grants.write().await.revoke_workspace(root);
        {
            let mut guard = self.session_trusts.write().await;
            let before = guard.len();
            guard.retain(|(_, ws), _| ws != root);
            if guard.len() < before {
                removed_any = true;
            }
        }
        let persisted_removed = self
            .store
            .revoke_workspace_trust(root.clone(), now_epoch_ms())
            .await;
        self.rpc.permissions.cancel_root(root);
        let persisted_removed = persisted_removed?;
        self.session_grants.write().await.revoke_workspace(root);
        if persisted_removed {
            removed_any = true;
        }
        self.record_audit(PermissionAuditRecord {
            audit_id: None,
            workspace_root: root.clone(),
            action: "workspace_hot_revoke".to_owned(),
            scope: "revoked".to_owned(),
            recorded_at_ms: now_epoch_ms(),
        })
        .await;
        Ok(removed_any)
    }

    /// Performs lazy initial workspace trust prompting via ACP
    /// `session/request_permission` when no trust decision exists for `root`.
    pub(super) async fn prompt_lazy_workspace_trust(
        &self,
        session_id: &SessionId,
        root: &CanonicalWorkspaceRoot,
        runtime_id: &RuntimeId,
    ) -> Result<Option<TrustScope>, AuthorizationHalt> {
        if let Some(existing) = self.effective_trust(session_id, root).await? {
            return Ok(Some(existing));
        }

        let root_unicode = audit_text_for_confusables(root.as_str());
        if root_unicode.is_denied() {
            self.record_audit(PermissionAuditRecord {
                audit_id: None,
                workspace_root: root.clone(),
                action: format!(
                    "{}:unicode_confusable_denied:workspace_root",
                    runtime_id.as_str()
                ),
                scope: PermissionDecision::Deny.as_str().to_owned(),
                recorded_at_ms: now_epoch_ms(),
            })
            .await;
            return Err(PolicyDenial::new(
                "unicode_confusable_denied",
                "the workspace path contains hidden or bidirectional Unicode characters",
            )
            .into());
        }

        let seq = self.prompt_seq.fetch_add(1, Ordering::Relaxed);
        let req = build_workspace_trust_request(
            seq,
            session_id,
            root,
            runtime_id,
            root_unicode.format_banner(),
            self.workspace_cfg.persist_trust,
        );
        let pending = self
            .rpc
            .permissions
            .register(session_id, root)
            .map_err(|err| PolicyDenial::approval_failure("workspace_trust", &err))?;
        let (choice, card) = pending
            .ask(&self.rpc, &req, PERMISSION_PROMPT_TIMEOUT)
            .await
            .map_err(|err| PolicyDenial::approval_failure("workspace_trust", &err))?;
        let scope = match choice.as_str() {
            "trust_session" => TrustScope::Session,
            "trust_persistent" => TrustScope::Persistent,
            "deny_workspace" => TrustScope::Denied,
            _ => {
                card.finish(false).await;
                return Err(PolicyDenial::cancelled().into());
            }
        };
        let writes = self.trust_writes.lock().await;
        if pending.is_cancelled() {
            card.finish(false).await;
            return Err(PolicyDenial::cancelled().into());
        }
        match scope {
            TrustScope::Session | TrustScope::Denied => {
                let audited = self
                    .record_audit(PermissionAuditRecord {
                        audit_id: None,
                        workspace_root: root.clone(),
                        action: format!("workspace_trust:{}", runtime_id.as_str()),
                        scope: scope.as_str().to_owned(),
                        recorded_at_ms: now_epoch_ms(),
                    })
                    .await;
                if !audited && scope == TrustScope::Session {
                    card.finish(false).await;
                    return Err(PolicyDenial::audit_unavailable().after_dialog(true).into());
                }
                let mut trusts = self.session_trusts.write().await;
                let applied = pending.apply_if_current(|| {
                    trusts.insert((session_id.clone(), root.clone()), scope);
                });
                drop(trusts);
                if !applied {
                    card.finish(false).await;
                    return Err(PolicyDenial::cancelled().into());
                }
            }
            TrustScope::Persistent => {
                // Recheck after taking the write lock and before admitting the durable
                // decision. A later session close cancels the turn, not a committed
                // workspace decision. Workspace revocation deletes it under this lock.
                if let Err(error) = self
                    .store
                    .set_workspace_trust(root.clone(), TrustScope::Persistent, now_epoch_ms())
                    .await
                {
                    card.finish(false).await;
                    return Err(AuthorizationHalt::ApprovalPersistenceFailed(error));
                }
            }
        }
        drop(writes);
        if pending.is_cancelled() {
            card.finish(false).await;
            return Err(PolicyDenial::cancelled().into());
        }
        card.finish(scope != TrustScope::Denied).await;
        if pending.is_cancelled() {
            return Err(PolicyDenial::cancelled().into());
        }
        Ok(Some(scope))
    }
}

fn build_workspace_trust_request(
    seq: u64,
    session_id: &SessionId,
    root: &CanonicalWorkspaceRoot,
    runtime_id: &RuntimeId,
    unicode_banner: Option<String>,
    persist_trust: bool,
) -> RequestPermissionRequest {
    let trust_title = match &unicode_banner {
        Some(banner) => format!("Trust workspace '{}' [WARNING: {banner}]", root.as_str()),
        None => format!("Trust workspace '{}'", root.as_str()),
    };
    let fields = ToolCallUpdateFields::new()
        .title(trust_title)
        .kind(ToolKind::Other)
        .status(ToolCallStatus::Pending)
        .raw_input(serde_json::json!({
            "workspaceRoot": root.as_str(),
            "requestedBy": runtime_id.as_str(),
            "unicodeWarning": unicode_banner,
        }));
    let tool_call = ToolCallUpdate::new(ToolCallId::new(format!("ws-trust-{seq}")), fields);
    RequestPermissionRequest::new(
        AcpSessionId::new(session_id.as_str()),
        tool_call,
        workspace_trust_options(persist_trust),
    )
}

fn workspace_trust_options(persist_trust: bool) -> Vec<PermissionOption> {
    let mut options = vec![PermissionOption::new(
        PermissionOptionId::new("trust_session"),
        "Trust for this session",
        PermissionOptionKind::AllowOnce,
    )];
    if persist_trust {
        options.push(PermissionOption::new(
            PermissionOptionId::new("trust_persistent"),
            "Trust this project persistently",
            PermissionOptionKind::AllowAlways,
        ));
    }
    options.push(PermissionOption::new(
        PermissionOptionId::new("deny_workspace"),
        "Deny workspace access",
        PermissionOptionKind::RejectOnce,
    ));
    options
}
