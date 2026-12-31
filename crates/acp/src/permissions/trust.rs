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

use super::WorkspacePermissionManager;
use super::denial::{AuthorizationHalt, PolicyDenial};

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
        self.authority.register_session_roots(session_id, roots);
    }

    /// Registers `parent_session_id` as the policy parent of `child_session_id`
    /// so every operation in the child is bounded by `child_policy ⊆ parent_policy`.
    pub(crate) async fn register_subagent_parent(
        &self,
        child_session_id: SessionId,
        parent_session_id: SessionId,
    ) {
        self.authority
            .register_subagent_parent(child_session_id, parent_session_id);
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
            self.authority
                .workspace_trust_with_revocations(root)
                .await?
                .map(|r| r.scope)
        } else {
            self.authority.ensure_revocations_fresh().await?;
            None
        };
        if matches!(persisted, Some(TrustScope::Denied)) {
            return Ok(Some(TrustScope::Denied));
        }

        // Check exact session-scoped trust (expires when the session closes).
        if let Some(scope) = self.authority.session_trust(session_id, root) {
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
        self.authority.clear_session(session_id);
    }

    /// Hot-revokes both in-memory session trust and persisted SQLite trust for `root`.
    pub async fn revoke_workspace_hot(
        &self,
        root: &CanonicalWorkspaceRoot,
    ) -> Result<bool, CoreError> {
        self.rpc.permissions.cancel_root(root);
        let removed_any = self.authority.revoke_workspace_memory(root);
        let persisted = self
            .store
            .revoke_workspace_trust(root.clone(), now_epoch_ms())
            .await;
        // Invalidate any tickets opened while the revocation waited for SQLite.
        self.rpc.permissions.cancel_root(root);
        let persisted_removed = persisted?;
        self.authority.revoke_workspace_grants(root);
        if let Err(error) = self.authority.refresh_revocations(Some(root)).await {
            // Memory is already revoked; only the cache watermark lags.
            tracing::warn!(
                error = %self.authority.redact(&error.to_string()),
                "revocation cache refresh after a local revoke failed"
            );
        }
        Ok(removed_any || persisted_removed)
    }

    /// Performs lazy initial workspace trust prompting via ACP
    /// `session/request_permission` when no trust decision exists for `root`.
    pub(super) async fn prompt_lazy_workspace_trust(
        &self,
        session_id: &SessionId,
        root: &CanonicalWorkspaceRoot,
        runtime_id: &RuntimeId,
    ) -> Result<Option<TrustScope>, AuthorizationHalt> {
        let opened_seq = self.authority.ticket_revocation_sequence().await?;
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
            .ask_interactive(&self.rpc, &req)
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
        if pending.is_cancelled() {
            card.finish(false).await;
            return Err(PolicyDenial::cancelled().into());
        }
        let audit = PermissionAuditRecord {
            audit_id: None,
            workspace_root: root.clone(),
            action: format!("workspace_trust:{}", runtime_id.as_str()),
            scope: scope.as_str().to_owned(),
            recorded_at_ms: now_epoch_ms(),
        };
        if scope == TrustScope::Denied {
            // Keep the local denial even if SQLite is unable to audit it.
            if !self.authority.commit_session_trust(
                session_id.clone(),
                root.clone(),
                scope,
                &pending,
            ) {
                card.finish(false).await;
                return Err(PolicyDenial::cancelled().into());
            }
            self.record_audit(audit).await;
        } else {
            use kat0_nexus_core::permissions::{
                AdmissionRequest, AdmissionResult, AdmissionTarget, ApprovalScope,
            };
            let signal = pending.cancellation_signal();
            let admission = self
                .store
                .admit_permission_observing(
                    AdmissionRequest {
                        opened_seq,
                        scope: if scope == TrustScope::Persistent {
                            ApprovalScope::Persistent
                        } else {
                            ApprovalScope::Session
                        },
                        target: AdmissionTarget::Workspace {
                            operation_path: None,
                        },
                        audit,
                    },
                    None,
                    std::sync::Arc::new(move || signal.is_cancelled()),
                )
                .await;
            let rejection = match admission {
                Ok(AdmissionResult::Committed) => None,
                Ok(
                    AdmissionResult::CancelledBeforeCommit | AdmissionResult::CancelledAfterCommit,
                ) => Some(PolicyDenial::cancelled().into()),
                Ok(AdmissionResult::StaleRejected) => Some(
                    PolicyDenial::stale_rejected(super::mediation::STALE_TICKET_REASON)
                        .after_dialog(true)
                        .into(),
                ),
                Err(error) if scope == TrustScope::Persistent => {
                    Some(AuthorizationHalt::ApprovalPersistenceFailed(error))
                }
                Err(error) => {
                    tracing::warn!(error = %self.redactor.redact(&error.to_string()), "workspace trust audit failed");
                    Some(PolicyDenial::audit_unavailable().after_dialog(true).into())
                }
            };
            if let Some(rejection) = rejection {
                card.finish(false).await;
                return Err(rejection);
            }
            if pending.is_cancelled()
                || (scope == TrustScope::Session
                    && !self.authority.commit_session_trust(
                        session_id.clone(),
                        root.clone(),
                        scope,
                        &pending,
                    ))
            {
                card.finish(false).await;
                return Err(PolicyDenial::cancelled().into());
            }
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
