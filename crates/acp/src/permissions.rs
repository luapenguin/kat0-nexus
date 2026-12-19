// SPDX-License-Identifier: AGPL-3.0-only

//! Centralized Workspace Permission Manager (`proxy-approver`) for `kat0-nexus-acp`.
//!
//! Enforces explicit per-workspace trust (`Session` / `Persistent` / `Denied`)
//! with zero parent or sibling inheritance, lazy first-operation trust via ACP
//! `session/request_permission`, `cap-std` filesystem containment, hot
//! revocation, and isolated `permission_audit` logging that can never be
//! mutated by agent responses, MCP tool outputs, or compressed prompt text.

use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agent_client_protocol::v1::schema::{
    PermissionOption, PermissionOptionId, PermissionOptionKind, RequestPermissionOutcome,
    RequestPermissionRequest, RequestPermissionResponse, SessionId as AcpSessionId, ToolCallId,
    ToolCallStatus, ToolCallUpdate, ToolCallUpdateFields, ToolKind,
};
use kat0_nexus_core::capabilities::NegotiatedClientCapabilities;
use kat0_nexus_core::config::{FsBackend, PayloadLimits, PermissionsConfig, WorkspaceConfig};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, NativeSandboxPolicy, OperationCategory, OperationKind,
    PermissionAuditRecord, PermissionDecision, TrustScope, WorkspacePolicyEvaluator,
    WorkspaceRootSet, targets_git_metadata,
};
use kat0_nexus_core::redaction::SharedRedactor;
use kat0_nexus_core::runtime::{BoxFuture, MediatedCommandOutput, RuntimeHostMediator};
use kat0_nexus_core::session::{RuntimeId, SessionId};
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_core::traits::ClientFsDelegate;
use kat0_nexus_core::unicode::{
    UnicodeAuditReport, audit_segments_for_confusables, audit_text_for_confusables,
    escape_for_prompt_title,
};
use kat0_nexus_runtimes::{DEFAULT_COMMAND_TIMEOUT, WorkspaceSandbox};
use kat0_nexus_store::AsyncSqliteStore;
use serde_json::Value;
use tokio::sync::{RwLock, mpsc};

use crate::elicitation::ElicitationBroker;
use crate::mcp_bridge::OutboundClientRpc;
use crate::terminal_stream::{LiveTerminalRunParams, run_sandbox_command_with_live_terminal};

const PERMISSION_PROMPT_TIMEOUT: Duration = Duration::from_secs(120);

/// Initialization dependencies for [`WorkspacePermissionManager::new`].
pub(crate) struct PermissionManagerInit {
    pub(crate) permissions_cfg: PermissionsConfig,
    pub(crate) workspace_cfg: WorkspaceConfig,
    pub(crate) limits: PayloadLimits,
    pub(crate) store: AsyncSqliteStore,
    pub(crate) redactor: SharedRedactor,
    pub(crate) rpc: Arc<OutboundClientRpc>,
    pub(crate) out_tx: mpsc::Sender<Value>,
    pub(crate) client_capabilities: Arc<RwLock<NegotiatedClientCapabilities>>,
    pub(crate) client_fs: Option<Arc<dyn ClientFsDelegate>>,
    pub(crate) elicitation_broker: Arc<ElicitationBroker>,
}

/// Centralized bidirectional Workspace Permission Manager mediating runtime
/// approval callbacks, `cap-std` filesystem containment, and sandboxed commands.
pub(crate) struct WorkspacePermissionManager {
    evaluator: WorkspacePolicyEvaluator,
    permissions_cfg: PermissionsConfig,
    workspace_cfg: WorkspaceConfig,
    limits: PayloadLimits,
    store: AsyncSqliteStore,
    redactor: SharedRedactor,
    rpc: Arc<OutboundClientRpc>,
    out_tx: mpsc::Sender<Value>,
    client_capabilities: Arc<RwLock<NegotiatedClientCapabilities>>,
    client_fs: Option<Arc<dyn ClientFsDelegate>>,
    elicitation_broker: Arc<ElicitationBroker>,
    session_trusts: RwLock<HashMap<(SessionId, CanonicalWorkspaceRoot), TrustScope>>,
    session_roots: RwLock<HashMap<SessionId, WorkspaceRootSet>>,
    session_parents: RwLock<HashMap<SessionId, SessionId>>,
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

fn requires_permission_audit(operation: &OperationKind, category: OperationCategory) -> bool {
    matches!(operation, OperationKind::FilesystemWrite { .. })
        || (matches!(operation, OperationKind::TerminalCommand { .. })
            && category != OperationCategory::GitRead)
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

    /// Creates a new [`WorkspacePermissionManager`] backed by `init.store` and `init.rpc`.
    #[must_use]
    pub(crate) fn new(init: PermissionManagerInit) -> Self {
        let PermissionManagerInit {
            permissions_cfg,
            workspace_cfg,
            limits,
            store,
            redactor,
            rpc,
            out_tx,
            client_capabilities,
            client_fs,
            elicitation_broker,
        } = init;
        Self {
            evaluator: WorkspacePolicyEvaluator::new(permissions_cfg.clone()),
            permissions_cfg,
            workspace_cfg,
            limits,
            store,
            redactor,
            rpc,
            out_tx,
            client_capabilities,
            client_fs,
            elicitation_broker,
            session_trusts: RwLock::new(HashMap::new()),
            session_roots: RwLock::new(HashMap::new()),
            session_parents: RwLock::new(HashMap::new()),
            prompt_seq: AtomicU64::new(1),
        }
    }

    /// Registers the active multi-root [`WorkspaceRootSet`] for `session_id`.
    ///
    /// Does not grant trust to any root; trust remains explicit and independent
    /// per canonical root.
    pub(crate) async fn register_session_roots(
        &self,
        session_id: SessionId,
        roots: WorkspaceRootSet,
    ) {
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
    /// and subagent parent linkage for a closed session without altering
    /// persisted workspace trusts or other active sessions.
    pub(crate) async fn clear_session_trust(&self, session_id: &SessionId) {
        {
            let mut guard = self.session_trusts.write().await;
            guard.retain(|(sid, _), _| sid != session_id);
        }
        self.session_roots.write().await.remove(session_id);
        self.session_parents.write().await.remove(session_id);
    }

    /// Hot-revokes both in-memory session trust and persisted SQLite trust for `root`.
    pub async fn revoke_workspace_hot(
        &self,
        root: &CanonicalWorkspaceRoot,
    ) -> Result<bool, CoreError> {
        let mut removed_any = false;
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
            .await?;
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
    async fn prompt_lazy_workspace_trust(
        &self,
        session_id: &SessionId,
        root: &CanonicalWorkspaceRoot,
        runtime_id: &RuntimeId,
    ) -> Result<Option<TrustScope>, CoreError> {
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
            return Ok(Some(TrustScope::Denied));
        }

        let seq = self.prompt_seq.fetch_add(1, Ordering::Relaxed);
        let trust_title = match root_unicode.format_banner() {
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
                "unicodeWarning": root_unicode.format_banner(),
            }));
        let tool_call = ToolCallUpdate::new(ToolCallId::new(format!("ws-trust-{seq}")), fields);

        let mut options = vec![PermissionOption::new(
            PermissionOptionId::new("trust_session"),
            "Trust for this session",
            PermissionOptionKind::AllowOnce,
        )];
        if self.workspace_cfg.persist_trust {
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

        let req = RequestPermissionRequest::new(
            AcpSessionId::new(session_id.as_str()),
            tool_call,
            options,
        );
        let params = serde_json::to_value(&req).map_err(|err| {
            CoreError::Runtime(format!("failed to serialize workspace trust prompt: {err}"))
        })?;

        let raw_resp = match self
            .rpc
            .send_request(
                "session/request_permission",
                params,
                PERMISSION_PROMPT_TIMEOUT,
            )
            .await
        {
            Ok(val) => val,
            Err(_) => return Ok(None),
        };

        let Ok(parsed) = serde_json::from_value::<RequestPermissionResponse>(raw_resp) else {
            return Ok(None);
        };

        let chosen = match parsed.outcome {
            RequestPermissionOutcome::Selected(sel) => match sel.option_id.0.as_ref() {
                "trust_session" | "allow_once" => Some(TrustScope::Session),
                "trust_persistent" | "allow_always" if self.workspace_cfg.persist_trust => {
                    Some(TrustScope::Persistent)
                }
                "deny_workspace" | "reject_always" => Some(TrustScope::Denied),
                "reject_once" => None,
                _ => None,
            },
            RequestPermissionOutcome::Cancelled | _ => None,
        };

        if let Some(scope) = chosen {
            match scope {
                TrustScope::Session | TrustScope::Denied => {
                    self.session_trusts
                        .write()
                        .await
                        .insert((session_id.clone(), root.clone()), scope);
                    self.record_audit(PermissionAuditRecord {
                        audit_id: None,
                        workspace_root: root.clone(),
                        action: format!("workspace_trust:{}", runtime_id.as_str()),
                        scope: scope.as_str().to_owned(),
                        recorded_at_ms: now_epoch_ms(),
                    })
                    .await;
                }
                TrustScope::Persistent => {
                    self.store
                        .set_workspace_trust(root.clone(), TrustScope::Persistent, now_epoch_ms())
                        .await?;
                }
            }
        }

        Ok(chosen)
    }

    /// Prompts Zed for an explicit single-operation escalation (`git commit`,
    /// `git push`, destructive command, outside-workspace access, etc.) without
    /// expanding the underlying workspace trust scope.
    async fn prompt_operation_escalation(
        &self,
        req: OperationEscalation<'_>,
    ) -> PermissionDecision {
        let OperationEscalation {
            session_id,
            root,
            runtime_id,
            operation,
            category,
            reason,
            unicode_warning,
        } = req;
        let seq = self.prompt_seq.fetch_add(1, Ordering::Relaxed);
        let (title, kind, raw_input) =
            describe_operation(operation, category, runtime_id, reason, unicode_warning);
        let fields = ToolCallUpdateFields::new()
            .title(title)
            .kind(kind)
            .status(ToolCallStatus::Pending)
            .raw_input(raw_input);
        let tool_call = ToolCallUpdate::new(ToolCallId::new(format!("ws-escalate-{seq}")), fields);

        let options = vec![
            PermissionOption::new(
                PermissionOptionId::new("allow_once"),
                "Allow this operation once",
                PermissionOptionKind::AllowOnce,
            ),
            PermissionOption::new(
                PermissionOptionId::new("reject_once"),
                "Deny",
                PermissionOptionKind::RejectOnce,
            ),
        ];

        let req = RequestPermissionRequest::new(
            AcpSessionId::new(session_id.as_str()),
            tool_call,
            options,
        );
        let Ok(params) = serde_json::to_value(&req) else {
            return PermissionDecision::Deny;
        };

        let raw_resp = match self
            .rpc
            .send_request(
                "session/request_permission",
                params,
                PERMISSION_PROMPT_TIMEOUT,
            )
            .await
        {
            Ok(val) => val,
            Err(_) => return PermissionDecision::Deny,
        };

        let Ok(parsed) = serde_json::from_value::<RequestPermissionResponse>(raw_resp) else {
            return PermissionDecision::Deny;
        };

        let decision = match parsed.outcome {
            RequestPermissionOutcome::Selected(sel) => match sel.option_id.0.as_ref() {
                "allow_once" | "allow_always" => PermissionDecision::Allow,
                _ => PermissionDecision::Deny,
            },
            RequestPermissionOutcome::Cancelled | _ => PermissionDecision::Deny,
        };

        let audited = self
            .record_audit(PermissionAuditRecord {
                audit_id: None,
                workspace_root: root.clone(),
                action: format!(
                    "escalation:{}:{}",
                    runtime_id.as_str(),
                    short_op_label(operation)
                ),
                scope: decision.as_str().to_owned(),
                recorded_at_ms: now_epoch_ms(),
            })
            .await;

        if !audited && requires_permission_audit(operation, category) {
            PermissionDecision::Deny
        } else {
            decision
        }
    }
}

impl RuntimeHostMediator for WorkspacePermissionManager {
    fn authorize_operation(
        &self,
        session_id: SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        runtime_id: RuntimeId,
        operation: OperationKind,
        runtime_decision: PermissionDecision,
    ) -> BoxFuture<'_, Result<PermissionDecision, CoreError>> {
        Box::pin(async move {
            // 0. Deterministic Unicode confusable / Trojan Source guard runs before any prompt.
            let unicode_audit = audit_operation_for_confusables(&operation);
            if unicode_audit.is_denied() {
                tracing::warn!(
                    runtime = %runtime_id,
                    op = %short_op_label(&operation),
                    banner = ?unicode_audit.format_banner(),
                    "hard-denied operation containing Trojan Source bidi or invisible Unicode characters"
                );
                self.record_audit(PermissionAuditRecord {
                    audit_id: None,
                    workspace_root,
                    action: format!(
                        "{}:unicode_confusable_denied:{}",
                        runtime_id.as_str(),
                        short_op_label(&operation)
                    ),
                    scope: PermissionDecision::Deny.as_str().to_owned(),
                    recorded_at_ms: now_epoch_ms(),
                })
                .await;
                return Ok(PermissionDecision::Deny);
            }
            let unicode_warning = unicode_audit.format_banner();

            // Resolve the exact owning root within this session's multi-root set
            // without inheriting trust from `primary`.
            let effective_root = match &operation {
                OperationKind::FilesystemRead { path }
                | OperationKind::FilesystemWrite { path } => {
                    self.resolve_effective_root(&session_id, &workspace_root, path)
                        .await
                }
                _ => workspace_root,
            };

            // Subagent privilege intersection (`child_policy ⊆ parent_policy`):
            // walk the ENTIRE ancestor chain (A -> B -> C); a subagent can never
            // operate outside any ancestor's registered roots or escalate on an
            // untrusted/denied root. Fail closed if any ancestor root record is missing.
            let ancestors = {
                let parents_guard = self.session_parents.read().await;
                let mut chain = Vec::new();
                let mut visited = HashSet::new();
                visited.insert(session_id.clone());
                let mut cursor = session_id.clone();
                while let Some(pid) = parents_guard.get(&cursor) {
                    if !visited.insert(pid.clone()) {
                        break;
                    }
                    chain.push(pid.clone());
                    cursor = pid.clone();
                }
                chain
            };
            let is_subagent = !ancestors.is_empty();
            let (mut trust, parent_decision_cap) = if is_subagent {
                let mut intersected_cap = PermissionDecision::Allow;
                let mut effective_ancestor_trust = None;

                for anc_id in &ancestors {
                    let anc_owns_root = {
                        let roots_guard = self.session_roots.read().await;
                        roots_guard.get(anc_id).is_some_and(|roots| {
                            roots.resolve_owning_root(effective_root.as_str()).is_some()
                        })
                    };
                    if !anc_owns_root {
                        self.record_audit(PermissionAuditRecord {
                            audit_id: None,
                            workspace_root: effective_root,
                            action: format!(
                                "{}:subagent_root_escalation_denied",
                                runtime_id.as_str()
                            ),
                            scope: PermissionDecision::Deny.as_str().to_owned(),
                            recorded_at_ms: now_epoch_ms(),
                        })
                        .await;
                        return Ok(PermissionDecision::Deny);
                    }

                    let anc_trust = self.effective_trust(anc_id, &effective_root).await?;
                    if !matches!(
                        anc_trust,
                        Some(TrustScope::Session | TrustScope::Persistent)
                    ) {
                        self.record_audit(PermissionAuditRecord {
                            audit_id: None,
                            workspace_root: effective_root,
                            action: format!(
                                "{}:subagent_parent_untrusted_denied",
                                runtime_id.as_str()
                            ),
                            scope: PermissionDecision::Deny.as_str().to_owned(),
                            recorded_at_ms: now_epoch_ms(),
                        })
                        .await;
                        return Ok(PermissionDecision::Deny);
                    }

                    let anc_eval = self.evaluator.evaluate(
                        &effective_root,
                        anc_trust,
                        &operation,
                        runtime_decision,
                    );
                    intersected_cap = intersected_cap.intersect(anc_eval.decision);
                    effective_ancestor_trust = anc_trust;
                }

                let child_own_trust = self.effective_trust(&session_id, &effective_root).await?;
                let bounded_trust = match child_own_trust {
                    Some(TrustScope::Denied) => Some(TrustScope::Denied),
                    _ => effective_ancestor_trust,
                };
                (bounded_trust, Some(intersected_cap))
            } else {
                (
                    self.effective_trust(&session_id, &effective_root).await?,
                    None,
                )
            };

            let mut eval =
                self.evaluator
                    .evaluate(&effective_root, trust, &operation, runtime_decision);
            if let Some(parent_cap) = parent_decision_cap {
                eval.decision = eval.decision.intersect(parent_cap);
            }
            if unicode_audit.has_warnings() {
                eval.decision = eval.decision.intersect(PermissionDecision::Ask);
                if let Some(ref banner) = unicode_warning {
                    eval.reason = format!("{}; {banner}", eval.reason);
                }
            }

            // Hard denials (sudo, personal credentials, `.git` writes, AF_UNIX, deny rules, denied workspace) are never escalated.
            if eval.decision == PermissionDecision::Deny {
                let audit_action = match &eval.matched_rule {
                    Some(rule) => format!(
                        "{}:{}:rule={}",
                        runtime_id.as_str(),
                        eval.category.as_str(),
                        rule.rule_id
                    ),
                    None => format!("{}:{}", runtime_id.as_str(), eval.category.as_str()),
                };
                self.record_audit(PermissionAuditRecord {
                    audit_id: None,
                    workspace_root: effective_root,
                    action: audit_action,
                    scope: PermissionDecision::Deny.as_str().to_owned(),
                    recorded_at_ms: now_epoch_ms(),
                })
                .await;
                return Ok(PermissionDecision::Deny);
            }

            // Lazy initial workspace trust dialog on first mediated operation when untrusted.
            // Subagents never prompt to expand workspace trust beyond their parent.
            if !is_subagent && trust.is_none() && eval.decision == PermissionDecision::Ask {
                trust = self
                    .prompt_lazy_workspace_trust(&session_id, &effective_root, &runtime_id)
                    .await?;
                eval =
                    self.evaluator
                        .evaluate(&effective_root, trust, &operation, runtime_decision);
                if unicode_audit.has_warnings() {
                    eval.decision = eval.decision.intersect(PermissionDecision::Ask);
                    if let Some(ref banner) = unicode_warning {
                        eval.reason = format!("{}; {banner}", eval.reason);
                    }
                }
            }

            let final_decision = match eval.decision {
                PermissionDecision::Allow => PermissionDecision::Allow,
                PermissionDecision::Deny => PermissionDecision::Deny,
                PermissionDecision::Ask => {
                    if trust.is_none() {
                        // User cancelled or failed to grant workspace trust.
                        PermissionDecision::Deny
                    } else {
                        self.prompt_operation_escalation(OperationEscalation {
                            session_id: &session_id,
                            root: &effective_root,
                            runtime_id: &runtime_id,
                            operation: &operation,
                            category: eval.category,
                            reason: &eval.reason,
                            unicode_warning: unicode_warning.as_deref(),
                        })
                        .await
                    }
                }
            };

            let audit_action = match &eval.matched_rule {
                Some(rule) => format!(
                    "{}:{}:rule={}",
                    runtime_id.as_str(),
                    eval.category.as_str(),
                    rule.rule_id
                ),
                None => format!("{}:{}", runtime_id.as_str(), eval.category.as_str()),
            };
            let audited = self
                .record_audit(PermissionAuditRecord {
                    audit_id: None,
                    workspace_root: effective_root,
                    action: audit_action,
                    scope: final_decision.as_str().to_owned(),
                    recorded_at_ms: now_epoch_ms(),
                })
                .await;

            if !audited && requires_permission_audit(&operation, eval.category) {
                return Ok(PermissionDecision::Deny);
            }
            Ok(final_decision)
        })
    }

    fn read_file(
        &self,
        session_id: SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        runtime_id: RuntimeId,
        path: String,
    ) -> BoxFuture<'_, Result<String, CoreError>> {
        Box::pin(async move {
            let effective_root = self
                .resolve_effective_root(&session_id, &workspace_root, &path)
                .await;
            let decision = self
                .authorize_operation(
                    session_id.clone(),
                    effective_root.clone(),
                    runtime_id,
                    OperationKind::FilesystemRead { path: path.clone() },
                    PermissionDecision::Allow,
                )
                .await?;
            if decision != PermissionDecision::Allow {
                return Err(CoreError::PermissionDenied(format!(
                    "read denied for '{path}'"
                )));
            }

            if self.permissions_cfg.fs_backend == FsBackend::Client
                && let Some(delegate) = &self.client_fs
                && let Some(content) = delegate
                    .try_read_text_file(session_id, effective_root.clone(), path.clone())
                    .await?
            {
                return Ok(content);
            }

            let max_bytes = self.limits.max_tool_output_bytes;
            let raw = tokio::task::spawn_blocking(move || {
                let sandbox = WorkspaceSandbox::open(effective_root)?;
                sandbox.read_text_file(&path, max_bytes)
            })
            .await
            .map_err(|err| CoreError::Runtime(format!("sandbox read task failed: {err}")))??;

            Ok(self.redactor.redact(&raw))
        })
    }

    fn write_file(
        &self,
        session_id: SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        runtime_id: RuntimeId,
        path: String,
        content: String,
    ) -> BoxFuture<'_, Result<(), CoreError>> {
        Box::pin(async move {
            let effective_root = self
                .resolve_effective_root(&session_id, &workspace_root, &path)
                .await;
            if targets_git_metadata(&path) {
                self.record_audit(PermissionAuditRecord {
                    audit_id: None,
                    workspace_root: effective_root,
                    action: format!("{}:git_metadata_write_blocked", runtime_id.as_str()),
                    scope: PermissionDecision::Deny.as_str().to_owned(),
                    recorded_at_ms: now_epoch_ms(),
                })
                .await;
                return Err(CoreError::PermissionDenied(format!(
                    "write denied for protected Git metadata path '{path}'"
                )));
            }
            // Reject intra-workspace symlinks before rule evaluation so an alias
            // (`x -> .git/hooks/post-checkout` or `x -> Cargo.lock`) cannot bypass
            // `.git` write protection or declarative `fs_write` deny globs.
            if path_contains_symlink_under_root(&effective_root, &path) {
                self.record_audit(PermissionAuditRecord {
                    audit_id: None,
                    workspace_root: effective_root,
                    action: format!("{}:symlink_write_blocked", runtime_id.as_str()),
                    scope: PermissionDecision::Deny.as_str().to_owned(),
                    recorded_at_ms: now_epoch_ms(),
                })
                .await;
                return Err(CoreError::PermissionDenied(format!(
                    "write denied through symlink path '{path}'"
                )));
            }

            let decision = self
                .authorize_operation(
                    session_id.clone(),
                    effective_root.clone(),
                    runtime_id,
                    OperationKind::FilesystemWrite { path: path.clone() },
                    PermissionDecision::Allow,
                )
                .await?;
            if decision != PermissionDecision::Allow {
                return Err(CoreError::PermissionDenied(format!(
                    "write denied for '{path}'"
                )));
            }

            if self.permissions_cfg.fs_backend == FsBackend::Client
                && let Some(delegate) = &self.client_fs
                && delegate
                    .try_write_text_file(
                        session_id,
                        effective_root.clone(),
                        path.clone(),
                        content.clone(),
                    )
                    .await?
                    .is_some()
            {
                return Ok(());
            }

            let max_bytes = self.limits.max_message_bytes;
            tokio::task::spawn_blocking(move || {
                let sandbox = WorkspaceSandbox::open(effective_root)?;
                sandbox.write_text_file(&path, &content, max_bytes)
            })
            .await
            .map_err(|err| CoreError::Runtime(format!("sandbox write task failed: {err}")))?
        })
    }

    fn run_command(
        &self,
        session_id: SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        runtime_id: RuntimeId,
        command: String,
        args: Vec<String>,
    ) -> BoxFuture<'_, Result<MediatedCommandOutput, CoreError>> {
        Box::pin(async move {
            let decision = self
                .authorize_operation(
                    session_id.clone(),
                    workspace_root.clone(),
                    runtime_id,
                    OperationKind::TerminalCommand {
                        command: command.clone(),
                        args: args.clone(),
                    },
                    PermissionDecision::Allow,
                )
                .await?;
            if decision != PermissionDecision::Allow {
                return Err(CoreError::PermissionDenied(format!(
                    "command denied: '{command}'"
                )));
            }

            let seq = self.prompt_seq.fetch_add(1, Ordering::Relaxed);
            let call_id = format!("sandbox-cmd-{seq}");
            let terminal_id = format!("nexus-term-{seq}");
            let caps = *self.client_capabilities.read().await;
            let redactor = self.redactor.snapshot();

            let mut out = run_sandbox_command_with_live_terminal(LiveTerminalRunParams {
                caps,
                out_tx: &self.out_tx,
                session_id: &session_id,
                workspace_root: &workspace_root,
                call_id: &call_id,
                terminal_id: &terminal_id,
                command: &command,
                args: &args,
                timeout: DEFAULT_COMMAND_TIMEOUT,
                max_output_bytes: self.limits.max_tool_output_bytes,
                max_stream_bytes: self.limits.max_terminal_stream_bytes,
                redactor: &redactor,
            })
            .await?;
            out.output = redactor.redact(&out.output);
            Ok(out)
        })
    }

    fn request_elicitation(
        &self,
        session_id: SessionId,
        _runtime_id: RuntimeId,
        params: Value,
    ) -> BoxFuture<'_, Result<Value, CoreError>> {
        Box::pin(async move {
            self.elicitation_broker
                .create_elicitation(&session_id, params)
                .await
        })
    }
}

fn audit_operation_for_confusables(operation: &OperationKind) -> UnicodeAuditReport {
    match operation {
        OperationKind::FilesystemRead { path } | OperationKind::FilesystemWrite { path } => {
            audit_text_for_confusables(path)
        }
        OperationKind::TerminalCommand { command, args } => audit_segments_for_confusables(
            std::iter::once(command.as_str()).chain(args.iter().map(String::as_str)),
        ),
        OperationKind::McpTool {
            server_name,
            tool_name,
            ..
        } => audit_segments_for_confusables([server_name.as_str(), tool_name.as_str()]),
    }
}

fn path_contains_symlink_under_root(
    workspace_root: &CanonicalWorkspaceRoot,
    raw_path: &str,
) -> bool {
    let input = Path::new(raw_path);
    if input
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return false;
    }
    let root_path = Path::new(workspace_root.as_str());
    let rel: PathBuf = if input.is_absolute() {
        let Ok(stripped) = input.strip_prefix(root_path) else {
            return false;
        };
        stripped.to_path_buf()
    } else {
        input.to_path_buf()
    };

    let mut cur = root_path.to_path_buf();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            if let Ok(meta) = std::fs::symlink_metadata(&cur)
                && meta.file_type().is_symlink()
            {
                return true;
            }
        }
    }
    false
}

fn format_prompt_argv(command: &str, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push(format_prompt_token(command));
    for arg in args {
        parts.push(format_prompt_token(arg));
    }
    parts.join(" ")
}

fn format_prompt_token(token: &str) -> String {
    let escaped = escape_for_prompt_title(token);
    if escaped.is_empty()
        || escaped
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '\''))
    {
        format!("\"{}\"", escaped.replace('"', "\\\""))
    } else {
        escaped
    }
}

fn describe_operation(
    operation: &OperationKind,
    category: OperationCategory,
    runtime_id: &RuntimeId,
    reason: &str,
    unicode_warning: Option<&str>,
) -> (String, ToolKind, Value) {
    let (base_title, kind, mut raw_input) = match operation {
        OperationKind::FilesystemRead { path } => {
            let safe_path = escape_for_prompt_title(path);
            let prefix = if category == OperationCategory::FilesystemOutsideWorkspace {
                "Read outside workspace"
            } else {
                "Read workspace file"
            };
            (
                format!("{prefix}: {safe_path}"),
                ToolKind::Read,
                serde_json::json!({ "path": path, "runtime": runtime_id.as_str(), "reason": reason }),
            )
        }
        OperationKind::FilesystemWrite { path } => {
            let safe_path = escape_for_prompt_title(path);
            let prefix = if category == OperationCategory::FilesystemOutsideWorkspace {
                "Write outside workspace"
            } else {
                "Write workspace file"
            };
            (
                format!("{prefix}: {safe_path}"),
                ToolKind::Edit,
                serde_json::json!({ "path": path, "runtime": runtime_id.as_str(), "reason": reason }),
            )
        }
        OperationKind::TerminalCommand { command, args } => (
            format!("Execute command: {}", format_prompt_argv(command, args)),
            ToolKind::Execute,
            serde_json::json!({ "command": command, "args": args, "runtime": runtime_id.as_str(), "reason": reason }),
        ),
        OperationKind::McpTool {
            server_name,
            tool_name,
            ..
        } => (
            format!(
                "MCP tool '{}' ({})",
                escape_for_prompt_title(tool_name),
                escape_for_prompt_title(server_name)
            ),
            ToolKind::Other,
            serde_json::json!({ "server": server_name, "tool": tool_name, "runtime": runtime_id.as_str(), "reason": reason }),
        ),
    };

    if let Some(warning) = unicode_warning {
        if let Some(obj) = raw_input.as_object_mut() {
            obj.insert(
                "unicodeWarning".to_owned(),
                Value::String(warning.to_owned()),
            );
        }
        return (
            format!("[WARNING: {warning}] {base_title}"),
            kind,
            raw_input,
        );
    }

    (base_title, kind, raw_input)
}

struct OperationEscalation<'a> {
    session_id: &'a SessionId,
    root: &'a CanonicalWorkspaceRoot,
    runtime_id: &'a RuntimeId,
    operation: &'a OperationKind,
    category: OperationCategory,
    reason: &'a str,
    unicode_warning: Option<&'a str>,
}

fn short_op_label(operation: &OperationKind) -> String {
    match operation {
        OperationKind::FilesystemRead { .. } => "fs_read".to_owned(),
        OperationKind::FilesystemWrite { .. } => "fs_write".to_owned(),
        OperationKind::TerminalCommand { command, .. } => format!("cmd:{command}"),
        OperationKind::McpTool { tool_name, .. } => format!("mcp:{tool_name}"),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};
    use std::sync::Mutex;

    use tracing::instrument::WithSubscriber;

    use super::*;

    #[derive(Clone, Default)]
    struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

    impl Write for CapturedLogs {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .map_err(|_| io::Error::other("log capture lock poisoned"))?
                .write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn audit_storage_failure_blocks_mutations_and_redacts_the_warning()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
        let db_path = temp.path().join("audit.sqlite");
        let store = AsyncSqliteStore::open(&db_path).await?;
        let redactor = SharedRedactor::default();
        redactor.register("stage5-injected-audit-secret".into());
        let connection = rusqlite::Connection::open(db_path)?;
        connection.execute_batch(
            "CREATE TRIGGER fail_audit BEFORE INSERT ON permission_audit
             BEGIN SELECT RAISE(ABORT, 'stage5-injected-audit-secret'); END;",
        )?;
        let (out_tx, _out_rx) = mpsc::channel(1);
        let rpc = Arc::new(OutboundClientRpc::new(out_tx.clone()));
        let client_capabilities = Arc::new(RwLock::new(NegotiatedClientCapabilities::default()));
        let elicitation_broker = Arc::new(ElicitationBroker::new(
            Arc::clone(&rpc),
            out_tx.clone(),
            Arc::clone(&client_capabilities),
            redactor.clone(),
        ));
        let manager = WorkspacePermissionManager::new(PermissionManagerInit {
            permissions_cfg: PermissionsConfig::default(),
            workspace_cfg: WorkspaceConfig::default(),
            limits: PayloadLimits::default(),
            store,
            redactor,
            rpc,
            out_tx,
            client_capabilities,
            client_fs: None,
            elicitation_broker,
        });

        let session_id = SessionId::new("audit-test")?;
        let runtime_id = RuntimeId::new("audit-test")?;
        manager
            .session_trusts
            .write()
            .await
            .insert((session_id.clone(), root.clone()), TrustScope::Session);
        let logs = CapturedLogs::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_writer(move || writer.clone())
            .finish();
        async {
            let write = manager
                .write_file(
                    session_id.clone(),
                    root.clone(),
                    runtime_id.clone(),
                    "blocked.txt".to_owned(),
                    "would mutate the workspace".to_owned(),
                )
                .await;
            assert!(matches!(write, Err(CoreError::PermissionDenied(_))));
            assert!(!temp.path().join("blocked.txt").exists());

            let cmd = manager
                .run_command(
                    session_id.clone(),
                    root.clone(),
                    runtime_id.clone(),
                    "cargo".to_owned(),
                    vec!["check".to_owned()],
                )
                .await;
            assert!(matches!(cmd, Err(CoreError::PermissionDenied(_))));

            let read = manager
                .authorize_operation(
                    session_id,
                    root,
                    runtime_id,
                    OperationKind::TerminalCommand {
                        command: "git".to_owned(),
                        args: vec!["status".to_owned()],
                    },
                    PermissionDecision::Allow,
                )
                .await?;
            assert_eq!(read, PermissionDecision::Allow);
            Ok::<_, CoreError>(())
        }
        .with_subscriber(subscriber)
        .await?;
        let captured = logs
            .0
            .lock()
            .map_err(|_| io::Error::other("log capture lock poisoned"))?;
        let captured = std::str::from_utf8(&captured)?;
        assert_eq!(
            captured
                .matches("permission audit persistence failed")
                .count(),
            3
        );
        assert!(captured.contains("[REDACTED]"), "{captured}");
        assert!(
            !captured.contains("stage5-injected-audit-secret"),
            "{captured}"
        );
        Ok(())
    }
}
