// SPDX-License-Identifier: AGPL-3.0-only

//! Runtime host authorization and sandboxed filesystem and terminal operations.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;

use kat0_nexus_core::config::FsBackend;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, OperationCategory, OperationKind, PermissionAuditRecord,
    PermissionDecision, PolicyEvaluation, StepOutputScope, TrustScope, targets_git_metadata,
};
use kat0_nexus_core::runtime::{BoxFuture, MediatedCommandOutput, RuntimeHostMediator};
use kat0_nexus_core::session::{RuntimeId, SessionId};
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_core::unicode::{
    UnicodeAuditReport, audit_command_segments_for_confusables, audit_segments_for_confusables,
    audit_text_for_confusables,
};
use kat0_nexus_runtimes::WorkspaceSandbox;
use serde_json::Value;

use crate::redaction::redact_async;
use crate::terminal_output::normalize_for_model;
use crate::terminal_stream::{LiveTerminalRunParams, run_sandbox_command_with_live_terminal};

use super::WorkspacePermissionManager;
use super::denial::{AuthorizationHalt, PolicyDenial};
use super::prompts::{OperationEscalation, short_op_label};
use super::step_outputs::resolve_inside;

const CREDENTIAL_ACCESS_CATEGORY: &str = "personal_credential_access";
const CREDENTIAL_ACCESS_REASON: &str = "the path resolves to a protected credential location";

pub(super) fn requires_permission_audit(
    operation: &OperationKind,
    category: OperationCategory,
) -> bool {
    matches!(
        operation,
        OperationKind::FilesystemWrite { .. } | OperationKind::NetworkAccess { .. }
    ) || (matches!(operation, OperationKind::TerminalCommand { .. })
        && category != OperationCategory::GitRead)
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
            let outcome = self
                .resolve_authorization(
                    &session_id,
                    workspace_root,
                    &runtime_id,
                    &operation,
                    runtime_decision,
                )
                .await;
            match outcome {
                Ok(decision) => Ok(decision),
                Err(AuthorizationHalt::Blocked(denial)) => {
                    self.notify_denial(&session_id, &denial).await;
                    Ok(PermissionDecision::Deny)
                }
                Err(AuthorizationHalt::Failed(error)) => {
                    let denial = PolicyDenial::new(
                        "authorization_failed",
                        "the operation could not be authorized because of an internal error",
                    );
                    self.notify_denial(&session_id, &denial).await;
                    Err(error)
                }
            }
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
            // Captured before authorizing, so a later revocation cannot turn an approved
            // step output into a regular read.
            let step_outputs = self.step_output_scope(&session_id, &runtime_id).await;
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

            if let Some(scope) = step_outputs
                && let Some((directory, output)) = scope.read_target(&path)
            {
                return self.read_scoped_output(&scope, directory, output).await;
            }

            if let Some(content) = self
                .try_client_fs_read(session_id, effective_root.clone(), path.clone())
                .await?
            {
                return Ok(content);
            }

            let max_bytes = self.limits.max_tool_output_bytes;
            let credential_roots = self.credential_roots.clone();
            let raw = tokio::task::spawn_blocking(move || {
                let sandbox =
                    WorkspaceSandbox::open_with_credential_roots(effective_root, credential_roots)?;
                sandbox.read_text_file(&path, max_bytes)
            })
            .await
            .map_err(|err| CoreError::Runtime(format!("sandbox read task failed: {err}")))??;

            Ok(redact_async(self.redactor.snapshot(), raw).await)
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

            if self
                .try_client_fs_write(
                    session_id,
                    effective_root.clone(),
                    path.clone(),
                    content.clone(),
                )
                .await?
            {
                return Ok(());
            }

            let max_bytes = self.limits.max_message_bytes;
            let credential_roots = self.credential_roots.clone();
            tokio::task::spawn_blocking(move || {
                let sandbox =
                    WorkspaceSandbox::open_with_credential_roots(effective_root, credential_roots)?;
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
        output_byte_limit: Option<usize>,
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

            let host_limit = self.limits.max_tool_output_bytes;
            let max_output_bytes = output_byte_limit.unwrap_or(host_limit).min(host_limit);
            let output = run_sandbox_command_with_live_terminal(LiveTerminalRunParams {
                caps,
                workspace_root: &workspace_root,
                call_id: &call_id,
                terminal_id: &terminal_id,
                command: &command,
                args: &args,
                timeout: self.command_timeout,
                max_output_bytes,
                suffix_only: output_byte_limit.is_some(),
                redactor: &redactor,
            })
            .await?;
            Ok(normalize_for_model(
                output,
                redactor,
                max_output_bytes,
                output_byte_limit.is_some(),
            )
            .await)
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

struct AuthContext<'a> {
    session_id: &'a SessionId,
    effective_root: &'a CanonicalWorkspaceRoot,
    runtime_id: &'a RuntimeId,
    operation: &'a OperationKind,
    runtime_decision: PermissionDecision,
    /// Exception of the requesting session, never the one of an ancestor.
    step_outputs: Option<&'a StepOutputScope>,
}

impl WorkspacePermissionManager {
    /// Decides a mediated operation.
    ///
    /// `Ok(Deny)` means that the user rejected it in a dialog. Every denial
    /// without a user answer is an [`AuthorizationHalt`], so the caller can
    /// make it visible in a single place.
    async fn resolve_authorization(
        &self,
        session_id: &SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        runtime_id: &RuntimeId,
        operation: &OperationKind,
        runtime_decision: PermissionDecision,
    ) -> Result<PermissionDecision, AuthorizationHalt> {
        // 0. Deterministic Unicode confusable / Trojan Source guard runs before any prompt.
        let unicode_audit = audit_operation_for_confusables(operation);
        if unicode_audit.is_denied() {
            return Err(self
                .deny_unicode_confusable(workspace_root, runtime_id, operation, &unicode_audit)
                .await
                .into());
        }
        let unicode_warning = unicode_audit.format_banner();

        // Resolve the exact owning root within this session's multi-root set
        // without inheriting trust from `primary`.
        let effective_root = self
            .resolve_operation_root(session_id, workspace_root, operation)
            .await;
        let step_outputs = self.step_output_scope(session_id, runtime_id).await;
        let step_reads = step_outputs
            .as_ref()
            .map(|scope| scope.referenced_paths(operation))
            .unwrap_or_default();
        match operation {
            OperationKind::FilesystemWrite { path } => {
                self.check_write_preconditions(&effective_root, runtime_id, path)
                    .await?;
            }
            OperationKind::FilesystemRead { path } if step_reads.is_empty() => {
                self.check_credential_access(&effective_root, runtime_id, path)
                    .await?;
            }
            _ => {
                if let Some(scope) = &step_outputs
                    && !resolve_inside(scope, &step_reads).await
                {
                    return Err(self
                        .block_credential_access(&effective_root, runtime_id)
                        .await
                        .into());
                }
            }
        }

        let ctx = AuthContext {
            session_id,
            effective_root: &effective_root,
            runtime_id,
            operation,
            runtime_decision,
            step_outputs: step_outputs.as_ref(),
        };

        let ancestors = self.collect_ancestor_chain(session_id).await;
        let is_subagent = !ancestors.is_empty();
        let (mut trust, parent_decision_cap) = self.resolve_trust_and_cap(&ctx, &ancestors).await?;

        let mut eval = self.evaluate_with_warnings(
            &ctx,
            trust,
            parent_decision_cap,
            unicode_audit.has_warnings(),
            unicode_warning.as_deref(),
        );

        // Hard denials (sudo, personal credentials, `.git` writes, AF_UNIX, deny rules, denied workspace) are never escalated.
        if eval.decision == PermissionDecision::Deny {
            self.record_eval_audit(&effective_root, runtime_id, &eval, PermissionDecision::Deny)
                .await;
            return Err(PolicyDenial::from(&eval).into());
        }

        // Lazy initial workspace trust dialog on first mediated operation when untrusted.
        // Subagents never prompt to expand workspace trust beyond their parent.
        if should_prompt_lazy_trust(is_subagent, trust, eval.decision) {
            let answer = self
                .prompt_lazy_workspace_trust(session_id, &effective_root, runtime_id)
                .await;
            if matches!(answer, Err(AuthorizationHalt::Blocked(_))) {
                self.record_eval_audit(
                    &effective_root,
                    runtime_id,
                    &eval,
                    PermissionDecision::Deny,
                )
                .await;
            }
            trust = answer?;
            eval = self.evaluate_with_warnings(
                &ctx,
                trust,
                None,
                unicode_audit.has_warnings(),
                unicode_warning.as_deref(),
            );
        }

        let mut outcome = self
            .resolve_final_decision(&ctx, &eval, trust, unicode_warning.as_deref())
            .await;
        // The disk or the active native session may have changed while a dialog was open.
        if let Some(scope) = &step_outputs
            && !step_reads.is_empty()
            && matches!(outcome, Ok(PermissionDecision::Allow))
            && !(self
                .step_output_scope(session_id, runtime_id)
                .await
                .as_ref()
                == Some(scope)
                && resolve_inside(scope, &step_reads).await)
        {
            outcome = Err(PolicyDenial::new(
                CREDENTIAL_ACCESS_CATEGORY,
                CREDENTIAL_ACCESS_REASON,
            ));
        }
        let recorded = *outcome.as_ref().unwrap_or(&PermissionDecision::Deny);
        let audited = self
            .record_eval_audit(&effective_root, runtime_id, &eval, recorded)
            .await;

        let decision = outcome?;
        if decision == PermissionDecision::Allow
            && !audited
            && requires_permission_audit(operation, eval.category)
        {
            return Err(PolicyDenial::audit_unavailable().into());
        }
        Ok(decision)
    }

    async fn deny_unicode_confusable(
        &self,
        workspace_root: CanonicalWorkspaceRoot,
        runtime_id: &RuntimeId,
        operation: &OperationKind,
        unicode_audit: &UnicodeAuditReport,
    ) -> PolicyDenial {
        tracing::warn!(
            runtime = %runtime_id,
            op = %short_op_label(operation),
            banner = ?unicode_audit.format_banner(),
            "hard-denied operation containing Trojan Source bidi or invisible Unicode characters"
        );
        let action = format!(
            "{}:unicode_confusable_denied:{}",
            runtime_id.as_str(),
            short_op_label(operation)
        );
        self.record_denied_audit(workspace_root, action).await;
        PolicyDenial::new(
            "unicode_confusable_denied",
            "the operation contains hidden or bidirectional Unicode characters",
        )
    }

    /// Audits a block that happens before policy evaluation and describes it.
    async fn block_operation(
        &self,
        root: &CanonicalWorkspaceRoot,
        runtime_id: &RuntimeId,
        category: &'static str,
        reason: &'static str,
    ) -> PolicyDenial {
        let action = format!("{}:{category}", runtime_id.as_str());
        self.record_denied_audit(root.clone(), action).await;
        PolicyDenial::new(category, reason)
    }

    async fn resolve_operation_root(
        &self,
        session_id: &SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        operation: &OperationKind,
    ) -> CanonicalWorkspaceRoot {
        match operation {
            OperationKind::FilesystemRead { path } | OperationKind::FilesystemWrite { path } => {
                self.resolve_effective_root(session_id, &workspace_root, path)
                    .await
            }
            _ => workspace_root,
        }
    }

    async fn collect_ancestor_chain(&self, session_id: &SessionId) -> Vec<SessionId> {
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
    }

    async fn resolve_trust_and_cap(
        &self,
        ctx: &AuthContext<'_>,
        ancestors: &[SessionId],
    ) -> Result<(Option<TrustScope>, Option<PermissionDecision>), AuthorizationHalt> {
        if ancestors.is_empty() {
            let trust = self
                .effective_trust(ctx.session_id, ctx.effective_root)
                .await?;
            return Ok((trust, None));
        }
        let (bounded_trust, cap) = self.resolve_subagent_bounds(ctx, ancestors).await?;
        Ok((bounded_trust, Some(cap)))
    }

    /// Subagent privilege intersection (`child_policy ⊆ parent_policy`):
    /// walk the ENTIRE ancestor chain (A -> B -> C); a subagent can never
    /// operate outside any ancestor's registered roots or escalate on an
    /// untrusted/denied root. Fail closed if any ancestor root record is missing.
    async fn resolve_subagent_bounds(
        &self,
        ctx: &AuthContext<'_>,
        ancestors: &[SessionId],
    ) -> Result<(Option<TrustScope>, PermissionDecision), AuthorizationHalt> {
        let mut intersected_cap = PermissionDecision::Allow;
        let mut effective_ancestor_trust = None;

        for anc_id in ancestors {
            let (anc_trust, anc_decision) = self.evaluate_ancestor(ctx, anc_id).await?;
            intersected_cap = intersected_cap.intersect(anc_decision);
            effective_ancestor_trust = anc_trust;
        }

        let child_own_trust = self
            .effective_trust(ctx.session_id, ctx.effective_root)
            .await?;
        let bounded_trust = match child_own_trust {
            Some(TrustScope::Denied) => Some(TrustScope::Denied),
            _ => effective_ancestor_trust,
        };
        Ok((bounded_trust, intersected_cap))
    }

    async fn evaluate_ancestor(
        &self,
        ctx: &AuthContext<'_>,
        anc_id: &SessionId,
    ) -> Result<(Option<TrustScope>, PermissionDecision), AuthorizationHalt> {
        if !self.ancestor_owns_root(anc_id, ctx.effective_root).await {
            return Err(self
                .block_operation(
                    ctx.effective_root,
                    ctx.runtime_id,
                    "subagent_root_escalation_denied",
                    "the subagent cannot leave the workspace roots of its parent",
                )
                .await
                .into());
        }

        let anc_trust = self.effective_trust(anc_id, ctx.effective_root).await?;
        if !is_trusted_scope(anc_trust) {
            return Err(self
                .block_operation(
                    ctx.effective_root,
                    ctx.runtime_id,
                    "subagent_parent_untrusted_denied",
                    "the parent session of the subagent does not trust this workspace",
                )
                .await
                .into());
        }

        let anc_eval = self.evaluator.evaluate_with_step_outputs(
            ctx.effective_root,
            anc_trust,
            ctx.operation,
            ctx.runtime_decision,
            ctx.step_outputs,
        );
        Ok((anc_trust, anc_eval.decision))
    }

    async fn ancestor_owns_root(
        &self,
        anc_id: &SessionId,
        effective_root: &CanonicalWorkspaceRoot,
    ) -> bool {
        let roots_guard = self.session_roots.read().await;
        roots_guard
            .get(anc_id)
            .is_some_and(|roots| roots.resolve_owning_root(effective_root.as_str()).is_some())
    }

    fn evaluate_with_warnings(
        &self,
        ctx: &AuthContext<'_>,
        trust: Option<TrustScope>,
        parent_cap: Option<PermissionDecision>,
        has_unicode_warnings: bool,
        unicode_warning: Option<&str>,
    ) -> PolicyEvaluation {
        let mut eval = self.evaluator.evaluate_with_step_outputs(
            ctx.effective_root,
            trust,
            ctx.operation,
            ctx.runtime_decision,
            ctx.step_outputs,
        );
        if let Some(cap) = parent_cap {
            eval.decision = eval.decision.intersect(cap);
        }
        apply_unicode_warning(&mut eval, has_unicode_warnings, unicode_warning);
        eval
    }

    async fn resolve_final_decision(
        &self,
        ctx: &AuthContext<'_>,
        eval: &PolicyEvaluation,
        trust: Option<TrustScope>,
        unicode_warning: Option<&str>,
    ) -> Result<PermissionDecision, PolicyDenial> {
        match eval.decision {
            PermissionDecision::Allow => Ok(PermissionDecision::Allow),
            PermissionDecision::Deny => Ok(PermissionDecision::Deny),
            PermissionDecision::Ask => {
                if trust.is_none() {
                    // User cancelled or failed to grant workspace trust.
                    return Ok(PermissionDecision::Deny);
                }
                self.prompt_operation_escalation(OperationEscalation {
                    session_id: ctx.session_id,
                    root: ctx.effective_root,
                    runtime_id: ctx.runtime_id,
                    operation: ctx.operation,
                    category: eval.category,
                    reason: &eval.reason,
                    unicode_warning,
                })
                .await
            }
        }
    }

    async fn record_denied_audit(&self, workspace_root: CanonicalWorkspaceRoot, action: String) {
        self.record_audit(PermissionAuditRecord {
            audit_id: None,
            workspace_root,
            action,
            scope: PermissionDecision::Deny.as_str().to_owned(),
            recorded_at_ms: now_epoch_ms(),
        })
        .await;
    }

    async fn record_eval_audit(
        &self,
        effective_root: &CanonicalWorkspaceRoot,
        runtime_id: &RuntimeId,
        eval: &PolicyEvaluation,
        decision: PermissionDecision,
    ) -> bool {
        self.record_audit(PermissionAuditRecord {
            audit_id: None,
            workspace_root: effective_root.clone(),
            action: format_eval_audit_action(runtime_id, eval),
            scope: decision.as_str().to_owned(),
            recorded_at_ms: now_epoch_ms(),
        })
        .await
    }

    async fn resolves_to_credentials(&self, root: &CanonicalWorkspaceRoot, path: &str) -> bool {
        let candidate = Path::new(root.as_str()).join(path);
        match crate::server::resolve_resource_path(&candidate).await {
            Ok(resolved) => resolved
                .to_str()
                .is_none_or(|resolved| self.credential_roots.protects_path(root, resolved)),
            Err(error) => error.kind() != std::io::ErrorKind::NotFound,
        }
    }

    async fn check_credential_access(
        &self,
        effective_root: &CanonicalWorkspaceRoot,
        runtime_id: &RuntimeId,
        path: &str,
    ) -> Result<(), PolicyDenial> {
        if self.resolves_to_credentials(effective_root, path).await {
            return Err(self
                .block_credential_access(effective_root, runtime_id)
                .await);
        }
        Ok(())
    }

    async fn block_credential_access(
        &self,
        root: &CanonicalWorkspaceRoot,
        runtime_id: &RuntimeId,
    ) -> PolicyDenial {
        self.block_operation(
            root,
            runtime_id,
            CREDENTIAL_ACCESS_CATEGORY,
            CREDENTIAL_ACCESS_REASON,
        )
        .await
    }

    async fn check_write_preconditions(
        &self,
        effective_root: &CanonicalWorkspaceRoot,
        runtime_id: &RuntimeId,
        path: &str,
    ) -> Result<(), PolicyDenial> {
        if targets_git_metadata(path) {
            return Err(self
                .block_operation(
                    effective_root,
                    runtime_id,
                    "git_metadata_write_blocked",
                    "protected Git metadata cannot be modified",
                )
                .await);
        }
        // Reject intra-workspace symlinks before rule evaluation so an alias
        // (`x -> .git/hooks/post-checkout` or `x -> Cargo.lock`) cannot bypass
        // `.git` write protection or declarative `fs_write` deny globs.
        if path_contains_symlink(effective_root, path).await {
            return Err(self
                .block_operation(
                    effective_root,
                    runtime_id,
                    "symlink_write_blocked",
                    "writes through symbolic links or parent directory components are not allowed",
                )
                .await);
        }
        self.check_credential_access(effective_root, runtime_id, path)
            .await
    }

    async fn try_client_fs_read(
        &self,
        session_id: SessionId,
        effective_root: CanonicalWorkspaceRoot,
        path: String,
    ) -> Result<Option<String>, CoreError> {
        if self.permissions_cfg.fs_backend != FsBackend::Client {
            return Ok(None);
        }
        let Some(delegate) = &self.client_fs else {
            return Ok(None);
        };
        delegate
            .try_read_text_file(session_id, effective_root, path)
            .await
    }

    async fn try_client_fs_write(
        &self,
        session_id: SessionId,
        effective_root: CanonicalWorkspaceRoot,
        path: String,
        content: String,
    ) -> Result<bool, CoreError> {
        if self.permissions_cfg.fs_backend != FsBackend::Client {
            return Ok(false);
        }
        let Some(delegate) = &self.client_fs else {
            return Ok(false);
        };
        Ok(delegate
            .try_write_text_file(session_id, effective_root, path, content)
            .await?
            .is_some())
    }
}

fn is_trusted_scope(scope: Option<TrustScope>) -> bool {
    matches!(scope, Some(TrustScope::Session | TrustScope::Persistent))
}

fn should_prompt_lazy_trust(
    is_subagent: bool,
    trust: Option<TrustScope>,
    decision: PermissionDecision,
) -> bool {
    !is_subagent && trust.is_none() && decision == PermissionDecision::Ask
}

fn apply_unicode_warning(
    eval: &mut PolicyEvaluation,
    has_warnings: bool,
    unicode_warning: Option<&str>,
) {
    if !has_warnings {
        return;
    }
    eval.decision = eval.decision.intersect(PermissionDecision::Ask);
    if let Some(banner) = unicode_warning {
        eval.reason = format!("{}; {banner}", eval.reason);
    }
}

fn format_eval_audit_action(runtime_id: &RuntimeId, eval: &PolicyEvaluation) -> String {
    match &eval.matched_rule {
        Some(rule) => format!(
            "{}:{}:rule={}",
            runtime_id.as_str(),
            eval.category.as_str(),
            rule.rule_id
        ),
        None => format!("{}:{}", runtime_id.as_str(), eval.category.as_str()),
    }
}

fn audit_operation_for_confusables(operation: &OperationKind) -> UnicodeAuditReport {
    match operation {
        OperationKind::FilesystemRead { path } | OperationKind::FilesystemWrite { path } => {
            audit_text_for_confusables(path)
        }
        OperationKind::TerminalCommand { command, args } => audit_command_segments_for_confusables(
            std::iter::once(command.as_str()).chain(args.iter().map(String::as_str)),
        ),
        OperationKind::NetworkAccess { target } => audit_text_for_confusables(target),
        OperationKind::McpTool {
            server_name,
            tool_name,
            ..
        } => audit_segments_for_confusables([server_name.as_str(), tool_name.as_str()]),
    }
}

async fn path_contains_symlink(root: &CanonicalWorkspaceRoot, raw_path: &str) -> bool {
    let path = Path::new(raw_path);
    if path
        .components()
        .any(|component| component == Component::ParentDir)
    {
        return true;
    }
    let root = Path::new(root.as_str());
    let (mut prefix, relative) = if path.is_absolute() {
        match path.strip_prefix(root) {
            Ok(relative) => (root.to_path_buf(), relative),
            Err(_) => (PathBuf::new(), path),
        }
    } else {
        (root.to_path_buf(), path)
    };
    for component in relative.components() {
        prefix.push(component.as_os_str());
        match tokio::fs::symlink_metadata(&prefix).await {
            Ok(metadata) if metadata.is_symlink() => return true,
            Ok(_) => {}
            Err(error) => return error.kind() != std::io::ErrorKind::NotFound,
        }
    }
    false
}
