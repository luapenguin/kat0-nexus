// SPDX-License-Identifier: AGPL-3.0-only

//! Runtime host authorization and sandboxed filesystem and terminal operations.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;

use kat0_nexus_core::config::FsBackend;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::mcp::validate_mcp_identifier;
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, OperationCategory, OperationKind, PermissionAuditRecord,
    PermissionDecision, PolicyEvaluation, SessionPermissionMode, StepOutputScope, TrustScope,
    targets_git_metadata,
};
use kat0_nexus_core::runtime::{
    BoxFuture, MediatedCommandOutput, RuntimeHostMediator, RuntimePermissionDenial,
};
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
use super::prompts::{OperationDecision, OperationEscalation, short_op_label};
use super::session_grants::GrantKey;
use super::step_outputs::resolve_inside;
use super::ticket::PermissionTicket;

const CREDENTIAL_ACCESS_CATEGORY: &str = "personal_credential_access";
const CREDENTIAL_ACCESS_REASON: &str = "the path resolves to a protected credential location";

pub(super) fn requires_permission_audit(
    operation: &OperationKind,
    category: OperationCategory,
) -> bool {
    matches!(
        operation,
        OperationKind::FilesystemWrite { .. }
            | OperationKind::NetworkAccess { .. }
            | OperationKind::McpTool {
                sensitive: true,
                ..
            }
            | OperationKind::McpTool {
                external_resource: true,
                ..
            }
    ) || (matches!(operation, OperationKind::TerminalCommand { .. })
        && category != OperationCategory::GitRead)
}

impl RuntimeHostMediator for WorkspacePermissionManager {
    fn human_wait_observer(
        &self,
        session_id: &SessionId,
    ) -> Option<std::sync::Arc<dyn kat0_nexus_core::runtime::HumanWaitObserver>> {
        self.rpc.permissions.human_wait_observer(session_id)
    }

    fn broker_message(
        &self,
        session_id: SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        message: Value,
    ) -> BoxFuture<'_, Result<Value, CoreError>> {
        Box::pin(async move {
            let manager = self
                .mcp_manager
                .get()
                .and_then(std::sync::Weak::upgrade)
                .ok_or_else(|| {
                    CoreError::PermissionDenied("host MCP transport unavailable".into())
                })?;
            manager
                .sdk_message(
                    kat0_nexus_core::traits::McpSessionIdentity {
                        session_id,
                        workspace_root,
                    },
                    message,
                )
                .await
        })
    }

    fn notify_runtime_denial(
        &self,
        session_id: SessionId,
        category: RuntimePermissionDenial,
    ) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.notify_denial(&session_id, &category.into()).await })
    }

    fn session_permission_mode(
        &self,
        session_id: SessionId,
    ) -> BoxFuture<'_, SessionPermissionMode> {
        Box::pin(async move {
            self.session_modes
                .read()
                .await
                .get(&session_id)
                .copied()
                .unwrap_or_default()
        })
    }

    fn additional_workspace_root(
        &self,
        session_id: SessionId,
        path: String,
    ) -> BoxFuture<'_, Option<CanonicalWorkspaceRoot>> {
        Box::pin(async move {
            let roots = self.session_roots.read().await;
            roots.get(&session_id)?.resolve_owning_root(&path).cloned()
        })
    }

    fn authorize_operation(
        &self,
        session_id: SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        runtime_id: RuntimeId,
        operation: OperationKind,
        runtime_decision: PermissionDecision,
    ) -> BoxFuture<'_, Result<PermissionDecision, CoreError>> {
        self.authorize_operation_for_call(
            session_id,
            workspace_root,
            runtime_id,
            operation,
            runtime_decision,
            None,
        )
    }

    fn authorize_operation_for_call<'a>(
        &'a self,
        session_id: SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        runtime_id: RuntimeId,
        operation: OperationKind,
        runtime_decision: PermissionDecision,
        tool_call_id: Option<&'a str>,
    ) -> BoxFuture<'a, Result<PermissionDecision, CoreError>> {
        Box::pin(async move {
            let (decision, ticket) = self
                .authorize_ticket(
                    &session_id,
                    workspace_root,
                    &runtime_id,
                    &operation,
                    runtime_decision,
                    tool_call_id,
                )
                .await?;
            if decision == PermissionDecision::Allow
                && ticket
                    .validate(self, &session_id, &ticket.root, &runtime_id, &operation)
                    .await
                    .is_err()
            {
                return Ok(PermissionDecision::Deny);
            }
            Ok(decision)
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
            let operation = OperationKind::FilesystemRead { path: path.clone() };
            let (decision, ticket) = self
                .authorize_ticket(
                    &session_id,
                    workspace_root,
                    &runtime_id,
                    &operation,
                    PermissionDecision::Allow,
                    None,
                )
                .await?;
            let effective_root = ticket.root.clone();
            if decision != PermissionDecision::Allow {
                return Err(CoreError::PermissionDenied(format!(
                    "read denied for '{path}'"
                )));
            }

            if let Some(scope) = &ticket.step_outputs
                && let Some((directory, output)) = scope.read_target(&path)
            {
                ticket
                    .validate(self, &session_id, &effective_root, &runtime_id, &operation)
                    .await?;
                return self.read_scoped_output(scope, directory, output).await;
            }

            if let Some(delegate) = self.client_fs_delegate() {
                ticket
                    .validate(self, &session_id, &effective_root, &runtime_id, &operation)
                    .await?;
                if let Some(content) = delegate
                    .try_read_text_file(session_id.clone(), effective_root.clone(), path.clone())
                    .await?
                {
                    return Ok(content);
                }
            }
            ticket
                .validate(self, &session_id, &effective_root, &runtime_id, &operation)
                .await?;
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
            let operation = OperationKind::FilesystemWrite { path: path.clone() };
            let (decision, ticket) = self
                .authorize_ticket(
                    &session_id,
                    workspace_root,
                    &runtime_id,
                    &operation,
                    PermissionDecision::Allow,
                    None,
                )
                .await?;
            let effective_root = ticket.root.clone();
            if decision != PermissionDecision::Allow {
                return Err(CoreError::PermissionDenied(format!(
                    "write denied for '{path}'"
                )));
            }

            if let Some(delegate) = self.client_fs_delegate() {
                ticket
                    .validate(self, &session_id, &effective_root, &runtime_id, &operation)
                    .await?;
                if delegate
                    .try_write_text_file(
                        session_id.clone(),
                        effective_root.clone(),
                        path.clone(),
                        content.clone(),
                    )
                    .await?
                    .is_some()
                {
                    return Ok(());
                }
            }
            ticket
                .validate(self, &session_id, &effective_root, &runtime_id, &operation)
                .await?;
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
            let operation = OperationKind::TerminalCommand {
                command: command.clone(),
                args: args.clone(),
            };
            let (decision, ticket) = self
                .authorize_ticket(
                    &session_id,
                    workspace_root.clone(),
                    &runtime_id,
                    &operation,
                    PermissionDecision::Allow,
                    None,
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
            ticket
                .validate(self, &session_id, &workspace_root, &runtime_id, &operation)
                .await?;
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
    ticket_id: &'a str,
    session_id: &'a SessionId,
    effective_root: &'a CanonicalWorkspaceRoot,
    runtime_id: &'a RuntimeId,
    operation: &'a OperationKind,
    tool_call_id: Option<&'a str>,
    runtime_decision: PermissionDecision,
    /// Exception of the requesting session, never the one of an ancestor.
    step_outputs: Option<&'a StepOutputScope>,
}

impl WorkspacePermissionManager {
    async fn authorize_ticket<'a>(
        &self,
        session_id: &'a SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        runtime_id: &'a RuntimeId,
        operation: &'a OperationKind,
        runtime_decision: PermissionDecision,
        tool_call_id: Option<&str>,
    ) -> Result<(PermissionDecision, PermissionTicket<'a>), CoreError> {
        let mut ticket =
            PermissionTicket::open(self, session_id, workspace_root, runtime_id, operation).await?;
        let decision = match self
            .resolve_authorization(&mut ticket, runtime_decision, tool_call_id)
            .await
        {
            Ok(decision) => decision,
            Err(AuthorizationHalt::Blocked(denial)) => {
                self.notify_denial(session_id, &denial).await;
                PermissionDecision::Deny
            }
            Err(AuthorizationHalt::Failed(error)) => {
                let denial = PolicyDenial::new(
                    "authorization_failed",
                    "the operation could not be authorized because of an internal error",
                );
                self.notify_denial(session_id, &denial).await;
                return Err(error);
            }
            Err(AuthorizationHalt::ApprovalPersistenceFailed(error)) => {
                let denial = PolicyDenial::approval_persistence_failed();
                self.notify_denial(session_id, &denial).await;
                return Err(error);
            }
        };
        #[cfg(test)]
        if decision == PermissionDecision::Allow
            && let Some(server) = self
                .revoke_after_authorization
                .get()
                .and_then(std::sync::Weak::upgrade)
            && !server.revoke_workspace_hot(&ticket.root).await?
        {
            return Err(CoreError::Runtime(
                "test hook expected a trusted workspace to revoke".into(),
            ));
        }
        Ok((decision, ticket))
    }

    async fn resolve_authorization(
        &self,
        ticket: &mut PermissionTicket<'_>,
        runtime_decision: PermissionDecision,
        tool_call_id: Option<&str>,
    ) -> Result<PermissionDecision, AuthorizationHalt> {
        let session_id = ticket.session;
        let runtime_id = ticket.runtime;
        let operation = ticket.operation;
        let effective_root = &ticket.root;
        // 0. Deterministic Unicode confusable / Trojan Source guard runs before any prompt.
        let unicode_audit = audit_operation_for_confusables(operation);
        if unicode_audit.is_denied() {
            return Err(self
                .deny_unicode_confusable(ticket, &unicode_audit)
                .await
                .into());
        }
        let unicode_warning = unicode_audit.format_banner();

        let step_outputs = ticket.step_outputs.as_ref();
        let step_reads = step_outputs
            .map(|scope| scope.referenced_paths(operation))
            .unwrap_or_default();
        let mut external_alias = None;
        match operation {
            OperationKind::FilesystemWrite { path } => {
                external_alias = self.check_write_preconditions(ticket, path).await?;
                if let Some(canonical) = external_alias.as_ref().and_then(|path| path.to_str())
                    && self
                        .session_roots
                        .read()
                        .await
                        .get(session_id)
                        .is_some_and(|roots| roots.resolve_owning_root(canonical).is_some())
                {
                    return Err(self
                        .block_operation(
                            &ticket.root,
                            ticket.runtime,
                            &ticket.id,
                            "symlink_write_blocked",
                            "the external alias points into a registered workspace",
                        )
                        .await
                        .into());
                }
            }
            OperationKind::FilesystemRead { path } if step_reads.is_empty() => {
                self.check_credential_access(ticket, path).await?;
            }
            _ => {
                if let Some(scope) = step_outputs
                    && !resolve_inside(scope, &step_reads).await
                {
                    return Err(self.block_credential_access(ticket).await.into());
                }
            }
        }

        let ctx = AuthContext {
            ticket_id: &ticket.id,
            session_id,
            effective_root,
            runtime_id,
            operation,
            tool_call_id,
            runtime_decision: if external_alias.is_some() {
                runtime_decision.intersect(PermissionDecision::Ask)
            } else {
                runtime_decision
            },
            step_outputs,
        };

        let ancestors = self.collect_ancestor_chain(session_id).await;
        let is_subagent = !ancestors.is_empty();
        let (mut trust, parent_decision_cap) = self.resolve_trust_and_cap(&ctx, &ancestors).await?;

        let (mut eval, mut grant) = self
            .evaluate_with_warnings(
                &ctx,
                trust,
                parent_decision_cap,
                unicode_audit.has_warnings(),
                unicode_warning.as_deref(),
            )
            .await;

        // Hard denials (sudo, personal credentials, `.git` writes, AF_UNIX, deny rules, denied workspace) are never escalated.
        if eval.decision == PermissionDecision::Deny {
            self.record_eval_audit(&ctx, &eval, PermissionDecision::Deny)
                .await;
            return Err(PolicyDenial::from(&eval).into());
        }

        // Lazy initial workspace trust dialog on first mediated operation when untrusted.
        // Subagents never prompt to expand workspace trust beyond their parent.
        if should_prompt_lazy_trust(is_subagent, trust, eval.decision) {
            let answer = self
                .prompt_lazy_workspace_trust(session_id, effective_root, runtime_id)
                .await;
            if matches!(answer, Err(AuthorizationHalt::Blocked(_))) {
                self.record_eval_audit(&ctx, &eval, PermissionDecision::Deny)
                    .await;
            }
            trust = answer?;
            (eval, grant) = self
                .evaluate_with_warnings(
                    &ctx,
                    trust,
                    None,
                    unicode_audit.has_warnings(),
                    unicode_warning.as_deref(),
                )
                .await;
        }

        let mut outcome = self
            .resolve_final_decision(
                &ctx,
                &eval,
                trust,
                unicode_warning.as_deref(),
                grant.as_ref(),
            )
            .await;
        let prompted = outcome
            .as_ref()
            .is_ok_and(|decision| decision.was_prompted());
        // The disk or the active native session may have changed while a dialog was open.
        if let Some(scope) = step_outputs
            && !step_reads.is_empty()
            && outcome
                .as_ref()
                .is_ok_and(|decision| decision.decision == PermissionDecision::Allow)
            && !(self
                .step_output_scope(session_id, runtime_id)
                .await
                .as_ref()
                == Some(scope)
                && resolve_inside(scope, &step_reads).await)
        {
            if let Ok(mut decision) = outcome {
                decision.close_card(false).await;
            }
            outcome = Err(
                PolicyDenial::new(CREDENTIAL_ACCESS_CATEGORY, CREDENTIAL_ACCESS_REASON)
                    .after_dialog(prompted),
            );
        }
        if outcome
            .as_ref()
            .is_ok_and(|decision| decision.decision == PermissionDecision::Allow)
            && let (Some(approved), OperationKind::FilesystemWrite { path }) =
                (external_alias, operation)
        {
            match self.check_write_preconditions(ticket, path).await {
                Ok(Some(current)) if current == approved => {}
                Ok(_) => {
                    if let Ok(mut decision) = outcome {
                        decision.close_card(false).await;
                    }
                    outcome = Err(PolicyDenial::new(
                        "path_resolution_changed",
                        "the canonical path changed during approval",
                    )
                    .after_dialog(prompted));
                }
                Err(denial) => {
                    if let Ok(mut decision) = outcome {
                        decision.close_card(false).await;
                    }
                    outcome = Err(denial.after_dialog(prompted));
                }
            }
        }
        let recorded = outcome
            .as_ref()
            .map_or(PermissionDecision::Deny, |outcome| {
                if outcome.is_cancelled() {
                    PermissionDecision::Deny
                } else {
                    outcome.decision
                }
            });
        let audited = self.record_eval_audit(&ctx, &eval, recorded).await;

        let mut decision = outcome?;
        if decision.is_cancelled() {
            decision.close_card(false).await;
            return Ok(PermissionDecision::Deny);
        }
        if !audited
            && (decision.for_session
                || decision.decision == PermissionDecision::Allow
                    && requires_permission_audit(operation, eval.category))
        {
            let prompted = decision.was_prompted();
            decision.close_card(false).await;
            return Err(PolicyDenial::audit_unavailable()
                .after_dialog(prompted)
                .into());
        }
        ticket.grant = grant;
        Ok(self.apply_operation_decision(ticket, decision).await)
    }

    async fn deny_unicode_confusable(
        &self,
        ticket: &PermissionTicket<'_>,
        unicode_audit: &UnicodeAuditReport,
    ) -> PolicyDenial {
        let runtime_id = ticket.runtime;
        let operation = ticket.operation;
        tracing::warn!(
            runtime = %runtime_id,
            op = %short_op_label(operation,&self.redactor),
            banner = ?unicode_audit.format_banner(),
            "hard-denied operation containing Trojan Source bidi or invisible Unicode characters"
        );
        let action = format!(
            "{}:unicode_confusable_denied:{}",
            runtime_id.as_str(),
            short_op_label(operation, &self.redactor)
        );
        self.record_denied_audit(&ticket.root, action, &ticket.id)
            .await;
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
        ticket_id: &str,
        category: &'static str,
        reason: &'static str,
    ) -> PolicyDenial {
        let action = format!("{}:{category}", runtime_id.as_str());
        self.record_denied_audit(root, action, ticket_id).await;
        PolicyDenial::new(category, reason)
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
                    ctx.ticket_id,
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
                    ctx.ticket_id,
                    "subagent_parent_untrusted_denied",
                    "the parent session of the subagent does not trust this workspace",
                )
                .await
                .into());
        }

        let mut anc_eval = self.evaluator.evaluate_with_step_outputs(
            ctx.effective_root,
            anc_trust,
            ctx.operation,
            ctx.runtime_decision,
            ctx.step_outputs,
        );
        if let Some(mode) = self.session_modes.read().await.get(anc_id) {
            mode.apply(ctx.operation, &mut anc_eval, false);
        }
        // Ancestors can restrict an MCP call, never grant it to a child.
        if matches!(ctx.operation, OperationKind::McpTool { .. })
            && let Some(key) = session_grant_key(
                ctx.effective_root,
                ctx.runtime_id,
                ctx.operation,
                anc_eval.category,
            )
            .await
            && self
                .session_grants
                .read()
                .await
                .lookup(anc_id, ctx.effective_root, &key)
                == Some(PermissionDecision::Deny)
        {
            anc_eval.decision = PermissionDecision::Deny;
        }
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

    async fn evaluate_with_warnings(
        &self,
        ctx: &AuthContext<'_>,
        trust: Option<TrustScope>,
        parent_cap: Option<PermissionDecision>,
        has_unicode_warnings: bool,
        unicode_warning: Option<&str>,
    ) -> (PolicyEvaluation, Option<GrantKey>) {
        let mut eval = self.evaluator.evaluate_with_step_outputs(
            ctx.effective_root,
            trust,
            ctx.operation,
            ctx.runtime_decision,
            ctx.step_outputs,
        );
        // A raw shell expression cannot prove that its runtime expansion
        // respects a declarative executable denial.
        if ctx.runtime_decision == PermissionDecision::Ask
            && eval.decision != PermissionDecision::Deny
            && matches!(ctx.operation, OperationKind::TerminalCommand { args, .. } if args.is_empty())
            && self
                .permissions_cfg
                .rules
                .deny
                .iter()
                .any(|rule| matches!(rule, kat0_nexus_core::rules::PermissionRule::Exec { .. }))
        {
            eval.decision = PermissionDecision::Deny;
            eval.reason =
                "shell expression cannot be checked against executable deny rules".to_owned();
        }
        let mode = self
            .session_modes
            .read()
            .await
            .get(ctx.session_id)
            .copied()
            .unwrap_or_default();
        let regular_profile_edit = if mode == SessionPermissionMode::AcceptEdits
            && eval.decision == PermissionDecision::Ask
            && parent_cap.is_none()
            && self
                .session_roots
                .read()
                .await
                .get(ctx.session_id)
                .is_some_and(|roots| roots.contains_root(ctx.effective_root))
            && matches!(trust, Some(TrustScope::Session | TrustScope::Persistent))
            && ctx.runtime_decision == PermissionDecision::Allow
            && let OperationKind::FilesystemWrite { path } = ctx.operation
        {
            let path = Path::new(ctx.effective_root.as_str()).join(path);
            match tokio::fs::symlink_metadata(path).await {
                Ok(metadata) => metadata.is_file(),
                Err(error) => error.kind() == std::io::ErrorKind::NotFound,
            }
        } else {
            false
        };
        if mode != SessionPermissionMode::DontAsk {
            mode.apply(ctx.operation, &mut eval, regular_profile_edit);
        }
        // The same eligible key controls lookup, offered options and insertion.
        let candidate = if eval.decision != PermissionDecision::Deny
            && eval.matched_rule.is_none()
            && !has_unicode_warnings
            && ctx.runtime_decision == PermissionDecision::Allow
            && is_trusted_scope(trust)
            && parent_cap.is_none()
            && self.permissions_cfg.profile != "read-only"
            && !self
                .session_parents
                .read()
                .await
                .contains_key(ctx.session_id)
        {
            session_grant_key(
                ctx.effective_root,
                ctx.runtime_id,
                ctx.operation,
                eval.category,
            )
            .await
        } else {
            None
        };
        let grant = if let Some(key) = candidate {
            let grants = self.session_grants.read().await;
            if let Some(grant) = grants.lookup(ctx.session_id, ctx.effective_root, &key) {
                match grant {
                    PermissionDecision::Deny => {
                        eval.decision = PermissionDecision::Deny;
                        eval.reason = "denied for this session".to_owned();
                    }
                    PermissionDecision::Allow if eval.decision == PermissionDecision::Ask => {
                        eval.decision = PermissionDecision::Allow;
                        eval.reason = "allowed for this session".to_owned();
                    }
                    PermissionDecision::Allow | PermissionDecision::Ask => {}
                }
            }
            Some(key)
        } else {
            None
        };
        if let Some(cap) = parent_cap {
            eval.decision = eval.decision.intersect(cap);
        }
        apply_unicode_warning(&mut eval, has_unicode_warnings, unicode_warning);
        if mode == SessionPermissionMode::DontAsk {
            mode.apply(ctx.operation, &mut eval, false);
        }
        (eval, grant)
    }

    async fn resolve_final_decision<'a>(
        &'a self,
        ctx: &AuthContext<'a>,
        eval: &PolicyEvaluation,
        trust: Option<TrustScope>,
        unicode_warning: Option<&str>,
        grant_key: Option<&GrantKey>,
    ) -> Result<OperationDecision<'a>, PolicyDenial> {
        match eval.decision {
            PermissionDecision::Allow => {
                Ok(OperationDecision::immediate(PermissionDecision::Allow))
            }
            PermissionDecision::Deny => Ok(OperationDecision::immediate(PermissionDecision::Deny)),
            PermissionDecision::Ask => {
                if trust.is_none() {
                    // User cancelled or failed to grant workspace trust.
                    return Ok(OperationDecision::immediate(PermissionDecision::Deny));
                }
                self.prompt_operation_escalation(OperationEscalation {
                    ticket_id: ctx.ticket_id,
                    session_id: ctx.session_id,
                    root: ctx.effective_root,
                    runtime_id: ctx.runtime_id,
                    operation: ctx.operation,
                    category: eval.category,
                    reason: &eval.reason,
                    grant_key,
                    tool_call_id: ctx.tool_call_id,
                    unicode_warning,
                })
                .await
            }
        }
    }

    async fn record_denied_audit(
        &self,
        root: &CanonicalWorkspaceRoot,
        mut action: String,
        ticket_id: &str,
    ) {
        action.push_str(":ticket=");
        action.push_str(ticket_id);
        self.record_audit(PermissionAuditRecord {
            audit_id: None,
            workspace_root: root.clone(),
            action,
            scope: PermissionDecision::Deny.as_str().to_owned(),
            recorded_at_ms: now_epoch_ms(),
        })
        .await;
    }

    async fn record_eval_audit(
        &self,
        ctx: &AuthContext<'_>,
        eval: &PolicyEvaluation,
        decision: PermissionDecision,
    ) -> bool {
        self.record_audit(PermissionAuditRecord {
            audit_id: None,
            workspace_root: ctx.effective_root.clone(),
            action: self.format_eval_audit_action(ctx, eval),
            scope: decision.as_str().to_owned(),
            recorded_at_ms: now_epoch_ms(),
        })
        .await
    }

    async fn check_credential_access(
        &self,
        ticket: &PermissionTicket<'_>,
        path: &str,
    ) -> Result<(), PolicyDenial> {
        let effective_root = &ticket.root;
        let candidate = Path::new(effective_root.as_str()).join(path);
        let resolved = match crate::server::resolve_resource_path(&candidate).await {
            Ok(resolved) => resolved,
            Err(error) => {
                let (category, reason) = match error.kind() {
                    std::io::ErrorKind::PermissionDenied => (
                        "path_resolution_permission_denied",
                        "permission denied while resolving the path",
                    ),
                    std::io::ErrorKind::NotFound => (
                        "path_resolution_not_found",
                        "a path component or symbolic link target could not be found",
                    ),
                    _ => ("path_resolution_failed", "the path could not be resolved"),
                };
                return Err(self
                    .block_operation(&ticket.root, ticket.runtime, &ticket.id, category, reason)
                    .await);
            }
        };
        if resolved
            .to_str()
            .is_none_or(|path| self.credential_roots.protects_path(effective_root, path))
        {
            return Err(self.block_credential_access(ticket).await);
        }
        Ok(())
    }

    async fn block_credential_access(&self, ticket: &PermissionTicket<'_>) -> PolicyDenial {
        self.block_operation(
            &ticket.root,
            ticket.runtime,
            &ticket.id,
            CREDENTIAL_ACCESS_CATEGORY,
            CREDENTIAL_ACCESS_REASON,
        )
        .await
    }

    async fn check_write_preconditions(
        &self,
        ticket: &PermissionTicket<'_>,
        path: &str,
    ) -> Result<Option<PathBuf>, PolicyDenial> {
        let effective_root = &ticket.root;
        if targets_git_metadata(path) {
            return Err(self
                .block_operation(
                    &ticket.root,
                    ticket.runtime,
                    &ticket.id,
                    "git_metadata_write_blocked",
                    "protected Git metadata cannot be modified",
                )
                .await);
        }
        self.check_credential_access(ticket, path).await?;
        // Reject intra-workspace symlinks before rule evaluation so an alias
        // (`x -> .git/hooks/post-checkout` or `x -> Cargo.lock`) cannot bypass
        // `.git` write protection or declarative `fs_write` deny globs.
        let alias = if let Some((prefix, target)) =
            external_system_alias(effective_root, Path::new(path))
            && tokio::fs::symlink_metadata(prefix)
                .await
                .is_ok_and(|metadata| metadata.is_symlink())
        {
            Some(target)
        } else {
            None
        };
        let checked_path = alias
            .as_ref()
            .and_then(|path| path.to_str())
            .unwrap_or(path);
        if path_contains_symlink(effective_root, checked_path).await {
            return Err(self
                .block_operation(
                    &ticket.root,
                    ticket.runtime,
                    &ticket.id,
                    "symlink_write_blocked",
                    "writes through symbolic links or parent directory components are not allowed",
                )
                .await);
        }
        if let Some(expected) = &alias {
            let resolved = crate::server::resolve_resource_path(Path::new(path)).await;
            if !resolved.is_ok_and(|actual| actual == *expected)
                || expected.starts_with(effective_root.as_str())
                || targets_git_metadata(checked_path)
                || self
                    .credential_roots
                    .protects_path(effective_root, checked_path)
                || self
                    .evaluator
                    .evaluate(
                        effective_root,
                        Some(TrustScope::Session),
                        &OperationKind::FilesystemWrite {
                            path: checked_path.to_owned(),
                        },
                        PermissionDecision::Ask,
                    )
                    .decision
                    == PermissionDecision::Deny
            {
                return Err(self
                    .block_operation(
                        &ticket.root,
                        ticket.runtime,
                        &ticket.id,
                        "external_alias_blocked",
                        "the canonical external path failed permission checks",
                    )
                    .await);
            }
            return Ok(alias);
        }
        Ok(None)
    }

    fn client_fs_delegate(&self) -> Option<&dyn super::ClientFsDelegate> {
        match self.permissions_cfg.fs_backend {
            FsBackend::Client => self.client_fs.as_deref(),
            FsBackend::Sandbox => None,
        }
    }

    fn format_eval_audit_action(&self, ctx: &AuthContext<'_>, eval: &PolicyEvaluation) -> String {
        let runtime_id = ctx.runtime_id;
        let mut action = match &eval.matched_rule {
            Some(rule) => format!(
                "{}:{}:rule={}",
                runtime_id.as_str(),
                eval.category.as_str(),
                rule.rule_id
            ),
            None => format!("{}:{}", runtime_id.as_str(), eval.category.as_str()),
        };
        if matches!(ctx.operation, OperationKind::McpTool { .. }) {
            action.push(':');
            action.push_str(&short_op_label(ctx.operation, &self.redactor));
        }
        action.push_str(":ticket=");
        action.push_str(ctx.ticket_id);
        action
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

async fn session_grant_key(
    root: &CanonicalWorkspaceRoot,
    runtime_id: &RuntimeId,
    operation: &OperationKind,
    category: OperationCategory,
) -> Option<GrantKey> {
    match (category, operation) {
        (
            OperationCategory::McpToolCall,
            OperationKind::McpTool {
                server_name,
                tool_name,
                ..
            },
        ) => Some(GrantKey::McpTool {
            runtime_id: runtime_id.clone(),
            server_name: validate_mcp_identifier("McpServerName", server_name).ok()?,
            tool_name: validate_mcp_identifier("McpToolName", tool_name).ok()?,
        }),
        (
            OperationCategory::TerminalBuild
            | OperationCategory::TerminalTest
            | OperationCategory::TerminalLint,
            OperationKind::TerminalCommand { command, args },
        ) if command
            .len()
            .saturating_add(args.iter().map(String::len).sum::<usize>())
            <= 4096
            && args.len() <= 64
            && command
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
            && args.iter().all(|part| {
                !part.starts_with('/')
                    && !part.contains("..")
                    && part
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-_./".contains(&byte))
            }) =>
        {
            if command == "cargo"
                && let Some((subcommand, rest)) = args.split_first()
                && matches!(subcommand.as_str(), "check" | "test" | "clippy")
                && rest
                    .iter()
                    .all(|arg| !arg.is_empty() && !arg.starts_with('-') && !arg.contains('/'))
            {
                return Some(GrantKey::CommandPrefix(command.clone(), subcommand.clone()));
            }
            Some(GrantKey::ExactCommand(command.clone(), args.clone()))
        }
        (
            OperationCategory::FilesystemWriteInsideWorkspace,
            OperationKind::FilesystemWrite { path },
        ) if path.len() <= 4096
            && !kat0_nexus_core::permissions::targets_agent_control_files(path) =>
        {
            let root = Path::new(root.as_str());
            let full = root.join(path);
            match tokio::fs::symlink_metadata(&full).await {
                Ok(metadata) if metadata.is_file() => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                _ => return None,
            }
            let parent = full.parent()?;
            let canonical = tokio::fs::canonicalize(parent).await.ok()?;
            if canonical != parent {
                return None;
            }
            Some(GrantKey::WorkspaceWriteDir(
                canonical.strip_prefix(root).ok()?.to_owned(),
            ))
        }
        _ => None,
    }
}

fn external_system_alias(
    root: &CanonicalWorkspaceRoot,
    path: &Path,
) -> Option<(&'static str, PathBuf)> {
    if !path.is_absolute() || path.starts_with(root.as_str()) {
        return None;
    }
    #[cfg(target_os = "macos")]
    let aliases = [("/tmp", "/private/tmp"), ("/var", "/private/var")];
    #[cfg(target_os = "linux")]
    let aliases = [("/var/run", "/run")];
    aliases.into_iter().find_map(|(prefix, canonical)| {
        path.strip_prefix(prefix)
            .ok()
            .map(|suffix| (prefix, Path::new(canonical).join(suffix)))
    })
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
