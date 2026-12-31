// SPDX-License-Identifier: AGPL-3.0-only

//! Runtime host authorization and sandboxed filesystem and terminal operations.

use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;

use kat0_nexus_core::capabilities::NegotiatedClientCapabilities;
use kat0_nexus_core::config::FsBackend;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::mcp::validate_mcp_identifier;
use kat0_nexus_core::permissions::{
    AdmissionRequest, AdmissionResult, AdmissionTarget, ApprovalScope, CanonicalWorkspaceRoot,
    Command, ExecutionPermit, FsWrite, GateRequest, McpCall, OperationCategory, OperationKind,
    PermissionAuditRecord, PermissionDecision, PermissionGate, PolicyEvaluation,
    ProtectedCredentialRoots, SessionPermissionMode, StepOutputScope, TrustScope,
    targets_git_metadata,
};
use kat0_nexus_core::redaction::SecretRedactor;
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

use crate::elicitation::elicitation_cancelled;
use crate::redaction::redact_async;
use crate::server::TurnLifecycle;
use crate::terminal_output::normalize_for_model;
use crate::terminal_stream::{LiveTerminalRunParams, run_sandbox_command_with_live_terminal};

use super::authority::{AdmitClass, AuthorityTicket};
use super::denial::{AuthorizationHalt, PolicyDenial, REVOCATION_UNAVAILABLE_REASON};
use super::prompts::{OperationDecision, OperationEscalation, short_op_label};
use super::session_grants::GrantKey;
use super::step_outputs::{STEP_OUTPUT_RUNTIME, resolve_inside};
use super::{ClientFsDelegate, WorkspacePermissionManager};

const CREDENTIAL_ACCESS_CATEGORY: &str = "personal_credential_access";
const CREDENTIAL_ACCESS_REASON: &str = "the path resolves to a protected credential location";
pub(super) const STALE_TICKET_REASON: &str =
    "the permission ticket was revoked, cancelled or does not match the operation";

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

impl PermissionGate for WorkspacePermissionManager {
    fn authorize_fs_write<'a>(
        &'a self,
        request: GateRequest<'a>,
    ) -> BoxFuture<'a, Result<Option<ExecutionPermit<FsWrite>>, CoreError>> {
        Box::pin(self.authorize_permit(request))
    }

    fn authorize_command<'a>(
        &'a self,
        request: GateRequest<'a>,
    ) -> BoxFuture<'a, Result<Option<ExecutionPermit<Command>>, CoreError>> {
        Box::pin(self.authorize_permit(request))
    }

    fn authorize_mcp_call<'a>(
        &'a self,
        request: GateRequest<'a>,
    ) -> BoxFuture<'a, Result<Option<ExecutionPermit<McpCall>>, CoreError>> {
        Box::pin(self.authorize_permit(request))
    }

    fn authorize_decision<'a>(
        &'a self,
        request: GateRequest<'a>,
    ) -> BoxFuture<'a, Result<PermissionDecision, CoreError>> {
        Box::pin(async move {
            let (decision, ticket) = self.authorize_request(&request).await?;
            if decision == PermissionDecision::Allow
                && self
                    .authority
                    .admit_decision(
                        ticket,
                        request.session_id,
                        request.runtime_id,
                        request.operation,
                    )
                    .is_err()
            {
                self.notify_stale_ticket(request.session_id).await;
                return Ok(PermissionDecision::Deny);
            }
            Ok(decision)
        })
    }
}

impl RuntimeHostMediator for WorkspacePermissionManager {
    fn permission_gate(&self) -> Option<&dyn PermissionGate> {
        Some(self)
    }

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
        let mode = self.authority.session_mode(&session_id);
        Box::pin(async move { mode })
    }

    fn additional_workspace_root(
        &self,
        session_id: SessionId,
        path: String,
    ) -> BoxFuture<'_, Option<CanonicalWorkspaceRoot>> {
        let root = self.authority.resolve_owning_root(&session_id, &path);
        Box::pin(async move { root })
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
            let effective_root = ticket.effective_root().clone();
            if decision != PermissionDecision::Allow {
                return Err(CoreError::PermissionDenied(format!(
                    "read denied for '{path}'"
                )));
            }

            // Admission precedes every sink, including the client delegate.
            let epochs = ticket.epochs();
            let step_outputs = ticket.step_outputs.clone();
            self.admit_untyped_or_deny(ticket, &session_id, &runtime_id, &operation)
                .await?;
            if let Some(scope) = step_outputs
                && let Some((directory, output)) = scope.read_target(&path)
            {
                return self.read_scoped_output(&scope, directory, output).await;
            }
            if let Some(delegate) = self.client_fs_delegate() {
                if let Some(content) = delegate
                    .try_read_text_file(session_id.clone(), effective_root.clone(), path.clone())
                    .await?
                {
                    return Ok(content);
                }
                // The client may decline after a revocation: never fall back stale.
                if !self.authority.are_epochs_current(&epochs) {
                    return Err(self.stale_ticket_error(&session_id).await);
                }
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
            if decision != PermissionDecision::Allow {
                return Err(CoreError::PermissionDenied(format!(
                    "write denied for '{path}'"
                )));
            }

            // Admission precedes every sink, including the client delegate.
            let epochs = ticket.epochs();
            let mut permit = self
                .admit_or_deny::<FsWrite>(ticket, &session_id, &runtime_id, &operation)
                .await?;
            if let Some(delegate) = self.client_fs_delegate() {
                let Some(declined) = execute_client_write(delegate, permit, &content).await? else {
                    return Ok(());
                };
                // The client may decline after a revocation: never fall back stale.
                if !self.authority.are_epochs_current(&epochs) {
                    return Err(self.stale_ticket_error(&session_id).await);
                }
                permit = declined;
            }
            let max_bytes = self.limits.max_message_bytes;
            let credential_roots = self.credential_roots.clone();
            execute_sandbox_write(permit, credential_roots, content, max_bytes).await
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
            let permit = self
                .admit_or_deny::<Command>(ticket, &session_id, &runtime_id, &operation)
                .await?;
            let output = execute_sandbox_command(
                permit,
                SandboxCommandRun {
                    caps,
                    call_id: &call_id,
                    terminal_id: &terminal_id,
                    timeout: self.command_timeout,
                    max_output_bytes,
                    suffix_only: output_byte_limit.is_some(),
                    redactor: &redactor,
                },
            )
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
        runtime_id: RuntimeId,
        params: Value,
    ) -> BoxFuture<'_, Result<Value, CoreError>> {
        Box::pin(async move {
            let state = self
                .authority
                .server_state()
                .ok_or_else(elicitation_cancelled)?;
            let cancellation = {
                let sessions = state.sessions.lock().await;
                let session = sessions
                    .get(&session_id)
                    .ok_or_else(elicitation_cancelled)?;
                let active = session
                    .active_turn
                    .as_ref()
                    .filter(|active| {
                        matches!(session.lifecycle, TurnLifecycle::Running { .. })
                            && active.runtime_id == runtime_id
                    })
                    .ok_or_else(elicitation_cancelled)?;
                active.cancelled.child_token()
            };
            self.elicitation_broker
                .create_elicitation(&session_id, params, cancellation)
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
    async fn notify_stale_ticket(&self, session_id: &SessionId) {
        self.notify_denial(
            session_id,
            &PolicyDenial::stale_rejected(STALE_TICKET_REASON),
        )
        .await;
    }

    async fn stale_ticket_error(&self, session_id: &SessionId) -> CoreError {
        self.notify_stale_ticket(session_id).await;
        CoreError::StaleRejected(STALE_TICKET_REASON.into())
    }

    /// Refreshes revocations past the 1 s cap before admission; a storage
    /// failure denies the operation as unavailable, not stale (ADR-0016).
    async fn ensure_revocations_fresh(&self, session_id: &SessionId) -> Result<(), CoreError> {
        let Err(error) = self.authority.ensure_revocations_fresh().await else {
            return Ok(());
        };
        tracing::warn!(
            error = %self.redactor.redact(&error.to_string()),
            "revocation refresh failed before admission"
        );
        self.notify_denial(session_id, &PolicyDenial::revocation_unavailable())
            .await;
        Err(CoreError::PermissionDenied(
            REVOCATION_UNAVAILABLE_REASON.to_owned(),
        ))
    }

    /// Runs the gate flow for a typed permit: `Ok(None)` when the operation is
    /// denied or the ticket went stale before admission.
    async fn authorize_permit<K: AdmitClass>(
        &self,
        request: GateRequest<'_>,
    ) -> Result<Option<ExecutionPermit<K>>, CoreError> {
        let (decision, ticket) = self.authorize_request(&request).await?;
        if decision != PermissionDecision::Allow {
            return Ok(None);
        }
        Ok(self
            .admit_or_deny(
                ticket,
                request.session_id,
                request.runtime_id,
                request.operation,
            )
            .await
            .ok())
    }

    async fn authorize_request(
        &self,
        request: &GateRequest<'_>,
    ) -> Result<(PermissionDecision, AuthorityTicket), CoreError> {
        self.authorize_ticket(
            request.session_id,
            request.workspace_root.clone(),
            request.runtime_id,
            request.operation,
            request.runtime_decision,
            request.tool_call_id,
        )
        .await
    }

    async fn admit_or_deny<K: AdmitClass>(
        &self,
        ticket: AuthorityTicket,
        session_id: &SessionId,
        runtime_id: &RuntimeId,
        operation: &OperationKind,
    ) -> Result<ExecutionPermit<K>, CoreError> {
        self.ensure_revocations_fresh(session_id).await?;
        match self
            .authority
            .admit(ticket, session_id, runtime_id, operation)
        {
            Ok(permit) => Ok(permit),
            Err(_) => Err(self.stale_ticket_error(session_id).await),
        }
    }

    async fn admit_untyped_or_deny(
        &self,
        ticket: AuthorityTicket,
        session_id: &SessionId,
        runtime_id: &RuntimeId,
        operation: &OperationKind,
    ) -> Result<(), CoreError> {
        self.ensure_revocations_fresh(session_id).await?;
        match self
            .authority
            .admit_untyped(ticket, session_id, runtime_id, operation)
        {
            Ok(_fingerprint) => Ok(()),
            Err(_) => Err(self.stale_ticket_error(session_id).await),
        }
    }

    async fn authorize_ticket(
        &self,
        session_id: &SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        runtime_id: &RuntimeId,
        operation: &OperationKind,
        runtime_decision: PermissionDecision,
        tool_call_id: Option<&str>,
    ) -> Result<(PermissionDecision, AuthorityTicket), CoreError> {
        let mut ticket = self
            .authority
            .open_ticket(
                session_id,
                workspace_root,
                runtime_id,
                operation,
                STEP_OUTPUT_RUNTIME,
            )
            .await?;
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
            && !server.revoke_workspace_hot(ticket.effective_root()).await?
        {
            return Err(CoreError::Runtime(
                "test hook expected a trusted workspace to revoke".into(),
            ));
        }
        Ok((decision, ticket))
    }

    async fn resolve_authorization(
        &self,
        ticket: &mut AuthorityTicket,
        runtime_decision: PermissionDecision,
        tool_call_id: Option<&str>,
    ) -> Result<PermissionDecision, AuthorizationHalt> {
        let session_id = ticket.session_id().clone();
        let runtime_id = ticket.runtime_id().clone();
        let operation = ticket.operation().clone();
        let effective_root = ticket.effective_root().clone();
        // 0. Deterministic Unicode confusable / Trojan Source guard runs before any prompt.
        let unicode_audit = audit_operation_for_confusables(&operation);
        if unicode_audit.is_denied() {
            return Err(self
                .deny_unicode_confusable(ticket, &unicode_audit)
                .await
                .into());
        }
        let unicode_warning = unicode_audit.format_banner();

        let step_outputs = ticket.step_outputs.clone();
        let step_reads = step_outputs
            .as_ref()
            .map(|scope| scope.referenced_paths(&operation))
            .unwrap_or_default();
        let mut external_alias = None;
        match &operation {
            OperationKind::FilesystemWrite { path } => {
                external_alias = self.check_write_preconditions(ticket, path).await?;
                if let Some(canonical) = external_alias.as_ref().and_then(|path| path.to_str())
                    && self
                        .authority
                        .resolve_owning_root(&session_id, canonical)
                        .is_some()
                {
                    return Err(self
                        .block_operation(
                            &effective_root,
                            &runtime_id,
                            ticket.id(),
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
                if let Some(scope) = step_outputs.as_ref()
                    && !resolve_inside(scope, &step_reads).await
                {
                    return Err(self.block_credential_access(ticket).await.into());
                }
            }
        }

        let ticket_id = ticket.id().to_owned();
        let ctx = AuthContext {
            ticket_id: &ticket_id,
            session_id: &session_id,
            effective_root: &effective_root,
            runtime_id: &runtime_id,
            operation: &operation,
            tool_call_id,
            runtime_decision: if external_alias.is_some() {
                runtime_decision.intersect(PermissionDecision::Ask)
            } else {
                runtime_decision
            },
            step_outputs: step_outputs.as_ref(),
        };

        let ancestors = self.authority.collect_ancestor_chain(&session_id);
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
            self.authority
                .apply_policy(ticket, PermissionDecision::Deny);
            self.record_eval_audit(&ctx, &eval, PermissionDecision::Deny)
                .await;
            return Err(PolicyDenial::from(&eval).into());
        }

        // Lazy initial workspace trust dialog on first mediated operation when untrusted.
        // Subagents never prompt to expand workspace trust beyond their parent.
        if should_prompt_lazy_trust(is_subagent, trust, eval.decision) {
            let answer = self
                .prompt_lazy_workspace_trust(&session_id, &effective_root, &runtime_id)
                .await;
            if matches!(answer, Err(AuthorizationHalt::Blocked(_))) {
                self.authority
                    .apply_policy(ticket, PermissionDecision::Deny);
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

        // `Ask` without workspace trust is denied by `resolve_final_decision`.
        let policy = match eval.decision {
            PermissionDecision::Ask if trust.is_none() => PermissionDecision::Deny,
            decision => decision,
        };
        self.authority.apply_policy(ticket, policy);

        let mut outcome = self
            .resolve_final_decision(
                &ctx,
                &eval,
                trust,
                unicode_warning.as_deref(),
                grant.as_ref(),
            )
            .await;
        if eval.decision == PermissionDecision::Ask && trust.is_some() {
            match &outcome {
                Ok(decision) if decision.is_cancelled() => {
                    self.authority.close_unanswered(ticket);
                }
                Ok(decision) if decision.decision == PermissionDecision::Allow => {
                    let scope = if decision.for_session {
                        ApprovalScope::Session
                    } else {
                        ApprovalScope::Once
                    };
                    self.authority.approve_pending(ticket, scope);
                }
                Ok(_) => self.authority.deny_pending(ticket),
                Err(_) => self.authority.close_unanswered(ticket),
            }
        }
        let prompted = outcome
            .as_ref()
            .is_ok_and(|decision| decision.was_prompted());
        // The disk or the active native session may have changed while a dialog was open.
        if let Some(scope) = step_outputs.as_ref()
            && !step_reads.is_empty()
            && outcome
                .as_ref()
                .is_ok_and(|decision| decision.decision == PermissionDecision::Allow)
            && !(self
                .step_output_scope(&session_id, &runtime_id)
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
                (external_alias.as_ref(), &operation)
        {
            match self.check_write_preconditions(ticket, path).await {
                Ok(Some(current)) if current == *approved => {}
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
        let mandatory = requires_permission_audit(&operation, eval.category);
        if recorded == PermissionDecision::Allow && (prompted || mandatory) {
            let mut decision = outcome?;
            ticket.grant = grant;
            let confirmed = self
                .confirm_operation_admission(
                    ticket,
                    &ctx,
                    &eval,
                    external_alias.as_deref(),
                    &decision,
                )
                .await;
            if let Err(denial) = confirmed {
                decision.close_card(false).await;
                return Err(denial.into());
            }
            return Ok(self.apply_operation_decision(ticket, decision).await);
        }

        let audited = self.record_eval_audit(&ctx, &eval, recorded).await;
        let mut decision = outcome?;
        if decision.is_cancelled() {
            decision.close_card(false).await;
            return Ok(PermissionDecision::Deny);
        }
        if !audited && decision.for_session {
            decision.close_card(false).await;
            return Err(PolicyDenial::audit_unavailable()
                .after_dialog(prompted)
                .into());
        }
        ticket.grant = grant;
        Ok(self.apply_operation_decision(ticket, decision).await)
    }

    async fn confirm_operation_admission(
        &self,
        ticket: &mut AuthorityTicket,
        ctx: &AuthContext<'_>,
        eval: &PolicyEvaluation,
        external_alias: Option<&Path>,
        decision: &OperationDecision<'_>,
    ) -> Result<(), PolicyDenial> {
        let prompted = decision.was_prompted();
        if decision.is_cancelled() {
            return Err(PolicyDenial::cancelled());
        }
        let path_unresolved = || {
            PolicyDenial::new("path_resolution_failed", "the path could not be resolved")
                .after_dialog(prompted)
        };
        let target = match ctx.operation {
            OperationKind::McpTool {
                server_name,
                tool_name,
                ..
            } => AdmissionTarget::Mcp {
                qualified_tool: kat0_nexus_mcp::qualified_tool_key(server_name, tool_name),
                legacy_tool: Some(tool_name.clone()),
            },
            OperationKind::FilesystemRead { path } | OperationKind::FilesystemWrite { path } => {
                let resolved = if let Some(path) = external_alias {
                    path.to_path_buf()
                } else {
                    let candidate = Path::new(ctx.effective_root.as_str()).join(path);
                    crate::server::resolve_resource_path(&candidate)
                        .await
                        .map_err(|_| path_unresolved())?
                };
                let path = resolved
                    .to_str()
                    .and_then(|p| CanonicalWorkspaceRoot::new(p).ok())
                    .ok_or_else(path_unresolved)?;
                // A chain SQLite cannot check is a path failure, not an audit outage.
                path.ancestors_bounded(CanonicalWorkspaceRoot::MAX_ANCESTOR_ENTRIES)
                    .map_err(|_| path_unresolved())?;
                AdmissionTarget::Workspace {
                    operation_path: Some(path),
                }
            }
            _ => AdmissionTarget::Workspace {
                operation_path: None,
            },
        };
        let scope = if decision.for_session {
            ApprovalScope::Session
        } else {
            ApprovalScope::Once
        };
        let evaluation = PermissionAuditRecord {
            audit_id: None,
            workspace_root: ctx.effective_root.clone(),
            action: self
                .redactor
                .redact(&self.format_eval_audit_action(ctx, eval)),
            scope: PermissionDecision::Allow.as_str().to_owned(),
            recorded_at_ms: now_epoch_ms(),
        };
        let (audit, extra) = if prompted {
            let action = format!(
                "escalation{}:{}:{}:ticket={}",
                if decision.for_session { "_session" } else { "" },
                ctx.runtime_id,
                short_op_label(ctx.operation, &self.redactor),
                ticket.id(),
            );
            (
                PermissionAuditRecord {
                    action: self.redactor.redact(&action),
                    ..evaluation.clone()
                },
                Some(evaluation),
            )
        } else {
            (evaluation, None)
        };
        let cancelled = ticket.cancellation_probe(decision.pending.as_ref(), None);
        if cancelled() {
            return Err(PolicyDenial::cancelled());
        }
        // Checked after the asynchronous path resolution, right before SQLite.
        if !self.authority.is_ticket_grants_current(ticket) {
            ticket.finish_failed_admission(Some(AdmissionResult::StaleRejected));
            return Err(PolicyDenial::stale_rejected(STALE_TICKET_REASON).after_dialog(prompted));
        }
        let request = AdmissionRequest {
            opened_seq: ticket.core.global_revocation_seq(),
            scope,
            target,
            audit,
        };
        match self
            .store
            .admit_permission_observing(request, extra, cancelled)
            .await
        {
            Ok(AdmissionResult::Committed) => Ok(()),
            Ok(AdmissionResult::StaleRejected) => {
                ticket.finish_failed_admission(Some(AdmissionResult::StaleRejected));
                Err(PolicyDenial::stale_rejected(STALE_TICKET_REASON).after_dialog(prompted))
            }
            Ok(
                cancelled @ (AdmissionResult::CancelledBeforeCommit
                | AdmissionResult::CancelledAfterCommit),
            ) => {
                ticket.finish_failed_admission(Some(cancelled));
                Err(PolicyDenial::cancelled())
            }
            Err(error) => {
                ticket.finish_failed_admission(None);
                tracing::warn!(error = %self.redactor.redact(&error.to_string()), "permission audit persistence failed");
                Err(PolicyDenial::audit_unavailable().after_dialog(prompted))
            }
        }
    }

    async fn deny_unicode_confusable(
        &self,
        ticket: &AuthorityTicket,
        unicode_audit: &UnicodeAuditReport,
    ) -> PolicyDenial {
        let runtime_id = ticket.runtime_id();
        let operation = ticket.operation();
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
        self.record_denied_audit(ticket.effective_root(), action, ticket.id())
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
        if let Some(mode) = self.authority.session_mode_opt(anc_id) {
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
                .authority
                .lookup_grant(anc_id, ctx.effective_root, &key)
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
        self.authority
            .resolve_owning_root(anc_id, effective_root.as_str())
            .is_some()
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
        let mode = self.authority.session_mode(ctx.session_id);
        let regular_profile_edit = if mode == SessionPermissionMode::AcceptEdits
            && eval.decision == PermissionDecision::Ask
            && parent_cap.is_none()
            && self
                .authority
                .session_contains_root(ctx.session_id, ctx.effective_root)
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
            && !self.authority.is_subagent(ctx.session_id)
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
            if let Some(grant) =
                self.authority
                    .lookup_grant(ctx.session_id, ctx.effective_root, &key)
            {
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
        ticket: &AuthorityTicket,
        path: &str,
    ) -> Result<(), PolicyDenial> {
        let effective_root = ticket.effective_root();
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
                    .block_operation(
                        ticket.effective_root(),
                        ticket.runtime_id(),
                        ticket.id(),
                        category,
                        reason,
                    )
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

    async fn block_credential_access(&self, ticket: &AuthorityTicket) -> PolicyDenial {
        self.block_operation(
            ticket.effective_root(),
            ticket.runtime_id(),
            ticket.id(),
            CREDENTIAL_ACCESS_CATEGORY,
            CREDENTIAL_ACCESS_REASON,
        )
        .await
    }

    async fn check_write_preconditions(
        &self,
        ticket: &AuthorityTicket,
        path: &str,
    ) -> Result<Option<PathBuf>, PolicyDenial> {
        let effective_root = ticket.effective_root();
        if targets_git_metadata(path) {
            return Err(self
                .block_operation(
                    ticket.effective_root(),
                    ticket.runtime_id(),
                    ticket.id(),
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
                    ticket.effective_root(),
                    ticket.runtime_id(),
                    ticket.id(),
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
                        ticket.effective_root(),
                        ticket.runtime_id(),
                        ticket.id(),
                        "external_alias_blocked",
                        "the canonical external path failed permission checks",
                    )
                    .await);
            }
            return Ok(alias);
        }
        Ok(None)
    }

    fn client_fs_delegate(&self) -> Option<&dyn ClientFsDelegate> {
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

/// Offers a permitted write to the ACP client; hands the permit back when the
/// client declines so the caller can revalidate and use the sandbox.
async fn execute_client_write(
    delegate: &dyn ClientFsDelegate,
    permit: ExecutionPermit<FsWrite>,
    content: &str,
) -> Result<Option<ExecutionPermit<FsWrite>>, CoreError> {
    let fingerprint = permit.fingerprint();
    let OperationKind::FilesystemWrite { path } = fingerprint.operation() else {
        return Err(CoreError::PermissionDenied(
            "write permit does not match a filesystem write operation".into(),
        ));
    };
    let written = delegate
        .try_write_text_file(
            fingerprint.session_id().clone(),
            fingerprint.effective_root().clone(),
            path.clone(),
            content.to_owned(),
        )
        .await?;
    Ok(written.is_none().then_some(permit))
}

async fn execute_sandbox_write(
    permit: ExecutionPermit<FsWrite>,
    credential_roots: ProtectedCredentialRoots,
    content: String,
    max_bytes: usize,
) -> Result<(), CoreError> {
    let fingerprint = permit.consume();
    let effective_root = fingerprint.effective_root().clone();
    let OperationKind::FilesystemWrite { path } = fingerprint.operation() else {
        return Err(CoreError::PermissionDenied(
            "write permit does not match a filesystem write operation".into(),
        ));
    };
    let path = path.clone();
    tokio::task::spawn_blocking(move || {
        let sandbox =
            WorkspaceSandbox::open_with_credential_roots(effective_root, credential_roots)?;
        sandbox.write_text_file(&path, &content, max_bytes)
    })
    .await
    .map_err(|err| CoreError::Runtime(format!("sandbox write task failed: {err}")))?
}

/// Terminal parameters of a sandboxed command that do not come from its permit.
struct SandboxCommandRun<'a> {
    caps: NegotiatedClientCapabilities,
    call_id: &'a str,
    terminal_id: &'a str,
    timeout: Duration,
    max_output_bytes: usize,
    suffix_only: bool,
    redactor: &'a SecretRedactor,
}

async fn execute_sandbox_command(
    permit: ExecutionPermit<Command>,
    run: SandboxCommandRun<'_>,
) -> Result<MediatedCommandOutput, CoreError> {
    let fingerprint = permit.consume();
    let OperationKind::TerminalCommand { command, args } = fingerprint.operation() else {
        return Err(CoreError::PermissionDenied(
            "command permit does not match a terminal command operation".into(),
        ));
    };
    run_sandbox_command_with_live_terminal(LiveTerminalRunParams {
        caps: run.caps,
        workspace_root: fingerprint.effective_root(),
        call_id: run.call_id,
        terminal_id: run.terminal_id,
        command,
        args,
        timeout: run.timeout,
        max_output_bytes: run.max_output_bytes,
        suffix_only: run.suffix_only,
        redactor: run.redactor,
    })
    .await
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
