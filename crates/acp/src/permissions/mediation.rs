// SPDX-License-Identifier: AGPL-3.0-only

//! Runtime host authorization and sandboxed filesystem and terminal operations.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;

use kat0_nexus_core::config::FsBackend;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, OperationCategory, OperationKind, PermissionAuditRecord,
    PermissionDecision, TrustScope, targets_git_metadata,
};
use kat0_nexus_core::runtime::{BoxFuture, MediatedCommandOutput, RuntimeHostMediator};
use kat0_nexus_core::session::{RuntimeId, SessionId};
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_core::unicode::{
    UnicodeAuditReport, audit_segments_for_confusables, audit_text_for_confusables,
};
use kat0_nexus_runtimes::{DEFAULT_COMMAND_TIMEOUT, WorkspaceSandbox};
use serde_json::Value;

use crate::terminal_stream::{LiveTerminalRunParams, run_sandbox_command_with_live_terminal};

use super::WorkspacePermissionManager;
use super::prompts::{OperationEscalation, short_op_label};

pub(super) fn requires_permission_audit(
    operation: &OperationKind,
    category: OperationCategory,
) -> bool {
    matches!(operation, OperationKind::FilesystemWrite { .. })
        || (matches!(operation, OperationKind::TerminalCommand { .. })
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
