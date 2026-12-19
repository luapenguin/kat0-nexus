// SPDX-License-Identifier: AGPL-3.0-only

//! Workspace trust, declarative rules, and runtime permission intersection.

use crate::config::PermissionsConfig;
use crate::rules::RuleMatch;

use super::classifier::is_read_only_git_query;
use super::{
    CanonicalWorkspaceRoot, OperationCategory, OperationKind, PermissionDecision, TrustScope,
};

/// Deterministic result of evaluating an [`OperationKind`] under
/// [`WorkspacePolicyEvaluator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEvaluation {
    /// Deterministic security category.
    pub category: OperationCategory,
    /// Effective decision computed via `PermissionDecision::intersect`.
    pub decision: PermissionDecision,
    /// Human-readable rationale safe to display in UI and audit logs.
    pub reason: String,
    /// Winning declarative `[permissions.rules]` match, if any (recorded in `permission_audit`).
    pub matched_rule: Option<RuleMatch>,
}

/// Pure, deterministic policy evaluator for the Workspace Permission Manager.
///
/// Immutable with respect to agent responses, MCP tool outputs, or compressed
/// prompt context; always applies `kat0-nexus ∩ runtime` intersection.
#[derive(Debug, Clone)]
pub struct WorkspacePolicyEvaluator {
    pub(super) config: PermissionsConfig,
}

impl WorkspacePolicyEvaluator {
    /// Creates an evaluator backed by validated `kat0-nexus.toml` permission defaults.
    #[must_use]
    pub fn new(config: PermissionsConfig) -> Self {
        Self { config }
    }

    /// Evaluates `operation` for `workspace_root` given explicit `trust` (for
    /// this exact root only) and the external `runtime_decision` layer.
    #[must_use]
    pub fn evaluate(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        trust: Option<TrustScope>,
        operation: &OperationKind,
        runtime_decision: PermissionDecision,
    ) -> PolicyEvaluation {
        let (category, base_decision, reason) = match operation {
            OperationKind::FilesystemRead { path } => {
                self.classify_filesystem(workspace_root, path, false)
            }
            OperationKind::FilesystemWrite { path } => {
                self.classify_filesystem(workspace_root, path, true)
            }
            OperationKind::TerminalCommand { command, args } => {
                self.classify_command(workspace_root, command, args)
            }
            OperationKind::McpTool {
                server_name,
                tool_name,
                sensitive,
                external_resource,
            } => {
                let mut d = self.config.mcp.unknown_tool;
                if *sensitive {
                    d = d.intersect(self.config.mcp.sensitive_operation);
                }
                if *external_resource {
                    d = d.intersect(self.config.mcp.external_resource);
                }
                (
                    OperationCategory::McpToolCall,
                    d,
                    format!(
                        "MCP tool '{tool_name}' on server '{server_name}' evaluated independently of workspace trust"
                    ),
                )
            }
        };

        // Unconditional hard blocks: personal credentials, privilege escalation,
        // `.git` metadata writes, and arbitrary Unix socket access (`AF_UNIX`).
        if matches!(
            category,
            OperationCategory::PersonalCredentialAccess
                | OperationCategory::TerminalSudo
                | OperationCategory::GitMetadataWrite
                | OperationCategory::UnixSocketAccess
        ) {
            return PolicyEvaluation {
                category,
                decision: PermissionDecision::Deny,
                reason,
                matched_rule: None,
            };
        }

        if self.config.profile == "read-only" {
            let is_read_only = match operation {
                OperationKind::FilesystemRead { .. } => true,
                OperationKind::McpTool {
                    sensitive,
                    external_resource,
                    ..
                } => !sensitive && !external_resource,
                OperationKind::TerminalCommand { args, .. } => {
                    category == OperationCategory::GitRead && is_read_only_git_query(args)
                }
                OperationKind::FilesystemWrite { .. } => false,
            };
            if !is_read_only {
                return PolicyEvaluation {
                    category,
                    decision: PermissionDecision::Deny,
                    reason: "read-only workspace profile denies operations that may modify state"
                        .to_owned(),
                    matched_rule: None,
                };
            }
        }

        // Workspace trust gate: cwd alone never grants implicit trust.
        let trust_gate = match trust {
            Some(TrustScope::Session | TrustScope::Persistent) => PermissionDecision::Allow,
            Some(TrustScope::Denied) => PermissionDecision::Deny,
            None => PermissionDecision::Ask,
        };

        // Evaluate immutable declarative `[permissions.rules]` (`deny > confirm > allow`).
        let matched_rule = self.config.rules.evaluate(workspace_root, operation);
        let (rule_adjusted_base, rule_note) = match &matched_rule {
            Some(m) if m.decision == PermissionDecision::Deny => {
                return PolicyEvaluation {
                    category,
                    decision: PermissionDecision::Deny,
                    reason: format!("denied by rule '{}' ({})", m.rule_id, m.pattern),
                    matched_rule,
                };
            }
            Some(m) if m.decision == PermissionDecision::Ask => (
                base_decision.intersect(PermissionDecision::Ask),
                Some(format!(
                    "confirm required by rule '{}' ({})",
                    m.rule_id, m.pattern
                )),
            ),
            Some(m) => (
                if base_decision == PermissionDecision::Deny {
                    PermissionDecision::Deny
                } else {
                    PermissionDecision::Allow
                },
                Some(if base_decision == PermissionDecision::Deny {
                    format!(
                        "base policy denied operation despite allow rule '{}' ({})",
                        m.rule_id, m.pattern
                    )
                } else {
                    format!("allowed by rule '{}' ({})", m.rule_id, m.pattern)
                }),
            ),
            None => (base_decision, None),
        };

        let effective = rule_adjusted_base
            .intersect(trust_gate)
            .intersect(runtime_decision);

        let final_reason = if matches!(trust, Some(TrustScope::Denied)) {
            format!(
                "workspace '{}' is explicitly denied",
                workspace_root.as_str()
            )
        } else if let Some(note) = rule_note {
            if trust.is_none() && effective == PermissionDecision::Ask {
                format!(
                    "workspace '{}' is not yet trusted ({note})",
                    workspace_root.as_str()
                )
            } else {
                note
            }
        } else if trust.is_none() && effective == PermissionDecision::Ask {
            format!(
                "workspace '{}' is not yet trusted ({reason})",
                workspace_root.as_str()
            )
        } else {
            reason
        };

        PolicyEvaluation {
            category,
            decision: effective,
            reason: final_reason,
            matched_rule,
        }
    }
}
