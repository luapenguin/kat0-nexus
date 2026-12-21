// SPDX-License-Identifier: AGPL-3.0-only

//! Workspace trust, declarative rules, and runtime permission intersection.

use crate::config::PermissionsConfig;
use crate::rules::RuleMatch;

use super::classifier::is_read_only_git_query;
use super::{
    CanonicalWorkspaceRoot, OperationCategory, OperationKind, PermissionDecision,
    ProtectedCredentialRoots, StepOutputScope, TrustScope,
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
    pub(super) credential_roots: ProtectedCredentialRoots,
}

impl WorkspacePolicyEvaluator {
    /// Creates an evaluator backed by validated `kat0-nexus.toml` permission defaults.
    #[must_use]
    pub fn new(config: PermissionsConfig) -> Self {
        Self {
            config,
            credential_roots: ProtectedCredentialRoots::default(),
        }
    }

    /// Adds runtime configuration roots to the evaluator's hard credential blocks.
    #[must_use]
    pub fn with_credential_roots(mut self, roots: ProtectedCredentialRoots) -> Self {
        self.credential_roots = roots;
        self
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
        self.evaluate_with_step_outputs(workspace_root, trust, operation, runtime_decision, None)
    }

    /// Evaluates `operation` like [`Self::evaluate`], except that reads of the
    /// caller's own `step_outputs` follow the regular workspace policy instead of
    /// the unconditional credential block.
    #[must_use]
    pub fn evaluate_with_step_outputs(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        trust: Option<TrustScope>,
        operation: &OperationKind,
        runtime_decision: PermissionDecision,
        step_outputs: Option<&StepOutputScope>,
    ) -> PolicyEvaluation {
        let (category, base_decision, reason) =
            self.classify_operation(workspace_root, operation, step_outputs);

        if is_unconditional_hard_block(category) {
            return denied_evaluation(category, reason, None);
        }
        if self.violates_read_only_profile(operation, category) {
            return denied_evaluation(
                category,
                "read-only workspace profile denies operations that may modify state".to_owned(),
                None,
            );
        }

        // Evaluate immutable declarative `[permissions.rules]` (`deny > confirm > allow`).
        let matched_rule = self.config.rules.evaluate(workspace_root, operation);
        let (rule_adjusted_base, rule_note) =
            match apply_rule_match(base_decision, matched_rule.as_ref()) {
                Ok(adjusted) => adjusted,
                Err(deny_reason) => return denied_evaluation(category, deny_reason, matched_rule),
            };

        let effective = rule_adjusted_base
            .intersect(trust_gate(trust))
            .intersect(runtime_decision);
        let final_reason = format_final_reason(workspace_root, trust, effective, rule_note, reason);

        PolicyEvaluation {
            category,
            decision: effective,
            reason: final_reason,
            matched_rule,
        }
    }

    fn classify_operation(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        operation: &OperationKind,
        step_outputs: Option<&StepOutputScope>,
    ) -> (OperationCategory, PermissionDecision, String) {
        match operation {
            OperationKind::FilesystemRead { path } => {
                self.classify_filesystem(workspace_root, path, false, step_outputs)
            }
            OperationKind::FilesystemWrite { path } => {
                self.classify_filesystem(workspace_root, path, true, None)
            }
            OperationKind::TerminalCommand { command, args } => {
                self.classify_command(workspace_root, command, args, step_outputs)
            }
            OperationKind::NetworkAccess { target } => {
                let looks_like_url = target.contains("://")
                    || target
                        .get(..5)
                        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http:"))
                    || target
                        .get(..6)
                        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https:"));
                let allowed = !target.trim().is_empty()
                    && !target.chars().any(char::is_control)
                    && (!looks_like_url || super::is_public_network_url(target));
                (
                    OperationCategory::NetworkAccess,
                    if allowed {
                        PermissionDecision::Ask
                    } else {
                        PermissionDecision::Deny
                    },
                    if allowed {
                        "external network access requires approval"
                    } else {
                        "network target rejected"
                    }
                    .to_owned(),
                )
            }
            OperationKind::McpTool {
                server_name,
                tool_name,
                sensitive,
                external_resource,
            } => self.classify_mcp_tool(server_name, tool_name, *sensitive, *external_resource),
        }
    }

    fn classify_mcp_tool(
        &self,
        server_name: &str,
        tool_name: &str,
        sensitive: bool,
        external_resource: bool,
    ) -> (OperationCategory, PermissionDecision, String) {
        let mut decision = self.config.mcp.unknown_tool;
        if sensitive {
            decision = decision.intersect(self.config.mcp.sensitive_operation);
        }
        if external_resource {
            decision = decision.intersect(self.config.mcp.external_resource);
        }
        (
            OperationCategory::McpToolCall,
            decision,
            format!(
                "MCP tool '{tool_name}' on server '{server_name}' evaluated independently of workspace trust"
            ),
        )
    }

    fn violates_read_only_profile(
        &self,
        operation: &OperationKind,
        category: OperationCategory,
    ) -> bool {
        self.config.profile == "read-only" && !is_read_only_operation(operation, category)
    }
}

fn denied_evaluation(
    category: OperationCategory,
    reason: String,
    matched_rule: Option<RuleMatch>,
) -> PolicyEvaluation {
    PolicyEvaluation {
        category,
        decision: PermissionDecision::Deny,
        reason,
        matched_rule,
    }
}

/// Unconditional hard blocks: personal credentials, privilege escalation,
/// `.git` metadata writes, and arbitrary Unix socket access (`AF_UNIX`).
const fn is_unconditional_hard_block(category: OperationCategory) -> bool {
    matches!(
        category,
        OperationCategory::PersonalCredentialAccess
            | OperationCategory::TerminalSudo
            | OperationCategory::GitMetadataWrite
            | OperationCategory::UnixSocketAccess
    )
}

fn is_read_only_operation(operation: &OperationKind, category: OperationCategory) -> bool {
    match operation {
        OperationKind::FilesystemRead { .. } => true,
        OperationKind::McpTool {
            sensitive,
            external_resource,
            ..
        } => !sensitive && !external_resource,
        OperationKind::TerminalCommand { args, .. } => {
            category == OperationCategory::GitRead && is_read_only_git_query(args)
        }
        OperationKind::FilesystemWrite { .. } | OperationKind::NetworkAccess { .. } => false,
    }
}

/// Workspace trust gate: cwd alone never grants implicit trust.
const fn trust_gate(trust: Option<TrustScope>) -> PermissionDecision {
    match trust {
        Some(TrustScope::Session | TrustScope::Persistent) => PermissionDecision::Allow,
        Some(TrustScope::Denied) => PermissionDecision::Deny,
        None => PermissionDecision::Ask,
    }
}

fn apply_rule_match(
    base_decision: PermissionDecision,
    matched_rule: Option<&RuleMatch>,
) -> Result<(PermissionDecision, Option<String>), String> {
    let Some(rule) = matched_rule else {
        return Ok((base_decision, None));
    };
    match rule.decision {
        PermissionDecision::Deny => Err(format!(
            "denied by rule '{}' ({})",
            rule.rule_id, rule.pattern
        )),
        PermissionDecision::Ask => Ok((
            base_decision.intersect(PermissionDecision::Ask),
            Some(format!(
                "confirm required by rule '{}' ({})",
                rule.rule_id, rule.pattern
            )),
        )),
        PermissionDecision::Allow => Ok(apply_allow_rule(base_decision, rule)),
    }
}

fn apply_allow_rule(
    base_decision: PermissionDecision,
    rule: &RuleMatch,
) -> (PermissionDecision, Option<String>) {
    if base_decision == PermissionDecision::Deny {
        (
            PermissionDecision::Deny,
            Some(format!(
                "base policy denied operation despite allow rule '{}' ({})",
                rule.rule_id, rule.pattern
            )),
        )
    } else {
        (
            PermissionDecision::Allow,
            Some(format!(
                "allowed by rule '{}' ({})",
                rule.rule_id, rule.pattern
            )),
        )
    }
}

fn format_final_reason(
    workspace_root: &CanonicalWorkspaceRoot,
    trust: Option<TrustScope>,
    effective: PermissionDecision,
    rule_note: Option<String>,
    base_reason: String,
) -> String {
    if matches!(trust, Some(TrustScope::Denied)) {
        return format!(
            "workspace '{}' is explicitly denied",
            workspace_root.as_str()
        );
    }
    let detail = rule_note.unwrap_or(base_reason);
    if trust.is_none() && effective == PermissionDecision::Ask {
        format!(
            "workspace '{}' is not yet trusted ({detail})",
            workspace_root.as_str()
        )
    } else {
        detail
    }
}
