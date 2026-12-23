// SPDX-License-Identifier: AGPL-3.0-only

//! ACP escalation prompts and safe operation descriptions.

use std::sync::atomic::Ordering;

use agent_client_protocol::v1::schema::{
    PermissionOption, PermissionOptionId, PermissionOptionKind, RequestPermissionRequest,
    SessionId as AcpSessionId, ToolCallId, ToolCallStatus, ToolCallUpdate, ToolCallUpdateFields,
    ToolKind,
};
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, OperationCategory, OperationKind, PermissionAuditRecord,
    PermissionDecision,
};
use kat0_nexus_core::session::{RuntimeId, SessionId};
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_core::unicode::escape_for_prompt_title;
use serde_json::Value;

use super::denial::PolicyDenial;
use super::mediation::requires_permission_audit;
use super::pending::{PendingPermission, SyntheticCard};
use super::session_grants::GrantKey;
use super::{PERMISSION_PROMPT_TIMEOUT, WorkspacePermissionManager};

impl WorkspacePermissionManager {
    /// Prompts Zed for an explicit single-operation escalation (`git commit`,
    /// `git push`, destructive command, outside-workspace access, etc.) without
    /// expanding the underlying workspace trust scope.
    pub(super) async fn prompt_operation_escalation<'a>(
        &'a self,
        req: OperationEscalation<'a, '_>,
    ) -> Result<OperationDecision<'a>, PolicyDenial> {
        let generation = {
            let grants = self.session_grants.read().await;
            if let Some(decision) = req
                .grant_key
                .as_ref()
                .and_then(|key| grants.lookup(req.session_id, req.root, key))
            {
                return Ok(OperationDecision::immediate(decision));
            }
            grants.generation
        };
        let seq = self.prompt_seq.fetch_add(1, Ordering::Relaxed);
        let pending = self
            .rpc
            .permissions
            .register(req.session_id, req.root)
            .map_err(|err| PolicyDenial::approval_failure("escalation", &err))?;
        let request = build_escalation_request(seq, &req);
        let (choice, card) = pending
            .ask(&self.rpc, &request, PERMISSION_PROMPT_TIMEOUT)
            .await
            .map_err(|err| PolicyDenial::approval_failure("escalation", &err))?;
        let (decision, for_session) = match choice.as_str() {
            "allow_once" => (PermissionDecision::Allow, false),
            "allow_session" => (PermissionDecision::Allow, true),
            "deny_session" => (PermissionDecision::Deny, true),
            _ => (PermissionDecision::Deny, false),
        };
        let audited = self
            .record_escalation_audit(&req, decision, for_session)
            .await;
        if pending.is_cancelled() {
            card.finish(false).await;
            return Err(PolicyDenial::cancelled());
        }
        let decision = match audited {
            Ok(decision) => decision,
            Err(denial) => {
                card.finish(false).await;
                return Err(denial);
            }
        };
        Ok(OperationDecision {
            decision,
            pending: Some(pending),
            card: Some(card),
            grant: req
                .grant_key
                .filter(|_| for_session)
                .map(|key| (key, generation)),
        })
    }

    pub(super) async fn apply_operation_decision(
        &self,
        session: &SessionId,
        root: &CanonicalWorkspaceRoot,
        mut outcome: OperationDecision<'_>,
    ) -> PermissionDecision {
        let final_decision = if let Some((key, generation)) = outcome.grant.take() {
            let mut grants = self.session_grants.write().await;
            if grants.generation != generation
                || !outcome.pending.as_ref().is_some_and(|pending| {
                    pending.apply_if_current(|| {
                        grants.insert(session.clone(), root.clone(), key, outcome.decision);
                    })
                })
            {
                PermissionDecision::Deny
            } else {
                outcome.decision
            }
        } else if outcome.is_cancelled() {
            PermissionDecision::Deny
        } else {
            outcome.decision
        };
        outcome
            .close_card(final_decision == PermissionDecision::Allow)
            .await;
        if outcome.is_cancelled() {
            PermissionDecision::Deny
        } else {
            final_decision
        }
    }

    async fn record_escalation_audit(
        &self,
        req: &OperationEscalation<'_, '_>,
        decision: PermissionDecision,
        for_session: bool,
    ) -> Result<PermissionDecision, PolicyDenial> {
        let audited = self
            .record_audit(PermissionAuditRecord {
                audit_id: None,
                workspace_root: req.root.clone(),
                action: format!(
                    "escalation{}:{}:{}",
                    if for_session { "_session" } else { "" },
                    req.runtime_id.as_str(),
                    short_op_label(req.operation)
                ),
                scope: decision.as_str().to_owned(),
                recorded_at_ms: now_epoch_ms(),
            })
            .await;

        if !audited
            && (for_session
                || decision == PermissionDecision::Allow
                    && requires_permission_audit(req.operation, req.category))
        {
            Err(PolicyDenial::audit_unavailable().after_dialog(true))
        } else {
            Ok(decision)
        }
    }
}

fn build_escalation_request(
    seq: u64,
    req: &OperationEscalation<'_, '_>,
) -> RequestPermissionRequest {
    let (title, kind, raw_input) = describe_operation(
        req.operation,
        req.category,
        req.runtime_id,
        req.reason,
        req.unicode_warning,
    );
    let fields = ToolCallUpdateFields::new()
        .title(title)
        .kind(kind)
        .status(ToolCallStatus::Pending)
        .raw_input(raw_input);
    let tool_call = ToolCallUpdate::new(ToolCallId::new(format!("ws-escalate-{seq}")), fields);
    RequestPermissionRequest::new(
        AcpSessionId::new(req.session_id.as_str()),
        tool_call,
        escalation_options(req.grant_key.as_ref()),
    )
}

fn escalation_options(key: Option<&GrantKey>) -> Vec<PermissionOption> {
    let mut options = vec![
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
    if let Some(key) = key {
        let scope = match key {
            GrantKey::ExactCommand(..) => "this exact command".to_owned(),
            GrantKey::CommandPrefix(program, subcommand) => format!("'{program} {subcommand} …'"),
            GrantKey::WorkspaceWriteDir(dir) => format!(
                "edits in '{}'",
                escape_for_prompt_title(&if dir.as_os_str().is_empty() {
                    ".".to_owned()
                } else {
                    dir.display().to_string()
                })
            ),
        };
        options.push(PermissionOption::new(
            PermissionOptionId::new("allow_session"),
            format!("Allow {scope} for this session"),
            PermissionOptionKind::AllowAlways,
        ));
        options.push(PermissionOption::new(
            PermissionOptionId::new("deny_session"),
            "Deny for this session",
            PermissionOptionKind::RejectAlways,
        ));
    }
    options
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
    if needs_prompt_quoting(&escaped) {
        format!("\"{}\"", escaped.replace('"', "\\\""))
    } else {
        escaped
    }
}

fn needs_prompt_quoting(escaped: &str) -> bool {
    escaped.is_empty()
        || escaped
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '\''))
}

fn describe_operation(
    operation: &OperationKind,
    category: OperationCategory,
    runtime_id: &RuntimeId,
    reason: &str,
    unicode_warning: Option<&str>,
) -> (String, ToolKind, Value) {
    let (base_title, kind, raw_input) =
        describe_base_operation(operation, category, runtime_id, reason);
    attach_unicode_warning(base_title, kind, raw_input, unicode_warning)
}

fn describe_base_operation(
    operation: &OperationKind,
    category: OperationCategory,
    runtime_id: &RuntimeId,
    reason: &str,
) -> (String, ToolKind, Value) {
    match operation {
        OperationKind::FilesystemRead { path } => {
            describe_filesystem_operation(path, category, runtime_id, reason, false)
        }
        OperationKind::FilesystemWrite { path } => {
            describe_filesystem_operation(path, category, runtime_id, reason, true)
        }
        OperationKind::TerminalCommand { command, args } => (
            format!("Execute command: {}", format_prompt_argv(command, args)),
            ToolKind::Execute,
            serde_json::json!({ "command": command, "args": args, "runtime": runtime_id.as_str(), "reason": reason }),
        ),
        OperationKind::NetworkAccess { target } => {
            if let Some(origin) = kat0_nexus_core::permissions::redact_network_target(target) {
                let safe_origin = escape_for_prompt_title(&origin);
                (
                    format!("Fetch external URL: {safe_origin}"),
                    ToolKind::Fetch,
                    serde_json::json!({ "origin": origin, "runtime": runtime_id.as_str(), "reason": reason }),
                )
            } else {
                (
                    "External network access (target redacted)".to_owned(),
                    ToolKind::Fetch,
                    serde_json::json!({ "runtime": runtime_id.as_str(), "reason": reason }),
                )
            }
        }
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
    }
}

fn describe_filesystem_operation(
    path: &str,
    category: OperationCategory,
    runtime_id: &RuntimeId,
    reason: &str,
    is_write: bool,
) -> (String, ToolKind, Value) {
    let safe_path = escape_for_prompt_title(path);
    let outside = category == OperationCategory::FilesystemOutsideWorkspace;
    let (prefix, kind) = match (is_write, outside) {
        (false, true) => ("Read outside workspace", ToolKind::Read),
        (false, false) => ("Read workspace file", ToolKind::Read),
        (true, true) => ("Write outside workspace", ToolKind::Edit),
        (true, false) => ("Write workspace file", ToolKind::Edit),
    };
    (
        format!("{prefix}: {safe_path}"),
        kind,
        serde_json::json!({ "path": path, "runtime": runtime_id.as_str(), "reason": reason }),
    )
}

fn attach_unicode_warning(
    base_title: String,
    kind: ToolKind,
    mut raw_input: Value,
    unicode_warning: Option<&str>,
) -> (String, ToolKind, Value) {
    let Some(warning) = unicode_warning else {
        return (base_title, kind, raw_input);
    };
    if let Some(obj) = raw_input.as_object_mut() {
        obj.insert(
            "unicodeWarning".to_owned(),
            Value::String(warning.to_owned()),
        );
    }
    (
        format!("[WARNING: {warning}] {base_title}"),
        kind,
        raw_input,
    )
}

pub(super) struct OperationDecision<'a> {
    pub(super) decision: PermissionDecision,
    pending: Option<PendingPermission<'a>>,
    card: Option<SyntheticCard<'a>>,
    grant: Option<(GrantKey, u64)>,
}

impl OperationDecision<'_> {
    pub(super) fn was_prompted(&self) -> bool {
        self.pending.is_some()
    }

    pub(super) fn is_cancelled(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(PendingPermission::is_cancelled)
    }

    pub(super) async fn close_card(&mut self, granted: bool) {
        if let Some(card) = self.card.take() {
            card.finish(granted).await;
        }
    }

    pub(super) fn immediate(decision: PermissionDecision) -> Self {
        Self {
            decision,
            pending: None,
            card: None,
            grant: None,
        }
    }
}

pub(super) struct OperationEscalation<'a, 'b> {
    pub(super) session_id: &'a SessionId,
    pub(super) root: &'b CanonicalWorkspaceRoot,
    pub(super) runtime_id: &'b RuntimeId,
    pub(super) operation: &'b OperationKind,
    pub(super) category: OperationCategory,
    pub(super) reason: &'b str,
    pub(super) grant_key: Option<GrantKey>,
    pub(super) unicode_warning: Option<&'b str>,
}

pub(super) fn short_op_label(operation: &OperationKind) -> String {
    match operation {
        OperationKind::FilesystemRead { .. } => "fs_read".to_owned(),
        OperationKind::FilesystemWrite { .. } => "fs_write".to_owned(),
        OperationKind::TerminalCommand { command, .. } => format!("cmd:{command}"),
        OperationKind::NetworkAccess { .. } => "network_access".to_owned(),
        OperationKind::McpTool { tool_name, .. } => format!("mcp:{tool_name}"),
    }
}
