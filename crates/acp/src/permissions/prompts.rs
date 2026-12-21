// SPDX-License-Identifier: AGPL-3.0-only

//! ACP escalation prompts and safe operation descriptions.

use std::sync::atomic::Ordering;

use agent_client_protocol::v1::schema::{
    PermissionOption, PermissionOptionId, PermissionOptionKind, RequestPermissionOutcome,
    RequestPermissionRequest, RequestPermissionResponse, SessionId as AcpSessionId, ToolCallId,
    ToolCallStatus, ToolCallUpdate, ToolCallUpdateFields, ToolKind,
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
use super::{PERMISSION_PROMPT_TIMEOUT, WorkspacePermissionManager};

impl WorkspacePermissionManager {
    /// Prompts Zed for an explicit single-operation escalation (`git commit`,
    /// `git push`, destructive command, outside-workspace access, etc.) without
    /// expanding the underlying workspace trust scope.
    pub(super) async fn prompt_operation_escalation(
        &self,
        req: OperationEscalation<'_>,
    ) -> Result<PermissionDecision, PolicyDenial> {
        let seq = self.prompt_seq.fetch_add(1, Ordering::Relaxed);
        let Ok(params) = serde_json::to_value(build_escalation_request(seq, &req)) else {
            return Err(PolicyDenial::approval_unavailable());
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
            Err(_) => return Err(PolicyDenial::approval_unavailable()),
        };

        let decision =
            parse_escalation_decision(raw_resp).ok_or_else(PolicyDenial::approval_unavailable)?;
        self.record_escalation_audit(&req, decision).await
    }

    async fn record_escalation_audit(
        &self,
        req: &OperationEscalation<'_>,
        decision: PermissionDecision,
    ) -> Result<PermissionDecision, PolicyDenial> {
        let audited = self
            .record_audit(PermissionAuditRecord {
                audit_id: None,
                workspace_root: req.root.clone(),
                action: format!(
                    "escalation:{}:{}",
                    req.runtime_id.as_str(),
                    short_op_label(req.operation)
                ),
                scope: decision.as_str().to_owned(),
                recorded_at_ms: now_epoch_ms(),
            })
            .await;

        if decision == PermissionDecision::Allow
            && !audited
            && requires_permission_audit(req.operation, req.category)
        {
            Err(PolicyDenial::audit_unavailable())
        } else {
            Ok(decision)
        }
    }
}

fn build_escalation_request(seq: u64, req: &OperationEscalation<'_>) -> RequestPermissionRequest {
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
        escalation_options(),
    )
}

fn escalation_options() -> Vec<PermissionOption> {
    vec![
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
    ]
}

/// Returns `None` when the client answer does not follow the protocol.
fn parse_escalation_decision(raw_resp: Value) -> Option<PermissionDecision> {
    let parsed = serde_json::from_value::<RequestPermissionResponse>(raw_resp).ok()?;
    Some(match parsed.outcome {
        RequestPermissionOutcome::Selected(sel) => match sel.option_id.0.as_ref() {
            "allow_once" | "allow_always" => PermissionDecision::Allow,
            _ => PermissionDecision::Deny,
        },
        RequestPermissionOutcome::Cancelled | _ => PermissionDecision::Deny,
    })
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

pub(super) struct OperationEscalation<'a> {
    pub(super) session_id: &'a SessionId,
    pub(super) root: &'a CanonicalWorkspaceRoot,
    pub(super) runtime_id: &'a RuntimeId,
    pub(super) operation: &'a OperationKind,
    pub(super) category: OperationCategory,
    pub(super) reason: &'a str,
    pub(super) unicode_warning: Option<&'a str>,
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
