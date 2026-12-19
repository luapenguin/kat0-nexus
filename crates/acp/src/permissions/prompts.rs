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

use super::mediation::requires_permission_audit;
use super::{PERMISSION_PROMPT_TIMEOUT, WorkspacePermissionManager};

impl WorkspacePermissionManager {
    /// Prompts Zed for an explicit single-operation escalation (`git commit`,
    /// `git push`, destructive command, outside-workspace access, etc.) without
    /// expanding the underlying workspace trust scope.
    pub(super) async fn prompt_operation_escalation(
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
        OperationKind::McpTool { tool_name, .. } => format!("mcp:{tool_name}"),
    }
}
