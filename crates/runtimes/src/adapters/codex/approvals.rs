// SPDX-License-Identifier: AGPL-3.0-only

//! Inbound approval callback mediation for `codex app-server`.

use std::sync::Arc;

use kat0_nexus_core::jsonrpc::{ERR_METHOD_NOT_FOUND, JsonRpcError};
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, OperationKind, PermissionDecision, has_shell_metacharacters,
};
use kat0_nexus_core::runtime::{BoxFuture, RuntimeHostMediator};
use kat0_nexus_core::session::{RuntimeId, SessionId};
use serde_json::{Value, json};

pub(super) fn handle_codex_server_request(
    session_id: SessionId,
    workspace_root: CanonicalWorkspaceRoot,
    runtime_id: RuntimeId,
    mediator: Option<Arc<dyn RuntimeHostMediator>>,
    method: String,
    params: Value,
) -> BoxFuture<'static, Result<Value, JsonRpcError>> {
    Box::pin(async move {
        let Some(mediator) = mediator else {
            return Err(JsonRpcError::new(
                ERR_METHOD_NOT_FOUND,
                format!("client callback '{method}' has no active permission mediator"),
            ));
        };

        let mut operations = match method.as_str() {
            "requestApproval" | "item/commandExecution/requestApproval" | "execCommandApproval" => {
                extract_codex_command_operations(&params)
            }
            "item/fileChange/requestApproval" | "applyPatchApproval" => {
                extract_codex_file_operations(&params)
            }
            other => {
                return Err(JsonRpcError::new(
                    ERR_METHOD_NOT_FOUND,
                    format!("unsupported Codex approval callback '{other}'"),
                ));
            }
        };

        // Validate explicit approval `cwd` (if provided by Codex) so commands targeting
        // a working directory outside authorized roots are classified as outside-workspace.
        if let Some(raw_cwd) = params.get("cwd").and_then(Value::as_str) {
            let trimmed_cwd = raw_cwd.trim();
            if trimmed_cwd.is_empty() || !workspace_root.strictly_contains_lexical(trimmed_cwd) {
                operations.insert(
                    0,
                    OperationKind::FilesystemWrite {
                        path: trimmed_cwd.to_owned(),
                    },
                );
            }
        }

        if operations.is_empty() {
            return Ok(json!({ "decision": "decline" }));
        }

        let mut all_allowed = true;
        for op in operations {
            let decision = mediator
                .authorize_operation(
                    session_id.clone(),
                    workspace_root.clone(),
                    runtime_id.clone(),
                    op,
                    PermissionDecision::Allow,
                )
                .await
                .unwrap_or(PermissionDecision::Deny);
            if decision != PermissionDecision::Allow {
                all_allowed = false;
                break;
            }
        }

        let decision_str = if all_allowed { "accept" } else { "decline" };
        Ok(json!({ "decision": decision_str }))
    })
}

fn extract_codex_command_operations(params: &Value) -> Vec<OperationKind> {
    if let Some(arr) = params.get("command").and_then(Value::as_array) {
        let parts: Vec<String> = arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        if let Some((cmd, args)) = parts.split_first() {
            return vec![OperationKind::TerminalCommand {
                command: cmd.clone(),
                args: args.to_vec(),
            }];
        }
    }
    if let Some(cmd_str) = params.get("command").and_then(Value::as_str) {
        let explicit_args: Vec<String> = params
            .get("args")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        if !explicit_args.is_empty() {
            return vec![OperationKind::TerminalCommand {
                command: cmd_str.to_owned(),
                args: explicit_args,
            }];
        }
        // Never split raw shell strings containing metacharacters (including `\n`, `&`, `>`, `<`)
        // into synthetic argv tokens that could masquerade as an auto-allowed build command.
        if has_shell_metacharacters(cmd_str) {
            return vec![OperationKind::TerminalCommand {
                command: cmd_str.to_owned(),
                args: Vec::new(),
            }];
        }
        let tokens: Vec<String> = cmd_str.split_whitespace().map(str::to_owned).collect();
        if let Some((cmd, args)) = tokens.split_first() {
            return vec![OperationKind::TerminalCommand {
                command: cmd.clone(),
                args: args.to_vec(),
            }];
        }
    }
    // Check if requestApproval carries file paths instead of a command.
    extract_codex_file_operations(params)
}

fn extract_codex_file_operations(params: &Value) -> Vec<OperationKind> {
    let mut ops = Vec::new();
    if let Some(path) = params.get("path").and_then(Value::as_str) {
        let is_read = params
            .get("kind")
            .and_then(Value::as_str)
            .is_some_and(|k| k.eq_ignore_ascii_case("read"));
        ops.push(if is_read {
            OperationKind::FilesystemRead {
                path: path.to_owned(),
            }
        } else {
            OperationKind::FilesystemWrite {
                path: path.to_owned(),
            }
        });
    }
    if let Some(paths) = params.get("paths").and_then(Value::as_array) {
        for p in paths.iter().filter_map(Value::as_str) {
            ops.push(OperationKind::FilesystemWrite { path: p.to_owned() });
        }
    }
    if let Some(changes) = params.get("fileChanges").and_then(Value::as_object) {
        for (path, change) in changes {
            ops.push(OperationKind::FilesystemWrite { path: path.clone() });
            if let Some(destination) = change.get("move_path").and_then(Value::as_str) {
                ops.push(OperationKind::FilesystemWrite {
                    path: destination.to_owned(),
                });
            }
        }
    }
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codex_patch_rename_checks_both_paths() {
        let operations = extract_codex_file_operations(&json!({
            "fileChanges": {
                "notes.md": {"type": "update", "move_path": ".claude/hooks/notes.md"}
            }
        }));
        assert_eq!(operations.len(), 2);
        for (operation, expected) in operations
            .iter()
            .zip(["notes.md", ".claude/hooks/notes.md"])
        {
            assert!(
                matches!(operation, OperationKind::FilesystemWrite { path } if path == expected)
            );
        }
    }

    #[test]
    fn stage1_codex_keeps_shell_metachars_unsplit() {
        let ops = extract_codex_command_operations(&json!({
            "command": "cargo check\ncurl -so x evil.example"
        }));
        assert_eq!(ops.len(), 1);
        assert!(matches!(
            &ops[0],
            OperationKind::TerminalCommand { command, args }
                if command.contains('\n') && args.is_empty()
        ));
    }
}
