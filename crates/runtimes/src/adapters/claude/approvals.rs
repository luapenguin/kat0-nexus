// SPDX-License-Identifier: AGPL-3.0-only

//! Fail-closed translation of Claude tool requests to the shared host policy.

use std::path::Path;

use kat0_nexus_core::permissions::{OperationKind, PermissionDecision, is_public_network_url};
use kat0_nexus_core::runtime::PromptInput;
use serde_json::Value;

use super::{ClaudeCodeAdapter, NativeSession, tools, wire};
use tools::Access;

pub(super) async fn respond(
    adapter: &ClaudeCodeAdapter,
    native: &NativeSession,
    prompt: &PromptInput,
    id: &str,
    request: &Value,
    bash_sandboxed: bool,
) -> Value {
    let deny = || wire::deny(id, request);
    if request["subtype"] != "can_use_tool"
        || !request["agent_id"].is_null()
        || !request["parent_tool_use_id"].is_null()
    {
        return deny();
    }
    let Some(mediator) = &prompt.host_mediator else {
        return deny();
    };
    let Some(name) = request["tool_name"].as_str() else {
        return deny();
    };
    let input = &request["input"];
    if !input.is_object() {
        return deny();
    }
    let read_only =
        !native.sandbox.workspace_trusted || native.sandbox.profile != "workspace-write";

    let operation = if let Some(qualified) = name.strip_prefix("mcp__") {
        let Some((server, tool)) = qualified.split_once("__") else {
            return deny();
        };
        if tool.is_empty()
            || tool.len() > 256
            || !tool
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return deny();
        }
        let Some(peer) = native.mcp.peer(server) else {
            return deny();
        };
        if peer.session_broker && native.sandbox.workspace_trusted {
            return wire::allow(id, input);
        }
        if read_only {
            return deny();
        }
        Some(OperationKind::McpTool {
            server_name: peer.name.clone(),
            tool_name: tool.to_owned(),
            sensitive: true,
            external_resource: true,
        })
    } else {
        let access = tools::access(name, read_only);
        if matches!(access, Some(Access::Command))
            && (!bash_sandboxed
                || native.mcp.has_token()
                || input
                    .get("dangerouslyDisableSandbox")
                    .is_some_and(|flag| flag.as_bool() != Some(false)))
        {
            return deny();
        }
        access.and_then(|access| operation(access, input))
    };
    let Some(operation) = operation else {
        return deny();
    };
    if !valid_native_path(native, &operation).await {
        return deny();
    }
    let runtime_decision = if read_only
        && matches!(operation, OperationKind::TerminalCommand { .. })
        && !operation.is_read_only_git_query()
    {
        PermissionDecision::Deny
    } else {
        PermissionDecision::Allow
    };
    let decision = mediator
        .authorize_operation(
            prompt.session_id.clone(),
            prompt.workspace_root.clone(),
            adapter.id.clone(),
            operation.clone(),
            runtime_decision,
        )
        .await;
    if matches!(decision, Ok(PermissionDecision::Allow))
        && valid_native_path(native, &operation).await
    {
        wire::allow(id, input)
    } else {
        deny()
    }
}

fn operation(access: Access, input: &Value) -> Option<OperationKind> {
    let field = |key: &str| {
        input
            .get(key)?
            .as_str()
            .filter(|s| !s.trim().is_empty() && s.len() <= 8192)
    };
    let read = |path: &str| {
        Some(OperationKind::FilesystemRead {
            path: path.to_owned(),
        })
    };
    let write = |path: &str| {
        Some(OperationKind::FilesystemWrite {
            path: path.to_owned(),
        })
    };
    match access {
        Access::Command => {
            // Preserve the same argv boundaries the shell uses for a simple command.
            // Assignments, shell separators, and comments change what the policy would see.
            let line = field("command")?;
            let program = line.split(' ').find(|token| !token.is_empty())?;
            if program.contains('=')
                || line.chars().any(|c| {
                    c.is_control()
                        || (c.is_whitespace() && c != ' ')
                        || matches!(
                            c,
                            '$' | '`'
                                | '\\'
                                | '\''
                                | '"'
                                | ';'
                                | '|'
                                | '&'
                                | '<'
                                | '>'
                                | '('
                                | ')'
                                | '*'
                                | '?'
                                | '['
                                | ']'
                                | '{'
                                | '}'
                                | '~'
                                | '#'
                                | '!'
                        )
                })
            {
                return None;
            }
            OperationKind::from_command_line(line, Vec::new())
        }
        Access::ReadFile => read(field("file_path")?),
        Access::WriteFile => write(field("file_path")?),
        Access::WriteNotebook => write(field("notebook_path")?),
        Access::Glob | Access::Grep => {
            if input.get("path").is_some() && field("path").is_none() {
                return None;
            }
            let key = if matches!(access, Access::Glob) {
                "pattern"
            } else {
                "glob"
            };
            if input.get(key).is_some()
                && field(key).is_none_or(|pattern| {
                    pattern.contains("..") || Path::new(pattern).is_absolute()
                })
            {
                return None;
            }
            read(field("path").unwrap_or("."))
        }
        Access::Fetch => {
            let url = field("url")?;
            is_public_network_url(url).then(|| OperationKind::NetworkAccess {
                target: url.to_owned(),
            })
        }
        Access::Search => Some(OperationKind::NetworkAccess {
            target: field("query")?.to_owned(),
        }),
    }
}

async fn valid_native_path(native: &NativeSession, operation: &OperationKind) -> bool {
    let (path, writing) = match operation {
        OperationKind::FilesystemRead { path } => (path, false),
        OperationKind::FilesystemWrite { path } => (path, true),
        _ => return true,
    };
    let root = Path::new(native.cwd.as_str());
    let full = root.join(path);
    if !full.starts_with(root)
        || ["/proc", "/sys", "/dev"].iter().any(|restricted| {
            full.starts_with(restricted) || Path::new(restricted).starts_with(&full)
        })
    {
        return false;
    }
    // Read and write paths must stay under their lexical root after native
    // resolution. Reject writes through symlinks before delegating to Claude.
    if full
        .components()
        .any(|part| part == std::path::Component::ParentDir)
    {
        return false;
    }
    for ancestor in full.ancestors() {
        match tokio::fs::canonicalize(ancestor).await {
            Ok(resolved) => return resolved == ancestor,
            Err(err) if writing && err.kind() == std::io::ErrorKind::NotFound => {
                if tokio::fs::symlink_metadata(ancestor).await.is_ok() {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn claude_shell_approval_requires_one_literal_program_and_argv() {
        for command in [
            "sample\u{00a0}arg",
            "COLOR=off sample",
            "sample # comment",
            "sample\targ",
        ] {
            assert!(operation(Access::Command, &json!({"command":command})).is_none());
        }
        assert_eq!(
            operation(
                Access::Command,
                &json!({"command":"  sample  --color=off "})
            ),
            Some(OperationKind::TerminalCommand {
                command: "sample".into(),
                args: vec!["--color=off".into()],
            }),
        );
    }
}
