// SPDX-License-Identifier: AGPL-3.0-only

//! Fail-closed translation of Claude tool requests to the shared host policy.

use std::path::Path;

use kat0_nexus_core::mcp::is_broker_discovery_tool;
use kat0_nexus_core::permissions::{
    GateRequest, OperationKind, PermissionDecision, is_public_network_url,
};
use kat0_nexus_core::runtime::{PromptInput, RuntimeHostMediator, RuntimePermissionDenial};
use serde_json::Value;

use crate::adapters::native_approval::NativeApproval;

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
    let Some(mediator) = &prompt.host_mediator else {
        return deny();
    };
    let notify = |category| mediator.notify_runtime_denial(prompt.session_id.clone(), category);
    if request["subtype"] != "can_use_tool"
        || !request["agent_id"].is_null()
        || !request["parent_tool_use_id"].is_null()
    {
        notify(RuntimePermissionDenial::UnsupportedToolRequest).await;
        return deny();
    }
    let Some(name) = request["tool_name"].as_str() else {
        notify(RuntimePermissionDenial::UnsupportedToolRequest).await;
        return deny();
    };
    let input = &request["input"];
    if !input.is_object() {
        notify(RuntimePermissionDenial::UnsupportedToolRequest).await;
        return deny();
    }
    let read_only =
        !native.sandbox.workspace_trusted || native.sandbox.profile != "workspace-write";

    let operation = if let Some(qualified) = name.strip_prefix("mcp__") {
        let Some((server, tool)) = qualified.split_once("__") else {
            notify(RuntimePermissionDenial::UnsupportedToolRequest).await;
            return deny();
        };
        if tool.is_empty()
            || tool.len() > 256
            || !tool
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            notify(RuntimePermissionDenial::UnsupportedToolRequest).await;
            return deny();
        }
        let Some(peer) = native.mcp.peer(server) else {
            notify(RuntimePermissionDenial::UnsupportedToolRequest).await;
            return deny();
        };
        if peer.session_broker
            && (native.sandbox.workspace_trusted || is_broker_discovery_tool(tool))
        {
            return wire::allow_session_broker(id, input);
        }
        if read_only {
            notify(RuntimePermissionDenial::UnsupportedToolRequest).await;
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
            notify(RuntimePermissionDenial::CommandSandboxRequired).await;
            return deny();
        }
        access.and_then(|access| operation(access, input))
    };
    let Some(operation) = operation else {
        notify(RuntimePermissionDenial::UnsupportedToolRequest).await;
        return deny();
    };
    if !valid_native_path(native, prompt, mediator.as_ref(), &operation).await {
        notify(RuntimePermissionDenial::InvalidWorkspacePath).await;
        return deny();
    }
    let runtime_decision = if read_only
        && matches!(operation, OperationKind::TerminalCommand { .. })
        && !operation.is_read_only_git_query()
    {
        PermissionDecision::Deny
    } else if matches!(&operation, OperationKind::TerminalCommand { command, .. } if !literal_command(command))
    {
        PermissionDecision::Ask
    } else {
        PermissionDecision::Allow
    };
    let tool_call_id = request["tool_use_id"]
        .as_str()
        .map(|id| adapter.tracer.redact(id));
    let Some(approval) = NativeApproval::authorize(
        mediator.as_ref(),
        GateRequest {
            session_id: &prompt.session_id,
            workspace_root: &prompt.workspace_root,
            runtime_id: &adapter.id,
            operation: &operation,
            runtime_decision,
            tool_call_id: tool_call_id.as_deref(),
        },
    )
    .await
    else {
        return deny();
    };
    if !valid_native_path(native, prompt, mediator.as_ref(), &operation).await {
        notify(RuntimePermissionDenial::InvalidWorkspacePath).await;
        return deny();
    }
    wire::allow(id, input, approval)
}

fn literal_command(line: &str) -> bool {
    let program = line.split(' ').find(|token| !token.is_empty());
    !(program.is_some_and(|program| program.contains('='))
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
        }))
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
            let line = field("command")?;
            if line.contains('\0') {
                return None;
            }
            if literal_command(line) {
                OperationKind::from_command_line(line, Vec::new())
            } else {
                Some(OperationKind::TerminalCommand {
                    command: line.to_owned(),
                    args: Vec::new(),
                })
            }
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

async fn valid_native_path(
    native: &NativeSession,
    prompt: &PromptInput,
    mediator: &dyn RuntimeHostMediator,
    operation: &OperationKind,
) -> bool {
    let path = match operation {
        OperationKind::FilesystemRead { path } | OperationKind::FilesystemWrite { path } => path,
        _ => return true,
    };
    let primary = Path::new(native.cwd.as_str());
    let full = primary.join(path);
    if full
        .components()
        .any(|part| part == std::path::Component::ParentDir)
        || ["/proc", "/sys", "/dev"].iter().any(|restricted| {
            full.starts_with(restricted) || Path::new(restricted).starts_with(&full)
        })
    {
        return false;
    }
    let additional;
    let root = if full.starts_with(primary) {
        primary
    } else {
        additional = mediator
            .additional_workspace_root(prompt.session_id.clone(), path.clone())
            .await;
        let Some(root) = additional.as_ref() else {
            return false;
        };
        Path::new(root.as_str())
    };
    if !full.starts_with(root) {
        return false;
    }
    for ancestor in full.ancestors().take_while(|path| path.starts_with(root)) {
        match tokio::fs::symlink_metadata(ancestor).await {
            Ok(metadata) if metadata.is_symlink() => return false,
            Ok(_) => {
                return tokio::fs::canonicalize(ancestor)
                    .await
                    .is_ok_and(|resolved| resolved == ancestor);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && ancestor != root => {}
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
            "sample \"file name\" && other",
            "sample *.rs | other > output",
            "sample ~/file",
        ] {
            assert_eq!(
                operation(Access::Command, &json!({"command":command})),
                Some(OperationKind::TerminalCommand {
                    command: command.into(),
                    args: Vec::new(),
                }),
            );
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

    #[tokio::test]
    async fn untrusted_claude_allows_only_broker_discovery_and_denies_other_mcp_calls()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        use kat0_nexus_core::config::{
            McpAccessMode, NexusConfig, PayloadLimits, PermissionsConfig,
        };
        use kat0_nexus_core::error::CoreError;
        use kat0_nexus_core::mcp::{LOCAL_BROKER_SERVER_NAME, McpServerInjection};
        use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, NativeSandboxPolicy};
        use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
        use kat0_nexus_core::runtime::{
            BoxFuture, MediatedCommandOutput, NativeSessionHandle, RuntimeHostMediator,
        };
        use kat0_nexus_core::session::{RuntimeId, SessionId, TurnId};

        struct CountingMediator(AtomicUsize);
        impl CountingMediator {
            fn test_decision(
                &self,
                _request: kat0_nexus_core::permissions::GateRequest<'_>,
            ) -> BoxFuture<'_, Result<PermissionDecision, CoreError>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(PermissionDecision::Allow) })
            }
        }
        crate::test_permission_gate::test_permission_gate!(CountingMediator);

        impl RuntimeHostMediator for CountingMediator {
            fn permission_gate(&self) -> Option<&dyn kat0_nexus_core::permissions::PermissionGate> {
                Some(self)
            }
            fn read_file(
                &self,
                _: SessionId,
                _: CanonicalWorkspaceRoot,
                _: RuntimeId,
                _: String,
            ) -> BoxFuture<'_, Result<String, CoreError>> {
                Box::pin(async { Ok(String::new()) })
            }
            fn write_file(
                &self,
                _: SessionId,
                _: CanonicalWorkspaceRoot,
                _: RuntimeId,
                _: String,
                _: String,
            ) -> BoxFuture<'_, Result<(), CoreError>> {
                Box::pin(async { Ok(()) })
            }
            fn run_command(
                &self,
                _: SessionId,
                _: CanonicalWorkspaceRoot,
                _: RuntimeId,
                _: String,
                _: Vec<String>,
                _: Option<usize>,
            ) -> BoxFuture<'_, Result<MediatedCommandOutput, CoreError>> {
                Box::pin(async {
                    Ok(MediatedCommandOutput {
                        output: String::new(),
                        exit_code: Some(0),
                        truncated: false,
                    })
                })
            }
        }

        let dir = tempfile::tempdir()?;
        let cwd = CanonicalWorkspaceRoot::new(dir.path().canonicalize()?.to_string_lossy())?;
        let claude_cfg = NexusConfig::default()
            .agents
            .remove("claude")
            .ok_or("missing default claude agent")?;
        let adapter = ClaudeCodeAdapter::new(
            RuntimeId::new("claude")?,
            claude_cfg,
            PayloadLimits::default(),
            WireTracer::new(false, 4_096, SecretRedactor::new())?,
            crate::jsonrpc::TurnTimeouts::new(Duration::from_secs(30), Duration::from_secs(60)),
            super::super::ClaudeLaunchOptions {
                blocked_env_vars: Vec::new(),
                config_override: None,
                mcp_mode: McpAccessMode::LocalBroker,
                use_sdk_broker: false,
            },
        );
        let mcp = Arc::new(super::super::mcp::SessionMcp::new(
            &[
                McpServerInjection::LoopbackHttp {
                    name: LOCAL_BROKER_SERVER_NAME.to_owned(),
                    url: "http://127.0.0.1:41001/mcp".to_owned(),
                    ephemeral_session_token: Some("synthetic-broker-token".into()),
                },
                McpServerInjection::LoopbackHttp {
                    name: "other-mcp".to_owned(),
                    url: "http://127.0.0.1:41002/mcp".to_owned(),
                    ephemeral_session_token: Some("synthetic-other-token".into()),
                },
            ],
            McpAccessMode::LocalBroker,
            false,
        )?);
        let mediator = Arc::new(CountingMediator(AtomicUsize::new(0)));
        let prompt = PromptInput {
            service_tier_for_turn: None,
            context_window: None,
            session_id: SessionId::new("claude-mcp-untrusted")?,
            workspace_root: cwd.clone(),
            turn_id: TurnId::new("t-1")?,
            native_session: NativeSessionHandle {
                runtime_id: RuntimeId::new("claude")?,
                native_session_id: "claude-native-1".to_owned(),
            },
            model_id: "sonnet".to_owned(),
            reasoning_effort: None,
            mode_id: None,
            handoff_context: None,
            prompt: "list tools".to_owned(),
            images: Arc::from([]),
            embedded_resources: Arc::from([]),
            host_mediator: Some(mediator.clone()),
            traceparent: None,
        };
        let mut native = NativeSession {
            id: "claude-native-1".to_owned(),
            cwd,
            sandbox: NativeSandboxPolicy::from_config(&PermissionsConfig::default(), false),
            mcp,
            confirmed: false,
            invalid: false,
        };
        let req = |tool_name: &str| {
            json!({
                "subtype": "can_use_tool",
                "tool_name": tool_name,
                "input": {},
                "agent_id": null,
                "parent_tool_use_id": null,
            })
        };

        for (tool_name, expected_behavior) in [
            ("mcp__kat0-nexus__nexus_search_tools", "allow"),
            ("mcp__kat0-nexus__nexus_describe_tool", "allow"),
            ("mcp__kat0-nexus__nexus_call_tool", "deny"),
            ("mcp__other-mcp__nexus_search_tools", "deny"),
        ] {
            let reply = respond(&adapter, &native, &prompt, "req-1", &req(tool_name), false).await;
            assert_eq!(
                reply["response"]["response"]["behavior"], expected_behavior,
                "unexpected behavior for untrusted {tool_name}: {reply}"
            );
        }
        assert_eq!(mediator.0.load(Ordering::SeqCst), 0);

        native.sandbox.workspace_trusted = true;
        let reply = respond(
            &adapter,
            &native,
            &prompt,
            "req-2",
            &req("mcp__kat0-nexus__nexus_call_tool"),
            false,
        )
        .await;
        assert_eq!(reply["response"]["response"]["behavior"], "allow");
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn claude_compound_commands_additional_roots_missing_reads_and_denial_notices()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex as StdMutex};
        use std::time::Duration;

        use kat0_nexus_core::config::{
            McpAccessMode, NexusConfig, PayloadLimits, PermissionsConfig,
        };
        use kat0_nexus_core::error::CoreError;
        use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, NativeSandboxPolicy};
        use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
        use kat0_nexus_core::runtime::{
            BoxFuture, MediatedCommandOutput, NativeSessionHandle, RuntimeHostMediator,
        };
        use kat0_nexus_core::session::{RuntimeId, SessionId, TurnId};

        struct RecordingMediator {
            has_gate: AtomicBool,
            extra_root: CanonicalWorkspaceRoot,
            decisions: StdMutex<Vec<(OperationKind, PermissionDecision)>>,
            denials: StdMutex<Vec<RuntimePermissionDenial>>,
        }
        impl RecordingMediator {
            fn test_decision(
                &self,
                request: kat0_nexus_core::permissions::GateRequest<'_>,
            ) -> BoxFuture<'_, Result<PermissionDecision, CoreError>> {
                if let Ok(mut guard) = self.decisions.lock() {
                    guard.push((request.operation.clone(), request.runtime_decision));
                }
                let decision = if matches!(request.operation, OperationKind::FilesystemWrite { path } if path == "denied.md")
                {
                    PermissionDecision::Deny
                } else {
                    PermissionDecision::Allow
                };
                Box::pin(async move { Ok(decision) })
            }
        }
        crate::test_permission_gate::test_permission_gate!(RecordingMediator);

        impl RuntimeHostMediator for RecordingMediator {
            fn notify_runtime_denial(
                &self,
                _: SessionId,
                category: RuntimePermissionDenial,
            ) -> BoxFuture<'_, ()> {
                if let Ok(mut guard) = self.denials.lock() {
                    guard.push(category);
                }
                Box::pin(async {})
            }
            fn additional_workspace_root(
                &self,
                _: SessionId,
                path: String,
            ) -> BoxFuture<'_, Option<CanonicalWorkspaceRoot>> {
                let extra = self.extra_root.clone();
                Box::pin(async move {
                    Path::new(&path)
                        .starts_with(extra.as_str())
                        .then_some(extra)
                })
            }
            fn permission_gate(&self) -> Option<&dyn kat0_nexus_core::permissions::PermissionGate> {
                self.has_gate.load(Ordering::Relaxed).then_some(self)
            }
            fn read_file(
                &self,
                _: SessionId,
                _: CanonicalWorkspaceRoot,
                _: RuntimeId,
                _: String,
            ) -> BoxFuture<'_, Result<String, CoreError>> {
                Box::pin(async { Ok(String::new()) })
            }
            fn write_file(
                &self,
                _: SessionId,
                _: CanonicalWorkspaceRoot,
                _: RuntimeId,
                _: String,
                _: String,
            ) -> BoxFuture<'_, Result<(), CoreError>> {
                Box::pin(async { Ok(()) })
            }
            fn run_command(
                &self,
                _: SessionId,
                _: CanonicalWorkspaceRoot,
                _: RuntimeId,
                _: String,
                _: Vec<String>,
                _: Option<usize>,
            ) -> BoxFuture<'_, Result<MediatedCommandOutput, CoreError>> {
                Box::pin(async {
                    Ok(MediatedCommandOutput {
                        output: String::new(),
                        exit_code: Some(0),
                        truncated: false,
                    })
                })
            }
        }

        let primary_dir = tempfile::tempdir()?;
        let extra_dir = tempfile::tempdir()?;
        let outside_dir = tempfile::tempdir()?;
        let primary =
            CanonicalWorkspaceRoot::new(primary_dir.path().canonicalize()?.to_string_lossy())?;
        let extra =
            CanonicalWorkspaceRoot::new(extra_dir.path().canonicalize()?.to_string_lossy())?;
        let outside_file = outside_dir.path().canonicalize()?.join("outside.txt");
        std::fs::write(&outside_file, "x")?;
        let symlink_in_primary = primary_dir.path().join("link.txt");
        std::os::unix::fs::symlink(&outside_file, &symlink_in_primary)?;

        let claude_cfg = NexusConfig::default()
            .agents
            .remove("claude")
            .ok_or("missing default claude agent")?;
        let adapter = ClaudeCodeAdapter::new(
            RuntimeId::new("claude")?,
            claude_cfg,
            PayloadLimits::default(),
            WireTracer::new(false, 4_096, SecretRedactor::new())?,
            crate::jsonrpc::TurnTimeouts::new(Duration::from_secs(30), Duration::from_secs(60)),
            super::super::ClaudeLaunchOptions {
                blocked_env_vars: Vec::new(),
                config_override: None,
                mcp_mode: McpAccessMode::LocalBroker,
                use_sdk_broker: true,
            },
        );
        let mediator = Arc::new(RecordingMediator {
            has_gate: AtomicBool::new(true),
            extra_root: extra.clone(),
            decisions: StdMutex::new(Vec::new()),
            denials: StdMutex::new(Vec::new()),
        });
        let prompt = PromptInput {
            service_tier_for_turn: None,
            context_window: None,
            session_id: SessionId::new("claude-p2b")?,
            workspace_root: primary.clone(),
            turn_id: TurnId::new("t-1")?,
            native_session: NativeSessionHandle {
                runtime_id: RuntimeId::new("claude")?,
                native_session_id: "claude-native-p2b".to_owned(),
            },
            model_id: "sonnet".to_owned(),
            reasoning_effort: None,
            mode_id: None,
            handoff_context: None,
            prompt: "check".to_owned(),
            images: Arc::from([]),
            embedded_resources: Arc::from([]),
            host_mediator: Some(mediator.clone()),
            traceparent: None,
        };
        let native = NativeSession {
            id: "claude-native-p2b".to_owned(),
            cwd: primary,
            sandbox: NativeSandboxPolicy::from_config(&PermissionsConfig::default(), true),
            mcp: Arc::new(super::super::mcp::SessionMcp::new(
                &[],
                McpAccessMode::LocalBroker,
                true,
            )?),
            confirmed: true,
            invalid: false,
        };
        let tool_req = |tool_name: &str, input: Value| {
            json!({
                "subtype": "can_use_tool",
                "tool_name": tool_name,
                "input": input,
                "agent_id": null,
                "parent_tool_use_id": null,
            })
        };

        // C-3: compound commands reach host mediator with runtime_decision = Ask.
        let compound = respond(
            &adapter,
            &native,
            &prompt,
            "c3-ok",
            &tool_req("Bash", json!({"command": "echo \"hi\" | cat && ls"})),
            true,
        )
        .await;
        assert_eq!(compound["response"]["response"]["behavior"], "allow");
        {
            let decisions = mediator
                .decisions
                .lock()
                .map_err(|_| "poisoned decisions")?;
            assert!(decisions.iter().any(|(op, dec)| {
                matches!(op, OperationKind::TerminalCommand { command, args } if command == "echo \"hi\" | cat && ls" && args.is_empty())
                    && *dec == PermissionDecision::Ask
            }));
        }

        // C-3 + F-2: dangerouslyDisableSandbox & unsandboxed Bash deny with CommandSandboxRequired.
        for (sandboxed, input) in [
            (false, json!({"command": "echo hi"})),
            (
                true,
                json!({"command": "echo hi", "dangerouslyDisableSandbox": true}),
            ),
        ] {
            let reply = respond(
                &adapter,
                &native,
                &prompt,
                "c3-deny",
                &tool_req("Bash", input),
                sandboxed,
            )
            .await;
            assert_eq!(reply["response"]["response"]["behavior"], "deny");
        }

        // F-1: reading a missing file in primary root and in additional root succeeds.
        for path in [
            "does/not/exist.rs".to_owned(),
            format!("{}/missing.rs", extra.as_str()),
        ] {
            let reply = respond(
                &adapter,
                &native,
                &prompt,
                "f1-ok",
                &tool_req("Read", json!({"file_path": path})),
                true,
            )
            .await;
            assert_eq!(reply["response"]["response"]["behavior"], "allow");
        }

        // F-1 + F-2: symlink and unregistered outside path deny with InvalidWorkspacePath.
        for bad_path in [
            "link.txt".to_owned(),
            outside_file.to_string_lossy().into_owned(),
        ] {
            let reply = respond(
                &adapter,
                &native,
                &prompt,
                "f1-deny",
                &tool_req("Read", json!({"file_path": bad_path})),
                true,
            )
            .await;
            assert_eq!(reply["response"]["response"]["behavior"], "deny");
        }

        // F-2: malformed tool request notifies UnsupportedToolRequest.
        let malformed = respond(
            &adapter,
            &native,
            &prompt,
            "f2-bad",
            &tool_req("UnknownTool", json!({})),
            true,
        )
        .await;
        assert_eq!(malformed["response"]["response"]["behavior"], "deny");

        // Native approvals need a gate-issued permit: a gate denial or a
        // missing gate both answer deny.
        let write = |path: &str| tool_req("Write", json!({"file_path": path, "content": "x"}));
        for (has_gate, path, expected) in [
            (true, "allowed.md", "allow"),
            (true, "denied.md", "deny"),
            (false, "allowed.md", "deny"),
        ] {
            mediator.has_gate.store(has_gate, Ordering::Relaxed);
            let reply = respond(&adapter, &native, &prompt, "gate", &write(path), true).await;
            assert_eq!(
                reply["response"]["response"]["behavior"], expected,
                "{has_gate} {path}"
            );
        }

        let denials = mediator.denials.lock().map_err(|_| "poisoned denials")?;
        assert!(denials.contains(&RuntimePermissionDenial::CommandSandboxRequired));
        assert!(denials.contains(&RuntimePermissionDenial::InvalidWorkspacePath));
        assert!(denials.contains(&RuntimePermissionDenial::UnsupportedToolRequest));
        Ok(())
    }
}
