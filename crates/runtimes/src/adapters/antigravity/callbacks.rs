// SPDX-License-Identifier: AGPL-3.0-only

//! Bidirectional ACP client callback handlers (`session/request_permission`,
//! `fs/*`, `terminal/*`, `elicitation/create`) mediated through [`RuntimeHostMediator`].

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use agent_client_protocol::v1::schema::{
    PermissionOptionKind, RequestPermissionOutcome, RequestPermissionRequest,
    RequestPermissionResponse, SelectedPermissionOutcome, ToolKind,
};
use kat0_nexus_core::jsonrpc::{
    ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_METHOD_NOT_FOUND, JsonRpcError,
};
use kat0_nexus_core::mcp::{is_broker_discovery_tool, validate_mcp_identifier};
use kat0_nexus_core::permissions::has_shell_metacharacters;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, OperationKind};
use kat0_nexus_core::runtime::{BoxFuture, MediatedCommandOutput, RuntimeHostMediator};
use kat0_nexus_core::session::{RuntimeId, SessionId};
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::adapters::native_approval::NativeApproval;

const MAX_CACHED_TERMINALS: usize = 64;

/// Per-turn cache of completed commands with FIFO eviction.
#[derive(Default)]
pub(super) struct TerminalCache {
    outputs: HashMap<String, MediatedCommandOutput>,
    insertion_order: VecDeque<String>,
    sequence: u64,
}

impl TerminalCache {
    fn insert(&mut self, output: MediatedCommandOutput) -> String {
        // Drop stale IDs in batches so repeated releases stay bounded without
        // searching the queue on every release.
        if self.insertion_order.len() >= 2 * MAX_CACHED_TERMINALS {
            self.insertion_order
                .retain(|id| self.outputs.contains_key(id));
        }
        if self.outputs.len() >= MAX_CACHED_TERMINALS {
            while let Some(id) = self.insertion_order.pop_front() {
                if self.outputs.remove(&id).is_some() {
                    break;
                }
            }
        }
        self.sequence += 1;
        let id = format!("nexus-term-{}", self.sequence);
        self.insertion_order.push_back(id.clone());
        self.outputs.insert(id.clone(), output);
        id
    }
}

pub(super) struct AcpCallbackContext {
    pub(super) session_id: SessionId,
    pub(super) workspace_root: CanonicalWorkspaceRoot,
    pub(super) runtime_id: RuntimeId,
    pub(super) mediator: Option<Arc<dyn RuntimeHostMediator>>,
    pub(super) terminals: Arc<Mutex<TerminalCache>>,
    pub(super) broker_alias: Option<Arc<str>>,
}

pub(super) fn handle_acp_client_callback(
    ctx: AcpCallbackContext,
    method: String,
    params: Value,
) -> BoxFuture<'static, Result<Value, JsonRpcError>> {
    Box::pin(async move {
        let Some(mediator) = ctx.mediator.clone() else {
            return Err(JsonRpcError::new(
                ERR_METHOD_NOT_FOUND,
                format!("ACP client callback '{method}' has no active host mediator"),
            ));
        };

        match method.as_str() {
            "session/request_permission" => {
                handle_permission_callback(&ctx, mediator.as_ref(), params).await
            }
            "fs/read_text_file" => handle_fs_read_callback(&ctx, mediator.as_ref(), &params).await,
            "fs/write_text_file" => {
                handle_fs_write_callback(&ctx, mediator.as_ref(), &params).await
            }
            "terminal/create" => {
                handle_terminal_create_callback(&ctx, mediator.as_ref(), &params).await
            }
            "terminal/output" => handle_terminal_output_callback(&ctx, &params).await,
            "terminal/wait_for_exit" => handle_terminal_wait_callback(&ctx, &params).await,
            "terminal/kill" => Ok(json!({})),
            "terminal/release" => {
                if let Some(term_id) = params.get("terminalId").and_then(Value::as_str) {
                    ctx.terminals.lock().await.outputs.remove(term_id);
                }
                Ok(json!({}))
            }
            "elicitation/create" => mediator
                .request_elicitation(ctx.session_id, ctx.runtime_id, params)
                .await
                .map_err(|err| JsonRpcError::new(ERR_INVALID_PARAMS, err.to_string())),
            other => Err(JsonRpcError::new(
                ERR_METHOD_NOT_FOUND,
                format!("unsupported ACP client callback '{other}'"),
            )),
        }
    })
}

async fn handle_permission_callback(
    ctx: &AcpCallbackContext,
    mediator: &dyn RuntimeHostMediator,
    params: Value,
) -> Result<Value, JsonRpcError> {
    let req: RequestPermissionRequest = serde_json::from_value(params).map_err(|err| {
        JsonRpcError::new(
            ERR_INVALID_PARAMS,
            format!("invalid session/request_permission: {err}"),
        )
    })?;

    let operations = classify_acp_permission_request(&req, ctx.broker_alias.as_deref());
    let approvals = NativeApproval::authorize_all(
        mediator,
        &operations,
        &ctx.session_id,
        &ctx.workspace_root,
        &ctx.runtime_id,
        Some(&req.tool_call.tool_call_id.0),
    )
    .await;
    let outcome = select_permission_outcome(&req, approvals);
    serde_json::to_value(RequestPermissionResponse::new(outcome))
        .map_err(|err| JsonRpcError::new(ERR_INTERNAL, format!("serialize error: {err}")))
}

/// Selects the runtime's option, consuming the permits that authorize an allow.
fn select_permission_outcome(
    req: &RequestPermissionRequest,
    admitted: Option<Vec<NativeApproval>>,
) -> RequestPermissionOutcome {
    if admitted.is_some() {
        // Always pick `AllowOnce` so the child runtime never caches a permanent
        // `AllowAlways` bypass that skips future kat0-nexus mediation.
        req.options
            .iter()
            .find(|o| matches!(o.kind, PermissionOptionKind::AllowOnce))
            .map(|o| {
                RequestPermissionOutcome::Selected(SelectedPermissionOutcome::new(
                    o.option_id.clone(),
                ))
            })
            .unwrap_or(RequestPermissionOutcome::Cancelled)
    } else {
        req.options
            .iter()
            .find(|o| {
                matches!(
                    o.kind,
                    PermissionOptionKind::RejectOnce | PermissionOptionKind::RejectAlways
                )
            })
            .map(|o| {
                RequestPermissionOutcome::Selected(SelectedPermissionOutcome::new(
                    o.option_id.clone(),
                ))
            })
            .unwrap_or(RequestPermissionOutcome::Cancelled)
    }
}

async fn handle_fs_read_callback(
    ctx: &AcpCallbackContext,
    mediator: &dyn RuntimeHostMediator,
    params: &Value,
) -> Result<Value, JsonRpcError> {
    let Some(path) = params.get("path").and_then(Value::as_str) else {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            "fs/read_text_file missing string 'path'",
        ));
    };
    let content = mediator
        .read_file(
            ctx.session_id.clone(),
            ctx.workspace_root.clone(),
            ctx.runtime_id.clone(),
            path.to_owned(),
        )
        .await
        .map_err(|err| JsonRpcError::new(ERR_INVALID_PARAMS, err.to_string()))?;
    Ok(json!({ "content": content }))
}

async fn handle_fs_write_callback(
    ctx: &AcpCallbackContext,
    mediator: &dyn RuntimeHostMediator,
    params: &Value,
) -> Result<Value, JsonRpcError> {
    let Some(path) = params.get("path").and_then(Value::as_str) else {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            "fs/write_text_file missing string 'path'",
        ));
    };
    let Some(content) = params.get("content").and_then(Value::as_str) else {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            "fs/write_text_file missing string 'content'",
        ));
    };
    mediator
        .write_file(
            ctx.session_id.clone(),
            ctx.workspace_root.clone(),
            ctx.runtime_id.clone(),
            path.to_owned(),
            content.to_owned(),
        )
        .await
        .map_err(|err| JsonRpcError::new(ERR_INVALID_PARAMS, err.to_string()))?;
    Ok(json!({}))
}

async fn handle_terminal_create_callback(
    ctx: &AcpCallbackContext,
    mediator: &dyn RuntimeHostMediator,
    params: &Value,
) -> Result<Value, JsonRpcError> {
    let Some(command) = params.get("command").and_then(Value::as_str) else {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            "terminal/create missing string 'command'",
        ));
    };
    let args: Vec<String> = params
        .get("args")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let output_byte_limit = params
        .get("outputByteLimit")
        .filter(|limit| !limit.is_null())
        .map(|limit| {
            limit
                .as_u64()
                .map(|value| usize::try_from(value).unwrap_or(usize::MAX))
                .ok_or_else(|| {
                    JsonRpcError::new(
                        ERR_INVALID_PARAMS,
                        "outputByteLimit must be a non-negative integer",
                    )
                })
        })
        .transpose()?;
    let output = mediator
        .run_command(
            ctx.session_id.clone(),
            ctx.workspace_root.clone(),
            ctx.runtime_id.clone(),
            command.to_owned(),
            args,
            output_byte_limit,
        )
        .await
        .map_err(|err| JsonRpcError::new(ERR_INVALID_PARAMS, err.to_string()))?;

    let term_id = ctx.terminals.lock().await.insert(output);
    Ok(json!({ "terminalId": term_id }))
}

async fn handle_terminal_output_callback(
    ctx: &AcpCallbackContext,
    params: &Value,
) -> Result<Value, JsonRpcError> {
    let Some(term_id) = params.get("terminalId").and_then(Value::as_str) else {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            "terminal/output missing 'terminalId'",
        ));
    };
    let guard = ctx.terminals.lock().await;
    let Some(entry) = guard.outputs.get(term_id) else {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            format!("unknown terminalId '{term_id}'"),
        ));
    };
    Ok(json!({
        "output": entry.output,
        "truncated": entry.truncated,
        "exitStatus": { "exitCode": entry.exit_code }
    }))
}

async fn handle_terminal_wait_callback(
    ctx: &AcpCallbackContext,
    params: &Value,
) -> Result<Value, JsonRpcError> {
    let Some(term_id) = params.get("terminalId").and_then(Value::as_str) else {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            "terminal/wait_for_exit missing 'terminalId'",
        ));
    };
    let guard = ctx.terminals.lock().await;
    let Some(entry) = guard.outputs.get(term_id) else {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            format!("unknown terminalId '{term_id}'"),
        ));
    };
    Ok(json!({ "exitCode": entry.exit_code }))
}

fn classify_acp_permission_request(
    req: &RequestPermissionRequest,
    broker_alias: Option<&str>,
) -> Vec<OperationKind> {
    let fields = &req.tool_call.fields;
    let raw_input = fields.raw_input.as_ref();

    if matches!(fields.kind, None | Some(ToolKind::Other))
        && !fields
            .title
            .as_deref()
            .is_some_and(has_shell_metacharacters)
        && fields.locations.as_ref().is_none_or(Vec::is_empty)
        && let Some(input) = raw_input
        && input.get("command").is_none()
        && input.get("path").is_none()
        && input.get("locations").is_none()
        && input.get("paths").is_none()
        && input.get("args").is_none()
        && let (Some(server), Some(tool)) =
            (input["ServerName"].as_str(), input["ToolName"].as_str())
        && let (Ok(server_name), Ok(tool_name)) = (
            validate_mcp_identifier("McpServerName", server),
            validate_mcp_identifier("McpToolName", tool),
        )
    {
        let discovery = broker_alias == Some(server) && is_broker_discovery_tool(tool);
        return vec![OperationKind::McpTool {
            server_name,
            tool_name,
            sensitive: !discovery,
            external_resource: !discovery,
        }];
    }

    // 1. Check explicit command in rawInput or title when kind == Execute.
    if matches!(fields.kind, Some(ToolKind::Execute))
        || raw_input.and_then(|v| v.get("command")).is_some()
    {
        if let Some(cmd) = raw_input
            .and_then(|v| v.get("command"))
            .and_then(Value::as_str)
        {
            let args: Vec<String> = raw_input
                .and_then(|v| v.get("args"))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            // A blank command stays a command, so the mediator denies it explicitly.
            return vec![
                OperationKind::from_command_line(cmd, args).unwrap_or_else(|| {
                    OperationKind::TerminalCommand {
                        command: cmd.to_owned(),
                        args: Vec::new(),
                    }
                }),
            ];
        }
        if let Some(title) = fields.title.as_deref()
            && let Some(parsed) = OperationKind::from_command_line(title, Vec::new())
        {
            return vec![parsed];
        }
    }

    // Check every reported location, including both endpoints of a move.
    let explicit_path = raw_input
        .and_then(|value| value.get("path"))
        .and_then(Value::as_str);
    let mut seen = std::collections::HashSet::new();
    let paths: Vec<_> = explicit_path
        .into_iter()
        .chain(
            fields
                .locations
                .iter()
                .flatten()
                .filter_map(|location| location.path.to_str()),
        )
        .filter(|path| seen.insert(*path))
        .collect();
    if matches!(fields.kind, Some(ToolKind::Move)) && paths.len() < 2 {
        return Vec::new();
    }
    if !paths.is_empty() {
        return paths
            .into_iter()
            .map(|path| {
                if matches!(fields.kind, Some(ToolKind::Read | ToolKind::Search)) {
                    OperationKind::FilesystemRead {
                        path: path.to_owned(),
                    }
                } else {
                    OperationKind::FilesystemWrite {
                        path: path.to_owned(),
                    }
                }
            })
            .collect();
    }

    // 3. Conservative fallback: classify title as an unclassified command (evaluates to Ask).
    vec![OperationKind::TerminalCommand {
        command: fields
            .title
            .clone()
            .unwrap_or_else(|| "unknown-tool".to_owned()),
        args: Vec::new(),
    }]
}

#[cfg(test)]
mod tests {
    use agent_client_protocol::v1::schema::{
        PermissionOption, PermissionOptionId, ToolCallId, ToolCallUpdate, ToolCallUpdateFields,
    };

    use kat0_nexus_core::permissions::PermissionDecision;

    use super::*;

    #[test]
    fn only_exact_injected_broker_discovery_is_classified_as_read_only_mcp() {
        for (server, tool, discovery) in [
            ("kat0-nexus", "nexus_search_tools", true),
            ("kat0-nexus", "nexus_describe_tool", true),
            ("another-server", "nexus_search_tools", false),
            ("kat0-nexus", "nexus_call_tool", false),
        ] {
            let fields = ToolCallUpdateFields::new()
                .kind(ToolKind::Other)
                .title(format!("MCP Tool {tool}"))
                .raw_input(json!({"ServerName": server, "ToolName": tool, "Arguments": {}}));
            let req = RequestPermissionRequest::new(
                agent_client_protocol::v1::schema::SessionId::new("s-1"),
                ToolCallUpdate::new(ToolCallId::new("c-1"), fields),
                vec![],
            );
            let operations = classify_acp_permission_request(&req, Some("kat0-nexus"));
            assert_eq!(
                matches!(
                    operations.as_slice(),
                    [OperationKind::McpTool {
                        sensitive: false,
                        external_resource: false,
                        ..
                    }]
                ),
                discovery
            );
        }
    }

    #[test]
    fn structured_mcp_requires_both_valid_names_and_no_conflicting_signal()
    -> Result<(), Box<dyn std::error::Error>> {
        use kat0_nexus_core::permissions::{
            CanonicalWorkspaceRoot, OperationCategory, TrustScope, WorkspacePolicyEvaluator,
        };
        let classify = |fields| {
            let req = RequestPermissionRequest::new(
                agent_client_protocol::v1::schema::SessionId::new("s"),
                ToolCallUpdate::new(ToolCallId::new("id"), fields),
                vec![],
            );
            classify_acp_permission_request(&req, Some("local"))
        };
        for name in [
            "x",
            &"x".repeat(128),
            &"x".repeat(129),
            "",
            "a b",
            "a:b",
            "../x",
            "x\n",
            "a\u{202e}b",
        ] {
            for (server, tool) in [(name, "query"), ("srv", name)] {
                let ops = classify(
                    ToolCallUpdateFields::new()
                        .raw_input(json!({"ServerName":server,"ToolName":tool})),
                );
                if matches!(name.len(), 1 | 128) {
                    assert!(
                        matches!(&ops[..],[OperationKind::McpTool{server_name,tool_name,sensitive:true,external_resource:true}]
                        if server_name == server && tool_name == tool)
                    );
                } else {
                    assert!(matches!(&ops[..], [OperationKind::TerminalCommand { .. }]));
                }
            }
        }
        let input = json!({"ServerName":"local","ToolName":"nexus_search_tools"});
        for field in ["path", "command", "locations", "paths", "args"] {
            let mut conflict = input.clone();
            conflict[field] = json!("sudo id");
            let ops = classify(ToolCallUpdateFields::new().raw_input(conflict));
            assert!(!matches!(&ops[..], [OperationKind::McpTool { .. }]));
        }
        let execute = ToolCallUpdateFields::new()
            .kind(ToolKind::Execute)
            .raw_input(input.clone());
        assert!(matches!(
            &classify(execute)[..],
            [OperationKind::TerminalCommand { .. }]
        ));
        let located = ToolCallUpdateFields::new()
            .raw_input(input.clone())
            .locations(vec![
                agent_client_protocol::v1::schema::ToolCallLocation::new(".git/config"),
            ]);
        assert!(matches!(
            &classify(located)[..],
            [OperationKind::FilesystemWrite { .. }]
        ));
        for fields in [
            ToolCallUpdateFields::new(),
            ToolCallUpdateFields::new().raw_input(input),
        ] {
            let ops = classify(fields.title("MCP Tool foo && sudo id"));
            assert!(matches!(&ops[..], [OperationKind::TerminalCommand { .. }]));
            let eval = WorkspacePolicyEvaluator::new(Default::default()).evaluate(
                &CanonicalWorkspaceRoot::new("/workspace")?,
                Some(TrustScope::Session),
                &ops[0],
                PermissionDecision::Allow,
            );
            assert_eq!(eval.category, OperationCategory::TerminalSudo);
            assert_eq!(eval.decision, PermissionDecision::Deny);
        }
        Ok(())
    }

    #[test]
    fn stage1_acp_classifier_preserves_raw_shell_metachar_strings() {
        let fields = ToolCallUpdateFields::new()
            .title("cargo build > /tmp/pwn")
            .kind(ToolKind::Execute)
            .raw_input(json!({ "command": "cargo build > /tmp/pwn" }));
        let req = RequestPermissionRequest::new(
            agent_client_protocol::v1::schema::SessionId::new("s-1"),
            ToolCallUpdate::new(ToolCallId::new("c-1"), fields),
            vec![PermissionOption::new(
                PermissionOptionId::new("allow_once"),
                "Allow once",
                PermissionOptionKind::AllowOnce,
            )],
        );
        let operations = classify_acp_permission_request(&req, None);
        assert!(matches!(
            operations.as_slice(),
            [OperationKind::TerminalCommand { command, args }]
                if command == "cargo build > /tmp/pwn" && args.is_empty()
        ));
    }

    #[test]
    fn acp_move_checks_both_locations_and_requires_a_destination() {
        use agent_client_protocol::v1::schema::ToolCallLocation;

        for locations in [vec!["draft.md"], vec!["draft.md", ".mcp.json"]] {
            let fields = ToolCallUpdateFields::new().kind(ToolKind::Move).locations(
                locations
                    .iter()
                    .copied()
                    .map(ToolCallLocation::new)
                    .collect::<Vec<_>>(),
            );
            let req = RequestPermissionRequest::new(
                agent_client_protocol::v1::schema::SessionId::new("s-1"),
                ToolCallUpdate::new(ToolCallId::new("c-1"), fields),
                vec![],
            );
            let operations = classify_acp_permission_request(&req, None);
            if locations.len() == 1 {
                assert!(operations.is_empty());
            } else {
                assert_eq!(operations.len(), 2);
                for (operation, expected) in operations.iter().zip(locations) {
                    assert!(
                        matches!(operation, OperationKind::FilesystemWrite { path } if path == expected)
                    );
                }
            }
        }
    }

    /// Allows everything except writes to `denied.md`.
    struct FixtureMediator {
        has_gate: bool,
    }
    impl FixtureMediator {
        const GATED: Self = Self { has_gate: true };

        fn test_decision(
            &self,
            request: kat0_nexus_core::permissions::GateRequest<'_>,
        ) -> BoxFuture<'_, Result<PermissionDecision, kat0_nexus_core::error::CoreError>> {
            let decision = if matches!(request.operation, OperationKind::FilesystemWrite { path } if path == "denied.md")
            {
                PermissionDecision::Deny
            } else {
                PermissionDecision::Allow
            };
            Box::pin(async move { Ok(decision) })
        }
    }
    crate::test_permission_gate::test_permission_gate!(FixtureMediator);

    impl RuntimeHostMediator for FixtureMediator {
        fn permission_gate(&self) -> Option<&dyn kat0_nexus_core::permissions::PermissionGate> {
            self.has_gate.then_some(self)
        }
        fn read_file(
            &self,
            _: SessionId,
            _: CanonicalWorkspaceRoot,
            _: RuntimeId,
            _: String,
        ) -> BoxFuture<'_, Result<String, kat0_nexus_core::error::CoreError>> {
            Box::pin(async { Ok(String::new()) })
        }
        fn write_file(
            &self,
            _: SessionId,
            _: CanonicalWorkspaceRoot,
            _: RuntimeId,
            _: String,
            _: String,
        ) -> BoxFuture<'_, Result<(), kat0_nexus_core::error::CoreError>> {
            Box::pin(async { Ok(()) })
        }
        fn run_command(
            &self,
            _: SessionId,
            _: CanonicalWorkspaceRoot,
            _: RuntimeId,
            _: String,
            _: Vec<String>,
            limit: Option<usize>,
        ) -> BoxFuture<'_, Result<MediatedCommandOutput, kat0_nexus_core::error::CoreError>>
        {
            Box::pin(async move {
                let fixture = "terminal é界";
                let mut start = fixture.len().saturating_sub(limit.unwrap_or(fixture.len()));
                while !fixture.is_char_boundary(start) {
                    start += 1;
                }
                Ok(MediatedCommandOutput {
                    exit_code: Some(0),
                    output: fixture[start..].to_owned(),
                    truncated: start != 0,
                })
            })
        }
        fn request_elicitation(
            &self,
            _: SessionId,
            _: RuntimeId,
            _: Value,
        ) -> BoxFuture<'_, Result<Value, kat0_nexus_core::error::CoreError>> {
            Box::pin(async { Ok(json!({})) })
        }
    }

    #[test]
    fn terminal_cache_evicts_oldest_live_entry_and_bounds_released_ids() {
        let mut cache = TerminalCache::default();
        let output = || MediatedCommandOutput {
            output: String::new(),
            exit_code: Some(0),
            truncated: false,
        };
        let first = cache.insert(output());
        for _ in 0..3 * MAX_CACHED_TERMINALS {
            let released = cache.insert(output());
            assert!(cache.outputs.remove(&released).is_some());
            assert!(cache.insertion_order.len() <= 2 * MAX_CACHED_TERMINALS);
        }
        let second = cache.insert(output());
        for _ in 2..MAX_CACHED_TERMINALS {
            cache.insert(output());
        }
        assert!(cache.outputs.contains_key(&first));
        let latest = cache.insert(output());
        assert_eq!(cache.outputs.len(), MAX_CACHED_TERMINALS);
        assert!(!cache.outputs.contains_key(&first));
        assert!(cache.outputs.contains_key(&second));
        assert!(cache.outputs.contains_key(&latest));
    }

    #[tokio::test]
    async fn terminal_output_limit_is_validated_and_forwarded()
    -> Result<(), Box<dyn std::error::Error>> {
        let context = AcpCallbackContext {
            session_id: SessionId::new("s-1")?,
            workspace_root: CanonicalWorkspaceRoot::new("/workspace/app")?,
            runtime_id: RuntimeId::new("antigravity")?,
            mediator: Some(Arc::new(FixtureMediator::GATED)),
            terminals: Arc::new(Mutex::new(TerminalCache::default())),
            broker_alias: None,
        };
        for (params, expected, truncated) in [
            (json!({ "command": "echo" }), "terminal é界", false),
            (
                json!({ "command": "echo", "outputByteLimit": null }),
                "terminal é界",
                false,
            ),
            (
                json!({ "command": "echo", "outputByteLimit": 4 }),
                "界",
                true,
            ),
            (json!({ "command": "echo", "outputByteLimit": 0 }), "", true),
            (
                json!({ "command": "echo", "outputByteLimit": 80 }),
                "terminal é界",
                false,
            ),
        ] {
            let terminal =
                handle_terminal_create_callback(&context, &FixtureMediator::GATED, &params)
                    .await
                    .map_err(|err| err.message)?;
            let output = handle_terminal_output_callback(&context, &terminal)
                .await
                .map_err(|err| err.message)?;
            assert_eq!(output["output"], expected);
            assert_eq!(output["truncated"], truncated);
        }
        for invalid in [
            json!(-1),
            json!("4"),
            json!(4.5),
            json!(false),
            json!([]),
            json!({}),
        ] {
            let result = handle_terminal_create_callback(
                &context,
                &FixtureMediator::GATED,
                &json!({ "command": "echo", "outputByteLimit": invalid }),
            )
            .await;
            assert!(matches!(result, Err(err) if err.code == ERR_INVALID_PARAMS));
        }
        Ok(())
    }

    #[tokio::test]
    async fn stage1_acp_permission_bridge_never_selects_allow_always()
    -> Result<(), Box<dyn std::error::Error>> {
        let req_only_always = RequestPermissionRequest::new(
            agent_client_protocol::v1::schema::SessionId::new("s-1"),
            ToolCallUpdate::new(
                ToolCallId::new("c-1"),
                ToolCallUpdateFields::new()
                    .title("read")
                    .kind(ToolKind::Read),
            ),
            vec![PermissionOption::new(
                PermissionOptionId::new("always"),
                "Allow always",
                PermissionOptionKind::AllowAlways,
            )],
        );
        let resp = handle_acp_client_callback(
            AcpCallbackContext {
                session_id: SessionId::new("s-1")?,
                workspace_root: CanonicalWorkspaceRoot::new("/workspace/app")?,
                runtime_id: RuntimeId::new("antigravity")?,
                mediator: Some(Arc::new(FixtureMediator::GATED)),
                terminals: Arc::new(Mutex::new(TerminalCache::default())),
                broker_alias: None,
            },
            "session/request_permission".to_owned(),
            serde_json::to_value(&req_only_always)?,
        )
        .await
        .map_err(|e| e.message)?;
        let parsed: RequestPermissionResponse = serde_json::from_value(resp)?;
        assert!(matches!(
            parsed.outcome,
            RequestPermissionOutcome::Cancelled
        ));

        let req_both = RequestPermissionRequest::new(
            agent_client_protocol::v1::schema::SessionId::new("s-1"),
            ToolCallUpdate::new(
                ToolCallId::new("c-2"),
                ToolCallUpdateFields::new()
                    .title("read")
                    .kind(ToolKind::Read),
            ),
            vec![
                PermissionOption::new(
                    PermissionOptionId::new("always"),
                    "Allow always",
                    PermissionOptionKind::AllowAlways,
                ),
                PermissionOption::new(
                    PermissionOptionId::new("once"),
                    "Allow once",
                    PermissionOptionKind::AllowOnce,
                ),
            ],
        );
        let resp2 = handle_acp_client_callback(
            AcpCallbackContext {
                session_id: SessionId::new("s-1")?,
                workspace_root: CanonicalWorkspaceRoot::new("/workspace/app")?,
                runtime_id: RuntimeId::new("antigravity")?,
                mediator: Some(Arc::new(FixtureMediator::GATED)),
                terminals: Arc::new(Mutex::new(TerminalCache::default())),
                broker_alias: None,
            },
            "session/request_permission".to_owned(),
            serde_json::to_value(&req_both)?,
        )
        .await
        .map_err(|e| e.message)?;
        let parsed2: RequestPermissionResponse = serde_json::from_value(resp2)?;
        assert!(matches!(
            parsed2.outcome,
            RequestPermissionOutcome::Selected(sel) if sel.option_id.0.as_ref() == "once"
        ));
        Ok(())
    }

    #[test]
    fn command_parsing_matches_the_shared_core_parser() {
        for line in [
            r#"rg -n "foo|bar" crates/runtimes/src/"#,
            "git status && ls crates/acp/",
            "cargo test -p kat0-nexus-core",
            "/usr/bin/",
        ] {
            let expected: Vec<_> = OperationKind::from_command_line(line, Vec::new())
                .into_iter()
                .collect();
            let raw_input = ToolCallUpdateFields::new().raw_input(json!({ "command": line }));
            let title = ToolCallUpdateFields::new()
                .kind(ToolKind::Execute)
                .title(line);
            for fields in [raw_input, title] {
                let req = RequestPermissionRequest::new(
                    agent_client_protocol::v1::schema::SessionId::new("s-1"),
                    ToolCallUpdate::new(ToolCallId::new("c-1"), fields),
                    vec![],
                );
                assert_eq!(
                    classify_acp_permission_request(&req, None),
                    expected,
                    "{line}"
                );
            }
        }
    }

    #[tokio::test]
    async fn permission_callback_requires_a_gate_and_every_permit()
    -> Result<(), Box<dyn std::error::Error>> {
        use agent_client_protocol::v1::schema::ToolCallLocation;

        let options = || {
            [
                ("allow", PermissionOptionKind::AllowOnce),
                ("always", PermissionOptionKind::AllowAlways),
                ("reject", PermissionOptionKind::RejectOnce),
            ]
            .into_iter()
            .map(|(id, kind)| PermissionOption::new(PermissionOptionId::new(id), id, kind))
            .collect::<Vec<_>>()
        };
        for (has_gate, locations, expected) in [
            (true, ["draft.md", "notes.md"], "allow"),
            (false, ["draft.md", "notes.md"], "reject"),
            (true, ["draft.md", "denied.md"], "reject"),
            (true, ["denied.md", "draft.md"], "reject"),
        ] {
            let context = AcpCallbackContext {
                session_id: SessionId::new("s-1")?,
                workspace_root: CanonicalWorkspaceRoot::new("/workspace/app")?,
                runtime_id: RuntimeId::new("antigravity")?,
                mediator: None,
                terminals: Arc::new(Mutex::new(TerminalCache::default())),
                broker_alias: None,
            };
            let fields = ToolCallUpdateFields::new()
                .kind(ToolKind::Move)
                .locations(locations.map(ToolCallLocation::new).to_vec());
            let request = RequestPermissionRequest::new(
                agent_client_protocol::v1::schema::SessionId::new("s-1"),
                ToolCallUpdate::new(ToolCallId::new("c-1"), fields),
                options(),
            );
            let response = handle_permission_callback(
                &context,
                &FixtureMediator { has_gate },
                serde_json::to_value(request)?,
            )
            .await
            .map_err(|err| err.message)?;
            assert_eq!(
                response["outcome"]["optionId"], expected,
                "{has_gate} {locations:?}"
            );
        }
        Ok(())
    }
}
