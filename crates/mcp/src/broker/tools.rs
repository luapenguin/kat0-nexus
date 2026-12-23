// SPDX-License-Identifier: AGPL-3.0-only

//! MCP tool negotiation, permission evaluation, and dispatch.

use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use kat0_nexus_core::config::{MAX_TOOL_OUTPUT_BYTES_CAP, ToolDiscoveryMode};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::map_json_strings;
use kat0_nexus_core::mcp::{
    McpToolDescriptor, McpToolGrant, format_untrusted_mcp_output, sanitize_mcp_metadata_text,
};
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, PermissionDecision};
use kat0_nexus_core::session::SessionId;
use kat0_nexus_core::text::truncate_utf8;
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_core::traits::McpTurnContext;
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ErrorData,
    Implementation, JsonObject, ListToolsResult, PaginatedRequestParams, ProtocolVersion,
    ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::{RequestContext, RoleServer};
use serde_json::{Map, Value, json};

use crate::output::{bounded_output, inline_output};
use crate::{
    McpPolicyEvaluator, PROGRESSIVE_CALL_TOOL, PROGRESSIVE_DESCRIBE_TOOL, PROGRESSIVE_SEARCH_TOOL,
    RESOLVE_PAYLOAD_REF_TOOL, SESSION_RECALL_TOOL,
};

use super::http_auth::extract_session_binding;
use tokio::time::{Instant, timeout_at};

use super::{BrokerSessionBinding, McpApprovalOutcome, McpApprovalRequest, McpBrokerService};

const APPROVAL_ARGS_PREVIEW_BYTES: usize = 512;
const MAX_DIRECT_DESCRIPTION_BYTES: usize = 2_048;

impl McpBrokerService {
    fn resolve_workspace_root(
        &self,
        binding: Option<&BrokerSessionBinding>,
    ) -> Option<CanonicalWorkspaceRoot> {
        binding
            .map(|binding| &binding.identity.workspace_root)
            .or(self.workspace_root.as_ref())
            .cloned()
    }

    pub(super) fn resolve_session_id(binding: Option<&BrokerSessionBinding>) -> Option<SessionId> {
        binding.map(|binding| binding.identity.session_id.clone())
    }

    async fn evaluate_effective_decision(
        &self,
        descriptor: &McpToolDescriptor,
        workspace_root: Option<&CanonicalWorkspaceRoot>,
        turn: Option<&McpTurnContext>,
    ) -> Result<PermissionDecision, CoreError> {
        if self.config.read_only && (descriptor.sensitive || descriptor.external_resource) {
            return Ok(PermissionDecision::Deny);
        }
        let mut evaluator = McpPolicyEvaluator::new(self.config.permissions.clone());
        let key = qualified_grant_key(descriptor);
        let mut persisted = None;
        if let (Some(store), Some(ws)) = (&self.store, workspace_root) {
            persisted = store
                .get_mcp_tool_grant(ws.clone(), key.clone())
                .await?
                .map(|grant| grant.decision);
            if persisted.is_none()
                && descriptor.name != key
                && store
                    .get_mcp_tool_grant(ws.clone(), descriptor.name.clone())
                    .await?
                    .is_some_and(|grant| grant.decision == PermissionDecision::Deny)
            {
                persisted = Some(PermissionDecision::Deny);
            }
        }
        if let Some(decision) = persisted {
            evaluator.set_tool_policy(descriptor.name.clone(), decision);
        }
        let baseline = evaluator.evaluate_call(
            &descriptor.name,
            descriptor.sensitive,
            descriptor.external_resource,
            PermissionDecision::Allow,
        );
        if persisted.is_none()
            && baseline != PermissionDecision::Deny
            && let Some(turn) = turn.filter(|turn| turn.workspace_trusted)
            && workspace_root == Some(&turn.session.workspace_root)
            && let Some(grant) = self.session_grants.lock().await.lookup(&turn.session, &key)
        {
            return Ok(grant);
        }
        Ok(baseline)
    }

    async fn execute_target_tool(
        &self,
        target_name: &str,
        arguments: Option<Map<String, Value>>,
        explicit_binding: Option<&BrokerSessionBinding>,
        deadline: Instant,
    ) -> Result<CallToolResponse, ErrorData> {
        if self.revoked.load(Ordering::Acquire) {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text(
                    "MCP access has been centrally revoked for this session; tool call denied.",
                ),
            ])));
        }

        let turn = match self
            .recorder
            .resolve_turn(explicit_binding.map(|binding| &binding.identity))
            .await
        {
            Ok(turn) => turn,
            Err(err) => {
                return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                    ContentBlock::text(self.redact_str(&err.to_string())),
                ])));
            }
        };
        let Some(descriptor) = self.registry.describe(target_name).await else {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text(format!(
                    "unknown local MCP tool '{target_name}'; call {PROGRESSIVE_SEARCH_TOOL} to inspect available tools"
                )),
            ])));
        };

        if turn.as_ref().is_some_and(|turn| !turn.workspace_trusted)
            && (descriptor.sensitive || descriptor.external_resource)
        {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text("This MCP tool requires a trusted workspace."),
            ])));
        }

        let workspace_root = self.resolve_workspace_root(explicit_binding);
        let (grant_generation, workspace_generation) = {
            let grants = self.session_grants.lock().await;
            (grants.generation, grants.workspace_generation)
        };
        let decision = match self
            .evaluate_effective_decision(&descriptor, workspace_root.as_ref(), turn.as_ref())
            .await
        {
            Ok(d) => d,
            Err(err) => {
                let msg = self.redact_str(&format!("policy evaluation error: {err}"));
                return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                    ContentBlock::text(msg),
                ])));
            }
        };

        let raw_args_json = arguments
            .as_ref()
            .map_or_else(|| Ok("{}".to_owned()), serde_json::to_string)
            .unwrap_or_else(|_| "{}".to_owned());
        let redacted_args = self.redact_str(&raw_args_json);

        let mut approval_completion = None;
        match decision {
            PermissionDecision::Deny => {
                return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                    ContentBlock::text(format!(
                        "policy denied MCP tool '{}' (server '{}')",
                        descriptor.name, descriptor.server_name
                    )),
                ])));
            }
            PermissionDecision::Ask => {
                let (outcome, completion) = match self
                    .prompter
                    .prepare_approval(McpApprovalRequest {
                        deadline: Some(deadline),
                        server_name: descriptor.server_name.clone(),
                        tool_name: descriptor.name.clone(),
                        description: descriptor
                            .description
                            .as_deref()
                            .map(|d| self.redact_str(d)),
                        redacted_arguments: format_approval_args_preview(&redacted_args),
                        workspace_root: workspace_root.clone(),
                        turn: turn.clone(),
                    })
                    .await
                {
                    Ok(o) => o,
                    Err(err) => {
                        let msg = self.redact_str(&format!("approval escalation failed: {err}"));
                        return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                            ContentBlock::text(msg),
                        ])));
                    }
                };

                if let Some(original_turn) = &turn
                    && outcome != McpApprovalOutcome::Deny
                    && self
                        .recorder
                        .resolve_turn(Some(&original_turn.session))
                        .await
                        .ok()
                        .flatten()
                        .as_ref()
                        != Some(original_turn)
                {
                    return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                        ContentBlock::text("MCP approval expired with its originating turn."),
                    ])));
                }

                if matches!(
                    outcome,
                    McpApprovalOutcome::AllowSession | McpApprovalOutcome::DenySession
                ) {
                    let Some(turn) = turn.as_ref().filter(|turn| {
                        turn.workspace_trusted
                            && workspace_root.as_ref() == Some(&turn.session.workspace_root)
                    }) else {
                        return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                            ContentBlock::text(
                                "MCP session approval requires an active trusted workspace.",
                            ),
                        ])));
                    };
                    let mut grants = self.session_grants.lock().await;
                    if grant_generation != grants.generation {
                        return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                            ContentBlock::text("MCP session approval was revoked."),
                        ])));
                    }
                    grants.insert(
                        turn.session.clone(),
                        qualified_grant_key(&descriptor),
                        if outcome == McpApprovalOutcome::AllowSession {
                            PermissionDecision::Allow
                        } else {
                            PermissionDecision::Deny
                        },
                    );
                }
                match outcome {
                    McpApprovalOutcome::Deny | McpApprovalOutcome::DenySession => {
                        if let Some(complete) = completion {
                            complete(false).await;
                        }
                        return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                            ContentBlock::text(format!(
                                "user denied MCP tool '{}' (server '{}')",
                                descriptor.name, descriptor.server_name
                            )),
                        ])));
                    }
                    McpApprovalOutcome::AllowOnce | McpApprovalOutcome::AllowSession => {}
                    McpApprovalOutcome::AllowPersistent => {
                        if let (Some(store), Some(ws)) = (&self.store, workspace_root) {
                            // Serialize durable grants with workspace revocation. The SQLite
                            // worker executes admitted writes in enqueue order.
                            let grants = self.session_grants.lock().await;
                            if workspace_generation != grants.workspace_generation
                                || explicit_binding
                                    .is_some_and(|binding| binding.revoked.is_cancelled())
                            {
                                return Ok(CallToolResponse::Complete(CallToolResult::error(
                                    vec![ContentBlock::text("MCP workspace approval was revoked.")],
                                )));
                            }
                            if let Err(err) = store
                                .set_mcp_tool_grant(McpToolGrant {
                                    workspace_root: ws,
                                    tool_name: qualified_grant_key(&descriptor),
                                    decision: PermissionDecision::Allow,
                                    updated_at_ms: now_epoch_ms(),
                                })
                                .await
                            {
                                tracing::warn!(
                                    "failed to persist MCP tool grant: {}",
                                    self.redact_str(&err.to_string())
                                );
                                return Ok(CallToolResponse::Complete(CallToolResult::error(
                                    vec![ContentBlock::text(
                                        "MCP workspace approval could not be stored.",
                                    )],
                                )));
                            }
                        }
                    }
                }
                approval_completion = completion;
            }
            PermissionDecision::Allow => {}
        }

        // Re-check revocation after awaiting user approval.
        if self.revoked.load(Ordering::Acquire) {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text("MCP access was revoked before execution; tool call cancelled."),
            ])));
        }

        if let Some(complete) = approval_completion
            && !complete(true).await
        {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text("MCP approval expired with its originating turn."),
            ])));
        }

        let invocation = match self.registry.invoke(&descriptor, arguments, deadline).await {
            Ok(res) => res,
            Err(err) => {
                let redacted = self.redact_str(&err.to_string());
                return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                    ContentBlock::text(redacted),
                ])));
            }
        };

        // Re-check revocation immediately before recording tool exchange or returning payload (L6).
        if self.revoked.load(Ordering::Acquire) {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text(
                    "MCP access was revoked during execution; tool result discarded.",
                ),
            ])));
        }

        let raw_payload = if invocation.text.is_empty() {
            invocation
                .structured
                .as_ref()
                .and_then(|v| serde_json::to_string(v).ok())
                .unwrap_or_default()
        } else {
            invocation.text
        };

        let bounded_payload = bounded_output(
            self.redactor.snapshot(),
            raw_payload,
            self.config
                .limits
                .max_tool_output_bytes
                .min(MAX_TOOL_OUTPUT_BYTES_CAP),
            invocation.is_error,
        )
        .await;

        if self.revoked.load(Ordering::Acquire) {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text(
                    "MCP access was revoked during execution; tool result discarded.",
                ),
            ])));
        }

        let confirmed_ref = self
            .recorder
            .record_tool_exchange(
                turn,
                descriptor.server_name.clone(),
                descriptor.name.clone(),
                redacted_args,
                &bounded_payload,
                invocation.is_error,
            )
            .await;
        let inline = inline_output(&bounded_payload, invocation.is_error, confirmed_ref);
        let framed =
            format_untrusted_mcp_output(&descriptor.server_name, &descriptor.name, &inline);

        let result = if invocation.is_error {
            CallToolResult::error(vec![ContentBlock::text(framed)])
        } else {
            CallToolResult::success(vec![ContentBlock::text(framed)])
        };
        Ok(CallToolResponse::Complete(result))
    }

    pub(super) fn redact_str(&self, text: &str) -> String {
        self.redactor.redact(text)
    }

    fn redact_json_strings(&self, value: &mut Value) {
        map_json_strings(value, |text| self.redactor.redact(text));
    }

    async fn handle_progressive_search(
        &self,
        arguments: Option<Map<String, Value>>,
    ) -> Result<CallToolResponse, ErrorData> {
        let query = arguments
            .as_ref()
            .and_then(|m| m.get("query"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let limit = arguments
            .as_ref()
            .and_then(|m| m.get("limit"))
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(20)
            .clamp(1, 100);

        let matches = self.registry.search(query, limit).await;
        let summary: Vec<Value> = matches
            .into_iter()
            .map(|t| {
                let safe_desc = t
                    .description
                    .as_deref()
                    .map(|d| {
                        sanitize_mcp_metadata_text(
                            &self.redact_str(d),
                            MAX_DIRECT_DESCRIPTION_BYTES,
                        )
                    })
                    .unwrap_or_default();
                json!({
                    "name": t.name,
                    "server": t.server_name,
                    "description": safe_desc,
                    "sensitive": t.sensitive,
                    "external_resource": t.external_resource,
                })
            })
            .collect();
        let body = serde_json::to_string(&json!({ "tools": summary }))
            .unwrap_or_else(|_| "{\"tools\":[]}".to_owned());
        let framed = format_untrusted_mcp_output("kat0-nexus", PROGRESSIVE_SEARCH_TOOL, &body);
        Ok(CallToolResponse::Complete(CallToolResult::success(vec![
            ContentBlock::text(framed),
        ])))
    }

    async fn handle_progressive_describe(
        &self,
        arguments: Option<Map<String, Value>>,
    ) -> Result<CallToolResponse, ErrorData> {
        let Some(name) = arguments
            .as_ref()
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        else {
            return Err(ErrorData::invalid_params(
                "missing required string parameter 'name'",
                None,
            ));
        };

        if self.store.is_some()
            && let Some(builtin) = build_builtin_session_tools()
                .into_iter()
                .find(|t| t.name.as_ref() == name)
        {
            let body = serde_json::to_string(&json!({
                "name": builtin.name,
                "server": "kat0-nexus",
                "description": builtin.description,
                "input_schema": *builtin.input_schema,
                "sensitive": false,
                "external_resource": false,
            }))
            .unwrap_or_else(|_| "{}".to_owned());
            let framed =
                format_untrusted_mcp_output("kat0-nexus", PROGRESSIVE_DESCRIBE_TOOL, &body);
            return Ok(CallToolResponse::Complete(CallToolResult::success(vec![
                ContentBlock::text(framed),
            ])));
        }

        let Some(mut tool) = self.registry.describe(name).await else {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text(format!("unknown local MCP tool '{name}'")),
            ])));
        };
        let safe_desc = tool
            .description
            .as_deref()
            .map(|d| sanitize_mcp_metadata_text(&self.redact_str(d), MAX_DIRECT_DESCRIPTION_BYTES));
        self.redact_json_strings(&mut tool.input_schema);
        let body = serde_json::to_string(&json!({
            "name": tool.name,
            "server": tool.server_name,
            "description": safe_desc,
            "input_schema": tool.input_schema,
            "sensitive": tool.sensitive,
            "external_resource": tool.external_resource,
        }))
        .unwrap_or_else(|_| "{}".to_owned());
        let framed = format_untrusted_mcp_output("kat0-nexus", PROGRESSIVE_DESCRIBE_TOOL, &body);
        Ok(CallToolResponse::Complete(CallToolResult::success(vec![
            ContentBlock::text(framed),
        ])))
    }

    async fn handle_progressive_call(
        &self,
        arguments: Option<Map<String, Value>>,
        explicit_binding: Option<&BrokerSessionBinding>,
        deadline: Instant,
    ) -> Result<CallToolResponse, ErrorData> {
        let Some(args_map) = arguments else {
            return Err(ErrorData::invalid_params(
                "missing arguments object with 'name'",
                None,
            ));
        };
        let Some(target_name) = args_map
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        else {
            return Err(ErrorData::invalid_params(
                "missing required string parameter 'name'",
                None,
            ));
        };
        let inner_args = match args_map.get("arguments") {
            Some(Value::Object(obj)) => Some(obj.clone()),
            Some(Value::Null) | None => None,
            Some(_) => {
                return Err(ErrorData::invalid_params(
                    "'arguments' must be a JSON object when provided",
                    None,
                ));
            }
        };
        if target_name == SESSION_RECALL_TOOL {
            return self
                .handle_session_recall(inner_args, explicit_binding)
                .await;
        }
        if target_name == RESOLVE_PAYLOAD_REF_TOOL {
            return self
                .handle_resolve_payload_ref(inner_args, explicit_binding)
                .await;
        }
        self.execute_target_tool(target_name, inner_args, explicit_binding, deadline)
            .await
    }
}

impl ServerHandler for McpBrokerService {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "kat0-nexus-local-mcp-broker",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "kat0-nexus local MCP broker mediating strictly local MCP tools with centralized policy and auditing.",
            )
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(self.list_exposed_tools().await)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let binding = extract_session_binding(&context);
        self.call_bound_tool(request, binding.as_ref()).await
    }
}

impl McpBrokerService {
    async fn list_exposed_tools(&self) -> ListToolsResult {
        let mut tools = match self.config.discovery_mode {
            ToolDiscoveryMode::Progressive => build_progressive_tools(),
            ToolDiscoveryMode::Direct => self
                .registry
                .list_all()
                .await
                .into_iter()
                .map(|mut desc| {
                    desc.description = desc.description.as_deref().map(|d| {
                        sanitize_mcp_metadata_text(
                            &self.redact_str(d),
                            MAX_DIRECT_DESCRIPTION_BYTES,
                        )
                    });
                    self.redact_json_strings(&mut desc.input_schema);
                    descriptor_to_rmcp_tool(desc)
                })
                .collect(),
        };
        if self.store.is_some() {
            tools.extend(build_builtin_session_tools());
        }
        ListToolsResult::with_all_items(tools)
    }

    async fn call_bound_tool(
        &self,
        request: CallToolRequestParams,
        explicit_binding: Option<&BrokerSessionBinding>,
    ) -> Result<CallToolResponse, ErrorData> {
        // Bound dispatch even after a transport has sent its response headers.
        let deadline = Instant::now() + self.config.broker_budget;
        let dispatch = async {
            if let Some(binding) = explicit_binding {
                tokio::select! {
                    biased;
                    _ = binding.revoked.cancelled() => Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                        ContentBlock::text("MCP session token was revoked"),
                    ]))),
                    result = self.dispatch_tool(request, Some(binding), deadline) => result,
                }
            } else {
                self.dispatch_tool(request, None, deadline).await
            }
        };
        timeout_at(deadline, dispatch).await.unwrap_or_else(|_| {
            Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text("Local MCP tool call exceeded the broker deadline."),
            ])))
        })
    }

    pub(crate) async fn sdk_message(
        &self,
        binding: &BrokerSessionBinding,
        message: Value,
    ) -> Result<Value, kat0_nexus_core::error::CoreError> {
        if self.revoked.load(Ordering::Acquire) || binding.revoked.is_cancelled() {
            return Err(CoreError::PermissionDenied(
                "MCP session was revoked".into(),
            ));
        }
        let method = message["method"].as_str().unwrap_or_default();
        if message["jsonrpc"] != "2.0" {
            return Err(CoreError::InvalidConfig("invalid SDK MCP message".into()));
        }
        let Some(id) = message
            .get("id")
            .filter(|id| id.is_string() || id.is_i64() || id.is_u64())
        else {
            return if message.get("id").is_none() && method == "notifications/initialized" {
                Ok(json!({"jsonrpc":"2.0","result":{}}))
            } else {
                Err(CoreError::InvalidConfig(
                    "invalid SDK MCP request ID".into(),
                ))
            };
        };
        let result = match method {
            "initialize" => {
                let mut info = self.get_info();
                let latest = ProtocolVersion::LATEST_WITH_INITIALIZE;
                let offered = serde_json::from_value(message["params"]["protocolVersion"].clone()).ok();
                info.protocol_version = offered
                    .filter(|version| ProtocolVersion::known_up_to(&latest).contains(version))
                    .unwrap_or(latest);
                serde_json::to_value(info)
            }
            "ping" => Ok(json!({})),
            "tools/list" => serde_json::to_value(self.list_exposed_tools().await),
            "tools/call" => {
                let request = serde_json::from_value(message["params"].clone())
                    .map_err(|_| CoreError::InvalidConfig("invalid SDK MCP tool call".into()))?;
                match self.call_bound_tool(request, Some(binding)).await {
                    Ok(CallToolResponse::Complete(result)) => serde_json::to_value(result),
                    Ok(_) => return Err(CoreError::Runtime("unsupported SDK MCP tool result".into())),
                    Err(error) => return Ok(json!({"jsonrpc":"2.0","id":id,"error":error})),
                }
            }
            _ => return Ok(json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"Unsupported MCP method"}})),
        }.map_err(|_| CoreError::Runtime("could not encode SDK MCP response".into()))?;
        Ok(json!({"jsonrpc":"2.0","id":id,"result":result}))
    }

    async fn dispatch_tool(
        &self,
        request: CallToolRequestParams,
        explicit_binding: Option<&BrokerSessionBinding>,
        deadline: Instant,
    ) -> Result<CallToolResponse, ErrorData> {
        let name = request.name.as_ref();
        if name == SESSION_RECALL_TOOL {
            return self
                .handle_session_recall(request.arguments, explicit_binding)
                .await;
        }
        if name == RESOLVE_PAYLOAD_REF_TOOL {
            return self
                .handle_resolve_payload_ref(request.arguments, explicit_binding)
                .await;
        }
        match self.config.discovery_mode {
            ToolDiscoveryMode::Progressive => match name {
                PROGRESSIVE_SEARCH_TOOL => self.handle_progressive_search(request.arguments).await,
                PROGRESSIVE_DESCRIBE_TOOL => {
                    self.handle_progressive_describe(request.arguments).await
                }
                PROGRESSIVE_CALL_TOOL => {
                    self.handle_progressive_call(request.arguments, explicit_binding, deadline)
                        .await
                }
                other => Err(ErrorData::invalid_params(
                    format!(
                        "progressive discovery mode only exposes {PROGRESSIVE_SEARCH_TOOL}, {PROGRESSIVE_DESCRIBE_TOOL}, {PROGRESSIVE_CALL_TOOL}, {SESSION_RECALL_TOOL}, and {RESOLVE_PAYLOAD_REF_TOOL} (got '{other}')"
                    ),
                    None,
                )),
            },
            ToolDiscoveryMode::Direct => {
                self.execute_target_tool(name, request.arguments, explicit_binding, deadline)
                    .await
            }
        }
    }
}

fn qualified_grant_key(descriptor: &McpToolDescriptor) -> String {
    format!("{}/{}", descriptor.server_name, descriptor.upstream_name)
}

fn format_approval_args_preview(redacted_args: &str) -> String {
    if redacted_args.len() <= APPROVAL_ARGS_PREVIEW_BYTES {
        return redacted_args.to_owned();
    }
    let prefix = truncate_utf8(redacted_args, APPROVAL_ARGS_PREVIEW_BYTES);
    let omitted = redacted_args.len().saturating_sub(prefix.len());
    format!("{prefix}…[truncated {omitted} bytes]")
}

fn build_progressive_tools() -> Vec<Tool> {
    vec![
        Tool::new(
            Cow::Borrowed(PROGRESSIVE_SEARCH_TOOL),
            Cow::Borrowed(
                "Search available local MCP tools by keyword across configured local servers.",
            ),
            Arc::new(json_object(json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Case-insensitive keyword filter (empty lists all)" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
                }
            }))),
        ),
        Tool::new(
            Cow::Borrowed(PROGRESSIVE_DESCRIBE_TOOL),
            Cow::Borrowed(
                "Inspect the full JSON input schema and safety metadata of a discovered local MCP tool.",
            ),
            Arc::new(json_object(json!({
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "description": "Tool name returned by nexus_search_tools" }
                }
            }))),
        ),
        Tool::new(
            Cow::Borrowed(PROGRESSIVE_CALL_TOOL),
            Cow::Borrowed(
                "Invoke an authorized local MCP tool subject to kat0-nexus centralized policy and approval rules.",
            ),
            Arc::new(json_object(json!({
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "description": "Tool name returned by nexus_search_tools" },
                    "arguments": { "type": "object", "description": "Tool input arguments matching its schema" }
                }
            }))),
        ),
    ]
}

fn build_builtin_session_tools() -> Vec<Tool> {
    vec![
        Tool::new(
            Cow::Borrowed(SESSION_RECALL_TOOL),
            Cow::Borrowed(
                "Search prior events in the active logical session using local SQLite FTS5 full-text search (read-only, strictly scoped to the current session).",
            ),
            Arc::new(json_object(json!({
                "type": "object",
                "required": ["query"],
                "properties": {
                    "query": { "type": "string", "description": "Search query (supports file paths, error codes, identifiers, English/Spanish terms)" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 10, "description": "Maximum number of matching session events to return (default 5)" }
                }
            }))),
        ),
        Tool::new(
            Cow::Borrowed(RESOLVE_PAYLOAD_REF_TOOL),
            Cow::Borrowed(
                "Resolve a redacted spilled payload_ref:<hash> referenced by the active logical session (read-only, bounded, strictly scoped to the current session).",
            ),
            Arc::new(json_object(json!({
                "type": "object",
                "required": ["blob_hash"],
                "properties": {
                    "blob_hash": { "type": "string", "description": "64-char BLAKE3 hex hash (or 'payload_ref:<hex>') from the active session" },
                    "offset": { "type": "integer", "minimum": 0, "description": "Optional UTF-8 byte offset for pagination (default 0)" },
                    "max_bytes": { "type": "integer", "minimum": 1, "description": "Optional maximum byte slice to return (capped by payload limits)" }
                }
            }))),
        ),
    ]
}

fn descriptor_to_rmcp_tool(desc: McpToolDescriptor) -> Tool {
    let schema = match desc.input_schema {
        Value::Object(obj) => obj,
        _ => json_object(json!({ "type": "object" })),
    };
    Tool::new(
        Cow::Owned(desc.name),
        Cow::Owned(desc.description.unwrap_or_default()),
        Arc::new(schema),
    )
}

fn json_object(value: Value) -> JsonObject {
    match value {
        Value::Object(map) => map,
        _ => JsonObject::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{DenyOnAskPrompter, McpBrokerServiceConfig, NoopToolEventRecorder};
    use super::*;
    use crate::client::ToolRegistry;
    use kat0_nexus_core::config::{McpPermissions, PayloadLimits};
    use kat0_nexus_core::redaction::SharedRedactor;
    use secrecy::SecretString;
    use std::sync::Arc;

    #[test]
    fn broker_redaction_truncates_deep_schema() {
        use kat0_nexus_core::jsonrpc::MAX_JSON_TRAVERSAL_DEPTH;

        let redactor = SharedRedactor::default();
        redactor.register(SecretString::from("stage5-broker-secret".to_owned()));
        let broker = McpBrokerService::new(
            ToolRegistry::new(Vec::new()),
            McpBrokerServiceConfig {
                broker_budget: kat0_nexus_core::timeouts::BROKER_CEILING,
                discovery_mode: ToolDiscoveryMode::Progressive,
                permissions: McpPermissions::default(),
                read_only: false,
                limits: PayloadLimits::default(),
            },
            redactor,
            None,
            None,
            Arc::new(DenyOnAskPrompter),
            Arc::new(NoopToolEventRecorder),
        );
        let nested = (0..200).fold(Value::String("deep-secret".to_owned()), |child, _| {
            Value::Array(vec![child])
        });
        let mut value = Value::Array(vec![
            Value::String("stage5-broker-secret".to_owned()),
            nested,
        ]);
        broker.redact_json_strings(&mut value);
        assert_eq!(value[0], "[REDACTED]");
        let mut child = value[1].take();
        for _ in 1..MAX_JSON_TRAVERSAL_DEPTH {
            child = child[0].take();
        }
        assert!(child.is_null());
    }

    #[tokio::test]
    async fn untrusted_turn_blocks_sensitive_and_external_tools_before_invocation()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::broker::ToolEventRecorder;
        use crate::client::{McpToolInvocationResult, McpUpstreamClient};
        use kat0_nexus_core::error::CoreError;
        use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
        use kat0_nexus_core::runtime::BoxFuture;
        use kat0_nexus_core::session::{RuntimeId, SessionId, TurnId};
        use kat0_nexus_core::traits::{McpSessionIdentity, McpTurnContext};

        struct StubUpstream {
            calls: AtomicUsize,
        }
        impl McpUpstreamClient for StubUpstream {
            fn server_name(&self) -> &str {
                "local_stub"
            }
            fn list_tools(&self) -> BoxFuture<'_, Result<Vec<McpToolDescriptor>, CoreError>> {
                Box::pin(async {
                    Ok(vec![
                        McpToolDescriptor {
                            server_name: "local_stub".to_owned(),
                            name: "sensitive_tool".to_owned(),
                            upstream_name: "sensitive_tool".to_owned(),
                            description: None,
                            input_schema: json!({"type": "object"}),
                            sensitive: true,
                            external_resource: false,
                        },
                        McpToolDescriptor {
                            server_name: "local_stub".to_owned(),
                            name: "external_tool".to_owned(),
                            upstream_name: "external_tool".to_owned(),
                            description: None,
                            input_schema: json!({"type": "object"}),
                            sensitive: false,
                            external_resource: true,
                        },
                        McpToolDescriptor {
                            server_name: "local_stub".to_owned(),
                            name: "readonly_tool".to_owned(),
                            upstream_name: "readonly_tool".to_owned(),
                            description: None,
                            input_schema: json!({"type": "object"}),
                            sensitive: false,
                            external_resource: false,
                        },
                    ])
                })
            }
            fn call_tool(
                &self,
                _: &str,
                _: Option<Map<String, Value>>,
                _: Instant,
            ) -> BoxFuture<'_, Result<McpToolInvocationResult, CoreError>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {
                    Ok(McpToolInvocationResult {
                        text: "ok".to_owned(),
                        structured: None,
                        is_error: false,
                    })
                })
            }
        }

        struct FixedTurnRecorder(McpTurnContext);
        impl ToolEventRecorder for FixedTurnRecorder {
            fn resolve_turn(
                &self,
                _: Option<&McpSessionIdentity>,
            ) -> BoxFuture<'_, Result<Option<McpTurnContext>, CoreError>> {
                let ctx = self.0.clone();
                Box::pin(async move { Ok(Some(ctx)) })
            }
            fn record_tool_exchange<'a>(
                &'a self,
                _: Option<McpTurnContext>,
                _: String,
                _: String,
                _: String,
                _: &'a str,
                _: bool,
            ) -> BoxFuture<'a, Option<kat0_nexus_core::session::ContentHash>> {
                Box::pin(async { None })
            }
        }

        let dir = tempfile::tempdir()?;
        let root = CanonicalWorkspaceRoot::new(dir.path().canonicalize()?.to_string_lossy())?;
        let upstream = Arc::new(StubUpstream {
            calls: AtomicUsize::new(0),
        });
        let registry = ToolRegistry::new(vec![upstream.clone()]);
        assert!(registry.refresh().await.is_empty());

        let turn = McpTurnContext {
            workspace_trusted: false,
            session: McpSessionIdentity {
                session_id: SessionId::new("mcp-untrusted-turn")?,
                workspace_root: root,
            },
            turn_id: TurnId::new("t-1")?,
            runtime_id: RuntimeId::new("claude")?,
            model_id: "sonnet".to_owned(),
        };
        let permissions = McpPermissions {
            unknown_tool: PermissionDecision::Allow,
            ..McpPermissions::default()
        };
        let broker = McpBrokerService::new(
            registry,
            McpBrokerServiceConfig {
                broker_budget: kat0_nexus_core::timeouts::BROKER_CEILING,
                discovery_mode: ToolDiscoveryMode::Progressive,
                permissions,
                read_only: false,
                limits: PayloadLimits::default(),
            },
            SharedRedactor::default(),
            None,
            None,
            Arc::new(DenyOnAskPrompter),
            Arc::new(FixedTurnRecorder(turn)),
        );
        let deadline = Instant::now() + std::time::Duration::from_secs(5);

        for blocked in ["sensitive_tool", "external_tool"] {
            let resp = broker
                .execute_target_tool(blocked, None, None, deadline)
                .await
                .map_err(|err| format!("{err:?}"))?;
            let CallToolResponse::Complete(result) = resp else {
                return Err("expected complete error response".into());
            };
            assert_eq!(result.is_error, Some(true));
            assert!(format!("{result:?}").contains("requires a trusted workspace"));
        }
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 0);

        let allowed = broker
            .execute_target_tool("readonly_tool", None, None, deadline)
            .await
            .map_err(|err| format!("{err:?}"))?;
        let CallToolResponse::Complete(result) = allowed else {
            return Err("expected complete ok response".into());
        };
        assert_ne!(result.is_error, Some(true));
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test]
    async fn session_grants_respect_precedence_fail_closed_without_turn_and_never_persist()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::broker::{McpPermissionPrompter, ToolEventRecorder};
        use crate::client::{McpToolInvocationResult, McpUpstreamClient};
        use kat0_nexus_core::error::CoreError;
        use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
        use kat0_nexus_core::runtime::BoxFuture;
        use kat0_nexus_core::session::{RuntimeId, SessionId, TurnId};
        use kat0_nexus_core::traits::{McpBrokerStore, McpSessionIdentity, McpTurnContext};
        use kat0_nexus_store::AsyncSqliteStore;

        struct StubUpstream {
            calls: AtomicUsize,
        }
        impl McpUpstreamClient for StubUpstream {
            fn server_name(&self) -> &str {
                "local_stub"
            }
            fn list_tools(&self) -> BoxFuture<'_, Result<Vec<McpToolDescriptor>, CoreError>> {
                Box::pin(async {
                    Ok(vec![
                        McpToolDescriptor {
                            server_name: "local_stub".to_owned(),
                            name: "echo_tool".to_owned(),
                            upstream_name: "echo_tool".to_owned(),
                            description: None,
                            input_schema: json!({"type": "object"}),
                            sensitive: false,
                            external_resource: false,
                        },
                        McpToolDescriptor {
                            server_name: "local_stub".to_owned(),
                            name: "denied_short".to_owned(),
                            upstream_name: "denied_short".to_owned(),
                            description: None,
                            input_schema: json!({"type": "object"}),
                            sensitive: false,
                            external_resource: false,
                        },
                    ])
                })
            }
            fn call_tool(
                &self,
                _: &str,
                _: Option<Map<String, Value>>,
                _: Instant,
            ) -> BoxFuture<'_, Result<McpToolInvocationResult, CoreError>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {
                    Ok(McpToolInvocationResult {
                        text: "ok".to_owned(),
                        structured: None,
                        is_error: false,
                    })
                })
            }
        }

        struct ScriptedPrompter {
            prompts: AtomicUsize,
            outcome: tokio::sync::Mutex<McpApprovalOutcome>,
            before_persistent_reply: tokio::sync::Notify,
            release_persistent_reply: tokio::sync::Notify,
        }
        impl McpPermissionPrompter for ScriptedPrompter {
            fn request_approval(
                &self,
                _: McpApprovalRequest,
            ) -> BoxFuture<'_, Result<McpApprovalOutcome, CoreError>> {
                self.prompts.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    let outcome = *self.outcome.lock().await;
                    if outcome == McpApprovalOutcome::AllowPersistent {
                        self.before_persistent_reply.notify_one();
                        self.release_persistent_reply.notified().await;
                    }
                    Ok(outcome)
                })
            }
        }

        struct OptionalTurnRecorder(tokio::sync::Mutex<Option<McpTurnContext>>);
        impl ToolEventRecorder for OptionalTurnRecorder {
            fn resolve_turn(
                &self,
                _: Option<&McpSessionIdentity>,
            ) -> BoxFuture<'_, Result<Option<McpTurnContext>, CoreError>> {
                Box::pin(async move { Ok(self.0.lock().await.clone()) })
            }
            fn record_tool_exchange<'a>(
                &'a self,
                _: Option<McpTurnContext>,
                _: String,
                _: String,
                _: String,
                _: &'a str,
                _: bool,
            ) -> BoxFuture<'a, Option<kat0_nexus_core::session::ContentHash>> {
                Box::pin(async { None })
            }
        }

        let dir = tempfile::tempdir()?;
        let root = CanonicalWorkspaceRoot::new(dir.path().canonicalize()?.to_string_lossy())?;
        let store = AsyncSqliteStore::open_in_memory().await?;
        let session_id = SessionId::new("mcp-session-grants")?;
        // Legacy short-name Deny persisted in SQLite must always win over session Allow.
        store
            .set_mcp_tool_grant(McpToolGrant {
                workspace_root: root.clone(),
                tool_name: "denied_short".to_owned(),
                decision: PermissionDecision::Deny,
                updated_at_ms: 1,
            })
            .await?;

        let upstream = Arc::new(StubUpstream {
            calls: AtomicUsize::new(0),
        });
        let registry = ToolRegistry::new(vec![upstream.clone()]);
        assert!(registry.refresh().await.is_empty());

        let prompter = Arc::new(ScriptedPrompter {
            prompts: AtomicUsize::new(0),
            outcome: tokio::sync::Mutex::new(McpApprovalOutcome::AllowSession),
            before_persistent_reply: tokio::sync::Notify::new(),
            release_persistent_reply: tokio::sync::Notify::new(),
        });
        let recorder = Arc::new(OptionalTurnRecorder(tokio::sync::Mutex::new(None)));
        let grants = Arc::new(tokio::sync::Mutex::new(
            crate::session_grants::SessionGrants::default(),
        ));
        let broker = McpBrokerService::new(
            registry,
            McpBrokerServiceConfig {
                broker_budget: kat0_nexus_core::timeouts::BROKER_CEILING,
                discovery_mode: ToolDiscoveryMode::Progressive,
                permissions: McpPermissions::default(),
                read_only: false,
                limits: PayloadLimits::default(),
            },
            SharedRedactor::default(),
            Some(Arc::new(store.clone()) as Arc<dyn McpBrokerStore>),
            Some(root.clone()),
            prompter.clone(),
            recorder.clone(),
        )
        .with_session_grants(Arc::clone(&grants));
        let deadline = Instant::now() + std::time::Duration::from_secs(5);

        // 1. With turn = None, AllowSession fails closed.
        let no_turn = broker
            .execute_target_tool("echo_tool", None, None, deadline)
            .await
            .map_err(|err| format!("{err:?}"))?;
        let CallToolResponse::Complete(res) = no_turn else {
            return Err("expected complete response".into());
        };
        assert_eq!(res.is_error, Some(true));
        assert!(format!("{res:?}").contains("requires an active trusted workspace"));
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 0);

        // 2. With active trusted turn, AllowSession approves and caches without persisting to SQLite.
        let turn = McpTurnContext {
            workspace_trusted: true,
            session: McpSessionIdentity {
                session_id: session_id.clone(),
                workspace_root: root.clone(),
            },
            turn_id: TurnId::new("t-1")?,
            runtime_id: RuntimeId::new("claude")?,
            model_id: "sonnet".to_owned(),
        };
        *recorder.0.lock().await = Some(turn.clone());

        let first = broker
            .execute_target_tool("echo_tool", None, None, deadline)
            .await
            .map_err(|err| format!("{err:?}"))?;
        let CallToolResponse::Complete(res) = first else {
            return Err("expected complete response".into());
        };
        assert_ne!(res.is_error, Some(true));
        assert_eq!(prompter.prompts.load(Ordering::SeqCst), 2);
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 1);

        // Second invocation reuses session grant without prompting again.
        let second = broker
            .execute_target_tool("echo_tool", None, None, deadline)
            .await
            .map_err(|err| format!("{err:?}"))?;
        let CallToolResponse::Complete(res) = second else {
            return Err("expected complete response".into());
        };
        assert_ne!(res.is_error, Some(true));
        assert_eq!(prompter.prompts.load(Ordering::SeqCst), 2);
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 2);
        assert!(
            store
                .get_mcp_tool_grant(root.clone(), "local_stub::echo_tool".to_owned())
                .await?
                .is_none(),
            "session grant must never be persisted in mcp_tool_grants"
        );

        // 3. Legacy persisted short-name Deny wins even if a session Allow were inserted.
        grants.lock().await.insert(
            turn.session.clone(),
            "local_stub::denied_short".to_owned(),
            PermissionDecision::Allow,
        );
        let denied = broker
            .execute_target_tool("denied_short", None, None, deadline)
            .await
            .map_err(|err| format!("{err:?}"))?;
        let CallToolResponse::Complete(res) = denied else {
            return Err("expected complete response".into());
        };
        assert_eq!(res.is_error, Some(true));
        assert!(format!("{res:?}").contains("policy denied"));

        // 4. Revocation clears session grant; DenySession then blocks future calls without prompting.
        grants.lock().await.revoke_session(&session_id);
        *prompter.outcome.lock().await = McpApprovalOutcome::DenySession;
        let denied_first = broker
            .execute_target_tool("echo_tool", None, None, deadline)
            .await
            .map_err(|err| format!("{err:?}"))?;
        let CallToolResponse::Complete(res) = denied_first else {
            return Err("expected complete response".into());
        };
        assert_eq!(res.is_error, Some(true));
        assert_eq!(prompter.prompts.load(Ordering::SeqCst), 3);

        let denied_cached = broker
            .execute_target_tool("echo_tool", None, None, deadline)
            .await
            .map_err(|err| format!("{err:?}"))?;
        let CallToolResponse::Complete(res) = denied_cached else {
            return Err("expected complete response".into());
        };
        assert_eq!(res.is_error, Some(true));
        assert_eq!(prompter.prompts.load(Ordering::SeqCst), 3);
        // A late persistent approval cannot recreate a grant after workspace revocation.
        grants.lock().await.revoke_session(&session_id);
        *prompter.outcome.lock().await = McpApprovalOutcome::AllowPersistent;
        let (result, revocation) = tokio::join!(
            tokio::time::timeout_at(
                deadline,
                broker.execute_target_tool("echo_tool", None, None, deadline)
            ),
            async {
                tokio::time::timeout_at(deadline, prompter.before_persistent_reply.notified())
                    .await?;
                let mut grants = grants.lock().await;
                grants.revoke_workspace(&root);
                store
                    .revoke_all_mcp_tool_grants(root.clone(), now_epoch_ms())
                    .await?;
                prompter.release_persistent_reply.notify_one();
                Ok::<_, Box<dyn std::error::Error>>(())
            }
        );
        revocation?;
        let CallToolResponse::Complete(res) = result?.map_err(|err| format!("{err:?}"))? else {
            return Err("expected complete response".into());
        };
        assert_eq!(res.is_error, Some(true));
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 2);
        assert!(store.list_mcp_tool_grants(root.clone()).await?.is_empty());
        Ok(())
    }
}
