// SPDX-License-Identifier: AGPL-3.0-only

//! Hardened local MCP broker (`McpBrokerService` + `LocalHttpBroker` on
//! `127.0.0.1:0` with constant-time per-session authentication + isolated
//! STDIO bridge).
//!
//! Enforces centralized policy evaluation, persisted `mcp_tool_grants`,
//! correlated `Ask` escalations to ACP `session/request_permission`, secret
//! redaction, output bounds, untrusted-data framing, and immediate central
//! revocation.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock as StdRwLock};
use std::time::Duration;

use axum::body::Body;
use axum::error_handling::HandleErrorLayer;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderValue, Request, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::{BoxError, Router};
use constant_time_eq::constant_time_eq;
use kat0_nexus_core::config::{McpPermissions, PayloadLimits, ToolDiscoveryMode};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::map_json_strings;
use kat0_nexus_core::mcp::{
    McpToolDescriptor, McpToolGrant, format_untrusted_mcp_output, sanitize_mcp_metadata_text,
};
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, PermissionDecision};
use kat0_nexus_core::redaction::{EphemeralRedaction, SharedRedactor};
use kat0_nexus_core::runtime::BoxFuture;
use kat0_nexus_core::session::{ContentHash, SessionId};
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_core::traits::{McpBrokerStore, McpSessionIdentity, McpTurnContext};
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ErrorData,
    Implementation, JsonObject, ListToolsResult, PaginatedRequestParams, ServerCapabilities,
    ServerConfig, Tool,
};
use rmcp::service::{RequestContext, RoleServer, ServiceExt};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Map, Value, json};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tower::ServiceBuilder;
use tower::limit::ConcurrencyLimitLayer;
use tower::timeout::TimeoutLayer;

use crate::client::ToolRegistry;
use crate::{
    BrokerBindTarget, McpPolicyEvaluator, PROGRESSIVE_CALL_TOOL, PROGRESSIVE_DESCRIBE_TOOL,
    PROGRESSIVE_SEARCH_TOOL, RESOLVE_PAYLOAD_REF_TOOL, SESSION_RECALL_TOOL,
};

/// Bytes of the longest UTF-8 encoded character.
const MAX_UTF8_CHAR_BYTES: usize = 4;

const MAX_BROKER_INFLIGHT_REQUESTS: usize = 64;
const BROKER_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_ACTIVE_SESSION_TOKENS: usize = 256;
const APPROVAL_ARGS_PREVIEW_BYTES: usize = 512;
const MAX_DIRECT_DESCRIPTION_BYTES: usize = 2_048;

/// Request sent to the frontend ACP client (`session/request_permission`) when
/// an MCP tool invocation evaluates to [`PermissionDecision::Ask`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpApprovalRequest {
    /// Logical server name owning the tool.
    pub server_name: String,
    /// Exposed tool name requested.
    pub tool_name: String,
    /// Optional human-readable description.
    pub description: Option<String>,
    /// Redacted preview of JSON arguments for user review.
    pub redacted_arguments: String,
    /// Canonical workspace root, if bound.
    pub workspace_root: Option<CanonicalWorkspaceRoot>,
    /// Immutable attribution for ACP-managed calls.
    pub turn: Option<McpTurnContext>,
}

/// User decision returned from an ACP `session/request_permission` prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpApprovalOutcome {
    /// Approve this single invocation only.
    AllowOnce,
    /// Approve and persist a workspace-scoped `Allow` grant in `mcp_tool_grants`.
    AllowPersistent,
    /// Reject this invocation (also returned when cancelled or timed out).
    Deny,
}

/// Callback boundary allowing [`McpBrokerService`] to escalate `Ask` decisions
/// to Zed via ACP `session/request_permission` without coupling `crates/mcp`
/// directly to `crates/acp`.
pub trait McpPermissionPrompter: Send + Sync {
    /// Suspends the MCP tool call and requests user approval.
    fn request_approval(
        &self,
        request: McpApprovalRequest,
    ) -> BoxFuture<'_, Result<McpApprovalOutcome, CoreError>>;
}

/// Safe fail-closed default prompter used when no interactive ACP client is attached.
#[derive(Debug, Default, Clone, Copy)]
pub struct DenyOnAskPrompter;

impl McpPermissionPrompter for DenyOnAskPrompter {
    fn request_approval(
        &self,
        _request: McpApprovalRequest,
    ) -> BoxFuture<'_, Result<McpApprovalOutcome, CoreError>> {
        Box::pin(async { Ok(McpApprovalOutcome::Deny) })
    }
}

/// Audit/event sink recording authorized MCP tool calls and redacted results
/// into `Event Store` (strictly delimited as untrusted data).
pub trait ToolEventRecorder: Send + Sync {
    /// Resolves the active turn once, before policy and approval.
    fn resolve_turn(
        &self,
        _session: Option<&McpSessionIdentity>,
    ) -> BoxFuture<'_, Result<Option<McpTurnContext>, CoreError>> {
        Box::pin(async { Ok(None) })
    }

    /// Records an authorized MCP tool invocation and its redacted result payload.
    fn record_tool_exchange(
        &self,
        turn: Option<McpTurnContext>,
        server_name: String,
        tool_name: String,
        redacted_args: String,
        framed_output: String,
        is_error: bool,
    ) -> BoxFuture<'_, ()>;
}

/// No-op recorder used in standalone/headless contexts without an active session.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopToolEventRecorder;

impl ToolEventRecorder for NoopToolEventRecorder {
    fn record_tool_exchange(
        &self,
        _turn: Option<McpTurnContext>,
        _server_name: String,
        _tool_name: String,
        _redacted_args: String,
        _framed_output: String,
        _is_error: bool,
    ) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// Shared configuration for [`McpBrokerService`].
#[derive(Debug, Clone)]
pub struct McpBrokerServiceConfig {
    /// Progressive vs direct tool advertisement.
    pub discovery_mode: ToolDiscoveryMode,
    /// Workspace MCP permission defaults.
    pub permissions: McpPermissions,
    /// Reject tools that are mutating or can affect external resources.
    pub read_only: bool,
    /// Bounded output payload limits.
    pub limits: PayloadLimits,
}

/// Generates a 256-bit cryptographically random hex token for per-session
/// authentication of the local loopback broker.
fn generate_ephemeral_session_token() -> Result<SecretString, CoreError> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|err| {
        CoreError::Credential(format!(
            "failed to generate cryptographic session token: {err}"
        ))
    })?;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(SecretString::from(hex))
}

#[derive(Debug, Clone)]
struct BrokerSessionBinding {
    identity: McpSessionIdentity,
    revoked: CancellationToken,
    _redaction: Arc<EphemeralRedaction>,
}

/// `rmcp::ServerHandler` mediating all local MCP tool discovery and execution
/// through policy evaluation, persisted `mcp_tool_grants`, `Ask` approval
/// escalation, redaction, and central revocation.
#[derive(Clone)]
pub struct McpBrokerService {
    registry: ToolRegistry,
    config: McpBrokerServiceConfig,
    redactor: SharedRedactor,
    store: Option<Arc<dyn McpBrokerStore>>,
    workspace_root: Option<CanonicalWorkspaceRoot>,
    prompter: Arc<dyn McpPermissionPrompter>,
    recorder: Arc<dyn ToolEventRecorder>,
    revoked: Arc<AtomicBool>,
}

impl fmt::Debug for McpBrokerService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpBrokerService")
            .field("registry", &self.registry)
            .field("discovery_mode", &self.config.discovery_mode)
            .field("revoked", &self.revoked.load(Ordering::Acquire))
            .finish()
    }
}

impl McpBrokerService {
    /// Creates a new [`McpBrokerService`] over `registry`.
    #[must_use]
    pub fn new(
        registry: ToolRegistry,
        config: McpBrokerServiceConfig,
        redactor: impl Into<SharedRedactor>,
        store: Option<Arc<dyn McpBrokerStore>>,
        workspace_root: Option<CanonicalWorkspaceRoot>,
        prompter: Arc<dyn McpPermissionPrompter>,
        recorder: Arc<dyn ToolEventRecorder>,
    ) -> Self {
        Self {
            registry,
            config,
            redactor: redactor.into(),
            store,
            workspace_root,
            prompter,
            recorder,
            revoked: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Immediately revokes this broker service instance so all subsequent tool
    /// calls are denied until explicitly re-enabled or restarted.
    pub fn revoke_all_active(&self) {
        self.revoked.store(true, Ordering::Release);
    }

    /// Returns the underlying [`ToolRegistry`].
    #[must_use]
    pub fn registry(&self) -> &ToolRegistry {
        &self.registry
    }

    fn redactor(&self) -> &SharedRedactor {
        &self.redactor
    }

    fn resolve_workspace_root(
        &self,
        binding: Option<&BrokerSessionBinding>,
    ) -> Option<CanonicalWorkspaceRoot> {
        binding
            .map(|binding| &binding.identity.workspace_root)
            .or(self.workspace_root.as_ref())
            .cloned()
    }

    fn resolve_session_id(binding: Option<&BrokerSessionBinding>) -> Option<SessionId> {
        binding.map(|binding| binding.identity.session_id.clone())
    }

    async fn evaluate_effective_decision(
        &self,
        descriptor: &McpToolDescriptor,
        workspace_root: Option<&CanonicalWorkspaceRoot>,
    ) -> Result<PermissionDecision, CoreError> {
        if self.config.read_only && (descriptor.sensitive || descriptor.external_resource) {
            return Ok(PermissionDecision::Deny);
        }
        let mut evaluator = McpPolicyEvaluator::new(self.config.permissions.clone());

        if let (Some(store), Some(ws)) = (&self.store, workspace_root) {
            let qualified = qualified_grant_key(descriptor);
            if let Some(grant) = store.get_mcp_tool_grant(ws.clone(), qualified).await? {
                evaluator.set_tool_policy(descriptor.name.clone(), grant.decision);
            } else if descriptor.name != qualified_grant_key(descriptor)
                && let Some(legacy_grant) = store
                    .get_mcp_tool_grant(ws.clone(), descriptor.name.clone())
                    .await?
                && legacy_grant.decision == PermissionDecision::Deny
            {
                // Honor legacy short-name explicit Deny fail-closed, but never
                // allow an unqualified short-name Allow to authorize another server's tool (S-M11).
                evaluator.set_tool_policy(descriptor.name.clone(), PermissionDecision::Deny);
            }
        }

        Ok(evaluator.evaluate_call(
            &descriptor.name,
            descriptor.sensitive,
            descriptor.external_resource,
            PermissionDecision::Allow,
        ))
    }

    async fn execute_target_tool(
        &self,
        target_name: &str,
        arguments: Option<Map<String, Value>>,
        explicit_binding: Option<&BrokerSessionBinding>,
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

        let workspace_root = self.resolve_workspace_root(explicit_binding);
        let decision = match self
            .evaluate_effective_decision(&descriptor, workspace_root.as_ref())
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

        let raw_args_json = serde_json::to_string(&arguments.clone().unwrap_or_default())
            .unwrap_or_else(|_| "{}".to_owned());
        let redacted_args = self.redact_str(&raw_args_json);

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
                let outcome = match self
                    .prompter
                    .request_approval(McpApprovalRequest {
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

                match outcome {
                    McpApprovalOutcome::Deny => {
                        return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                            ContentBlock::text(format!(
                                "user denied MCP tool '{}' (server '{}')",
                                descriptor.name, descriptor.server_name
                            )),
                        ])));
                    }
                    McpApprovalOutcome::AllowOnce => {}
                    McpApprovalOutcome::AllowPersistent => {
                        if let (Some(store), Some(ws)) = (&self.store, workspace_root)
                            && let Err(err) = store
                                .set_mcp_tool_grant(McpToolGrant {
                                    workspace_root: ws,
                                    tool_name: qualified_grant_key(&descriptor),
                                    decision: PermissionDecision::Allow,
                                    updated_at_ms: now_epoch_ms(),
                                })
                                .await
                        {
                            tracing::warn!(
                                "failed to persist MCP tool grant for '{}': {}",
                                qualified_grant_key(&descriptor),
                                self.redact_str(&err.to_string())
                            );
                        }
                    }
                }
            }
            PermissionDecision::Allow => {}
        }

        // Re-check revocation after awaiting user approval.
        if self.revoked.load(Ordering::Acquire) {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text("MCP access was revoked before execution; tool call cancelled."),
            ])));
        }

        let invocation = match self.registry.invoke(&descriptor, arguments).await {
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

        let redacted_payload = self.redact_str(&raw_payload);
        let bounded_payload = if redacted_payload.len() > self.config.limits.max_tool_output_bytes {
            let truncated =
                truncate_utf8(&redacted_payload, self.config.limits.max_tool_output_bytes);
            format!(
                "{truncated}\n[truncated to {} bytes by kat0-nexus payload limits]",
                self.config.limits.max_tool_output_bytes
            )
        } else {
            redacted_payload
        };

        let framed = format_untrusted_mcp_output(
            &descriptor.server_name,
            &descriptor.name,
            &bounded_payload,
        );

        self.recorder
            .record_tool_exchange(
                turn,
                descriptor.server_name.clone(),
                descriptor.name.clone(),
                redacted_args,
                framed.clone(),
                invocation.is_error,
            )
            .await;

        let result = if invocation.is_error {
            CallToolResult::error(vec![ContentBlock::text(framed)])
        } else {
            CallToolResult::success(vec![ContentBlock::text(framed)])
        };
        Ok(CallToolResponse::Complete(result))
    }

    fn redact_str(&self, text: &str) -> String {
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
        let body = serde_json::to_string_pretty(&json!({ "tools": summary }))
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
            let body = serde_json::to_string_pretty(&json!({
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
        let body = serde_json::to_string_pretty(&json!({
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
        self.execute_target_tool(target_name, inner_args, explicit_binding)
            .await
    }

    async fn handle_session_recall(
        &self,
        arguments: Option<Map<String, Value>>,
        explicit_binding: Option<&BrokerSessionBinding>,
    ) -> Result<CallToolResponse, ErrorData> {
        if self.revoked.load(Ordering::Acquire) {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text(
                    "MCP access has been centrally revoked for this session; tool call denied.",
                ),
            ])));
        }

        let Some(store) = &self.store else {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text("session_recall unavailable: no local session store attached."),
            ])));
        };
        let Some(session_id) = Self::resolve_session_id(explicit_binding) else {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text("session_recall denied: no active session bound to broker."),
            ])));
        };

        let Some(query) = arguments
            .as_ref()
            .and_then(|m| m.get("query"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(ErrorData::invalid_params(
                "missing required non-empty string parameter 'query'",
                None,
            ));
        };
        let bounded_query = truncate_utf8(query, 1024).to_owned();
        let limit = arguments
            .as_ref()
            .and_then(|m| m.get("limit"))
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(5)
            .clamp(1, 10);

        let events = match store
            .search_events(session_id.clone(), bounded_query, limit, None)
            .await
        {
            Ok(ev) => ev,
            Err(err) => {
                let redacted = self.redact_str(&format!("session_recall query error: {err}"));
                return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                    ContentBlock::text(redacted),
                ])));
            }
        };

        let mut items = Vec::with_capacity(events.len());
        for ev in events {
            let safe_content = self.redact_str(&ev.content);
            items.push(json!({
                "event_id": ev.event_id.0,
                "kind": ev.kind.as_str(),
                "criticality": ev.criticality.as_str(),
                "runtime_id": ev.runtime_id.as_str(),
                "model_id": ev.model_id,
                "created_at_ms": ev.created_at_ms,
                "content": safe_content,
            }));
        }

        let raw_json = serde_json::to_string_pretty(&json!({
            "session_id": session_id.as_str(),
            "match_count": items.len(),
            "events": items,
        }))
        .unwrap_or_else(|_| "{\"events\":[]}".to_owned());

        let max_bytes = self.config.limits.max_tool_output_bytes;
        let bounded = if raw_json.len() > max_bytes {
            let truncated = truncate_utf8(&raw_json, max_bytes);
            format!("{truncated}\n[truncated to {max_bytes} bytes by kat0-nexus payload limits]")
        } else {
            raw_json
        };

        let framed = format_untrusted_mcp_output("kat0-nexus", SESSION_RECALL_TOOL, &bounded);
        Ok(CallToolResponse::Complete(CallToolResult::success(vec![
            ContentBlock::text(framed),
        ])))
    }

    async fn handle_resolve_payload_ref(
        &self,
        arguments: Option<Map<String, Value>>,
        explicit_binding: Option<&BrokerSessionBinding>,
    ) -> Result<CallToolResponse, ErrorData> {
        if self.revoked.load(Ordering::Acquire) {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text(
                    "MCP access has been centrally revoked for this session; tool call denied.",
                ),
            ])));
        }

        let Some(store) = &self.store else {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text(
                    "resolve_payload_ref unavailable: no local session store attached.",
                ),
            ])));
        };
        let Some(session_id) = Self::resolve_session_id(explicit_binding) else {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text(
                    "resolve_payload_ref denied: no active session bound to broker.",
                ),
            ])));
        };

        let Some(raw_hash) = arguments
            .as_ref()
            .and_then(|m| m.get("blob_hash"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(ErrorData::invalid_params(
                "missing required non-empty string parameter 'blob_hash'",
                None,
            ));
        };
        let stripped = raw_hash.strip_prefix("payload_ref:").unwrap_or(raw_hash);
        let hash = match ContentHash::from_hex(stripped) {
            Ok(h) => h,
            Err(err) => {
                return Err(ErrorData::invalid_params(
                    format!("invalid 'blob_hash': {err}"),
                    None,
                ));
            }
        };

        // Strict per-session isolation: refuse blobs not referenced by the active session.
        let allowed = match store
            .session_references_blob(session_id.clone(), hash.clone())
            .await
        {
            Ok(v) => v,
            Err(err) => {
                let redacted =
                    self.redact_str(&format!("resolve_payload_ref authorization error: {err}"));
                return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                    ContentBlock::text(redacted),
                ])));
            }
        };
        if !allowed {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text(format!(
                    "access denied: payload_ref '{}' is not referenced by the active session",
                    hash.as_str()
                )),
            ])));
        }

        let blob = match store.get_payload_blob(hash.clone()).await {
            Ok(Some(b)) => b,
            Ok(None) => {
                return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                    ContentBlock::text(format!(
                        "payload_ref '{}' not found in local store",
                        hash.as_str()
                    )),
                ])));
            }
            Err(err) => {
                let redacted = self.redact_str(&format!("resolve_payload_ref read error: {err}"));
                return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                    ContentBlock::text(redacted),
                ])));
            }
        };

        let raw_text = String::from_utf8_lossy(&blob.content_bytes);
        let redacted_content = self.redact_str(&raw_text);
        // A window must fit any character, or pagination could never advance.
        let limit_cap = self
            .config
            .limits
            .max_tool_output_bytes
            .max(MAX_UTF8_CHAR_BYTES);
        let requested_max = arguments
            .as_ref()
            .and_then(|m| m.get("max_bytes"))
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(limit_cap)
            .clamp(1, limit_cap);
        let offset = arguments
            .as_ref()
            .and_then(|m| m.get("offset"))
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0);

        let (slice, start_byte, end_byte) =
            slice_utf8_window(&redacted_content, offset, requested_max).map_err(|min_bytes| {
                ErrorData::invalid_params(
                    format!("'max_bytes' must be at least {min_bytes} at offset {offset}"),
                    None,
                )
            })?;
        let has_more = end_byte < redacted_content.len();
        let body = format!(
            "payload_ref:{} total_bytes={} slice={}..{} has_more={}\n{}",
            hash.as_str(),
            redacted_content.len(),
            start_byte,
            end_byte,
            has_more,
            slice
        );
        let bounded = truncate_utf8(&body, limit_cap.saturating_add(256));
        let framed = format_untrusted_mcp_output("kat0-nexus", RESOLVE_PAYLOAD_REF_TOOL, bounded);
        Ok(CallToolResponse::Complete(CallToolResult::success(vec![
            ContentBlock::text(framed),
        ])))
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
        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let explicit_binding = extract_session_binding(&context);
        if let Some(binding) = &explicit_binding {
            tokio::select! {
                biased;
                _ = binding.revoked.cancelled() => Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                    ContentBlock::text("MCP session token was revoked"),
                ]))),
                result = self.dispatch_tool(request, Some(binding)) => result,
            }
        } else {
            self.dispatch_tool(request, None).await
        }
    }
}

impl McpBrokerService {
    async fn dispatch_tool(
        &self,
        request: CallToolRequestParams,
        explicit_binding: Option<&BrokerSessionBinding>,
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
                    self.handle_progressive_call(request.arguments, explicit_binding)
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
                self.execute_target_tool(name, request.arguments, explicit_binding)
                    .await
            }
        }
    }
}

#[derive(Clone)]
struct RegisteredSessionToken {
    token: SecretString,
    binding: BrokerSessionBinding,
}

#[derive(Clone)]
struct AuthState {
    expected_token: Option<SecretString>,
    session_tokens: Arc<StdRwLock<HashMap<[u8; 32], RegisteredSessionToken>>>,
    revoked: Arc<AtomicBool>,
}

/// Hardened local Streamable HTTP MCP broker bound strictly to a loopback
/// ephemeral socket (`127.0.0.1:0` or `::1:0`) with constant-time per-session
/// Bearer authentication, Host/Origin validation, body/concurrency/timeout limits,
/// and graceful shutdown.
pub struct LocalHttpBroker {
    bound_addr: SocketAddr,
    endpoint_url: String,
    session_token: Option<SecretString>,
    _master_redaction: Option<EphemeralRedaction>,
    session_tokens: Arc<StdRwLock<HashMap<[u8; 32], RegisteredSessionToken>>>,
    revoked: Arc<AtomicBool>,
    cancellation: CancellationToken,
    server_task: Option<tokio::task::JoinHandle<()>>,
    service: McpBrokerService,
}

impl fmt::Debug for LocalHttpBroker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalHttpBroker")
            .field("bound_addr", &self.bound_addr)
            .field("endpoint_url", &self.endpoint_url)
            .field("session_token", &"[REDACTED]")
            .field("revoked", &self.revoked.load(Ordering::Acquire))
            .finish()
    }
}

impl LocalHttpBroker {
    /// Spawns a hardened local Streamable HTTP broker bound to `bind_target`.
    ///
    /// Rejects non-loopback bindings, STDIO targets, and disabled session authentication.
    pub async fn start(
        bind_target: BrokerBindTarget,
        require_session_auth: bool,
        service: McpBrokerService,
    ) -> Result<Self, CoreError> {
        Self::start_with_auth(bind_target, require_session_auth, service, false).await
    }

    /// Starts a broker requiring a distinct, scoped Bearer token on every request.
    pub async fn start_scoped(
        bind_target: BrokerBindTarget,
        require_session_auth: bool,
        service: McpBrokerService,
    ) -> Result<Self, CoreError> {
        Self::start_with_auth(bind_target, require_session_auth, service, true).await
    }

    async fn start_with_auth(
        bind_target: BrokerBindTarget,
        require_session_auth: bool,
        service: McpBrokerService,
        scoped: bool,
    ) -> Result<Self, CoreError> {
        if !require_session_auth {
            return Err(CoreError::InvalidConfig(
                "LocalHttpBroker requires require_session_auth = true".to_owned(),
            ));
        }
        let addr = match bind_target {
            BrokerBindTarget::LoopbackHttp(addr) => {
                if !addr.ip().is_loopback() {
                    return Err(CoreError::PermissionDenied(format!(
                        "MCP broker refuses non-loopback address {addr}"
                    )));
                }
                addr
            }
            BrokerBindTarget::StdioIsolated => {
                return Err(CoreError::InvalidConfig(
                    "LocalHttpBroker requires BrokerBindTarget::LoopbackHttp".to_owned(),
                ));
            }
        };

        let session_token = (!scoped)
            .then(generate_ephemeral_session_token)
            .transpose()?;
        let master_redaction = session_token
            .clone()
            .map(|token| service.redactor().register_ephemeral_token(token))
            .transpose()?;

        let listener = TcpListener::bind(addr).await.map_err(|err| {
            CoreError::Runtime(format!("failed to bind local MCP broker on {addr}: {err}"))
        })?;
        let bound_addr = listener.local_addr().map_err(|err| {
            CoreError::Runtime(format!("failed to read local MCP broker address: {err}"))
        })?;
        if !bound_addr.ip().is_loopback() {
            return Err(CoreError::PermissionDenied(format!(
                "bound MCP broker address {bound_addr} is not loopback"
            )));
        }

        let cancellation = CancellationToken::new();
        let revoked = Arc::new(AtomicBool::new(false));
        let session_tokens = Arc::new(StdRwLock::new(HashMap::new()));
        let auth_state = AuthState {
            expected_token: session_token.clone(),
            session_tokens: Arc::clone(&session_tokens),
            revoked: Arc::clone(&revoked),
        };

        let max_body_bytes = service.config.limits.max_message_bytes;
        let port = bound_addr.port();
        let allowed_hosts = [
            format!("127.0.0.1:{port}"),
            format!("[::1]:{port}"),
            format!("localhost:{port}"),
            "127.0.0.1".to_owned(),
            "[::1]".to_owned(),
            "localhost".to_owned(),
        ];
        let svc_clone = service.clone();
        let http_cfg = StreamableHttpServerConfig::default()
            .with_cancellation_token(cancellation.child_token())
            .with_max_request_body_bytes(max_body_bytes)
            .with_legacy_session_mode(!scoped)
            .with_allowed_hosts(allowed_hosts)
            .enforce_origin_validation();
        let mcp_service = StreamableHttpService::new(
            move || Ok(svc_clone.clone()),
            Arc::new(LocalSessionManager::default()),
            http_cfg,
        );

        let router = Router::new()
            .nest_service("/mcp", mcp_service)
            .layer(middleware::from_fn_with_state(
                auth_state,
                require_local_auth,
            ))
            .layer(DefaultBodyLimit::max(max_body_bytes))
            .layer(
                ServiceBuilder::new()
                    .layer(HandleErrorLayer::new(handle_broker_middleware_error))
                    .layer(TimeoutLayer::new(BROKER_REQUEST_TIMEOUT))
                    .layer(ConcurrencyLimitLayer::new(MAX_BROKER_INFLIGHT_REQUESTS)),
            );

        let shutdown_ct = cancellation.clone();
        let server_task = tokio::spawn(async move {
            let serve_res = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    shutdown_ct.cancelled().await;
                })
                .await;
            if let Err(err) = serve_res {
                tracing::warn!("local MCP HTTP broker stopped with error: {err}");
            }
        });

        let endpoint_url = match bound_addr {
            SocketAddr::V4(v4) => format!("http://{}/mcp", v4),
            SocketAddr::V6(v6) => format!("http://{}/mcp", v6),
        };

        Ok(Self {
            bound_addr,
            endpoint_url,
            session_token,
            _master_redaction: master_redaction,
            session_tokens,
            revoked,
            cancellation,
            server_task: Some(server_task),
            service,
        })
    }

    /// Issues an isolated per-session Bearer token bound permanently to
    /// `(session_id, workspace_root)` so concurrent ACP sessions on this broker
    /// never share workspace grant scope or `session_recall` visibility (`S-H7`).
    pub fn issue_session_token(
        &self,
        session_id: SessionId,
        workspace_root: CanonicalWorkspaceRoot,
    ) -> Result<SecretString, CoreError> {
        let token = generate_ephemeral_session_token()?;
        let key = *blake3::hash(token.expose_secret().as_bytes()).as_bytes();
        let mut guard = self
            .session_tokens
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if self.revoked.load(Ordering::Acquire) {
            return Err(CoreError::PermissionDenied(
                "MCP broker was revoked".to_owned(),
            ));
        }
        Self::revoke_matching(&mut guard, |identity| identity.session_id == session_id);
        if guard.len() >= MAX_ACTIVE_SESSION_TOKENS {
            return Err(CoreError::BudgetExceeded {
                requested: guard.len() + 1,
                limit: MAX_ACTIVE_SESSION_TOKENS,
            });
        }
        let redaction = self
            .service
            .redactor()
            .register_ephemeral_token(token.clone())?;
        guard.insert(
            key,
            RegisteredSessionToken {
                token: token.clone(),
                binding: BrokerSessionBinding {
                    identity: McpSessionIdentity {
                        session_id,
                        workspace_root,
                    },
                    revoked: CancellationToken::new(),
                    _redaction: Arc::new(redaction),
                },
            },
        );
        Ok(token)
    }

    fn revoke_matching(
        tokens: &mut HashMap<[u8; 32], RegisteredSessionToken>,
        matches: impl Fn(&McpSessionIdentity) -> bool,
    ) {
        tokens.retain(|_, entry| {
            if matches(&entry.binding.identity) {
                entry.binding.revoked.cancel();
                false
            } else {
                true
            }
        });
    }

    /// Revokes all per-session tokens associated with `session_id`.
    pub fn revoke_session_tokens(&self, session_id: &SessionId) {
        let mut guard = self
            .session_tokens
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        Self::revoke_matching(&mut guard, |identity| &identity.session_id == session_id);
    }

    /// Revokes per-session tokens associated with the workspace or its descendants.
    pub fn revoke_workspace_tokens(&self, workspace_root: &CanonicalWorkspaceRoot) {
        let mut guard = self
            .session_tokens
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        Self::revoke_matching(&mut guard, |identity| {
            workspace_root.strictly_contains_lexical(identity.workspace_root.as_str())
        });
    }

    /// Returns the strictly loopback endpoint URL (`http://127.0.0.1:<port>/mcp`).
    #[must_use]
    pub fn endpoint_url(&self) -> &str {
        &self.endpoint_url
    }

    /// Returns the bound loopback socket address.
    #[must_use]
    pub const fn bound_addr(&self) -> SocketAddr {
        self.bound_addr
    }

    /// Returns the ephemeral bearer token for this broker.
    #[must_use]
    pub fn session_token(&self) -> Option<&SecretString> {
        self.session_token.as_ref()
    }

    /// Returns the underlying [`McpBrokerService`].
    #[must_use]
    pub fn service(&self) -> &McpBrokerService {
        &self.service
    }

    /// Immediately revokes both HTTP session authentication and active broker tool execution.
    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
        Self::revoke_matching(
            &mut self
                .session_tokens
                .write()
                .unwrap_or_else(PoisonError::into_inner),
            |_| true,
        );
        self.service.revoke_all_active();
    }

    /// Gracefully shuts down the loopback HTTP listener.
    pub async fn shutdown(&mut self) {
        self.revoke();
        self.cancellation.cancel();
        if let Some(handle) = self.server_task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for LocalHttpBroker {
    fn drop(&mut self) {
        self.revoke();
        self.cancellation.cancel();
    }
}

async fn handle_broker_middleware_error(err: BoxError) -> (StatusCode, &'static str) {
    if err.is::<tower::timeout::error::Elapsed>() {
        (
            StatusCode::REQUEST_TIMEOUT,
            "local MCP broker request timed out",
        )
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "local MCP broker overloaded",
        )
    }
}

async fn require_local_auth(
    State(auth): State<AuthState>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    if auth.revoked.load(Ordering::Acquire) {
        return (
            StatusCode::UNAUTHORIZED,
            "kat0-nexus local MCP broker session revoked",
        )
            .into_response();
    }

    let Some(raw_header) = req.headers().get(header::AUTHORIZATION) else {
        return (StatusCode::UNAUTHORIZED, "missing Authorization header").into_response();
    };
    let Ok(header_text) = raw_header.to_str() else {
        return (StatusCode::UNAUTHORIZED, "invalid Authorization header").into_response();
    };
    let Some(provided) = header_text.strip_prefix("Bearer ") else {
        return (StatusCode::UNAUTHORIZED, "invalid local session token").into_response();
    };

    let provided_hash = *blake3::hash(provided.as_bytes()).as_bytes();
    let matched_binding = {
        let guard = auth
            .session_tokens
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        guard.get(&provided_hash).and_then(|entry| {
            constant_time_eq(provided.as_bytes(), entry.token.expose_secret().as_bytes())
                .then(|| entry.binding.clone())
        })
    };

    if let Some(binding) = matched_binding {
        req.extensions_mut().insert(binding);
        return next.run(req).await;
    }

    if !auth
        .expected_token
        .as_ref()
        .is_some_and(|token| matches_bearer_constant_time(raw_header, token))
    {
        tracing::warn!("rejected MCP request without valid session authentication");
        return (StatusCode::UNAUTHORIZED, "invalid local session token").into_response();
    }

    next.run(req).await
}

fn extract_session_binding(context: &RequestContext<RoleServer>) -> Option<BrokerSessionBinding> {
    context
        .extensions
        .get::<axum::http::request::Parts>()
        .and_then(|parts| parts.extensions.get::<BrokerSessionBinding>())
        .cloned()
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

fn matches_bearer_constant_time(header_val: &HeaderValue, expected: &SecretString) -> bool {
    let Ok(text) = header_val.to_str() else {
        return false;
    };
    let Some(provided) = text.strip_prefix("Bearer ") else {
        return false;
    };
    constant_time_eq(provided.as_bytes(), expected.expose_secret().as_bytes())
}

/// Serves [`McpBrokerService`] over process STDIO for runtimes requiring an
/// isolated STDIO MCP bridge (invoked via `kat0-nexus mcp-bridge`).
pub async fn serve_stdio_bridge(service: McpBrokerService) -> Result<(), CoreError> {
    let running = service
        .serve(rmcp::transport::io::stdio())
        .await
        .map_err(|err| CoreError::Runtime(format!("failed to start MCP STDIO bridge: {err}")))?;
    let _ = running
        .waiting()
        .await
        .map_err(|err| CoreError::Runtime(format!("MCP STDIO bridge ended with error: {err}")))?;
    Ok(())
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

fn truncate_utf8(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

/// Returns the slice of at most `max_bytes` starting at the first character at or
/// after `offset`, with its bounds.
///
/// Fails with the minimum `max_bytes` when the next character does not fit, so a
/// successful window always advances until the end of `input`.
fn slice_utf8_window(
    input: &str,
    offset: usize,
    max_bytes: usize,
) -> Result<(&str, usize, usize), usize> {
    let mut start = offset.min(input.len());
    while !input.is_char_boundary(start) {
        start += 1;
    }
    let tail = &input[start..];
    let slice = truncate_utf8(tail, max_bytes);
    if slice.is_empty()
        && let Some(next) = tail.chars().next()
    {
        return Err(next.len_utf8());
    }
    Ok((slice, start, start + slice.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broker_redaction_truncates_deep_schema() {
        use kat0_nexus_core::jsonrpc::MAX_JSON_TRAVERSAL_DEPTH;

        let redactor = SharedRedactor::default();
        redactor.register(SecretString::from("stage5-broker-secret".to_owned()));
        let broker = McpBrokerService::new(
            ToolRegistry::new(Vec::new()),
            McpBrokerServiceConfig {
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

    #[test]
    fn utf8_window_advances_or_reports_the_bytes_it_needs() {
        assert_eq!(slice_utf8_window("é", 0, 1), Err(2));
        assert_eq!(slice_utf8_window("🚀", 0, 1), Err(4));
        assert_eq!(slice_utf8_window("", 0, 1), Ok(("", 0, 0)));
        assert_eq!(slice_utf8_window("é", 9, 1), Ok(("", 2, 2)));

        let text = "aé🚀z";
        let (mut offset, mut rebuilt) = (0, String::new());
        while offset < text.len() {
            let Ok((slice, start, end)) = slice_utf8_window(text, offset, 4) else {
                unreachable!("four bytes fit any character");
            };
            assert!(end > start);
            rebuilt.push_str(slice);
            offset = end;
        }
        assert_eq!(rebuilt, text);
    }
}
