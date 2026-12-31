// SPDX-License-Identifier: AGPL-3.0-only

//! MCP tool negotiation, permission evaluation, and dispatch.

use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use kat0_nexus_core::config::{MAX_TOOL_OUTPUT_BYTES_CAP, ToolDiscoveryMode};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::map_json_strings;
use kat0_nexus_core::mcp::{
    McpToolDescriptor, format_untrusted_mcp_output, sanitize_mcp_metadata_text,
};
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, ExecutionPermit, GateRequest, McpCall, OperationKind,
    PermissionDecision,
};
use kat0_nexus_core::session::{RuntimeId, SessionId};
use kat0_nexus_core::text::truncate_utf8;
use kat0_nexus_core::traits::{McpSessionIdentity, McpTurnContext};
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

use super::http_auth::{
    HttpRequestCancellation, extract_http_request_cancellation, extract_session_binding,
};
use tokio::time::{Instant, timeout_at};
use tokio_util::sync::CancellationToken;

use super::{
    BrokerSessionBinding, McpApproval, McpApprovalOutcome, McpApprovalRequest, McpBrokerService,
    qualified_tool_key,
};

const APPROVAL_ARGS_PREVIEW_BYTES: usize = 512;
const MAX_DIRECT_DESCRIPTION_BYTES: usize = 2_048;

fn broker_deadline_exceeded() -> CallToolResponse {
    CallToolResponse::Complete(CallToolResult::error(vec![ContentBlock::text(
        "Local MCP tool call exceeded the broker deadline.",
    )]))
}

fn tool_error_response(message: impl Into<String>) -> CallToolResponse {
    CallToolResponse::Complete(CallToolResult::error(vec![ContentBlock::text(
        message.into(),
    )]))
}

fn expired_approval() -> Box<CallToolResponse> {
    Box::new(tool_error_response(
        "MCP approval expired with its originating turn.",
    ))
}

fn session_approval_unavailable() -> Box<CallToolResponse> {
    Box::new(tool_error_response(
        "MCP session approval requires an active trusted workspace.",
    ))
}

fn policy_denied(descriptor: &McpToolDescriptor) -> Box<CallToolResponse> {
    Box::new(tool_error_response(format!(
        "policy denied MCP tool '{}' (server '{}')",
        descriptor.name, descriptor.server_name
    )))
}

async fn race_with_cancellation<T, Fut>(
    explicit_binding: Option<&BrokerSessionBinding>,
    request_ct: Option<&CancellationToken>,
    http_cancel_ct: Option<&CancellationToken>,
    turn_ct: Option<&CancellationToken>,
    future: Fut,
) -> Result<T, Box<CallToolResponse>>
where
    Fut: std::future::Future<Output = T>,
{
    let revoked_fut = async {
        match explicit_binding {
            Some(binding) => binding.revoked.cancelled().await,
            None => std::future::pending::<()>().await,
        }
    };
    let request_cancel_fut = async {
        match request_ct {
            Some(ct) => ct.cancelled().await,
            None => std::future::pending::<()>().await,
        }
    };
    let http_cancel_fut = async {
        match http_cancel_ct {
            Some(ct) => ct.cancelled().await,
            None => std::future::pending::<()>().await,
        }
    };
    let turn_cancel_fut = async {
        match turn_ct {
            Some(ct) => ct.cancelled().await,
            None => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        biased;
        () = revoked_fut => Err(Box::new(tool_error_response("MCP session token was revoked"))),
        () = request_cancel_fut => Err(Box::new(tool_error_response("Local MCP tool call was cancelled."))),
        () = http_cancel_fut => Err(Box::new(tool_error_response("Local MCP tool call was cancelled."))),
        () = turn_cancel_fut => Err(Box::new(tool_error_response("Local MCP tool call was cancelled with its turn."))),
        value = future => Ok(value),
    }
}

/// Session of unbound STDIO calls, which have no grant scope.
const STANDALONE_SESSION_ID: &str = "standalone-mcp";
/// Root of calls without a bound workspace; it never matches a grant scope.
const UNBOUND_WORKSPACE_ROOT: &str = "/";
/// Runtime of calls without an active ACP turn.
const BRIDGE_RUNTIME_ID: &str = "mcp-bridge";

/// Identity a [`GateRequest`] carries for one MCP call: the active turn, else
/// the authenticated binding, else the standalone constants.
struct GateIdentity {
    session_id: SessionId,
    workspace_root: CanonicalWorkspaceRoot,
    runtime_id: RuntimeId,
}

impl GateIdentity {
    fn resolve(
        turn: Option<&McpTurnContext>,
        binding: Option<&BrokerSessionBinding>,
        workspace_root: Option<&CanonicalWorkspaceRoot>,
    ) -> Result<Self, CoreError> {
        let session_id = match turn
            .map(|turn| &turn.session)
            .or_else(|| binding.map(|binding| &binding.identity))
        {
            Some(identity) => identity.session_id.clone(),
            None => SessionId::new(STANDALONE_SESSION_ID)?,
        };
        let workspace_root = match workspace_root {
            Some(root) => root.clone(),
            None => CanonicalWorkspaceRoot::new(UNBOUND_WORKSPACE_ROOT)?,
        };
        let runtime_id = match turn {
            Some(turn) => turn.runtime_id.clone(),
            None => RuntimeId::new(BRIDGE_RUNTIME_ID)?,
        };
        Ok(Self {
            session_id,
            workspace_root,
            runtime_id,
        })
    }

    fn request<'a>(
        &'a self,
        operation: &'a OperationKind,
        runtime_decision: PermissionDecision,
    ) -> GateRequest<'a> {
        GateRequest {
            session_id: &self.session_id,
            workspace_root: &self.workspace_root,
            runtime_id: &self.runtime_id,
            operation,
            runtime_decision,
            tool_call_id: None,
        }
    }
}

struct PreparedToolCall {
    turn: Option<McpTurnContext>,
    descriptor: McpToolDescriptor,
    workspace_root: Option<CanonicalWorkspaceRoot>,
    identity: GateIdentity,
    operation: OperationKind,
    grant_generation: u64,
    opened_seq: u64,
    decision: PermissionDecision,
    redacted_args: String,
    args_preview: String,
    redacted_description: Option<String>,
}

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

    /// Evaluates read-only mode, configuration and persisted grants, then lets
    /// the gate apply session grants. A persisted grant takes precedence, so
    /// the gate is consulted only without one. These reads only pre-evaluate:
    /// the transactional admission revalidates the call before it runs
    /// (ADR-0016).
    async fn evaluate_effective_decision(
        &self,
        descriptor: &McpToolDescriptor,
        workspace_root: Option<&CanonicalWorkspaceRoot>,
        identity: &GateIdentity,
        operation: &OperationKind,
    ) -> Result<PermissionDecision, CoreError> {
        if self.config.read_only && (descriptor.sensitive || descriptor.external_resource) {
            return Ok(PermissionDecision::Deny);
        }
        let mut evaluator = McpPolicyEvaluator::new(self.config.permissions.clone());
        let key = qualified_grant_key(descriptor);
        let mut persisted = None;
        if let (Some(store), Some(ws)) = (&self.grant_store, workspace_root) {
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
        if persisted.is_some() || baseline == PermissionDecision::Deny {
            return Ok(baseline);
        }
        self.gate
            .permission_gate()
            .authorize_decision(identity.request(operation, baseline))
            .await
    }

    async fn prepare_target_tool_call(
        &self,
        target_name: &str,
        arguments: Option<&Map<String, Value>>,
        explicit_binding: Option<&BrokerSessionBinding>,
        turn: Option<McpTurnContext>,
    ) -> Result<PreparedToolCall, Box<CallToolResponse>> {
        let workspace_root = self.resolve_workspace_root(explicit_binding);
        let Some(descriptor) = self.registry.describe(target_name).await else {
            return Err(Box::new(tool_error_response(format!(
                "unknown local MCP tool '{target_name}'; call {PROGRESSIVE_SEARCH_TOOL} to inspect available tools"
            ))));
        };

        if turn.as_ref().is_some_and(|turn| !turn.workspace_trusted)
            && (descriptor.sensitive || descriptor.external_resource)
        {
            return Err(Box::new(tool_error_response(
                "This MCP tool requires a trusted workspace.",
            )));
        }

        let identity =
            GateIdentity::resolve(turn.as_ref(), explicit_binding, workspace_root.as_ref())
                .map_err(|err| Box::new(tool_error_response(self.redact_str(&err.to_string()))))?;
        let operation = OperationKind::McpTool {
            server_name: descriptor.server_name.clone(),
            tool_name: descriptor.upstream_name.clone(),
            sensitive: descriptor.sensitive,
            external_resource: descriptor.external_resource,
        };
        let grant_generation = self.gate.grant_generation();
        let opened_seq = match (&self.grant_store, &workspace_root) {
            (Some(store), Some(_)) => store
                .revocation_sequence()
                .await
                .map_err(|err| self.admission_error(err))?,
            _ => 0,
        };
        let decision = match self
            .evaluate_effective_decision(
                &descriptor,
                workspace_root.as_ref(),
                &identity,
                &operation,
            )
            .await
        {
            Ok(d) => d,
            Err(err) => {
                let msg = self.redact_str(&format!("policy evaluation error: {err}"));
                return Err(Box::new(tool_error_response(msg)));
            }
        };

        // Measure argument serialization and redaction against broker_budget
        // before entering interactive human approval.
        let raw_args_json = arguments
            .map_or_else(|| Ok("{}".to_owned()), serde_json::to_string)
            .unwrap_or_else(|_| "{}".to_owned());
        let redacted_args = self.redact_str(&raw_args_json);
        let args_preview = format_approval_args_preview(&redacted_args);
        let redacted_description = descriptor
            .description
            .as_deref()
            .map(|d| self.redact_str(d));

        Ok(PreparedToolCall {
            turn,
            descriptor,
            workspace_root,
            identity,
            operation,
            grant_generation,
            opened_seq,
            decision,
            redacted_args,
            args_preview,
            redacted_description,
        })
    }

    fn check_revocation(
        &self,
        binding: Option<&BrokerSessionBinding>,
    ) -> Result<(), Box<CallToolResponse>> {
        if self.revoked.load(Ordering::Acquire)
            || binding.is_some_and(|binding| binding.revoked.is_cancelled())
        {
            return Err(Box::new(tool_error_response(
                "MCP access was revoked before execution; tool call cancelled.",
            )));
        }
        Ok(())
    }

    async fn revalidate_turn(
        &self,
        turn: Option<&McpTurnContext>,
    ) -> Result<(), Box<CallToolResponse>> {
        if let Some(turn) = turn {
            let current = self
                .recorder
                .resolve_turn(Some(&turn.session))
                .await
                .ok()
                .flatten();
            if !current
                .is_some_and(|current| current.context == *turn && !current.cancel.is_cancelled())
            {
                return Err(expired_approval());
            }
        }
        Ok(())
    }

    async fn admit_target_tool(
        &self,
        prepared: &PreparedToolCall,
        approval: Option<McpApproval<'_>>,
        binding: Option<&BrokerSessionBinding>,
        request_ct: Option<&CancellationToken>,
        http_cancel_ct: Option<&CancellationToken>,
        turn_ct: Option<&CancellationToken>,
    ) -> Result<ExecutionPermit<McpCall>, Box<CallToolResponse>> {
        let (outcome, completion) = approval.unzip();
        let completion = completion.flatten();
        let is_live = completion
            .as_ref()
            .map(|completion| completion.is_live.as_ref());
        let approval_live = completion
            .as_ref()
            .map(|completion| Arc::clone(&completion.is_live));
        let result: Result<_, Box<CallToolResponse>> = async {
            self.check_revocation(binding)?;
            if let Some(outcome) = outcome {
                self.revalidate_approval(prepared, outcome, is_live, binding)
                    .await?;
            }
            if is_live.is_some_and(|is_live| !is_live()) {
                return Err(expired_approval());
            }
            use kat0_nexus_core::permissions::ApprovalScope;
            let identity = &prepared.identity;
            let scope = match outcome {
                Some(McpApprovalOutcome::AllowSession) => ApprovalScope::Session,
                Some(McpApprovalOutcome::AllowPersistent) => ApprovalScope::Persistent,
                _ => ApprovalScope::Once,
            };
            let revoked = Arc::clone(&self.revoked);
            let binding_ct = binding.map(|binding| binding.revoked.clone());
            let request_ct = request_ct.cloned();
            let http_cancel_ct = http_cancel_ct.cloned();
            let turn_ct = turn_ct.cloned();
            let approval_live = approval_live.clone();
            let cancelled = Arc::new(move || {
                revoked.load(Ordering::Acquire)
                    || binding_ct
                        .as_ref()
                        .is_some_and(CancellationToken::is_cancelled)
                    || request_ct
                        .as_ref()
                        .is_some_and(CancellationToken::is_cancelled)
                    || http_cancel_ct
                        .as_ref()
                        .is_some_and(CancellationToken::is_cancelled)
                    || turn_ct
                        .as_ref()
                        .is_some_and(CancellationToken::is_cancelled)
                    || approval_live.as_ref().is_some_and(|live| !live())
            });
            let permit = self
                .gate
                .admit_tool(super::McpCallAdmission {
                    request: identity.request(&prepared.operation, PermissionDecision::Allow),
                    store: prepared
                        .workspace_root
                        .as_ref()
                        .and(self.grant_store.as_deref()),
                    opened_seq: prepared.opened_seq,
                    scope,
                    prompted: outcome.is_some(),
                    legacy_tool: &prepared.descriptor.name,
                    cancelled,
                    redactor: &self.redactor,
                })
                .await
                .map_err(|err| self.admission_error(err))?;
            let permit = permit
                .filter(|permit| {
                    let fingerprint = permit.fingerprint();
                    fingerprint.session_id() == &identity.session_id
                        && fingerprint.effective_root() == &identity.workspace_root
                        && fingerprint.runtime_id() == &identity.runtime_id
                        && fingerprint.operation() == &prepared.operation
                })
                .ok_or_else(|| Box::new(tool_error_response("MCP execution permission denied.")))?;
            self.revalidate_turn(prepared.turn.as_ref()).await?;
            self.check_revocation(binding)?;
            if is_live.is_some_and(|is_live| !is_live()) {
                return Err(expired_approval());
            }
            if outcome == Some(McpApprovalOutcome::AllowSession) {
                let identity =
                    Self::grantable_session(prepared).ok_or_else(session_approval_unavailable)?;
                if !self.gate.commit_session_grant(
                    identity,
                    &qualified_grant_key(&prepared.descriptor),
                    prepared.grant_generation,
                    PermissionDecision::Allow,
                ) {
                    return Err(Box::new(tool_error_response(
                        "MCP session approval was revoked.",
                    )));
                }
            }
            self.check_revocation(binding)?;
            Ok(permit)
        }
        .await;

        if let Some(complete) = completion
            && !complete.finish(result.is_ok()).await
            && result.is_ok()
        {
            return Err(expired_approval());
        }
        let permit = result?;
        self.check_revocation(binding)?;
        Ok(permit)
    }

    /// Session identity that may hold session grants: an active trusted turn
    /// on the call's own workspace.
    fn grantable_session(prepared: &PreparedToolCall) -> Option<&McpSessionIdentity> {
        prepared
            .turn
            .as_ref()
            .filter(|turn| {
                turn.workspace_trusted
                    && prepared.workspace_root.as_ref() == Some(&turn.session.workspace_root)
            })
            .map(|turn| &turn.session)
    }

    /// Revalidates a user decision against the turn, revocation and refreshed
    /// policy. Denials end here (`DenySession` is recorded); approvals are
    /// committed by the conditional admission transaction.
    async fn revalidate_approval(
        &self,
        prepared: &PreparedToolCall,
        outcome: McpApprovalOutcome,
        is_live: Option<&(dyn Fn() -> bool + Send + Sync)>,
        binding: Option<&BrokerSessionBinding>,
    ) -> Result<(), Box<CallToolResponse>> {
        let original_turn = prepared.turn.as_ref();
        self.revalidate_turn(original_turn).await?;
        if is_live.is_some_and(|is_live| !is_live()) {
            return Err(expired_approval());
        }
        self.check_revocation(binding)?;
        let descriptor = &prepared.descriptor;
        let session = Self::grantable_session(prepared);
        let key = qualified_grant_key(descriptor);

        if matches!(
            outcome,
            McpApprovalOutcome::Deny | McpApprovalOutcome::DenySession
        ) {
            if outcome == McpApprovalOutcome::DenySession
                && let Some(identity) = session
            {
                self.gate.commit_session_grant(
                    identity,
                    &key,
                    prepared.grant_generation,
                    PermissionDecision::Deny,
                );
            }
            return Err(Box::new(tool_error_response(format!(
                "user denied MCP tool '{}' (server '{}')",
                descriptor.name, descriptor.server_name
            ))));
        }

        let refreshed_decision = self
            .gate
            .permission_gate()
            .authorize_decision(
                prepared
                    .identity
                    .request(&prepared.operation, PermissionDecision::Ask),
            )
            .await
            .map_err(|err| Box::new(tool_error_response(self.redact_str(&err.to_string()))))?;
        if refreshed_decision == PermissionDecision::Deny {
            return Err(policy_denied(descriptor));
        }
        self.check_revocation(binding)?;
        if is_live.is_some_and(|is_live| !is_live()) {
            return Err(expired_approval());
        }
        if outcome == McpApprovalOutcome::AllowSession && session.is_none() {
            return Err(session_approval_unavailable());
        }
        Ok(())
    }

    async fn invoke_upstream(
        &self,
        _permit: ExecutionPermit<McpCall>,
        prepared: PreparedToolCall,
        arguments: Option<Map<String, Value>>,
        exec_deadline: Instant,
    ) -> Result<CallToolResponse, ErrorData> {
        let invocation = match self
            .registry
            .invoke(&prepared.descriptor, arguments, exec_deadline)
            .await
        {
            Ok(res) => res,
            Err(err) => {
                let redacted = self.redact_str(&err.to_string());
                return Ok(tool_error_response(redacted));
            }
        };

        // Re-check revocation immediately before recording tool exchange or returning payload (L6).
        if self.revoked.load(Ordering::Acquire) {
            return Ok(tool_error_response(
                "MCP access was revoked during execution; tool result discarded.",
            ));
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
            return Ok(tool_error_response(
                "MCP access was revoked during execution; tool result discarded.",
            ));
        }

        let confirmed_ref = self
            .recorder
            .record_tool_exchange(
                prepared.turn,
                prepared.descriptor.server_name.clone(),
                prepared.descriptor.name.clone(),
                prepared.redacted_args,
                &bounded_payload,
                invocation.is_error,
            )
            .await;
        let inline = inline_output(&bounded_payload, invocation.is_error, confirmed_ref);
        let framed = format_untrusted_mcp_output(
            &prepared.descriptor.server_name,
            &prepared.descriptor.name,
            &inline,
        );

        let result = if invocation.is_error {
            CallToolResult::error(vec![ContentBlock::text(framed)])
        } else {
            CallToolResult::success(vec![ContentBlock::text(framed)])
        };
        Ok(CallToolResponse::Complete(result))
    }

    async fn execute_target_tool(
        &self,
        target_name: &str,
        arguments: Option<Map<String, Value>>,
        explicit_binding: Option<&BrokerSessionBinding>,
        request_ct: Option<&CancellationToken>,
        http_cancel_ct: Option<&CancellationToken>,
    ) -> Result<CallToolResponse, ErrorData> {
        if self.revoked.load(Ordering::Acquire) {
            return Ok(tool_error_response(
                "MCP access has been centrally revoked for this session; tool call denied.",
            ));
        }

        let pre_start = Instant::now();
        let pre_deadline = pre_start + self.config.broker_budget;
        let prepare = async {
            let resolved = self
                .recorder
                .resolve_turn(explicit_binding.map(|binding| &binding.identity))
                .await
                .map_err(|err| Box::new(tool_error_response(self.redact_str(&err.to_string()))))?;
            let (turn, turn_ct) = resolved.map(|turn| (turn.context, turn.cancel)).unzip();
            // The outer race covers binding and request cancellation while resolving
            // the turn. Once resolved, the inner race also watches its child token.
            let prepared = race_with_cancellation(
                None,
                None,
                None,
                turn_ct.as_ref(),
                self.prepare_target_tool_call(
                    target_name,
                    arguments.as_ref(),
                    explicit_binding,
                    turn,
                ),
            )
            .await??;
            Ok::<_, Box<CallToolResponse>>((prepared, turn_ct))
        };
        let (prepared, turn_ct) = match race_with_cancellation(
            explicit_binding,
            request_ct,
            http_cancel_ct,
            None,
            timeout_at(pre_deadline, prepare),
        )
        .await
        {
            Ok(Ok(Ok(prepared))) => prepared,
            Ok(Ok(Err(response))) => return Ok(*response),
            Ok(Err(_)) => return Ok(broker_deadline_exceeded()),
            Err(cancelled) => return Ok(*cancelled),
        };

        let Some(remaining_budget) = self
            .config
            .broker_budget
            .checked_sub(pre_start.elapsed())
            .filter(|remaining| !remaining.is_zero())
        else {
            return Ok(broker_deadline_exceeded());
        };

        let approval_result = match prepared.decision {
            PermissionDecision::Deny => {
                return Ok(tool_error_response(format!(
                    "policy denied MCP tool '{}' (server '{}')",
                    prepared.descriptor.name, prepared.descriptor.server_name
                )));
            }
            PermissionDecision::Ask => {
                // Human approval runs outside `broker_budget` and is bounded only
                // by turn and transport cancellation and the ACP attempt cap.
                let prompt = self.gate.prepare_approval(McpApprovalRequest {
                    server_name: prepared.descriptor.server_name.clone(),
                    tool_name: prepared.descriptor.name.clone(),
                    description: prepared.redacted_description.clone(),
                    redacted_arguments: prepared.args_preview.clone(),
                    workspace_root: prepared.workspace_root.clone(),
                    turn: prepared.turn.clone(),
                });
                match race_with_cancellation(
                    explicit_binding,
                    request_ct,
                    http_cancel_ct,
                    turn_ct.as_ref(),
                    prompt,
                )
                .await
                {
                    Ok(Ok(outcome)) => Some(outcome),
                    Ok(Err(err)) => {
                        let msg = self.redact_str(&format!("approval escalation failed: {err}"));
                        return Ok(tool_error_response(msg));
                    }
                    Err(cancelled) => return Ok(*cancelled),
                }
            }
            PermissionDecision::Allow => None,
        };

        // Compute one single absolute execution deadline after approval completes
        // so unrelated concurrent approvals never extend an in-flight upstream call.
        let exec_deadline = Instant::now() + remaining_budget;
        let post_phase = async {
            let permit = match self
                .admit_target_tool(
                    &prepared,
                    approval_result,
                    explicit_binding,
                    request_ct,
                    http_cancel_ct,
                    turn_ct.as_ref(),
                )
                .await
            {
                Ok(permit) => permit,
                Err(response) => return Ok(*response),
            };
            // Admission observes turn cancellation through its transactional
            // liveness check. Let it finish and close the approval before
            // racing upstream execution, so a committed grant is audited.
            match race_with_cancellation(
                None,
                None,
                None,
                turn_ct.as_ref(),
                self.invoke_upstream(permit, prepared, arguments, exec_deadline),
            )
            .await
            {
                Ok(result) => result,
                Err(cancelled) => Ok(*cancelled),
            }
        };

        match race_with_cancellation(
            explicit_binding,
            request_ct,
            http_cancel_ct,
            None,
            timeout_at(exec_deadline, post_phase),
        )
        .await
        {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Ok(broker_deadline_exceeded()),
            Err(cancelled) => Ok(*cancelled),
        }
    }

    pub(super) fn redact_str(&self, text: &str) -> String {
        self.redactor.redact(text)
    }

    /// Maps an admission failure to the client, keeping storage internals in the log.
    fn admission_error(&self, err: CoreError) -> Box<CallToolResponse> {
        let message = match err {
            CoreError::Storage(detail) => {
                tracing::warn!(error = %self.redact_str(&detail), "MCP permission storage failed");
                "MCP permission could not be verified or stored.".to_owned()
            }
            other => self.redact_str(&other.to_string()),
        };
        Box::new(tool_error_response(message))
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

        if self.recall_store.is_some()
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
        request_ct: Option<&CancellationToken>,
        http_cancel_ct: Option<&CancellationToken>,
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
            let deadline = Instant::now() + self.config.broker_budget;
            return self
                .run_bounded_tool(
                    explicit_binding,
                    request_ct,
                    http_cancel_ct,
                    deadline,
                    self.handle_session_recall(inner_args, explicit_binding),
                )
                .await;
        }
        if target_name == RESOLVE_PAYLOAD_REF_TOOL {
            let deadline = Instant::now() + self.config.broker_budget;
            return self
                .run_bounded_tool(
                    explicit_binding,
                    request_ct,
                    http_cancel_ct,
                    deadline,
                    self.handle_resolve_payload_ref(inner_args, explicit_binding),
                )
                .await;
        }
        self.execute_target_tool(
            target_name,
            inner_args,
            explicit_binding,
            request_ct,
            http_cancel_ct,
        )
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
        let http_cancel = extract_http_request_cancellation(&context);
        self.call_bound_tool(request, binding.as_ref(), Some(&context.ct), http_cancel)
            .await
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
        if self.recall_store.is_some() {
            tools.extend(build_builtin_session_tools());
        }
        ListToolsResult::with_all_items(tools)
    }

    async fn run_bounded_tool<Fut>(
        &self,
        explicit_binding: Option<&BrokerSessionBinding>,
        request_ct: Option<&CancellationToken>,
        http_cancel_ct: Option<&CancellationToken>,
        deadline: Instant,
        future: Fut,
    ) -> Result<CallToolResponse, ErrorData>
    where
        Fut: std::future::Future<Output = Result<CallToolResponse, ErrorData>>,
    {
        match race_with_cancellation(
            explicit_binding,
            request_ct,
            http_cancel_ct,
            None,
            timeout_at(deadline, future),
        )
        .await
        {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Ok(broker_deadline_exceeded()),
            Err(cancelled) => Ok(*cancelled),
        }
    }

    async fn call_bound_tool(
        &self,
        request: CallToolRequestParams,
        explicit_binding: Option<&BrokerSessionBinding>,
        request_ct: Option<&CancellationToken>,
        http_cancel: Option<Arc<HttpRequestCancellation>>,
    ) -> Result<CallToolResponse, ErrorData> {
        let Ok(_permit) = Arc::clone(&self.inflight_calls).try_acquire_owned() else {
            return Ok(tool_error_response("local MCP broker overloaded"));
        };
        self.dispatch_tool(
            request,
            explicit_binding,
            request_ct,
            http_cancel.as_deref().map(HttpRequestCancellation::token),
        )
        .await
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
                match self.call_bound_tool(request, Some(binding), None, None).await {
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
        request_ct: Option<&CancellationToken>,
        http_cancel_ct: Option<&CancellationToken>,
    ) -> Result<CallToolResponse, ErrorData> {
        let name = request.name.as_ref();
        let deadline = Instant::now() + self.config.broker_budget;
        if name == SESSION_RECALL_TOOL {
            return self
                .run_bounded_tool(
                    explicit_binding,
                    request_ct,
                    http_cancel_ct,
                    deadline,
                    self.handle_session_recall(request.arguments, explicit_binding),
                )
                .await;
        }
        if name == RESOLVE_PAYLOAD_REF_TOOL {
            return self
                .run_bounded_tool(
                    explicit_binding,
                    request_ct,
                    http_cancel_ct,
                    deadline,
                    self.handle_resolve_payload_ref(request.arguments, explicit_binding),
                )
                .await;
        }
        match self.config.discovery_mode {
            ToolDiscoveryMode::Progressive => match name {
                PROGRESSIVE_SEARCH_TOOL => {
                    self.run_bounded_tool(
                        explicit_binding,
                        request_ct,
                        http_cancel_ct,
                        deadline,
                        self.handle_progressive_search(request.arguments),
                    )
                    .await
                }
                PROGRESSIVE_DESCRIBE_TOOL => {
                    self.run_bounded_tool(
                        explicit_binding,
                        request_ct,
                        http_cancel_ct,
                        deadline,
                        self.handle_progressive_describe(request.arguments),
                    )
                    .await
                }
                PROGRESSIVE_CALL_TOOL => {
                    self.handle_progressive_call(
                        request.arguments,
                        explicit_binding,
                        request_ct,
                        http_cancel_ct,
                    )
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
                self.execute_target_tool(
                    name,
                    request.arguments,
                    explicit_binding,
                    request_ct,
                    http_cancel_ct,
                )
                .await
            }
        }
    }
}

fn qualified_grant_key(descriptor: &McpToolDescriptor) -> String {
    qualified_tool_key(&descriptor.server_name, &descriptor.upstream_name)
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
    use super::super::{McpBrokerServiceConfig, McpBrokerStores, NoopToolEventRecorder};
    use super::*;
    use crate::DenyOnAskPermissionGate;
    use crate::client::ToolRegistry;
    use kat0_nexus_core::config::{McpPermissions, PayloadLimits};
    use kat0_nexus_core::mcp::McpToolGrant;
    use kat0_nexus_core::redaction::SharedRedactor;
    use kat0_nexus_core::time::now_epoch_ms;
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
            McpBrokerStores::default(),
            None,
            Arc::new(DenyOnAskPermissionGate),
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

        use crate::broker::{ResolvedTurn, ToolEventRecorder};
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
            ) -> BoxFuture<'_, Result<Option<ResolvedTurn>, CoreError>> {
                let ctx = self.0.clone();
                Box::pin(async move {
                    Ok(Some(ResolvedTurn {
                        context: ctx,
                        cancel: CancellationToken::new(),
                    }))
                })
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
            McpBrokerStores::default(),
            None,
            Arc::new(DenyOnAskPermissionGate),
            Arc::new(FixedTurnRecorder(turn)),
        );
        for blocked in ["sensitive_tool", "external_tool"] {
            let resp = broker
                .execute_target_tool(blocked, None, None, None, None)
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
            .execute_target_tool("readonly_tool", None, None, None, None)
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

        use crate::broker::{McpCallGate, ResolvedTurn, ToolEventRecorder};
        use crate::client::{McpToolInvocationResult, McpUpstreamClient};
        use kat0_nexus_core::error::CoreError;
        use kat0_nexus_core::permissions::{
            CanonicalWorkspaceRoot, Command, FsWrite, PermissionGate,
        };
        use kat0_nexus_core::runtime::BoxFuture;
        use kat0_nexus_core::session::{RuntimeId, SessionId, TurnId};
        use kat0_nexus_core::traits::{McpSessionIdentity, McpTurnContext};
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

        struct ScriptedGate {
            prompts: AtomicUsize,
            grants: std::sync::Mutex<std::collections::HashMap<String, PermissionDecision>>,
            outcome: tokio::sync::Mutex<McpApprovalOutcome>,
            before_persistent_reply: tokio::sync::Notify,
            release_persistent_reply: tokio::sync::Notify,
        }
        // The gate, not the broker, applies session grants (`authorize_decision`).
        impl PermissionGate for ScriptedGate {
            fn authorize_fs_write<'a>(
                &'a self,
                request: GateRequest<'a>,
            ) -> BoxFuture<'a, Result<Option<ExecutionPermit<FsWrite>>, CoreError>> {
                DenyOnAskPermissionGate.authorize_fs_write(request)
            }

            fn authorize_command<'a>(
                &'a self,
                request: GateRequest<'a>,
            ) -> BoxFuture<'a, Result<Option<ExecutionPermit<Command>>, CoreError>> {
                DenyOnAskPermissionGate.authorize_command(request)
            }

            fn authorize_mcp_call<'a>(
                &'a self,
                request: GateRequest<'a>,
            ) -> BoxFuture<'a, Result<Option<ExecutionPermit<McpCall>>, CoreError>> {
                DenyOnAskPermissionGate.authorize_mcp_call(request)
            }

            fn authorize_decision<'a>(
                &'a self,
                request: GateRequest<'a>,
            ) -> BoxFuture<'a, Result<PermissionDecision, CoreError>> {
                Box::pin(async move {
                    let OperationKind::McpTool {
                        server_name,
                        tool_name,
                        ..
                    } = request.operation
                    else {
                        return Ok(PermissionDecision::Deny);
                    };
                    let grant = self
                        .grants
                        .lock()
                        .map_err(|_| CoreError::Runtime("poisoned test grants".into()))?
                        .get(&qualified_tool_key(server_name, tool_name))
                        .copied();
                    Ok(grant.unwrap_or(request.runtime_decision))
                })
            }
        }

        impl McpCallGate for ScriptedGate {
            fn permission_gate(&self) -> &dyn PermissionGate {
                self
            }

            fn commit_session_grant(
                &self,
                _identity: &McpSessionIdentity,
                key: &str,
                _generation: u64,
                decision: PermissionDecision,
            ) -> bool {
                self.grants.lock().is_ok_and(|mut grants| {
                    grants.insert(key.to_owned(), decision);
                    true
                })
            }

            fn prepare_approval(
                &self,
                _: McpApprovalRequest,
            ) -> BoxFuture<'_, Result<crate::McpApproval<'_>, CoreError>> {
                self.prompts.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    let outcome = *self.outcome.lock().await;
                    if outcome == McpApprovalOutcome::AllowPersistent {
                        self.before_persistent_reply.notify_one();
                        self.release_persistent_reply.notified().await;
                    }
                    Ok((outcome, None))
                })
            }
        }

        struct OptionalTurnRecorder(tokio::sync::Mutex<Option<McpTurnContext>>);
        impl ToolEventRecorder for OptionalTurnRecorder {
            fn resolve_turn(
                &self,
                _: Option<&McpSessionIdentity>,
            ) -> BoxFuture<'_, Result<Option<ResolvedTurn>, CoreError>> {
                Box::pin(async move {
                    Ok(self.0.lock().await.clone().map(|context| ResolvedTurn {
                        context,
                        cancel: CancellationToken::new(),
                    }))
                })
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

        let gate = Arc::new(ScriptedGate {
            prompts: AtomicUsize::new(0),
            grants: std::sync::Mutex::default(),
            outcome: tokio::sync::Mutex::new(McpApprovalOutcome::AllowSession),
            before_persistent_reply: tokio::sync::Notify::new(),
            release_persistent_reply: tokio::sync::Notify::new(),
        });
        let recorder = Arc::new(OptionalTurnRecorder(tokio::sync::Mutex::new(None)));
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
            McpBrokerStores::shared(Arc::new(store.clone())),
            Some(root.clone()),
            gate.clone(),
            recorder.clone(),
        );
        let deadline = Instant::now() + std::time::Duration::from_secs(5);

        // 1. With turn = None, AllowSession fails closed.
        let no_turn = broker
            .execute_target_tool("echo_tool", None, None, None, None)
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
            .execute_target_tool("echo_tool", None, None, None, None)
            .await
            .map_err(|err| format!("{err:?}"))?;
        let CallToolResponse::Complete(res) = first else {
            return Err("expected complete response".into());
        };
        assert_ne!(res.is_error, Some(true));
        assert_eq!(gate.prompts.load(Ordering::SeqCst), 2);
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 1);

        // Second invocation reuses session grant without prompting again.
        let second = broker
            .execute_target_tool("echo_tool", None, None, None, None)
            .await
            .map_err(|err| format!("{err:?}"))?;
        let CallToolResponse::Complete(res) = second else {
            return Err("expected complete response".into());
        };
        assert_ne!(res.is_error, Some(true));
        assert_eq!(gate.prompts.load(Ordering::SeqCst), 2);
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 2);
        assert!(
            store
                .get_mcp_tool_grant(root.clone(), "local_stub/echo_tool".to_owned())
                .await?
                .is_none(),
            "session grant must never be persisted in mcp_tool_grants"
        );

        // 3. Legacy persisted short-name Deny wins even if a session Allow were inserted.
        gate.grants
            .lock()
            .map_err(|_| "poisoned test grants")?
            .insert(
                "local_stub/denied_short".to_owned(),
                PermissionDecision::Allow,
            );
        let denied = broker
            .execute_target_tool("denied_short", None, None, None, None)
            .await
            .map_err(|err| format!("{err:?}"))?;
        let CallToolResponse::Complete(res) = denied else {
            return Err("expected complete response".into());
        };
        assert_eq!(res.is_error, Some(true));
        assert!(format!("{res:?}").contains("policy denied"));

        // 4. Revocation clears session grant; DenySession then blocks future calls without prompting.
        gate.grants
            .lock()
            .map_err(|_| "poisoned test grants")?
            .clear();
        *gate.outcome.lock().await = McpApprovalOutcome::DenySession;
        let denied_first = broker
            .execute_target_tool("echo_tool", None, None, None, None)
            .await
            .map_err(|err| format!("{err:?}"))?;
        let CallToolResponse::Complete(res) = denied_first else {
            return Err("expected complete response".into());
        };
        assert_eq!(res.is_error, Some(true));
        assert_eq!(gate.prompts.load(Ordering::SeqCst), 3);

        let denied_cached = broker
            .execute_target_tool("echo_tool", None, None, None, None)
            .await
            .map_err(|err| format!("{err:?}"))?;
        let CallToolResponse::Complete(res) = denied_cached else {
            return Err("expected complete response".into());
        };
        assert_eq!(res.is_error, Some(true));
        assert_eq!(gate.prompts.load(Ordering::SeqCst), 3);
        // A late persistent approval cannot recreate a grant after workspace revocation.
        gate.grants
            .lock()
            .map_err(|_| "poisoned test grants")?
            .clear();
        *gate.outcome.lock().await = McpApprovalOutcome::AllowPersistent;
        let (result, revocation) = tokio::join!(
            tokio::time::timeout_at(
                deadline,
                broker.execute_target_tool("echo_tool", None, None, None, None)
            ),
            async {
                tokio::time::timeout_at(deadline, gate.before_persistent_reply.notified()).await?;
                store
                    .revoke_workspace_trust(root.clone(), now_epoch_ms())
                    .await?;
                store
                    .revoke_all_mcp_tool_grants(root.clone(), now_epoch_ms())
                    .await?;
                gate.release_persistent_reply.notify_one();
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

    #[tokio::test]
    async fn open_approval_occupies_inflight_slot_and_releases_on_cancellation()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::time::Duration;
        use tokio::sync::Notify;

        use crate::broker::{McpCallGate, NoopToolEventRecorder};
        use crate::client::{McpToolInvocationResult, McpUpstreamClient};
        use kat0_nexus_core::error::CoreError;
        use kat0_nexus_core::runtime::BoxFuture;

        struct BlockingGate {
            entered: Notify,
        }

        impl McpCallGate for BlockingGate {
            fn permission_gate(&self) -> &dyn kat0_nexus_core::permissions::PermissionGate {
                &DenyOnAskPermissionGate
            }

            fn prepare_approval(
                &self,
                _request: McpApprovalRequest,
            ) -> BoxFuture<'_, Result<crate::McpApproval<'_>, CoreError>> {
                Box::pin(async move {
                    self.entered.notify_one();
                    std::future::pending().await
                })
            }
        }

        impl McpUpstreamClient for BlockingGate {
            fn server_name(&self) -> &str {
                "slot_server"
            }
            fn list_tools(&self) -> BoxFuture<'_, Result<Vec<McpToolDescriptor>, CoreError>> {
                Box::pin(async {
                    Ok(vec![McpToolDescriptor {
                        server_name: "slot_server".to_owned(),
                        name: "slot_tool".to_owned(),
                        upstream_name: "slot_tool".to_owned(),
                        description: None,
                        input_schema: json!({"type": "object"}),
                        sensitive: false,
                        external_resource: false,
                    }])
                })
            }
            fn call_tool(
                &self,
                _: &str,
                _: Option<Map<String, Value>>,
                _: Instant,
            ) -> BoxFuture<'_, Result<McpToolInvocationResult, CoreError>> {
                Box::pin(async {
                    Ok(McpToolInvocationResult {
                        text: "ok".to_owned(),
                        structured: None,
                        is_error: false,
                    })
                })
            }
        }

        let gate = Arc::new(BlockingGate {
            entered: Notify::new(),
        });
        let registry = ToolRegistry::new(vec![gate.clone()]);
        assert!(registry.refresh().await.is_empty());
        let broker = McpBrokerService::new(
            registry,
            McpBrokerServiceConfig {
                broker_budget: Duration::from_secs(5),
                discovery_mode: ToolDiscoveryMode::Direct,
                permissions: McpPermissions::default(),
                read_only: false,
                limits: PayloadLimits::default(),
            },
            SharedRedactor::default(),
            McpBrokerStores::default(),
            None,
            gate.clone(),
            Arc::new(NoopToolEventRecorder),
        );

        let initial_slots = broker.inflight_calls.available_permits();
        let ct = CancellationToken::new();
        let req = CallToolRequestParams::new("slot_tool");
        let broker_task = broker.clone();
        let ct_task = ct.clone();
        let handle = tokio::spawn(async move {
            broker_task
                .call_bound_tool(req, None, Some(&ct_task), None)
                .await
        });

        tokio::time::timeout(Duration::from_secs(2), gate.entered.notified()).await?;
        assert_eq!(broker.inflight_calls.available_permits(), initial_slots - 1);

        // Saturate the remaining slots and verify the 65th call fails closed immediately.
        let held: Vec<_> = (0..(initial_slots - 1))
            .map(|_| broker.inflight_calls.clone().try_acquire_owned())
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(broker.inflight_calls.available_permits(), 0);
        let overloaded = broker
            .call_bound_tool(CallToolRequestParams::new("slot_tool"), None, None, None)
            .await
            .map_err(|err| format!("{err:?}"))?;
        let CallToolResponse::Complete(res) = overloaded else {
            return Err("expected complete overloaded response".into());
        };
        assert_eq!(res.is_error, Some(true));
        assert!(format!("{res:?}").contains("overloaded"));

        // Cancelling the approval releases its slot deterministically.
        ct.cancel();
        let cancelled = handle.await?.map_err(|err| format!("{err:?}"))?;
        let CallToolResponse::Complete(res) = cancelled else {
            return Err("expected complete cancelled response".into());
        };
        assert_eq!(res.is_error, Some(true));
        assert!(format!("{res:?}").contains("cancelled"));
        assert_eq!(broker.inflight_calls.available_permits(), 1);
        drop(held);
        assert_eq!(broker.inflight_calls.available_permits(), initial_slots);
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_deny_during_approval_blocks_allow_once_session_and_persistent_without_overwriting()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        use crate::broker::{McpCallGate, ResolvedTurn, ToolEventRecorder};
        use crate::client::{McpToolInvocationResult, McpUpstreamClient};
        use kat0_nexus_core::error::CoreError;
        use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
        use kat0_nexus_core::runtime::BoxFuture;
        use kat0_nexus_core::session::{RuntimeId, SessionId, TurnId};
        use kat0_nexus_core::traits::{McpSessionIdentity, McpTurnContext};
        use kat0_nexus_store::AsyncSqliteStore;

        struct StubUpstream {
            calls: AtomicUsize,
        }
        impl McpUpstreamClient for StubUpstream {
            fn server_name(&self) -> &str {
                "deny_srv"
            }
            fn list_tools(&self) -> BoxFuture<'_, Result<Vec<McpToolDescriptor>, CoreError>> {
                Box::pin(async {
                    Ok(vec![McpToolDescriptor {
                        server_name: "deny_srv".to_owned(),
                        name: "mut_tool".to_owned(),
                        upstream_name: "mut_tool".to_owned(),
                        description: None,
                        input_schema: json!({"type": "object"}),
                        sensitive: true,
                        external_resource: false,
                    }])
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
                        text: "must-not-execute".to_owned(),
                        structured: None,
                        is_error: false,
                    })
                })
            }
        }

        struct ReleasedApprovalGate {
            outcome: tokio::sync::Mutex<McpApprovalOutcome>,
            entered: Notify,
            release: Notify,
        }
        impl McpCallGate for ReleasedApprovalGate {
            fn permission_gate(&self) -> &dyn kat0_nexus_core::permissions::PermissionGate {
                &DenyOnAskPermissionGate
            }

            fn prepare_approval(
                &self,
                _: McpApprovalRequest,
            ) -> BoxFuture<'_, Result<crate::McpApproval<'_>, CoreError>> {
                Box::pin(async move {
                    self.entered.notify_one();
                    self.release.notified().await;
                    Ok((*self.outcome.lock().await, None))
                })
            }
        }

        struct FixedRecorder(McpTurnContext);
        impl ToolEventRecorder for FixedRecorder {
            fn resolve_turn(
                &self,
                _: Option<&McpSessionIdentity>,
            ) -> BoxFuture<'_, Result<Option<ResolvedTurn>, CoreError>> {
                let turn = self.0.clone();
                Box::pin(async move {
                    Ok(Some(ResolvedTurn {
                        context: turn,
                        cancel: CancellationToken::new(),
                    }))
                })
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
        for (outcome, deny_key) in [
            (McpApprovalOutcome::AllowOnce, "deny_srv/mut_tool"),
            (McpApprovalOutcome::AllowSession, "deny_srv/mut_tool"),
            (McpApprovalOutcome::AllowPersistent, "deny_srv/mut_tool"),
            (McpApprovalOutcome::AllowPersistent, "mut_tool"),
        ] {
            let store = AsyncSqliteStore::open_in_memory().await?;
            let upstream = Arc::new(StubUpstream {
                calls: AtomicUsize::new(0),
            });
            let registry = ToolRegistry::new(vec![upstream.clone()]);
            assert!(registry.refresh().await.is_empty());
            let gate = Arc::new(ReleasedApprovalGate {
                outcome: tokio::sync::Mutex::new(outcome),
                entered: Notify::new(),
                release: Notify::new(),
            });
            let turn = McpTurnContext {
                workspace_trusted: true,
                session: McpSessionIdentity {
                    session_id: SessionId::new("concurrent-deny")?,
                    workspace_root: root.clone(),
                },
                turn_id: TurnId::new("t-deny")?,
                runtime_id: RuntimeId::new("codex")?,
                model_id: "gpt-5.4".to_owned(),
            };
            let broker = McpBrokerService::new(
                registry,
                McpBrokerServiceConfig {
                    broker_budget: std::time::Duration::from_secs(5),
                    discovery_mode: ToolDiscoveryMode::Direct,
                    permissions: McpPermissions::default(),
                    read_only: false,
                    limits: PayloadLimits::default(),
                },
                SharedRedactor::default(),
                McpBrokerStores::shared(Arc::new(store.clone())),
                Some(root.clone()),
                gate.clone(),
                Arc::new(FixedRecorder(turn)),
            );

            let (call_res, written) = tokio::join!(
                broker.execute_target_tool("mut_tool", None, None, None, None),
                async {
                    gate.entered.notified().await;
                    // A qualified Allow masks the short-name Deny in the
                    // baseline policy lookup. The persistent write must still
                    // check the legacy key independently.
                    let written = async {
                        if deny_key == "mut_tool" {
                            store
                                .set_mcp_tool_grant(McpToolGrant {
                                    workspace_root: root.clone(),
                                    tool_name: "deny_srv/mut_tool".to_owned(),
                                    decision: PermissionDecision::Allow,
                                    updated_at_ms: 1,
                                })
                                .await?;
                        }
                        store
                            .set_mcp_tool_grant(McpToolGrant {
                                workspace_root: root.clone(),
                                tool_name: deny_key.to_owned(),
                                decision: PermissionDecision::Deny,
                                updated_at_ms: 2,
                            })
                            .await
                    }
                    .await;
                    gate.release.notify_one();
                    written
                }
            );
            written?;
            let CallToolResponse::Complete(res) = call_res.map_err(|err| format!("{err:?}"))?
            else {
                return Err("expected complete response".into());
            };
            assert_eq!(res.is_error, Some(true), "outcome={outcome:?}");
            assert!(
                format!("{res:?}").contains("policy denied"),
                "outcome={outcome:?} res={res:?}"
            );
            assert_eq!(upstream.calls.load(Ordering::SeqCst), 0);
            let stored = store
                .get_mcp_tool_grant(root.clone(), deny_key.to_owned())
                .await?
                .ok_or("expected Deny grant to remain persisted")?;
            assert_eq!(stored.decision, PermissionDecision::Deny);
        }
        Ok(())
    }

    #[tokio::test]
    async fn broker_virtual_clock_approval_beyond_150s_succeeds_slow_upstream_expires_and_300s_cancel_drops()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::time::Duration;

        use crate::broker::{McpCallGate, NoopToolEventRecorder};
        use crate::client::{McpToolInvocationResult, McpUpstreamClient};
        use kat0_nexus_core::error::CoreError;
        use kat0_nexus_core::runtime::BoxFuture;

        tokio::time::pause();

        struct VirtualClockFixture {
            approval_wait: Duration,
            hang_upstream: AtomicBool,
            upstream_calls: AtomicUsize,
        }

        impl McpCallGate for VirtualClockFixture {
            fn permission_gate(&self) -> &dyn kat0_nexus_core::permissions::PermissionGate {
                &DenyOnAskPermissionGate
            }

            fn prepare_approval(
                &self,
                _: McpApprovalRequest,
            ) -> BoxFuture<'_, Result<crate::McpApproval<'_>, CoreError>> {
                let wait = self.approval_wait;
                Box::pin(async move {
                    tokio::time::sleep(wait).await;
                    Ok((McpApprovalOutcome::AllowOnce, None))
                })
            }
        }

        impl McpUpstreamClient for VirtualClockFixture {
            fn server_name(&self) -> &str {
                "vc_srv"
            }
            fn list_tools(&self) -> BoxFuture<'_, Result<Vec<McpToolDescriptor>, CoreError>> {
                Box::pin(async {
                    Ok(vec![
                        McpToolDescriptor {
                            server_name: "vc_srv".to_owned(),
                            name: "ask_tool".to_owned(),
                            upstream_name: "ask_tool".to_owned(),
                            description: None,
                            input_schema: json!({"type": "object"}),
                            sensitive: true,
                            external_resource: false,
                        },
                        McpToolDescriptor {
                            server_name: "vc_srv".to_owned(),
                            name: "allowed_slow".to_owned(),
                            upstream_name: "allowed_slow".to_owned(),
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
                tool: &str,
                _: Option<Map<String, Value>>,
                _: Instant,
            ) -> BoxFuture<'_, Result<McpToolInvocationResult, CoreError>> {
                let hang = tool == "allowed_slow" || self.hang_upstream.load(Ordering::SeqCst);
                self.upstream_calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    if hang {
                        std::future::pending().await
                    } else {
                        Ok(McpToolInvocationResult {
                            text: "vc-ok".to_owned(),
                            structured: None,
                            is_error: false,
                        })
                    }
                })
            }
        }

        let fixture = Arc::new(VirtualClockFixture {
            approval_wait: Duration::from_secs(160),
            hang_upstream: AtomicBool::new(false),
            upstream_calls: AtomicUsize::new(0),
        });
        let registry = ToolRegistry::new(vec![fixture.clone()]);
        assert!(registry.refresh().await.is_empty());
        let perms = McpPermissions {
            unknown_tool: PermissionDecision::Allow,
            sensitive_operation: PermissionDecision::Ask,
            ..McpPermissions::default()
        };
        let broker = McpBrokerService::new(
            registry,
            McpBrokerServiceConfig {
                broker_budget: Duration::from_secs(108),
                discovery_mode: ToolDiscoveryMode::Direct,
                permissions: perms,
                read_only: false,
                limits: PayloadLimits::default(),
            },
            SharedRedactor::default(),
            McpBrokerStores::default(),
            None,
            fixture.clone(),
            Arc::new(NoopToolEventRecorder),
        );

        // 1. Approval lasting 160s (> 108s, 120s, 150s) succeeds, while a concurrent
        //    slow upstream call still times out strictly at broker_budget (108s).
        let ask_broker = broker.clone();
        let slow_broker = broker.clone();
        let ask_task = tokio::spawn(async move {
            ask_broker
                .call_bound_tool(CallToolRequestParams::new("ask_tool"), None, None, None)
                .await
        });
        let slow_task = tokio::spawn(async move {
            slow_broker
                .call_bound_tool(CallToolRequestParams::new("allowed_slow"), None, None, None)
                .await
        });

        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(108)).await;
        let slow_res = slow_task.await?.map_err(|err| format!("{err:?}"))?;
        let CallToolResponse::Complete(slow_call) = slow_res else {
            return Err("expected complete slow response".into());
        };
        assert_eq!(slow_call.is_error, Some(true));
        assert!(format!("{slow_call:?}").contains("exceeded the broker deadline"));

        tokio::time::advance(Duration::from_secs(52)).await;
        let ask_res = ask_task.await?.map_err(|err| format!("{err:?}"))?;
        let CallToolResponse::Complete(ask_call) = ask_res else {
            return Err("expected complete ask response".into());
        };
        assert_ne!(ask_call.is_error, Some(true));
        assert!(format!("{ask_call:?}").contains("vc-ok"));
        assert_eq!(fixture.upstream_calls.load(Ordering::SeqCst), 2);

        // 2. Simulated 300s external client cancellation drops pending approval with 0 calls.
        let ct = CancellationToken::new();
        let cancel_broker = broker.clone();
        let ct_clone = ct.clone();
        let cancel_task = tokio::spawn(async move {
            cancel_broker
                .call_bound_tool(
                    CallToolRequestParams::new("ask_tool"),
                    None,
                    Some(&ct_clone),
                    None,
                )
                .await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(300)).await;
        ct.cancel();
        let cancelled = cancel_task.await?.map_err(|err| format!("{err:?}"))?;
        let CallToolResponse::Complete(cancel_call) = cancelled else {
            return Err("expected complete cancelled response".into());
        };
        assert_eq!(cancel_call.is_error, Some(true));
        assert!(format!("{cancel_call:?}").contains("cancelled"));
        assert_eq!(fixture.upstream_calls.load(Ordering::SeqCst), 2);
        Ok(())
    }

    #[tokio::test]
    async fn allow_persistent_fails_closed_on_admission_error_and_closes_card_as_failed()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        use crate::broker::{McpApprovalCompletion, McpCallGate, NoopToolEventRecorder};
        use crate::client::{McpToolInvocationResult, McpUpstreamClient};
        use kat0_nexus_core::error::CoreError;
        use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
        use kat0_nexus_core::runtime::BoxFuture;
        use kat0_nexus_core::session::{
            ContentHash, EventId, PayloadBlob, SessionEvent, SessionId,
        };
        use kat0_nexus_core::traits::{McpGrantStore, SessionRecallStore};

        struct FailingAdmissionStore;

        impl McpGrantStore for FailingAdmissionStore {
            fn get_mcp_tool_grant(
                &self,
                _workspace_root: CanonicalWorkspaceRoot,
                _tool_name: String,
            ) -> BoxFuture<'_, Result<Option<McpToolGrant>, CoreError>> {
                Box::pin(async { Ok(None) })
            }

            fn revocation_sequence(&self) -> BoxFuture<'_, Result<u64, CoreError>> {
                Box::pin(async { Ok(0) })
            }

            fn admit_mcp_permission(
                &self,
                _request: kat0_nexus_core::permissions::AdmissionRequest,
                _cancelled: kat0_nexus_core::permissions::AdmissionCancellation,
            ) -> BoxFuture<'_, Result<kat0_nexus_core::permissions::AdmissionResult, CoreError>>
            {
                Box::pin(async {
                    Err(CoreError::Storage(
                        "simulated SQLite admission error".to_owned(),
                    ))
                })
            }

            fn revoke_all_mcp_tool_grants(
                &self,
                _workspace_root: CanonicalWorkspaceRoot,
                _revoked_at_ms: i64,
            ) -> BoxFuture<'_, Result<usize, CoreError>> {
                Box::pin(async { Ok(0) })
            }
        }

        impl SessionRecallStore for FailingAdmissionStore {
            fn search_events(
                &self,
                _session_id: SessionId,
                _query: String,
                _limit: usize,
                _max_event_id: Option<EventId>,
            ) -> BoxFuture<'_, Result<Vec<SessionEvent>, CoreError>> {
                Box::pin(async { Ok(Vec::new()) })
            }

            fn get_payload_blob(
                &self,
                _blob_hash: ContentHash,
            ) -> BoxFuture<'_, Result<Option<PayloadBlob>, CoreError>> {
                Box::pin(async { Ok(None) })
            }

            fn session_references_blob(
                &self,
                _session_id: SessionId,
                _blob_hash: ContentHash,
            ) -> BoxFuture<'_, Result<bool, CoreError>> {
                Box::pin(async { Ok(false) })
            }
        }

        struct CardTrackingGate {
            card_closed_with: Arc<std::sync::Mutex<Option<bool>>>,
            live: AtomicBool,
            upstream_calls: AtomicUsize,
        }

        impl McpCallGate for CardTrackingGate {
            fn permission_gate(&self) -> &dyn kat0_nexus_core::permissions::PermissionGate {
                &DenyOnAskPermissionGate
            }

            fn prepare_approval(
                &self,
                _request: McpApprovalRequest,
            ) -> BoxFuture<'_, Result<McpApproval<'_>, CoreError>> {
                let closed = Arc::clone(&self.card_closed_with);
                let live = self.live.load(Ordering::SeqCst);
                Box::pin(async move {
                    let completion = McpApprovalCompletion::new(
                        move || live,
                        move |granted| {
                            Box::pin(async move {
                                if let Ok(mut guard) = closed.lock() {
                                    *guard = Some(granted);
                                }
                                granted
                            })
                        },
                    );
                    Ok((McpApprovalOutcome::AllowPersistent, Some(completion)))
                })
            }
        }

        impl McpUpstreamClient for CardTrackingGate {
            fn server_name(&self) -> &str {
                "fail_read_srv"
            }
            fn list_tools(&self) -> BoxFuture<'_, Result<Vec<McpToolDescriptor>, CoreError>> {
                Box::pin(async {
                    Ok(vec![McpToolDescriptor {
                        server_name: "fail_read_srv".to_owned(),
                        name: "persist_tool".to_owned(),
                        upstream_name: "persist_tool".to_owned(),
                        description: None,
                        input_schema: json!({"type": "object"}),
                        sensitive: true,
                        external_resource: false,
                    }])
                })
            }
            fn call_tool(
                &self,
                _: &str,
                _: Option<Map<String, Value>>,
                _: Instant,
            ) -> BoxFuture<'_, Result<McpToolInvocationResult, CoreError>> {
                self.upstream_calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {
                    Ok(McpToolInvocationResult {
                        text: "must-not-run".to_owned(),
                        structured: None,
                        is_error: false,
                    })
                })
            }
        }

        let dir = tempfile::tempdir()?;
        let root = CanonicalWorkspaceRoot::new(dir.path().canonicalize()?.to_string_lossy())?;
        let store = Arc::new(FailingAdmissionStore);
        let card_closed_with = Arc::new(std::sync::Mutex::new(None));
        let gate = Arc::new(CardTrackingGate {
            card_closed_with: Arc::clone(&card_closed_with),
            live: AtomicBool::new(true),
            upstream_calls: AtomicUsize::new(0),
        });
        let registry = ToolRegistry::new(vec![gate.clone()]);
        assert!(registry.refresh().await.is_empty());

        let broker = McpBrokerService::new(
            registry,
            McpBrokerServiceConfig {
                broker_budget: std::time::Duration::from_secs(5),
                discovery_mode: ToolDiscoveryMode::Direct,
                permissions: McpPermissions::default(),
                read_only: false,
                limits: PayloadLimits::default(),
            },
            SharedRedactor::default(),
            McpBrokerStores::shared(store.clone()),
            Some(root),
            gate.clone(),
            Arc::new(NoopToolEventRecorder),
        );

        let resp = broker
            .execute_target_tool("persist_tool", None, None, None, None)
            .await
            .map_err(|err| format!("{err:?}"))?;
        let CallToolResponse::Complete(result) = resp else {
            return Err("expected complete response".into());
        };
        assert_eq!(result.is_error, Some(true));
        let rendered = format!("{result:?}");
        assert!(
            rendered.contains("MCP permission could not be verified or stored."),
            "{rendered}"
        );
        assert!(
            !rendered.contains("simulated SQLite admission error"),
            "storage internals must stay out of the client response: {rendered}"
        );
        assert_eq!(gate.upstream_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            *card_closed_with.lock().map_err(|_| "poisoned")?,
            Some(false),
            "approval card must close as failed when grant persistence/verification fails"
        );
        Ok(())
    }
}
