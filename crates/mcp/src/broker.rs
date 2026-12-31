// SPDX-License-Identifier: AGPL-3.0-only

//! Hardened local MCP broker (`McpBrokerService` + `LocalHttpBroker` on
//! `127.0.0.1:0` with constant-time per-session authentication + isolated
//! STDIO bridge).
//!
//! Enforces centralized policy evaluation, persisted `mcp_tool_grants`,
//! correlated `Ask` escalations to ACP `session/request_permission`, secret
//! redaction, output bounds, untrusted-data framing, and immediate central
//! revocation.

mod http_auth;
mod pagination;
mod tools;
#[cfg(test)]
mod transport_tests;

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use kat0_nexus_core::config::{McpPermissions, PayloadLimits, ToolDiscoveryMode};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, PermissionDecision, PermissionGate};
use kat0_nexus_core::redaction::{EphemeralRedaction, SharedRedactor};
use kat0_nexus_core::runtime::BoxFuture;
use kat0_nexus_core::session::ContentHash;
use kat0_nexus_core::traits::{
    McpBrokerStore, McpGrantStore, McpSessionIdentity, McpTurnContext, SessionRecallStore,
};
use rmcp::service::ServiceExt;
use tokio_util::sync::CancellationToken;

use crate::client::ToolRegistry;

pub use http_auth::LocalHttpBroker;

/// Request sent to the frontend ACP client (`session/request_permission`) when
/// an MCP tool invocation evaluates to [`kat0_nexus_core::permissions::PermissionDecision::Ask`].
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
    /// Approve this tool for the authenticated logical session.
    AllowSession,
    /// Deny this tool for the authenticated logical session.
    DenySession,
    /// Reject this invocation (also returned when cancelled or timed out).
    Deny,
}

/// Deferred liveness probe and terminal card closure for an MCP approval.
pub struct McpApprovalCompletion<'a> {
    is_live: Arc<dyn Fn() -> bool + Send + Sync>,
    finish: Box<dyn FnOnce(bool) -> BoxFuture<'a, bool> + Send + 'a>,
}

impl<'a> McpApprovalCompletion<'a> {
    /// Creates a completion handle backed by a synchronous liveness check and
    /// a terminal card closure callback.
    #[must_use]
    pub fn new(
        is_live: impl Fn() -> bool + Send + Sync + 'static,
        finish: impl FnOnce(bool) -> BoxFuture<'a, bool> + Send + 'a,
    ) -> Self {
        Self {
            is_live: Arc::new(is_live),
            finish: Box::new(finish),
        }
    }

    /// Returns `true` while the originating approval remains live and uncancelled.
    #[must_use]
    pub fn is_live(&self) -> bool {
        (self.is_live)()
    }

    /// Closes the approval card with its final decision and returns whether
    /// execution is still permitted after the notification.
    pub fn finish(self, granted: bool) -> BoxFuture<'a, bool> {
        (self.finish)(granted)
    }
}

/// A client's choice and optional final notification.
pub type McpApproval<'a> = (McpApprovalOutcome, Option<McpApprovalCompletion<'a>>);

/// Key that scopes MCP grants to one upstream tool: `"{server_name}/{tool_name}"`,
/// where `tool_name` is the upstream (not the exposed) tool name.
#[must_use]
pub fn qualified_tool_key(server_name: &str, tool_name: &str) -> String {
    format!("{server_name}/{tool_name}")
}

/// Data bound to the broker call when it reaches conditional admission.
pub struct McpCallAdmission<'a> {
    /// Approved operation and its authorized identity.
    pub request: kat0_nexus_core::permissions::GateRequest<'a>,
    /// Persistence backend for a workspace-bound call.
    pub store: Option<&'a dyn McpGrantStore>,
    /// Revocation sequence captured before evaluation and any prompt.
    pub opened_seq: u64,
    /// Scope selected by the user, or one-time for an automatic allow.
    pub scope: kat0_nexus_core::permissions::ApprovalScope,
    /// Whether authorization followed a human approval dialog.
    pub prompted: bool,
    /// Exposed tool name used for legacy persisted denials.
    pub legacy_tool: &'a str,
    /// Liveness of the request, broker binding and any permission dialog.
    pub cancelled: kat0_nexus_core::permissions::AdmissionCancellation,
    /// Redactor applied to audit actions before they are persisted.
    pub redactor: &'a SharedRedactor,
}

impl McpCallAdmission<'_> {
    /// Builds the transactional request for the canonical upstream tool,
    /// auditing it as `permission_evaluated:{runtime}:mcp:{server}/{tool}:ticket={id}`.
    pub fn persistence_request(
        &self,
        ticket_id: &str,
    ) -> Result<kat0_nexus_core::permissions::AdmissionRequest, CoreError> {
        use kat0_nexus_core::permissions::{
            AdmissionRequest, AdmissionTarget, OperationKind, PermissionAuditRecord,
        };
        let OperationKind::McpTool {
            server_name,
            tool_name,
            ..
        } = self.request.operation
        else {
            return Err(CoreError::PermissionDenied(
                "expected an MCP tool operation".into(),
            ));
        };
        let qualified_tool = qualified_tool_key(server_name, tool_name);
        let action = format!(
            "permission_evaluated:{}:mcp:{qualified_tool}:ticket={ticket_id}",
            self.request.runtime_id
        );
        Ok(AdmissionRequest {
            opened_seq: self.opened_seq,
            scope: self.scope,
            target: AdmissionTarget::Mcp {
                qualified_tool,
                legacy_tool: (!self.legacy_tool.is_empty()).then(|| self.legacy_tool.to_owned()),
            },
            audit: PermissionAuditRecord {
                audit_id: None,
                workspace_root: self.request.workspace_root.clone(),
                action: self.redactor.redact(&action),
                scope: PermissionDecision::Allow.as_str().to_owned(),
                recorded_at_ms: kat0_nexus_core::time::now_epoch_ms(),
            },
        })
    }
}

/// MCP transport adapter for permission dialogs, conditional admission and session grants.
pub trait McpCallGate: Send + Sync {
    /// Gate that decides and admits the resolved operation and issues the
    /// execution permit.
    fn permission_gate(&self) -> &dyn PermissionGate;

    /// Admits a call, atomically auditing and installing a durable grant when
    /// a workspace backend is configured. ACP overrides this to track its ticket.
    fn admit_tool<'a>(
        &'a self,
        admission: McpCallAdmission<'a>,
    ) -> BoxFuture<
        'a,
        Result<
            Option<
                kat0_nexus_core::permissions::ExecutionPermit<
                    kat0_nexus_core::permissions::McpCall,
                >,
            >,
            CoreError,
        >,
    > {
        Box::pin(async move {
            use kat0_nexus_core::permissions::AdmissionResult;
            let permit = self
                .permission_gate()
                .authorize_mcp_call(admission.request.clone())
                .await?;
            if let (Some(permit), Some(store)) = (&permit, admission.store) {
                let request = admission.persistence_request(permit.ticket_id())?;
                match store
                    .admit_mcp_permission(request, admission.cancelled)
                    .await?
                {
                    AdmissionResult::Committed => {}
                    AdmissionResult::StaleRejected => {
                        return Err(CoreError::StaleRejected(
                            "MCP policy denied or revoked the approval".into(),
                        ));
                    }
                    AdmissionResult::CancelledBeforeCommit
                    | AdmissionResult::CancelledAfterCommit => {
                        return Err(CoreError::PermissionDenied(
                            "MCP approval expired with its originating turn.".into(),
                        ));
                    }
                }
            }
            Ok(permit)
        })
    }

    /// Snapshot the authority's session-grant epoch before evaluating a call.
    fn grant_generation(&self) -> u64 {
        0
    }

    /// Commit a session decision if its epoch is still current.
    fn commit_session_grant(
        &self,
        _identity: &McpSessionIdentity,
        _qualified_tool: &str,
        _generation: u64,
        _decision: PermissionDecision,
    ) -> bool {
        false
    }

    /// Invalidate session-scoped grants when the broker binding is retired.
    fn revoke_session(&self, _session_id: &kat0_nexus_core::session::SessionId) {}

    /// Requests user approval and optionally retains the dialog until admission finishes.
    fn prepare_approval(
        &self,
        _request: McpApprovalRequest,
    ) -> BoxFuture<'_, Result<McpApproval<'_>, CoreError>> {
        Box::pin(async { Ok((McpApprovalOutcome::Deny, None)) })
    }
}

/// Active turn attribution and a child token for a single mediated MCP call.
#[derive(Debug, Clone)]
pub struct ResolvedTurn {
    /// Domain context used to authorize and attribute the call.
    pub context: McpTurnContext,
    /// Cancels the call when the originating turn ends or is cancelled.
    pub cancel: CancellationToken,
}

/// Audit/event sink recording authorized MCP tool calls and redacted results
/// into the Event Store.
pub trait ToolEventRecorder: Send + Sync {
    /// Resolves the active turn once, before policy and approval.
    fn resolve_turn(
        &self,
        _session: Option<&McpSessionIdentity>,
    ) -> BoxFuture<'_, Result<Option<ResolvedTurn>, CoreError>> {
        Box::pin(async { Ok(None) })
    }

    /// Records an authorized invocation and its already redacted, bounded, unframed output.
    /// Returns a hash only after the payload and its session ownership have been committed.
    fn record_tool_exchange<'a>(
        &'a self,
        turn: Option<McpTurnContext>,
        server_name: String,
        tool_name: String,
        redacted_args: String,
        redacted_output: &'a str,
        is_error: bool,
    ) -> BoxFuture<'a, Option<ContentHash>>;
}

/// No-op recorder used in standalone/headless contexts without an active session.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopToolEventRecorder;

impl ToolEventRecorder for NoopToolEventRecorder {
    fn record_tool_exchange<'a>(
        &'a self,
        _turn: Option<McpTurnContext>,
        _server_name: String,
        _tool_name: String,
        _redacted_args: String,
        _redacted_output: &'a str,
        _is_error: bool,
    ) -> BoxFuture<'a, Option<ContentHash>> {
        Box::pin(async { None })
    }
}

/// Shared configuration for [`McpBrokerService`].
#[derive(Debug, Clone)]
pub struct McpBrokerServiceConfig {
    /// Total time available for one tool invocation.
    pub broker_budget: std::time::Duration,
    /// Progressive vs direct tool advertisement.
    pub discovery_mode: ToolDiscoveryMode,
    /// Workspace MCP permission defaults.
    pub permissions: McpPermissions,
    /// Reject tools that are mutating or can affect external resources.
    pub read_only: bool,
    /// Bounded output payload limits.
    pub limits: PayloadLimits,
}

#[derive(Debug, Clone)]
pub(crate) struct BrokerSessionBinding {
    identity: McpSessionIdentity,
    revoked: CancellationToken,
    _redaction: Arc<EphemeralRedaction>,
}

/// Independent persistence roles available to the broker.
#[derive(Clone, Default)]
pub struct McpBrokerStores {
    /// Durable MCP policy lookup and grant updates.
    pub grants: Option<Arc<dyn McpGrantStore>>,
    /// Read-only context lookup for the built-in session tools.
    pub recall: Option<Arc<dyn SessionRecallStore>>,
}

impl McpBrokerStores {
    /// Use the same backing store for both roles.
    #[must_use]
    pub fn shared(store: Arc<dyn McpBrokerStore>) -> Self {
        Self {
            grants: Some(store.clone()),
            recall: Some(store),
        }
    }
}

/// `rmcp::ServerHandler` mediating all local MCP tool discovery and execution
/// through policy evaluation, persisted `mcp_tool_grants`, `Ask` approval
/// escalation, redaction, and central revocation.
#[derive(Clone)]
pub struct McpBrokerService {
    registry: ToolRegistry,
    config: McpBrokerServiceConfig,
    redactor: SharedRedactor,
    grant_store: Option<Arc<dyn McpGrantStore>>,
    recall_store: Option<Arc<dyn SessionRecallStore>>,
    workspace_root: Option<CanonicalWorkspaceRoot>,
    gate: Arc<dyn McpCallGate>,
    recorder: Arc<dyn ToolEventRecorder>,
    revoked: Arc<AtomicBool>,
    inflight_calls: Arc<tokio::sync::Semaphore>,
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
        stores: McpBrokerStores,
        workspace_root: Option<CanonicalWorkspaceRoot>,
        gate: Arc<dyn McpCallGate>,
        recorder: Arc<dyn ToolEventRecorder>,
    ) -> Self {
        Self {
            registry,
            config,
            redactor: redactor.into(),
            grant_store: stores.grants,
            recall_store: stores.recall,
            workspace_root,
            gate,
            recorder,
            revoked: Arc::new(AtomicBool::new(false)),
            inflight_calls: Arc::new(tokio::sync::Semaphore::new(
                http_auth::MAX_BROKER_INFLIGHT_REQUESTS,
            )),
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
