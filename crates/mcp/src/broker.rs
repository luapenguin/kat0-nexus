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

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use kat0_nexus_core::config::{McpPermissions, PayloadLimits, ToolDiscoveryMode};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
use kat0_nexus_core::redaction::{EphemeralRedaction, SharedRedactor};
use kat0_nexus_core::runtime::BoxFuture;
use kat0_nexus_core::session::ContentHash;
use kat0_nexus_core::traits::{McpBrokerStore, McpSessionIdentity, McpTurnContext};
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
    is_live: Box<dyn Fn() -> bool + Send + Sync + 'a>,
    finish: Box<dyn FnOnce(bool) -> BoxFuture<'a, bool> + Send + 'a>,
}

impl<'a> McpApprovalCompletion<'a> {
    /// Creates a completion handle backed by a synchronous liveness check and
    /// a terminal card closure callback.
    #[must_use]
    pub fn new(
        is_live: impl Fn() -> bool + Send + Sync + 'a,
        finish: impl FnOnce(bool) -> BoxFuture<'a, bool> + Send + 'a,
    ) -> Self {
        Self {
            is_live: Box::new(is_live),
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

/// Callback boundary allowing [`McpBrokerService`] to escalate `Ask` decisions
/// to Zed via ACP `session/request_permission` without coupling `crates/mcp`
/// directly to `crates/acp`.
///
/// The broker always calls [`Self::prepare_approval`]. Stateless prompters that
/// do not retain a synthetic dialog card only need to implement
/// [`Self::request_approval`]; card-backed prompters override
/// [`Self::prepare_approval`] directly.
pub trait McpPermissionPrompter: Send + Sync {
    /// Suspends the MCP tool call and requests user approval for stateless
    /// prompters without a synthetic dialog card.
    fn request_approval(
        &self,
        _request: McpApprovalRequest,
    ) -> BoxFuture<'_, Result<McpApprovalOutcome, CoreError>> {
        Box::pin(async { Ok(McpApprovalOutcome::Deny) })
    }

    /// Requests approval and optionally retains the dialog until authorization finishes.
    fn prepare_approval(
        &self,
        request: McpApprovalRequest,
    ) -> BoxFuture<'_, Result<McpApproval<'_>, CoreError>> {
        Box::pin(async move {
            self.request_approval(request)
                .await
                .map(|outcome| (outcome, None))
        })
    }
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
/// into the Event Store.
pub trait ToolEventRecorder: Send + Sync {
    /// Resolves the active turn once, before policy and approval.
    fn resolve_turn(
        &self,
        _session: Option<&McpSessionIdentity>,
    ) -> BoxFuture<'_, Result<Option<McpTurnContext>, CoreError>> {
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
    session_grants: Arc<tokio::sync::Mutex<crate::session_grants::SessionGrants>>,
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
            session_grants: Arc::default(),
            inflight_calls: Arc::new(tokio::sync::Semaphore::new(
                http_auth::MAX_BROKER_INFLIGHT_REQUESTS,
            )),
        }
    }

    pub(crate) fn with_session_grants(
        mut self,
        grants: Arc<tokio::sync::Mutex<crate::session_grants::SessionGrants>>,
    ) -> Self {
        self.session_grants = grants;
        self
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
