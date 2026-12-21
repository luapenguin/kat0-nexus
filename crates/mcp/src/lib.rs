// SPDX-License-Identifier: AGPL-3.0-only

//! Centralized local MCP Manager (Layer 2).
//!
//! Supports zero, one, or many strictly local MCP servers — both individual
//! local servers (`stdio` or loopback `streamable-http`) and centralized local
//! MCP brokers/hubs (such as a local MCPHub instance) — without requiring
//! MCPHub and without ever connecting to remote/non-loopback MCP endpoints.
//!
//! Keeps upstream credentials strictly inside `kat0-nexus`, enforces loopback
//! bindings with constant-time per-session authentication, evaluates
//! centralized tool policies + SQLite `mcp_tool_grants`, escalates `Ask`
//! decisions to ACP `session/request_permission`, and detects duplicate global
//! configurations read-only without modifying user files.

#![forbid(unsafe_code)]

mod broker;
mod bypass;
mod client;
mod credentials;
mod manager;
mod output;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use kat0_nexus_core::config::McpPermissions;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::PermissionDecision;

pub use broker::{
    DenyOnAskPrompter, LocalHttpBroker, McpApprovalOutcome, McpApprovalRequest, McpBrokerService,
    McpBrokerServiceConfig, McpPermissionPrompter, NoopToolEventRecorder, ToolEventRecorder,
    serve_stdio_bridge,
};
pub use bypass::{
    DuplicateMcpWarning, detect_duplicate_mcp_configs, detect_workspace_mcp_duplicates,
};
pub use client::{McpToolInvocationResult, McpUpstreamClient, ToolRegistry};
pub use credentials::{BrokerCredentialResolver, EnvCredentialProvider};
pub use manager::{
    LocalMcpManager, LocalMcpStartOptions, LocalMcpStartupReport, build_local_upstream_client,
};
pub use output::{MAX_MCP_INLINE_BYTES, MAX_MCP_PREVIEW_BYTES};

/// Reserved intermediary tool names for progressive MCP tool discovery.
pub const PROGRESSIVE_SEARCH_TOOL: &str = "nexus_search_tools";
/// Reserved intermediary tool name to describe a single MCP tool schema.
pub const PROGRESSIVE_DESCRIBE_TOOL: &str = "nexus_describe_tool";
/// Reserved intermediary tool name to invoke an authorized MCP tool.
pub const PROGRESSIVE_CALL_TOOL: &str = "nexus_call_tool";
/// Built-in read-only local MCP tool to search the active session's FTS5 event history.
pub(crate) const SESSION_RECALL_TOOL: &str = "session_recall";
/// Built-in read-only local MCP tool to resolve a `payload_ref:<hash>` belonging to the active session.
pub(crate) const RESOLVE_PAYLOAD_REF_TOOL: &str = "resolve_payload_ref";

/// Validated local listener binding for the local MCP broker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokerBindTarget {
    /// Ephemeral or fixed loopback-only TCP address (`127.0.0.1` or `::1`).
    LoopbackHttp(SocketAddr),
    /// Per-session isolated STDIO bridge.
    StdioIsolated,
}

impl BrokerBindTarget {
    /// Creates an ephemeral `127.0.0.1:0` loopback binding safe for multi-window Zed.
    #[must_use]
    pub const fn ephemeral_loopback() -> Self {
        Self::LoopbackHttp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
    }

    /// Validates that a requested socket address is strictly loopback.
    pub fn loopback(addr: SocketAddr) -> Result<Self, CoreError> {
        if !addr.ip().is_loopback() {
            return Err(CoreError::PermissionDenied(format!(
                "MCP broker refuses non-loopback address {addr}"
            )));
        }
        Ok(Self::LoopbackHttp(addr))
    }
}

/// Policy evaluator for local MCP tool discovery and invocation.
#[derive(Debug, Clone)]
pub struct McpPolicyEvaluator {
    defaults: McpPermissions,
    explicit_grants: BTreeMap<String, PermissionDecision>,
}

impl McpPolicyEvaluator {
    /// Creates an evaluator from workspace MCP permission defaults.
    #[must_use]
    pub fn new(defaults: McpPermissions) -> Self {
        Self {
            defaults,
            explicit_grants: BTreeMap::new(),
        }
    }

    /// Records an explicit policy decision for a concrete tool name.
    pub fn set_tool_policy(&mut self, tool_name: impl Into<String>, decision: PermissionDecision) {
        self.explicit_grants.insert(tool_name.into(), decision);
    }

    /// Evaluates the effective permission for invoking `target_tool`.
    ///
    /// Progressive wrappers (`nexus_call_tool`) delegate directly to the
    /// underlying target tool and can never convert a denied or unknown tool
    /// into an allowed action.
    #[must_use]
    pub fn evaluate_call(
        &self,
        target_tool: &str,
        is_sensitive: bool,
        touches_external_resource: bool,
        runtime_decision: PermissionDecision,
    ) -> PermissionDecision {
        let base = self
            .explicit_grants
            .get(target_tool)
            .copied()
            .unwrap_or(self.defaults.unknown_tool);

        let mut effective = base.intersect(runtime_decision);
        if is_sensitive {
            effective = effective.intersect(self.defaults.sensitive_operation);
        }
        if touches_external_resource {
            effective = effective.intersect(self.defaults.external_resource);
        }
        effective
    }
}
