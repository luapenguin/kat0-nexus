// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use kat0_nexus_core::config::{McpPermissions, ToolDiscoveryMode};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::mcp::McpToolDescriptor;
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, Command, ExecutionPermit, FsWrite, GateRequest, McpCall,
    PermissionDecision, PermissionGate,
};
use kat0_nexus_core::redaction::SharedRedactor;
use kat0_nexus_core::runtime::BoxFuture;
use kat0_nexus_core::session::SessionId;
use kat0_nexus_core::traits::McpSessionIdentity;
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, ClientConfig, Implementation};
use secrecy::ExposeSecret;
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::{
    LocalHttpBroker, McpBrokerService, McpBrokerServiceConfig, McpBrokerStores, McpCallGate,
    NoopToolEventRecorder,
};
use crate::{
    BrokerBindTarget, DenyOnAskPermissionGate, McpToolInvocationResult, McpUpstreamClient,
    ToolRegistry,
};

/// Counts the decisions and admissions every transport requests from the gate.
#[derive(Default)]
struct CountingGate {
    decisions: AtomicUsize,
    admissions: AtomicUsize,
}

impl PermissionGate for CountingGate {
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
        self.admissions.fetch_add(1, Ordering::Relaxed);
        DenyOnAskPermissionGate.authorize_mcp_call(request)
    }

    fn authorize_decision<'a>(
        &'a self,
        request: GateRequest<'a>,
    ) -> BoxFuture<'a, Result<PermissionDecision, CoreError>> {
        self.decisions.fetch_add(1, Ordering::Relaxed);
        DenyOnAskPermissionGate.authorize_decision(request)
    }
}

impl McpCallGate for CountingGate {
    fn permission_gate(&self) -> &dyn PermissionGate {
        self
    }
}

#[derive(Default)]
struct Upstream(AtomicUsize);

impl McpUpstreamClient for Upstream {
    fn server_name(&self) -> &str {
        "upstream"
    }

    fn list_tools(&self) -> BoxFuture<'_, Result<Vec<McpToolDescriptor>, CoreError>> {
        Box::pin(async {
            Ok([("inspect", false), ("modify", true)]
                .into_iter()
                .map(|(name, sensitive)| McpToolDescriptor {
                    server_name: self.server_name().to_owned(),
                    name: name.to_owned(),
                    upstream_name: name.to_owned(),
                    description: None,
                    input_schema: json!({"type":"object"}),
                    sensitive,
                    external_resource: false,
                })
                .collect())
        })
    }

    fn call_tool(
        &self,
        _: &str,
        _: Option<Map<String, Value>>,
        _: Instant,
    ) -> BoxFuture<'_, Result<McpToolInvocationResult, CoreError>> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Box::pin(async {
            Ok(McpToolInvocationResult {
                text: "upstream-result".to_owned(),
                structured: None,
                is_error: false,
            })
        })
    }
}

#[tokio::test]
async fn http_sdk_and_stdio_dispatch_through_the_same_gate()
-> Result<(), Box<dyn std::error::Error>> {
    let upstream = Arc::new(Upstream::default());
    let registry = ToolRegistry::new(vec![upstream.clone()]);
    assert!(registry.refresh().await.is_empty());
    let gate = Arc::new(CountingGate::default());
    let service = McpBrokerService::new(
        registry,
        McpBrokerServiceConfig {
            broker_budget: Duration::from_secs(5),
            discovery_mode: ToolDiscoveryMode::Direct,
            permissions: McpPermissions {
                unknown_tool: PermissionDecision::Allow,
                ..McpPermissions::default()
            },
            read_only: false,
            limits: Default::default(),
        },
        SharedRedactor::default(),
        McpBrokerStores::default(),
        None,
        gate.clone(),
        Arc::new(NoopToolEventRecorder),
    );
    let mut http = LocalHttpBroker::start_scoped(
        BrokerBindTarget::ephemeral_loopback(),
        true,
        service.clone(),
    )
    .await?;
    let identity = McpSessionIdentity {
        session_id: SessionId::new("transport-contract")?,
        workspace_root: CanonicalWorkspaceRoot::new("/workspace")?,
    };
    let connection = CancellationToken::new();
    let session = connection.child_token();
    let token = http.issue_session_token(
        identity.session_id.clone(),
        identity.workspace_root.clone(),
        &session,
    )?;
    let binding = http.sdk_binding(&identity)?;
    let reinjected = http.issue_session_token(
        identity.session_id.clone(),
        identity.workspace_root.clone(),
        &session,
    )?;
    assert!(token.expose_secret() == reinjected.expose_secret());
    assert!(!binding.revoked.is_cancelled());
    let client = reqwest::Client::builder().no_proxy().build()?;

    let (server_io, client_io) = tokio::io::duplex(16 * 1024);
    let stdio_client = ClientConfig::new(
        Default::default(),
        Implementation::new("stdio-contract", "0.1.0"),
    );
    let (server, stdio) = tokio::join!(service.serve(server_io), stdio_client.serve(client_io));
    let server = server?;
    let stdio = stdio?;
    for (name, allowed) in [("inspect", true), ("modify", false)] {
        let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name}});
        let response = client
            .post(http.endpoint_url())
            .bearer_auth(token.expose_secret())
            .header("accept", "application/json, text/event-stream")
            .json(&request)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;
        assert_eq!(response.contains("upstream-result"), allowed, "{response}");
        assert_eq!(response.contains("user denied"), !allowed, "{response}");
        let sdk = http.service().sdk_message(&binding, request).await?;
        assert_eq!(
            sdk.to_string().contains("upstream-result"),
            allowed,
            "{sdk}"
        );
        assert_eq!(sdk["result"]["isError"] == true, !allowed, "{sdk}");
        let result = stdio
            .peer()
            .call_tool(CallToolRequestParams::new(name))
            .await?;
        assert_eq!(result.is_error == Some(true), !allowed, "{result:?}");
    }
    // Every transport asks the gate for both tools; only "inspect" is admitted.
    assert_eq!(gate.decisions.load(Ordering::Relaxed), 6);
    assert_eq!(gate.admissions.load(Ordering::Relaxed), 3);
    assert_eq!(upstream.0.load(Ordering::Relaxed), 3);
    let revoked_workspace = McpSessionIdentity {
        session_id: SessionId::new("hot-revoke")?,
        workspace_root: CanonicalWorkspaceRoot::new("/other-workspace")?,
    };
    let other_session = connection.child_token();
    http.issue_session_token(
        revoked_workspace.session_id.clone(),
        revoked_workspace.workspace_root.clone(),
        &other_session,
    )?;
    let other_binding = http.sdk_binding(&revoked_workspace)?;
    http.revoke_workspace_tokens(&revoked_workspace.workspace_root);
    assert!(other_binding.revoked.is_cancelled());
    assert!(!other_session.is_cancelled());
    assert!(!binding.revoked.is_cancelled());

    // EOF cancels the parent, with no explicit broker revocation.
    connection.cancel();
    assert!(binding.revoked.is_cancelled());
    let ping = json!({"jsonrpc":"2.0","id":2,"method":"ping"});
    let response = client
        .post(http.endpoint_url())
        .bearer_auth(token.expose_secret())
        .header("accept", "application/json, text/event-stream")
        .json(&ping)
        .send()
        .await?;
    assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert!(http.service().sdk_message(&binding, ping).await.is_err());
    assert!(
        http.issue_session_token(identity.session_id, identity.workspace_root, &session)
            .is_err()
    );

    stdio.cancel().await?;
    server.cancel().await?;
    http.shutdown().await;
    Ok(())
}
