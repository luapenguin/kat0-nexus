// SPDX-License-Identifier: AGPL-3.0-only

//! E2. Broker calls are audited and admitted by the ACP permission authority.
//!
//! The SDK transport reuses the same `McpBrokerService` path; the mcp crate's
//! transport contract test proves HTTP, SDK and STDIO reach the same gate.

use super::*;
use kat0_nexus_core::config::{McpPermissions, ToolDiscoveryMode};
use kat0_nexus_core::mcp::{McpToolDescriptor, McpToolGrant};
use kat0_nexus_core::redaction::SharedRedactor;
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_mcp::{
    BrokerBindTarget, LocalHttpBroker, McpBrokerService, McpBrokerServiceConfig, McpBrokerStores,
    McpToolInvocationResult, McpUpstreamClient, ToolRegistry,
};
use secrecy::{ExposeSecret, SecretString};
use tokio::time::{Duration, Instant};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SERVER: &str = "contract";

#[derive(Default)]
struct Upstream {
    calls: AtomicU64,
}

impl McpUpstreamClient for Upstream {
    fn server_name(&self) -> &str {
        SERVER
    }

    fn list_tools(&self) -> BoxFuture<'_, Result<Vec<McpToolDescriptor>, CoreError>> {
        Box::pin(async {
            Ok([("inspect", false), ("modify", true), ("blocked", false)]
                .into_iter()
                .map(|(name, sensitive)| McpToolDescriptor {
                    server_name: SERVER.into(),
                    name: name.into(),
                    upstream_name: name.into(),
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
        _: Option<serde_json::Map<String, Value>>,
        _: Instant,
    ) -> BoxFuture<'_, Result<McpToolInvocationResult, CoreError>> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Box::pin(async {
            Ok(McpToolInvocationResult {
                text: "contract-result".into(),
                structured: None,
                is_error: false,
            })
        })
    }
}

async fn call(
    broker: &LocalHttpBroker,
    token: &SecretString,
    name: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let body = reqwest::Client::builder()
        .no_proxy()
        .build()?
        .post(broker.endpoint_url())
        .bearer_auth(token.expose_secret())
        .header("accept", "application/json, text/event-stream")
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name}}))
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    Ok(body)
}

/// Audit actions starting with `prefix` and recorded with `scope`.
async fn audit_rows(
    store: &AsyncSqliteStore,
    root: &CanonicalWorkspaceRoot,
    prefix: &str,
    scope: PermissionDecision,
) -> Result<Vec<String>, CoreError> {
    Ok(store
        .list_permission_audit(Some(root.clone()), 64)
        .await?
        .into_iter()
        .filter(|row| row.scope == scope.as_str() && row.action.starts_with(prefix))
        .map(|row| row.action)
        .collect())
}

#[tokio::test]
async fn broker_calls_are_audited_and_admitted_by_the_authority() -> TestResult {
    let db = tempfile::tempdir()?;
    let path = db.path().join("contract.db");
    let store = AsyncSqliteStore::open(&path).await?;
    let GateHarness {
        server,
        gate,
        session_id,
        root,
        ..
    } = setup_gate_with_store(None, store.clone()).await?;
    store
        .set_mcp_tool_grant(McpToolGrant {
            workspace_root: root.clone(),
            tool_name: format!("{SERVER}/blocked"),
            decision: PermissionDecision::Deny,
            updated_at_ms: now_epoch_ms(),
        })
        .await?;

    let upstream = Arc::new(Upstream::default());
    let registry = ToolRegistry::new(vec![upstream.clone()]);
    assert!(registry.refresh().await.is_empty());
    let authority = server
        .state()
        .permission_manager()
        .ok_or("missing permission manager")?
        .authority();
    let service = McpBrokerService::new(
        registry,
        McpBrokerServiceConfig {
            broker_budget: Duration::from_secs(10),
            discovery_mode: ToolDiscoveryMode::Direct,
            permissions: McpPermissions {
                unknown_tool: PermissionDecision::Allow,
                sensitive_operation: PermissionDecision::Allow,
                ..McpPermissions::default()
            },
            read_only: false,
            limits: Default::default(),
        },
        SharedRedactor::default(),
        McpBrokerStores::shared(Arc::new(store.clone())),
        None,
        Arc::new(gate),
        authority,
    );
    let mut broker =
        LocalHttpBroker::start_scoped(BrokerBindTarget::ephemeral_loopback(), true, service)
            .await?;
    let token = broker.issue_session_token(
        session_id,
        root.clone(),
        &tokio_util::sync::CancellationToken::new(),
    )?;
    let allowed = |tool: &str| format!("permission_evaluated:codex:mcp:{SERVER}/{tool}:ticket=");

    let result = async {
        // Every admitted call carries its own audited ticket.
        for _ in 0..2 {
            let body = call(&broker, &token, "inspect").await?;
            assert!(body.contains("contract-result"), "{body}");
        }
        let inspected = audit_rows(
            &store,
            &root,
            &allowed("inspect"),
            PermissionDecision::Allow,
        )
        .await?;
        assert_eq!(inspected.len(), 2, "{inspected:?}");
        assert_ne!(inspected[0], inspected[1]);

        // A policy denial never reaches the authority nor the upstream.
        let body = call(&broker, &token, "blocked").await?;
        assert!(body.contains("policy denied"), "{body}");
        assert!(
            audit_rows(
                &store,
                &root,
                &allowed("blocked"),
                PermissionDecision::Allow
            )
            .await?
            .is_empty()
        );
        assert_eq!(upstream.calls.load(Ordering::Relaxed), 2);

        // A failed admission rolls back the revocation check too: every call is denied.
        rusqlite::Connection::open(&path)?.execute_batch(
            "CREATE TRIGGER fail_audit BEFORE INSERT ON permission_audit
             WHEN NEW.action LIKE 'permission_evaluated:%'
             BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;",
        )?;
        for tool in ["inspect", "modify"] {
            let body = call(&broker, &token, tool).await?;
            assert!(body.contains("audit record could not be stored"), "{body}");
            assert!(!body.contains("audit unavailable"), "{body}");
            let rejected = audit_rows(
                &store,
                &root,
                &format!("codex:mcp:{SERVER}/{tool}:audit_unavailable:ticket="),
                PermissionDecision::Deny,
            )
            .await?;
            assert_eq!(rejected.len(), 1, "{rejected:?}");
        }
        assert_eq!(upstream.calls.load(Ordering::Relaxed), 2);
        Ok::<_, Box<dyn std::error::Error>>(())
    }
    .await;
    broker.shutdown().await;
    result
}
