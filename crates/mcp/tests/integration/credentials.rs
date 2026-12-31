// SPDX-License-Identifier: AGPL-3.0-only

//! Local MCP manager modes (`none`, `local_individual`, `local_broker`) and credential isolation tests.

use std::collections::BTreeMap;
use std::sync::Arc;

use kat0_nexus_core::config::{McpAccessMode, McpServerConfig, McpServerRole, NexusConfig};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::mcp::{McpServerInjection, McpToolGrant};
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, PermissionDecision};
use kat0_nexus_core::redaction::SharedRedactor;
use kat0_nexus_core::session::SessionId;
use kat0_nexus_mcp::{
    BrokerCredentialResolver, DenyOnAskPermissionGate, LocalMcpManager, LocalMcpStartOptions,
    McpCallGate, NoopToolEventRecorder, ToolEventRecorder,
};
use kat0_nexus_store::AsyncSqliteStore;
use secrecy::ExposeSecret;
use serde_json::json;
use tempfile::TempDir;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn local_mcp_manager_supports_none_individual_and_broker_modes()
-> Result<(), Box<dyn std::error::Error>> {
    let resolver = BrokerCredentialResolver::default();
    let gate: Arc<dyn McpCallGate> = Arc::new(DenyOnAskPermissionGate);
    let recorder: Arc<dyn ToolEventRecorder> = Arc::new(NoopToolEventRecorder);

    // 1. Default config has zero MCP servers -> zero injections (MCPHub not required).
    let default_cfg = NexusConfig::default();
    let redactor = SharedRedactor::default();
    let (none_mgr, none_report) = LocalMcpManager::start(LocalMcpStartOptions {
        codex_config: None,
        claude_config: None,
        config: &default_cfg,
        store: None,
        redactor: &redactor,
        credential_resolver: &resolver,
        gate: Arc::clone(&gate),
        recorder: Arc::clone(&recorder),
        self_binary: None,
        config_path: None,
        db_path: None,
    })
    .await?;
    assert!(none_mgr.injections().is_empty());
    assert_eq!(none_report.enabled_servers, 0);
    none_mgr.shutdown().await;

    // 2. LocalIndividual mode with an unauthenticated individual STDIO MCP + loopback HTTP MCP.
    let mut indiv_cfg = NexusConfig::default();
    indiv_cfg.mcp.access_mode = McpAccessMode::LocalIndividual;
    indiv_cfg.mcp.auto_discover = false;
    indiv_cfg.mcp.servers.insert(
        "local_stdio".to_owned(),
        McpServerConfig {
            enabled: true,
            role: McpServerRole::Individual,
            transport: "stdio".to_owned(),
            url: None,
            command: "/bin/echo".to_owned().into(),
            args: vec!["--stdio".to_owned()],
            env: BTreeMap::new(),
            token_env: None,
            token_file: None,
            keyring_service: None,
            keyring_account: None,
            token_command: None,
        },
    );
    indiv_cfg.mcp.servers.insert(
        "local_http".to_owned(),
        McpServerConfig {
            enabled: true,
            role: McpServerRole::Individual,
            transport: "streamable-http".to_owned(),
            url: Some("http://127.0.0.1:40999/mcp".to_owned()),
            command: None,
            args: Vec::new(),
            env: BTreeMap::new(),
            token_env: None,
            token_file: None,
            keyring_service: None,
            keyring_account: None,
            token_command: None,
        },
    );
    let external = TempDir::new()?;
    let claude_config = external.path().join(".claude.json");
    let original = r#"{"projects":{"fixture":{"mcpServers":{"local_http":{"url":"http://127.0.0.1:40999/mcp"}}}}}"#;
    std::fs::write(&claude_config, original)?;
    let (indiv_mgr, indiv_report) = LocalMcpManager::start(LocalMcpStartOptions {
        codex_config: None,
        claude_config: Some(&claude_config),
        config: &indiv_cfg,
        store: None,
        redactor: &redactor,
        credential_resolver: &resolver,
        gate: Arc::clone(&gate),
        recorder: Arc::clone(&recorder),
        self_binary: None,
        config_path: None,
        db_path: None,
    })
    .await?;
    assert_eq!(indiv_report.enabled_servers, 2);
    assert_eq!(indiv_mgr.injections().len(), 2);
    assert!(matches!(
        &indiv_mgr.injections()[0],
        McpServerInjection::LoopbackHttp { name, .. } if name == "local_http"
    ));
    assert!(matches!(
        &indiv_mgr.injections()[1],
        McpServerInjection::Stdio { name, .. } if name == "local_stdio"
    ));
    assert!(
        indiv_report
            .duplicate_warnings
            .iter()
            .any(|warning| warning.config_path == claude_config
                && warning.runtime_or_editor == "claude")
    );
    assert_eq!(std::fs::read_to_string(claude_config)?, original);
    indiv_mgr.shutdown().await;

    // 3. Wiremock loopback simulating a local authenticated MCPHub broker:
    // upstream token is sent ONLY by kat0-nexus's client, never placed into injections.
    let mock_hub = MockServer::start().await;
    let hub_secret = "LOCAL_HUB_SECRET_TOKEN_XYZ";
    let dir = TempDir::new()?;
    let token_file = dir.path().join("hub.token");
    std::fs::write(&token_file, hub_secret)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600))?;
    }

    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(header("authorization", format!("Bearer {hub_secret}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 0,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "mock-local-hub", "version": "1.0.0" }
            }
        })))
        .mount(&mock_hub)
        .await;

    let mut broker_cfg = NexusConfig::default();
    broker_cfg.mcp.access_mode = McpAccessMode::LocalBroker;
    broker_cfg.mcp.auto_discover = false;
    broker_cfg.mcp.servers.insert(
        "mcphub".to_owned(),
        McpServerConfig {
            enabled: true,
            role: McpServerRole::Broker,
            transport: "streamable-http".to_owned(),
            url: Some(format!("{}/mcp", mock_hub.uri())),
            command: None,
            args: Vec::new(),
            env: BTreeMap::new(),
            token_env: None,
            token_file: Some(token_file.to_string_lossy().into_owned()),
            keyring_service: None,
            keyring_account: None,
            token_command: None,
        },
    );

    let store = AsyncSqliteStore::open_in_memory().await?;
    let (broker_mgr, broker_report) = LocalMcpManager::start(LocalMcpStartOptions {
        codex_config: None,
        claude_config: None,
        config: &broker_cfg,
        store: Some(Arc::new(store.clone())),
        redactor: &redactor,
        credential_resolver: &resolver,
        gate,
        recorder,
        self_binary: None,
        config_path: None,
        db_path: None,
    })
    .await?;
    assert_eq!(broker_report.enabled_servers, 1);
    assert_eq!(broker_mgr.injections().len(), 1);
    match &broker_mgr.injections()[0] {
        McpServerInjection::LoopbackHttp {
            name,
            url,
            ephemeral_session_token,
        } => {
            assert_eq!(name, "kat0-nexus");
            assert!(url.starts_with("http://127.0.0.1:"));
            assert!(ephemeral_session_token.is_none());
        }
        McpServerInjection::Stdio { .. } => {
            return Err("expected LoopbackHttp injection".into());
        }
    }
    assert_eq!(redactor.redact(hub_secret), "[REDACTED]");
    let workspace_a = CanonicalWorkspaceRoot::new("/workspace-a")?;
    let workspace_a_nested = CanonicalWorkspaceRoot::new("/workspace-a/nested")?;
    let workspace_b = CanonicalWorkspaceRoot::new("/workspace-b")?;
    let tool = "mcphub/read".to_owned();
    for workspace_root in [&workspace_a, &workspace_b] {
        store
            .set_mcp_tool_grant(McpToolGrant {
                workspace_root: workspace_root.clone(),
                tool_name: tool.clone(),
                decision: PermissionDecision::Allow,
                updated_at_ms: 1,
            })
            .await?;
    }
    let session_a = broker_mgr
        .injections_for_session(
            SessionId::new("a")?,
            workspace_a.clone(),
            &tokio_util::sync::CancellationToken::new(),
        )
        .await?;
    let session_a_nested = broker_mgr
        .injections_for_session(
            SessionId::new("a-nested")?,
            workspace_a_nested,
            &tokio_util::sync::CancellationToken::new(),
        )
        .await?;
    let session_b = broker_mgr
        .injections_for_session(
            SessionId::new("b")?,
            workspace_b.clone(),
            &tokio_util::sync::CancellationToken::new(),
        )
        .await?;

    broker_mgr.revoke_workspace(&workspace_a).await?;

    let session_c = broker_mgr
        .injections_for_session(
            SessionId::new("c")?,
            workspace_b.clone(),
            &tokio_util::sync::CancellationToken::new(),
        )
        .await?;
    let http = reqwest::Client::new();
    for (injections, expected) in [
        (session_a, reqwest::StatusCode::UNAUTHORIZED),
        (session_a_nested, reqwest::StatusCode::UNAUTHORIZED),
        (session_b, reqwest::StatusCode::OK),
        (session_c, reqwest::StatusCode::OK),
    ] {
        let [
            McpServerInjection::LoopbackHttp {
                url,
                ephemeral_session_token: Some(token),
                ..
            },
        ] = injections.as_slice()
        else {
            return Err("missing scoped HTTP injection".into());
        };
        let response = http
            .post(url)
            .bearer_auth(token.expose_secret())
            .header("accept", "application/json, text/event-stream")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": "test", "version": "1" }
                }
            }))
            .send()
            .await?;
        assert_eq!(response.status(), expected);
    }
    assert!(
        store
            .get_mcp_tool_grant(workspace_a, tool.clone())
            .await?
            .is_none()
    );
    assert!(
        store
            .get_mcp_tool_grant(workspace_b.clone(), tool)
            .await?
            .is_some()
    );

    let sdk_session = SessionId::new("sdk-session")?;
    broker_mgr
        .injections_for_session(
            sdk_session.clone(),
            workspace_b.clone(),
            &tokio_util::sync::CancellationToken::new(),
        )
        .await?;
    let sdk_identity = kat0_nexus_core::traits::McpSessionIdentity {
        session_id: sdk_session.clone(),
        workspace_root: workspace_b.clone(),
    };
    let list = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    let mut foreign_identity = sdk_identity.clone();
    foreign_identity.workspace_root = CanonicalWorkspaceRoot::new("/other-sdk-workspace")?;
    assert!(
        broker_mgr
            .sdk_message(foreign_identity, list.clone())
            .await
            .is_err()
    );
    assert!(
        broker_mgr
            .sdk_message(sdk_identity.clone(), list.clone())
            .await?["result"]["tools"]
            .is_array()
    );
    broker_mgr.revoke_session(&sdk_session).await;
    assert!(broker_mgr.sdk_message(sdk_identity, list).await.is_err());

    let baseline = redactor.ephemeral_token_count();
    for i in 0..50 {
        let session = SessionId::new(format!("cycle-{i}"))?;
        let injections = broker_mgr
            .injections_for_session(
                session.clone(),
                workspace_b.clone(),
                &tokio_util::sync::CancellationToken::new(),
            )
            .await?;
        assert!(injections[0].ephemeral_token().is_some());
        broker_mgr.revoke_session(&session).await;
    }
    assert_eq!(redactor.ephemeral_token_count(), baseline);

    for i in baseline..256 {
        broker_mgr
            .injections_for_session(
                SessionId::new(format!("capacity-{i}"))?,
                workspace_b.clone(),
                &tokio_util::sync::CancellationToken::new(),
            )
            .await?;
    }
    assert_eq!(redactor.ephemeral_token_count(), 256);
    assert!(matches!(
        broker_mgr
            .injections_for_session(
                SessionId::new("overflow")?,
                workspace_b,
                &tokio_util::sync::CancellationToken::new()
            )
            .await,
        Err(CoreError::BudgetExceeded {
            requested: 257,
            limit: 256
        })
    ));
    assert!(
        broker_mgr
            .injections()
            .iter()
            .all(|injection| injection.ephemeral_token().is_none())
    );

    broker_mgr.shutdown().await;
    assert_eq!(redactor.ephemeral_token_count(), 0);
    assert_eq!(redactor.redact(hub_secret), "[REDACTED]");
    Ok(())
}
