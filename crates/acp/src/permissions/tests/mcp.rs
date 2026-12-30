// SPDX-License-Identifier: AGPL-3.0-only

//! Native MCP grants stay local to a trusted session, root and runtime.

use super::*;
use PermissionDecision::{Allow, Ask, Deny};
use kat0_nexus_core::permissions::{GateRequest, PermissionGate};
use kat0_nexus_core::runtime::BoxFuture;
use session_grants::{GrantKey, SessionGrants};
use tokio::time::timeout;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Approval<'a> = BoxFuture<'a, Result<PermissionDecision, CoreError>>;

fn tool(server: &str) -> OperationKind {
    OperationKind::McpTool {
        server_name: server.into(),
        tool_name: "query".into(),
        sensitive: true,
        external_resource: true,
    }
}

fn key(runtime: &RuntimeId, server: &str) -> GrantKey {
    GrantKey::McpTool {
        runtime_id: runtime.clone(),
        server_name: server.into(),
        tool_name: "query".into(),
    }
}

async fn prompt(
    rx: &mut mpsc::Receiver<Value>,
    approval: &mut Approval<'_>,
) -> Result<Value, Box<dyn std::error::Error>> {
    let frame = tokio::select! {
        frame = timeout(Duration::from_secs(2), rx.recv()) => frame?.ok_or("channel closed")?,
        result = approval => return Err(format!("expected a prompt, got {result:?}").into()),
    };
    assert_eq!(frame["method"], "session/request_permission");
    Ok(frame)
}

fn answer(manager: &WorkspacePermissionManager, request: &Value, choice: &str) {
    manager.rpc.resolve_response(
        request["id"].clone(),
        Some(json!({"outcome":{"outcome":"selected","optionId":choice}})),
        None,
    );
}

#[tokio::test]
async fn wal_remains_writable_and_session_grants_are_qualified_and_ephemeral() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(dir.path().canonicalize()?.to_string_lossy())?;
    let other = tempfile::tempdir()?;
    let second = CanonicalWorkspaceRoot::new(other.path().canonicalize()?.to_string_lossy())?;
    let path = dir.path().join("state.db");
    let store = AsyncSqliteStore::open(&path).await?;
    let b = AsyncSqliteStore::open(&path).await?;
    let health = b.health_check().await?;
    assert_eq!(health.schema_version, 13);
    assert_eq!(health.journal_mode, "wal");
    let session = SessionId::new("root")?;
    let fork = SessionId::new("fork")?;
    let runtime = RuntimeId::new("antigravity")?;
    store
        .ensure_session(session.clone(), Some(root.clone()), 1)
        .await?;
    let (manager, mut rx) = test_manager(
        store,
        SharedRedactor::default(),
        Default::default(),
        Default::default(),
    );
    manager
        .register_session_roots(
            session.clone(),
            WorkspaceRootSet::new(root.clone(), vec![second.clone()])?,
        )
        .await;
    for (sid, workspace) in [(&session, &root), (&session, &second), (&fork, &root)] {
        manager
            .record_session_trust_for_test(sid.clone(), workspace.clone(), TrustScope::Session)
            .await;
    }
    let authorize = |sid: &SessionId,
                     workspace: &CanonicalWorkspaceRoot,
                     agent: &RuntimeId,
                     server|
     -> Approval<'_> {
        let manager = &manager;
        let sid = sid.clone();
        let operation = tool(server);
        let workspace = workspace.clone();
        let agent = agent.clone();
        Box::pin(async move {
            manager
                .authorize_decision(GateRequest {
                    session_id: &sid,
                    workspace_root: &workspace,
                    runtime_id: &agent,
                    operation: &operation,
                    runtime_decision: Allow,
                    tool_call_id: None,
                })
                .await
        })
    };
    let mut first = authorize(&session, &root, &runtime, "srvA");
    let request = prompt(&mut rx, &mut first).await?;
    assert_eq!(
        request["params"]["options"][2]["name"],
        "Allow MCP tool 'query' (srvA) for this session"
    );
    assert_eq!(
        request["params"]["options"][3]["name"],
        "Deny for this session"
    );
    timeout(Duration::from_secs(2), async {
        b.record_permission_audit(PermissionAuditRecord {
            audit_id: None,
            workspace_root: root.clone(),
            action: "escalation:antigravity:mcp:query".into(),
            scope: "deny".into(),
            recorded_at_ms: 1,
        })
        .await?;
        assert_eq!(
            b.list_permission_audit(Some(root.clone()), 10).await?.len(),
            1
        );
        Ok::<_, CoreError>(())
    })
    .await??;
    answer(&manager, &request, "allow_session");
    assert_eq!(first.await?, Allow);
    let audit = b.list_permission_audit(Some(root.clone()), 10).await?;
    assert_eq!(audit.len(), 3);
    let tickets: Vec<_> = audit
        .iter()
        .filter_map(|row| {
            row.action
                .split_once(":mcp:srvA/query:ticket=")
                .map(|(_, id)| id)
        })
        .collect();
    assert_eq!(tickets.len(), 2);
    assert_eq!(tickets[0], tickets[1]);
    assert!(
        audit
            .iter()
            .any(|row| row.action == "escalation:antigravity:mcp:query")
    );
    assert!(b.list_mcp_tool_grants(root.clone()).await?.is_empty());
    b.fork_session(session.clone(), fork.clone(), None, Some(root.clone()), 2)
        .await?;
    for sid in [&session, &fork] {
        manager
            .authority
            .set_session_mode(sid.clone(), SessionPermissionMode::DontAsk);
    }
    for (sid, workspace, agent, server, expected) in [
        (&session, &root, &runtime, "srvA", Allow),
        (&session, &root, &runtime, "srvB", Deny),
        (&session, &second, &runtime, "srvA", Deny),
        (&fork, &root, &runtime, "srvA", Deny),
        (&session, &root, &RuntimeId::new("claude")?, "srvA", Deny),
    ] {
        assert_eq!(
            timeout(
                Duration::from_secs(2),
                authorize(sid, workspace, agent, server)
            )
            .await??,
            expected
        );
    }
    manager.clear_session_trust(&session).await;
    assert_eq!(
        manager
            .authority
            .lookup_grant(&session, &root, &key(&runtime, "srvA")),
        None
    );
    Ok(())
}

#[tokio::test]
async fn either_audit_failure_blocks_sensitive_calls_and_discards_session_choices() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(dir.path().canonicalize()?.to_string_lossy())?;
    let session = SessionId::new("audit")?;
    let runtime = RuntimeId::new("claude")?;
    let path = dir.path().join("audit.db");
    let storage = AsyncSqliteStore::open(&path).await?;
    let connection = rusqlite::Connection::open(path)?;
    let redactor = SharedRedactor::default();
    redactor.register("secret-server".into());
    let (manager, mut rx) = test_manager(
        storage.clone(),
        redactor,
        Default::default(),
        Default::default(),
    );
    manager
        .record_session_trust_for_test(session.clone(), root.clone(), TrustScope::Persistent)
        .await;
    for pattern in ["escalation%", "claude:mcp_tool_call%"] {
        connection.execute_batch(&format!("DROP TRIGGER IF EXISTS fail_audit;
            CREATE TRIGGER fail_audit BEFORE INSERT ON permission_audit WHEN NEW.action LIKE '{pattern}'
            BEGIN SELECT RAISE(ABORT, 'secret-server'); END;"))?;
        for (choice, sensitive, external_resource) in [
            ("allow_once", true, false),
            ("allow_once", false, true),
            ("allow_session", true, true),
            ("deny_session", true, true),
        ] {
            let op = OperationKind::McpTool {
                server_name: "secret-server".into(),
                tool_name: "query".into(),
                sensitive,
                external_resource,
            };
            let mut approval = manager.authorize_decision(GateRequest {
                session_id: &session,
                workspace_root: &root,
                runtime_id: &runtime,
                operation: &op,
                runtime_decision: Allow,
                tool_call_id: None,
            });
            let request = prompt(&mut rx, &mut approval).await?;
            assert!(!request.to_string().contains("secret-server"));
            answer(&manager, &request, choice);
            assert_eq!(approval.await?, Deny);
            let mut notices = String::new();
            while let Ok(frame) = rx.try_recv() {
                notices.push_str(&frame.to_string());
            }
            assert!(notices.contains("audit_unavailable"), "{notices}");
            assert!(!notices.contains("secret-server"));
            assert_eq!(
                manager
                    .authority
                    .lookup_grant(&session, &root, &key(&runtime, "secret-server")),
                None
            );
        }
    }
    for row in storage.list_permission_audit(Some(root), 50).await? {
        assert!(!row.action.contains("secret-server"));
    }
    Ok(())
}

#[tokio::test]
async fn mcp_session_options_respect_policy_and_reject_fabricated_choices() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(dir.path().canonicalize()?.to_string_lossy())?;
    let session = SessionId::new("policy")?;
    let runtime = RuntimeId::new("claude")?;
    for (profile, server, runtime_choice, child) in [
        ("default", "bad:name", Allow, false),
        ("default", "srv", Ask, false),
        ("default", "confirm", Allow, false),
        ("default", "srv", Allow, true),
        ("read-only", "srv", Allow, false),
    ] {
        let mut cfg = PermissionsConfig::default();
        if profile == "read-only" {
            cfg.profile = profile.into();
        }
        cfg.rules.confirm.push(PermissionRule::McpTool {
            id: Some("confirm".into()),
            server: "confirm".into(),
            tool: "query".into(),
        });
        let (manager, mut rx) = test_manager(
            AsyncSqliteStore::open_in_memory().await?,
            Default::default(),
            Default::default(),
            cfg,
        );
        manager
            .record_session_trust_for_test(session.clone(), root.clone(), TrustScope::Session)
            .await;
        if child {
            let parent = SessionId::new("parent")?;
            manager
                .register_session_roots(parent.clone(), WorkspaceRootSet::single(root.clone()))
                .await;
            manager
                .record_session_trust_for_test(parent.clone(), root.clone(), TrustScope::Session)
                .await;
            manager
                .register_subagent_parent(session.clone(), parent)
                .await;
        }
        let operation = tool(server);
        let mut approval = manager.authorize_decision(GateRequest {
            session_id: &session,
            workspace_root: &root,
            runtime_id: &runtime,
            operation: &operation,
            runtime_decision: runtime_choice,
            tool_call_id: None,
        });
        if profile == "read-only" {
            assert_eq!(timeout(Duration::from_secs(2), approval).await??, Deny);
            continue;
        }
        let request = prompt(&mut rx, &mut approval).await?;
        assert_eq!(
            request["params"]["options"].as_array().map(Vec::len),
            Some(2)
        );
        answer(&manager, &request, "allow_session");
        assert_eq!(approval.await?, Deny);
        assert_eq!(
            manager
                .authority
                .lookup_grant(&session, &root, &key(&runtime, server)),
            None
        );
    }
    Ok(())
}

#[tokio::test]
async fn concurrent_denial_and_revocation_win_over_stale_allows() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(dir.path().canonicalize()?.to_string_lossy())?;
    let session = SessionId::new("origin")?;
    let child = SessionId::new("child")?;
    let runtime = RuntimeId::new("antigravity")?;
    let (manager, mut rx) = test_manager(
        AsyncSqliteStore::open_in_memory().await?,
        Default::default(),
        Default::default(),
        Default::default(),
    );
    manager
        .register_session_roots(session.clone(), WorkspaceRootSet::single(root.clone()))
        .await;
    manager
        .record_session_trust_for_test(session.clone(), root.clone(), TrustScope::Session)
        .await;
    manager
        .register_subagent_parent(child.clone(), session.clone())
        .await;
    let authorize = |sid: &SessionId, server| -> Approval<'_> {
        let manager = &manager;
        let sid = sid.clone();
        let operation = tool(server);
        let root = &root;
        let runtime = &runtime;
        Box::pin(async move {
            manager
                .authorize_decision(GateRequest {
                    session_id: &sid,
                    workspace_root: root,
                    runtime_id: runtime,
                    operation: &operation,
                    runtime_decision: Allow,
                    tool_call_id: None,
                })
                .await
        })
    };
    let mut first = authorize(&session, "srv");
    let stale = prompt(&mut rx, &mut first).await?;
    let mut second = authorize(&session, "srv");
    let reject = prompt(&mut rx, &mut second).await?;
    answer(&manager, &reject, "deny_session");
    assert_eq!(second.await?, Deny);
    answer(&manager, &stale, "allow_session");
    assert_eq!(first.await?, Deny);
    for sid in [&session, &child] {
        assert_eq!(
            timeout(Duration::from_secs(2), authorize(sid, "srv")).await??,
            Deny
        );
    }
    while rx.try_recv().is_ok() {}
    let mut pending = authorize(&session, "other");
    let request = prompt(&mut rx, &mut pending).await?;
    manager.revoke_workspace_hot(&root).await?;
    answer(&manager, &request, "allow_session");
    assert_eq!(pending.await?, Deny);
    for server in ["srv", "other"] {
        assert_eq!(
            manager
                .authority
                .lookup_grant(&session, &root, &key(&runtime, server)),
            None
        );
    }
    Ok(())
}

#[test]
fn mcp_grants_share_the_session_fifo() -> TestResult {
    let root = CanonicalWorkspaceRoot::new("/workspace")?;
    let session = SessionId::new("fifo")?;
    let runtime = RuntimeId::new("claude")?;
    let mut grants = SessionGrants::default();
    for i in 0..129 {
        grants.insert(
            session.clone(),
            root.clone(),
            key(&runtime, &i.to_string()),
            Allow,
        );
    }
    assert_eq!(grants.lookup(&session, &root, &key(&runtime, "0")), None);
    for i in 1..129 {
        assert_eq!(
            grants.lookup(&session, &root, &key(&runtime, &i.to_string())),
            Some(Allow)
        );
    }
    Ok(())
}

#[test]
fn only_revocations_of_the_same_session_or_root_invalidate_pending_answers() -> TestResult {
    let root = CanonicalWorkspaceRoot::new("/workspace")?;
    let other_root = CanonicalWorkspaceRoot::new("/other")?;
    let session = SessionId::new("pending")?;
    let other = SessionId::new("other")?;
    let runtime = RuntimeId::new("antigravity")?;
    let key = key(&runtime, "srv");
    let mut grants = SessionGrants::default();
    let snapshot = grants.generation();
    grants.revoke_session(&other);
    grants.revoke_workspace(&other_root);
    assert!(grants.is_current(&session, &root, Some(&key), snapshot));

    for revoke in [
        |grants: &mut SessionGrants, session: &SessionId, _: &CanonicalWorkspaceRoot| {
            grants.revoke_session(session);
        },
        |grants: &mut SessionGrants, _: &SessionId, root: &CanonicalWorkspaceRoot| {
            grants.revoke_workspace(root);
        },
    ] {
        let snapshot = grants.generation();
        revoke(&mut grants, &session, &root);
        grants.revoke_session(&other);
        assert!(!grants.is_current(&session, &root, Some(&key), snapshot));
    }

    // A snapshot older than the bounded history fails closed.
    let snapshot = grants.generation();
    for _ in 0..=64 {
        grants.revoke_session(&other);
    }
    assert!(!grants.is_current(&session, &root, Some(&key), snapshot));
    Ok(())
}
