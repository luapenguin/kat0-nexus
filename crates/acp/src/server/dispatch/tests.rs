// SPDX-License-Identifier: AGPL-3.0-only

use kat0_nexus_core::config::NexusConfig;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, TrustScope};
use kat0_nexus_core::permissions::{GateRequest, PermissionGate};
use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
use kat0_nexus_core::runtime::NativeSessionHandle;
use kat0_nexus_core::session::{RuntimeId, TurnId};
use kat0_nexus_runtimes::AgentRegistry;
use kat0_nexus_store::AsyncSqliteStore;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader, Lines};

use super::*;
use crate::config_options::SessionSelection;
use crate::server::{ActiveTurn, LogicalSessionState, TurnLifecycle};
type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

async fn make_server() -> TestResult<Arc<AcpServer>> {
    let mut config = NexusConfig::default();
    config.mcp.enabled = false;
    config.session.max_queued_prompts = 1;
    Ok(Arc::new(AcpServer::new(
        config,
        AsyncSqliteStore::open_in_memory().await?,
        AgentRegistry::with_adapters(Vec::new(), 0, None),
        SecretRedactor::default(),
        WireTracer::new(false, 512, SecretRedactor::default())?,
    )))
}

async fn send(tx: &mut (impl AsyncWrite + Unpin), frame: Value) -> TestResult<()> {
    tx.write_all(format!("{frame}\n").as_bytes()).await?;
    Ok(())
}

async fn receive(lines: &mut Lines<impl AsyncBufRead + Unpin>) -> TestResult<Value> {
    let line = tokio::time::timeout(Duration::from_secs(2), lines.next_line())
        .await??
        .ok_or("missing ACP frame")?;
    Ok(serde_json::from_str(&line)?)
}

fn new_session(id: usize, cwd: &std::path::Path) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "session/new",
        "params": {"cwd": cwd, "mcpServers": []}})
}

#[tokio::test]
async fn cancel_is_processed_while_catalog_request_is_blocked() -> TestResult<()> {
    let server = make_server().await?;
    let temp = tempfile::tempdir()?;
    let cwd = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let session_id = SessionId::new("dispatch-test")?;
    let mut session = LogicalSessionState::new(
        cwd,
        SessionSelection::initial(&Default::default(), "test", false),
        false,
        &server.state.cancellation,
    );
    session.lifecycle = TurnLifecycle::Running {
        turn_id: TurnId::new("active")?,
    };
    server
        .state
        .register_test_session(session_id.clone(), session)
        .await
        .map_err(|err| err.message)?;

    let catalog = server.state.catalog.update.acquire().await?;
    let (client, connection) = tokio::io::duplex(32 * 1024);
    let (server_rx, server_tx) = tokio::io::split(connection);
    let serve = Arc::clone(&server);
    let serving =
        tokio::spawn(async move { serve.serve_io(BufReader::new(server_rx), server_tx).await });
    let (rx, mut tx) = tokio::io::split(client);
    let mut lines = BufReader::new(rx).lines();
    send(&mut tx, new_session(1, temp.path())).await?;
    send(&mut tx, json!({"jsonrpc": "2.0", "id": 2, "method": "session/prompt",
        "params": {"sessionId": session_id.as_str(), "prompt": [{"type": "text", "text": "queued"}]}})).await?;

    for id in 3..=REQUEST_QUEUE_CAPACITY + 3 {
        send(
            &mut tx,
            json!({"jsonrpc": "2.0", "id": id, "method": "session/list"}),
        )
        .await?;
    }
    // The overload reply confirms the reader ran ahead while the executor stayed blocked.
    let overloaded = receive(&mut lines).await?;
    assert_eq!(overloaded["error"]["code"], ERR_SERVER_BUSY);

    send(
        &mut tx,
        json!({"jsonrpc": "2.0", "method": "session/cancel",
        "params": {"sessionId": session_id.as_str()}}),
    )
    .await?;
    tokio::time::timeout(Duration::from_millis(99), async {
        loop {
            if server
                .state
                .session_registry
                .with_session(&session_id, |session| session.lifecycle.is_cancelling())
                .unwrap_or(false)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await?;

    drop(catalog);
    loop {
        let response = receive(&mut lines).await?;
        if response["id"] == 2 {
            assert_eq!(response["result"]["stopReason"], "cancelled");
            break;
        }
    }
    assert_eq!(server.state.store.count_events(session_id).await?, 0);
    tx.shutdown().await?;
    tokio::time::timeout(Duration::from_secs(3), serving).await???;
    Ok(())
}

#[tokio::test]
async fn workspace_revocation_cancels_existing_prompts_but_keeps_session_open() -> TestResult<()> {
    let server = make_server().await?;
    let temp = tempfile::tempdir()?;
    let cwd = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let session_id = SessionId::new("revoked-while-queued")?;
    let mut session = LogicalSessionState::new(
        cwd.clone(),
        SessionSelection::initial(&Default::default(), "test", false),
        false,
        &server.state.cancellation,
    );
    let runtime_id = RuntimeId::new("codex")?;
    session.native_sessions.insert(
        runtime_id.clone(),
        NativeSessionHandle {
            runtime_id,
            native_session_id: "old-sandbox".to_owned(),
        },
    );
    server
        .state
        .register_test_session(session_id.clone(), session)
        .await
        .map_err(|err| err.message)?;
    server
        .state
        .store
        .set_workspace_trust(cwd.clone(), TrustScope::Persistent, 1)
        .await?;

    let catalog = server.state.catalog.update.acquire().await?;
    let (client, connection) = tokio::io::duplex(8192);
    let (server_rx, server_tx) = tokio::io::split(connection);
    let serve = Arc::clone(&server);
    let serving =
        tokio::spawn(async move { serve.serve_io(BufReader::new(server_rx), server_tx).await });
    let (rx, mut tx) = tokio::io::split(client);
    let mut lines = BufReader::new(rx).lines();
    send(&mut tx, new_session(1, temp.path())).await?;
    send(&mut tx, json!({"jsonrpc": "2.0", "id": 2, "method": "session/prompt",
        "params": {"sessionId": session_id.as_str(), "prompt": [{"type": "text", "text": "/nexus-unknown"}]}})).await?;
    send(
        &mut tx,
        json!({"jsonrpc": "2.0", "method": "_nexus/workspace/revoke",
        "params": {"workspaceRoot": cwd.as_str()}}),
    )
    .await?;

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if server
                .state
                .session_registry
                .with_session(&session_id, |session| session.native_sessions.is_empty())
                .unwrap_or(false)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert!(
        server
            .state
            .store
            .get_workspace_trust(cwd.clone())
            .await?
            .is_none()
    );
    drop(catalog);
    loop {
        let prompt = receive(&mut lines).await?;
        if prompt["id"] == 2 {
            assert_eq!(prompt["result"]["stopReason"], "cancelled");
            break;
        }
    }
    send(&mut tx, json!({"jsonrpc": "2.0", "id": 3, "method": "session/prompt",
        "params": {"sessionId": session_id.as_str(), "prompt": [{"type": "text", "text": "/nexus-unknown"}]}})).await?;
    loop {
        let prompt = receive(&mut lines).await?;
        if prompt["id"] == 3 {
            assert_eq!(prompt["result"]["stopReason"], "end_turn");
            break;
        }
    }
    tx.shutdown().await?;
    tokio::time::timeout(Duration::from_secs(3), serving).await???;
    Ok(())
}

#[tokio::test]
async fn eof_bounds_dispatch_and_writer_drain() -> TestResult<()> {
    let server = make_server().await?;
    let temp = tempfile::tempdir()?;
    let catalog = server.state.catalog.update.acquire().await?;
    let (mut client, reader) = tokio::io::duplex(8192);
    let (writer, _unread) = tokio::io::duplex(1);
    let serve = Arc::clone(&server);
    let serving = tokio::spawn(async move { serve.serve_io(BufReader::new(reader), writer).await });
    send(
        &mut client,
        json!({"jsonrpc": "2.0", "id": 1, "method": "unknown"}),
    )
    .await?;
    send(&mut client, new_session(2, temp.path())).await?;
    client.shutdown().await?;
    tokio::time::timeout(Duration::from_secs(3), serving).await???;
    drop(catalog);
    assert!(server.state.session_registry.ids().is_empty());
    Ok(())
}

#[tokio::test]
async fn client_replies_bypass_blocked_dispatch_and_eof_releases_waiters() -> TestResult<()> {
    let server = make_server().await?;
    let temp = tempfile::tempdir()?;
    let _catalog = server.state.catalog.update.acquire().await?;
    let (mut client, reader) = tokio::io::duplex(8192);
    let (out_tx, mut out_rx) = mpsc::channel(8);
    let rpc = Arc::new(OutboundClientRpc::new(out_tx.clone()));
    let dispatch_rpc = Arc::clone(&rpc);
    let dispatcher = Arc::clone(&server);
    let dispatch = tokio::spawn(async move {
        dispatcher
            .dispatch_connection(BufReader::new(reader), &out_tx, &dispatch_rpc)
            .await;
    });

    send(&mut client, new_session(1, temp.path())).await?;
    let request = rpc.send_request(
        "session/request_permission",
        Value::Null,
        Duration::from_secs(30),
    );
    let client_reply = async {
        let frame = out_rx.recv().await.ok_or("missing permission request")?;
        send(
            &mut client,
            json!({"jsonrpc": "2.0", "id": frame["id"], "result": {"accepted": true}}),
        )
        .await
    };
    let (reply, sent) = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(request, client_reply)
    })
    .await?;
    sent?;
    assert_eq!(reply?, json!({"accepted": true}));

    let request = rpc.send_request(
        "session/request_permission",
        Value::Null,
        Duration::from_secs(30),
    );
    let eof = async {
        out_rx
            .recv()
            .await
            .ok_or("missing pending permission request")?;
        client.shutdown().await?;
        Ok::<(), Box<dyn std::error::Error>>(())
    };
    let (reply, eof) =
        tokio::time::timeout(Duration::from_secs(1), async { tokio::join!(request, eof) }).await?;
    eof?;
    assert!(reply.is_err());
    assert_eq!(rpc.pending_len(), 0);
    tokio::time::timeout(Duration::from_secs(2), dispatch).await??;
    Ok(())
}

#[tokio::test]
async fn server_cancel_session_wakes_parent_and_subagent_permissions_with_cleanup() -> TestResult<()>
{
    use kat0_nexus_core::permissions::{OperationKind, PermissionDecision, WorkspaceRootSet};

    let server = make_server().await?;
    let temp = tempfile::tempdir()?;
    let cwd = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let parent_id = SessionId::new("cancel-parent")?;
    let child_id = SessionId::new("cancel-child")?;
    let runtime_id = RuntimeId::new("codex")?;

    let (mut client, reader) = tokio::io::duplex(8192);
    let (out_tx, mut out_rx) = mpsc::channel(32);
    let rpc = Arc::new(OutboundClientRpc::new(out_tx.clone()));
    let services = server
        .start_connection_services(&out_tx, Arc::clone(&rpc))
        .await;
    server.state.set_services(Arc::clone(&services));

    for sid in [&parent_id, &child_id] {
        let mut logical = LogicalSessionState::new(
            cwd.clone(),
            SessionSelection::initial(&Default::default(), "codex", false),
            false,
            &server.state.cancellation,
        );
        logical.lifecycle = TurnLifecycle::Running {
            turn_id: TurnId::new(format!("turn-{}", sid.as_str()))?,
        };
        server
            .state
            .register_test_session(sid.clone(), logical)
            .await
            .map_err(|err| err.message)?;
        services
            .permission_manager
            .register_session_roots(sid.clone(), WorkspaceRootSet::single(cwd.clone()))
            .await;
        services
            .permission_manager
            .record_session_trust_for_test(sid.clone(), cwd.clone(), TrustScope::Session)
            .await;
    }
    server
        .state
        .subagents
        .try_acquire_slot(child_id.clone(), parent_id.clone())
        .map_err(|err| err.message)?;
    services
        .permission_manager
        .register_subagent_parent(child_id.clone(), parent_id.clone())
        .await;

    let dispatch_rpc = Arc::clone(&rpc);
    let dispatcher = Arc::clone(&server);
    let dispatch_tx = out_tx.clone();
    let dispatch = tokio::spawn(async move {
        dispatcher
            .dispatch_connection(BufReader::new(reader), &dispatch_tx, &dispatch_rpc)
            .await;
    });

    let operation = OperationKind::TerminalCommand {
        command: "git".to_owned(),
        args: vec!["push".to_owned()],
    };
    let parent_auth = services.permission_manager.authorize_decision(GateRequest {
        session_id: &parent_id,
        workspace_root: &cwd,
        runtime_id: &runtime_id,
        operation: &operation,
        runtime_decision: PermissionDecision::Allow,
        tool_call_id: None,
    });
    let child_auth = services.permission_manager.authorize_decision(GateRequest {
        session_id: &child_id,
        workspace_root: &cwd,
        runtime_id: &runtime_id,
        operation: &operation,
        runtime_decision: PermissionDecision::Allow,
        tool_call_id: None,
    });
    tokio::pin!(parent_auth);
    tokio::pin!(child_auth);

    let mut request_ids = Vec::new();
    while request_ids.len() < 2 {
        let frame = tokio::select! {
            frame = out_rx.recv() => frame.ok_or("missing permission request")?,
            res = &mut parent_auth => return Err(format!("parent finished early: {res:?}").into()),
            res = &mut child_auth => return Err(format!("child finished early: {res:?}").into()),
        };
        assert_eq!(frame["method"], "session/request_permission");
        request_ids.push(frame["id"].clone());
    }

    // Cancel the parent through the real ACP reader -> `config_and_cancel::cancel_session`.
    send(
        &mut client,
        json!({"jsonrpc": "2.0", "method": "session/cancel", "params": {"sessionId": parent_id.as_str()}}),
    )
    .await?;

    let (parent_res, child_res) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(parent_auth, child_auth)
    })
    .await?;
    assert_eq!(parent_res?, PermissionDecision::Deny);
    assert_eq!(child_res?, PermissionDecision::Deny);

    let mut cancelled_ids = Vec::new();
    let mut failed_cards = 0usize;
    while let Ok(frame) = out_rx.try_recv() {
        match frame.get("method").and_then(Value::as_str) {
            Some("$/cancel_request") => cancelled_ids.push(frame["params"]["requestId"].clone()),
            Some("session/update") if frame["params"]["update"]["status"] == "failed" => {
                failed_cards += 1;
            }
            _ => {}
        }
    }
    for req_id in &request_ids {
        assert!(
            cancelled_ids.contains(req_id),
            "missing $/cancel_request for {req_id}: {cancelled_ids:?}"
        );
    }
    assert_eq!(failed_cards, 2);
    assert_eq!(rpc.pending_len(), 0);
    assert_eq!(rpc.permissions.total_pending_count(), 0);

    client.shutdown().await?;
    tokio::time::timeout(Duration::from_secs(2), dispatch).await??;
    Ok(())
}

#[tokio::test]
async fn server_revoke_workspace_hot_wakes_pending_permission_with_cleanup() -> TestResult<()> {
    use kat0_nexus_core::permissions::{OperationKind, PermissionDecision, WorkspaceRootSet};

    let server = make_server().await?;
    let temp = tempfile::tempdir()?;
    let cwd = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let session_id = SessionId::new("revoke-live")?;
    let runtime_id = RuntimeId::new("codex")?;

    let (mut client, reader) = tokio::io::duplex(8192);
    let (out_tx, mut out_rx) = mpsc::channel(32);
    let rpc = Arc::new(OutboundClientRpc::new(out_tx.clone()));
    let services = server
        .start_connection_services(&out_tx, Arc::clone(&rpc))
        .await;
    server.state.set_services(Arc::clone(&services));

    server
        .state
        .store
        .set_workspace_trust(cwd.clone(), TrustScope::Persistent, 1)
        .await?;
    let mut logical = LogicalSessionState::new(
        cwd.clone(),
        SessionSelection::initial(&Default::default(), "codex", false),
        false,
        &server.state.cancellation,
    );
    logical.lifecycle = TurnLifecycle::Running {
        turn_id: TurnId::new("turn-revoke")?,
    };
    server
        .state
        .register_test_session(session_id.clone(), logical)
        .await
        .map_err(|err| err.message)?;
    services
        .permission_manager
        .register_session_roots(session_id.clone(), WorkspaceRootSet::single(cwd.clone()))
        .await;

    let dispatch_rpc = Arc::clone(&rpc);
    let dispatcher = Arc::clone(&server);
    let dispatch_tx = out_tx.clone();
    let dispatch = tokio::spawn(async move {
        dispatcher
            .dispatch_connection(BufReader::new(reader), &dispatch_tx, &dispatch_rpc)
            .await;
    });

    let operation = OperationKind::TerminalCommand {
        command: "git".to_owned(),
        args: vec!["push".to_owned()],
    };
    let auth = services.permission_manager.authorize_decision(GateRequest {
        session_id: &session_id,
        workspace_root: &cwd,
        runtime_id: &runtime_id,
        operation: &operation,
        runtime_decision: PermissionDecision::Allow,
        tool_call_id: None,
    });
    tokio::pin!(auth);
    let req = tokio::select! {
        frame = out_rx.recv() => frame.ok_or("missing permission request")?,
        res = &mut auth => return Err(format!("auth finished early: {res:?}").into()),
    };
    assert_eq!(req["method"], "session/request_permission");
    let req_id = req["id"].clone();

    // Trigger real `_nexus/workspace/revoke` -> `config_and_cancel::revoke_workspace_hot`.
    send(
        &mut client,
        json!({"jsonrpc": "2.0", "method": "_nexus/workspace/revoke", "params": {"workspaceRoot": cwd.as_str()}}),
    )
    .await?;

    let decision = tokio::time::timeout(Duration::from_secs(2), auth).await??;
    assert_eq!(decision, PermissionDecision::Deny);

    let mut saw_cancel = false;
    let mut saw_failed_card = false;
    while let Ok(frame) = out_rx.try_recv() {
        match frame.get("method").and_then(Value::as_str) {
            Some("$/cancel_request") if frame["params"]["requestId"] == req_id => {
                saw_cancel = true;
            }
            Some("session/update") if frame["params"]["update"]["status"] == "failed" => {
                saw_failed_card = true;
            }
            _ => {}
        }
    }
    assert!(saw_cancel, "expected $/cancel_request on workspace revoke");
    assert!(saw_failed_card, "expected failed synthetic card update");
    assert_eq!(rpc.pending_len(), 0);
    assert_eq!(rpc.permissions.total_pending_count(), 0);
    assert!(
        server
            .state
            .store
            .get_workspace_trust(cwd.clone())
            .await?
            .is_none()
    );

    client.shutdown().await?;
    tokio::time::timeout(Duration::from_secs(2), dispatch).await??;
    Ok(())
}

#[tokio::test]
async fn cancellation_tree_reaches_subagents_turns_and_tickets_but_never_parents() -> TestResult<()>
{
    use kat0_nexus_core::timeouts::MAX_INTERACTIVE_APPROVAL_WAIT;

    let server = make_server().await?;
    let temp = tempfile::tempdir()?;
    let cwd = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let (out_tx, _out_rx) = mpsc::channel(8);
    let rpc = OutboundClientRpc::new(out_tx);
    let root = &server.state.cancellation;
    let session = |parent: &CancellationToken| {
        LogicalSessionState::new(
            cwd.clone(),
            SessionSelection::initial(&Default::default(), "test", false),
            false,
            parent,
        )
    };
    let parent = session(root);
    let first_child = session(&parent.cancellation);
    let second_child = session(&parent.cancellation);
    let other = session(root);
    let ids = ["tree-first", "tree-second", "tree-parent", "tree-other"]
        .map(SessionId::new)
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
    // Turn tokens hang off their session, and attempts and tickets off their turn,
    // exactly as the ACP reader and `begin_permission_attempt` build them.
    let turns = [&first_child, &second_child, &parent, &other]
        .map(|session| session.cancellation.child_token());
    let attempts = ids
        .iter()
        .zip(&turns)
        .map(|(id, turn)| {
            rpc.permissions.begin_turn_attempt(
                id,
                turn.child_token(),
                MAX_INTERACTIVE_APPROVAL_WAIT,
            )
        })
        .collect::<Vec<_>>();
    let tickets = ids
        .iter()
        .map(|id| rpc.permissions.register_for_attempt(id, &cwd))
        .collect::<Result<Vec<_>, _>>()?;
    let live = |index: usize| !turns[index].is_cancelled() && !tickets[index].is_cancelled();

    // A subagent cancellation stays inside the subagent.
    first_child.cancellation.cancel();
    assert!(turns[0].is_cancelled() && tickets[0].is_cancelled());
    assert!(!parent.cancellation.is_cancelled() && live(1) && live(2) && live(3));

    // Removing the parent session cascades to its remaining subagent only.
    drop(parent);
    assert!(second_child.cancellation.is_cancelled());
    assert!(!live(1) && !live(2) && live(3));
    assert!(!root.is_cancelled());

    // The connection root reaches every remaining session, turn and ticket.
    root.cancel();
    assert!(other.cancellation.is_cancelled() && !live(3));
    drop(tickets);
    drop(attempts);
    assert_eq!(rpc.permissions.total_pending_count(), 0);
    Ok(())
}

#[tokio::test]
async fn cancel_and_revoke_keep_the_session_while_close_cancels_it() -> TestResult<()> {
    let server = make_server().await?;
    let temp = tempfile::tempdir()?;
    let cwd = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let session_id = SessionId::new("send-now")?;
    let session = LogicalSessionState::new(
        cwd.clone(),
        SessionSelection::initial(&Default::default(), "test", false),
        false,
        &server.state.cancellation,
    );
    let session_token = session.cancellation.clone();
    server
        .state
        .register_test_session(session_id.clone(), session)
        .await
        .map_err(|err| err.message)?;
    // Turns parent to the connection root, as for a prompt read before its
    // session existed, so only the explicit control paths can cancel them.
    let start_turn = || -> TestResult<CancellationToken> {
        let turn = server.state.cancellation.child_token();
        server
            .state
            .session_registry
            .with_session(&session_id, |session| -> TestResult<()> {
                session.lifecycle = TurnLifecycle::Running {
                    turn_id: TurnId::new("active")?,
                };
                session.reserved_cancellation = Some(turn.clone());
                session.active_turn = Some(ActiveTurn {
                    model_id: "model".to_owned(),
                    runtime_id: RuntimeId::new("codex")?,
                    native_session: NativeSessionHandle {
                        runtime_id: RuntimeId::new("codex")?,
                        native_session_id: "native".to_owned(),
                    },
                    cancelled: turn.clone(),
                });
                Ok(())
            })
            .ok_or("session closed")??;
        Ok(turn)
    };
    let still_open = || {
        server
            .state
            .session_registry
            .with_session(&session_id, |_| ())
            .is_some()
            && !session_token.is_cancelled()
    };

    let turn = start_turn()?;
    server.cancel_session_for_test(&session_id).await;
    assert!(turn.is_cancelled());
    assert!(still_open());

    let turn = start_turn()?;
    server.revoke_workspace_hot(&cwd).await?;
    assert!(turn.is_cancelled());
    assert!(still_open());

    let turn = start_turn()?;
    crate::session_lifecycle::handle_session_close(
        &server.state,
        json!({"sessionId": session_id.as_str()}),
        None,
    )
    .await
    .map_err(|err| err.message)?;
    assert!(turn.is_cancelled());
    assert!(session_token.is_cancelled());
    assert!(
        !server
            .state
            .session_registry
            .with_session(&session_id, |_| ())
            .is_some()
    );
    assert!(!server.state.cancellation.is_cancelled());
    Ok(())
}

#[tokio::test]
async fn saturated_session_queue_does_not_fill_another_sessions_queue() -> TestResult<()> {
    let server = make_server().await?;
    let root = CanonicalWorkspaceRoot::new("/workspace")?;
    let first = SessionId::new("queue-a")?;
    let second = SessionId::new("queue-b")?;
    for id in [&first, &second] {
        server
            .state
            .register_test_session(
                id.clone(),
                LogicalSessionState::new(
                    root.clone(),
                    SessionSelection::initial(&Default::default(), "test", false),
                    false,
                    &server.state.cancellation,
                ),
            )
            .await
            .map_err(|err| err.message)?;
    }
    let (global, mut global_rx) = mpsc::channel(1);
    let (out, mut out_rx) = mpsc::channel(4);
    for n in 0..=SESSION_QUEUE_CAPACITY {
        assert!(server.route_request(
            &global,
            &out,
            json!(n),
            "session/set_title".into(),
            json!({"sessionId": first.as_str(), "title": "queued"}),
        ));
    }
    assert_eq!(out_rx.try_recv()?["error"]["code"], ERR_SERVER_BUSY);
    assert!(server.route_request(
        &global,
        &out,
        json!(20),
        "session/set_title".into(),
        json!({"sessionId": second.as_str(), "title": "independent"}),
    ));

    for (id, method) in [
        "session/load",
        "session/resume",
        "session/fork",
        "_nexus/subagent/spawn",
        "session/list",
        "auth/status",
        "unknown",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(server.route_request(
            &global,
            &out,
            json!(id),
            method.into(),
            json!({"sessionId": first.as_str()}),
        ));
        assert_eq!(global_rx.try_recv()?.method, method);
    }
    assert!(out_rx.try_recv().is_err());
    let mut lengths = server
        .state
        .session_registry
        .take_receivers()
        .into_iter()
        .map(|queue| queue.requests.len())
        .collect::<Vec<_>>();
    lengths.sort_unstable();
    assert_eq!(lengths, [1, SESSION_QUEUE_CAPACITY]);
    Ok(())
}

#[tokio::test]
async fn prompt_budget_is_shared_across_session_consumers() -> TestResult<()> {
    let server = make_server().await?;
    let root = CanonicalWorkspaceRoot::new("/workspace")?;
    let mut ids = Vec::new();
    for n in 0..=MAX_PROMPT_TASKS {
        let id = SessionId::new(format!("budget-{n}"))?;
        let mut session = LogicalSessionState::new(
            root.clone(),
            SessionSelection::initial(&Default::default(), "test", false),
            false,
            &server.state.cancellation,
        );
        session.lifecycle = TurnLifecycle::Running {
            turn_id: TurnId::new("active")?,
        };
        server
            .state
            .register_test_session(id.clone(), session)
            .await
            .map_err(|err| err.message)?;
        ids.push(id);
    }

    let (mut client, reader) = tokio::io::duplex(32 * 1024);
    let (out, mut responses) = mpsc::channel(256);
    let rpc = Arc::new(OutboundClientRpc::new(out.clone()));
    let services = server
        .start_connection_services(&out, Arc::clone(&rpc))
        .await;
    let dispatching = Arc::clone(&server);
    let dispatch = tokio::spawn(async move {
        dispatching
            .dispatch_connection(BufReader::new(reader), &out, &rpc)
            .await;
    });
    let prompt = |n: usize| {
        json!({
            "jsonrpc": "2.0", "id": n, "method": "session/prompt",
            "params": {"sessionId": ids[n].as_str(), "prompt": [{"type": "text", "text": "queued"}]},
        })
    };
    for n in 0..MAX_PROMPT_TASKS {
        send(&mut client, prompt(n)).await?;
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let started = ids
                .iter()
                .filter(|id| {
                    server
                        .state
                        .session_registry
                        .with_session(id, |session| !session.queued_prompts.is_empty())
                        .unwrap_or(false)
                })
                .count();
            if started == MAX_PROMPT_TASKS {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await?;
    send(&mut client, prompt(MAX_PROMPT_TASKS)).await?;
    let busy = tokio::time::timeout(Duration::from_secs(2), responses.recv())
        .await?
        .ok_or("missing prompt capacity reply")?;
    assert_eq!(busy["id"], MAX_PROMPT_TASKS);
    assert_eq!(busy["error"]["message"], "too many outstanding ACP prompts");
    client.shutdown().await?;
    tokio::time::timeout(Duration::from_secs(2), dispatch).await??;
    assert!(server.state.cancellation.is_cancelled());
    assert_eq!(server.state.session_registry.slot_count(), 0);
    tokio::time::timeout(DISPATCH_DRAIN_TIMEOUT, async {
        while !services.revocation_watcher.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    services
        .revocation_watcher
        .shutdown(DISPATCH_DRAIN_TIMEOUT)
        .await;
    Ok(())
}

#[tokio::test]
async fn session_limit_rejects_new_ids_and_allows_existing_load_and_resume() -> TestResult<()> {
    let server = make_server().await?;
    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let current = SessionId::new("still-open")?;
    server
        .state
        .store
        .ensure_session(current.clone(), Some(root.clone()), 1)
        .await?;

    let absent = SessionId::new("missing-session")?;
    let (out, _receiver) = mpsc::channel(8);
    assert!(
        AcpServer::handle_sync_request(
            &server.state,
            &out,
            json!(1),
            "session/load",
            json!({"sessionId": absent.as_str(), "cwd": temp.path(), "mcpServers": []}),
            None,
        )
        .await
        .0
        .get("error")
        .is_some()
    );
    assert!(
        server
            .state
            .session_registry
            .route(&absent, false)
            .is_none()
    );
    for slot in 0..MAX_LOGICAL_SESSIONS {
        let id = if slot == 0 {
            current.clone()
        } else {
            SessionId::new(format!("open-{slot}"))?
        };
        server
            .state
            .register_test_session(
                id,
                LogicalSessionState::new(
                    root.clone(),
                    SessionSelection::initial(&Default::default(), "test", false),
                    false,
                    &server.state.cancellation,
                ),
            )
            .await
            .map_err(|err| err.message)?;
    }
    let child = SessionId::new("open-1")?;
    server
        .state
        .subagents
        .try_acquire_slot(child.clone(), current.clone())
        .map_err(|err| err.message)?;
    let (_, _) = server
        .state
        .session_registry
        .route(&child, false)
        .ok_or("missing subagent queue")?;
    for method in ["session/load", "session/resume"] {
        let outcome = AcpServer::handle_sync_request(
            &server.state,
            &out,
            json!(2),
            method,
            json!({"sessionId": current.as_str(), "cwd": temp.path(), "mcpServers": []}),
            None,
        )
        .await
        .0;
        assert!(outcome.get("result").is_some(), "{method}: {outcome}");
    }
    let params = json!({"cwd": temp.path(), "mcpServers": []});
    let rejected = AcpServer::handle_sync_request(
        &server.state,
        &out,
        json!(3),
        "session/new",
        params.clone(),
        None,
    )
    .await
    .0;
    assert_eq!(rejected["error"]["code"], ERR_SERVER_BUSY);
    assert_eq!(rejected["error"]["message"], "too many open sessions");
    assert_eq!(
        server.state.store.list_sessions().await?,
        std::slice::from_ref(&current)
    );

    let close = AcpServer::handle_sync_request(
        &server.state,
        &out,
        json!(4),
        "session/close",
        json!({"sessionId": current.as_str()}),
        None,
    )
    .await
    .0;
    assert_eq!(close["result"], json!({}));
    assert!(server.state.session_registry.route(&child, false).is_none());
    let created =
        AcpServer::handle_sync_request(&server.state, &out, json!(5), "session/new", params, None)
            .await
            .0;
    let created_id = session_id(&created["result"]).ok_or("missing new session")?;
    assert!(
        server
            .state
            .session_registry
            .route(&created_id, false)
            .is_some()
    );
    assert_eq!(server.state.store.list_sessions().await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn session_close_follows_prompt_registration_after_revocation_barrier() -> TestResult<()> {
    let server = make_server().await?;
    let root = CanonicalWorkspaceRoot::new("/workspace")?;
    let session_id = SessionId::new("close-after-prompt")?;
    let mut session = LogicalSessionState::new(
        root,
        SessionSelection::initial(&Default::default(), "test", false),
        false,
        &server.state.cancellation,
    );
    session.lifecycle = TurnLifecycle::Running {
        turn_id: TurnId::new("active")?,
    };
    server
        .state
        .register_test_session(session_id.clone(), session)
        .await
        .map_err(|e| e.message)?;
    let (queue, _) = server
        .state
        .session_registry
        .route(&session_id, false)
        .ok_or("missing queue")?;
    let revoking = server.state.revocation.lock().await;

    let (mut client, reader) = tokio::io::duplex(4096);
    let (out, mut responses) = mpsc::channel(16);
    let rpc = OutboundClientRpc::new(out.clone());
    let dispatching = Arc::clone(&server);
    let dispatch = tokio::spawn(async move {
        dispatching
            .dispatch_connection(BufReader::new(reader), &out, &rpc)
            .await;
    });
    send(&mut client, json!({
        "jsonrpc": "2.0", "id": 1, "method": "session/prompt",
        "params": {"sessionId": session_id.as_str(), "prompt": [{"type": "text", "text": "queued"}]},
    })).await?;
    for id in [2, 3] {
        send(
            &mut client,
            json!({
                "jsonrpc": "2.0", "id": id, "method": "session/close",
                "params": {"sessionId": session_id.as_str()},
            }),
        )
        .await?;
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        while queue.capacity() > SESSION_QUEUE_CAPACITY - 2 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert!(
        server
            .state
            .session_registry
            .with_session(&session_id, |session| session.queued_prompts.is_empty())
            .unwrap_or(false)
    );
    assert!(responses.try_recv().is_err());
    drop(revoking);

    let mut results = std::collections::BTreeMap::new();
    for _ in 0..3 {
        let frame = tokio::time::timeout(Duration::from_secs(2), responses.recv())
            .await?
            .ok_or("missing response")?;
        results.insert(frame["id"].as_u64().ok_or("missing id")?, frame);
    }
    assert_eq!(results[&1]["result"]["stopReason"], "cancelled");
    assert_eq!(results[&2]["result"], json!({}));
    assert_eq!(results[&3]["result"], json!({}));
    assert!(
        server
            .state
            .session_registry
            .route(&session_id, false)
            .is_none()
    );
    client.shutdown().await?;
    tokio::time::timeout(Duration::from_secs(3), dispatch).await??;
    Ok(())
}

async fn response_to(responses: &mut mpsc::Receiver<Value>, id: u64) -> TestResult<Value> {
    loop {
        let frame = tokio::time::timeout(Duration::from_secs(2), responses.recv())
            .await?
            .ok_or("missing ACP response")?;
        if frame["id"] == id {
            return Ok(frame);
        }
    }
}

#[tokio::test]
async fn closed_session_requests_wait_in_the_global_queue_when_stdout_is_full() -> TestResult<()> {
    let server = make_server().await?;
    let methods = ["session/prompt", "session/set_title", "session/close"];
    let (global, mut global_rx) = mpsc::channel(methods.len());
    let (out, mut out_rx) = mpsc::channel(1);
    out.try_send(json!("backlog"))?;
    for (id, method) in methods.into_iter().enumerate() {
        assert!(server.route_request(
            &global,
            &out,
            json!(id),
            method.into(),
            json!({"sessionId": "gone", "title": "late"}),
        ));
        let queued = global_rx.try_recv()?;
        assert_eq!(queued.method, method);
        assert!(queued.prompt_cancelled.is_none());
    }
    assert_eq!(out_rx.try_recv()?, json!("backlog"));
    assert!(out_rx.try_recv().is_err());

    let (mut client, reader) = tokio::io::duplex(4096);
    let (out, mut responses) = mpsc::channel(16);
    let rpc = OutboundClientRpc::new(out.clone());
    let dispatching = Arc::clone(&server);
    let dispatch = tokio::spawn(async move {
        dispatching
            .dispatch_connection(BufReader::new(reader), &out, &rpc)
            .await;
    });
    for (id, method) in (1_u64..).zip(methods) {
        send(
            &mut client,
            json!({"jsonrpc": "2.0", "id": id, "method": method,
                "params": {"sessionId": "gone", "title": "late",
                    "prompt": [{"type": "text", "text": "late"}]}}),
        )
        .await?;
    }
    for id in 1..=2 {
        let reply = response_to(&mut responses, id).await?;
        assert_eq!(reply["error"]["code"], ERR_INVALID_PARAMS);
        assert_eq!(reply["error"]["message"], "unknown sessionId 'gone'");
    }
    assert_eq!(response_to(&mut responses, 3).await?["result"], json!({}));
    client.shutdown().await?;
    tokio::time::timeout(Duration::from_secs(3), dispatch).await??;
    Ok(())
}

#[tokio::test]
async fn cancel_and_revoke_apply_while_session_queues_are_full() -> TestResult<()> {
    let server = make_server().await?;
    let cancelled_root = tempfile::tempdir()?;
    let revoked_root = tempfile::tempdir()?;
    let cancelled = SessionId::new("cancel-full")?;
    let revoked = SessionId::new("revoke-full")?;
    for (id, root) in [(&cancelled, &cancelled_root), (&revoked, &revoked_root)] {
        let cwd = CanonicalWorkspaceRoot::new(root.path().canonicalize()?.to_string_lossy())?;
        let mut session = LogicalSessionState::new(
            cwd,
            SessionSelection::initial(&Default::default(), "test", false),
            false,
            &server.state.cancellation,
        );
        session.lifecycle = TurnLifecycle::Running {
            turn_id: TurnId::new("active")?,
        };
        let runtime_id = RuntimeId::new("codex")?;
        session.native_sessions.insert(
            runtime_id.clone(),
            NativeSessionHandle {
                runtime_id,
                native_session_id: format!("native-{id}"),
            },
        );
        server
            .state
            .register_test_session(id.clone(), session)
            .await
            .map_err(|err| err.message)?;
    }
    let (global, _global_rx) = mpsc::channel(1);
    global
        .try_send(Request {
            id: json!("backlog"),
            method: "session/list".into(),
            params: Value::Null,
            prompt_cancelled: None,
        })
        .map_err(|_| "global queue rejected its backlog")?;
    let (out, mut out_rx) = mpsc::channel(8);
    for id in [&cancelled, &revoked] {
        for n in 0..SESSION_QUEUE_CAPACITY {
            assert!(server.route_request(
                &global,
                &out,
                json!(n),
                "session/prompt".into(),
                json!({"sessionId": id.as_str(), "prompt": []}),
            ));
        }
    }
    assert!(out_rx.try_recv().is_err());

    let (mut client, reader) = tokio::io::duplex(4096);
    send(
        &mut client,
        json!({"jsonrpc": "2.0", "id": 99, "method": "session/prompt",
        "params": {"sessionId": cancelled.as_str(), "prompt": []}}),
    )
    .await?;
    send(
        &mut client,
        json!({"jsonrpc": "2.0", "method": "session/cancel",
            "params": {"sessionId": cancelled.as_str()}}),
    )
    .await?;
    send(
        &mut client,
        json!({"jsonrpc": "2.0", "method": "_nexus/workspace/revoke",
            "params": {"workspaceRoot": revoked_root.path().canonicalize()?}}),
    )
    .await?;
    client.shutdown().await?;
    let rpc = OutboundClientRpc::new(out.clone());
    let reader_finished = tokio::time::timeout(
        Duration::from_secs(3),
        server.read_requests(BufReader::new(reader), global, &out, &rpc),
    )
    .await?;
    assert!(reader_finished);

    // Only the prompt met a full queue; the control notifications never queue.
    let busy = out_rx.try_recv()?;
    assert_eq!(busy["id"], 99);
    assert_eq!(busy["error"]["code"], ERR_SERVER_BUSY);
    assert!(out_rx.try_recv().is_err());
    let mut queued = 0;
    for mut receiver in server.state.session_registry.take_receivers() {
        while let Ok(request) = receiver.requests.try_recv() {
            let token = request.prompt_cancelled.ok_or("missing prompt token")?;
            assert!(token.is_cancelled());
            queued += 1;
        }
        assert!(!receiver.cancellation.is_cancelled());
    }
    assert_eq!(queued, 2 * SESSION_QUEUE_CAPACITY);
    server
        .state
        .session_registry
        .with_session(&cancelled, |session| {
            assert!(session.lifecycle.is_cancelling());
            assert!(!session.native_sessions.is_empty());
        })
        .ok_or("missing cancelled session")?;
    server
        .state
        .session_registry
        .with_session(&revoked, |session| {
            assert!(session.lifecycle.is_cancelling());
            assert!(session.native_sessions.is_empty());
        })
        .ok_or("missing revoked session")?;
    Ok(())
}

#[tokio::test]
async fn fork_and_subagent_queues_serve_requests_until_parent_close_reaps_them() -> TestResult<()> {
    use kat0_nexus_core::capabilities::NegotiatedClientCapabilities;

    let mut config = NexusConfig::default();
    config.mcp.enabled = false;
    config.orchestrator.max_parallel_agents = 2;
    let server = Arc::new(AcpServer::new(
        config,
        AsyncSqliteStore::open_in_memory().await?,
        AgentRegistry::with_adapters(Vec::new(), 0, None),
        SecretRedactor::default(),
        WireTracer::new(false, 512, SecretRedactor::default())?,
    ));
    *server.state.client_capabilities.write().await = NegotiatedClientCapabilities {
        subagents: true,
        ..Default::default()
    };
    let temp = tempfile::tempdir()?;
    let (mut client, reader) = tokio::io::duplex(8192);
    let (out, mut responses) = mpsc::channel(64);
    let rpc = OutboundClientRpc::new(out.clone());
    let dispatching = Arc::clone(&server);
    let dispatch = tokio::spawn(async move {
        dispatching
            .dispatch_connection(BufReader::new(reader), &out, &rpc)
            .await;
    });
    let mut request = async |id: u64, method: &str, params: Value| -> TestResult<Value> {
        send(
            &mut client,
            json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}),
        )
        .await?;
        response_to(&mut responses, id).await
    };
    let opened = |reply: &Value| -> TestResult<String> {
        Ok(reply["result"]["sessionId"]
            .as_str()
            .ok_or_else(|| format!("missing sessionId: {reply}"))?
            .to_owned())
    };

    let parent = opened(
        &request(
            1,
            "session/new",
            json!({"cwd": temp.path(), "mcpServers": []}),
        )
        .await?,
    )?;
    let fork = opened(
        &request(
            2,
            "session/fork",
            json!({"sessionId": parent, "cwd": temp.path(), "mcpServers": []}),
        )
        .await?,
    )?;
    let child = opened(
        &request(
            3,
            "_nexus/subagent/spawn",
            json!({"parentSessionId": parent}),
        )
        .await?,
    )?;
    for (id, session) in [(4, &fork), (5, &child)] {
        let reply = request(
            id,
            "session/set_title",
            json!({"sessionId": session, "title": "routed"}),
        )
        .await?;
        assert!(reply.get("result").is_some(), "{reply}");
    }
    let registry = &server.state.session_registry;
    assert_eq!(registry.slot_count(), 3);

    let close = request(6, "session/close", json!({"sessionId": parent})).await?;
    assert_eq!(close["result"], json!({}));
    // A slot is only reaped once its consumer has drained and been joined.
    tokio::time::timeout(Duration::from_secs(2), async {
        while registry.slot_count() > 1 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert!(registry.route(&SessionId::new(&child)?, false).is_none());
    assert!(registry.route(&SessionId::new(&fork)?, false).is_some());
    let late = request(
        7,
        "session/set_title",
        json!({"sessionId": child, "title": "late"}),
    )
    .await?;
    assert_eq!(
        late["error"]["message"],
        format!("unknown sessionId '{child}'")
    );
    drop(request);
    client.shutdown().await?;
    tokio::time::timeout(Duration::from_secs(3), dispatch).await??;
    Ok(())
}

#[tokio::test]
async fn holding_one_session_state_does_not_block_another() -> TestResult<()> {
    let server = make_server().await?;
    let root = CanonicalWorkspaceRoot::new("/workspace")?;
    let first = SessionId::new("locked-state")?;
    let second = SessionId::new("independent-state")?;
    for id in [&first, &second] {
        let session = LogicalSessionState::new(
            root.clone(),
            SessionSelection::initial(&Default::default(), "test", false),
            false,
            &server.state.cancellation,
        );
        server
            .state
            .register_test_session(id.clone(), session)
            .await
            .map_err(|err| err.message)?;
    }
    let (entered, locked) = tokio::sync::oneshot::channel();
    let (release, leave) = tokio::sync::oneshot::channel::<()>();
    let other = Arc::clone(&server);
    let holder = tokio::task::spawn_blocking(move || {
        other.state.session_registry.with_session(&first, |_| {
            let _ = entered.send(());
            let _ = leave.blocking_recv();
        })
    });
    tokio::time::timeout(Duration::from_secs(2), locked).await??;
    let access = tokio::task::spawn_blocking(move || {
        server
            .state
            .session_registry
            .with_session(&second, |session| session.cwd.clone())
    });
    let result = tokio::time::timeout(Duration::from_secs(2), access).await;
    drop(release);
    assert!(holder.await?.is_some());
    assert_eq!(result??, Some(root));
    Ok(())
}

#[tokio::test]
async fn eof_aborts_a_blocked_prompt_task_within_the_drain_deadline() -> TestResult<()> {
    let server = make_server().await?;
    let temp = tempfile::tempdir()?;
    let session_id = SessionId::new("stuck-prompt")?;
    let session = LogicalSessionState::new(
        CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?,
        SessionSelection::initial(&Default::default(), "test", false),
        false,
        &server.state.cancellation,
    );
    server
        .state
        .register_test_session(session_id.clone(), session)
        .await
        .map_err(|err| err.message)?;
    let baseline = Arc::strong_count(&server.state);
    let (mut client, reader) = tokio::io::duplex(8192);
    // Stdout stays full, so the prompt blocks on its reply and ignores the
    // connection token until the drain deadline aborts its consumer.
    let (out, _unread) = mpsc::channel(1);
    out.try_send(Value::Null)?;
    let rpc = OutboundClientRpc::new(out.clone());
    let dispatching = Arc::clone(&server);
    let dispatch = tokio::spawn(async move {
        dispatching
            .dispatch_connection(BufReader::new(reader), &out, &rpc)
            .await;
        // No other task runs on this runtime before the count is read.
        Arc::strong_count(&dispatching.state)
    });
    send(&mut client, json!({"jsonrpc": "2.0", "id": 1, "method": "session/prompt",
        "params": {"sessionId": session_id.as_str(), "prompt": [{"type": "text", "text": "/nexus-unknown"}]}})).await?;
    tokio::time::timeout(Duration::from_secs(2), async {
        while server.state.prompt_task_peak.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    client.shutdown().await?;
    // One deadline for the consumers and one for aborted prompt tasks.
    let remaining = tokio::time::timeout(3 * DISPATCH_DRAIN_TIMEOUT, dispatch).await??;
    assert_eq!(remaining, baseline);
    Ok(())
}

#[tokio::test]
async fn mcp_gate_and_recorder_read_the_session_while_its_queue_is_full() -> TestResult<()> {
    use crate::mcp_bridge::AcpMcpGate;
    use kat0_nexus_core::traits::McpSessionIdentity;
    use kat0_nexus_mcp::{McpApprovalOutcome, McpApprovalRequest, McpCallGate, ToolEventRecorder};

    let server = make_server().await?;
    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let (out, mut out_rx) = mpsc::channel(8);
    let rpc = Arc::new(OutboundClientRpc::new(out.clone()));
    let services = server
        .start_connection_services(&out, Arc::clone(&rpc))
        .await;
    server.state.set_services(services);
    let session_id = SessionId::new("gate-full-queue")?;
    let turn_id = TurnId::new("turn-1")?;
    let runtime_id = RuntimeId::new("codex")?;
    let mut session = LogicalSessionState::new(
        root.clone(),
        SessionSelection::initial(&Default::default(), "codex", false),
        false,
        &server.state.cancellation,
    );
    session.lifecycle = TurnLifecycle::Running {
        turn_id: turn_id.clone(),
    };
    session.active_turn = Some(ActiveTurn {
        model_id: "model".to_owned(),
        runtime_id: runtime_id.clone(),
        native_session: NativeSessionHandle {
            runtime_id,
            native_session_id: "native".to_owned(),
        },
        cancelled: CancellationToken::new(),
    });
    server
        .state
        .register_test_session(session_id.clone(), session)
        .await
        .map_err(|err| err.message)?;

    // No consumer drains this session queue.
    let (global, _global_rx) = mpsc::channel(1);
    let config = |n: usize| {
        (
            json!(n),
            "session/set_config_option".to_owned(),
            json!({"sessionId": session_id.as_str()}),
        )
    };
    for n in 0..SESSION_QUEUE_CAPACITY {
        let (id, method, params) = config(n);
        assert!(server.route_request(&global, &out, id, method, params));
    }
    assert!(out_rx.try_recv().is_err());
    let (id, method, params) = config(SESSION_QUEUE_CAPACITY);
    assert!(server.route_request(&global, &out, id, method, params));
    assert_eq!(out_rx.try_recv()?["error"]["code"], ERR_SERVER_BUSY);

    let authority = server
        .state
        .permission_manager()
        .ok_or("missing permission manager")?
        .authority();
    let identity = McpSessionIdentity {
        session_id: session_id.clone(),
        workspace_root: root.clone(),
    };
    let resolved = tokio::time::timeout(
        Duration::from_secs(2),
        authority.resolve_turn(Some(&identity)),
    )
    .await??
    .ok_or("missing active turn")?;
    assert_eq!(resolved.context.turn_id, turn_id);

    let gate = AcpMcpGate::new(Arc::clone(&rpc), Arc::downgrade(&server.state), authority);
    let _attempt = rpc.permissions.begin_attempt(&session_id);
    let prepare = gate.prepare_approval(McpApprovalRequest {
        server_name: "local-srv".to_owned(),
        tool_name: "inspect".to_owned(),
        description: None,
        redacted_arguments: "{}".to_owned(),
        workspace_root: Some(root),
        turn: Some(resolved.context),
    });
    let reply = async {
        let frame = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await?
            .ok_or("missing permission request")?;
        assert_eq!(frame["method"], "session/request_permission");
        rpc.resolve_response(
            frame["id"].clone(),
            Some(json!({"outcome": {"outcome": "cancelled"}})),
            None,
        );
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let (prepared, replied) = tokio::join!(prepare, reply);
    replied?;
    assert_eq!(prepared?.0, McpApprovalOutcome::Deny);
    Ok(())
}
