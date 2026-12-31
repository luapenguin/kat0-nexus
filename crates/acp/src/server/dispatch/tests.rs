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
        .sessions
        .lock()
        .await
        .insert(session_id.clone(), session);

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

    for id in 3..=REQUEST_QUEUE_CAPACITY + 2 {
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
            if server.state.sessions.lock().await[&session_id]
                .lifecycle
                .is_cancelling()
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
        .sessions
        .lock()
        .await
        .insert(session_id.clone(), session);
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
            if server.state.sessions.lock().await[&session_id]
                .native_sessions
                .is_empty()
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
    assert_eq!(receive(&mut lines).await?["id"], 1);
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
    assert!(server.state.sessions.lock().await.is_empty());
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
            .sessions
            .lock()
            .await
            .insert(sid.clone(), logical);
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
        .sessions
        .lock()
        .await
        .insert(session_id.clone(), logical);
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
        .sessions
        .lock()
        .await
        .insert(session_id.clone(), session);
    // Turns parent to the connection root, as for a prompt read before its
    // session existed, so only the explicit control paths can cancel them.
    let start_turn = async || -> TestResult<CancellationToken> {
        let turn = server.state.cancellation.child_token();
        let mut sessions = server.state.sessions.lock().await;
        let session = sessions.get_mut(&session_id).ok_or("session closed")?;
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
        Ok(turn)
    };
    let still_open = async || {
        server.state.sessions.lock().await.contains_key(&session_id)
            && !session_token.is_cancelled()
    };

    let turn = start_turn().await?;
    server.cancel_session_for_test(&session_id).await;
    assert!(turn.is_cancelled());
    assert!(still_open().await);

    let turn = start_turn().await?;
    server.revoke_workspace_hot(&cwd).await?;
    assert!(turn.is_cancelled());
    assert!(still_open().await);

    let turn = start_turn().await?;
    crate::session_lifecycle::handle_session_close(
        &server.state,
        json!({"sessionId": session_id.as_str()}),
    )
    .await
    .map_err(|err| err.message)?;
    assert!(turn.is_cancelled());
    assert!(session_token.is_cancelled());
    assert!(!server.state.sessions.lock().await.contains_key(&session_id));
    assert!(!server.state.cancellation.is_cancelled());
    Ok(())
}
