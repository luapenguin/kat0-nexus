// SPDX-License-Identifier: AGPL-3.0-only

use kat0_nexus_core::config::NexusConfig;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, TrustScope};
use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
use kat0_nexus_core::runtime::NativeSessionHandle;
use kat0_nexus_core::session::{RuntimeId, TurnId};
use kat0_nexus_runtimes::AgentRegistry;
use kat0_nexus_store::AsyncSqliteStore;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader, Lines};

use super::*;
use crate::config_options::SessionSelection;
use crate::server::{LogicalSessionState, TurnLifecycle};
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
async fn workspace_revocation_invalidates_policy_before_queued_requests_run() -> TestResult<()> {
    let server = make_server().await?;
    let temp = tempfile::tempdir()?;
    let cwd = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let session_id = SessionId::new("revoked-while-queued")?;
    let mut session = LogicalSessionState::new(
        cwd.clone(),
        SessionSelection::initial(&Default::default(), "test", false),
        false,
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
    assert!(server.state.store.get_workspace_trust(cwd).await?.is_none());
    drop(catalog);
    assert_eq!(receive(&mut lines).await?["id"], 1);
    loop {
        let prompt = receive(&mut lines).await?;
        if prompt["id"] == 2 {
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
