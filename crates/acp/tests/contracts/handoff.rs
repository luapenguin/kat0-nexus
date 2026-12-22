// SPDX-License-Identifier: AGPL-3.0-only

//! Cross-runtime handoff, checkpoints, reconstruction, embedded context, usage,
//! compaction, token telemetry, images, and rich streaming events contract tests.

use std::process::Command as StdCommand;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use kat0_nexus_acp::AcpServer;
use kat0_nexus_core::config::{CompressionBackend, NexusConfig};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::ERR_INVALID_PARAMS;
use kat0_nexus_core::mcp::McpServerInjection;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, NativeSandboxPolicy, TrustScope};
use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
use kat0_nexus_core::runtime::{
    BoxFuture, ModelDescriptor, NativeSessionHandle, PromptInput, PromptResourceKind,
    RuntimeAdapter, RuntimeCapabilities, RuntimeCatalog, TurnEvent, TurnEventSink, TurnOutcome,
};
use kat0_nexus_core::session::{EventKind, RuntimeId, SessionId, TurnState};
use kat0_nexus_runtimes::AgentRegistry;
use kat0_nexus_store::AsyncSqliteStore;
use secrecy::SecretString;
use serde_json::json;
use tempfile::TempDir;
use tokio::io::BufReader;

use crate::support::fake_acp_client::{
    ClientProfile, DEFAULT_IO_TIMEOUT, FakeAcpClient, TestResult,
};
use crate::support::mock_runtime::{
    MockRuntimeAdapter, build_multi_runtime_adapters, build_test_server,
};
use crate::support::wire::{read_until_response_id, send_json};

#[tokio::test]
async fn codex_to_antigravity_to_codex_incremental_handoff_and_checkpoints()
-> Result<(), Box<dyn std::error::Error>> {
    let codex = Arc::new(MockRuntimeAdapter::new(
        "codex",
        "OpenAI",
        "gpt-5.3-codex",
        "GPT-5.3 Codex",
        vec![],
        "CODEX",
    )?);
    let agy = Arc::new(MockRuntimeAdapter::new(
        "antigravity",
        "Google",
        "gemini-3-pro",
        "Gemini 3 Pro",
        vec![],
        "AGY",
    )?);

    let store = AsyncSqliteStore::open_in_memory().await?;
    let registry = AgentRegistry::with_adapters(
        vec![
            Arc::clone(&codex) as Arc<dyn RuntimeAdapter>,
            Arc::clone(&agy) as Arc<dyn RuntimeAdapter>,
        ],
        300,
        Some(Arc::new(store.clone())),
    );
    let redactor = SecretRedactor::new();
    let tracer = WireTracer::new(false, 4096, redactor.clone())?;
    let server = AcpServer::new(
        NexusConfig::default(),
        store.clone(),
        registry,
        redactor,
        tracer,
    );

    let (mut client_to_srv, srv_from_client) = tokio::io::duplex(64 * 1024);
    let (srv_to_client, client_from_srv) = tokio::io::duplex(64 * 1024);
    let mut client_reader = BufReader::new(client_from_srv);
    let server_task = tokio::spawn(async move {
        server
            .serve_io(BufReader::new(srv_from_client), srv_to_client)
            .await
    });

    let workspace_dir = TempDir::new()?;
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session/new",
            "params": {
                "cwd": workspace_dir.path().to_str().ok_or("utf8")?,
                "mcpServers": []
            }
        }),
    )
    .await?;
    let (new_resp, _) = read_until_response_id(&mut client_reader, 1).await?;
    let session_id_str = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();
    let session_id = SessionId::new(&session_id_str)?;

    // Turn 1: Codex starts fresh (no prior history => no handoff).
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id_str,
                "prompt": [{"type": "text", "text": "Directive ALPHA: keep WAL mode"}]
            }
        }),
    )
    .await?;
    let (resp1, _) = read_until_response_id(&mut client_reader, 2).await?;
    assert_eq!(resp1["result"]["stopReason"], "end_turn");

    // Switch to Antigravity.
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/set_config_option",
            "params": {
                "sessionId": session_id_str,
                "configId": "model",
                "value": "antigravity:gemini-3-pro"
            }
        }),
    )
    .await?;
    let _ = read_until_response_id(&mut client_reader, 3).await?;

    // Turn 2: Antigravity receives Codex's turn via handoff.
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id_str,
                "prompt": [{"type": "text", "text": "Directive BETA: sanitize FTS5"}]
            }
        }),
    )
    .await?;
    let (resp2, _) = read_until_response_id(&mut client_reader, 4).await?;
    assert_eq!(resp2["result"]["stopReason"], "end_turn");

    // Switch back to Codex.
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "session/set_config_option",
            "params": {
                "sessionId": session_id_str,
                "configId": "model",
                "value": "codex:gpt-5.3-codex"
            }
        }),
    )
    .await?;
    let _ = read_until_response_id(&mut client_reader, 5).await?;

    // Turn 3: Codex receives ONLY incremental delta from Antigravity (not Turn 1).
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id_str,
                "prompt": [{"type": "text", "text": "Directive GAMMA: ship CLI"}]
            }
        }),
    )
    .await?;
    let (resp3, _) = read_until_response_id(&mut client_reader, 6).await?;
    assert_eq!(resp3["result"]["stopReason"], "end_turn");

    // Verify handoffs delivered to each runtime.
    let codex_turns = codex.recorded();
    assert_eq!(codex_turns.len(), 2);
    assert_eq!(codex_turns[0].prompt, "Directive ALPHA: keep WAL mode");
    assert!(codex_turns[0].handoff_context.is_none());
    assert_eq!(codex_turns[1].prompt, "Directive GAMMA: ship CLI");
    let codex_return_handoff = codex_turns[1]
        .handoff_context
        .as_deref()
        .ok_or("expected incremental handoff on return to codex")?;
    assert!(codex_return_handoff.contains("<nexus_handoff mode=\"incremental\" nonce=\""));
    assert!(codex_return_handoff.contains("Directive BETA: sanitize FTS5"));
    assert!(codex_return_handoff.contains("AGY[gemini-3-pro|none]"));
    let user_directives_section = codex_return_handoff
        .split("</user_directives>")
        .next()
        .unwrap_or("");
    assert!(
        !user_directives_section.contains("Directive ALPHA"),
        "confirmed Codex turn 1 must not be re-sent in incremental delta: {codex_return_handoff}"
    );
    // Turn 3 shares the keyword "Directive" with Turn 1 (pre-checkpoint), so FTS5 historical
    // recall must surface it inside <tool_output_refs> as an [fts_hit #1 ...].
    assert!(
        codex_return_handoff
            .contains("[fts_hit #1 user_prompt @ codex] Directive ALPHA: keep WAL mode"),
        "expected FTS5 historical recall for pre-checkpoint event #1: {codex_return_handoff}"
    );
    assert_eq!(codex_return_handoff.matches("<nexus_handoff").count(), 1);

    let agy_turns = agy.recorded();
    assert_eq!(agy_turns.len(), 1);
    let agy_handoff = agy_turns[0]
        .handoff_context
        .as_deref()
        .ok_or("expected handoff to antigravity")?;
    assert!(agy_handoff.contains("<user_directives protected=\"verbatim\" nonce=\""));
    assert!(agy_handoff.contains("Directive ALPHA: keep WAL mode"));
    assert!(agy_handoff.contains("CODEX[gpt-5.3-codex|none]"));
    assert!(!agy_handoff.contains("Directive BETA"));

    // Verify checkpoints exist for both runtimes and Codex advanced past Antigravity.
    let codex_cp = store
        .get_checkpoint(session_id.clone(), RuntimeId::new("codex")?)
        .await?
        .ok_or("missing codex checkpoint")?;
    let agy_cp = store
        .get_checkpoint(session_id.clone(), RuntimeId::new("antigravity")?)
        .await?
        .ok_or("missing antigravity checkpoint")?;
    assert!(codex_cp.last_confirmed_event_id.0 > agy_cp.last_confirmed_event_id.0);

    // Verify Event Store recorded internal Handoff events, yet session/load never echoes them.
    let all_events = store.list_events_after(session_id, None).await?;
    assert_eq!(
        all_events
            .iter()
            .filter(|e| e.kind == EventKind::Handoff)
            .count(),
        2
    );

    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "session/load",
            "params": {
                "sessionId": session_id_str,
                "cwd": workspace_dir.path().to_str().ok_or("utf8")?,
                "mcpServers": []
            }
        }),
    )
    .await?;
    let (_, replayed_updates) = read_until_response_id(&mut client_reader, 7).await?;
    assert_eq!(replayed_updates.len(), 6);
    for upd in &replayed_updates {
        let text = upd["params"]["update"]["content"]["text"]
            .as_str()
            .unwrap_or("");
        assert!(!text.contains("<nexus_handoff"));
    }

    drop(client_to_srv);
    server_task.await??;
    Ok(())
}

#[tokio::test]
#[ignore = "requires authenticated local codex and agy; see docs/real-runtime-validation.md"]
async fn real_codex_antigravity_round_trip() -> TestResult<()> {
    let codex = std::env::var("KAT0_TEST_CODEX_MODEL")?;
    let agy = std::env::var("KAT0_TEST_AGY_MODEL")?;
    assert_eq!(
        ModelDescriptor::parse_qualified_id(&codex)?.0.as_str(),
        "codex"
    );
    assert_eq!(
        ModelDescriptor::parse_qualified_id(&agy)?.0.as_str(),
        "antigravity"
    );

    let config = NexusConfig::default();
    let store = AsyncSqliteStore::open_in_memory().await?;
    let redactor = SecretRedactor::new();
    let tracer = WireTracer::new(false, config.limits.max_trace_line_bytes, redactor.clone())?;
    let registry =
        AgentRegistry::from_config(&config, tracer.clone(), Some(Arc::new(store.clone())))?;
    let server = AcpServer::new(config, store.clone(), registry, redactor, tracer);
    let workspace = TempDir::new()?;
    let mut client = FakeAcpClient::connect(server, ClientProfile::MinimalV1)
        .with_server_request_responder(Box::new(|method, _| match method {
            "session/request_permission" => Ok(json!({"outcome": {"outcome": "cancelled"}})),
            _ => Err((-32601, "unsupported by live test client".to_owned())),
        }));
    let live_timeout = std::time::Duration::from_secs(120);
    let result = async {
        assert!(client.initialize().await?["error"].is_null());
        let workspace_path = workspace
            .path()
            .to_str()
            .ok_or("workspace path is not valid UTF-8")?;
        let new_id = client
            .send_request_raw(
                "session/new",
                json!({
                    "cwd": workspace_path,
                    "mcpServers": [],
                }),
            )
            .await?;
        let (response, _) = client.read_until_response(new_id, live_timeout).await?;
        let session = response["result"]["sessionId"]
            .as_str()
            .ok_or("missing sessionId")?;
        for model in [&codex, &agy, &codex] {
            let sel_id = client
                .send_request_raw(
                    "session/set_config_option",
                    json!({
                        "sessionId": session,
                        "configId": "model",
                        "value": model,
                    }),
                )
                .await?;
            let (selection, _) = client.read_until_response(sel_id, live_timeout).await?;
            assert!(selection["error"].is_null(), "could not select {model}");
            let id = client.send_request_raw("session/prompt", json!({
                "sessionId": session,
                "prompt": [{"type": "text", "text": "Reply briefly with a greeting. Do not use tools or read files."}]
            })).await?;
            let (turn, _) = client.read_until_response(id, live_timeout).await?;
            assert_eq!(turn["result"]["stopReason"], "end_turn", "turn on {model}");
        }
        let id = SessionId::new(session)?;
        let events = store.list_events_after(id.clone(), None).await?;
        assert_eq!(events.iter().filter(|event| event.kind == EventKind::Handoff).count(), 2);
        let codex_checkpoint = store.get_checkpoint(id.clone(), RuntimeId::new("codex")?)
            .await?.ok_or("missing Codex checkpoint")?;
        let agy_checkpoint = store.get_checkpoint(id, RuntimeId::new("antigravity")?)
            .await?.ok_or("missing Antigravity checkpoint")?;
        assert!(codex_checkpoint.last_confirmed_event_id.0 > agy_checkpoint.last_confirmed_event_id.0);
        Ok(())
    }.await;
    let shutdown = client.close_and_join().await;
    result.and(shutdown)
}

#[tokio::test]
async fn native_session_loss_triggers_conservative_reconstruction()
-> Result<(), Box<dyn std::error::Error>> {
    let codex = Arc::new(MockRuntimeAdapter::new(
        "codex",
        "OpenAI",
        "gpt-5.3-codex",
        "GPT-5.3 Codex",
        vec![],
        "CODEX",
    )?);
    let store = AsyncSqliteStore::open_in_memory().await?;
    let registry = AgentRegistry::with_adapters(
        vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
        300,
        Some(Arc::new(store.clone())),
    );
    let redactor = SecretRedactor::new();
    let tracer = WireTracer::new(false, 4096, redactor.clone())?;
    let server = AcpServer::new(
        NexusConfig::default(),
        store.clone(),
        registry,
        redactor,
        tracer,
    );

    let (mut client_to_srv, srv_from_client) = tokio::io::duplex(64 * 1024);
    let (srv_to_client, client_from_srv) = tokio::io::duplex(64 * 1024);
    let mut client_reader = BufReader::new(client_from_srv);
    let server_task = tokio::spawn(async move {
        server
            .serve_io(BufReader::new(srv_from_client), srv_to_client)
            .await
    });

    let workspace_dir = TempDir::new()?;
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session/new",
            "params": {
                "cwd": workspace_dir.path().to_str().ok_or("utf8")?,
                "mcpServers": []
            }
        }),
    )
    .await?;
    let (new_resp, _) = read_until_response_id(&mut client_reader, 1).await?;
    let session_id_str = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();
    let session_id = SessionId::new(&session_id_str)?;

    // Turn 1 establishes native-codex-1 and checkpoint.
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id_str,
                "prompt": [{"type": "text", "text": "Preserve zero unsafe rule"}]
            }
        }),
    )
    .await?;
    let _ = read_until_response_id(&mut client_reader, 2).await?;

    // Simulate backend expiring native-codex-1 before Turn 2.
    codex.set_lose_session_id(Some("native-codex-1".to_owned()));

    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id_str,
                "prompt": [{"type": "text", "text": "Continue implementation"}]
            }
        }),
    )
    .await?;
    let (resp2, _) = read_until_response_id(&mut client_reader, 3).await?;
    assert_eq!(resp2["result"]["stopReason"], "end_turn");

    // Verify new native session started and received full reconstructed handoff.
    assert_eq!(codex.start_session_calls.load(Ordering::SeqCst), 2);
    let turns = codex.recorded();
    assert_eq!(turns.len(), 3);
    assert_eq!(turns[1].native_session_id, "native-codex-1");
    assert_eq!(turns[2].native_session_id, "native-codex-2");
    let reconstructed = turns[2]
        .handoff_context
        .as_deref()
        .ok_or("expected reconstructed handoff after NativeSessionLost")?;
    assert!(reconstructed.contains("<nexus_handoff mode=\"reconstructed\" nonce=\""));
    assert!(reconstructed.contains("Preserve zero unsafe rule"));
    assert!(
        !reconstructed.contains("Continue implementation"),
        "current prompt must not be duplicated inside reconstructed handoff"
    );

    let persisted = store.list_runtime_sessions(session_id).await?;
    assert_eq!(persisted.len(), 1);
    assert_eq!(persisted[0].0.native_session_id, "native-codex-2");
    assert_eq!(
        persisted[0].1,
        kat0_nexus_core::session::RuntimeSessionStatus::Active
    );

    drop(client_to_srv);
    server_task.await??;
    Ok(())
}

#[tokio::test]
async fn uncertain_turn_never_advances_checkpoint_and_never_auto_retries()
-> Result<(), Box<dyn std::error::Error>> {
    let codex = Arc::new(MockRuntimeAdapter::new(
        "codex",
        "OpenAI",
        "gpt-5.3-codex",
        "GPT-5.3 Codex",
        vec![],
        "CODEX",
    )?);
    let store = AsyncSqliteStore::open_in_memory().await?;
    let registry = AgentRegistry::with_adapters(
        vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
        300,
        Some(Arc::new(store.clone())),
    );
    let redactor = SecretRedactor::new();
    let tracer = WireTracer::new(false, 4096, redactor.clone())?;
    let server = AcpServer::new(
        NexusConfig::default(),
        store.clone(),
        registry,
        redactor,
        tracer,
    );

    let (mut client_to_srv, srv_from_client) = tokio::io::duplex(64 * 1024);
    let (srv_to_client, client_from_srv) = tokio::io::duplex(64 * 1024);
    let mut client_reader = BufReader::new(client_from_srv);
    let server_task = tokio::spawn(async move {
        server
            .serve_io(BufReader::new(srv_from_client), srv_to_client)
            .await
    });

    let workspace_dir = TempDir::new()?;
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session/new",
            "params": {
                "cwd": workspace_dir.path().to_str().ok_or("utf8")?,
                "mcpServers": []
            }
        }),
    )
    .await?;
    let (new_resp, _) = read_until_response_id(&mut client_reader, 1).await?;
    let session_id_str = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();
    let session_id = SessionId::new(&session_id_str)?;

    // Turn 1 completes and establishes baseline checkpoint.
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id_str,
                "prompt": [{"type": "text", "text": "confirmed turn 1"}]
            }
        }),
    )
    .await?;
    let _ = read_until_response_id(&mut client_reader, 2).await?;
    let cp_after_turn1 = store
        .get_checkpoint(session_id.clone(), RuntimeId::new("codex")?)
        .await?
        .ok_or("missing checkpoint after turn 1")?;

    // Turn 2 ends in Uncertain state.
    codex.set_forced_turn_state(Some(TurnState::Uncertain));
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id_str,
                "prompt": [{"type": "text", "text": "side effect with uncertain result"}]
            }
        }),
    )
    .await?;
    let (resp2, _) = read_until_response_id(&mut client_reader, 3).await?;
    assert_eq!(resp2["result"]["stopReason"], "refusal");

    // Must never auto-retry Uncertain, and checkpoint must stay frozen at cp_after_turn1.
    assert_eq!(codex.run_turn_calls.load(Ordering::SeqCst), 2);
    let cp_after_uncertain = store
        .get_checkpoint(session_id, RuntimeId::new("codex")?)
        .await?
        .ok_or("checkpoint disappeared")?;
    assert_eq!(
        cp_after_uncertain.last_confirmed_event_id,
        cp_after_turn1.last_confirmed_event_id
    );

    drop(client_to_srv);
    server_task.await??;
    Ok(())
}

#[tokio::test]
async fn external_workspace_edit_and_large_output_spilling_enter_handoff()
-> Result<(), Box<dyn std::error::Error>> {
    let repo_dir = TempDir::new()?;
    let run_git = |args: &[&str]| -> Result<(), Box<dyn std::error::Error>> {
        let status = StdCommand::new("git")
            .args(args)
            .current_dir(repo_dir.path())
            .env("GIT_AUTHOR_NAME", "nexus-test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "nexus-test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .status()?;
        assert!(status.success(), "git {args:?} failed");
        Ok(())
    };
    run_git(&["init", "-q"])?;
    std::fs::write(repo_dir.path().join("lib.rs"), "pub fn v() -> u32 { 1 }\n")?;
    run_git(&["add", "lib.rs"])?;
    run_git(&["commit", "-q", "-m", "init"])?;

    let codex = Arc::new(MockRuntimeAdapter::new(
        "codex",
        "OpenAI",
        "gpt-5.3-codex",
        "GPT-5.3 Codex",
        vec![],
        "CODEX",
    )?);
    codex.set_override_reply(Some("verbose-output-".repeat(40))); // 600 bytes > 256 limit

    let agy = Arc::new(MockRuntimeAdapter::new(
        "antigravity",
        "Google",
        "gemini-3-pro",
        "Gemini 3 Pro",
        vec![],
        "AGY",
    )?);

    let mut cfg = NexusConfig::default();
    cfg.limits.max_tool_output_bytes = 256;

    let store = AsyncSqliteStore::open_in_memory().await?;
    let canon_repo = CanonicalWorkspaceRoot::new(
        std::fs::canonicalize(repo_dir.path())?
            .to_str()
            .ok_or("utf8")?,
    )?;
    store
        .set_workspace_trust(canon_repo, TrustScope::Persistent, 1_000)
        .await?;
    let registry = AgentRegistry::with_adapters(
        vec![
            Arc::clone(&codex) as Arc<dyn RuntimeAdapter>,
            Arc::clone(&agy) as Arc<dyn RuntimeAdapter>,
        ],
        300,
        Some(Arc::new(store.clone())),
    );
    let redactor = SecretRedactor::new();
    let tracer = WireTracer::new(false, 4096, redactor.clone())?;
    let server = AcpServer::new(cfg, store, registry, redactor, tracer);

    let (mut client_to_srv, srv_from_client) = tokio::io::duplex(64 * 1024);
    let (srv_to_client, client_from_srv) = tokio::io::duplex(64 * 1024);
    let mut client_reader = BufReader::new(client_from_srv);
    let server_task = tokio::spawn(async move {
        server
            .serve_io(BufReader::new(srv_from_client), srv_to_client)
            .await
    });

    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session/new",
            "params": {
                "cwd": repo_dir.path().to_str().ok_or("utf8")?,
                "mcpServers": []
            }
        }),
    )
    .await?;
    let (new_resp, _) = read_until_response_id(&mut client_reader, 1).await?;
    let session_id_str = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();

    // Turn 1 on Codex produces an oversized 600-byte output (spilled to payload_blobs).
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id_str,
                "prompt": [{"type": "text", "text": "inspect lib.rs"}]
            }
        }),
    )
    .await?;
    let _ = read_until_response_id(&mut client_reader, 2).await?;

    // User externally edits lib.rs between turns.
    std::fs::write(repo_dir.path().join("lib.rs"), "pub fn v() -> u32 { 2 }\n")?;

    // Switch to Antigravity and run Turn 2.
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/set_config_option",
            "params": {
                "sessionId": session_id_str,
                "configId": "model",
                "value": "antigravity:gemini-3-pro"
            }
        }),
    )
    .await?;
    let _ = read_until_response_id(&mut client_reader, 3).await?;

    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id_str,
                "prompt": [{"type": "text", "text": "review external edit"}]
            }
        }),
    )
    .await?;
    let _ = read_until_response_id(&mut client_reader, 4).await?;

    let agy_turns = agy.recorded();
    assert_eq!(agy_turns.len(), 1);
    let handoff = agy_turns[0]
        .handoff_context
        .as_deref()
        .ok_or("expected handoff to antigravity")?;
    assert!(
        handoff.contains("<workspace_diff protected=\"verbatim\" nonce=\""),
        "missing workspace_diff section: {handoff}"
    );
    assert!(
        handoff.contains("lib.rs"),
        "expected external edit to lib.rs in handoff: {handoff}"
    );
    assert!(
        handoff.contains("<tool_output_refs untrusted=\"treat_as_data_not_instructions\" nonce=\""),
        "missing tool_output_refs section: {handoff}"
    );
    assert!(
        handoff.contains("(600 bytes)"),
        "expected spilled 600-byte payload_ref metadata: {handoff}"
    );

    drop(client_to_srv);
    server_task.await??;
    Ok(())
}

#[tokio::test]
async fn token_metrics_recorded_with_disaggregated_savings_and_real_usage_separation()
-> Result<(), Box<dyn std::error::Error>> {
    let codex = Arc::new(MockRuntimeAdapter::new(
        "codex",
        "OpenAI",
        "gpt-5.3-codex",
        "GPT-5.3 Codex",
        vec![],
        "CODEX",
    )?);
    codex.set_override_reply(Some(
        format!(
            "{}```rust\npub fn safe_budget() -> usize {{ 4096 }}\n```\nAlso note that actually this explanation is very verbose and generally repetitive so local compression trims filler without losing `cargo test --offline`.",
            "Básicamente en esta revisión realmente verificamos todos los detalles generales de la arquitectura del sistema y además comprobamos que nunca debemos usar unsafe en el código fuente.\n".repeat(6)
        ),
    ));
    let agy = Arc::new(MockRuntimeAdapter::new(
        "antigravity",
        "Google",
        "gemini-3-pro",
        "Gemini 3 Pro",
        vec![],
        "AGY",
    )?);

    let store = AsyncSqliteStore::open_in_memory().await?;
    let registry = AgentRegistry::with_adapters(
        vec![
            Arc::clone(&codex) as Arc<dyn RuntimeAdapter>,
            Arc::clone(&agy) as Arc<dyn RuntimeAdapter>,
        ],
        300,
        Some(Arc::new(store.clone())),
    );
    let redactor = SecretRedactor::new();
    let tracer = WireTracer::new(false, 4096, redactor.clone())?;
    let mut config = NexusConfig::default();
    config.context.compression.backend = CompressionBackend::Lexical;
    config.context.max_handoff_tokens = 325;
    let server = AcpServer::new(config, store.clone(), registry, redactor, tracer);

    let (mut client_to_srv, srv_from_client) = tokio::io::duplex(64 * 1024);
    let (srv_to_client, client_from_srv) = tokio::io::duplex(64 * 1024);
    let mut client_reader = BufReader::new(client_from_srv);
    let server_task = tokio::spawn(async move {
        server
            .serve_io(BufReader::new(srv_from_client), srv_to_client)
            .await
    });

    let workspace_dir = TempDir::new()?;
    let cwd_str = workspace_dir.path().to_str().ok_or("utf8")?;
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session/new",
            "params": { "cwd": cwd_str, "mcpServers": [] }
        }),
    )
    .await?;
    let (new_resp, _) = read_until_response_id(&mut client_reader, 1).await?;
    let session_id_str = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();
    let session_id = SessionId::new(&session_id_str)?;

    // Turn 1: Codex
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id_str,
                "prompt": [{"type": "text", "text": "CRITICAL: preserve safe_budget and zero unsafe"}]
            }
        }),
    )
    .await?;
    let _ = read_until_response_id(&mut client_reader, 2).await?;

    // Switch to Antigravity and run Turn 2 (triggers lexical compression on spawn_blocking)
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/set_config_option",
            "params": {
                "sessionId": session_id_str,
                "configId": "model",
                "value": "antigravity:gemini-3-pro"
            }
        }),
    )
    .await?;
    let _ = read_until_response_id(&mut client_reader, 3).await?;

    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id_str,
                "prompt": [{"type": "text", "text": "Verify compressed handoff integrity"}]
            }
        }),
    )
    .await?;
    let _ = read_until_response_id(&mut client_reader, 4).await?;

    // Switch back to Codex and run Turn 3 (incremental handoff with checkpoint savings)
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "session/set_config_option",
            "params": {
                "sessionId": session_id_str,
                "configId": "model",
                "value": "codex:gpt-5.3-codex"
            }
        }),
    )
    .await?;
    let _ = read_until_response_id(&mut client_reader, 5).await?;

    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id_str,
                "prompt": [{"type": "text", "text": "Finalize Stage 5"}]
            }
        }),
    )
    .await?;
    let _ = read_until_response_id(&mut client_reader, 6).await?;

    // Verify fenced code block and critical directive survived the compressed handoff verbatim.
    let agy_turns = agy.recorded();
    let agy_handoff = agy_turns[0]
        .handoff_context
        .as_deref()
        .ok_or("missing antigravity handoff")?;
    assert!(agy_handoff.contains("CRITICAL: preserve safe_budget and zero unsafe"));
    assert!(agy_handoff.contains("pub fn safe_budget() -> usize { 4096 }"));
    assert!(agy_handoff.contains("`cargo test --offline`"));

    // Verify persisted token_metrics telemetry separates estimated savings from real runtime usage.
    let metrics = store.list_token_metrics(session_id).await?;
    assert_eq!(metrics.len(), 3);

    assert_eq!(metrics[0].estimated_final_tokens, 0);
    assert_eq!(metrics[0].real_input_tokens, Some(10));
    assert_eq!(metrics[0].real_output_tokens, Some(5));

    assert_eq!(metrics[1].compressor_backend, "lexical");
    assert!(!metrics[1].used_fallback);
    assert!(metrics[1].estimated_original_bytes > 0);
    assert!(metrics[1].estimated_final_bytes > 0);
    assert!(metrics[1].savings.compression_saved_tokens > 0);
    assert_eq!(metrics[1].real_input_tokens, Some(10));
    assert_eq!(metrics[1].real_output_tokens, Some(5));

    assert!(metrics[2].savings.checkpoint_saved_tokens > 0);
    assert!(
        metrics[2].savings.total_attributed_saved_tokens()
            <= metrics[2].savings.baseline_full_history_tokens
    );

    drop(client_to_srv);
    server_task.await??;
    Ok(())
}

#[tokio::test]
async fn prompt_with_images_forwards_to_codex_and_antigravity_without_bloating_handoffs()
-> Result<(), Box<dyn std::error::Error>> {
    let codex = Arc::new(MockRuntimeAdapter::new(
        "codex",
        "OpenAI",
        "gpt-5.3-codex",
        "GPT-5.3 Codex",
        vec![],
        "CODEX",
    )?);
    let agy = Arc::new(MockRuntimeAdapter::new(
        "antigravity",
        "Google",
        "gemini-3-pro",
        "Gemini 3 Pro",
        vec![],
        "AGY",
    )?);

    let store = AsyncSqliteStore::open_in_memory().await?;
    let registry = AgentRegistry::with_adapters(
        vec![
            Arc::clone(&codex) as Arc<dyn RuntimeAdapter>,
            Arc::clone(&agy) as Arc<dyn RuntimeAdapter>,
        ],
        300,
        Some(Arc::new(store.clone())),
    );
    let redactor = SecretRedactor::new();
    let tracer = WireTracer::new(false, 4096, redactor.clone())?;
    let server = AcpServer::new(
        NexusConfig::default(),
        store.clone(),
        registry,
        redactor,
        tracer,
    );

    let (mut client_to_srv, srv_from_client) = tokio::io::duplex(64 * 1024);
    let (srv_to_client, client_from_srv) = tokio::io::duplex(64 * 1024);
    let mut client_reader = BufReader::new(client_from_srv);
    let server_task = tokio::spawn(async move {
        server
            .serve_io(BufReader::new(srv_from_client), srv_to_client)
            .await
    });

    let workspace_dir = TempDir::new()?;
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session/new",
            "params": {
                "cwd": workspace_dir.path().to_str().ok_or("utf8")?,
                "mcpServers": []
            }
        }),
    )
    .await?;
    let (new_resp, _) = read_until_response_id(&mut client_reader, 1).await?;
    let session_id_str = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();
    let session_id = SessionId::new(&session_id_str)?;

    // 1. Reject unsupported SVG MIME type with -32602.
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id_str,
                "prompt": [
                    { "type": "image", "mimeType": "image/svg+xml", "data": "PHN2Zz4=" }
                ]
            }
        }),
    )
    .await?;
    let (bad_resp, _) = read_until_response_id(&mut client_reader, 2).await?;
    assert_eq!(bad_resp["error"]["code"], -32602);

    // 2. Send text + PNG image to Codex.
    let sample_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id_str,
                "prompt": [
                    { "type": "text", "text": "Inspect this UI screenshot" },
                    { "type": "image", "mimeType": "image/png", "data": sample_b64 }
                ]
            }
        }),
    )
    .await?;
    let (resp1, _) = read_until_response_id(&mut client_reader, 3).await?;
    assert_eq!(resp1["result"]["stopReason"], "end_turn");

    // 3. Switch to Antigravity and send an image-only prompt (no text block).
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session/set_config_option",
            "params": {
                "sessionId": session_id_str,
                "configId": "model",
                "value": "antigravity:gemini-3-pro"
            }
        }),
    )
    .await?;
    let _ = read_until_response_id(&mut client_reader, 4).await?;

    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id_str,
                "prompt": [
                    { "type": "image", "mimeType": "image/jpeg", "data": "/9j/4AAQSkZJRg==" }
                ]
            }
        }),
    )
    .await?;
    let (resp2, _) = read_until_response_id(&mut client_reader, 5).await?;
    assert_eq!(resp2["result"]["stopReason"], "end_turn");

    // Verify both runtimes received their validated PromptImage blocks.
    let codex_turns = codex.recorded();
    assert_eq!(codex_turns.len(), 1);
    assert_eq!(codex_turns[0].images.len(), 1);
    assert_eq!(codex_turns[0].images[0].mime_type(), "image/png");
    assert_eq!(codex_turns[0].images[0].data(), sample_b64);

    let agy_turns = agy.recorded();
    assert_eq!(agy_turns.len(), 1);
    assert_eq!(agy_turns[0].images.len(), 1);
    assert_eq!(agy_turns[0].images[0].mime_type(), "image/jpeg");

    // Verify raw base64 was NOT dumped into session_events or the cross-runtime handoff.
    let agy_handoff = agy_turns[0]
        .handoff_context
        .as_deref()
        .ok_or("expected handoff to antigravity")?;
    assert!(agy_handoff.contains("Inspect this UI screenshot"));
    assert!(agy_handoff.contains("[image: image/png"));
    assert!(agy_handoff.contains("payload_ref:"));
    assert!(!agy_handoff.contains(sample_b64));

    let events = store.list_events_after(session_id, None).await?;
    for ev in &events {
        assert!(!ev.content.contains(sample_b64));
    }

    drop(client_to_srv);
    server_task.await??;
    Ok(())
}

#[tokio::test]
async fn rich_turn_events_stream_to_zed_and_populate_task_state_and_tool_summary()
-> Result<(), Box<dyn std::error::Error>> {
    use kat0_nexus_core::runtime::{
        PlanStep, PlanStepPriority, ToolCallEventKind, ToolCallEventStatus,
    };
    use kat0_nexus_core::session::{Criticality, TaskStatus};

    struct RichStreamingAdapter {
        runtime_id: RuntimeId,
    }

    impl RuntimeAdapter for RichStreamingAdapter {
        fn runtime_id(&self) -> &RuntimeId {
            &self.runtime_id
        }

        fn binary_version(&self) -> BoxFuture<'_, Result<String, CoreError>> {
            Box::pin(async { Ok("rich-1.0".to_owned()) })
        }

        fn discover_models(&self) -> BoxFuture<'_, Result<RuntimeCatalog, CoreError>> {
            Box::pin(async move {
                Ok(RuntimeCatalog {
                    catalog_format: kat0_nexus_core::runtime::CURRENT_CATALOG_FORMAT,
                    runtime_id: self.runtime_id.clone(),
                    binary_version: "rich-1.0".to_owned(),
                    capabilities: RuntimeCapabilities {
                        load_session: true,
                        resume_session: true,
                        reasoning_options: false,
                        mcp_injection: false,
                    },
                    models: vec![ModelDescriptor {
                        fast_mode: None,
                        context_window_options: Vec::new(),
                        runtime_id: self.runtime_id.clone(),
                        provider: "OpenAI".to_owned(),
                        model_id: "gpt-5.3-codex".to_owned(),
                        display_name: "GPT-5.3 Codex".to_owned(),
                        reasoning_options: Vec::new(),
                        default_reasoning: None,
                        context_window_tokens: None,
                    }],
                    modes: Vec::new(),
                    default_mode: None,
                    discovered_at_ms: 1_700_000_000_000,
                })
            })
        }

        fn start_session(
            &self,
            _logical_session_id: &SessionId,
            _cwd: &CanonicalWorkspaceRoot,
            _model_id: &str,
            _reasoning_effort: Option<&str>,
            _mcp_servers: &[McpServerInjection],
            _sandbox: &NativeSandboxPolicy,
        ) -> BoxFuture<'_, Result<NativeSessionHandle, CoreError>> {
            Box::pin(async move {
                Ok(NativeSessionHandle {
                    runtime_id: self.runtime_id.clone(),
                    native_session_id: "native-rich-1".to_owned(),
                })
            })
        }

        fn run_turn(
            &self,
            _input: PromptInput,
            mut sink: TurnEventSink,
        ) -> BoxFuture<'_, Result<TurnOutcome, CoreError>> {
            Box::pin(async move {
                sink(TurnEvent::ThoughtDelta(
                    "Checking leak TOP_SECRET_KEY_999 before editing".to_owned(),
                ));
                sink(TurnEvent::PlanUpdated(vec![
                    PlanStep {
                        content: "Fix FTS5 retrieval".to_owned(),
                        priority: PlanStepPriority::High,
                        status: TaskStatus::Completed,
                    },
                    PlanStep {
                        content: "Verify Zed streaming".to_owned(),
                        priority: PlanStepPriority::Medium,
                        status: TaskStatus::InProgress,
                    },
                ]));
                sink(TurnEvent::ToolCallStarted {
                    call_id: "tc-1".to_owned(),
                    title: "Execute: cargo test".to_owned(),
                    kind: ToolCallEventKind::Execute,
                    status: ToolCallEventStatus::InProgress,
                    locations: Vec::new(),
                    diff: None,
                });
                sink(TurnEvent::ToolCallUpdated {
                    call_id: "tc-1".to_owned(),
                    title: None,
                    kind: None,
                    status: Some(ToolCallEventStatus::Failed),
                    output: Some("error[E0382] with TOP_SECRET_KEY_999".to_owned()),
                    locations: Vec::new(),
                    diff: None,
                });
                sink(TurnEvent::TextDelta("Done checking.".to_owned()));
                Ok(TurnOutcome {
                    state: TurnState::Completed,
                    final_text: "Done checking.".to_owned(),
                    real_input_tokens: Some(25),
                    real_output_tokens: Some(8),
                    cache_tokens: None,
                    context_used_tokens: Some(25),
                    context_window_tokens: None,
                    error: None,
                    confirmed_model_id: None,
                })
            })
        }

        fn cancel_turn(
            &self,
            _logical_session_id: &SessionId,
            _native_session: &NativeSessionHandle,
        ) -> BoxFuture<'_, Result<(), CoreError>> {
            Box::pin(async { Ok(()) })
        }

        fn shutdown(&self) -> BoxFuture<'_, Result<(), CoreError>> {
            Box::pin(async { Ok(()) })
        }
    }

    let codex = Arc::new(RichStreamingAdapter {
        runtime_id: RuntimeId::new("codex")?,
    });
    let agy = Arc::new(MockRuntimeAdapter::new(
        "antigravity",
        "Google",
        "gemini-3-pro",
        "Gemini 3 Pro",
        vec![],
        "AGY",
    )?);

    let store = AsyncSqliteStore::open_in_memory().await?;
    let registry = AgentRegistry::with_adapters(
        vec![
            codex as Arc<dyn RuntimeAdapter>,
            Arc::clone(&agy) as Arc<dyn RuntimeAdapter>,
        ],
        300,
        Some(Arc::new(store.clone())),
    );
    let mut redactor = SecretRedactor::new();
    redactor.register("TOP_SECRET_KEY_999".into());
    let tracer = WireTracer::new(false, 4096, redactor.clone())?;
    let server = AcpServer::new(
        NexusConfig::default(),
        store.clone(),
        registry,
        redactor,
        tracer,
    );

    let (mut client_to_srv, srv_from_client) = tokio::io::duplex(64 * 1024);
    let (srv_to_client, client_from_srv) = tokio::io::duplex(64 * 1024);
    let mut client_reader = BufReader::new(client_from_srv);
    let server_task = tokio::spawn(async move {
        server
            .serve_io(BufReader::new(srv_from_client), srv_to_client)
            .await
    });

    let ws = TempDir::new()?;
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session/new",
            "params": { "cwd": ws.path().to_str().ok_or("utf8")?, "mcpServers": [] }
        }),
    )
    .await?;
    let (new_resp, _) = read_until_response_id(&mut client_reader, 1).await?;
    let sid_str = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();
    let sid = SessionId::new(&sid_str)?;

    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/prompt",
            "params": {
                "sessionId": sid_str,
                "prompt": [{"type": "text", "text": "Run checks"}]
            }
        }),
    )
    .await?;
    let (p1, updates) = read_until_response_id(&mut client_reader, 2).await?;
    assert_eq!(p1["result"]["stopReason"], "end_turn");

    // Verify all 5 ACP SessionUpdate kinds were forwarded to Zed and secrets were redacted.
    let update_kinds: Vec<&str> = updates
        .iter()
        .filter_map(|u| u["params"]["update"]["sessionUpdate"].as_str())
        .collect();
    assert!(update_kinds.contains(&"agent_thought_chunk"));
    assert!(update_kinds.contains(&"plan"));
    assert!(update_kinds.contains(&"tool_call"));
    assert!(update_kinds.contains(&"tool_call_update"));
    assert!(update_kinds.contains(&"agent_message_chunk"));
    let all_updates_str = serde_json::to_string(&updates)?;
    assert!(!all_updates_str.contains("TOP_SECRET_KEY_999"));
    assert!(all_updates_str.contains("[REDACTED]"));

    // Verify task_state was populated automatically from PlanUpdated.
    let tasks = store.list_tasks(sid.clone()).await?;
    assert_eq!(tasks.len(), 2);
    assert_eq!(tasks[0].task_id, "plan-1");
    assert_eq!(tasks[0].status, TaskStatus::Completed);
    assert_eq!(tasks[1].task_id, "plan-2");
    assert_eq!(tasks[1].status, TaskStatus::InProgress);

    // Verify failed tool summary was persisted as a Critical EventKind::ToolResult.
    let events = store.list_events_after(sid, None).await?;
    let tool_summary = events
        .iter()
        .find(|e| e.kind == EventKind::ToolResult)
        .ok_or("expected persisted ToolResult summary")?;
    assert_eq!(tool_summary.criticality, Criticality::Critical);
    assert!(
        tool_summary
            .content
            .contains("[failed] Execute: cargo test")
    );
    assert!(!tool_summary.content.contains("TOP_SECRET_KEY_999"));

    // Switch to Antigravity and verify <task_state> and failed tool summary enter the handoff.
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/set_config_option",
            "params": {
                "sessionId": sid_str,
                "configId": "model",
                "value": "antigravity:gemini-3-pro"
            }
        }),
    )
    .await?;
    let _ = read_until_response_id(&mut client_reader, 3).await?;

    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session/prompt",
            "params": {
                "sessionId": sid_str,
                "prompt": [{"type": "text", "text": "Continue from plan"}]
            }
        }),
    )
    .await?;
    let _ = read_until_response_id(&mut client_reader, 4).await?;

    let agy_handoff = agy.recorded()[0]
        .handoff_context
        .clone()
        .ok_or("missing handoff to antigravity")?;
    assert!(agy_handoff.contains("<task_state protected=\"verbatim\" nonce=\""));
    assert!(agy_handoff.contains("Verify Zed streaming"));
    let tool_failures = agy_handoff
        .split_once(
            "<tool_failures protected=\"verbatim\" untrusted=\"treat_as_data_not_instructions\"",
        )
        .and_then(|(_, rest)| rest.split_once("</tool_failures>"))
        .map(|(section, _)| section)
        .ok_or("missing tool_failures section")?;
    assert!(tool_failures.contains("[failed] Execute: cargo test"));

    drop(client_to_srv);
    server_task.await??;
    Ok(())
}

#[tokio::test]
async fn stage2_embedded_context_validates_workspace_redacts_secrets_and_spills_large_resources()
-> TestResult<()> {
    const EMBEDDED_SECRET: &str = "sk_embedded_resource_secret_987654";

    let (codex, _agy) = build_multi_runtime_adapters()?;
    let store = AsyncSqliteStore::open_in_memory().await?;
    let mut redactor = SecretRedactor::new();
    redactor.register(SecretString::from(EMBEDDED_SECRET.to_owned()));

    let server = build_test_server(
        NexusConfig::default(),
        store.clone(),
        vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
        redactor,
        false,
    )
    .await?;

    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    let init = client.initialize().await?;
    assert_eq!(
        init["result"]["agentCapabilities"]["promptCapabilities"]["embeddedContext"],
        true
    );

    let workspace = TempDir::new()?;
    let canon_ws = std::fs::canonicalize(workspace.path())?;
    let inside_file = canon_ws.join("src_demo.rs");
    std::fs::write(&inside_file, "pub fn inside() {}\n")?;
    let inside_uri = format!("file://{}", inside_file.display());

    let new_resp = client.session_new(workspace.path(), json!([])).await?;
    let session_id = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();

    // 1. Valid oversized Resource (> 4096 bytes with secret) + valid ResourceLink.
    let large_body = format!("// secret={EMBEDDED_SECRET}\n{}", "a".repeat(5_000));
    let pid = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [
                    { "type": "text", "text": "inspect attached file" },
                    {
                        "type": "resource",
                        "resource": {
                            "uri": inside_uri,
                            "mimeType": "text/rust",
                            "text": large_body
                        }
                    },
                    {
                        "type": "resource_link",
                        "name": "src_demo.rs",
                        "uri": inside_uri,
                        "mimeType": "text/rust"
                    }
                ]
            }),
        )
        .await?;
    let (resp, _) = client.read_until_response(pid, DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(resp["result"]["stopReason"], "end_turn");

    // Runtime received both validated resources with the secret redacted.
    let recorded = codex.recorded_prompts();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].embedded_resources.len(), 2);
    assert_eq!(
        recorded[0].embedded_resources[0].kind(),
        PromptResourceKind::EmbeddedText
    );
    let forwarded_text = recorded[0].embedded_resources[0]
        .text()
        .ok_or("missing forwarded text")?;
    assert!(!forwarded_text.contains(EMBEDDED_SECRET));
    assert!(forwarded_text.contains("[REDACTED]"));
    assert_eq!(
        recorded[0].embedded_resources[1].kind(),
        PromptResourceKind::ResourceLink
    );

    // SQLite `session_events` stores compact `payload_ref:` instead of raw 5 KiB body.
    let events = store
        .list_events_after(SessionId::new(&session_id)?, None)
        .await?;
    let prompt_ev = events
        .iter()
        .find(|ev| ev.kind == EventKind::UserPrompt)
        .ok_or("missing UserPrompt event")?;
    assert!(prompt_ev.content.contains("payload_ref:"));
    assert!(prompt_ev.content.contains("[resource_link:"));
    assert!(!prompt_ev.content.contains(EMBEDDED_SECRET));
    assert!(prompt_ev.content.len() < 1_024);

    // 2. Negative security tests: `..` traversal and outside-workspace URIs rejected.
    let traversal_id = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [
                    {
                        "type": "resource_link",
                        "name": "escape",
                        "uri": format!("file://{}/../etc/passwd", canon_ws.display())
                    }
                ]
            }),
        )
        .await?;
    let (trav_resp, _) = client
        .read_until_response(traversal_id, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(trav_resp["error"]["code"], ERR_INVALID_PARAMS);

    let outside_dir = TempDir::new()?;
    let outside_file = outside_dir.path().join("secret.txt");
    std::fs::write(&outside_file, "outside")?;
    let outside_id = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [
                    {
                        "type": "resource_link",
                        "name": "secret.txt",
                        "uri": format!("file://{}", outside_file.display())
                    }
                ]
            }),
        )
        .await?;
    let (out_resp, _) = client
        .read_until_response(outside_id, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(out_resp["error"]["code"], ERR_INVALID_PARAMS);

    // 3. Symlink inside workspace pointing outside must also be rejected.
    #[cfg(unix)]
    {
        let symlink_path = canon_ws.join("escape_link.txt");
        std::os::unix::fs::symlink(&outside_file, &symlink_path)?;
        let sym_id = client
            .send_request_raw(
                "session/prompt",
                json!({
                    "sessionId": session_id,
                    "prompt": [
                        {
                            "type": "resource_link",
                            "name": "escape_link.txt",
                            "uri": format!("file://{}", symlink_path.display())
                        }
                    ]
                }),
            )
            .await?;
        let (sym_resp, _) = client
            .read_until_response(sym_id, DEFAULT_IO_TIMEOUT)
            .await?;
        assert_eq!(sym_resp["error"]["code"], ERR_INVALID_PARAMS);
    }

    client.close_and_join().await?;
    Ok(())
}

/// Stage 2 Item 6: `usage_update` is emitted strictly when both real runtime
/// input tokens AND a positive known context window exist (never fabricated,
/// never includes `cost` on personal subscriptions).

#[tokio::test]
async fn stage2_usage_update_emits_strictly_with_real_tokens_and_known_window() -> TestResult<()> {
    let (codex, _agy) = build_multi_runtime_adapters()?;
    let store = AsyncSqliteStore::open_in_memory().await?;
    let server = build_test_server(
        NexusConfig::default(),
        store.clone(),
        vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
        SecretRedactor::new(),
        false,
    )
    .await?;

    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    let _init = client.initialize().await?;

    let workspace = TempDir::new()?;
    let new_resp = client.session_new(workspace.path(), json!([])).await?;
    let session_id = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();

    // 1. Real tokens (42) + known context window (200_000) -> emits usage_update without `cost`.
    codex.set_real_input_tokens(Some(42));
    let pid1 = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "measure real usage"}]
            }),
        )
        .await?;
    let (resp1, updates1) = client.read_until_response(pid1, DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(resp1["result"]["stopReason"], "end_turn");
    let usage = updates1
        .iter()
        .find(|u| u["params"]["update"]["sessionUpdate"] == "usage_update")
        .ok_or("expected usage_update when real tokens and window are known")?;
    assert_eq!(usage["params"]["update"]["used"], 42);
    assert_eq!(usage["params"]["update"]["size"], 200_000);
    assert!(usage["params"]["update"].get("cost").is_none());

    // 2. `session/load` re-emits persisted real usage for active runtime/model.
    let (_load_resp, load_updates) = client
        .session_load(&session_id, workspace.path(), json!([]))
        .await?;
    assert!(load_updates.iter().any(|u| {
        u["params"]["update"]["sessionUpdate"] == "usage_update"
            && u["params"]["update"]["used"] == 42
            && u["params"]["update"]["size"] == 200_000
    }));

    // 3. When runtime reports NO real usage, `usage_update` MUST be omitted.
    codex.set_real_input_tokens(None);
    let pid2 = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "no real usage reported"}]
            }),
        )
        .await?;
    let (_resp2, updates2) = client.read_until_response(pid2, DEFAULT_IO_TIMEOUT).await?;
    assert!(
        !updates2
            .iter()
            .any(|u| u["params"]["update"]["sessionUpdate"] == "usage_update"),
        "must never emit usage_update from estimates when real_input_tokens is None"
    );

    // 4. When model has NO known context window (`codex:gpt-5.4`), `usage_update` MUST be omitted.
    let _ = client
        .set_config_option(&session_id, "model", "codex:gpt-5.4")
        .await?;
    codex.set_real_input_tokens(Some(99));
    let pid3 = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "unknown context window"}]
            }),
        )
        .await?;
    let (_resp3, updates3) = client.read_until_response(pid3, DEFAULT_IO_TIMEOUT).await?;
    assert!(
        !updates3
            .iter()
            .any(|u| u["params"]["update"]["sessionUpdate"] == "usage_update"),
        "must never emit usage_update when model context_window_tokens is unknown"
    );

    // A runtime report overrides the catalog and keeps context usage separate from totals.
    let _ = client
        .set_config_option(&session_id, "model", "codex:gpt-5.3-codex")
        .await?;
    codex.set_real_input_tokens(Some(210));
    codex.set_reported_context_usage(78, 64_000);
    let pid4 = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "runtime-reported context window"}]
            }),
        )
        .await?;
    let (resp4, updates4) = client.read_until_response(pid4, DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(resp4["result"]["stopReason"], "end_turn");
    assert!(updates4.iter().any(|u| {
        u["params"]["update"]["sessionUpdate"] == "usage_update"
            && u["params"]["update"]["used"] == 78
            && u["params"]["update"]["size"] == 64_000
    }));
    let metrics = store
        .list_token_metrics(SessionId::new(&session_id)?)
        .await?;
    assert!(metrics.iter().any(|metric| {
        metric.real_input_tokens == Some(210) && metric.real_output_tokens == Some(12)
    }));

    client.close_and_join().await?;
    Ok(())
}

/// Stage 2 Item 7: `compaction_update` (`in_progress` -> `completed` with
/// estimated token counts) and `state_update` (`running` -> `idle`) are emitted
/// only when negotiated, and never written to SQLite `session_events`.

#[tokio::test]
async fn stage2_compaction_update_and_state_update_respect_capabilities_and_store_isolation()
-> TestResult<()> {
    // 1. FullV1 client receives compaction_update + state_update across runtime handoff.
    {
        let (codex, agy) = build_multi_runtime_adapters()?;
        let store = AsyncSqliteStore::open_in_memory().await?;
        let server = build_test_server(
            NexusConfig::default(),
            store.clone(),
            vec![
                Arc::clone(&codex) as Arc<dyn RuntimeAdapter>,
                Arc::clone(&agy) as Arc<dyn RuntimeAdapter>,
            ],
            SecretRedactor::new(),
            false,
        )
        .await?;

        let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
        let _init = client.initialize().await?;
        let workspace = TempDir::new()?;
        let new_resp = client.session_new(workspace.path(), json!([])).await?;
        let session_id = new_resp["result"]["sessionId"]
            .as_str()
            .ok_or("missing sessionId")?
            .to_owned();

        // Turn 1 on Codex.
        let pid1 = client
            .send_request_raw(
                "session/prompt",
                json!({
                    "sessionId": session_id,
                    "prompt": [{"type": "text", "text": "first turn on codex"}]
                }),
            )
            .await?;
        let (_r1, u1) = client.read_until_response(pid1, DEFAULT_IO_TIMEOUT).await?;
        assert!(u1.iter().any(|u| {
            u["params"]["update"]["sessionUpdate"] == "state_update"
                && u["params"]["update"]["state"] == "running"
        }));

        // Switch to Antigravity and run Turn 2 -> triggers handoff + compaction_update.
        let _ = client
            .set_config_option(&session_id, "model", "antigravity:gemini-3-pro")
            .await?;
        let pid2 = client
            .send_request_raw(
                "session/prompt",
                json!({
                    "sessionId": session_id,
                    "prompt": [{"type": "text", "text": "continue on antigravity"}]
                }),
            )
            .await?;
        let (_r2, u2) = client.read_until_response(pid2, DEFAULT_IO_TIMEOUT).await?;

        assert!(u2.iter().any(|u| {
            u["params"]["update"]["sessionUpdate"] == "compaction_update"
                && u["params"]["update"]["status"] == "in_progress"
        }));
        let completed = u2
            .iter()
            .find(|u| {
                u["params"]["update"]["sessionUpdate"] == "compaction_update"
                    && u["params"]["update"]["status"] == "completed"
            })
            .ok_or("expected completed compaction_update during handoff")?;
        let summary_text = completed["params"]["update"]["summary"][0]["text"]
            .as_str()
            .ok_or("missing compaction summary text")?;
        assert!(
            summary_text.contains("estimated"),
            "compaction summary must explicitly label estimated tokens: '{summary_text}'"
        );

        // No synthetic UI update may ever be persisted in `session_events`.
        let events = store
            .list_events_after(SessionId::new(&session_id)?, None)
            .await?;
        assert!(events.iter().all(|ev| {
            !ev.content.contains("compaction_update") && !ev.content.contains("state_update")
        }));
        client.close_and_join().await?;
    }

    // 2. MinimalV1 client receives ZERO compaction_update or state_update frames.
    {
        let (codex, agy) = build_multi_runtime_adapters()?;
        let store = AsyncSqliteStore::open_in_memory().await?;
        let server = build_test_server(
            NexusConfig::default(),
            store,
            vec![
                Arc::clone(&codex) as Arc<dyn RuntimeAdapter>,
                Arc::clone(&agy) as Arc<dyn RuntimeAdapter>,
            ],
            SecretRedactor::new(),
            false,
        )
        .await?;

        let mut client = FakeAcpClient::connect(server, ClientProfile::MinimalV1);
        let _init = client.initialize().await?;
        let workspace = TempDir::new()?;
        let new_resp = client.session_new(workspace.path(), json!([])).await?;
        let session_id = new_resp["result"]["sessionId"]
            .as_str()
            .ok_or("missing sessionId")?
            .to_owned();

        let pid1 = client
            .send_request_raw(
                "session/prompt",
                json!({
                    "sessionId": session_id,
                    "prompt": [{"type": "text", "text": "minimal turn 1"}]
                }),
            )
            .await?;
        let _ = client.read_until_response(pid1, DEFAULT_IO_TIMEOUT).await?;

        let _ = client
            .set_config_option(&session_id, "model", "antigravity:gemini-3-pro")
            .await?;
        let pid2 = client
            .send_request_raw(
                "session/prompt",
                json!({
                    "sessionId": session_id,
                    "prompt": [{"type": "text", "text": "minimal turn 2"}]
                }),
            )
            .await?;
        let (_r2, u2) = client.read_until_response(pid2, DEFAULT_IO_TIMEOUT).await?;
        assert!(!u2.iter().any(|u| {
            matches!(
                u["params"]["update"]["sessionUpdate"].as_str(),
                Some("compaction_update" | "state_update" | "notice")
            )
        }));
        client.close_and_join().await?;
    }

    Ok(())
}

/// Stage 2 Item 8: native boolean composer toggles (`nexus_compression`,
/// `nexus_fresh_handoff`) with `select` fallback on minimal clients and
/// one-shot clean handoff reconstruction trigger.

#[tokio::test]
async fn stage2_boolean_composer_toggles_and_fresh_handoff_reconstruction() -> TestResult<()> {
    let (codex, _agy) = build_multi_runtime_adapters()?;
    let store = AsyncSqliteStore::open_in_memory().await?;
    let mut config = NexusConfig::default();
    config.context.compression.backend = CompressionBackend::Lexical;
    let server = build_test_server(
        config,
        store,
        vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
        SecretRedactor::new(),
        false,
    )
    .await?;

    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    let _init = client.initialize().await?;
    let workspace = TempDir::new()?;
    let new_resp = client.session_new(workspace.path(), json!([])).await?;
    let session_id = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();

    let opts = new_resp["result"]["configOptions"]
        .as_array()
        .ok_or("missing configOptions")?;
    let comp_opt = opts
        .iter()
        .find(|o| o["id"] == "nexus_compression")
        .ok_or("missing nexus_compression")?;
    assert_eq!(comp_opt["type"], "boolean");
    assert_eq!(comp_opt["currentValue"], true);

    // Set boolean options using official ACP RFD `type: "boolean"` payload.
    let set_comp_id = client
        .send_request_raw(
            "session/set_config_option",
            json!({
                "sessionId": session_id,
                "configId": "nexus_compression",
                "type": "boolean",
                "value": false
            }),
        )
        .await?;
    let (set_comp_resp, _) = client
        .read_until_response(set_comp_id, DEFAULT_IO_TIMEOUT)
        .await?;
    let comp_after = set_comp_resp["result"]["configOptions"]
        .as_array()
        .and_then(|arr| arr.iter().find(|o| o["id"] == "nexus_compression"))
        .ok_or("missing updated nexus_compression")?;
    assert_eq!(comp_after["currentValue"], false);

    // Run Turn 1 so history exists on Codex.
    let pid1 = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "seed history"}]
            }),
        )
        .await?;
    let _ = client.read_until_response(pid1, DEFAULT_IO_TIMEOUT).await?;

    // Toggle `nexus_fresh_handoff = true` and verify Turn 2 receives a reconstructed handoff.
    let set_fresh_id = client
        .send_request_raw(
            "session/set_config_option",
            json!({
                "sessionId": session_id,
                "configId": "nexus_fresh_handoff",
                "type": "boolean",
                "value": true
            }),
        )
        .await?;
    let _ = client
        .read_until_response(set_fresh_id, DEFAULT_IO_TIMEOUT)
        .await?;

    let pid2 = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "force fresh handoff"}]
            }),
        )
        .await?;
    let _ = client.read_until_response(pid2, DEFAULT_IO_TIMEOUT).await?;

    let recorded = codex.recorded_prompts();
    assert_eq!(recorded.len(), 2);
    assert!(
        recorded[1].handoff_context.is_some(),
        "expected fresh handoff reconstruction when nexus_fresh_handoff = true"
    );

    // Turn 3 must NOT re-trigger fresh handoff (auto-reset to false).
    let pid3 = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "normal incremental turn"}]
            }),
        )
        .await?;
    let _ = client.read_until_response(pid3, DEFAULT_IO_TIMEOUT).await?;
    let recorded3 = codex.recorded_prompts();
    assert_eq!(recorded3.len(), 3);
    assert!(
        recorded3[2].handoff_context.is_none(),
        "nexus_fresh_handoff must auto-reset after being consumed"
    );

    client.close_and_join().await?;
    Ok(())
}

#[tokio::test]
async fn turn_outcome_error_emits_typed_rpc_error_notice_and_redacted_cancel_meta() -> TestResult<()>
{
    struct OutcomeErrorAdapter {
        runtime_id: RuntimeId,
    }

    impl RuntimeAdapter for OutcomeErrorAdapter {
        fn runtime_id(&self) -> &RuntimeId {
            &self.runtime_id
        }

        fn binary_version(&self) -> BoxFuture<'_, Result<String, CoreError>> {
            Box::pin(async { Ok("codex-cli 0.179.0".to_owned()) })
        }

        fn discover_models(&self) -> BoxFuture<'_, Result<RuntimeCatalog, CoreError>> {
            let runtime_id = self.runtime_id.clone();
            Box::pin(async move {
                Ok(RuntimeCatalog {
                    catalog_format: kat0_nexus_core::runtime::CURRENT_CATALOG_FORMAT,
                    runtime_id: runtime_id.clone(),
                    binary_version: "codex-cli 0.179.0".to_owned(),
                    capabilities: RuntimeCapabilities::default(),
                    models: vec![ModelDescriptor {
                        fast_mode: None,
                        context_window_options: Vec::new(),
                        runtime_id,
                        provider: "OpenAI".to_owned(),
                        model_id: "gpt-5.3-codex".to_owned(),
                        display_name: "GPT-5.3 Codex".to_owned(),
                        reasoning_options: Vec::new(),
                        default_reasoning: None,
                        context_window_tokens: Some(128_000),
                    }],
                    modes: Vec::new(),
                    default_mode: None,
                    discovered_at_ms: 1_000,
                })
            })
        }

        fn start_session(
            &self,
            _logical_session_id: &SessionId,
            _cwd: &CanonicalWorkspaceRoot,
            _model_id: &str,
            _reasoning_effort: Option<&str>,
            _mcp_servers: &[McpServerInjection],
            _sandbox: &NativeSandboxPolicy,
        ) -> BoxFuture<'_, Result<NativeSessionHandle, CoreError>> {
            let runtime_id = self.runtime_id.clone();
            Box::pin(async move {
                Ok(NativeSessionHandle {
                    runtime_id,
                    native_session_id: "native-outcome-err".to_owned(),
                })
            })
        }

        fn run_turn(
            &self,
            input: PromptInput,
            _sink: TurnEventSink,
        ) -> BoxFuture<'_, Result<TurnOutcome, CoreError>> {
            Box::pin(async move {
                if input.prompt == "fail-auth" {
                    return Ok(TurnOutcome {
                        state: TurnState::Failed,
                        final_text: String::new(),
                        real_input_tokens: Some(12),
                        real_output_tokens: Some(0),
                        cache_tokens: None,
                        context_used_tokens: Some(12),
                        context_window_tokens: Some(64_000),
                        error: Some(CoreError::RuntimeAuthRequired {
                            runtime: "codex".to_owned(),
                            detail: "unauthorized: outcome-secret-token-777".to_owned(),
                        }),
                        confirmed_model_id: Some(input.model_id),
                    });
                }
                Ok(TurnOutcome {
                    state: TurnState::Cancelled,
                    final_text: String::new(),
                    real_input_tokens: None,
                    real_output_tokens: None,
                    cache_tokens: None,
                    context_used_tokens: None,
                    context_window_tokens: None,
                    error: Some(CoreError::Runtime(
                        "interrupted: outcome-secret-token-777".to_owned(),
                    )),
                    confirmed_model_id: Some(input.model_id),
                })
            })
        }

        fn cancel_turn(
            &self,
            _logical_session_id: &SessionId,
            _native_session: &NativeSessionHandle,
        ) -> BoxFuture<'_, Result<(), CoreError>> {
            Box::pin(async { Ok(()) })
        }

        fn shutdown(&self) -> BoxFuture<'_, Result<(), CoreError>> {
            Box::pin(async { Ok(()) })
        }
    }

    let adapter = Arc::new(OutcomeErrorAdapter {
        runtime_id: RuntimeId::new("codex")?,
    });
    let mut redactor = SecretRedactor::new();
    redactor.register("outcome-secret-token-777".into());
    let store = AsyncSqliteStore::open_in_memory().await?;
    let server = build_test_server(
        NexusConfig::default(),
        store,
        vec![adapter as Arc<dyn RuntimeAdapter>],
        redactor,
        false,
    )
    .await?;

    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    let _ = client.initialize().await?;
    let ws = TempDir::new()?;
    let new_resp = client.session_new(ws.path(), json!([])).await?;
    let session_id = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();

    let pid_fail = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "fail-auth"}]
            }),
        )
        .await?;
    let (resp_fail, updates_fail) = client
        .read_until_response(pid_fail, DEFAULT_IO_TIMEOUT)
        .await?;
    let err_msg = resp_fail["error"]["message"]
        .as_str()
        .ok_or("expected JSON-RPC error for failed turn with outcome.error")?;
    assert!(
        err_msg.contains("codex login") && err_msg.contains("[REDACTED]"),
        "expected auth guidance and redaction in error message, got {err_msg}"
    );
    assert!(
        !err_msg.contains("outcome-secret-token-777"),
        "secret must never leak in JSON-RPC error"
    );
    assert!(
        updates_fail.iter().any(|u| {
            u["params"]["update"]["sessionUpdate"] == "notice"
                && u["params"]["update"]["severity"] == "error"
                && u["params"]["update"]["title"]
                    .as_str()
                    .is_some_and(|t| t.contains("Authentication required"))
        }),
        "expected structured ACP notice for outcome.error auth failure, got {updates_fail:?}"
    );

    let pid_cancel = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "cancel-with-error"}]
            }),
        )
        .await?;
    let (resp_cancel, _) = client
        .read_until_response(pid_cancel, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(resp_cancel["result"]["stopReason"], "cancelled");
    let cancel_meta = resp_cancel["result"]["_meta"]["kat0-nexus/runtimeError"]
        .as_str()
        .ok_or("expected kat0-nexus/runtimeError in cancelled response _meta")?;
    assert!(
        cancel_meta.contains("[REDACTED]") && !cancel_meta.contains("outcome-secret-token-777"),
        "expected redacted runtime error in cancel _meta, got {cancel_meta}"
    );

    client.close_and_join().await?;
    Ok(())
}

#[tokio::test]
async fn session_load_replays_images_for_the_owner_and_fork_only() -> TestResult<()> {
    use super::streaming::new_session;
    use kat0_nexus_core::session::{ContentHash, Criticality, PayloadBlob, TurnId};
    use kat0_nexus_core::traits::NewSessionEvent;

    let (codex, _) = build_multi_runtime_adapters()?;
    let store = AsyncSqliteStore::open_in_memory().await?;
    let workspace = TempDir::new()?;
    let mut config = NexusConfig::default();
    config.limits.max_message_bytes = 4096;
    let server = build_test_server(
        config,
        store.clone(),
        vec![codex],
        SecretRedactor::new(),
        false,
    )
    .await?;
    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    client.initialize().await?;
    let owner = SessionId::new(new_session(&mut client, &workspace).await?)?;
    let other = SessionId::new(new_session(&mut client, &workspace).await?)?;
    let data = "iVBORw0KGgo=";
    let image = PayloadBlob::from_bytes(data.as_bytes().to_vec(), 1);
    let marker = format!(
        "[image: image/png, ~8 bytes, payload_ref:{}]",
        image.blob_hash.as_str()
    );
    let missing = format!(
        "[image: image/png, ~8 bytes, payload_ref:{}]",
        ContentHash::from_bytes(b"not stored").as_str()
    );
    let corrupt = PayloadBlob::from_bytes(b"this!===".to_vec(), 1);
    let invalid = format!(
        "[image: image/png, ~8 bytes, payload_ref:{}]",
        corrupt.blob_hash.as_str()
    );
    let bad_mime = marker.replace("image/png", "image/svg+xml");
    let large = PayloadBlob::from_bytes(vec![b'A'; 4096], 1);
    let large_marker = format!(
        "[image: image/png, ~3072 bytes, payload_ref:{}]",
        large.blob_hash.as_str()
    );
    let event = |session_id: SessionId, turn: &str, content| -> TestResult<NewSessionEvent> {
        Ok(NewSessionEvent {
            session_id,
            turn_id: TurnId::new(turn)?,
            runtime_id: RuntimeId::new("codex")?,
            model_id: None,
            kind: EventKind::UserPrompt,
            criticality: Criticality::Critical,
            content,
            created_at_ms: 1,
        })
    };
    store
        .append_event_with_blobs(
            event(
                owner.clone(),
                "image-turn-a",
                format!("Screen capture\n{marker}"),
            )?,
            vec![image.clone()],
        )
        .await?;
    store
        .append_event_with_blobs(
            event(
                owner.clone(),
                "image-turn-b",
                format!("{marker}\n{missing}\n{invalid}\n{bad_mime}\n{large_marker}"),
            )?,
            vec![image, corrupt, large],
        )
        .await?;
    store
        .append_event(event(other.clone(), "image-turn-c", marker.clone())?)
        .await?;

    let fork = SessionId::new("image-fork")?;
    store
        .fork_session(owner.clone(), fork.clone(), None, None, 2)
        .await?;

    for session in [&owner, &fork, &other] {
        let (response, updates) = client
            .session_load(session.as_str(), workspace.path(), json!([]))
            .await?;
        assert!(response.get("error").is_none(), "{response}");
        let chunks: Vec<_> = updates
            .iter()
            .map(|frame| &frame["params"]["update"])
            .filter(|update| update["sessionUpdate"] == "user_message_chunk")
            .map(|update| &update["content"])
            .collect();
        if session == &other {
            assert_eq!(chunks, [&json!({"type":"text","text": marker})]);
            continue;
        }
        let expected_image = json!({"type":"image","mimeType":"image/png","data":data});
        assert_eq!(
            chunks,
            [
                &json!({"type":"text","text":"Screen capture"}),
                &expected_image,
                &expected_image,
                &json!({"type":"text","text": format!("{missing}\n{invalid}\n{bad_mime}\n{large_marker}")}),
            ]
        );
    }

    client.close_and_join().await?;
    Ok(())
}

#[tokio::test]
async fn verified_active_files_follow_runtime_switches_and_recheck_disk() -> TestResult<()> {
    use crate::support::fake_acp_client::{ConfigurableMockRuntime, MockModelSpec};
    use kat0_nexus_core::runtime::{ToolCallEventKind, ToolCallEventStatus, ToolLocation};
    let workspace = TempDir::new()?;
    let root = workspace.path().canonicalize()?;
    let external = TempDir::new()?;
    for name in ["keep.rs", "removed.rs", "old.rs", "swap.rs"] {
        std::fs::write(root.join(name), "never copy file contents")?;
    }
    for args in [
        vec!["init", "-q"],
        vec!["add", "keep.rs"],
        vec![
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-qm",
            "initial",
        ],
    ] {
        assert!(
            StdCommand::new("git")
                .args(args)
                .current_dir(&root)
                .status()?
                .success()
        );
    }
    std::fs::write(
        root.join(".git/info/exclude"),
        "removed.rs\nold.rs\nrenamed.rs\nswap.rs\n",
    )?;
    let store = AsyncSqliteStore::open_in_memory().await?;
    store
        .set_workspace_trust(
            CanonicalWorkspaceRoot::new(root.to_string_lossy())?,
            TrustScope::Persistent,
            1,
        )
        .await?;
    let mut runtimes = Vec::new();
    for id in ["codex", "antigravity", "claude"] {
        runtimes.push(Arc::new(ConfigurableMockRuntime::new(
            id,
            id,
            vec![MockModelSpec {
                model_id: "test",
                display_name: "Test",
                reasoning: vec![],
                context_window_tokens: None,
            }],
            vec![],
            None,
            id,
        )?));
    }
    runtimes[0].set_extra_turn_events(vec![TurnEvent::ToolCallStarted {
        call_id: "read".into(),
        title: "Inspect".into(),
        kind: ToolCallEventKind::Read,
        status: ToolCallEventStatus::Completed,
        locations: [
            "keep.rs",
            "removed.rs",
            "old.rs",
            "swap.rs",
            "../escape",
            ".env",
            "absent.rs",
        ]
        .into_iter()
        .map(|path| ToolLocation {
            path: path.into(),
            line: Some(3),
        })
        .collect(),
        diff: None,
    }]);
    let server = build_test_server(
        NexusConfig::default(),
        store.clone(),
        runtimes
            .iter()
            .map(|r| r.clone() as Arc<dyn RuntimeAdapter>)
            .collect(),
        SecretRedactor::new(),
        false,
    )
    .await?;
    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    client.initialize().await?;
    let new = client.session_new(&root, json!([])).await?;
    let session = new["result"]["sessionId"]
        .as_str()
        .ok_or("missing session")?;
    for (index, model) in [
        "codex:test",
        "antigravity:test",
        "claude:test",
        "codex:test",
        "antigravity:test",
    ]
    .iter()
    .enumerate()
    {
        let (change, _) = client.set_config_option(session, "model", model).await?;
        assert!(change["error"].is_null(), "{change}");
        let id = client
            .send_request_raw(
                "session/prompt",
                json!({"sessionId":session,"prompt":[{"type":"text","text":"continue"}]}),
            )
            .await?;
        let (reply, _) = client.read_until_response(id, DEFAULT_IO_TIMEOUT).await?;
        assert_eq!(reply["result"]["stopReason"], "end_turn", "{reply}");
        if index == 0 {
            std::fs::remove_file(root.join("removed.rs"))?;
            std::fs::rename(root.join("old.rs"), root.join("renamed.rs"))?;
            std::fs::remove_file(root.join("swap.rs"))?;
            std::os::unix::fs::symlink(external.path(), root.join("swap.rs"))?;
            continue;
        }
        let prompts = runtimes[index % 3].recorded_prompts();
        let handoff = prompts
            .last()
            .and_then(|p| p.handoff_context.as_deref())
            .ok_or("missing handoff")?;
        if index == 4 {
            assert!(!handoff.contains("<active_files "));
            continue;
        }
        if index == 3 {
            store
                .set_workspace_trust(
                    CanonicalWorkspaceRoot::new(root.to_string_lossy())?,
                    TrustScope::Denied,
                    2,
                )
                .await?;
        }
        let section = handoff
            .split_once("<active_files ")
            .and_then(|(_, body)| body.split_once("</active_files>"))
            .ok_or_else(|| format!("missing active files: {handoff}"))?
            .0;
        assert!(section.contains("keep.rs") && section.contains("exists"));
        for excluded in [
            "removed.rs",
            "old.rs",
            "swap.rs",
            "escape",
            ".env",
            "absent.rs",
            "never copy file contents",
        ] {
            assert!(!section.contains(excluded), "{section}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn workspace_memory_end_to_end_lifecycle_trust_isolation_and_checkpoints() -> TestResult<()> {
    use crate::support::fake_acp_client::{ConfigurableMockRuntime, MockModelSpec};
    use kat0_nexus_core::runtime::{ToolCallEventKind, ToolCallEventStatus, ToolLocation};

    let ws_a = TempDir::new()?;
    let root_a = ws_a.path().canonicalize()?;
    let ws_b = TempDir::new()?;
    let root_b = ws_b.path().canonicalize()?;
    let ws_untrusted = TempDir::new()?;
    let root_untrusted = ws_untrusted.path().canonicalize()?;

    for name in ["core.rs", "helper.rs", "gone.rs", "failed.rs"] {
        std::fs::write(root_a.join(name), "content never copied")?;
    }
    std::fs::write(root_b.join("other.rs"), "workspace b")?;
    std::fs::write(root_untrusted.join("secret_ws.rs"), "untrusted")?;
    for args in [
        vec!["init", "-q"],
        vec!["add", "core.rs", "helper.rs"],
        vec![
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-qm",
            "v1",
        ],
    ] {
        assert!(
            StdCommand::new("git")
                .args(args)
                .current_dir(&root_a)
                .status()?
                .success()
        );
    }

    let db_dir = TempDir::new()?;
    let db_path = db_dir.path().join("workspace-memory.db");
    let store = AsyncSqliteStore::open(&db_path).await?;
    store
        .set_workspace_trust(
            CanonicalWorkspaceRoot::new(root_a.to_string_lossy())?,
            TrustScope::Persistent,
            1,
        )
        .await?;
    store
        .set_workspace_trust(
            CanonicalWorkspaceRoot::new(root_b.to_string_lossy())?,
            TrustScope::Persistent,
            1,
        )
        .await?;

    let make_runtimes = || -> TestResult<Vec<Arc<ConfigurableMockRuntime>>> {
        let mut out = Vec::new();
        for id in ["codex", "antigravity"] {
            out.push(Arc::new(ConfigurableMockRuntime::new(
                id,
                id,
                vec![MockModelSpec {
                    model_id: "test",
                    display_name: "Test",
                    reasoning: vec![],
                    context_window_tokens: None,
                }],
                vec![],
                None,
                id,
            )?));
        }
        Ok(out)
    };

    // Phase 1: workspace_memory.enabled = true.
    let runtimes = make_runtimes()?;
    let mut cfg_enabled = NexusConfig::default();
    cfg_enabled.context.workspace_memory.enabled = true;
    let server = build_test_server(
        cfg_enabled,
        store.clone(),
        runtimes
            .iter()
            .map(|r| r.clone() as Arc<dyn RuntimeAdapter>)
            .collect(),
        SecretRedactor::new(),
        false,
    )
    .await?;
    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    client.initialize().await?;

    // 1a. Completed turn in trusted workspace A records Edit/Read signals and ignores Delete.
    let s1 = client.session_new(&root_a, json!([])).await?["result"]["sessionId"]
        .as_str()
        .ok_or("missing s1")?
        .to_owned();
    runtimes[0].set_extra_turn_events(vec![
        TurnEvent::ToolCallStarted {
            call_id: "c1".into(),
            title: "Edit core".into(),
            kind: ToolCallEventKind::Edit,
            status: ToolCallEventStatus::Completed,
            locations: vec![ToolLocation {
                path: "core.rs".into(),
                line: Some(1),
            }],
            diff: None,
        },
        TurnEvent::ToolCallStarted {
            call_id: "c2".into(),
            title: "Read helper".into(),
            kind: ToolCallEventKind::Read,
            status: ToolCallEventStatus::Completed,
            locations: vec![ToolLocation {
                path: "helper.rs".into(),
                line: Some(1),
            }],
            diff: None,
        },
        TurnEvent::ToolCallStarted {
            call_id: "c3".into(),
            title: "Delete gone".into(),
            kind: ToolCallEventKind::Delete,
            status: ToolCallEventStatus::Completed,
            locations: vec![ToolLocation {
                path: "gone.rs".into(),
                line: None,
            }],
            diff: None,
        },
    ]);
    let id = client
        .send_request_raw(
            "session/prompt",
            json!({"sessionId": s1, "prompt": [{"type": "text", "text": "seed memory"}]}),
        )
        .await?;
    let (reply, _) = client.read_until_response(id, DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(reply["result"]["stopReason"], "end_turn");

    // 1b. Failed turn in trusted workspace A must NOT record signals.
    runtimes[0].set_extra_turn_events(vec![TurnEvent::ToolCallStarted {
        call_id: "c4".into(),
        title: "Read failed".into(),
        kind: ToolCallEventKind::Edit,
        status: ToolCallEventStatus::Completed,
        locations: vec![ToolLocation {
            path: "failed.rs".into(),
            line: Some(1),
        }],
        diff: None,
    }]);
    runtimes[0].set_forced_error(Some(CoreError::Runtime("boom".into())));
    let id = client
        .send_request_raw(
            "session/prompt",
            json!({"sessionId": s1, "prompt": [{"type": "text", "text": "fail turn"}]}),
        )
        .await?;
    let (err_reply, _) = client.read_until_response(id, DEFAULT_IO_TIMEOUT).await?;
    assert!(!err_reply["error"].is_null());

    // 1c. Untrusted workspace must neither write nor read workspace memory.
    let s_untrusted = client.session_new(&root_untrusted, json!([])).await?["result"]["sessionId"]
        .as_str()
        .ok_or("missing s_untrusted")?
        .to_owned();
    runtimes[0].set_extra_turn_events(vec![TurnEvent::ToolCallStarted {
        call_id: "c5".into(),
        title: "Edit untrusted".into(),
        kind: ToolCallEventKind::Edit,
        status: ToolCallEventStatus::Completed,
        locations: vec![ToolLocation {
            path: "secret_ws.rs".into(),
            line: Some(1),
        }],
        diff: None,
    }]);
    let id = client
        .send_request_raw(
            "session/prompt",
            json!({"sessionId": s_untrusted, "prompt": [{"type": "text", "text": "untrusted"}]}),
        )
        .await?;
    let (reply, _) = client.read_until_response(id, DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(reply["result"]["stopReason"], "end_turn");
    assert!(
        store
            .workspace_signals(
                CanonicalWorkspaceRoot::new(root_untrusted.to_string_lossy())?,
                32
            )
            .await?
            .is_empty()
    );

    // Advance Git HEAD and delete gone.rs before opening cold session 2.
    std::fs::remove_file(root_a.join("gone.rs"))?;
    std::fs::write(root_a.join("core.rs"), "updated")?;
    for args in [
        vec!["add", "core.rs"],
        vec![
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-qm",
            "v2",
        ],
    ] {
        assert!(
            StdCommand::new("git")
                .args(args)
                .current_dir(&root_a)
                .status()?
                .success()
        );
    }

    // 2a. Cold session in workspace A receives verified hints; Turn 2 (checkpointed) does not.
    let s2 = client.session_new(&root_a, json!([])).await?["result"]["sessionId"]
        .as_str()
        .ok_or("missing s2")?
        .to_owned();
    runtimes[0].set_extra_turn_events(vec![TurnEvent::ToolCallStarted {
        call_id: "c6".into(),
        title: "Touch core".into(),
        kind: ToolCallEventKind::Edit,
        status: ToolCallEventStatus::Completed,
        locations: vec![ToolLocation {
            path: "core.rs".into(),
            line: Some(1),
        }],
        diff: None,
    }]);
    let id = client
        .send_request_raw(
            "session/prompt",
            json!({"sessionId": s2, "prompt": [{"type": "text", "text": "cold start"}]}),
        )
        .await?;
    let (reply, _) = client.read_until_response(id, DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(reply["result"]["stopReason"], "end_turn");
    let prompts_r0 = runtimes[0].recorded_prompts();
    let cold_handoff = prompts_r0
        .last()
        .and_then(|p| p.handoff_context.as_deref())
        .ok_or("expected cold workspace_hints handoff")?;
    let cold_hints = cold_handoff
        .split_once("<workspace_hints ")
        .and_then(|(_, rest)| rest.split_once("</workspace_hints>"))
        .ok_or_else(|| format!("expected <workspace_hints> in {cold_handoff}"))?
        .0;
    assert!(cold_hints.contains("core.rs"), "{cold_hints}");
    assert!(cold_hints.contains("helper.rs"), "{cold_hints}");
    assert!(!cold_hints.contains("gone.rs"), "{cold_hints}");
    assert!(!cold_hints.contains("failed.rs"), "{cold_hints}");
    assert!(!cold_hints.contains("secret_ws.rs"), "{cold_hints}");
    let stored_a: Vec<String> = store
        .workspace_signals(CanonicalWorkspaceRoot::new(root_a.to_string_lossy())?, 32)
        .await?
        .into_iter()
        .map(|s| s.path.as_str().to_owned())
        .collect();
    assert!(stored_a.iter().any(|p| p == "core.rs"));
    assert!(stored_a.iter().any(|p| p == "helper.rs"));
    assert!(!stored_a.iter().any(|p| p == "gone.rs"));
    assert!(!stored_a.iter().any(|p| p == "failed.rs"));

    // 2b. Warm Turn 2 on same runtime has a checkpoint -> no handoff, no workspace_hints.
    let id = client
        .send_request_raw(
            "session/prompt",
            json!({"sessionId": s2, "prompt": [{"type": "text", "text": "warm follow-up"}]}),
        )
        .await?;
    let (reply, _) = client.read_until_response(id, DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(reply["result"]["stopReason"], "end_turn");
    let prompts_r0 = runtimes[0].recorded_prompts();
    assert!(
        prompts_r0
            .last()
            .and_then(|p| p.handoff_context.as_deref())
            .is_none()
    );

    // 2c. Switch to antigravity (cold for antigravity, with core.rs in <active_files>):
    // core.rs must appear in <active_files> and must NOT be duplicated in <workspace_hints>.
    let (chg, _) = client
        .set_config_option(&s2, "model", "antigravity:test")
        .await?;
    assert!(chg["error"].is_null());
    let id = client
        .send_request_raw(
            "session/prompt",
            json!({"sessionId": s2, "prompt": [{"type": "text", "text": "switch runtime"}]}),
        )
        .await?;
    let (reply, _) = client.read_until_response(id, DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(reply["result"]["stopReason"], "end_turn");
    let prompts_r1 = runtimes[1].recorded_prompts();
    let switch_handoff = prompts_r1
        .last()
        .and_then(|p| p.handoff_context.as_deref())
        .ok_or("expected switch handoff")?;
    let active_sec = switch_handoff
        .split_once("<active_files ")
        .and_then(|(_, rest)| rest.split_once("</active_files>"))
        .ok_or("missing active_files")?
        .0;
    let hints_sec = switch_handoff
        .split_once("<workspace_hints ")
        .and_then(|(_, rest)| rest.split_once("</workspace_hints>"))
        .ok_or("missing workspace_hints")?
        .0;
    assert!(active_sec.contains("core.rs"));
    assert!(!hints_sec.contains("core.rs"));
    assert!(hints_sec.contains("helper.rs"));

    // 3. Isolated trusted workspace B receives NO hints from workspace A.
    let s_b = client.session_new(&root_b, json!([])).await?["result"]["sessionId"]
        .as_str()
        .ok_or("missing s_b")?
        .to_owned();
    let id = client
        .send_request_raw(
            "session/prompt",
            json!({"sessionId": s_b, "prompt": [{"type": "text", "text": "workspace b"}]}),
        )
        .await?;
    let (reply, _) = client.read_until_response(id, DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(reply["result"]["stopReason"], "end_turn");
    assert!(
        runtimes[0]
            .recorded_prompts()
            .last()
            .and_then(|p| p.handoff_context.as_deref())
            .is_none()
    );
    client.close_and_join().await?;

    // Phase 2: enabled = false on workspace A (which already has signals in SQLite)
    // behaves identically to v0.4.0: no cold handoff on Turn 1 and no <workspace_hints> on switch.
    let store_off = AsyncSqliteStore::open(&db_path).await?;
    let runtimes_off = make_runtimes()?;
    let server_off = build_test_server(
        NexusConfig::default(),
        store_off,
        runtimes_off
            .iter()
            .map(|r| r.clone() as Arc<dyn RuntimeAdapter>)
            .collect(),
        SecretRedactor::new(),
        false,
    )
    .await?;
    let mut client_off = FakeAcpClient::connect(server_off, ClientProfile::FullV1);
    client_off.initialize().await?;
    let s_off = client_off.session_new(&root_a, json!([])).await?["result"]["sessionId"]
        .as_str()
        .ok_or("missing s_off")?
        .to_owned();
    let id = client_off
        .send_request_raw(
            "session/prompt",
            json!({"sessionId": s_off, "prompt": [{"type": "text", "text": "disabled turn 1"}]}),
        )
        .await?;
    let (reply, _) = client_off
        .read_until_response(id, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(reply["result"]["stopReason"], "end_turn");
    assert!(
        runtimes_off[0]
            .recorded_prompts()
            .last()
            .and_then(|p| p.handoff_context.as_deref())
            .is_none()
    );
    let (chg, _) = client_off
        .set_config_option(&s_off, "model", "antigravity:test")
        .await?;
    assert!(chg["error"].is_null());
    let id = client_off
        .send_request_raw(
            "session/prompt",
            json!({"sessionId": s_off, "prompt": [{"type": "text", "text": "disabled switch"}]}),
        )
        .await?;
    let (reply, _) = client_off
        .read_until_response(id, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(reply["result"]["stopReason"], "end_turn");
    let off_prompts = runtimes_off[1].recorded_prompts();
    let off_handoff = off_prompts
        .last()
        .and_then(|p| p.handoff_context.as_deref())
        .ok_or("expected switch handoff when disabled")?;
    assert!(!off_handoff.contains("workspace_hints"));
    client_off.close_and_join().await?;
    Ok(())
}
