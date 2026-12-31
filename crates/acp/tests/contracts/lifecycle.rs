// SPDX-License-Identifier: AGPL-3.0-only

//! ACP handshake, capability negotiation, session lifecycle (`new`/`load`/`list`/
//! `resume`/`fork`/`cancel`/`close`), slash commands, traceparent, bounded framing,
//! EOF cleanup, and unstable v2 cursor contract tests.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use agent_client_protocol::schema::ProtocolVersion;
use agent_client_protocol::v1::schema::{
    AvailableCommandsUpdate, ContentBlock, CurrentModeUpdate, Diff, EmbeddedResource,
    EmbeddedResourceResource, InitializeRequest, NewSessionRequest, ResourceLink, SessionUpdate,
    TextResourceContents, ToolCallContent, ToolCallLocation,
};
use kat0_nexus_acp::AcpServer;
use kat0_nexus_core::config::{AgentConfig, NexusConfig, PayloadLimits, RuntimeType};
use kat0_nexus_core::jsonrpc::ERR_INVALID_PARAMS;
use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
use kat0_nexus_core::runtime::{ReasoningOption, RuntimeAdapter};
use kat0_nexus_core::session::{RuntimeId, SessionId};
use kat0_nexus_runtimes::AgentRegistry;
use kat0_nexus_store::AsyncSqliteStore;
use secrecy::SecretString;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncWriteExt, BufReader};

use crate::support::fake_acp_client::{
    ClientProfile, DEFAULT_IO_TIMEOUT, FakeAcpClient, TestResult,
};
use crate::support::mock_runtime::{
    MockRuntimeAdapter, build_multi_runtime_adapters, build_test_server,
};
use crate::support::wire::{read_json, read_until_response_id, send_json};

#[tokio::test]
async fn full_acp_lifecycle_unified_catalog_switch_replay_and_eof_shutdown()
-> Result<(), Box<dyn std::error::Error>> {
    let codex = Arc::new(MockRuntimeAdapter::new(
        "codex",
        "OpenAI",
        "gpt-5.3-codex",
        "GPT-5.3 Codex",
        vec![
            ReasoningOption {
                id: "low".to_owned(),
                label: "Low".to_owned(),
                description: None,
            },
            ReasoningOption {
                id: "high".to_owned(),
                label: "High".to_owned(),
                description: None,
            },
        ],
        "CODEX",
    )?);
    let agy = Arc::new(MockRuntimeAdapter::new(
        "antigravity",
        "Google",
        "gemini-3-pro",
        "Gemini 3 Pro",
        vec![ReasoningOption {
            id: "deep".to_owned(),
            label: "Deep".to_owned(),
            description: None,
        }],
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

    let mut redactor = SecretRedactor::new();
    redactor.register(secrecy::SecretString::from("tok_secret_never_leak"));
    let tracer = WireTracer::new(false, 4096, redactor.clone())?;
    let server = AcpServer::new(NexusConfig::default(), store, registry, redactor, tracer);

    let (mut client_to_srv, srv_from_client) = tokio::io::duplex(64 * 1024);
    let (srv_to_client, client_from_srv) = tokio::io::duplex(64 * 1024);
    let mut client_reader = BufReader::new(client_from_srv);

    let server_task = tokio::spawn(async move {
        server
            .serve_io(BufReader::new(srv_from_client), srv_to_client)
            .await
    });

    // 1. initialize
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": 1 }
        }),
    )
    .await?;
    let init_resp = read_json(&mut client_reader).await?;
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["agentInfo"]["name"], "kat0-nexus");
    assert_eq!(
        init_resp["result"]["agentCapabilities"]["loadSession"],
        true
    );
    assert_eq!(
        init_resp["result"]["agentCapabilities"]["promptCapabilities"]["image"],
        true
    );

    // 2. session/new with unified multi-runtime configOptions
    let workspace_dir = TempDir::new()?;
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/new",
            "params": {
                "cwd": workspace_dir.path().to_str().ok_or("utf8")?,
                "mcpServers": []
            }
        }),
    )
    .await?;
    let new_resp = read_json(&mut client_reader).await?;
    let session_id = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();
    let config_options = new_resp["result"]["configOptions"]
        .as_array()
        .ok_or("missing configOptions")?;
    assert_eq!(config_options.len(), 5);
    assert_eq!(config_options[0]["id"], "model");
    assert_eq!(config_options[0]["currentValue"], "codex:gpt-5.3-codex");
    assert_eq!(config_options[1]["id"], "reasoning");
    assert_eq!(config_options[1]["currentValue"], "low");
    assert_eq!(config_options[2]["id"], "nexus_permissions");
    assert_eq!(config_options[2]["currentValue"], "auto");
    assert_eq!(config_options[3]["id"], "nexus_compression");
    assert_eq!(config_options[3]["type"], "select");
    assert_eq!(config_options[4]["id"], "nexus_fresh_handoff");
    assert_eq!(config_options[4]["type"], "select");

    // 3. session/prompt on Codex (with secret redaction)
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "hello tok_secret_never_leak"}]
            }
        }),
    )
    .await?;
    let (prompt_resp1, updates1) = read_until_response_id(&mut client_reader, 3).await?;
    assert_eq!(prompt_resp1["id"], 3);
    assert_eq!(prompt_resp1["result"]["stopReason"], "end_turn");
    assert!(updates1.iter().any(|u| {
        u["params"]["update"]["sessionUpdate"] == "agent_thought_chunk"
            && u["params"]["update"]["content"]["text"]
                .as_str()
                .is_some_and(|t| t.contains("[kat0-nexus] active: codex · gpt-5.3-codex"))
    }));
    let text1 = super::streaming::streamed_text(&updates1, "agent_message_chunk");
    assert!(text1.contains("CODEX[gpt-5.3-codex|low]"));
    assert!(!text1.contains("tok_secret_never_leak"));
    assert!(text1.contains("[REDACTED]"));

    // 4. Reject invalid config option (-32602)
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session/set_config_option",
            "params": {
                "sessionId": session_id,
                "configId": "model",
                "value": "nonexistent:model"
            }
        }),
    )
    .await?;
    let err_resp = read_json(&mut client_reader).await?;
    assert_eq!(err_resp["id"], 4);
    assert_eq!(err_resp["error"]["code"], -32602);

    // 5. Switch to Antigravity in the same logical session
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "session/set_config_option",
            "params": {
                "sessionId": session_id,
                "configId": "model",
                "value": "antigravity:gemini-3-pro"
            }
        }),
    )
    .await?;
    let cfg_update = read_json(&mut client_reader).await?;
    assert_eq!(cfg_update["method"], "session/update");
    assert_eq!(
        cfg_update["params"]["update"]["sessionUpdate"],
        "config_option_update"
    );
    let set_resp = read_json(&mut client_reader).await?;
    assert_eq!(set_resp["id"], 5);
    assert_eq!(
        set_resp["result"]["configOptions"][0]["currentValue"],
        "antigravity:gemini-3-pro"
    );
    assert_eq!(
        set_resp["result"]["configOptions"][1]["currentValue"],
        "deep"
    );

    // 6. session/prompt on Antigravity
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "continue task"}]
            }
        }),
    )
    .await?;
    let (prompt_resp2, updates2) = read_until_response_id(&mut client_reader, 6).await?;
    assert_eq!(prompt_resp2["id"], 6);
    assert_eq!(prompt_resp2["result"]["stopReason"], "end_turn");
    assert!(updates2.iter().any(|u| {
        u["params"]["update"]["sessionUpdate"] == "agent_thought_chunk"
            && u["params"]["update"]["content"]["text"]
                .as_str()
                .is_some_and(|t| {
                    t.contains(
                        "[kat0-nexus] handoff: codex/gpt-5.3-codex → antigravity/gemini-3-pro",
                    )
                })
    }));
    let text2 = super::streaming::streamed_text(&updates2, "agent_message_chunk");
    assert!(text2.contains("AGY[gemini-3-pro|deep]: continue task"));

    let unrelated = TempDir::new()?;
    for (id, method) in [
        (70, "session/load"),
        (71, "session/resume"),
        (72, "session/fork"),
    ] {
        send_json(
            &mut client_to_srv,
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": {
                    "sessionId": session_id,
                    "cwd": unrelated.path(),
                    "mcpServers": [],
                }
            }),
        )
        .await?;
        let (response, updates) = read_until_response_id(&mut client_reader, id).await?;
        assert_eq!(
            response["error"]["code"], ERR_INVALID_PARAMS,
            "{method}: {response}"
        );
        assert!(updates.is_empty(), "{method} leaked session updates");
    }

    // 7. session/load replays observable history before responding
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "session/load",
            "params": {
                "sessionId": session_id,
                "cwd": workspace_dir.path().to_str().ok_or("utf8")?,
                "mcpServers": []
            }
        }),
    )
    .await?;
    let mut replayed = 0usize;
    loop {
        let frame = read_json(&mut client_reader).await?;
        if frame.get("method").and_then(Value::as_str) == Some("session/update") {
            replayed += 1;
            continue;
        }
        assert_eq!(frame["id"], 7);
        assert!(frame["result"]["configOptions"].is_array());
        break;
    }
    assert_eq!(replayed, 4);

    // 8. EOF triggers clean shutdown of all supervised runtimes
    drop(client_to_srv);
    server_task.await??;
    assert_eq!(codex.shutdown_calls.load(Ordering::SeqCst), 1);
    assert_eq!(agy.shutdown_calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn session_cancel_propagates_concurrently_to_active_turn()
-> Result<(), Box<dyn std::error::Error>> {
    let mut slow = MockRuntimeAdapter::new(
        "codex",
        "OpenAI",
        "gpt-5.3-codex",
        "GPT-5.3 Codex",
        vec![],
        "SLOW",
    )?;
    slow.wait_for_cancel = true;
    let slow = Arc::new(slow);

    let store = AsyncSqliteStore::open_in_memory().await?;
    let registry = AgentRegistry::with_adapters(
        vec![Arc::clone(&slow) as Arc<dyn RuntimeAdapter>],
        300,
        Some(Arc::new(store.clone())),
    );
    let redactor = SecretRedactor::new();
    let tracer = WireTracer::new(false, 4096, redactor.clone())?;
    let server = AcpServer::new(NexusConfig::default(), store, registry, redactor, tracer);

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
    let new_resp = read_json(&mut client_reader).await?;
    let session_id = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();

    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "long running task"}]
            }
        }),
    )
    .await?;

    // Give the spawned turn task a brief slice to register as active, then cancel.
    tokio::time::sleep(Duration::from_millis(40)).await;
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "method": "session/cancel",
            "params": { "sessionId": session_id }
        }),
    )
    .await?;

    let (prompt_resp, _cancel_updates) = read_until_response_id(&mut client_reader, 2).await?;
    assert_eq!(prompt_resp["id"], 2);
    assert_eq!(prompt_resp["result"]["stopReason"], "cancelled");
    assert_eq!(slow.cancel_calls.load(Ordering::SeqCst), 1);

    drop(client_to_srv);
    server_task.await??;
    assert_eq!(slow.shutdown_calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn oversized_frame_is_rejected_without_breaking_connection()
-> Result<(), Box<dyn std::error::Error>> {
    let cfg = NexusConfig {
        limits: PayloadLimits {
            max_message_bytes: 512,
            max_tool_output_bytes: 1024,
            max_trace_line_bytes: 512,
            ..PayloadLimits::default()
        },
        ..NexusConfig::default()
    };
    let store = AsyncSqliteStore::open_in_memory().await?;
    let registry = AgentRegistry::with_adapters(vec![], 300, Some(Arc::new(store.clone())));
    let redactor = SecretRedactor::new();
    let tracer = WireTracer::new(false, 512, redactor.clone())?;
    let server = AcpServer::new(cfg, store, registry, redactor, tracer);

    let (mut client_to_srv, srv_from_client) = tokio::io::duplex(64 * 1024);
    let (srv_to_client, client_from_srv) = tokio::io::duplex(64 * 1024);
    let mut client_reader = BufReader::new(client_from_srv);

    let server_task = tokio::spawn(async move {
        server
            .serve_io(BufReader::new(srv_from_client), srv_to_client)
            .await
    });

    // Send an oversized 700-byte frame (> 512 limit).
    let huge = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{}\"}}\n",
        "x".repeat(660)
    );
    client_to_srv.write_all(huge.as_bytes()).await?;
    client_to_srv.flush().await?;

    let err_resp = read_json(&mut client_reader).await?;
    assert_eq!(err_resp["error"]["code"], -32602);

    // Subsequent valid request still succeeds on the same stream.
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize",
            "params": { "protocolVersion": 1 }
        }),
    )
    .await?;
    let ok_resp = read_json(&mut client_reader).await?;
    assert_eq!(ok_resp["id"], 2);
    assert_eq!(ok_resp["result"]["agentInfo"]["name"], "kat0-nexus");

    drop(client_to_srv);
    server_task.await??;
    Ok(())
}

#[tokio::test]
async fn session_load_restores_native_sessions_after_server_restart()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("kat0-nexus.db");
    let workspace_dir = TempDir::new()?;
    let cwd_str = workspace_dir.path().to_str().ok_or("utf8")?.to_owned();

    // Server #1: create session and run Turn 1 on Codex.
    let session_id_str = {
        let codex = Arc::new(MockRuntimeAdapter::new(
            "codex",
            "OpenAI",
            "gpt-5.3-codex",
            "GPT-5.3 Codex",
            vec![],
            "CODEX",
        )?);
        let store = AsyncSqliteStore::open(&db_path).await?;
        let registry = AgentRegistry::with_adapters(
            vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
            300,
            Some(Arc::new(store.clone())),
        );
        let redactor = SecretRedactor::new();
        let tracer = WireTracer::new(false, 4096, redactor.clone())?;
        let server = AcpServer::new(NexusConfig::default(), store, registry, redactor, tracer);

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
                "params": { "cwd": cwd_str, "mcpServers": [] }
            }),
        )
        .await?;
        let (new_resp, _) = read_until_response_id(&mut client_reader, 1).await?;
        let sid = new_resp["result"]["sessionId"]
            .as_str()
            .ok_or("missing sessionId")?
            .to_owned();

        send_json(
            &mut client_to_srv,
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "session/prompt",
                "params": {
                    "sessionId": sid,
                    "prompt": [{"type": "text", "text": "before restart"}]
                }
            }),
        )
        .await?;
        let (p_resp, _) = read_until_response_id(&mut client_reader, 2).await?;
        assert_eq!(p_resp["result"]["stopReason"], "end_turn");

        drop(client_to_srv);
        server_task.await??;
        sid
    };

    // Server #2: open same SQLite store, session/load restores native-codex-1 without restart.
    let codex2 = Arc::new(MockRuntimeAdapter::new(
        "codex",
        "OpenAI",
        "gpt-5.3-codex",
        "GPT-5.3 Codex",
        vec![],
        "CODEX",
    )?);
    let store2 = AsyncSqliteStore::open(&db_path).await?;
    let registry2 = AgentRegistry::with_adapters(
        vec![Arc::clone(&codex2) as Arc<dyn RuntimeAdapter>],
        300,
        Some(Arc::new(store2.clone())),
    );
    let redactor2 = SecretRedactor::new();
    let tracer2 = WireTracer::new(false, 4096, redactor2.clone())?;
    let server2 = AcpServer::new(
        NexusConfig::default(),
        store2,
        registry2,
        redactor2,
        tracer2,
    );

    let (mut client_to_srv, srv_from_client) = tokio::io::duplex(64 * 1024);
    let (srv_to_client, client_from_srv) = tokio::io::duplex(64 * 1024);
    let mut client_reader = BufReader::new(client_from_srv);
    let server_task = tokio::spawn(async move {
        server2
            .serve_io(BufReader::new(srv_from_client), srv_to_client)
            .await
    });

    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "session/load",
            "params": { "sessionId": session_id_str, "cwd": cwd_str, "mcpServers": [] }
        }),
    )
    .await?;
    let (_, replayed) = read_until_response_id(&mut client_reader, 10).await?;
    assert_eq!(replayed.len(), 2);

    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id_str,
                "prompt": [{"type": "text", "text": "after restart"}]
            }
        }),
    )
    .await?;
    let (resp, _) = read_until_response_id(&mut client_reader, 11).await?;
    assert_eq!(resp["result"]["stopReason"], "end_turn");

    assert_eq!(codex2.start_session_calls.load(Ordering::SeqCst), 0);
    let turns = codex2.recorded();
    assert_eq!(turns.len(), 1);
    assert_eq!(turns[0].native_session_id, "native-codex-1");
    assert!(turns[0].handoff_context.is_none());

    drop(client_to_srv);
    server_task.await??;
    Ok(())
}

#[tokio::test]
async fn acp_sequence_s2_send_now_cancel_followed_immediately_by_prompt() -> TestResult<()> {
    // 1. "Send now" bounded cancel-drain acceptance.
    {
        let (codex, _agy) = build_multi_runtime_adapters()?;
        codex.set_block_until_released(true);
        let turn_started = codex.turn_started_notify();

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
        let _ = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?;

        // Start Turn 1 and wait deterministically until the runtime is inside `run_turn`.
        let turn1_id = client
            .send_request_raw(
                "session/prompt",
                json!({
                    "sessionId": session_id,
                    "prompt": [{"type": "text", "text": "long running turn 1"}]
                }),
            )
            .await?;
        tokio::time::timeout(DEFAULT_IO_TIMEOUT, turn_started.notified()).await?;

        // E0(e): this prompt precedes cancel on the wire and must never reach the runtime.
        let queued_id = client
            .send_request_raw(
                "session/prompt",
                json!({
                    "sessionId": session_id,
                    "prompt": [{"type": "text", "text": "obsolete queued prompt"}]
                }),
            )
            .await?;

        // "Send now": cancel Turn 1 and immediately dispatch Turn 2 before Turn 1 drains.
        client
            .send_notification("session/cancel", json!({ "sessionId": session_id }))
            .await?;
        let turn2_id = client
            .send_request_raw(
                "session/prompt",
                json!({
                    "sessionId": session_id,
                    "prompt": [{"type": "text", "text": "urgent follow-up turn 2"}]
                }),
            )
            .await?;

        // Keep Turn 1 draining until the reader has processed cancellation.
        let (queued, _) = client
            .read_until_response(queued_id, DEFAULT_IO_TIMEOUT)
            .await?;
        assert_eq!(queued["result"]["stopReason"], "cancelled", "{queued}");
        codex.set_block_until_released(false);
        codex.release_cancelled_turn();

        let mut resp1 = None;
        let mut resp2 = None;
        while resp1.is_none() || resp2.is_none() {
            let frame = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?;
            match frame.get("id").and_then(Value::as_u64) {
                Some(id) if id == turn1_id => resp1 = Some(frame),
                Some(id) if id == turn2_id => resp2 = Some(frame),
                _ => {}
            }
        }

        let r1 = resp1.ok_or("missing turn1 response")?;
        let r2 = resp2.ok_or("missing turn2 response")?;
        assert_eq!(r1["result"]["stopReason"], "cancelled");
        assert_eq!(
            r2["result"]["stopReason"], "end_turn",
            "Send now follow-up must succeed after bounded cancel drain: {r2}"
        );
        assert_eq!(codex.cancel_calls(), 1);
        let prompts = codex.recorded_prompts();
        assert_eq!(prompts.len(), 2);
        assert_eq!(prompts[1].prompt, "urgent follow-up turn 2");

        // Checkpoint must be advanced ONLY by completed Turn 2 (not cancelled Turn 1).
        let checkpoint = store
            .get_checkpoint(SessionId::new(&session_id)?, RuntimeId::new("codex")?)
            .await?;
        assert!(checkpoint.is_some());

        client.close_and_join().await?;
    }

    // 2. The optional bounded queue rejects overflow, and cancellation retires
    //    prompts that were already waiting in the session queue.
    {
        let (codex, _agy) = build_multi_runtime_adapters()?;
        codex.set_block_until_released(true);
        let turn_started = codex.turn_started_notify();

        let mut cfg = NexusConfig::default();
        cfg.session.max_queued_prompts = 1;
        let store = AsyncSqliteStore::open_in_memory().await?;
        let server = build_test_server(
            cfg,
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
        let _ = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?;

        let t1 = client
            .send_request_raw(
                "session/prompt",
                json!({
                    "sessionId": session_id,
                    "prompt": [{"type": "text", "text": "active turn 1"}]
                }),
            )
            .await?;
        tokio::time::timeout(DEFAULT_IO_TIMEOUT, turn_started.notified()).await?;

        // Queue 1 prompt (fits within max_queued_prompts = 1).
        let t2 = client
            .send_request_raw(
                "session/prompt",
                json!({
                    "sessionId": session_id,
                    "prompt": [{"type": "text", "text": "queued turn 2"}]
                }),
            )
            .await?;
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Second concurrent queued prompt exceeds capacity -> rejected immediately.
        let t3 = client
            .send_request_raw(
                "session/prompt",
                json!({
                    "sessionId": session_id,
                    "prompt": [{"type": "text", "text": "overflow turn 3"}]
                }),
            )
            .await?;
        let (r3, _) = client.read_until_response(t3, DEFAULT_IO_TIMEOUT).await?;
        assert_eq!(r3["error"]["code"], ERR_INVALID_PARAMS);

        // Both the active turn and the already queued prompt are cancelled.
        codex.set_block_until_released(false);
        client
            .send_notification("session/cancel", json!({ "sessionId": session_id }))
            .await?;
        codex.release_cancelled_turn();

        let mut r1 = None;
        let mut r2 = None;
        while r1.is_none() || r2.is_none() {
            let frame = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?;
            match frame.get("id").and_then(Value::as_u64) {
                Some(id) if id == t1 => r1 = Some(frame),
                Some(id) if id == t2 => r2 = Some(frame),
                _ => {}
            }
        }
        assert_eq!(r1.ok_or("missing r1")?["result"]["stopReason"], "cancelled");
        assert_eq!(r2.ok_or("missing r2")?["result"]["stopReason"], "cancelled");
        assert_eq!(codex.recorded_prompts().len(), 1);

        client.close_and_join().await?;
    }

    Ok(())
}

/// Real ACP client sequence S3 (Stage 5 Item 19A): opening and closing 50
/// sessions over a single connection verifies `session/close` releases
/// in-memory session state (`active_in_memory=1` on a fresh probe session)
/// while preserving SQLite persistence for `session/load` replay.

#[tokio::test]
async fn acp_sequence_s3_open_and_close_50_sessions_releases_memory() -> TestResult<()> {
    const SESSION_COUNT: usize = 50;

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
    let init = client.initialize().await?;
    assert!(
        init["result"]["agentCapabilities"]["sessionCapabilities"]["close"].is_object(),
        "initialize must advertise sessionCapabilities.close"
    );

    let workspace = TempDir::new()?;
    let mut created_ids = Vec::with_capacity(SESSION_COUNT);
    for idx in 0..SESSION_COUNT {
        let resp = client.session_new(workspace.path(), json!([])).await?;
        let sid = resp["result"]["sessionId"]
            .as_str()
            .ok_or("missing sessionId")?
            .to_owned();
        if idx % 10 == 0 {
            let pid = client
                .send_request_raw(
                    "session/prompt",
                    json!({
                        "sessionId": sid,
                        "prompt": [{"type": "text", "text": format!("session #{idx} ping")}]
                    }),
                )
                .await?;
            let (prompt_resp, _) = client.read_until_response(pid, DEFAULT_IO_TIMEOUT).await?;
            assert_eq!(prompt_resp["result"]["stopReason"], "end_turn");
        }
        created_ids.push(sid);
    }

    assert_eq!(created_ids.len(), SESSION_COUNT);
    assert_eq!(store.list_sessions().await?.len(), SESSION_COUNT);

    // Close all 50 sessions and verify every `session/close` succeeds.
    for sid in &created_ids {
        let close_id = client
            .send_request_raw("session/close", json!({ "sessionId": sid }))
            .await?;
        let (close_resp, _) = client
            .read_until_response(close_id, DEFAULT_IO_TIMEOUT)
            .await?;
        assert!(
            close_resp.get("result").is_some() && close_resp.get("error").is_none(),
            "expected session/close success for {sid}, got {close_resp}"
        );
    }

    // Open a single probe session and check `/nexus-status` -> active_in_memory=1.
    let probe_resp = client.session_new(workspace.path(), json!([])).await?;
    let probe_sid = probe_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing probe sessionId")?
        .to_owned();
    let status_id = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": probe_sid,
                "prompt": [{"type": "text", "text": "/nexus-status"}]
            }),
        )
        .await?;
    let (status_resp, status_notifs) = client
        .read_until_response(status_id, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(status_resp["result"]["stopReason"], "end_turn");
    let status_text: String = status_notifs
        .iter()
        .filter_map(|f| {
            let upd = &f["params"]["update"];
            (upd["sessionUpdate"] == "agent_message_chunk")
                .then(|| upd["content"]["text"].as_str())
                .flatten()
        })
        .collect();
    assert!(
        status_text.contains("active_in_memory=1"),
        "expected active_in_memory=1 after closing 50 sessions, got: {status_text}"
    );

    // Persisted SQLite history remains intact so `session/load` can still replay session #0.
    assert_eq!(store.list_sessions().await?.len(), SESSION_COUNT + 1);
    let (load_resp, replayed) = client
        .session_load(&created_ids[0], workspace.path(), json!([]))
        .await?;
    assert!(load_resp["result"]["configOptions"].is_array());
    assert!(
        replayed.len() >= 2,
        "expected user prompt + assistant reply replay for closed session #0"
    );

    client.close_and_join().await?;
    Ok(())
}

/// Real ACP client sequence S4: client forwards project `mcpServers` with
/// sensitive `env` and `headers` in `session/new` and `session/load`.
///
/// Verifies zero leakage into JSON-RPC responses and zero leakage across the
/// entire on-disk SQLite database/WAL, and asserts `WireTracer` redaction of
/// registered secrets while documenting Stage 1 Item 4's inbound scrubbing goal.

#[cfg(unix)]
#[tokio::test]
async fn acp_sequence_s5_eof_mid_turn_terminates_real_child_process_group() -> TestResult<()> {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new()?;
    let pid_file = tmp.path().join("child_and_grandchild.pids");
    let script_path = tmp.path().join("mock_hang_acp_child.sh");

    let script = format!(
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "mock-acp-hang 1.0.0"
  exit 0
fi

PID_FILE="{pid_file}"

while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"protocolVersion":1,"agentCapabilities":{{}}}}}}\n' "$id"
      ;;
    *'"method":"session/new"'*)
      id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"sessionId":"native-hang-1","configOptions":[{{"id":"model","name":"Model","category":"model","type":"select","currentValue":"gemini-3-pro","options":[{{"value":"gemini-3-pro","name":"Gemini 3 Pro"}}]}}],"models":{{"currentModelId":"gemini-3-pro","availableModels":[{{"modelId":"gemini-3-pro","name":"Gemini 3 Pro"}}]}} }}}}\n' "$id"
      ;;
    *'"method":"session/prompt"'*)
      sleep 60 &
      GRANDCHILD_PID=$!
      printf '%s %s\n' "$$" "$GRANDCHILD_PID" > "$PID_FILE"
      printf '{{"jsonrpc":"2.0","method":"session/update","params":{{"sessionId":"native-hang-1","update":{{"sessionUpdate":"agent_message_chunk","content":{{"type":"text","text":"mid-turn-live"}}}}}}}}\n'
      wait "$GRANDCHILD_PID"
      ;;
  esac
done
"#,
        pid_file = pid_file.display()
    );

    {
        std::fs::write(&script_path, script)?;
        let mut perms = std::fs::metadata(&script_path)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script_path, perms)?;
    }

    let mut cfg = NexusConfig::default();
    cfg.agents.clear();
    cfg.orchestrator.default_agent = "antigravity".to_owned();
    cfg.agents.insert(
        "antigravity".to_owned(),
        AgentConfig {
            runtime_type: RuntimeType::Acp,
            command: script_path.to_str().ok_or("utf8 script path")?.to_owned(),
            args: vec!["acp".to_owned()],
            enabled: true,
            discover_models: true,
        },
    );

    let store = AsyncSqliteStore::open_in_memory().await?;
    let redactor = SecretRedactor::new();
    let tracer = WireTracer::new(false, 4096, redactor.clone())?;
    let registry = AgentRegistry::from_config(&cfg, tracer.clone(), Some(Arc::new(store.clone())))?;
    let server = AcpServer::new(cfg, store, registry, redactor, tracer);

    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    let _init = client.initialize().await?;

    let workspace = TempDir::new()?;
    let new_resp = client.session_new(workspace.path(), json!([])).await?;
    let session_id = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();

    // Fire prompt and wait deterministically for the child's live streaming chunk.
    let _prompt_id = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "trigger mid-turn hang"}]
            }),
        )
        .await?;

    let mut saw_live_chunk = false;
    for _ in 0..8 {
        let frame = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?;
        if frame["params"]["update"]["sessionUpdate"] == "agent_message_chunk"
            && frame["params"]["update"]["content"]["text"]
                .as_str()
                .is_some_and(|t| t.contains("mid-turn-live"))
        {
            saw_live_chunk = true;
            break;
        }
    }
    assert!(saw_live_chunk, "expected live chunk confirming active turn");

    // Read child + grandchild PIDs written before the live chunk was emitted.
    let pid_text = std::fs::read_to_string(&pid_file)?;
    let pids: Vec<i32> = pid_text
        .split_whitespace()
        .map(str::parse::<i32>)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(pids.len(), 2, "expected child and grandchild PIDs");

    // Abruptly close stdin (EOF) while the turn is mid-flight.
    client.close_and_join().await?;

    // Verify neither child nor grandchild remains alive (bounded reap check).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let any_alive = pids.iter().any(|pid| process_is_alive(*pid));
        if !any_alive {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "orphaned child/grandchild process survived EOF teardown: {pids:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    Ok(())
}

#[cfg(unix)]
fn process_is_alive(pid: i32) -> bool {
    // On Linux PID namespaces (e.g. containers/sandboxes), a terminated
    // reparented grandchild can linger briefly in zombie (`Z`) state until PID 1
    // reaps it; `kill -0` still succeeds on zombies, so treat `Z`/`X` as dead.
    #[cfg(target_os = "linux")]
    if let Ok(status_text) = std::fs::read_to_string(format!("/proc/{pid}/status")) {
        for line in status_text.lines() {
            if let Some(rest) = line.strip_prefix("State:") {
                let state_char = rest.trim_start().chars().next();
                if matches!(state_char, Some('Z' | 'X' | 'x')) {
                    return false;
                }
            }
        }
    }

    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Empirical probe verifying the exact ACP v1 schema surface already available
/// in `agent-client-protocol = "5.7.0"` (`agent-client-protocol-schema = "1.23.1"`),
/// confirming what Stages 1–4 can use directly before the Stage 5 bump to `5.8.x`.

#[test]
fn acp_5_7_schema_surface_empirical_probe() -> TestResult<()> {
    // 1. InitializeRequest parses full `clientCapabilities`, `clientInfo`, and `_meta`.
    let init_req: InitializeRequest =
        serde_json::from_value(ClientProfile::FullV1.initialize_params())?;
    assert_eq!(init_req.protocol_version, ProtocolVersion::V1);
    assert!(init_req.client_capabilities.fs.read_text_file);
    assert!(init_req.client_capabilities.fs.write_text_file);
    assert!(init_req.client_capabilities.terminal);
    assert_eq!(
        init_req.client_info.as_ref().map(|info| info.name.as_str()),
        Some("acp-fake-client")
    );
    assert_eq!(
        init_req
            .client_capabilities
            .meta
            .as_ref()
            .and_then(|m| m.get("terminal_output"))
            .and_then(Value::as_bool),
        Some(true)
    );

    // 2. ContentBlock::{Resource, ResourceLink} exist in 5.7.0 (Stage 2 Item 5).
    let resource_block = ContentBlock::Resource(EmbeddedResource::new(
        EmbeddedResourceResource::TextResourceContents(TextResourceContents::new(
            "fn main() {}",
            "file:///workspace/src/main.rs",
        )),
    ));
    let link_block = ContentBlock::ResourceLink(ResourceLink::new(
        "main.rs",
        "file:///workspace/src/main.rs",
    ));
    assert_eq!(serde_json::to_value(&resource_block)?["type"], "resource");
    assert_eq!(serde_json::to_value(&link_block)?["type"], "resource_link");

    // 3. CurrentModeUpdate, AvailableCommandsUpdate, Diff, and ToolCallLocation exist in 5.7.0.
    let mode_update = SessionUpdate::CurrentModeUpdate(CurrentModeUpdate::new("plan"));
    assert_eq!(
        serde_json::to_value(&mode_update)?["sessionUpdate"],
        "current_mode_update"
    );

    let cmds_update = SessionUpdate::AvailableCommandsUpdate(AvailableCommandsUpdate::new(vec![]));
    assert_eq!(
        serde_json::to_value(&cmds_update)?["sessionUpdate"],
        "available_commands_update"
    );

    let diff_content = ToolCallContent::Diff(
        Diff::new("/workspace/src/lib.rs", "pub fn a() {}\n").old_text("fn a() {}\n"),
    );
    assert_eq!(serde_json::to_value(&diff_content)?["type"], "diff");

    let loc = ToolCallLocation::new("/workspace/src/lib.rs").line(42);
    assert_eq!(serde_json::to_value(&loc)?["line"], 42);

    // 4. NewSessionRequest preserves client-forwarded `mcpServers` entries.
    let new_req: NewSessionRequest = serde_json::from_value(json!({
        "cwd": "/workspace",
        "mcpServers": [
            {
                "name": "demo-stdio",
                "command": "/usr/bin/env",
                "args": [],
                "env": []
            }
        ]
    }))?;
    assert_eq!(new_req.mcp_servers.len(), 1);

    Ok(())
}

/// Stage 1 Item 1: `initialize` negotiates `NegotiatedClientCapabilities`,
/// advertises `agentCapabilities._meta.nexus.workspaceRevoke = 1`, does NOT
/// advertise `mcpCapabilities.http`, and adapts notice emission between
/// `FullV1` and `MinimalV1` clients.

#[tokio::test]
async fn stage1_initialize_negotiates_capabilities_and_advertises_nexus_meta() -> TestResult<()> {
    let forwarded = json!([
        {
            "name": "client-stdio-demo",
            "command": "/usr/bin/env",
            "args": ["demo"],
            "env": [{ "name": "SECRET", "value": "sk_never_expose_in_notice" }]
        }
    ]);

    // 1. FullV1 client negotiates `session.notices` -> receives structured `notice` update.
    {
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
        let init = client.initialize().await?;
        assert_eq!(
            init["result"]["agentCapabilities"]["_meta"]["nexus"]["workspaceRevoke"],
            1
        );
        assert_ne!(
            init["result"]["agentCapabilities"]["mcpCapabilities"]["http"],
            json!(true),
            "must never advertise mcpCapabilities.http without secure header handling"
        );

        let workspace = TempDir::new()?;
        let new_resp = client
            .session_new(workspace.path(), forwarded.clone())
            .await?;
        let session_id = new_resp["result"]["sessionId"]
            .as_str()
            .ok_or("missing sessionId")?
            .to_owned();

        // Post-response available_commands_update followed by structured notice.
        let cmds = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?;
        assert_eq!(
            cmds["params"]["update"]["sessionUpdate"],
            "available_commands_update"
        );
        let notice = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?;
        assert_eq!(notice["method"], "session/update");
        assert_eq!(notice["params"]["sessionId"], session_id);
        assert_eq!(notice["params"]["update"]["sessionUpdate"], "notice");
        assert_eq!(notice["params"]["update"]["severity"], "info");
        let desc = notice["params"]["update"]["description"]
            .as_str()
            .ok_or("missing notice description")?;
        assert!(desc.contains("client-stdio-demo"));
        assert!(!desc.contains("sk_never_expose_in_notice"));

        // Ephemeral notices must never pollute SQLite `session_events`.
        assert!(
            store
                .list_events_after(SessionId::new(&session_id)?, None)
                .await?
                .is_empty()
        );
        client.close_and_join().await?;
    }

    // 2. MinimalV1 client does not advertise `session.notices` -> degrades to `agent_thought_chunk`.
    {
        let (codex, _agy) = build_multi_runtime_adapters()?;
        let store = AsyncSqliteStore::open_in_memory().await?;
        let server = build_test_server(
            NexusConfig::default(),
            store,
            vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
            SecretRedactor::new(),
            false,
        )
        .await?;

        let mut client = FakeAcpClient::connect(server, ClientProfile::MinimalV1);
        let _init = client.initialize().await?;
        let workspace = TempDir::new()?;
        let _new_resp = client.session_new(workspace.path(), forwarded).await?;

        let cmds_min = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?;
        assert_eq!(
            cmds_min["params"]["update"]["sessionUpdate"],
            "available_commands_update"
        );
        let fallback = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?;
        assert_eq!(fallback["method"], "session/update");
        assert_eq!(
            fallback["params"]["update"]["sessionUpdate"],
            "agent_thought_chunk"
        );
        let text = fallback["params"]["update"]["content"]["text"]
            .as_str()
            .ok_or("missing fallback text")?;
        assert!(text.contains("client-stdio-demo"));
        assert!(!text.contains("sk_never_expose_in_notice"));
        client.close_and_join().await?;
    }

    Ok(())
}

/// Stage 1 Item 2: `_nexus/workspace/revoke` (and deprecated alias), `_meta.traceparent`
/// extraction without forwarding `_meta.baggage`, and `current_mode_update` emission
/// alongside `config_option_update`.

#[cfg(unix)]
#[tokio::test]
async fn stage1_traceparent_propagates_over_stdio_to_acp_child_without_baggage() -> TestResult<()> {
    use std::os::unix::fs::PermissionsExt;

    const TRACEPARENT: &str = "00-11223344556677889900aabbccddeeff-0123456789abcdef-01";
    const BAGGAGE_SECRET: &str = "baggage_secret_must_never_reach_child";

    let tmp = TempDir::new()?;
    let captured_prompt = tmp.path().join("captured_prompt.json");
    let script_path = tmp.path().join("mock_traceparent_acp_child.sh");

    let script = format!(
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "mock-acp-trace 1.0.0"
  exit 0
fi

OUT_FILE="{out_file}"

while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"protocolVersion":1,"agentCapabilities":{{}}}}}}\n' "$id"
      ;;
    *'"method":"session/new"'*)
      id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"sessionId":"native-trace-1","configOptions":[{{"id":"model","name":"Model","category":"model","type":"select","currentValue":"gemini-3-pro","options":[{{"value":"gemini-3-pro","name":"Gemini 3 Pro"}}]}}],"models":{{"currentModelId":"gemini-3-pro","availableModels":[{{"modelId":"gemini-3-pro","name":"Gemini 3 Pro"}}]}} }}}}\n' "$id"
      ;;
    *'"method":"session/prompt"'*)
      printf '%s\n' "$line" > "$OUT_FILE"
      id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      printf '{{"jsonrpc":"2.0","method":"session/update","params":{{"sessionId":"native-trace-1","update":{{"sessionUpdate":"agent_message_chunk","content":{{"type":"text","text":"traced-ok"}}}}}}}}\n'
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"stopReason":"end_turn"}}}}\n' "$id"
      ;;
  esac
done
"#,
        out_file = captured_prompt.display()
    );

    {
        std::fs::write(&script_path, script)?;
        let mut perms = std::fs::metadata(&script_path)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script_path, perms)?;
    }

    let mut cfg = NexusConfig::default();
    cfg.agents.clear();
    cfg.orchestrator.default_agent = "antigravity".to_owned();
    cfg.agents.insert(
        "antigravity".to_owned(),
        AgentConfig {
            runtime_type: RuntimeType::Acp,
            command: script_path.to_str().ok_or("utf8 script path")?.to_owned(),
            args: vec!["acp".to_owned()],
            enabled: true,
            discover_models: true,
        },
    );

    let store = AsyncSqliteStore::open_in_memory().await?;
    let redactor = SecretRedactor::new();
    let tracer = WireTracer::new(false, 4096, redactor.clone())?;
    let registry = AgentRegistry::from_config(&cfg, tracer.clone(), Some(Arc::new(store.clone())))?;
    let server = AcpServer::new(cfg, store, registry, redactor, tracer);

    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    let _init = client.initialize().await?;

    let workspace = TempDir::new()?;
    let new_resp = client.session_new(workspace.path(), json!([])).await?;
    let session_id = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();

    let pid = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "hello traced child"}],
                "_meta": {
                    "traceparent": TRACEPARENT,
                    "baggage": BAGGAGE_SECRET
                }
            }),
        )
        .await?;
    let (prompt_resp, _) = client.read_until_response(pid, DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(prompt_resp["result"]["stopReason"], "end_turn");

    let child_frame: Value = serde_json::from_str(&std::fs::read_to_string(&captured_prompt)?)?;
    assert_eq!(child_frame["params"]["_meta"]["traceparent"], TRACEPARENT);
    assert!(child_frame["params"]["_meta"].get("baggage").is_none());
    assert!(!child_frame.to_string().contains(BAGGAGE_SECRET));

    client.close_and_join().await?;
    Ok(())
}

/// Stage 1 Item 3: `WorkspacePermissionManager` hard-denies Trojan Source bidi
/// controls (`U+202E`) without prompting, and escalates mixed-script homoglyphs
/// (`U+0430`) even on a trusted workspace with explicit `U+XXXX` warnings.

#[tokio::test]
async fn stage3_local_slash_commands_execute_in_zero_llm_tokens_without_mutating_events()
-> TestResult<()> {
    const SLASH_SECRET: &str = "sk_slash_recall_secret_777";

    let (codex, agy) = build_multi_runtime_adapters()?;
    let store = AsyncSqliteStore::open_in_memory().await?;
    let mut redactor = SecretRedactor::new();
    redactor.register(SecretString::from(SLASH_SECRET.to_owned()));

    let server = build_test_server(
        NexusConfig::default(),
        store.clone(),
        vec![
            Arc::clone(&codex) as Arc<dyn RuntimeAdapter>,
            Arc::clone(&agy) as Arc<dyn RuntimeAdapter>,
        ],
        redactor,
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

    // 1. Verify post-response `available_commands_update` announces all 5 `/nexus-*` commands.
    let cmds_frame = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(
        cmds_frame["params"]["update"]["sessionUpdate"],
        "available_commands_update"
    );
    let cmd_names: Vec<&str> = cmds_frame["params"]["update"]["availableCommands"]
        .as_array()
        .ok_or("missing availableCommands array")?
        .iter()
        .filter_map(|c| c.get("name").and_then(Value::as_str))
        .collect();
    for expected in [
        "nexus-status",
        "nexus-recall",
        "nexus-handoff",
        "nexus-mcp",
        "nexus-trust",
    ] {
        assert!(
            cmd_names.contains(&expected),
            "missing '{expected}' in availableCommands: {cmd_names:?}"
        );
    }

    // 2. Run one real turn so FTS5, checkpoints, and metrics are populated.
    let p1 = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{
                    "type": "text",
                    "text": format!("Audit sql_fts5_anchor with secret {SLASH_SECRET}")
                }]
            }),
        )
        .await?;
    let (r1, _u1) = client.read_until_response(p1, DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(r1["result"]["stopReason"], "end_turn");
    assert_eq!(codex.recorded_prompts().len(), 1);

    let sid = SessionId::new(&session_id)?;
    let events_before = store.list_events_after(sid.clone(), None).await?;
    let checkpoints_before = store.list_checkpoints(sid.clone()).await?;

    // 3. Execute all local `/nexus-*` commands -> 0 LLM turns, redacted, store untouched.
    for (cmd_text, expected_marker) in [
        ("/nexus-status", "[kat0-nexus status]"),
        ("/nexus-recall sql_fts5_anchor", "[kat0-nexus recall]"),
        ("/nexus-handoff", "[kat0-nexus handoff]"),
        ("/nexus-handoff fresh", "fresh_handoff=true"),
        ("/nexus-mcp", "[kat0-nexus mcp]"),
        ("/nexus-trust", "[kat0-nexus trust]"),
        ("/nexus-unknown", "Unknown local command"),
    ] {
        let pid = client
            .send_request_raw(
                "session/prompt",
                json!({
                    "sessionId": session_id,
                    "prompt": [{"type": "text", "text": cmd_text}]
                }),
            )
            .await?;
        let (resp, updates) = client.read_until_response(pid, DEFAULT_IO_TIMEOUT).await?;
        assert_eq!(resp["result"]["stopReason"], "end_turn");
        let combined: String = updates
            .iter()
            .filter(|u| u["params"]["update"]["sessionUpdate"] == "agent_message_chunk")
            .filter_map(|u| u["params"]["update"]["content"]["text"].as_str())
            .collect();
        assert!(
            combined.contains(expected_marker),
            "command '{cmd_text}' reply missing '{expected_marker}': {combined}"
        );
        assert!(
            !combined.contains(SLASH_SECRET),
            "command '{cmd_text}' leaked secret"
        );
    }

    assert_eq!(
        codex.recorded_prompts().len(),
        1,
        "local /nexus-* commands must execute in 0 LLM tokens"
    );
    assert_eq!(
        store.list_events_after(sid.clone(), None).await?.len(),
        events_before.len(),
        "local /nexus-* commands must never write to session_events"
    );
    assert_eq!(
        store.list_checkpoints(sid).await?,
        checkpoints_before,
        "local /nexus-* commands must never advance checkpoints"
    );

    // 4. Non-`/nexus-*` slash commands still pass through to the runtime untouched.
    let p_native = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "/plan inspect cargo workspace"}]
            }),
        )
        .await?;
    let (r_native, _) = client
        .read_until_response(p_native, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(r_native["result"]["stopReason"], "end_turn");
    assert_eq!(codex.recorded_prompts().len(), 2);
    assert_eq!(
        codex.recorded_prompts()[1].prompt,
        "/plan inspect cargo workspace"
    );

    client.close_and_join().await?;
    Ok(())
}

/// Stage 3 Item 11: `sessionCapabilities.{list, resume, title}`, strict `cwd`
/// isolation and cursor pagination in `session/list`, redacted auto-title +
/// `session/set_title` + `session_info_update`, and `session/resume` without
/// redundant history replay.

#[tokio::test]
async fn stage3_session_list_isolation_pagination_titles_and_resume_without_replay()
-> TestResult<()> {
    const TITLE_SECRET: &str = "sk_title_secret_do_not_persist_99";

    let (codex, agy) = build_multi_runtime_adapters()?;
    let data_dir = TempDir::new()?;
    let db_path = data_dir.path().join("sessions.db");
    let mut redactor = SecretRedactor::new();
    redactor.register(SecretString::from(TITLE_SECRET.to_owned()));

    let ws_alpha = TempDir::new()?;
    let ws_beta = TempDir::new()?;
    let alpha_canon = std::fs::canonicalize(ws_alpha.path())?;
    let beta_canon = std::fs::canonicalize(ws_beta.path())?;

    let s_alpha_1;
    let s_alpha_2;
    let s_beta_1;

    // 1. First client session: verify sessionCapabilities, auto-title, set_title, and session/list.
    {
        let server = build_test_server(
            NexusConfig::default(),
            AsyncSqliteStore::open(&db_path).await?,
            vec![
                Arc::clone(&codex) as Arc<dyn RuntimeAdapter>,
                Arc::clone(&agy) as Arc<dyn RuntimeAdapter>,
            ],
            redactor.clone(),
            false,
        )
        .await?;
        let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
        let init = client.initialize().await?;
        let sess_caps = &init["result"]["agentCapabilities"]["sessionCapabilities"];
        assert!(sess_caps["list"].is_object());
        assert!(sess_caps["resume"].is_object());
        assert!(sess_caps["title"].is_object());

        let r_a1 = client.session_new(ws_alpha.path(), json!([])).await?;
        s_alpha_1 = r_a1["result"]["sessionId"]
            .as_str()
            .ok_or("missing s_alpha_1")?
            .to_owned();
        let _ = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?; // available_commands_update

        let r_a2 = client.session_new(ws_alpha.path(), json!([])).await?;
        s_alpha_2 = r_a2["result"]["sessionId"]
            .as_str()
            .ok_or("missing s_alpha_2")?
            .to_owned();
        let _ = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?;

        let r_b1 = client.session_new(ws_beta.path(), json!([])).await?;
        s_beta_1 = r_b1["result"]["sessionId"]
            .as_str()
            .ok_or("missing s_beta_1")?
            .to_owned();
        let _ = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?;

        // First prompt on s_alpha_1 triggers redacted auto-title + session_info_update.
        let pid1 = client
            .send_request_raw(
                "session/prompt",
                json!({
                    "sessionId": s_alpha_1,
                    "prompt": [{"type": "text", "text": format!("Refactor parser with {TITLE_SECRET}")}]
                }),
            )
            .await?;
        let (_pr1, updates1) = client.read_until_response(pid1, DEFAULT_IO_TIMEOUT).await?;
        let auto_info = updates1
            .iter()
            .find(|u| u["params"]["update"]["sessionUpdate"] == "session_info_update")
            .ok_or("expected auto-title session_info_update")?;
        let auto_title = auto_info["params"]["update"]["title"]
            .as_str()
            .ok_or("missing auto title")?;
        assert!(auto_title.contains("Refactor parser"));
        assert!(!auto_title.contains(TITLE_SECRET));

        // Explicit `session/set_title` persists, emits session_info_update, and stays protected.
        let title_id = client
            .send_request_raw(
                "session/set_title",
                json!({
                    "sessionId": s_alpha_1,
                    "title": format!("Pinned custom title {TITLE_SECRET}")
                }),
            )
            .await?;
        let (title_resp, title_updates) = client
            .read_until_response(title_id, DEFAULT_IO_TIMEOUT)
            .await?;
        let persisted_title = title_resp["result"]["title"]
            .as_str()
            .ok_or("missing persisted title")?;
        assert!(persisted_title.contains("Pinned custom title"));
        assert!(!persisted_title.contains(TITLE_SECRET));
        assert!(title_updates.iter().any(|u| {
            u["params"]["update"]["sessionUpdate"] == "session_info_update"
                && u["params"]["update"]["title"] == persisted_title
        }));

        // Subsequent prompt must NOT overwrite client-supplied title.
        let pid2 = client
            .send_request_raw(
                "session/prompt",
                json!({
                    "sessionId": s_alpha_1,
                    "prompt": [{"type": "text", "text": "Second prompt should not change title"}]
                }),
            )
            .await?;
        let (_pr2, updates2) = client.read_until_response(pid2, DEFAULT_IO_TIMEOUT).await?;
        assert!(
            !updates2
                .iter()
                .any(|u| u["params"]["update"]["sessionUpdate"] == "session_info_update"),
            "subsequent prompt must not overwrite client-set title"
        );

        // `session/list` filtered to ws_alpha with page size 1 -> isolated & paginated.
        let list1_id = client
            .send_request_raw(
                "session/list",
                json!({
                    "cwd": ws_alpha.path().to_str().ok_or("non-utf8 path")?,
                    "limit": 1
                }),
            )
            .await?;
        let (list1_resp, _) = client
            .read_until_response(list1_id, DEFAULT_IO_TIMEOUT)
            .await?;
        let page1 = list1_resp["result"]["sessions"]
            .as_array()
            .ok_or("missing sessions array")?;
        assert_eq!(page1.len(), 1);
        assert_eq!(page1[0]["cwd"], alpha_canon.to_string_lossy().as_ref());
        assert!(
            page1[0]["updatedAt"]
                .as_str()
                .is_some_and(|ts| ts.ends_with('Z'))
        );
        let next_cursor = list1_resp["result"]["nextCursor"]
            .as_str()
            .ok_or("expected nextCursor")?;

        let list2_id = client
            .send_request_raw(
                "session/list",
                json!({
                    "cwd": ws_alpha.path().to_str().ok_or("non-utf8 path")?,
                    "cursor": next_cursor,
                    "limit": 10
                }),
            )
            .await?;
        let (list2_resp, _) = client
            .read_until_response(list2_id, DEFAULT_IO_TIMEOUT)
            .await?;
        let page2 = list2_resp["result"]["sessions"]
            .as_array()
            .ok_or("missing page2 sessions")?;
        assert_eq!(page2.len(), 1);
        assert!(list2_resp["result"].get("nextCursor").is_none());

        let listed_alpha_ids: Vec<&str> = page1
            .iter()
            .chain(page2.iter())
            .filter_map(|s| s["sessionId"].as_str())
            .collect();
        assert!(listed_alpha_ids.contains(&s_alpha_1.as_str()));
        assert!(listed_alpha_ids.contains(&s_alpha_2.as_str()));
        assert!(!listed_alpha_ids.contains(&s_beta_1.as_str()));

        // Malformed/tampered cursor must fail with ERR_INVALID_PARAMS.
        let bad_cur_id = client
            .send_request_raw(
                "session/list",
                json!({
                    "cursor": "tampered!!not-valid"
                }),
            )
            .await?;
        let (bad_cur_resp, _) = client
            .read_until_response(bad_cur_id, DEFAULT_IO_TIMEOUT)
            .await?;
        assert_eq!(bad_cur_resp["error"]["code"], ERR_INVALID_PARAMS);

        client.close_and_join().await?;
    }

    // 2. Reopen the database on a fresh connection and invoke `session/resume`.
    {
        let server = build_test_server(
            NexusConfig::default(),
            AsyncSqliteStore::open(&db_path).await?,
            vec![
                Arc::clone(&codex) as Arc<dyn RuntimeAdapter>,
                Arc::clone(&agy) as Arc<dyn RuntimeAdapter>,
            ],
            redactor,
            false,
        )
        .await?;
        let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
        let _init = client.initialize().await?;

        // Resuming s_alpha_1 with ws_beta's cwd must fail closed (workspace isolation).
        let wrong_cwd_id = client
            .send_request_raw(
                "session/resume",
                json!({
                    "sessionId": s_alpha_1,
                    "cwd": beta_canon.to_string_lossy(),
                    "mcpServers": []
                }),
            )
            .await?;
        let (wrong_cwd_resp, _) = client
            .read_until_response(wrong_cwd_id, DEFAULT_IO_TIMEOUT)
            .await?;
        assert_eq!(wrong_cwd_resp["error"]["code"], ERR_INVALID_PARAMS);

        // Resuming s_alpha_1 with its own workspace restores session WITHOUT history replay.
        let resume_id = client
            .send_request_raw(
                "session/resume",
                json!({
                    "sessionId": s_alpha_1,
                    "cwd": alpha_canon.to_string_lossy(),
                    "mcpServers": []
                }),
            )
            .await?;
        let (resume_resp, pre_updates) = client
            .read_until_response(resume_id, DEFAULT_IO_TIMEOUT)
            .await?;
        assert!(resume_resp.get("result").is_some());
        assert!(
            !pre_updates.iter().any(|u| {
                matches!(
                    u["params"]["update"]["sessionUpdate"].as_str(),
                    Some("user_message_chunk" | "agent_message_chunk")
                )
            }),
            "session/resume must NOT replay historical chat messages"
        );
        let post_cmds = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?;
        assert_eq!(
            post_cmds["params"]["update"]["sessionUpdate"],
            "available_commands_update"
        );

        client.close_and_join().await?;
    }

    Ok(())
}

/// Stage 3 Item 12: opt-in `permissions.fs_backend = "client"` delegates
/// authorized `fs/read_text_file` & `fs/write_text_file` to the ACP editor
/// strictly *after* workspace policy approval and `.git` metadata blocking,
/// while `fs_backend = "sandbox"` (default) and `MinimalV1` clients always use
/// `cap-std`.

#[tokio::test]
async fn stage5_session_fork_isolates_parent_child_reconstructs_cross_runtime_and_emits_message_id()
-> TestResult<()> {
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
    let init = client.initialize().await?;
    assert_eq!(init["result"]["protocolVersion"], 1);
    let sess_caps = &init["result"]["agentCapabilities"]["sessionCapabilities"];
    assert!(sess_caps["close"].is_object());
    assert!(sess_caps["fork"].is_object());

    let workspace = TempDir::new()?;
    let new_resp = client.session_new(workspace.path(), json!([])).await?;
    let parent_id = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing parent sessionId")?
        .to_owned();
    let _ = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?; // available_commands_update

    // Turn 1 on `codex` in parent session -> verify stable `messageId` on `agent_message_chunk`.
    let p1 = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": parent_id,
                "prompt": [{"type": "text", "text": "parent architecture decision: use sqlite WAL"}]
            }),
        )
        .await?;
    let (r1, notifs1) = client.read_until_response(p1, DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(r1["result"]["stopReason"], "end_turn");

    let chunk_message_ids: Vec<&str> = notifs1
        .iter()
        .filter_map(|f| {
            let upd = &f["params"]["update"];
            (upd["sessionUpdate"] == "agent_message_chunk")
                .then(|| upd["messageId"].as_str())
                .flatten()
        })
        .collect();
    assert!(
        !chunk_message_ids.is_empty()
            && chunk_message_ids.iter().all(|id| id.starts_with("msg-ev-")),
        "expected stable msg-ev-* messageId on agent_message_chunk, got {chunk_message_ids:?}"
    );

    let parent_sid = SessionId::new(&parent_id)?;
    let parent_events_before = store
        .list_events_after(parent_sid.clone(), None)
        .await?
        .len();
    assert!(parent_events_before >= 2);
    assert!(
        !store
            .list_runtime_sessions(parent_sid.clone())
            .await?
            .is_empty(),
        "parent must have an active native codex runtime session"
    );

    // Fork the parent session.
    let fork_req = client
        .send_request_raw(
            "session/fork",
            json!({
                "sessionId": parent_id,
                "cwd": workspace.path().to_str().ok_or("utf8")?
            }),
        )
        .await?;
    let (fork_resp, _) = client
        .read_until_response(fork_req, DEFAULT_IO_TIMEOUT)
        .await?;
    let fork_id = fork_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing forked sessionId")?
        .to_owned();
    assert_ne!(fork_id, parent_id);
    assert!(fork_resp["result"]["configOptions"].is_array());

    // Fork MUST NOT inherit native `runtime_sessions` or `checkpoints`.
    let fork_sid = SessionId::new(&fork_id)?;
    assert!(
        store
            .list_runtime_sessions(fork_sid.clone())
            .await?
            .is_empty(),
        "forked session must not clone native runtime_sessions"
    );
    assert!(
        store.list_checkpoints(fork_sid.clone()).await?.is_empty(),
        "forked session must not clone parent checkpoints"
    );
    assert_eq!(
        store.list_events_after(fork_sid.clone(), None).await?.len(),
        parent_events_before
    );

    // Switch forked session to `antigravity:gemini-3-pro` and run a prompt.
    let (sw_resp, _) = client
        .set_config_option(&fork_id, "model", "antigravity:gemini-3-pro")
        .await?;
    assert!(sw_resp.get("result").is_some());

    let p_fork = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": fork_id,
                "prompt": [{"type": "text", "text": "continue from forked branch"}]
            }),
        )
        .await?;
    let (r_fork, _) = client
        .read_until_response(p_fork, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(r_fork["result"]["stopReason"], "end_turn");

    // Verify `agy` received a conservative cross-runtime handoff containing parent context.
    let agy_prompts = agy.recorded_prompts();
    assert_eq!(agy_prompts.len(), 1);
    let handoff = agy_prompts[0]
        .handoff_context
        .as_deref()
        .ok_or("expected conservative handoff context for forked cross-runtime turn")?;
    assert!(
        handoff.contains("parent architecture decision: use sqlite WAL"),
        "expected parent history inside forked handoff, got: {handoff}"
    );

    // Parent session event history remains strictly isolated from fork mutations.
    assert_eq!(
        store.list_events_after(parent_sid, None).await?.len(),
        parent_events_before
    );
    assert!(store.list_events_after(fork_sid, None).await?.len() > parent_events_before);

    client.close_and_join().await?;
    Ok(())
}

/// Stage 5 Item 19B (opt-in `--features acp-unstable-v2`): negotiates v2 ONLY
/// when requested, keeps v1 clients on v1, emits `cursor_update` anchors, and
/// forks cleanly at an earlier `cursorId` while rejecting unknown cursors.

#[cfg(feature = "acp-unstable-v2")]
#[tokio::test]
async fn stage5_unstable_v2_feature_negotiates_v2_emits_cursor_update_and_forks_at_cursor()
-> TestResult<()> {
    // 1. Even with `acp-unstable-v2` compiled in, a v1 client still negotiates protocolVersion 1.
    {
        let (codex, _agy) = build_multi_runtime_adapters()?;
        let store = AsyncSqliteStore::open_in_memory().await?;
        let server = build_test_server(
            NexusConfig::default(),
            store,
            vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
            SecretRedactor::new(),
            false,
        )
        .await?;
        let mut v1_client = FakeAcpClient::connect(server, ClientProfile::FullV1);
        let v1_init = v1_client.initialize().await?;
        assert_eq!(v1_init["result"]["protocolVersion"], 1);
        v1_client.close_and_join().await?;
    }

    // 2. A client explicitly requesting protocolVersion 2 negotiates v2 and receives `cursor_update`.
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
    let mut v2_params = ClientProfile::FullV1.initialize_params();
    v2_params["protocolVersion"] = json!(2);
    let init_id = client.send_request_raw("initialize", v2_params).await?;
    let (v2_init, _) = client
        .read_until_response(init_id, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(v2_init["result"]["protocolVersion"], 2);

    let workspace = TempDir::new()?;
    let new_resp = client.session_new(workspace.path(), json!([])).await?;
    let parent_id = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing parent sessionId")?
        .to_owned();
    let _ = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?; // available_commands_update

    // Turn 1 -> capture `cursor_update` (`cur-ev-...`).
    let p1 = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": parent_id,
                "prompt": [{"type": "text", "text": "turn one milestone"}]
            }),
        )
        .await?;
    let (r1, notifs1) = client.read_until_response(p1, DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(r1["result"]["stopReason"], "end_turn");

    let cursor_turn_1 = notifs1
        .iter()
        .find_map(|f| {
            let upd = &f["params"]["update"];
            (upd["sessionUpdate"] == "cursor_update")
                .then(|| upd["cursorId"].as_str().map(str::to_owned))
                .flatten()
        })
        .ok_or("expected cursor_update notification under acp-unstable-v2")?;
    assert!(cursor_turn_1.starts_with("cur-ev-"));

    // Turn 2 adds extra events after Turn 1's cursor.
    let p2 = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": parent_id,
                "prompt": [{"type": "text", "text": "turn two divergence"}]
            }),
        )
        .await?;
    let (r2, _) = client.read_until_response(p2, DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(r2["result"]["stopReason"], "end_turn");

    // Unknown cursorId must fail with ERR_INVALID_PARAMS.
    let bad_fork_id = client
        .send_request_raw(
            "session/fork",
            json!({
                "sessionId": parent_id,
                "cursorId": "cur-ev-99999999"
            }),
        )
        .await?;
    let (bad_fork_resp, _) = client
        .read_until_response(bad_fork_id, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(bad_fork_resp["error"]["code"], ERR_INVALID_PARAMS);

    // Fork at Turn 1's cursor -> forked session contains Turn 1 only, not Turn 2.
    let fork_req = client
        .send_request_raw(
            "session/fork",
            json!({
                "sessionId": parent_id,
                "cursorId": cursor_turn_1
            }),
        )
        .await?;
    let (fork_resp, _) = client
        .read_until_response(fork_req, DEFAULT_IO_TIMEOUT)
        .await?;
    let fork_id = fork_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing forked sessionId")?
        .to_owned();

    let fork_events = store
        .list_events_after(SessionId::new(&fork_id)?, None)
        .await?;
    assert!(
        fork_events
            .iter()
            .any(|ev| ev.content.contains("turn one milestone")),
        "fork at cursor_turn_1 must retain Turn 1 events"
    );
    assert!(
        !fork_events
            .iter()
            .any(|ev| ev.content.contains("turn two divergence")),
        "fork at cursor_turn_1 must exclude Turn 2 events after the cursor"
    );

    client.close_and_join().await?;
    Ok(())
}

#[tokio::test]
async fn acp_send_now_with_open_permission_and_parallel_card_closure_on_cancel_error_and_exit()
-> Result<(), Box<dyn std::error::Error>> {
    use kat0_nexus_core::error::CoreError;
    use kat0_nexus_core::mcp::McpServerInjection;
    use kat0_nexus_core::permissions::{
        CanonicalWorkspaceRoot, GateRequest, OperationKind, PermissionDecision,
    };
    use kat0_nexus_core::runtime::{
        BoxFuture, ModelDescriptor, NativeSessionHandle, PromptInput, RuntimeAdapter,
        RuntimeCatalog, ToolCallEventKind, ToolCallEventStatus, TurnEvent, TurnEventSink,
        TurnOutcome,
    };
    use kat0_nexus_core::session::TurnState;

    struct ParallelCardRuntime {
        runtime_id: RuntimeId,
    }

    impl RuntimeAdapter for ParallelCardRuntime {
        fn runtime_id(&self) -> &RuntimeId {
            &self.runtime_id
        }

        fn binary_version(&self) -> BoxFuture<'_, Result<String, CoreError>> {
            Box::pin(async { Ok("1.0.0".to_owned()) })
        }

        fn discover_models(&self) -> BoxFuture<'_, Result<RuntimeCatalog, CoreError>> {
            let rid = self.runtime_id.clone();
            Box::pin(async move {
                Ok(RuntimeCatalog {
                    catalog_format: 1,
                    runtime_id: rid.clone(),
                    binary_version: "1.0.0".to_owned(),
                    models: vec![ModelDescriptor {
                        runtime_id: rid,
                        model_id: "mock-model".to_owned(),
                        display_name: "Mock Model".to_owned(),
                        provider: "mock".to_owned(),
                        context_window_tokens: Some(128_000),
                        reasoning_options: Vec::new(),
                        default_reasoning: None,
                        fast_mode: None,
                        context_window_options: Vec::new(),
                    }],
                    modes: Vec::new(),
                    default_mode: None,
                    capabilities: Default::default(),
                    discovered_at_ms: 0,
                })
            })
        }

        fn start_session(
            &self,
            _session_id: &SessionId,
            _workspace_root: &CanonicalWorkspaceRoot,
            _model_id: &str,
            _reasoning_effort: Option<&str>,
            _mcp_servers: &[McpServerInjection],
            _sandbox: &kat0_nexus_core::permissions::NativeSandboxPolicy,
        ) -> BoxFuture<'_, Result<NativeSessionHandle, CoreError>> {
            let rid = self.runtime_id.clone();
            Box::pin(async move {
                Ok(NativeSessionHandle {
                    runtime_id: rid,
                    native_session_id: "parallel-native-1".to_owned(),
                })
            })
        }

        fn run_turn(
            &self,
            input: PromptInput,
            mut sink: TurnEventSink,
        ) -> BoxFuture<'_, Result<TurnOutcome, CoreError>> {
            Box::pin(async move {
                let prefix = match input.prompt.as_str() {
                    "ask-and-cancel" => "cancel",
                    "runtime-error" => "err",
                    "child-exit" => "exit",
                    _ => "ok",
                };
                for idx in 1..=3 {
                    sink(TurnEvent::ToolCallStarted {
                        call_id: format!("{prefix}-card-{idx}"),
                        title: format!("Parallel {idx}"),
                        kind: ToolCallEventKind::Execute,
                        status: ToolCallEventStatus::InProgress,
                        locations: vec![],
                        diff: None,
                    });
                }
                match input.prompt.as_str() {
                    "ask-and-cancel" => {
                        let mediator = input
                            .host_mediator
                            .ok_or_else(|| CoreError::Runtime("missing mediator".to_owned()))?;
                        let decision = mediator
                            .permission_gate()
                            .ok_or_else(|| {
                                CoreError::Runtime("missing permission gate".to_owned())
                            })?
                            .authorize_decision(GateRequest {
                                session_id: &input.session_id,
                                workspace_root: &input.workspace_root,
                                runtime_id: &self.runtime_id,
                                operation: &OperationKind::NetworkAccess {
                                    target: "https://example.com".to_owned(),
                                },
                                runtime_decision: PermissionDecision::Ask,
                                tool_call_id: None,
                            })
                            .await?;
                        assert_eq!(decision, PermissionDecision::Deny);
                        Ok(TurnOutcome {
                            state: TurnState::Cancelled,
                            final_text: String::new(),
                            real_input_tokens: None,
                            cache_tokens: None,
                            real_output_tokens: None,
                            context_used_tokens: None,
                            context_window_tokens: None,
                            error: None,
                            confirmed_model_id: None,
                        })
                    }
                    "runtime-error" => {
                        Err(CoreError::Runtime("simulated runtime error".to_owned()))
                    }
                    "child-exit" => {
                        Err(CoreError::RuntimeExited("simulated child exit".to_owned()))
                    }
                    _ => {
                        sink(TurnEvent::TextDelta("follow-up-ok".to_owned()));
                        Ok(TurnOutcome {
                            state: TurnState::Completed,
                            final_text: "follow-up-ok".to_owned(),
                            real_input_tokens: None,
                            cache_tokens: None,
                            real_output_tokens: None,
                            context_used_tokens: None,
                            context_window_tokens: None,
                            error: None,
                            confirmed_model_id: None,
                        })
                    }
                }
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

    let cfg = NexusConfig::default();
    let store = AsyncSqliteStore::open_in_memory().await?;
    let adapter = Arc::new(ParallelCardRuntime {
        runtime_id: RuntimeId::new("codex")?,
    });
    let server = build_test_server(
        cfg,
        store,
        vec![adapter as Arc<dyn RuntimeAdapter>],
        SecretRedactor::new(),
        false,
    )
    .await
    .map_err(|e| format!("{e}"))?;

    use crate::support::wire::{read_json, read_until_response_id, send_json};

    let (mut client_to_srv, srv_read) = tokio::io::duplex(65_536);
    let (srv_write, client_from_srv) = tokio::io::duplex(65_536);
    let server_task =
        tokio::spawn(async move { server.serve_io(BufReader::new(srv_read), srv_write).await });
    let mut client_reader = BufReader::new(client_from_srv);

    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": ClientProfile::FullV1.initialize_params()
        }),
    )
    .await?;
    let _ = read_until_response_id(&mut client_reader, 1).await?;

    let workspace = TempDir::new()?;
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/new",
            "params": { "cwd": workspace.path().canonicalize()?, "mcpServers": [] }
        }),
    )
    .await?;
    let (new_resp, _) = read_until_response_id(&mut client_reader, 2).await?;
    let session_id = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();

    // 1. "Send now" while a real interactive permission dialog is open + 3 parallel cards open.
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "ask-and-cancel"}]
            }
        }),
    )
    .await?;

    let mut pre_cancel_frames = Vec::new();
    let perm_req_id = loop {
        let frame =
            tokio::time::timeout(DEFAULT_IO_TIMEOUT, read_json(&mut client_reader)).await??;
        if frame.get("method").and_then(Value::as_str) == Some("session/request_permission") {
            break frame["id"].clone();
        }
        pre_cancel_frames.push(frame);
    };

    let send_now_started = std::time::Instant::now();
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "method": "session/cancel",
            "params": { "sessionId": session_id }
        }),
    )
    .await?;
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "follow-up"}]
            }
        }),
    )
    .await?;

    let mut turn1_frames = pre_cancel_frames;
    let mut resp1 = None;
    let mut resp2 = None;
    while resp1.is_none() || resp2.is_none() {
        let frame =
            tokio::time::timeout(DEFAULT_IO_TIMEOUT, read_json(&mut client_reader)).await??;
        match frame.get("id").and_then(Value::as_u64) {
            Some(3) => resp1 = Some(frame),
            Some(4) => resp2 = Some(frame),
            _ => {
                if resp1.is_none() {
                    turn1_frames.push(frame);
                }
            }
        }
    }
    let send_now_elapsed = send_now_started.elapsed();
    assert!(
        send_now_elapsed <= Duration::from_secs(3),
        "Send now must claim slot within 3s CANCEL_DRAIN_TIMEOUT, took {send_now_elapsed:?}"
    );
    assert_eq!(
        resp1
            .as_ref()
            .and_then(|r| r["result"]["stopReason"].as_str()),
        Some("cancelled")
    );
    assert_eq!(
        resp2
            .as_ref()
            .and_then(|r| r["result"]["stopReason"].as_str()),
        Some("end_turn")
    );
    assert!(
        turn1_frames
            .iter()
            .any(|f| f["method"] == "$/cancel_request" && f["params"]["requestId"] == perm_req_id),
        "expected $/cancel_request for open permission before Turn 1 finishes"
    );
    for idx in 1..=3 {
        let call_id = format!("cancel-card-{idx}");
        let closures = turn1_frames
            .iter()
            .filter(|f| {
                f["params"]["update"]["sessionUpdate"] == "tool_call_update"
                    && f["params"]["update"]["toolCallId"] == call_id
                    && f["params"]["update"]["status"] == "failed"
            })
            .count();
        assert_eq!(
            closures, 1,
            "expected single failed closure for {call_id} before Turn 1 response"
        );
    }

    // 2. Runtime error and child exit paths each close all 3 open cards once before final response.
    for (req_id, prompt, prefix) in [
        (5_i64, "runtime-error", "err"),
        (6_i64, "child-exit", "exit"),
    ] {
        send_json(
            &mut client_to_srv,
            &json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "session/prompt",
                "params": {
                    "sessionId": session_id,
                    "prompt": [{"type": "text", "text": prompt}]
                }
            }),
        )
        .await?;
        let (resp, updates) = tokio::time::timeout(
            DEFAULT_IO_TIMEOUT,
            read_until_response_id(&mut client_reader, req_id),
        )
        .await??;
        assert!(
            resp.get("error").is_some(),
            "expected error response for {prompt}: {resp}"
        );
        for idx in 1..=3 {
            let call_id = format!("{prefix}-card-{idx}");
            let closures = updates
                .iter()
                .filter(|f| {
                    f["params"]["update"]["sessionUpdate"] == "tool_call_update"
                        && f["params"]["update"]["toolCallId"] == call_id
                        && f["params"]["update"]["status"] == "failed"
                })
                .count();
            assert_eq!(
                closures, 1,
                "expected single failed closure for {call_id} on {prompt}"
            );
        }
    }

    drop(client_to_srv);
    let _ = tokio::time::timeout(DEFAULT_IO_TIMEOUT, server_task).await?;
    Ok(())
}
