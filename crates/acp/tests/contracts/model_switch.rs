// SPDX-License-Identifier: AGPL-3.0-only

//! Intra-runtime and cross-runtime model switching, mode selectors, config option
//! bursts, and stale native session recovery contract tests.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use kat0_nexus_acp::AcpServer;
use kat0_nexus_core::config::NexusConfig;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::ERR_INVALID_PARAMS;
use kat0_nexus_core::mcp::McpServerInjection;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, GateRequest, NativeSandboxPolicy};
use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
use kat0_nexus_core::runtime::{
    BoxFuture, ModelDescriptor, NativeSessionHandle, PromptInput, ReasoningOption, RuntimeAdapter,
    RuntimeCapabilities, RuntimeCatalog, TurnEvent, TurnEventSink, TurnOutcome,
};
use kat0_nexus_core::session::{EventKind, RuntimeId, SessionId, TurnState};
use kat0_nexus_runtimes::AgentRegistry;
use kat0_nexus_store::AsyncSqliteStore;
use serde_json::json;
use tempfile::TempDir;
use tokio::io::BufReader;

use crate::support::fake_acp_client::{
    ClientProfile, DEFAULT_IO_TIMEOUT, FakeAcpClient, TestResult,
};
use crate::support::mock_runtime::{
    build_multi_runtime_adapters, build_test_server, extract_config_value,
};
use crate::support::wire::{read_json, read_until_response_id, send_json};

#[tokio::test]
async fn intra_runtime_model_switch_syncs_immediately_emits_banner_persists_model_id_and_fails_closed()
-> Result<(), Box<dyn std::error::Error>> {
    use kat0_nexus_core::runtime::{ConfirmedSessionConfig, SessionConfigRequest};

    struct StatefulModelSwitchAdapter {
        runtime_id: RuntimeId,
        active_model: StdMutex<String>,
        configure_calls: StdMutex<Vec<(String, Option<String>)>>,
    }

    impl RuntimeAdapter for StatefulModelSwitchAdapter {
        fn runtime_id(&self) -> &RuntimeId {
            &self.runtime_id
        }

        fn binary_version(&self) -> BoxFuture<'_, Result<String, CoreError>> {
            Box::pin(async { Ok("1.5.27".to_owned()) })
        }

        fn discover_models(&self) -> BoxFuture<'_, Result<RuntimeCatalog, CoreError>> {
            let rt = self.runtime_id.clone();
            Box::pin(async move {
                Ok(RuntimeCatalog {
                    catalog_format: kat0_nexus_core::runtime::CURRENT_CATALOG_FORMAT,
                    runtime_id: rt.clone(),
                    binary_version: "1.5.27".to_owned(),
                    capabilities: RuntimeCapabilities {
                        load_session: true,
                        resume_session: true,
                        reasoning_options: true,
                        mcp_injection: true,
                    },
                    models: vec![
                        ModelDescriptor {
                            fast_mode: None,
                            context_window_options: Vec::new(),
                            runtime_id: rt.clone(),
                            provider: "Anthropic".to_owned(),
                            model_id: "claude-opus-5-5".to_owned(),
                            display_name: "Claude Opus 5.5".to_owned(),
                            reasoning_options: vec![
                                ReasoningOption {
                                    id: "high".to_owned(),
                                    label: "High".to_owned(),
                                    description: None,
                                },
                                ReasoningOption {
                                    id: "xhigh".to_owned(),
                                    label: "Extra".to_owned(),
                                    description: None,
                                },
                            ],
                            default_reasoning: Some("high".to_owned()),
                            context_window_tokens: None,
                        },
                        ModelDescriptor {
                            fast_mode: None,
                            context_window_options: Vec::new(),
                            runtime_id: rt.clone(),
                            provider: "Google".to_owned(),
                            model_id: "gemini-4-neon".to_owned(),
                            display_name: "Gemini 4 Neon".to_owned(),
                            reasoning_options: vec![
                                ReasoningOption {
                                    id: "high".to_owned(),
                                    label: "High".to_owned(),
                                    description: None,
                                },
                                ReasoningOption {
                                    id: "xhigh".to_owned(),
                                    label: "Extra".to_owned(),
                                    description: None,
                                },
                            ],
                            default_reasoning: Some("high".to_owned()),
                            context_window_tokens: None,
                        },
                        ModelDescriptor {
                            fast_mode: None,
                            context_window_options: Vec::new(),
                            runtime_id: rt,
                            provider: "Google".to_owned(),
                            model_id: "broken-model".to_owned(),
                            display_name: "Broken Model".to_owned(),
                            reasoning_options: vec![],
                            default_reasoning: None,
                            context_window_tokens: None,
                        },
                    ],
                    modes: Vec::new(),
                    default_mode: None,
                    discovered_at_ms: 1_750_000_000_000,
                })
            })
        }

        fn start_session(
            &self,
            _logical_session_id: &SessionId,
            _cwd: &CanonicalWorkspaceRoot,
            model_id: &str,
            _reasoning_effort: Option<&str>,
            _mcp_servers: &[McpServerInjection],
            _sandbox: &NativeSandboxPolicy,
        ) -> BoxFuture<'_, Result<NativeSessionHandle, CoreError>> {
            let rt = self.runtime_id.clone();
            if let Ok(mut guard) = self.active_model.lock() {
                *guard = model_id.to_owned();
            }
            Box::pin(async move {
                Ok(NativeSessionHandle {
                    runtime_id: rt,
                    native_session_id: "agy-native-switch-1".to_owned(),
                })
            })
        }

        fn configure_session(
            &self,
            _logical_session_id: &SessionId,
            _native_session: &NativeSessionHandle,
            config: SessionConfigRequest<'_>,
        ) -> BoxFuture<'_, Result<ConfirmedSessionConfig, CoreError>> {
            let model_owned = config.model_id.to_owned();
            let reasoning_owned = config.reasoning_effort.map(str::to_owned);
            let mode_owned = config.mode_id.map(str::to_owned);
            if let Ok(mut calls) = self.configure_calls.lock() {
                calls.push((model_owned.clone(), reasoning_owned.clone()));
            }
            if model_owned == "broken-model" {
                return Box::pin(async {
                    Err(CoreError::Runtime(
                        "Unknown model ID: broken-model".to_owned(),
                    ))
                });
            }
            if let Ok(mut guard) = self.active_model.lock() {
                *guard = model_owned.clone();
            }
            Box::pin(async move {
                Ok(ConfirmedSessionConfig {
                    model_id: model_owned,
                    reasoning_effort: reasoning_owned,
                    confirmed_mode_id: mode_owned,
                    verified_by_runtime: true,
                })
            })
        }

        fn run_turn(
            &self,
            input: PromptInput,
            mut sink: TurnEventSink,
        ) -> BoxFuture<'_, Result<TurnOutcome, CoreError>> {
            let active = self
                .active_model
                .lock()
                .map(|g| g.clone())
                .unwrap_or_else(|_| input.model_id.clone());
            Box::pin(async move {
                let reply = format!("served-by={active}");
                sink(TurnEvent::TextDelta(reply.clone()));
                Ok(TurnOutcome {
                    state: TurnState::Completed,
                    final_text: reply,
                    real_input_tokens: Some(30),
                    real_output_tokens: Some(10),
                    cache_tokens: None,
                    context_used_tokens: Some(30),
                    context_window_tokens: None,
                    error: None,
                    confirmed_model_id: Some(active),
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

    let dir = TempDir::new()?;
    let store = AsyncSqliteStore::open(&dir.path().join("stage4-switch.db")).await?;
    let mut cfg = NexusConfig::default();
    cfg.orchestrator.default_agent = "antigravity".to_owned();
    assert!(cfg.session.announce_active_model);

    let agy = Arc::new(StatefulModelSwitchAdapter {
        runtime_id: RuntimeId::new("antigravity")?,
        active_model: StdMutex::new(String::new()),
        configure_calls: StdMutex::new(Vec::new()),
    });

    let registry = AgentRegistry::with_adapters(
        vec![Arc::clone(&agy) as Arc<dyn RuntimeAdapter>],
        300,
        Some(Arc::new(store.clone())),
    );
    let redactor = SecretRedactor::new();
    let tracer = WireTracer::new(false, 4096, redactor.clone())?;
    let server = AcpServer::new(cfg, store.clone(), registry, redactor, tracer);

    let (mut client_to_srv, srv_in) = tokio::io::duplex(16_384);
    let (srv_out, client_from_srv) = tokio::io::duplex(16_384);
    let mut client_reader = BufReader::new(client_from_srv);
    let server_task =
        tokio::spawn(async move { server.serve_io(BufReader::new(srv_in), srv_out).await });

    // 1. session/new starts on antigravity:claude-opus-5-5
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session/new",
            "params": { "cwd": dir.path().to_string_lossy(), "mcpServers": [] }
        }),
    )
    .await?;
    let (new_resp, _) = read_until_response_id(&mut client_reader, 1).await?;
    let sid_str = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();
    let sid = SessionId::new(&sid_str)?;

    // 2. Turn 1 executes on claude-opus-5-5 and emits confirmed active-model banner.
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/prompt",
            "params": {
                "sessionId": sid_str,
                "prompt": [{"type": "text", "text": "Turn one"}]
            }
        }),
    )
    .await?;
    let (p1, u1) = read_until_response_id(&mut client_reader, 2).await?;
    assert_eq!(p1["result"]["stopReason"], "end_turn");
    assert!(u1.iter().any(|u| {
        u["params"]["update"]["sessionUpdate"] == "agent_thought_chunk"
            && u["params"]["update"]["content"]["text"]
                .as_str()
                .is_some_and(|t| {
                    t.contains(
                        "[kat0-nexus] active: antigravity · claude-opus-5-5 (confirmed by runtime",
                    )
                })
    }));

    // 3. Switch intra-runtime to gemini-4-neon -> immediately calls configure_session BEFORE prompt.
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/set_config_option",
            "params": {
                "sessionId": sid_str,
                "configId": "model",
                "value": "antigravity:gemini-4-neon"
            }
        }),
    )
    .await?;
    let (sw_resp, _) = read_until_response_id(&mut client_reader, 3).await?;
    assert_eq!(
        sw_resp["result"]["configOptions"][0]["currentValue"],
        "antigravity:gemini-4-neon"
    );
    assert!(
        agy.configure_calls
            .lock()
            .map(|c| c.iter().any(|(m, _)| m == "gemini-4-neon"))
            .unwrap_or(false),
        "expected immediate configure_session call on session/set_config_option"
    );

    // 4. Turn 2 runs on gemini-4-neon and emits new banner.
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session/prompt",
            "params": {
                "sessionId": sid_str,
                "prompt": [{"type": "text", "text": "Turn two"}]
            }
        }),
    )
    .await?;
    let (p2, u2) = read_until_response_id(&mut client_reader, 4).await?;
    assert_eq!(p2["result"]["stopReason"], "end_turn");
    assert!(u2.iter().any(|u| {
        u["params"]["update"]["sessionUpdate"] == "agent_thought_chunk"
            && u["params"]["update"]["content"]["text"]
                .as_str()
                .is_some_and(|t| {
                    t.contains(
                        "[kat0-nexus] active: antigravity · gemini-4-neon (confirmed by runtime",
                    )
                })
    }));

    // 5. Turn 3 on SAME model must NOT emit a duplicate banner.
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "session/prompt",
            "params": {
                "sessionId": sid_str,
                "prompt": [{"type": "text", "text": "Turn three"}]
            }
        }),
    )
    .await?;
    let (p3, u3) = read_until_response_id(&mut client_reader, 5).await?;
    assert_eq!(p3["result"]["stopReason"], "end_turn");
    assert!(
        !u3.iter()
            .any(|u| u["params"]["update"]["sessionUpdate"] == "agent_thought_chunk"),
        "banner must only emit on first turn or when active model/reasoning changes"
    );

    // 6. Fail-closed: switching to a model rejected by the runtime returns JSON-RPC error
    //    and preserves previous selection (`gemini-4-neon`).
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "session/set_config_option",
            "params": {
                "sessionId": sid_str,
                "configId": "model",
                "value": "antigravity:broken-model"
            }
        }),
    )
    .await?;
    let (bad_sw, _) = read_until_response_id(&mut client_reader, 6).await?;
    assert!(
        bad_sw.get("error").is_some(),
        "expected JSON-RPC error when runtime rejects model switch"
    );

    // Turn 4 still executes on `gemini-4-neon` (selection did not diverge).
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "session/prompt",
            "params": {
                "sessionId": sid_str,
                "prompt": [{"type": "text", "text": "Turn four after rejected switch"}]
            }
        }),
    )
    .await?;
    let (p4, _) = read_until_response_id(&mut client_reader, 7).await?;
    assert_eq!(p4["result"]["stopReason"], "end_turn");

    // Verify SQLite persisted exact model_id per turn and NEVER stored the banner in session_events.
    let events = store.list_events_after(sid.clone(), None).await?;
    assert!(
        events
            .iter()
            .all(|e| !e.content.contains("[kat0-nexus] active:")),
        "active-model banner must never pollute session_events"
    );
    let assistant_models: Vec<Option<String>> = events
        .iter()
        .filter(|e| e.kind == EventKind::AssistantMessage)
        .map(|e| e.model_id.clone())
        .collect();
    assert_eq!(
        assistant_models,
        vec![
            Some("claude-opus-5-5".to_owned()),
            Some("gemini-4-neon".to_owned()),
            Some("gemini-4-neon".to_owned()),
            Some("gemini-4-neon".to_owned()),
        ]
    );
    let metrics = store.list_token_metrics(sid).await?;
    let metric_models: Vec<Option<String>> = metrics.into_iter().map(|m| m.model_id).collect();
    assert_eq!(
        metric_models,
        vec![
            Some("claude-opus-5-5".to_owned()),
            Some("gemini-4-neon".to_owned()),
            Some("gemini-4-neon".to_owned()),
            Some("gemini-4-neon".to_owned()),
        ]
    );

    drop(client_to_srv);
    server_task.await??;
    Ok(())
}

#[tokio::test]
async fn stale_native_session_lost_recovers_on_config_switch_and_prompt()
-> Result<(), Box<dyn std::error::Error>> {
    use kat0_nexus_core::runtime::{ConfirmedSessionConfig, SessionConfigRequest};

    struct EphemeralNativeAdapter {
        runtime_id: RuntimeId,
        seq: AtomicUsize,
        live_sessions: StdMutex<std::collections::HashSet<String>>,
        active_model: StdMutex<String>,
        received_handoffs: StdMutex<Vec<(String, Option<String>)>>,
    }

    impl EphemeralNativeAdapter {
        fn forget_all_sessions(&self) {
            if let Ok(mut guard) = self.live_sessions.lock() {
                guard.clear();
            }
        }
    }

    impl RuntimeAdapter for EphemeralNativeAdapter {
        fn runtime_id(&self) -> &RuntimeId {
            &self.runtime_id
        }

        fn binary_version(&self) -> BoxFuture<'_, Result<String, CoreError>> {
            Box::pin(async { Ok("agy-1.5.28-mock".to_owned()) })
        }

        fn discover_models(&self) -> BoxFuture<'_, Result<RuntimeCatalog, CoreError>> {
            let rt = self.runtime_id.clone();
            Box::pin(async move {
                Ok(RuntimeCatalog {
                    catalog_format: kat0_nexus_core::runtime::CURRENT_CATALOG_FORMAT,
                    runtime_id: rt.clone(),
                    binary_version: "agy-1.5.28-mock".to_owned(),
                    capabilities: RuntimeCapabilities {
                        load_session: true,
                        resume_session: false,
                        reasoning_options: true,
                        mcp_injection: true,
                    },
                    models: vec![
                        ModelDescriptor {
                            fast_mode: None,
                            context_window_options: Vec::new(),
                            runtime_id: rt.clone(),
                            provider: "Anthropic".to_owned(),
                            model_id: "claude-opus-5-5".to_owned(),
                            display_name: "Claude Opus 5.5".to_owned(),
                            reasoning_options: vec![ReasoningOption {
                                id: "high".to_owned(),
                                label: "High".to_owned(),
                                description: None,
                            }],
                            default_reasoning: Some("high".to_owned()),
                            context_window_tokens: None,
                        },
                        ModelDescriptor {
                            fast_mode: None,
                            context_window_options: Vec::new(),
                            runtime_id: rt,
                            provider: "Google".to_owned(),
                            model_id: "gemini-4-neon".to_owned(),
                            display_name: "Gemini 4 Neon".to_owned(),
                            reasoning_options: vec![ReasoningOption {
                                id: "high".to_owned(),
                                label: "High".to_owned(),
                                description: None,
                            }],
                            default_reasoning: Some("high".to_owned()),
                            context_window_tokens: None,
                        },
                    ],
                    modes: Vec::new(),
                    default_mode: None,
                    discovered_at_ms: 1_750_000_000_000,
                })
            })
        }

        fn start_session(
            &self,
            _logical_session_id: &SessionId,
            _cwd: &CanonicalWorkspaceRoot,
            model_id: &str,
            _reasoning_effort: Option<&str>,
            _mcp_servers: &[McpServerInjection],
            _sandbox: &NativeSandboxPolicy,
        ) -> BoxFuture<'_, Result<NativeSessionHandle, CoreError>> {
            let rt = self.runtime_id.clone();
            let id = format!(
                "agy-ephemeral-{}",
                self.seq.fetch_add(1, Ordering::SeqCst) + 1
            );
            if let Ok(mut live) = self.live_sessions.lock() {
                live.insert(id.clone());
            }
            if let Ok(mut guard) = self.active_model.lock() {
                *guard = model_id.to_owned();
            }
            Box::pin(async move {
                Ok(NativeSessionHandle {
                    runtime_id: rt,
                    native_session_id: id,
                })
            })
        }

        fn configure_session(
            &self,
            _logical_session_id: &SessionId,
            native_session: &NativeSessionHandle,
            config: SessionConfigRequest<'_>,
        ) -> BoxFuture<'_, Result<ConfirmedSessionConfig, CoreError>> {
            let is_live = self
                .live_sessions
                .lock()
                .map(|g| g.contains(&native_session.native_session_id))
                .unwrap_or(false);
            if !is_live {
                let sid = native_session.native_session_id.clone();
                return Box::pin(async move {
                    Err(CoreError::NativeSessionLost(format!(
                        "acp-child RPC error -32002 on 'session/set_config_option': Session not found: {sid}"
                    )))
                });
            }
            let model_owned = config.model_id.to_owned();
            let reasoning_owned = config.reasoning_effort.map(str::to_owned);
            let mode_owned = config.mode_id.map(str::to_owned);
            if let Ok(mut guard) = self.active_model.lock() {
                *guard = model_owned.clone();
            }
            Box::pin(async move {
                Ok(ConfirmedSessionConfig {
                    model_id: model_owned,
                    reasoning_effort: reasoning_owned,
                    confirmed_mode_id: mode_owned,
                    verified_by_runtime: true,
                })
            })
        }

        fn run_turn(
            &self,
            input: PromptInput,
            mut sink: TurnEventSink,
        ) -> BoxFuture<'_, Result<TurnOutcome, CoreError>> {
            if let Ok(mut guard) = self.received_handoffs.lock() {
                guard.push((
                    input.native_session.native_session_id.clone(),
                    input.handoff_context.clone(),
                ));
            }
            let active = self
                .active_model
                .lock()
                .map(|g| g.clone())
                .unwrap_or_else(|_| input.model_id.clone());
            Box::pin(async move {
                let reply = format!("ok:{active}:{}", input.native_session.native_session_id);
                sink(TurnEvent::TextDelta(reply.clone()));
                Ok(TurnOutcome {
                    state: TurnState::Completed,
                    final_text: reply,
                    real_input_tokens: Some(25),
                    real_output_tokens: Some(8),
                    cache_tokens: None,
                    context_used_tokens: Some(25),
                    context_window_tokens: None,
                    error: None,
                    confirmed_model_id: Some(active),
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

    let dir = TempDir::new()?;
    let store = AsyncSqliteStore::open(&dir.path().join("stale-native-recovery.db")).await?;
    let mut cfg = NexusConfig::default();
    cfg.orchestrator.default_agent = "antigravity".to_owned();

    let agy = Arc::new(EphemeralNativeAdapter {
        runtime_id: RuntimeId::new("antigravity")?,
        seq: AtomicUsize::new(0),
        live_sessions: StdMutex::new(std::collections::HashSet::new()),
        active_model: StdMutex::new(String::new()),
        received_handoffs: StdMutex::new(Vec::new()),
    });

    let registry = AgentRegistry::with_adapters(
        vec![Arc::clone(&agy) as Arc<dyn RuntimeAdapter>],
        300,
        Some(Arc::new(store.clone())),
    );
    let redactor = SecretRedactor::new();
    let tracer = WireTracer::new(false, 4096, redactor.clone())?;
    let server = AcpServer::new(cfg, store.clone(), registry, redactor, tracer);

    let (mut client_to_srv, srv_in) = tokio::io::duplex(16_384);
    let (srv_out, client_from_srv) = tokio::io::duplex(16_384);
    let mut client_reader = BufReader::new(client_from_srv);
    let server_task =
        tokio::spawn(async move { server.serve_io(BufReader::new(srv_in), srv_out).await });

    // 1. Open logical session and complete Turn 1 on native session #1.
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session/new",
            "params": { "cwd": dir.path().to_string_lossy(), "mcpServers": [] }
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
                "prompt": [{"type": "text", "text": "Remember critical token alpha-42"}]
            }
        }),
    )
    .await?;
    let (p1, _) = read_until_response_id(&mut client_reader, 2).await?;
    assert_eq!(p1["result"]["stopReason"], "end_turn");

    // 2. Simulate runtime losing its in-memory session (e.g. agy restart/update or session/load).
    agy.forget_all_sessions();

    // 3. Switching model via session/set_config_option must evict stale session #1 and succeed.
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/set_config_option",
            "params": {
                "sessionId": sid_str,
                "configId": "model",
                "value": "antigravity:gemini-4-neon"
            }
        }),
    )
    .await?;
    let (sw_resp, _) = read_until_response_id(&mut client_reader, 3).await?;
    assert!(
        sw_resp.get("error").is_none(),
        "config switch after lost native session must succeed, got: {sw_resp}"
    );
    assert_eq!(
        sw_resp["result"]["configOptions"][0]["currentValue"],
        "antigravity:gemini-4-neon"
    );
    let rt_after_evict = store.list_runtime_sessions(sid.clone()).await?;
    assert!(
        rt_after_evict.iter().any(|(h, st)| {
            h.native_session_id == "agy-ephemeral-1"
                && *st == kat0_nexus_core::session::RuntimeSessionStatus::Lost
        }),
        "expected evicted native session #1 to be marked lost in SQLite"
    );

    // 4. Turn 2 starts fresh native session #2 with gemini-4-neon and reconstructs Turn 1 context.
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session/prompt",
            "params": {
                "sessionId": sid_str,
                "prompt": [{"type": "text", "text": "Continue on gemini-4-neon"}]
            }
        }),
    )
    .await?;
    let (p2, _) = read_until_response_id(&mut client_reader, 4).await?;
    assert_eq!(p2["result"]["stopReason"], "end_turn");

    // 5. Simulate runtime losing native session #2 right before Turn 3 (no config switch first).
    agy.forget_all_sessions();

    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "session/prompt",
            "params": {
                "sessionId": sid_str,
                "prompt": [{"type": "text", "text": "Continue directly without switching"}]
            }
        }),
    )
    .await?;
    let (p3, _) = read_until_response_id(&mut client_reader, 5).await?;
    assert_eq!(p3["result"]["stopReason"], "end_turn");

    // Verify all 3 turns ran on distinct native sessions and turns 2 & 3 got reconstructed handoffs.
    let handoffs = agy
        .received_handoffs
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    assert_eq!(handoffs.len(), 3);
    assert_eq!(handoffs[0].0, "agy-ephemeral-1");
    assert!(handoffs[0].1.is_none());
    assert_eq!(handoffs[1].0, "agy-ephemeral-2");
    assert!(
        handoffs[1]
            .1
            .as_deref()
            .is_some_and(|h| h.contains("alpha-42")),
        "fresh native session after config-switch eviction must reconstruct prior context"
    );
    assert_eq!(handoffs[2].0, "agy-ephemeral-3");
    assert!(
        handoffs[2]
            .1
            .as_deref()
            .is_some_and(|h| h.contains("alpha-42") && h.contains("Continue on gemini-4-neon")),
        "fresh native session after pre-turn configure_session loss must reconstruct prior context"
    );

    let rt_sessions = store.list_runtime_sessions(sid).await?;
    assert!(rt_sessions.iter().any(|(h, st)| {
        h.native_session_id == "agy-ephemeral-3"
            && *st == kat0_nexus_core::session::RuntimeSessionStatus::Active
    }));

    drop(client_to_srv);
    server_task.await??;
    Ok(())
}

#[tokio::test]
async fn native_mode_selector_syncs_switches_across_runtimes_supports_set_mode_and_preserves_workspace_policy()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::atomic::AtomicBool;

    use kat0_nexus_core::permissions::{OperationKind, PermissionDecision};
    use kat0_nexus_core::runtime::{ConfirmedSessionConfig, ModeOption, SessionConfigRequest};

    struct ModeAwareAdapter {
        runtime_id: RuntimeId,
        provider: &'static str,
        model_id: &'static str,
        modes: Vec<ModeOption>,
        default_mode: Option<String>,
        verified: bool,
        probe_denied_op: AtomicBool,
        observed_configure_modes: StdMutex<Vec<Option<String>>>,
        observed_turn_modes: StdMutex<Vec<Option<String>>>,
        observed_policy_decisions: StdMutex<Vec<PermissionDecision>>,
    }

    impl RuntimeAdapter for ModeAwareAdapter {
        fn runtime_id(&self) -> &RuntimeId {
            &self.runtime_id
        }

        fn binary_version(&self) -> BoxFuture<'_, Result<String, CoreError>> {
            Box::pin(async { Ok("mode-test-1.0".to_owned()) })
        }

        fn discover_models(&self) -> BoxFuture<'_, Result<RuntimeCatalog, CoreError>> {
            let rt = self.runtime_id.clone();
            let provider = self.provider.to_owned();
            let model_id = self.model_id.to_owned();
            let modes = self.modes.clone();
            let default_mode = self.default_mode.clone();
            Box::pin(async move {
                Ok(RuntimeCatalog {
                    catalog_format: kat0_nexus_core::runtime::CURRENT_CATALOG_FORMAT,
                    runtime_id: rt.clone(),
                    binary_version: "mode-test-1.0".to_owned(),
                    capabilities: RuntimeCapabilities {
                        load_session: true,
                        resume_session: false,
                        reasoning_options: false,
                        mcp_injection: true,
                    },
                    models: vec![ModelDescriptor {
                        fast_mode: None,
                        context_window_options: Vec::new(),
                        runtime_id: rt,
                        provider,
                        model_id: model_id.clone(),
                        display_name: model_id,
                        reasoning_options: Vec::new(),
                        default_reasoning: None,
                        context_window_tokens: None,
                    }],
                    modes,
                    default_mode,
                    discovered_at_ms: 1_750_000_000_000,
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
            let rt = self.runtime_id.clone();
            Box::pin(async move {
                Ok(NativeSessionHandle {
                    runtime_id: rt.clone(),
                    native_session_id: format!("native-mode-{}", rt.as_str()),
                })
            })
        }

        fn configure_session(
            &self,
            _logical_session_id: &SessionId,
            _native_session: &NativeSessionHandle,
            config: SessionConfigRequest<'_>,
        ) -> BoxFuture<'_, Result<ConfirmedSessionConfig, CoreError>> {
            let mode_owned = config.mode_id.map(str::to_owned);
            let model_owned = config.model_id.to_owned();
            let reasoning_owned = config.reasoning_effort.map(str::to_owned);
            let verified = self.verified;
            if let Ok(mut guard) = self.observed_configure_modes.lock() {
                guard.push(mode_owned.clone());
            }
            Box::pin(async move {
                Ok(ConfirmedSessionConfig {
                    model_id: model_owned,
                    reasoning_effort: reasoning_owned,
                    confirmed_mode_id: mode_owned,
                    verified_by_runtime: verified,
                })
            })
        }

        fn run_turn(
            &self,
            input: PromptInput,
            mut sink: TurnEventSink,
        ) -> BoxFuture<'_, Result<TurnOutcome, CoreError>> {
            if let Ok(mut guard) = self.observed_turn_modes.lock() {
                guard.push(input.mode_id.clone());
            }
            let should_probe = self.probe_denied_op.swap(false, Ordering::SeqCst);
            let rt = self.runtime_id.clone();
            let decisions = if should_probe {
                Some((
                    input.session_id.clone(),
                    input.workspace_root.clone(),
                    input.host_mediator.clone(),
                ))
            } else {
                None
            };
            let mode_label = input.mode_id.clone().unwrap_or_else(|| "none".to_owned());
            Box::pin(async move {
                if let Some((sid, ws, Some(mediator))) = decisions {
                    // Even under permissive native `auto` mode, kat0-nexus's permission
                    // intersection MUST still deny `sudo` / personal credentials.
                    let gate = mediator
                        .permission_gate()
                        .ok_or_else(|| CoreError::Runtime("missing permission gate".to_owned()))?;
                    let sudo_decision = gate
                        .authorize_decision(GateRequest {
                            session_id: &sid,
                            workspace_root: &ws,
                            runtime_id: &rt,
                            operation: &OperationKind::TerminalCommand {
                                command: "sudo".to_owned(),
                                args: vec!["id".to_owned()],
                            },
                            runtime_decision: PermissionDecision::Allow,
                            tool_call_id: None,
                        })
                        .await?;
                    let cred_decision = gate
                        .authorize_decision(GateRequest {
                            session_id: &sid,
                            workspace_root: &ws,
                            runtime_id: &rt,
                            operation: &OperationKind::FilesystemRead {
                                path: "/home/user/.ssh/id_rsa".to_owned(),
                            },
                            runtime_decision: PermissionDecision::Allow,
                            tool_call_id: None,
                        })
                        .await?;
                    if let Ok(mut guard) = self.observed_policy_decisions.lock() {
                        guard.push(sudo_decision);
                        guard.push(cred_decision);
                    }
                }
                let reply = format!("ok:mode={mode_label}");
                sink(TurnEvent::TextDelta(reply.clone()));
                Ok(TurnOutcome {
                    state: TurnState::Completed,
                    final_text: reply,
                    real_input_tokens: Some(20),
                    real_output_tokens: Some(8),
                    cache_tokens: None,
                    context_used_tokens: Some(20),
                    context_window_tokens: None,
                    error: None,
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

    let dir = TempDir::new()?;
    let store = AsyncSqliteStore::open(&dir.path().join("mode-selector.db")).await?;
    let mut cfg = NexusConfig::default();
    cfg.orchestrator.default_agent = "antigravity".to_owned();

    let agy = Arc::new(ModeAwareAdapter {
        runtime_id: RuntimeId::new("antigravity")?,
        provider: "Google",
        model_id: "gemini-4-neon",
        modes: vec![
            ModeOption {
                id: "default".to_owned(),
                label: "Default".to_owned(),
                description: Some("Ask before edits.".to_owned()),
            },
            ModeOption {
                id: "accept-edits".to_owned(),
                label: "Accept edits".to_owned(),
                description: Some("Approve workspace edits.".to_owned()),
            },
            ModeOption {
                id: "auto".to_owned(),
                label: "Auto".to_owned(),
                description: Some("Approve safe commands.".to_owned()),
            },
            ModeOption {
                id: "plan".to_owned(),
                label: "Plan".to_owned(),
                description: Some("Plan first.".to_owned()),
            },
        ],
        default_mode: Some("default".to_owned()),
        verified: true,
        probe_denied_op: AtomicBool::new(false),
        observed_configure_modes: StdMutex::new(Vec::new()),
        observed_turn_modes: StdMutex::new(Vec::new()),
        observed_policy_decisions: StdMutex::new(Vec::new()),
    });

    let codex = Arc::new(ModeAwareAdapter {
        runtime_id: RuntimeId::new("codex")?,
        provider: "OpenAI",
        model_id: "gpt-5.3-codex",
        modes: vec![
            ModeOption {
                id: "plan".to_owned(),
                label: "Plan".to_owned(),
                description: None,
            },
            ModeOption {
                id: "default".to_owned(),
                label: "Default".to_owned(),
                description: None,
            },
        ],
        default_mode: Some("default".to_owned()),
        verified: false,
        probe_denied_op: AtomicBool::new(false),
        observed_configure_modes: StdMutex::new(Vec::new()),
        observed_turn_modes: StdMutex::new(Vec::new()),
        observed_policy_decisions: StdMutex::new(Vec::new()),
    });

    let minimal = Arc::new(ModeAwareAdapter {
        runtime_id: RuntimeId::new("minimal")?,
        provider: "Local",
        model_id: "plain-1",
        modes: Vec::new(),
        default_mode: None,
        verified: false,
        probe_denied_op: AtomicBool::new(false),
        observed_configure_modes: StdMutex::new(Vec::new()),
        observed_turn_modes: StdMutex::new(Vec::new()),
        observed_policy_decisions: StdMutex::new(Vec::new()),
    });

    let registry = AgentRegistry::with_adapters(
        vec![
            Arc::clone(&agy) as Arc<dyn RuntimeAdapter>,
            Arc::clone(&codex) as Arc<dyn RuntimeAdapter>,
            Arc::clone(&minimal) as Arc<dyn RuntimeAdapter>,
        ],
        300,
        Some(Arc::new(store.clone())),
    );
    let redactor = SecretRedactor::new();
    let tracer = WireTracer::new(false, 4096, redactor.clone())?;
    let server = AcpServer::new(cfg, store, registry, redactor, tracer);

    let (mut client_to_srv, srv_in) = tokio::io::duplex(32_768);
    let (srv_out, client_from_srv) = tokio::io::duplex(32_768);
    let mut client_reader = BufReader::new(client_from_srv);
    let server_task =
        tokio::spawn(async move { server.serve_io(BufReader::new(srv_in), srv_out).await });

    // 1. session/new exposes category="mode" with Antigravity's 4 modes defaulting to "default".
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session/new",
            "params": { "cwd": dir.path().to_string_lossy(), "mcpServers": [] }
        }),
    )
    .await?;
    let (new_resp, _) = read_until_response_id(&mut client_reader, 1).await?;
    let sid_str = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();
    let mode_opt = new_resp["result"]["configOptions"]
        .as_array()
        .and_then(|arr| arr.iter().find(|o| o["id"] == "mode"))
        .ok_or("expected mode config option in session/new")?;
    assert_eq!(mode_opt["category"], "mode");
    assert_eq!(mode_opt["currentValue"], "default");
    assert_eq!(mode_opt["options"].as_array().map(Vec::len), Some(4));

    // 2. Switch to permissive `auto` mode and verify WorkspacePermissionManager still denies sudo/credentials.
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/set_config_option",
            "params": { "sessionId": sid_str, "configId": "mode", "value": "auto" }
        }),
    )
    .await?;
    let (auto_resp, _) = read_until_response_id(&mut client_reader, 2).await?;
    let auto_mode_opt = auto_resp["result"]["configOptions"]
        .as_array()
        .and_then(|arr| arr.iter().find(|o| o["id"] == "mode"))
        .ok_or("missing mode option after set_config_option")?;
    assert_eq!(auto_mode_opt["currentValue"], "auto");

    agy.probe_denied_op.store(true, Ordering::SeqCst);
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/prompt",
            "params": {
                "sessionId": sid_str,
                "prompt": [{"type": "text", "text": "Run turn under auto mode"}]
            }
        }),
    )
    .await?;
    let (p1, u1) = read_until_response_id(&mut client_reader, 3).await?;
    assert_eq!(p1["result"]["stopReason"], "end_turn");
    assert!(u1.iter().any(|u| {
        u["params"]["update"]["sessionUpdate"] == "agent_thought_chunk"
            && u["params"]["update"]["content"]["text"]
                .as_str()
                .is_some_and(|t| t.contains("mode: auto"))
    }));
    let decisions = agy
        .observed_policy_decisions
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    assert_eq!(
        decisions,
        vec![PermissionDecision::Deny, PermissionDecision::Deny],
        "permissive native `auto` mode must never weaken WorkspacePermissionManager"
    );

    // Global session creation can respond independently of the mode change and prompt.
    send_json(
        &mut client_to_srv,
        &json!({"jsonrpc": "2.0", "id": 40, "method": "session/new",
            "params": { "cwd": dir.path(), "mcpServers": [] }}),
    )
    .await?;
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session/set_mode",
            "params": { "sessionId": sid_str, "modeId": "plan" }
        }),
    )
    .await?;
    send_json(
        &mut client_to_srv,
        &json!({"jsonrpc": "2.0", "id": 41, "method": "session/prompt",
            "params": { "sessionId": sid_str,
                "prompt": [{"type": "text", "text": "Run turn under plan mode"}] }}),
    )
    .await?;
    let mut new_session = None;
    let mut set_mode_resp = None;
    let mut plan_reply = None;
    let mut updates = Vec::new();
    while new_session.is_none() || set_mode_resp.is_none() || plan_reply.is_none() {
        let frame = read_json(&mut client_reader).await?;
        match frame["id"].as_i64() {
            Some(40) if new_session.is_none() => new_session = Some(frame),
            Some(4) if set_mode_resp.is_none() => set_mode_resp = Some(frame),
            Some(41) if plan_reply.is_none() => {
                assert!(set_mode_resp.is_some(), "prompt overtook the mode change");
                plan_reply = Some(frame);
            }
            None if frame.get("method").is_some() => updates.push(frame),
            _ => return Err(format!("unexpected response: {frame}").into()),
        }
    }
    assert!(new_session.ok_or("missing session/new response")?["result"]["sessionId"].is_string());
    assert!(
        set_mode_resp
            .ok_or("missing session/set_mode response")?
            .get("error")
            .is_none()
    );
    assert!(updates.iter().any(|n| {
        n["params"]["update"]["sessionUpdate"] == "config_option_update"
            && n["params"]["update"]["configOptions"]
                .as_array()
                .is_some_and(|opts| {
                    opts.iter()
                        .any(|o| o["id"] == "mode" && o["currentValue"] == "plan")
                })
    }));
    assert!(
        agy.observed_configure_modes
            .lock()
            .map(|g| g.last().and_then(Option::as_deref) == Some("plan"))
            .unwrap_or(false)
    );

    let plan_reply = plan_reply.ok_or("missing session/prompt response")?;
    assert_eq!(plan_reply["result"]["stopReason"], "end_turn");
    assert!(updates.iter().any(|update| {
        update["params"]["update"]["content"]["text"]
            .as_str()
            .is_some_and(|text| text.contains("mode: plan"))
    }));

    // 4. Switching to Codex preserves shared `plan` mode and updates selector to Codex's 2 modes.
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "session/set_config_option",
            "params": { "sessionId": sid_str, "configId": "model", "value": "codex:gpt-5.3-codex" }
        }),
    )
    .await?;
    let (codex_sw, _) = read_until_response_id(&mut client_reader, 5).await?;
    let codex_mode_opt = codex_sw["result"]["configOptions"]
        .as_array()
        .and_then(|arr| arr.iter().find(|o| o["id"] == "mode"))
        .ok_or("expected mode option for codex")?;
    assert_eq!(codex_mode_opt["currentValue"], "plan");
    assert_eq!(codex_mode_opt["options"].as_array().map(Vec::len), Some(2));

    // Foreign Antigravity-only mode `accept-edits` must be rejected while Codex is active.
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "session/set_config_option",
            "params": { "sessionId": sid_str, "configId": "mode", "value": "accept-edits" }
        }),
    )
    .await?;
    let (bad_mode_resp, _) = read_until_response_id(&mut client_reader, 6).await?;
    assert!(bad_mode_resp.get("error").is_some());

    // Prompt on Codex receives `mode_id: Some("plan")`.
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "session/prompt",
            "params": {
                "sessionId": sid_str,
                "prompt": [{"type": "text", "text": "Plan on Codex"}]
            }
        }),
    )
    .await?;
    let (p2, _) = read_until_response_id(&mut client_reader, 7).await?;
    assert_eq!(p2["result"]["stopReason"], "end_turn");
    assert_eq!(
        codex
            .observed_turn_modes
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default(),
        vec![Some("plan".to_owned())]
    );

    // 5. Switching to minimal runtime (no modes) omits `mode` from `configOptions` completely.
    send_json(
        &mut client_to_srv,
        &json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "session/set_config_option",
            "params": { "sessionId": sid_str, "configId": "model", "value": "minimal:plain-1" }
        }),
    )
    .await?;
    let (min_sw, _) = read_until_response_id(&mut client_reader, 8).await?;
    assert!(
        min_sw["result"]["configOptions"]
            .as_array()
            .is_some_and(|arr| !arr.iter().any(|o| o["id"] == "mode")),
        "runtimes advertising no modes must omit the mode selector"
    );

    drop(client_to_srv);
    server_task.await??;
    Ok(())
}

#[tokio::test]
async fn acp_sequence_s1_default_config_options_burst_after_session_new() -> TestResult<()> {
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

    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    let _init = client.initialize().await?;

    let workspace = TempDir::new()?;
    let new_resp = client.session_new(workspace.path(), json!([])).await?;
    let session_id = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();

    // Burst 1: valid cross-runtime switch updates dependent reasoning + mode catalogs.
    let (r1, _n1) = client
        .set_config_option(&session_id, "model", "antigravity:gemini-3-pro")
        .await?;
    assert_eq!(
        extract_config_value(&r1, "model"),
        Some("antigravity:gemini-3-pro")
    );
    assert_eq!(extract_config_value(&r1, "reasoning"), Some("deep"));
    assert_eq!(extract_config_value(&r1, "mode"), Some("default"));

    // Burst 2: dependent reasoning + mode switches immediately follow.
    let (r2, _n2) = client
        .set_config_option(&session_id, "reasoning", "fast")
        .await?;
    assert_eq!(extract_config_value(&r2, "reasoning"), Some("fast"));

    let (r3, _n3) = client
        .set_config_option(&session_id, "mode", "plan")
        .await?;
    assert_eq!(extract_config_value(&r3, "mode"), Some("plan"));

    // Burst 3: obsolete / invalid defaults must return bounded JSON-RPC errors
    // without corrupting the valid active selection.
    let (err_model, _) = client
        .set_config_option(&session_id, "model", "codex:removed-legacy-model")
        .await?;
    assert_eq!(err_model["error"]["code"], ERR_INVALID_PARAMS);

    let (err_reasoning, _) = client
        .set_config_option(&session_id, "reasoning", "high")
        .await?;
    assert_eq!(err_reasoning["error"]["code"], ERR_INVALID_PARAMS);

    let (err_unknown, _) = client
        .set_config_option(&session_id, "unknown_option", "true")
        .await?;
    assert_eq!(err_unknown["error"]["code"], ERR_INVALID_PARAMS);

    // Follow-up prompt executes cleanly on the surviving Antigravity selection.
    let prompt_id = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "confirm burst selection"}]
            }),
        )
        .await?;
    let (prompt_resp, _updates) = client
        .read_until_response(prompt_id, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(prompt_resp["result"]["stopReason"], "end_turn");

    let recorded = agy.recorded_prompts();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].model_id, "gemini-3-pro");
    assert_eq!(recorded[0].reasoning.as_deref(), Some("fast"));
    assert_eq!(recorded[0].mode.as_deref(), Some("plan"));
    assert_eq!(recorded[0].prompt, "confirm burst selection");

    client.close_and_join().await?;
    Ok(())
}

#[tokio::test]
async fn stage2_model_controls_usage_fallback_and_fork_reset() -> TestResult<()> {
    type RecordedTurnControls = Arc<std::sync::Mutex<Vec<(Option<String>, Option<String>)>>>;

    struct Stage2ControlRuntime {
        runtime_id: RuntimeId,
        recorded: RecordedTurnControls,
    }

    impl RuntimeAdapter for Stage2ControlRuntime {
        fn runtime_id(&self) -> &RuntimeId {
            &self.runtime_id
        }

        fn binary_version(&self) -> BoxFuture<'_, Result<String, CoreError>> {
            Box::pin(async { Ok("codex-cli 0.179.0".to_owned()) })
        }

        fn discover_models(&self) -> BoxFuture<'_, Result<RuntimeCatalog, CoreError>> {
            let rt = self.runtime_id.clone();
            Box::pin(async move {
                Ok(RuntimeCatalog {
                    catalog_format: kat0_nexus_core::runtime::CURRENT_CATALOG_FORMAT,
                    runtime_id: rt.clone(),
                    binary_version: "codex-cli 0.179.0".to_owned(),
                    capabilities: RuntimeCapabilities::default(),
                    models: vec![
                        ModelDescriptor {
                            fast_mode: Some(kat0_nexus_core::runtime::FastModeCapability {
                                tier_id: "priority".to_owned(),
                            }),
                            context_window_options: vec![
                                kat0_nexus_core::runtime::ContextWindowOption {
                                    id: "1m".to_owned(),
                                    tokens: 1_000_000,
                                },
                                kat0_nexus_core::runtime::ContextWindowOption {
                                    id: "200k".to_owned(),
                                    tokens: 200_000,
                                },
                            ],
                            runtime_id: rt.clone(),
                            provider: "OpenAI".to_owned(),
                            model_id: "gpt-fast".to_owned(),
                            display_name: "GPT Fast".to_owned(),
                            reasoning_options: Vec::new(),
                            default_reasoning: None,
                            context_window_tokens: Some(1_000_000),
                        },
                        ModelDescriptor {
                            fast_mode: None,
                            context_window_options: Vec::new(),
                            runtime_id: rt,
                            provider: "OpenAI".to_owned(),
                            model_id: "gpt-plain".to_owned(),
                            display_name: "GPT Plain".to_owned(),
                            reasoning_options: Vec::new(),
                            default_reasoning: None,
                            context_window_tokens: Some(128_000),
                        },
                    ],
                    modes: Vec::new(),
                    default_mode: None,
                    discovered_at_ms: 1_750_000_000_000,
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
            let rt = self.runtime_id.clone();
            Box::pin(async move {
                Ok(NativeSessionHandle {
                    runtime_id: rt,
                    native_session_id: "native-s2".to_owned(),
                })
            })
        }

        fn run_turn(
            &self,
            input: PromptInput,
            mut sink: TurnEventSink,
        ) -> BoxFuture<'_, Result<TurnOutcome, CoreError>> {
            if let Ok(mut guard) = self.recorded.lock() {
                guard.push((
                    input.service_tier_for_turn.clone(),
                    input.context_window.clone(),
                ));
            }
            Box::pin(async move {
                sink(TurnEvent::TextDelta("ok".to_owned()));
                Ok(TurnOutcome {
                    state: TurnState::Completed,
                    final_text: "ok".to_owned(),
                    real_input_tokens: Some(1234),
                    real_output_tokens: Some(10),
                    cache_tokens: None,
                    context_used_tokens: Some(1234),
                    context_window_tokens: None,
                    error: None,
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

    let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
    let runtime = Arc::new(Stage2ControlRuntime {
        runtime_id: RuntimeId::new("codex")?,
        recorded: Arc::clone(&recorded),
    });
    let dir = TempDir::new()?;
    let cwd = dir.path().canonicalize()?.to_string_lossy().into_owned();
    let store = AsyncSqliteStore::open_in_memory().await?;
    let mut cfg = NexusConfig::default();
    cfg.orchestrator.default_agent = "codex".to_owned();
    let server = build_test_server(
        cfg,
        store,
        vec![runtime as Arc<dyn RuntimeAdapter>],
        SecretRedactor::new(),
        false,
    )
    .await?;
    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);

    let _ = client.initialize().await?;
    let new_resp = client.session_new(dir.path(), json!([])).await?;
    let session_id = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();
    let find_opt_val = |resp: &serde_json::Value, id: &str| {
        resp["result"]["configOptions"]
            .as_array()
            .and_then(|opts| opts.iter().find(|opt| opt["id"] == id))
            .map(|opt| opt["currentValue"].clone())
    };
    assert_eq!(
        find_opt_val(&new_resp, "nexus_fast_mode"),
        Some(json!(false))
    );
    assert_eq!(
        extract_config_value(&new_resp, "nexus_context_window"),
        Some("1m")
    );

    let (r_fast, _) = client
        .set_config_option(&session_id, "nexus_fast_mode", "on")
        .await?;
    assert_eq!(find_opt_val(&r_fast, "nexus_fast_mode"), Some(json!(true)));
    let (r_ctx, _) = client
        .set_config_option(&session_id, "nexus_context_window", "200k")
        .await?;
    assert_eq!(
        extract_config_value(&r_ctx, "nexus_context_window"),
        Some("200k")
    );

    let p1 = client
        .send_request_raw(
            "session/prompt",
            json!({"sessionId": session_id, "prompt": [{"type": "text", "text": "turn 1"}]}),
        )
        .await?;
    let (resp1, updates1) = client.read_until_response(p1, DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(resp1["result"]["stopReason"], "end_turn");
    let usage1 = updates1
        .iter()
        .find(|n| n["params"]["update"]["sessionUpdate"] == "usage_update")
        .ok_or("missing usage_update")?;
    assert_eq!(usage1["params"]["update"]["used"], 1234);
    assert_eq!(usage1["params"]["update"]["size"], 200_000);

    // Turning Fast Mode off sends None for service_tier_for_turn.
    let (r_off, _) = client
        .set_config_option(&session_id, "nexus_fast_mode", "off")
        .await?;
    assert_eq!(find_opt_val(&r_off, "nexus_fast_mode"), Some(json!(false)));
    let p2 = client
        .send_request_raw(
            "session/prompt",
            json!({"sessionId": session_id, "prompt": [{"type": "text", "text": "turn 2"}]}),
        )
        .await?;
    let (resp2, _) = client.read_until_response(p2, DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(resp2["result"]["stopReason"], "end_turn");

    {
        let guard = recorded.lock().map_err(|_| "lock poisoned")?;
        assert_eq!(
            *guard,
            vec![
                (Some("priority".to_owned()), Some("200k".to_owned())),
                (None, Some("200k".to_owned())),
            ]
        );
    }

    // Re-enable Fast Mode, then fork: forked session resets both controls.
    let _ = client
        .set_config_option(&session_id, "nexus_fast_mode", "on")
        .await?;
    let fork_id = client
        .send_request_raw("session/fork", json!({"sessionId": session_id, "cwd": cwd}))
        .await?;
    let (fork_resp, _) = client
        .read_until_response(fork_id, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(
        find_opt_val(&fork_resp, "nexus_fast_mode"),
        Some(json!(false))
    );
    assert_eq!(
        extract_config_value(&fork_resp, "nexus_context_window"),
        Some("1m")
    );

    // Unsupported model rejects nexus_fast_mode with a clear error message.
    let _ = client
        .set_config_option(&session_id, "model", "codex:gpt-plain")
        .await?;
    let (err_fast, _) = client
        .set_config_option(&session_id, "nexus_fast_mode", "on")
        .await?;
    assert_eq!(err_fast["error"]["code"], ERR_INVALID_PARAMS);
    assert!(
        err_fast["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("unavailable")),
        "expected unavailable message, got {err_fast}"
    );

    client.close_and_join().await?;
    Ok(())
}
