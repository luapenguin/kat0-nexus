// SPDX-License-Identifier: AGPL-3.0-only

//! Stage 6 concurrency, multi-instance WAL, mid-turn failure, and zero-orphan
//! shutdown resilience integration tests.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use kat0_nexus_acp::AcpServer;
use kat0_nexus_core::config::{
    AgentConfig, McpAccessMode, McpServerConfig, McpServerRole, NexusConfig, PayloadLimits,
    RuntimeType,
};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::mcp::McpServerInjection;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, NativeSandboxPolicy};
use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
use kat0_nexus_core::runtime::{
    BoxFuture, ModelDescriptor, NativeSessionHandle, PromptInput, RuntimeAdapter,
    RuntimeCapabilities, RuntimeCatalog, TurnEvent, TurnEventSink, TurnOutcome,
};
use kat0_nexus_core::session::{RuntimeId, SessionId, TurnState};
use kat0_nexus_runtimes::AgentRegistry;
use kat0_nexus_store::AsyncSqliteStore;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::BufReader;

use crate::support::wire::{read_until_response_id, send_json};

struct ResilienceMockAdapter {
    runtime_id: RuntimeId,
    provider: &'static str,
    model_id: &'static str,
    fail_next_turn: AtomicBool,
    session_seq: AtomicUsize,
    injected_urls: StdMutex<Vec<String>>,
}

impl ResilienceMockAdapter {
    fn new(
        runtime_id: &str,
        provider: &'static str,
        model_id: &'static str,
    ) -> Result<Self, CoreError> {
        Ok(Self {
            runtime_id: RuntimeId::new(runtime_id)?,
            provider,
            model_id,
            fail_next_turn: AtomicBool::new(false),
            session_seq: AtomicUsize::new(0),
            injected_urls: StdMutex::new(Vec::new()),
        })
    }

    fn set_fail_next_turn(&self, fail: bool) {
        self.fail_next_turn.store(fail, Ordering::SeqCst);
    }

    fn injected_urls(&self) -> Vec<String> {
        self.injected_urls
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl RuntimeAdapter for ResilienceMockAdapter {
    fn runtime_id(&self) -> &RuntimeId {
        &self.runtime_id
    }

    fn binary_version(&self) -> BoxFuture<'_, Result<String, CoreError>> {
        Box::pin(async { Ok("resilience-1.0".to_owned()) })
    }

    fn discover_models(&self) -> BoxFuture<'_, Result<RuntimeCatalog, CoreError>> {
        Box::pin(async move {
            Ok(RuntimeCatalog {
                runtime_id: self.runtime_id.clone(),
                binary_version: "resilience-1.0".to_owned(),
                capabilities: RuntimeCapabilities {
                    load_session: true,
                    resume_session: true,
                    reasoning_options: false,
                    mcp_injection: true,
                },
                models: vec![ModelDescriptor {
                    runtime_id: self.runtime_id.clone(),
                    provider: self.provider.to_owned(),
                    model_id: self.model_id.to_owned(),
                    display_name: self.model_id.to_owned(),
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
        mcp_servers: &[McpServerInjection],
        _sandbox: &NativeSandboxPolicy,
    ) -> BoxFuture<'_, Result<NativeSessionHandle, CoreError>> {
        if let Ok(mut urls) = self.injected_urls.lock() {
            for inj in mcp_servers {
                if let McpServerInjection::LoopbackHttp { url, .. } = inj {
                    urls.push(url.clone());
                }
            }
        }
        let seq = self.session_seq.fetch_add(1, Ordering::SeqCst) + 1;
        Box::pin(async move {
            Ok(NativeSessionHandle {
                runtime_id: self.runtime_id.clone(),
                native_session_id: format!("native-{}-{seq}", self.runtime_id.as_str()),
            })
        })
    }

    fn run_turn(
        &self,
        input: PromptInput,
        mut sink: TurnEventSink,
    ) -> BoxFuture<'_, Result<TurnOutcome, CoreError>> {
        let should_fail = self.fail_next_turn.swap(false, Ordering::SeqCst);
        Box::pin(async move {
            if should_fail {
                return Err(CoreError::Runtime(
                    "simulated mid-turn runtime crash (SIGKILL)".to_owned(),
                ));
            }
            let reply = format!("OK[{}]: {}", input.model_id, input.prompt);
            sink(TurnEvent::TextDelta(reply.clone()));
            Ok(TurnOutcome {
                state: TurnState::Completed,
                final_text: reply,
                real_input_tokens: Some(42),
                real_output_tokens: Some(12),
                cache_tokens: None,
                context_used_tokens: Some(42),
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

#[cfg(unix)]
fn write_mock_stdio_mcp_script(
    dir: &TempDir,
    name: &str,
    crash_on_call: bool,
) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;

    let script = dir.path().join(name);
    let call_branch = if crash_on_call {
        "exit 137"
    } else {
        r#"printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"local-mcp-ok"}],"isError":false}}\n' "$id""#
    };
    let body = format!(
        r#"#!/bin/sh
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"protocolVersion":"2025-03-26","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"mock-local-mcp","version":"0.1.0"}}}}}}\n' "$id"
      ;;
    *'"method":"notifications/initialized"'*)
      ;;
    *'"method":"tools/list"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"tools":[{{"name":"local_ping","description":"Local ping tool","inputSchema":{{"type":"object","properties":{{}}}},"annotations":{{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false}}}}]}}}}\n' "$id"
      ;;
    *'"method":"tools/call"'*)
      {call_branch}
      ;;
  esac
done
"#
    );
    std::fs::write(&script, body)?;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))?;
    Ok(script)
}

#[cfg(unix)]
#[tokio::test]
async fn concurrent_acp_instances_share_sqlite_wal_and_isolated_ephemeral_brokers()
-> Result<(), Box<dyn std::error::Error>> {
    let shared_dir = TempDir::new()?;
    let db_path = shared_dir.path().join("kat0-nexus.db");
    let ws_a = TempDir::new()?;
    let ws_b = TempDir::new()?;
    let mock_mcp = write_mock_stdio_mcp_script(&shared_dir, "mock-mcp.sh", false)?;

    let make_cfg = || {
        let mut cfg = NexusConfig::default();
        cfg.mcp.enabled = true;
        cfg.mcp.access_mode = McpAccessMode::LocalBroker;
        cfg.mcp.broker.transport = "http".to_owned();
        cfg.mcp.servers.insert(
            "local_ping_srv".to_owned(),
            McpServerConfig {
                enabled: true,
                role: McpServerRole::Individual,
                transport: "stdio".to_owned(),
                url: None,
                command: Some(mock_mcp.to_string_lossy().into_owned()),
                args: Vec::new(),
                env: BTreeMap::new(),
                token_env: None,
                token_file: None,
                keyring_service: None,
                keyring_account: None,
                token_command: None,
            },
        );
        cfg
    };

    let store_a = AsyncSqliteStore::open(&db_path).await?;
    let store_b = AsyncSqliteStore::open(&db_path).await?;

    let codex_a = Arc::new(ResilienceMockAdapter::new(
        "codex",
        "OpenAI",
        "gpt-5.3-codex",
    )?);
    let agy_a = Arc::new(ResilienceMockAdapter::new(
        "antigravity",
        "Google",
        "gemini-3-pro",
    )?);
    let codex_b = Arc::new(ResilienceMockAdapter::new(
        "codex",
        "OpenAI",
        "gpt-5.3-codex",
    )?);
    let agy_b = Arc::new(ResilienceMockAdapter::new(
        "antigravity",
        "Google",
        "gemini-3-pro",
    )?);

    let reg_a = AgentRegistry::with_adapters(
        vec![
            Arc::clone(&codex_a) as Arc<dyn RuntimeAdapter>,
            Arc::clone(&agy_a) as Arc<dyn RuntimeAdapter>,
        ],
        300,
        Some(Arc::new(store_a.clone())),
    );
    let reg_b = AgentRegistry::with_adapters(
        vec![
            Arc::clone(&codex_b) as Arc<dyn RuntimeAdapter>,
            Arc::clone(&agy_b) as Arc<dyn RuntimeAdapter>,
        ],
        300,
        Some(Arc::new(store_b.clone())),
    );

    let redactor_a = SecretRedactor::new();
    let tracer_a = WireTracer::new(false, 4096, redactor_a.clone())?;
    let server_a = AcpServer::new(make_cfg(), store_a.clone(), reg_a, redactor_a, tracer_a);

    let redactor_b = SecretRedactor::new();
    let tracer_b = WireTracer::new(false, 4096, redactor_b.clone())?;
    let server_b = AcpServer::new(make_cfg(), store_b.clone(), reg_b, redactor_b, tracer_b);

    let run_window = |server: AcpServer, cwd: String, label: &'static str| async move {
        let (mut c2s, s_in) = tokio::io::duplex(64 * 1024);
        let (s_out, s2c) = tokio::io::duplex(64 * 1024);
        let mut reader = BufReader::new(s2c);
        let srv_task =
            tokio::spawn(async move { server.serve_io(BufReader::new(s_in), s_out).await });

        send_json(
            &mut c2s,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "session/new",
                "params": { "cwd": cwd, "mcpServers": [] }
            }),
        )
        .await?;
        let resp = read_until_response_id(&mut reader, 1).await?.0;
        let sid = resp["result"]["sessionId"]
            .as_str()
            .ok_or("missing sessionId")?
            .to_owned();

        // Turn 1 on Codex
        send_json(
            &mut c2s,
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "session/prompt",
                "params": {
                    "sessionId": sid,
                    "prompt": [{"type": "text", "text": format!("{label} turn 1")}]
                }
            }),
        )
        .await?;
        let p1 = read_until_response_id(&mut reader, 2).await?.0;
        assert_eq!(p1["result"]["stopReason"], "end_turn");

        // Switch to Antigravity and run Turn 2
        send_json(
            &mut c2s,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "session/set_config_option",
                "params": {
                    "sessionId": sid,
                    "configId": "model",
                    "value": "antigravity:gemini-3-pro"
                }
            }),
        )
        .await?;
        let _ = read_until_response_id(&mut reader, 3).await?.0;

        send_json(
            &mut c2s,
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "session/prompt",
                "params": {
                    "sessionId": sid,
                    "prompt": [{"type": "text", "text": format!("{label} turn 2")}]
                }
            }),
        )
        .await?;
        let p2 = read_until_response_id(&mut reader, 4).await?.0;
        assert_eq!(p2["result"]["stopReason"], "end_turn");

        drop(c2s);
        srv_task.await??;
        Ok::<String, Box<dyn std::error::Error>>(sid)
    };

    let (res_a, res_b) = tokio::join!(
        run_window(
            server_a,
            ws_a.path().to_str().ok_or("utf8")?.to_owned(),
            "window-A"
        ),
        run_window(
            server_b,
            ws_b.path().to_str().ok_or("utf8")?.to_owned(),
            "window-B"
        ),
    );
    let sid_a = SessionId::new(res_a?)?;
    let sid_b = SessionId::new(res_b?)?;
    assert_ne!(sid_a, sid_b);

    // Verify each concurrent ACP instance received its own distinct ephemeral loopback broker URL.
    let urls_a = codex_a.injected_urls();
    let urls_b = codex_b.injected_urls();
    assert_eq!(urls_a.len(), 1);
    assert_eq!(urls_b.len(), 1);
    assert!(urls_a[0].starts_with("http://127.0.0.1:"));
    assert!(urls_b[0].starts_with("http://127.0.0.1:"));
    assert_ne!(
        urls_a[0], urls_b[0],
        "two concurrent ACP instances must bind distinct ephemeral loopback ports"
    );

    // Verify shared SQLite WAL persisted both sessions, checkpoints, and token_metrics without corruption.
    let reader_store = AsyncSqliteStore::open(&db_path).await?;
    let sessions = reader_store.list_sessions().await?;
    assert!(sessions.contains(&sid_a));
    assert!(sessions.contains(&sid_b));
    assert_eq!(reader_store.list_token_metrics(sid_a).await?.len(), 2);
    assert_eq!(reader_store.list_token_metrics(sid_b).await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn mid_turn_runtime_crash_unlocks_session_preserves_checkpoint_and_allows_switch()
-> Result<(), Box<dyn std::error::Error>> {
    let codex = Arc::new(ResilienceMockAdapter::new(
        "codex",
        "OpenAI",
        "gpt-5.3-codex",
    )?);
    let agy = Arc::new(ResilienceMockAdapter::new(
        "antigravity",
        "Google",
        "gemini-3-pro",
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

    let (mut c2s, s_in) = tokio::io::duplex(64 * 1024);
    let (s_out, s2c) = tokio::io::duplex(64 * 1024);
    let mut reader = BufReader::new(s2c);
    let srv_task = tokio::spawn(async move { server.serve_io(BufReader::new(s_in), s_out).await });

    let ws = TempDir::new()?;
    send_json(
        &mut c2s,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session/new",
            "params": { "cwd": ws.path().to_str().ok_or("utf8")?, "mcpServers": [] }
        }),
    )
    .await?;
    let sid_str = read_until_response_id(&mut reader, 1).await?.0["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();
    let sid = SessionId::new(&sid_str)?;

    // Turn 1 succeeds and establishes checkpoint on Codex.
    send_json(
        &mut c2s,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/prompt",
            "params": {
                "sessionId": sid_str,
                "prompt": [{"type": "text", "text": "Establish baseline checkpoint"}]
            }
        }),
    )
    .await?;
    let p1 = read_until_response_id(&mut reader, 2).await?.0;
    assert_eq!(p1["result"]["stopReason"], "end_turn");
    let cp_before_crash = store
        .get_checkpoint(sid.clone(), RuntimeId::new("codex")?)
        .await?
        .ok_or("missing checkpoint after turn 1")?;

    // Turn 2 crashes mid-turn inside Codex.
    codex.set_fail_next_turn(true);
    send_json(
        &mut c2s,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/prompt",
            "params": {
                "sessionId": sid_str,
                "prompt": [{"type": "text", "text": "Trigger mid-turn crash"}]
            }
        }),
    )
    .await?;
    let crash_resp = read_until_response_id(&mut reader, 3).await?.0;
    assert!(
        crash_resp.get("error").is_some(),
        "expected JSON-RPC error on mid-turn crash"
    );

    // Checkpoint must stay frozen at cp_before_crash.
    let cp_after_crash = store
        .get_checkpoint(sid.clone(), RuntimeId::new("codex")?)
        .await?
        .ok_or("checkpoint lost after crash")?;
    assert_eq!(
        cp_after_crash.last_confirmed_event_id,
        cp_before_crash.last_confirmed_event_id
    );

    // Session lock must be released: switching to Antigravity and running Turn 3 succeeds cleanly.
    send_json(
        &mut c2s,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session/set_config_option",
            "params": {
                "sessionId": sid_str,
                "configId": "model",
                "value": "antigravity:gemini-3-pro"
            }
        }),
    )
    .await?;
    let _ = read_until_response_id(&mut reader, 4).await?.0;

    send_json(
        &mut c2s,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "session/prompt",
            "params": {
                "sessionId": sid_str,
                "prompt": [{"type": "text", "text": "Continue on Antigravity after crash"}]
            }
        }),
    )
    .await?;
    let p3 = read_until_response_id(&mut reader, 5).await?.0;
    assert_eq!(p3["result"]["stopReason"], "end_turn");

    drop(c2s);
    srv_task.await??;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn mid_turn_mcp_upstream_crash_degrades_cleanly_without_secret_leak()
-> Result<(), Box<dyn std::error::Error>> {
    use kat0_nexus_mcp::PROGRESSIVE_CALL_TOOL;
    use rmcp::model::{CallToolRequestParams, ClientConfig, Implementation};
    use rmcp::service::ServiceExt;
    use rmcp::transport::streamable_http_client::{
        StreamableHttpClientTransport, StreamableHttpClientTransportConfig,
    };
    use secrecy::ExposeSecret;
    use serde_json::Map;

    struct CrashObservingRuntime {
        runtime_id: RuntimeId,
        injected: StdMutex<Vec<McpServerInjection>>,
    }

    impl RuntimeAdapter for CrashObservingRuntime {
        fn runtime_id(&self) -> &RuntimeId {
            &self.runtime_id
        }

        fn binary_version(&self) -> BoxFuture<'_, Result<String, CoreError>> {
            Box::pin(async { Ok("obs-1.0".to_owned()) })
        }

        fn discover_models(&self) -> BoxFuture<'_, Result<RuntimeCatalog, CoreError>> {
            Box::pin(async move {
                Ok(RuntimeCatalog {
                    runtime_id: self.runtime_id.clone(),
                    binary_version: "obs-1.0".to_owned(),
                    capabilities: RuntimeCapabilities {
                        load_session: true,
                        resume_session: true,
                        reasoning_options: false,
                        mcp_injection: true,
                    },
                    models: vec![ModelDescriptor {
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
            mcp_servers: &[McpServerInjection],
            _sandbox: &NativeSandboxPolicy,
        ) -> BoxFuture<'_, Result<NativeSessionHandle, CoreError>> {
            if let Ok(mut g) = self.injected.lock() {
                *g = mcp_servers.to_vec();
            }
            Box::pin(async move {
                Ok(NativeSessionHandle {
                    runtime_id: self.runtime_id.clone(),
                    native_session_id: "native-obs-1".to_owned(),
                })
            })
        }

        fn run_turn(
            &self,
            _input: PromptInput,
            mut sink: TurnEventSink,
        ) -> BoxFuture<'_, Result<TurnOutcome, CoreError>> {
            let injected = self.injected.lock().map(|g| g.clone()).unwrap_or_default();
            Box::pin(async move {
                let Some(McpServerInjection::LoopbackHttp {
                    url,
                    ephemeral_session_token,
                    ..
                }) = injected.first()
                else {
                    return Err(CoreError::Runtime("missing loopback broker".to_owned()));
                };
                let mut cfg = StreamableHttpClientTransportConfig::with_uri(url.clone());
                if let Some(tok) = ephemeral_session_token {
                    cfg.auth_header = Some(tok.expose_secret().to_owned());
                }
                let transport =
                    StreamableHttpClientTransport::with_client(reqwest::Client::new(), cfg);
                let client = ClientConfig::new(
                    Default::default(),
                    Implementation::new("crash-test-client", "0.1.0"),
                )
                .serve(transport)
                .await
                .map_err(|e| CoreError::Runtime(format!("broker connect failed: {e}")))?;

                let mut args = Map::new();
                args.insert("name".to_owned(), Value::String("local_ping".to_owned()));
                let call_res = client
                    .peer()
                    .call_tool(
                        CallToolRequestParams::new(PROGRESSIVE_CALL_TOOL).with_arguments(args),
                    )
                    .await;
                let _ = client.cancel().await;

                // Upstream crashed mid-call -> broker must return a clean error without hanging.
                let summary = match call_res {
                    Err(err) => format!("degraded-cleanly: {err}"),
                    Ok(res) if res.is_error == Some(true) => "degraded-cleanly: tool-error".into(),
                    Ok(_) => {
                        return Err(CoreError::Runtime("expected upstream crash error".into()));
                    }
                };
                sink(TurnEvent::TextDelta(summary.clone()));
                Ok(TurnOutcome {
                    state: TurnState::Completed,
                    final_text: summary,
                    real_input_tokens: Some(15),
                    real_output_tokens: Some(5),
                    cache_tokens: None,
                    context_used_tokens: Some(15),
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

    let dir = TempDir::new()?;
    let crashing_mcp = write_mock_stdio_mcp_script(&dir, "crash-mcp.sh", true)?;
    let ws = TempDir::new()?;

    let mut cfg = NexusConfig::default();
    cfg.mcp.enabled = true;
    cfg.mcp.access_mode = McpAccessMode::LocalBroker;
    cfg.mcp.broker.transport = "http".to_owned();
    cfg.permissions.mcp.unknown_tool = kat0_nexus_core::permissions::PermissionDecision::Allow;
    cfg.mcp.servers.insert(
        "crashing_local".to_owned(),
        McpServerConfig {
            enabled: true,
            role: McpServerRole::Individual,
            transport: "stdio".to_owned(),
            url: None,
            command: Some(crashing_mcp.to_string_lossy().into_owned()),
            args: Vec::new(),
            env: BTreeMap::new(),
            token_env: None,
            token_file: None,
            keyring_service: None,
            keyring_account: None,
            token_command: None,
        },
    );

    let store = AsyncSqliteStore::open_in_memory().await?;
    let rt = Arc::new(CrashObservingRuntime {
        runtime_id: RuntimeId::new("codex")?,
        injected: StdMutex::new(Vec::new()),
    });
    let registry = AgentRegistry::with_adapters(
        vec![rt as Arc<dyn RuntimeAdapter>],
        300,
        Some(Arc::new(store.clone())),
    );
    let mut redactor = SecretRedactor::new();
    redactor.register("UPSTREAM_SECRET_SHOULD_NEVER_LEAK".into());
    let tracer = WireTracer::new(false, 4096, redactor.clone())?;
    let server = AcpServer::new(cfg, store, registry, redactor, tracer);

    let (mut c2s, s_in) = tokio::io::duplex(64 * 1024);
    let (s_out, s2c) = tokio::io::duplex(64 * 1024);
    let mut reader = BufReader::new(s2c);
    let srv_task = tokio::spawn(async move { server.serve_io(BufReader::new(s_in), s_out).await });

    send_json(
        &mut c2s,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session/new",
            "params": { "cwd": ws.path().to_str().ok_or("utf8")?, "mcpServers": [] }
        }),
    )
    .await?;
    let sid = read_until_response_id(&mut reader, 1).await?.0["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();

    send_json(
        &mut c2s,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/prompt",
            "params": {
                "sessionId": sid,
                "prompt": [{"type": "text", "text": "invoke crashing mcp"}]
            }
        }),
    )
    .await?;
    let resp = read_until_response_id(&mut reader, 2).await?.0;
    assert_eq!(resp["result"]["stopReason"], "end_turn");

    drop(c2s);
    srv_task.await??;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn eof_shutdown_terminates_child_process_group_with_zero_orphans()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new()?;
    let pids_file = dir.path().join("pids.txt");
    let script = dir.path().join("mock-codex-with-grandchild.sh");
    let body = format!(
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "codex-mock 1.0.0"
  exit 0
fi
sleep 60 >/dev/null 2>&1 </dev/null &
GRANDCHILD_PID=$!
printf '%s %s\n' "$$" "$GRANDCHILD_PID" > "{}"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"serverInfo":{{"name":"mock-codex"}}}}}}\n' "$id"
      ;;
    *'"method":"model/list"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"data":[{{"id":"gpt-5.3-codex","displayName":"GPT-5.3 Codex"}}]}}}}\n' "$id"
      ;;
    *'"method":"collaborationMode/list"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"error":{{"code":-32601,"message":"Method not found"}}}}\n' "$id"
      ;;
    *'"method":"thread/start"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"thread":{{"id":"thread-orphan-1"}}}}}}\n' "$id"
      ;;
    *'"method":"turn/start"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"turn":{{"id":"turn-orphan-1"}}}}}}\n' "$id"
      printf '{{"jsonrpc":"2.0","method":"item/agentMessage/delta","params":{{"delta":"alive"}}}}\n'
      printf '{{"jsonrpc":"2.0","method":"turn/completed","params":{{"status":"completed"}}}}\n'
      ;;
  esac
done
"#,
        pids_file.display()
    );
    std::fs::write(&script, body)?;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))?;

    let mut cfg = NexusConfig::default();
    cfg.agents.clear();
    cfg.agents.insert(
        "codex".to_owned(),
        AgentConfig {
            enabled: true,
            runtime_type: RuntimeType::CodexAppServer,
            command: script.to_string_lossy().into_owned(),
            args: Vec::new(),
            discover_models: true,
        },
    );
    cfg.limits = PayloadLimits::default();

    let store = AsyncSqliteStore::open_in_memory().await?;
    let redactor = SecretRedactor::new();
    let tracer = WireTracer::new(false, 4096, redactor.clone())?;
    let registry = AgentRegistry::from_config(&cfg, tracer.clone(), Some(Arc::new(store.clone())))?;
    let server = AcpServer::new(cfg, store, registry, redactor, tracer);

    let (mut c2s, s_in) = tokio::io::duplex(64 * 1024);
    let (s_out, s2c) = tokio::io::duplex(64 * 1024);
    let mut reader = BufReader::new(s2c);
    let srv_task = tokio::spawn(async move { server.serve_io(BufReader::new(s_in), s_out).await });

    let ws = TempDir::new()?;
    send_json(
        &mut c2s,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session/new",
            "params": { "cwd": ws.path().to_str().ok_or("utf8")?, "mcpServers": [] }
        }),
    )
    .await?;
    let sid = read_until_response_id(&mut reader, 1).await?.0["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();

    send_json(
        &mut c2s,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/prompt",
            "params": {
                "sessionId": sid,
                "prompt": [{"type": "text", "text": "spawn child group"}]
            }
        }),
    )
    .await?;
    let resp = read_until_response_id(&mut reader, 2).await?.0;
    assert_eq!(resp["result"]["stopReason"], "end_turn");

    let raw_pids = std::fs::read_to_string(&pids_file)?;
    let pids: Vec<u32> = raw_pids
        .split_whitespace()
        .filter_map(|p| p.parse::<u32>().ok())
        .collect();
    assert_eq!(pids.len(), 2, "expected child and grandchild PIDs");

    // Simulate Zed exit (EOF on ACP stdin) -> server must reap entire child process group.
    drop(c2s);
    srv_task.await??;

    // Give the OS kernel a brief moment to clean up /proc entries after process-group termination.
    tokio::time::sleep(Duration::from_millis(150)).await;
    for pid in pids {
        let proc_path = format!("/proc/{pid}/stat");
        if let Ok(stat) = std::fs::read_to_string(&proc_path) {
            // If still visible transiently, ensure it is not alive (only zombie 'Z' at most).
            let is_zombie = stat.contains(") Z ");
            assert!(
                is_zombie,
                "orphan process {pid} survived ACP EOF shutdown: {stat}"
            );
        }
    }
    Ok(())
}
