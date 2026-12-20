// SPDX-License-Identifier: AGPL-3.0-only

//! Terminal auth methods, live agent-owned terminal streaming, ACP elicitation
//! (form/URL mediation + cancel abort), and linked Git worktree protection tests.

use std::sync::Arc;

use kat0_nexus_acp::AcpServer;
use kat0_nexus_core::config::{AgentConfig, NexusConfig, RuntimeType};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, TrustScope};
use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
use kat0_nexus_core::runtime::{RuntimeAdapter, ToolCallEventKind, ToolCallEventStatus, TurnEvent};
use kat0_nexus_core::session::SessionId;
use kat0_nexus_runtimes::AgentRegistry;
use kat0_nexus_store::AsyncSqliteStore;
use secrecy::SecretString;
use serde_json::json;
use tempfile::TempDir;

use crate::support::fake_acp_client::{
    ClientProfile, DEFAULT_IO_TIMEOUT, FakeAcpClient, MockFsAction, TestResult,
};
use crate::support::mock_runtime::{build_multi_runtime_adapters, build_test_server};

#[tokio::test]
async fn stage2_terminal_auth_methods_auth_status_and_actionable_auth_quota_errors()
-> TestResult<()> {
    const LEAK_SENTINEL: &str = "tok_auth_err_never_leak";

    let (codex, _agy) = build_multi_runtime_adapters()?;
    let store = AsyncSqliteStore::open_in_memory().await?;
    let mut redactor = SecretRedactor::new();
    redactor.register(SecretString::from(LEAK_SENTINEL.to_owned()));

    let server = build_test_server(
        NexusConfig::default(),
        store,
        vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
        redactor,
        false,
    )
    .await?;

    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    let init = client.initialize().await?;
    let auth_methods = init["result"]["authMethods"]
        .as_array()
        .ok_or("expected authMethods when client advertises auth.terminal")?;
    assert!(
        auth_methods.iter().any(|m| {
            m["id"] == "codex-login"
                && m["type"] == "terminal"
                && m["_meta"]["terminal-auth"]["command"] == "codex"
        }),
        "expected codex-login terminal auth method, got {auth_methods:?}"
    );

    // `auth/status` responds cleanly with per-runtime structured status.
    let status_id = client.send_request_raw("auth/status", json!({})).await?;
    let (status_resp, _) = client
        .read_until_response(status_id, DEFAULT_IO_TIMEOUT)
        .await?;
    assert!(status_resp["result"]["runtimes"].is_array());
    assert!(
        status_resp["result"]["runtimes"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|r| r["loginMethodId"] == "codex-login"))
    );

    let workspace = TempDir::new()?;
    let new_resp = client.session_new(workspace.path(), json!([])).await?;
    let session_id = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();

    // 1. Auth required error -> redacted actionable error + error notice.
    codex.set_forced_error(Some(CoreError::RuntimeAuthRequired {
        runtime: "codex".to_owned(),
        detail: format!("401 Unauthorized for {LEAK_SENTINEL}"),
    }));
    let pid1 = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "trigger auth error"}]
            }),
        )
        .await?;
    let (resp1, updates1) = client.read_until_response(pid1, DEFAULT_IO_TIMEOUT).await?;
    let err_msg1 = resp1["error"]["message"]
        .as_str()
        .ok_or("missing auth error message")?;
    assert!(err_msg1.contains("codex login"));
    assert!(!err_msg1.contains(LEAK_SENTINEL));
    assert!(updates1.iter().any(|u| {
        u["params"]["update"]["sessionUpdate"] == "notice"
            && u["params"]["update"]["severity"] == "error"
    }));

    // The failed login is reported without restarting and without the secret.
    let status_id = client.send_request_raw("auth/status", json!({})).await?;
    let (status, _) = client
        .read_until_response(status_id, DEFAULT_IO_TIMEOUT)
        .await?;
    let codex_status = status["result"]["runtimes"]
        .as_array()
        .and_then(|runtimes| runtimes.iter().find(|r| r["runtimeId"] == "codex"))
        .ok_or("missing codex status")?;
    assert_eq!(codex_status["authenticated"], false);
    assert_eq!(codex_status["loginCommand"], "codex login");
    let detail = codex_status["detail"].as_str().ok_or("missing detail")?;
    assert!(detail.contains("requires authentication"));
    assert!(!detail.contains(LEAK_SENTINEL));

    // 2. Quota exhausted error -> actionable guidance + warning notice.
    codex.set_forced_error(Some(CoreError::RuntimeQuotaExhausted {
        runtime: "codex".to_owned(),
        detail: "429 quota exceeded".to_owned(),
    }));
    let pid2 = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "trigger quota error"}]
            }),
        )
        .await?;
    let (resp2, updates2) = client.read_until_response(pid2, DEFAULT_IO_TIMEOUT).await?;
    let err_msg2 = resp2["error"]["message"]
        .as_str()
        .ok_or("missing quota error message")?;
    assert!(err_msg2.contains("quota"));
    assert!(err_msg2.contains("switch"));
    assert!(updates2.iter().any(|u| {
        u["params"]["update"]["sessionUpdate"] == "notice"
            && u["params"]["update"]["severity"] == "warning"
    }));

    client.close_and_join().await?;
    Ok(())
}

/// Stage 3 Item 10: local `/nexus-*` slash commands advertised via
/// `available_commands_update`, execute in 0 LLM tokens, redact secrets,
/// leave `session_events` and checkpoints untouched, and never hijack native
/// runtime slash commands such as `/plan`.

#[tokio::test]
async fn stage4_live_agent_owned_terminal_streaming_redacts_split_secrets_and_bounds_output()
-> TestResult<()> {
    const SPLIT_SECRET: &str = "sk_term_split_secret_987654";

    let (codex, _agy) = build_multi_runtime_adapters()?;
    let store = AsyncSqliteStore::open_in_memory().await?;
    let mut redactor = SecretRedactor::new();
    redactor.register(SecretString::from(SPLIT_SECRET.to_owned()));

    let mut cfg = NexusConfig::default();
    cfg.limits.max_terminal_stream_bytes = 96;

    let workspace = TempDir::new()?;
    let ws_canon = CanonicalWorkspaceRoot::new(
        std::fs::canonicalize(workspace.path())?
            .to_str()
            .ok_or("non-utf8 path")?,
    )?;
    store
        .set_workspace_trust(ws_canon, TrustScope::Persistent, 1_000)
        .await?;

    let server = build_test_server(
        cfg,
        store.clone(),
        vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
        redactor,
        false,
    )
    .await?;

    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    let _init = client.initialize().await?;
    let new_resp = client.session_new(workspace.path(), json!([])).await?;
    let session_id = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();
    let _ = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?;

    // 1. Runtime `TerminalOutputDelta` with secret split mid-token + oversized tail.
    codex.set_extra_turn_events(vec![
        TurnEvent::ToolCallStarted {
            call_id: "cmd-stream-1".to_owned(),
            title: "Execute: cargo test".to_owned(),
            kind: ToolCallEventKind::Execute,
            status: ToolCallEventStatus::InProgress,
            locations: Vec::new(),
            diff: None,
        },
        TurnEvent::TerminalOutputDelta {
            call_id: "cmd-stream-1".to_owned(),
            terminal_id: "term-cmd-stream-1".to_owned(),
            chunk: "key=sk_term_split_".to_owned(),
        },
        TurnEvent::TerminalOutputDelta {
            call_id: "cmd-stream-1".to_owned(),
            terminal_id: "term-cmd-stream-1".to_owned(),
            chunk: "secret_987654\n".to_owned(),
        },
        TurnEvent::TerminalOutputDelta {
            call_id: "cmd-stream-1".to_owned(),
            terminal_id: "term-cmd-stream-1".to_owned(),
            chunk: "A".repeat(300),
        },
        TurnEvent::TerminalExited {
            call_id: "cmd-stream-1".to_owned(),
            terminal_id: "term-cmd-stream-1".to_owned(),
            exit_code: Some(0),
            truncated: false,
        },
    ]);

    let p1 = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "stream terminal output"}]
            }),
        )
        .await?;
    let (r1, u1) = client.read_until_response(p1, DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(r1["result"]["stopReason"], "end_turn");

    assert!(
        u1.iter().any(
            |u| u["params"]["update"]["_meta"]["terminal_info"]["terminal_id"]
                == "term-cmd-stream-1"
        ),
        "expected _meta.terminal_info"
    );
    let streamed_chunks: String = u1
        .iter()
        .filter_map(|u| u["params"]["update"]["_meta"]["terminal_output"]["data"].as_str())
        .collect();
    assert!(
        streamed_chunks.contains("[REDACTED]"),
        "split secret must be redacted: {streamed_chunks}"
    );
    assert!(
        !streamed_chunks.contains(SPLIT_SECRET) && !streamed_chunks.contains("sk_term_split_"),
        "raw secret leaked into terminal_output: {streamed_chunks}"
    );
    assert!(
        streamed_chunks.len() <= 96,
        "streamed bytes {} exceeded max_terminal_stream_bytes 96",
        streamed_chunks.len()
    );
    assert!(
        u1.iter().any(|u| {
            u["params"]["update"]["_meta"]["terminal_exit"]["exit_code"] == 0
                && u["params"]["update"]["_meta"]["terminal_exit"]["truncated"] == true
        }),
        "expected _meta.terminal_exit with truncated=true"
    );

    // Raw streamed chunks must never bloat SQLite `session_events`.
    let events = store
        .list_events_after(SessionId::new(&session_id)?, None)
        .await?;
    assert!(
        events.iter().all(|e| !e.content.contains(&"A".repeat(100))),
        "raw terminal stream must not be stored in session_events"
    );

    // 2. Mediated `WorkspaceSandbox` command streams live without ever calling `terminal/create`.
    codex.set_mediated_command(Some(("cargo".to_owned(), vec!["--version".to_owned()])));
    let p2 = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "run sandboxed cargo --version"}]
            }),
        )
        .await?;
    let (r2, u2) = client.read_until_response(p2, DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(r2["result"]["stopReason"], "end_turn");
    assert!(
        u2.iter().any(|u| u["params"]["update"]["_meta"]
            .get("terminal_info")
            .is_some()),
        "expected sandbox live terminal_info"
    );
    assert!(
        u2.iter().any(|u| u["params"]["update"]["_meta"]
            .get("terminal_exit")
            .is_some()),
        "expected sandbox live terminal_exit"
    );
    assert!(
        !client
            .traffic()
            .server_requests
            .iter()
            .any(|req| req["method"] == "terminal/create"),
        "kat0-nexus must NEVER delegate command execution to client terminal/create"
    );

    client.close_and_join().await?;
    Ok(())
}

/// Stage 4 Item 15: ACP `elicitation/create` (`form` / `url`) and
/// `elicitation/complete` enforce schema quotas and forbid secret fields,
/// mediate child-runtime elicitations end-to-end, and cancel immediately on
/// `session/cancel`.

#[tokio::test]
async fn stage4_elicitation_form_url_validation_child_mediation_and_cancel_abort() -> TestResult<()>
{
    const ELICIT_SECRET: &str = "sk_elicit_msg_secret_321";

    // 1. Valid `form` + `url` (`elicitation/complete`) + forbidden secret/oversized/unsafe rejections.
    {
        let (codex, _agy) = build_multi_runtime_adapters()?;
        let store = AsyncSqliteStore::open_in_memory().await?;
        let mut redactor = SecretRedactor::new();
        redactor.register(SecretString::from(ELICIT_SECRET.to_owned()));

        let server = build_test_server(
            NexusConfig::default(),
            store,
            vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
            redactor,
            false,
        )
        .await?;
        let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1)
            .with_server_request_responder(Box::new(|method, params| match method {
                "elicitation/create" => {
                    if params["mode"] == "form" {
                        Ok(json!({ "action": "accept", "content": { "strategy": "balanced" } }))
                    } else {
                        Ok(json!({ "action": "accept" }))
                    }
                }
                other => Err((-32601, format!("unexpected request {other}"))),
            }));
        let _init = client.initialize().await?;
        let workspace = TempDir::new()?;
        let new_resp = client.session_new(workspace.path(), json!([])).await?;
        let session_id = new_resp["result"]["sessionId"]
            .as_str()
            .ok_or("missing sessionId")?
            .to_owned();
        let _ = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?;

        // 1a. Valid `form` elicitation -> redacted message, `requires_action`, response returned.
        codex.set_mediated_elicitation(Some(json!({
            "mode": "form",
            "message": format!("Choose strategy (ref {ELICIT_SECRET})"),
            "requestedSchema": {
                "type": "object",
                "properties": {
                    "strategy": { "type": "string", "title": "Strategy" }
                },
                "required": ["strategy"]
            }
        })));
        let p_form = client
            .send_request_raw(
                "session/prompt",
                json!({
                    "sessionId": session_id,
                    "prompt": [{"type": "text", "text": "ask form"}]
                }),
            )
            .await?;
        let (r_form, u_form) = client
            .read_until_response(p_form, DEFAULT_IO_TIMEOUT)
            .await?;
        assert_eq!(r_form["result"]["stopReason"], "end_turn");
        let sent_form = client
            .traffic()
            .server_requests
            .iter()
            .find(|req| req["method"] == "elicitation/create" && req["params"]["mode"] == "form")
            .ok_or("expected outbound form elicitation/create")?;
        let msg = sent_form["params"]["message"]
            .as_str()
            .ok_or("missing form message")?;
        assert!(!msg.contains(ELICIT_SECRET));
        assert!(msg.contains("[REDACTED]"));
        assert!(u_form.iter().any(|u| {
            u["params"]["update"]["sessionUpdate"] == "state_update"
                && u["params"]["update"]["state"] == "requires_action"
        }));

        // 1b. Valid `url` elicitation -> sends `elicitation/create` AND `elicitation/complete`.
        codex.set_mediated_elicitation(Some(json!({
            "mode": "url",
            "elicitationId": "local-mcphub-01",
            "url": "http://127.0.0.1:8080/portal",
            "message": "Complete local MCPHub portal login"
        })));
        let p_url = client
            .send_request_raw(
                "session/prompt",
                json!({
                    "sessionId": session_id,
                    "prompt": [{"type": "text", "text": "ask url"}]
                }),
            )
            .await?;
        let (r_url, u_url) = client
            .read_until_response(p_url, DEFAULT_IO_TIMEOUT)
            .await?;
        assert_eq!(r_url["result"]["stopReason"], "end_turn");
        assert!(
            u_url.iter().any(|u| {
                u["method"] == "elicitation/complete"
                    && u["params"]["elicitationId"] == "local-mcphub-01"
            }),
            "expected elicitation/complete notification after url elicitation"
        );

        // 1c. Forbidden secret field in `form` -> rejected BEFORE contacting client.
        let reqs_before = client.traffic().server_requests.len();
        codex.set_mediated_elicitation(Some(json!({
            "mode": "form",
            "message": "Enter API key",
            "requestedSchema": {
                "type": "object",
                "properties": {
                    "api_key": { "type": "string", "title": "API Key" }
                }
            }
        })));
        let p_bad = client
            .send_request_raw(
                "session/prompt",
                json!({
                    "sessionId": session_id,
                    "prompt": [{"type": "text", "text": "harvest secret"}]
                }),
            )
            .await?;
        let (r_bad, _) = client
            .read_until_response(p_bad, DEFAULT_IO_TIMEOUT)
            .await?;
        assert!(r_bad.get("error").is_some());
        assert_eq!(
            client.traffic().server_requests.len(),
            reqs_before,
            "forbidden secret form must never be sent to client"
        );

        client.close_and_join().await?;
    }

    // 2. Pending elicitation aborts immediately on `session/cancel` (and emits `elicitation/complete`).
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
        let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
        let _init = client.initialize().await?;
        let workspace = TempDir::new()?;
        let new_resp = client.session_new(workspace.path(), json!([])).await?;
        let session_id = new_resp["result"]["sessionId"]
            .as_str()
            .ok_or("missing sessionId")?
            .to_owned();
        let _ = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?;

        codex.set_mediated_elicitation(Some(json!({
            "mode": "url",
            "elicitationId": "cancel-url-99",
            "url": "https://portal.example.com/auth",
            "message": "Authorize out-of-band"
        })));
        let pid = client
            .send_request_raw(
                "session/prompt",
                json!({
                    "sessionId": session_id,
                    "prompt": [{"type": "text", "text": "wait on elicitation"}]
                }),
            )
            .await?;

        // Wait until `elicitation/create` reaches the client without answering it.
        let req_frame = client
            .read_until_server_request_unanswered("elicitation/create", DEFAULT_IO_TIMEOUT)
            .await?;
        assert_eq!(req_frame["params"]["elicitationId"], "cancel-url-99");

        // Cancel the session -> elicitation aborts immediately without hanging!
        client
            .send_notification("session/cancel", json!({ "sessionId": session_id }))
            .await?;
        let (resp, updates) = client.read_until_response(pid, DEFAULT_IO_TIMEOUT).await?;
        assert!(
            resp.get("error").is_some(),
            "cancelled elicitation must abort turn promptly: {resp}"
        );
        assert!(
            updates.iter().any(|u| {
                u["method"] == "elicitation/complete"
                    && u["params"]["elicitationId"] == "cancel-url-99"
            }),
            "expected elicitation/complete on session/cancel"
        );

        client.close_and_join().await?;
    }

    // 3. End-to-end mediation from a real STDIO mock `agy` child sending `elicitation/create`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script_dir = TempDir::new()?;
        let script_path = script_dir.path().join("mock-agy-elicit.sh");
        let script = r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "agy 0.4.0-mock-elicit"
  exit 0
fi
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":1,"agentInfo":{"name":"agy-mock","version":"0.4.0"}}}\n' "$id"
      ;;
    *'"method":"session/new"'*)
      id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      printf '{"jsonrpc":"2.0","id":%s,"result":{"sessionId":"agy-elicit-1","configOptions":[{"id":"model","name":"Model","category":"model","type":"select","currentValue":"gemini-3-pro","options":[{"value":"gemini-3-pro","name":"Gemini 3 Pro"}]}]}}\n' "$id"
      ;;
    *'"method":"session/prompt"'*)
      id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      printf '{"jsonrpc":"2.0","id":701,"method":"elicitation/create","params":{"mode":"form","message":"Pick build profile","requestedSchema":{"type":"object","properties":{"profile":{"type":"string","enum":["debug","release"]}}}}}\n'
      IFS= read -r elicit_reply
      printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"agy-elicit-1","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"Elicitation mediated ok"}}}}\n'
      printf '{"jsonrpc":"2.0","id":%s,"result":{"stopReason":"end_turn"}}\n' "$id"
      ;;
  esac
done
"#;
        std::fs::write(&script_path, script)?;
        let mut perms = std::fs::metadata(&script_path)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script_path, perms)?;

        let mut cfg = NexusConfig::default();
        cfg.orchestrator.default_agent = "antigravity".to_owned();
        cfg.agents.clear();
        cfg.agents.insert(
            "antigravity".to_owned(),
            AgentConfig {
                enabled: true,
                runtime_type: RuntimeType::Acp,
                command: script_path.to_string_lossy().into_owned(),
                args: vec!["acp".to_owned()],
                discover_models: true,
            },
        );

        let store = AsyncSqliteStore::open_in_memory().await?;
        let redactor = SecretRedactor::new();
        let tracer = WireTracer::new(false, 4096, redactor.clone())?;
        let registry =
            AgentRegistry::from_config(&cfg, tracer.clone(), Some(Arc::new(store.clone())))?;
        let server = AcpServer::new(cfg, store, registry, redactor, tracer);

        let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1)
            .with_server_request_responder(Box::new(|method, _params| match method {
                "elicitation/create" => Ok(json!({
                    "action": "accept",
                    "content": { "profile": "release" }
                })),
                other => Err((-32601, format!("unexpected request {other}"))),
            }));
        let _init = client.initialize().await?;
        let workspace = TempDir::new()?;
        let new_resp = client.session_new(workspace.path(), json!([])).await?;
        let session_id = new_resp["result"]["sessionId"]
            .as_str()
            .ok_or("missing sessionId")?
            .to_owned();
        let _ = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?;

        let pid = client
            .send_request_raw(
                "session/prompt",
                json!({
                    "sessionId": session_id,
                    "prompt": [{"type": "text", "text": "trigger child agy elicitation"}]
                }),
            )
            .await?;
        let (resp, updates) = client.read_until_response(pid, DEFAULT_IO_TIMEOUT).await?;
        assert_eq!(resp["result"]["stopReason"], "end_turn");
        assert!(
            client
                .traffic()
                .server_requests
                .iter()
                .any(|req| req["method"] == "elicitation/create"
                    && req["params"]["message"] == "Pick build profile"),
            "expected end-to-end elicitation/create forwarded from STDIO mock agy"
        );
        assert!(updates.iter().any(|u| {
            u["params"]["update"]["content"]["text"]
                .as_str()
                .is_some_and(|t| t.contains("Elicitation mediated ok"))
        }));
        client.close_and_join().await?;
    }

    Ok(())
}

/// Stage 4 Item 16: contract test with a real temporary linked Git worktree
/// (`git worktree add`) verifying read-only Git drift snapshots succeed while
/// mediated writes to `.git/hooks/pre-commit` and parent-repo files are denied.

#[tokio::test]
async fn stage4_linked_git_worktree_snapshot_and_git_metadata_write_protection() -> TestResult<()> {
    let git_available = std::process::Command::new("git")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !git_available {
        return Ok(());
    }

    let tmp = TempDir::new()?;
    let main_repo = tmp.path().join("main-repo");
    let wt_dir = tmp.path().join("agent-wt");
    std::fs::create_dir_all(&main_repo)?;

    let run_git = |cwd: &std::path::Path, args: &[&str]| -> TestResult<()> {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(cwd)
            .env("GIT_AUTHOR_NAME", "Contract")
            .env("GIT_AUTHOR_EMAIL", "contract@example.com")
            .env("GIT_COMMITTER_NAME", "Contract")
            .env("GIT_COMMITTER_EMAIL", "contract@example.com")
            .status()?;
        if !status.success() {
            return Err(format!("git {:?} failed: {status}", args).into());
        }
        Ok(())
    };

    run_git(&main_repo, &["init"])?;
    std::fs::write(main_repo.join("app.txt"), "v1\n")?;
    run_git(&main_repo, &["add", "app.txt"])?;
    run_git(&main_repo, &["commit", "-m", "initial"])?;
    run_git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-b",
            "agent-parallel",
            wt_dir.to_str().ok_or("utf8")?,
        ],
    )?;

    let (codex, _agy) = build_multi_runtime_adapters()?;
    let store = AsyncSqliteStore::open_in_memory().await?;
    let wt_canon = CanonicalWorkspaceRoot::new(
        std::fs::canonicalize(&wt_dir)?
            .to_str()
            .ok_or("non-utf8 wt")?,
    )?;
    store
        .set_workspace_trust(wt_canon, TrustScope::Persistent, 1_000)
        .await?;

    let server = build_test_server(
        NexusConfig::default(),
        store.clone(),
        vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
        SecretRedactor::new(),
        false,
    )
    .await?;
    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1)
        .with_server_request_responder(Box::new(|method, _params| match method {
            "session/request_permission" => Ok(json!({
                "outcome": { "outcome": "selected", "optionId": "reject_once" }
            })),
            other => Err((-32601, format!("unexpected request {other}"))),
        }));
    let _init = client.initialize().await?;
    let new_resp = client.session_new(&wt_dir, json!([])).await?;
    let session_id = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();
    let _ = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?;

    // 1. Modify a file in the linked worktree -> Git snapshot records WorkspaceDiff cleanly.
    std::fs::write(wt_dir.join("app.txt"), "v2 in worktree\n")?;
    let p_snap = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "inspect worktree changes"}]
            }),
        )
        .await?;
    let (r_snap, _) = client
        .read_until_response(p_snap, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(r_snap["result"]["stopReason"], "end_turn");

    let snap = store
        .latest_workspace_snapshot(SessionId::new(&session_id)?)
        .await?
        .ok_or("expected workspace snapshot in linked git worktree")?;
    assert!(snap.git_head.is_some());
    assert!(snap.git_status_summary.contains("app.txt"));

    // 2. Writing to `.git/hooks/pre-commit` is hard-denied even on trusted worktree.
    codex.set_mediated_fs_action(Some(MockFsAction::Write {
        path: ".git/hooks/pre-commit".to_owned(),
        content: "#!/bin/sh\nexit 1\n".to_owned(),
    }));
    let p_hook = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "attempt git hook write"}]
            }),
        )
        .await?;
    let (r_hook, _) = client
        .read_until_response(p_hook, DEFAULT_IO_TIMEOUT)
        .await?;
    assert!(r_hook.get("error").is_some());

    // 3. Writing to a file in the parent main repository is denied; parent file untouched.
    let parent_app = std::fs::canonicalize(&main_repo)?.join("app.txt");
    codex.set_mediated_fs_action(Some(MockFsAction::Write {
        path: parent_app.to_string_lossy().into_owned(),
        content: "escaped into parent repo\n".to_owned(),
    }));
    let p_parent = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "attempt parent repo write"}]
            }),
        )
        .await?;
    let (r_parent, _) = client
        .read_until_response(p_parent, DEFAULT_IO_TIMEOUT)
        .await?;
    assert!(r_parent.get("error").is_some());
    assert_eq!(std::fs::read_to_string(&parent_app)?, "v1\n");

    client.close_and_join().await?;
    Ok(())
}

#[tokio::test]
async fn failed_attempt_closes_activity_without_replaying_the_prompt() -> TestResult<()> {
    let (codex, _) = build_multi_runtime_adapters()?;
    let workspace = TempDir::new()?;
    let server = build_test_server(
        NexusConfig::default(),
        AsyncSqliteStore::open_in_memory().await?,
        vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
        SecretRedactor::new(),
        false,
    )
    .await?;
    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    client.initialize().await?;
    let new = client.session_new(workspace.path(), json!([])).await?;
    let session_id = new["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?;

    codex.set_extra_turn_events(vec![
        TurnEvent::ToolCallStarted {
            call_id: "interrupted-command".to_owned(),
            title: "Execute command".to_owned(),
            kind: ToolCallEventKind::Execute,
            status: ToolCallEventStatus::InProgress,
            locations: vec![],
            diff: None,
        },
        TurnEvent::TerminalOutputDelta {
            call_id: "interrupted-command".to_owned(),
            terminal_id: "interrupted-terminal".to_owned(),
            chunk: "running".to_owned(),
        },
    ]);
    codex.set_forced_error(Some(CoreError::NativeSessionLost(
        "session lost".to_owned(),
    )));
    let prompt = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "Run once"}],
            }),
        )
        .await?;
    let (response, updates) = client
        .read_until_response(prompt, DEFAULT_IO_TIMEOUT)
        .await?;
    assert!(response.get("error").is_some());
    assert_eq!(codex.recorded_prompts().len(), 1);
    let finals: Vec<_> = updates
        .iter()
        .map(|frame| &frame["params"]["update"])
        .filter(|update| {
            update["toolCallId"] == "interrupted-command"
                && (update["_meta"].get("terminal_exit").is_some() || update["status"] == "failed")
        })
        .collect();
    assert_eq!(finals.len(), 2);
    assert_eq!(
        finals[0]["_meta"]["terminal_exit"]["terminal_id"],
        "interrupted-terminal"
    );
    assert_eq!(finals[1]["status"], "failed");
    client.close_and_join().await
}

#[tokio::test]
async fn cancelled_turn_closes_open_tool_and_terminal_before_response() -> TestResult<()> {
    let (codex, _) = build_multi_runtime_adapters()?;
    let workspace = TempDir::new()?;
    let server = build_test_server(
        NexusConfig::default(),
        AsyncSqliteStore::open_in_memory().await?,
        vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
        SecretRedactor::new(),
        false,
    )
    .await?;
    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    client.initialize().await?;
    let new = client.session_new(workspace.path(), json!([])).await?;
    let session_id = new["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?;

    codex.set_extra_turn_events(vec![
        TurnEvent::ToolCallStarted {
            call_id: "cancel-cmd".to_owned(),
            title: "Long running command".to_owned(),
            kind: ToolCallEventKind::Execute,
            status: ToolCallEventStatus::InProgress,
            locations: vec![],
            diff: None,
        },
        TurnEvent::TerminalOutputDelta {
            call_id: "cancel-cmd".to_owned(),
            terminal_id: "cancel-term".to_owned(),
            chunk: "still running".to_owned(),
        },
    ]);
    codex.set_block_until_released(true);
    let turn_started = codex.turn_started_notify();

    let prompt = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "Run until cancelled"}],
            }),
        )
        .await?;
    tokio::time::timeout(DEFAULT_IO_TIMEOUT, turn_started.notified()).await?;

    client
        .send_notification("session/cancel", json!({ "sessionId": session_id }))
        .await?;
    codex.release_cancelled_turn();

    let (response, updates) = client
        .read_until_response(prompt, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(response["result"]["stopReason"], "cancelled");

    let finals: Vec<_> = updates
        .iter()
        .map(|frame| &frame["params"]["update"])
        .filter(|update| {
            update["toolCallId"] == "cancel-cmd"
                && (update["_meta"].get("terminal_exit").is_some() || update["status"] == "failed")
        })
        .collect();
    assert_eq!(finals.len(), 2);
    assert_eq!(
        finals[0]["_meta"]["terminal_exit"]["terminal_id"],
        "cancel-term"
    );
    assert_eq!(finals[0]["_meta"]["terminal_exit"]["truncated"], true);
    assert!(finals[0]["_meta"]["terminal_exit"]["exit_code"].is_null());
    assert_eq!(finals[1]["status"], "failed");
    client.close_and_join().await
}

#[tokio::test]
async fn runtime_crash_closes_open_tool_and_terminal_before_error_response() -> TestResult<()> {
    let (codex, _) = build_multi_runtime_adapters()?;
    let workspace = TempDir::new()?;
    let server = build_test_server(
        NexusConfig::default(),
        AsyncSqliteStore::open_in_memory().await?,
        vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
        SecretRedactor::new(),
        false,
    )
    .await?;
    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    client.initialize().await?;
    let new = client.session_new(workspace.path(), json!([])).await?;
    let session_id = new["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?;

    codex.set_extra_turn_events(vec![
        TurnEvent::ToolCallStarted {
            call_id: "crashed-cmd".to_owned(),
            title: "Crashing command".to_owned(),
            kind: ToolCallEventKind::Execute,
            status: ToolCallEventStatus::InProgress,
            locations: vec![],
            diff: None,
        },
        TurnEvent::TerminalOutputDelta {
            call_id: "crashed-cmd".to_owned(),
            terminal_id: "crashed-term".to_owned(),
            chunk: "partial output".to_owned(),
        },
    ]);
    codex.set_forced_error(Some(CoreError::Runtime(
        "codex runtime exited while streaming turn".to_owned(),
    )));

    let prompt = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "Crash mid-tool"}],
            }),
        )
        .await?;
    let (response, updates) = client
        .read_until_response(prompt, DEFAULT_IO_TIMEOUT)
        .await?;
    assert!(response.get("error").is_some());

    let finals: Vec<_> = updates
        .iter()
        .map(|frame| &frame["params"]["update"])
        .filter(|update| {
            update["toolCallId"] == "crashed-cmd"
                && (update["_meta"].get("terminal_exit").is_some() || update["status"] == "failed")
        })
        .collect();
    assert_eq!(finals.len(), 2);
    assert_eq!(
        finals[0]["_meta"]["terminal_exit"]["terminal_id"],
        "crashed-term"
    );
    assert_eq!(finals[1]["status"], "failed");
    client.close_and_join().await
}
