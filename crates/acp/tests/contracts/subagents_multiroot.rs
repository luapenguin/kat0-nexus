// SPDX-License-Identifier: AGPL-3.0-only

//! Multi-root workspaces, subagent privilege intersection & cascading cancel/close,
//! two-hop debug log hygiene, ACP registry manifest coherence, and security hardening tests.

use std::sync::Arc;

use kat0_nexus_acp::{AcpServer, TwoHopDebugLog, read_session_trace_records};
use kat0_nexus_core::config::{FsBackend, NexusConfig};
use kat0_nexus_core::jsonrpc::ERR_INVALID_PARAMS;
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, MAX_ADDITIONAL_ROOTS, PermissionDecision, TrustScope,
};
use kat0_nexus_core::redaction::{SecretRedactor, WireDirection, WireTraceSink, WireTracer};
use kat0_nexus_core::runtime::RuntimeAdapter;
use kat0_nexus_core::session::SessionId;
use kat0_nexus_runtimes::AgentRegistry;
use kat0_nexus_store::AsyncSqliteStore;
use secrecy::SecretString;
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::support::fake_acp_client::{
    ClientProfile, DEFAULT_IO_TIMEOUT, FakeAcpClient, MockFsAction, TestResult,
};
use crate::support::mock_runtime::{build_multi_runtime_adapters, build_test_server};

#[tokio::test]
async fn read_only_profile_denies_mediated_writes_in_a_trusted_workspace() -> TestResult<()> {
    let workspace = TempDir::new()?;
    let root = workspace.path().canonicalize()?;
    let store = AsyncSqliteStore::open_in_memory().await?;
    store
        .set_workspace_trust(
            CanonicalWorkspaceRoot::new(root.to_str().ok_or("invalid workspace path")?)?,
            TrustScope::Persistent,
            1_000,
        )
        .await?;
    let (codex, _agy) = build_multi_runtime_adapters()?;
    let mut config = NexusConfig::default();
    config.permissions.profile = "read-only".to_owned();
    let server = build_test_server(
        config,
        store,
        vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
        SecretRedactor::new(),
        false,
    )
    .await?;
    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    client.initialize().await?;
    let session = client.session_new(&root, json!([])).await?;
    let session_id = session["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?;
    let target = root.join("output.txt");
    codex.set_mediated_fs_action(Some(MockFsAction::Write {
        path: target.to_str().ok_or("invalid target path")?.to_owned(),
        content: "test content".to_owned(),
    }));
    let id = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "write output"}]
            }),
        )
        .await?;
    let (response, _) = client.read_until_response(id, DEFAULT_IO_TIMEOUT).await?;
    assert!(response.get("error").is_some(), "{response}");
    assert!(!target.exists());
    client.close_and_join().await
}

#[tokio::test]
async fn stage6_multi_root_additional_directories_isolation_cap_and_selective_revoke()
-> TestResult<()> {
    let root_a = TempDir::new()?;
    let root_b = TempDir::new()?;
    let canon_a = CanonicalWorkspaceRoot::new(
        std::fs::canonicalize(root_a.path())?
            .to_str()
            .ok_or("utf8 A")?,
    )?;
    let canon_b = CanonicalWorkspaceRoot::new(
        std::fs::canonicalize(root_b.path())?
            .to_str()
            .ok_or("utf8 B")?,
    )?;

    let (codex, _agy) = build_multi_runtime_adapters()?;
    let store = AsyncSqliteStore::open_in_memory().await?;
    // Only root A is persistently trusted initially; root B is untrusted.
    store
        .set_workspace_trust(canon_a.clone(), TrustScope::Persistent, 1_000)
        .await?;

    let server = build_test_server(
        NexusConfig::default(),
        store.clone(),
        vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
        SecretRedactor::new(),
        false,
    )
    .await?;

    // Reject any lazy workspace trust escalation so untrusted root B fails closed.
    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1)
        .with_server_request_responder(Box::new(|method, _params| match method {
            "session/request_permission" => Ok(json!({
                "outcome": { "outcome": "selected", "optionId": "reject_once" }
            })),
            other => Err((-32601, format!("unexpected request {other}"))),
        }));

    let init = client.initialize().await?;
    assert!(
        init["result"]["agentCapabilities"]["sessionCapabilities"]["additionalDirectories"]
            .is_object(),
        "initialize must advertise sessionCapabilities.additionalDirectories"
    );

    // 1. Exceeding MAX_ADDITIONAL_ROOTS (9 unique directories) fails with ERR_INVALID_PARAMS.
    let mut overflow_dirs = Vec::new();
    let mut overflow_paths = Vec::new();
    for _ in 0..=MAX_ADDITIONAL_ROOTS {
        let dir = TempDir::new()?;
        overflow_paths.push(dir.path().to_string_lossy().into_owned());
        overflow_dirs.push(dir);
    }
    let bad_new_id = client
        .send_request_raw(
            "session/new",
            json!({
                "cwd": canon_a.as_str(),
                "additionalDirectories": overflow_paths,
                "mcpServers": []
            }),
        )
        .await?;
    let (bad_new_resp, _) = client
        .read_until_response(bad_new_id, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(bad_new_resp["error"]["code"], ERR_INVALID_PARAMS);

    // 2. Create session with primary root A and additional root B.
    let new_id = client
        .send_request_raw(
            "session/new",
            json!({
                "cwd": canon_a.as_str(),
                "additionalDirectories": [canon_b.as_str()],
                "mcpServers": []
            }),
        )
        .await?;
    let (new_resp, _) = client
        .read_until_response(new_id, DEFAULT_IO_TIMEOUT)
        .await?;
    let session_id = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();
    let _ = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?; // available_commands_update

    // 3. Writing inside trusted root A succeeds.
    let file_a = format!("{}/a.txt", canon_a.as_str());
    codex.set_mediated_fs_action(Some(MockFsAction::Write {
        path: file_a.clone(),
        content: "from A\n".to_owned(),
    }));
    let p_a = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "write root A"}]
            }),
        )
        .await?;
    let (r_a, _) = client.read_until_response(p_a, DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(r_a["result"]["stopReason"], "end_turn");
    assert_eq!(std::fs::read_to_string(&file_a)?, "from A\n");

    // 4. Writing inside untrusted additional root B fails closed (zero inheritance from A).
    let file_b = format!("{}/b.txt", canon_b.as_str());
    codex.set_mediated_fs_action(Some(MockFsAction::Write {
        path: file_b.clone(),
        content: "unauthorized B\n".to_owned(),
    }));
    let p_b_denied = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "write untrusted root B"}]
            }),
        )
        .await?;
    let (r_b_denied, _) = client
        .read_until_response(p_b_denied, DEFAULT_IO_TIMEOUT)
        .await?;
    assert!(
        r_b_denied.get("error").is_some(),
        "untrusted additional root B must fail closed even when primary A is trusted"
    );
    assert!(!std::path::Path::new(&file_b).exists());

    // 5. Explicitly trusting root B independently enables writes in B.
    store
        .set_workspace_trust(canon_b.clone(), TrustScope::Persistent, 2_000)
        .await?;
    codex.set_mediated_fs_action(Some(MockFsAction::Write {
        path: file_b.clone(),
        content: "authorized B\n".to_owned(),
    }));
    let p_b_ok = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "write trusted root B"}]
            }),
        )
        .await?;
    let (r_b_ok, _) = client
        .read_until_response(p_b_ok, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(r_b_ok["result"]["stopReason"], "end_turn");
    assert_eq!(std::fs::read_to_string(&file_b)?, "authorized B\n");

    // 6. Hot-revoking root B blocks B immediately while keeping root A operational!
    client
        .send_notification(
            "_nexus/workspace/revoke",
            json!({ "workspaceRoot": canon_b.as_str() }),
        )
        .await?;

    codex.set_mediated_fs_action(Some(MockFsAction::Write {
        path: file_b.clone(),
        content: "after revoke B\n".to_owned(),
    }));
    let p_b_revoked = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "write revoked root B"}]
            }),
        )
        .await?;
    let (r_b_revoked, _) = client
        .read_until_response(p_b_revoked, DEFAULT_IO_TIMEOUT)
        .await?;
    assert!(r_b_revoked.get("error").is_some());
    assert_eq!(std::fs::read_to_string(&file_b)?, "authorized B\n");

    codex.set_mediated_fs_action(Some(MockFsAction::Write {
        path: file_a.clone(),
        content: "still operational A\n".to_owned(),
    }));
    let p_a_still = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [{"type": "text", "text": "write root A after revoking B"}]
            }),
        )
        .await?;
    let (r_a_still, _) = client
        .read_until_response(p_a_still, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(r_a_still["result"]["stopReason"], "end_turn");
    assert_eq!(std::fs::read_to_string(&file_a)?, "still operational A\n");

    client.close_and_join().await?;
    Ok(())
}

/// Stage 6 Item 20B: subagents enforce `clientCapabilities.subagents` +
/// `max_parallel_agents` semaphore cap, emit `subagent_update` +
/// `ToolCallContent::Session`, intersect `child_policy ⊆ parent_policy`,
/// persist `sessions.parent_session_id`, and cascade `session/cancel` and
/// `session/close` from parent to children.

#[tokio::test]
async fn stage6_subagents_cap_privilege_intersection_and_cascading_cancel_close() -> TestResult<()>
{
    let root_a = TempDir::new()?;
    let root_b = TempDir::new()?;
    let root_outside = TempDir::new()?;
    let canon_a = CanonicalWorkspaceRoot::new(
        std::fs::canonicalize(root_a.path())?
            .to_str()
            .ok_or("utf8 A")?,
    )?;
    let canon_b = CanonicalWorkspaceRoot::new(
        std::fs::canonicalize(root_b.path())?
            .to_str()
            .ok_or("utf8 B")?,
    )?;
    let canon_outside = CanonicalWorkspaceRoot::new(
        std::fs::canonicalize(root_outside.path())?
            .to_str()
            .ok_or("utf8 outside")?,
    )?;

    // 1. Minimal client without `subagents` capability cannot spawn subagents.
    {
        let mut cfg = NexusConfig::default();
        cfg.orchestrator.max_parallel_agents = 2;
        let (codex, _agy) = build_multi_runtime_adapters()?;
        let store = AsyncSqliteStore::open_in_memory().await?;
        let server = build_test_server(
            cfg,
            store,
            vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
            SecretRedactor::new(),
            false,
        )
        .await?;
        let mut min_client = FakeAcpClient::connect(server, ClientProfile::MinimalV1);
        let _ = min_client.initialize().await?;
        let new_resp = min_client.session_new(root_a.path(), json!([])).await?;
        let pid = new_resp["result"]["sessionId"]
            .as_str()
            .ok_or("missing sid")?
            .to_owned();
        let spawn_id = min_client
            .send_request_raw("_nexus/subagent/spawn", json!({ "parentSessionId": pid }))
            .await?;
        let (spawn_resp, _) = min_client
            .read_until_response(spawn_id, DEFAULT_IO_TIMEOUT)
            .await?;
        assert_eq!(spawn_resp["error"]["code"], ERR_INVALID_PARAMS);
        min_client.close_and_join().await?;
    }

    // 2. Full client with `max_parallel_agents = 2`.
    let mut cfg = NexusConfig::default();
    cfg.orchestrator.max_parallel_agents = 2;
    let (codex, _agy) = build_multi_runtime_adapters()?;
    let store = AsyncSqliteStore::open_in_memory().await?;
    // Parent trusts root A only; root B is untrusted!
    store
        .set_workspace_trust(canon_a.clone(), TrustScope::Persistent, 1_000)
        .await?;

    let relocated = std::path::Path::new(canon_a.as_str()).join("agent-config");
    std::fs::create_dir(&relocated)?;
    let server = build_test_server(
        cfg,
        store.clone(),
        vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
        SecretRedactor::new(),
        false,
    )
    .await?
    .with_external_agent_paths(
        kat0_nexus_core::permissions::ProtectedCredentialRoots::new(None, vec![relocated.clone()]),
        kat0_nexus_acp::ExternalAgentConfigPaths {
            codex_config: Some(relocated.join("config.toml")),
            ..Default::default()
        },
    )?;

    let perm_prompts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let perm_cb = Arc::clone(&perm_prompts);
    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1)
        .with_server_request_responder(Box::new(move |method, _params| match method {
            "session/request_permission" => {
                perm_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(json!({
                    "outcome": { "outcome": "selected", "optionId": "allow_once" }
                }))
            }
            other => Err((-32601, format!("unexpected request {other}"))),
        }));
    let _init = client.initialize().await?;

    let parent_new_id = client
        .send_request_raw(
            "session/new",
            json!({
                "cwd": canon_a.as_str(),
                "additionalDirectories": [canon_b.as_str()],
                "mcpServers": []
            }),
        )
        .await?;
    let (parent_new_resp, _) = client
        .read_until_response(parent_new_id, DEFAULT_IO_TIMEOUT)
        .await?;
    let parent_id = parent_new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing parentId")?
        .to_owned();
    let _ = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?; // available_commands_update

    // Attempting to spawn a subagent outside parent's roots fails closed.
    let escape_spawn_id = client
        .send_request_raw(
            "_nexus/subagent/spawn",
            json!({
                "parentSessionId": parent_id,
                "cwd": canon_outside.as_str()
            }),
        )
        .await?;
    let (escape_resp, _) = client
        .read_until_response(escape_spawn_id, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(escape_resp["error"]["code"], ERR_INVALID_PARAMS);

    let protected_spawn = client
        .send_request_raw(
            "_nexus/subagent/spawn",
            json!({ "parentSessionId": parent_id, "cwd": relocated }),
        )
        .await?;
    let (protected_resp, _) = client
        .read_until_response(protected_spawn, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(protected_resp["error"]["code"], ERR_INVALID_PARAMS);
    assert!(
        protected_resp["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("protected credential directory"))
    );

    // Spawn subagent #1 -> emits `subagent_update` + `ToolCallContent::Session`.
    let sub1_req = client
        .send_request_raw(
            "_nexus/subagent/spawn",
            json!({
                "parentSessionId": parent_id,
                "title": "Test investigator",
                "description": "Checks workspace invariants"
            }),
        )
        .await?;
    let (sub1_resp, sub1_notifs) = client
        .read_until_response(sub1_req, DEFAULT_IO_TIMEOUT)
        .await?;
    let sub1_id = sub1_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sub1_id")?
        .to_owned();
    assert!(
        sub1_notifs.iter().any(|f| {
            let upd = &f["params"]["update"];
            f["params"]["sessionId"] == parent_id
                && upd["sessionUpdate"] == "subagent_update"
                && upd["sessionId"] == sub1_id
                && upd["capabilities"]["cancel"].is_object()
        }),
        "expected subagent_update on parent before tool call link, got {sub1_notifs:?}"
    );
    assert!(
        sub1_notifs.iter().any(|f| {
            let upd = &f["params"]["update"];
            f["params"]["sessionId"] == parent_id
                && upd["sessionUpdate"] == "tool_call"
                && upd["content"][0]["type"] == "session"
                && upd["content"][0]["sessionId"] == sub1_id
        }),
        "expected ToolCallContent::Session on parent, got {sub1_notifs:?}"
    );
    let _ = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?; // child available_commands_update

    // Verify SQLite v7 persisted parent -> child relationship.
    let db_children = store
        .list_child_sessions(SessionId::new(&parent_id)?)
        .await?;
    assert_eq!(db_children, vec![SessionId::new(&sub1_id)?]);

    // Subagent privilege intersection: writing to parent-trusted root A succeeds.
    let sub_file_a = format!("{}/sub_ok.txt", canon_a.as_str());
    codex.set_mediated_fs_action(Some(MockFsAction::Write {
        path: sub_file_a.clone(),
        content: "subagent wrote A\n".to_owned(),
    }));
    let p_sub_a = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": sub1_id,
                "prompt": [{"type": "text", "text": "sub write A"}]
            }),
        )
        .await?;
    let (r_sub_a, _) = client
        .read_until_response(p_sub_a, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(r_sub_a["result"]["stopReason"], "end_turn");
    assert_eq!(std::fs::read_to_string(&sub_file_a)?, "subagent wrote A\n");

    // Subagent attempting to write to parent-untrusted root B is HARD-DENIED with 0 prompts!
    let sub_file_b = format!("{}/sub_escalate.txt", canon_b.as_str());
    codex.set_mediated_fs_action(Some(MockFsAction::Write {
        path: sub_file_b.clone(),
        content: "escalated\n".to_owned(),
    }));
    let p_sub_b = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": sub1_id,
                "prompt": [{"type": "text", "text": "sub try write untrusted B"}]
            }),
        )
        .await?;
    let (r_sub_b, _) = client
        .read_until_response(p_sub_b, DEFAULT_IO_TIMEOUT)
        .await?;
    assert!(
        r_sub_b.get("error").is_some(),
        "subagent must be denied on root untrusted by parent"
    );
    assert_eq!(
        perm_prompts.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "subagent must never escalate to prompt user beyond parent's permissions"
    );
    assert!(!std::path::Path::new(&sub_file_b).exists());

    // Concurrency cap: spawn subagent #2 (OK), subagent #3 (rejected by Semaphore(2)).
    let sub2_req = client
        .send_request_raw(
            "_nexus/subagent/spawn",
            json!({ "parentSessionId": parent_id, "title": "Worker 2" }),
        )
        .await?;
    let (sub2_resp, _) = client
        .read_until_response(sub2_req, DEFAULT_IO_TIMEOUT)
        .await?;
    assert!(sub2_resp["result"]["sessionId"].is_string());
    let _ = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?; // child 2 available_commands_update

    let sub3_req = client
        .send_request_raw(
            "_nexus/subagent/spawn",
            json!({ "parentSessionId": parent_id, "title": "Worker 3 overflow" }),
        )
        .await?;
    let (sub3_resp, _) = client
        .read_until_response(sub3_req, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(
        sub3_resp["error"]["code"], ERR_INVALID_PARAMS,
        "3rd concurrent subagent must be rejected when max_parallel_agents = 2"
    );

    // Cascading `session/cancel`: block turn on subagent #1, cancel PARENT -> subagent #1 cancels!
    codex.set_mediated_fs_action(None);
    codex.set_block_until_released(true);
    let turn_started = codex.turn_started_notify();
    let blocked_prompt_id = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": sub1_id,
                "prompt": [{"type": "text", "text": "long running subagent turn"}]
            }),
        )
        .await?;
    tokio::time::timeout(DEFAULT_IO_TIMEOUT, turn_started.notified()).await?;

    client
        .send_notification("session/cancel", json!({ "sessionId": parent_id }))
        .await?;
    codex.release_cancelled_turn();
    let (blocked_resp, _) = client
        .read_until_response(blocked_prompt_id, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(blocked_resp["result"]["stopReason"], "cancelled");
    assert!(codex.cancel_calls() >= 1);

    // Cascading `session/close` on parent closes both subagents and frees semaphore slots.
    let close_parent = client
        .send_request_raw("session/close", json!({ "sessionId": parent_id }))
        .await?;
    let (close_resp, _) = client
        .read_until_response(close_parent, DEFAULT_IO_TIMEOUT)
        .await?;
    assert!(close_resp.get("result").is_some());

    let parent_of_workspace = TempDir::new()?;
    let nested_root = parent_of_workspace.path().join("nested");
    std::fs::create_dir(&nested_root)?;
    let nested_session = client.session_new(&nested_root, json!([])).await?;
    let nested_id = nested_session["result"]["sessionId"]
        .as_str()
        .ok_or("missing nested session")?;
    let _ = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?;
    let child_request = client
        .send_request_raw(
            "_nexus/subagent/spawn",
            json!({"parentSessionId": nested_id}),
        )
        .await?;
    let (child_response, _) = client
        .read_until_response(child_request, DEFAULT_IO_TIMEOUT)
        .await?;
    let child_id = child_response["result"]["sessionId"]
        .as_str()
        .ok_or("missing nested subagent")?;
    let _ = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?;
    let blocked_child = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": child_id,
                "prompt": [{"type": "text", "text": "nested subagent turn"}]
            }),
        )
        .await?;
    tokio::time::timeout(DEFAULT_IO_TIMEOUT, turn_started.notified()).await?;
    let initial_cancels = codex.cancel_calls();
    client
        .send_notification(
            "_nexus/workspace/revoke",
            json!({
                "workspaceRoot": parent_of_workspace.path().canonicalize()?
            }),
        )
        .await?;
    codex.release_cancelled_turn();
    let (response, _) = client
        .read_until_response(blocked_child, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(response["result"]["stopReason"], "cancelled");
    assert!(codex.cancel_calls() > initial_cancels);
    let close_nested = client
        .send_request_raw("session/close", json!({"sessionId": nested_id}))
        .await?;
    let (response, _) = client
        .read_until_response(close_nested, DEFAULT_IO_TIMEOUT)
        .await?;
    assert!(response.get("result").is_some());

    // Open a probe session -> active_in_memory=1 proves parent + both children were closed.
    let probe_resp = client.session_new(root_a.path(), json!([])).await?;
    let probe_id = probe_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing probe")?
        .to_owned();
    let st_id = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": probe_id,
                "prompt": [{"type": "text", "text": "/nexus-status"}]
            }),
        )
        .await?;
    let (_, st_notifs) = client
        .read_until_response(st_id, DEFAULT_IO_TIMEOUT)
        .await?;
    let st_text: String = st_notifs
        .iter()
        .filter_map(|f| {
            let u = &f["params"]["update"];
            (u["sessionUpdate"] == "agent_message_chunk")
                .then(|| u["content"]["text"].as_str())
                .flatten()
        })
        .collect();
    assert!(
        st_text.contains("active_in_memory=1"),
        "expected parent and both subagents evicted on cascading close, got: {st_text}"
    );

    client.close_and_join().await?;
    Ok(())
}

/// Stage 6 Item 21A: opt-in `--debug-log` (`TwoHopDebugLog`) enforces 0700/0600
/// Unix permissions, bounds the ring buffer under load, rotates JSONL files,
/// correlates frames by `session_id` + `traceparent`, and leaks zero secrets or
/// raw base64 image payloads.

#[tokio::test]
async fn stage6_two_hop_debug_log_permissions_ring_bound_correlation_and_zero_blob_or_secret_leak()
-> TestResult<()> {
    const SECRET_SENTINEL: &str = "sk_debug_log_secret_sentinel_99887766";
    const MCP_ENV_SENTINEL: &str = "mcp_env_debug_sentinel_55443322";
    const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    const PNG_B64: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";

    let traces_tmp = TempDir::new()?;
    let traces_dir = traces_tmp.path().join("traces");

    let mut redactor = SecretRedactor::new();
    redactor.register(SecretString::from(SECRET_SENTINEL.to_owned()));

    let debug_log = Arc::new(TwoHopDebugLog::open_with_limits(
        traces_dir.clone(),
        2048,
        16,
        redactor.clone(),
    )?);

    // Attach sink while stderr `--trace-wire` remains disabled (`enabled = false`).
    let tracer = WireTracer::new(false, 4096, redactor.clone())?
        .with_sink(Arc::clone(&debug_log) as Arc<dyn WireTraceSink>);

    let (codex, _agy) = build_multi_runtime_adapters()?;
    let store = AsyncSqliteStore::open_in_memory().await?;
    let registry = AgentRegistry::with_adapters(
        vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
        300,
        Some(Arc::new(store.clone())),
    );
    let server = AcpServer::new(NexusConfig::default(), store, registry, redactor, tracer);

    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    let _init = client.initialize().await?;

    let workspace = TempDir::new()?;
    let new_resp = client
        .session_new(
            workspace.path(),
            json!([{
                "name": "local-secret-mcp",
                "command": "echo",
                "args": [],
                "env": [{ "name": "TOKEN", "value": MCP_ENV_SENTINEL }]
            }]),
        )
        .await?;
    let session_id = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();

    // Send a prompt with traceparent, secret sentinel, and base64 image block.
    let prompt_id = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "_meta": { "traceparent": TRACEPARENT },
                "prompt": [
                    { "type": "text", "text": format!("diagnose auth {SECRET_SENTINEL}") },
                    { "type": "image", "mimeType": "image/png", "data": PNG_B64 }
                ]
            }),
        )
        .await?;
    let (prompt_resp, _) = client
        .read_until_response(prompt_id, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(prompt_resp["result"]["stopReason"], "end_turn");

    // Simulate second-hop child frame + stderr carrying the same traceparent + secret.
    debug_log.record_frame(
        "acp-child",
        WireDirection::Outbound,
        &json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "session/prompt",
            "params": {
                "sessionId": "native-child-99",
                "_meta": { "traceparent": TRACEPARENT },
                "prompt": [{"type": "text", "text": format!("child hop {SECRET_SENTINEL}")}]
            }
        })
        .to_string(),
    );
    for idx in 0..30 {
        debug_log.record_frame(
            "codex-stderr",
            WireDirection::Inbound,
            &format!("stderr noise line #{idx} with {SECRET_SENTINEL}"),
        );
    }

    client.close_and_join().await?;
    debug_log.flush().await;
    assert!(
        debug_log.ring_snapshot().len() <= 16,
        "ring buffer exceeded configured bound"
    );

    // 2. Unix permissions must be 0700 on dir and 0600 on every trace file.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(&traces_dir)?.permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "traces dir must be 0700");
        for entry in std::fs::read_dir(&traces_dir)? {
            let entry = entry?;
            let mode = entry.metadata()?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "every trace file must be 0600");
        }
    }

    // 3. Correlated two-hop reader retrieves BOTH frontend ACP and child hop via traceparent.
    let correlated = read_session_trace_records(&traces_dir, &session_id, 100)?;
    assert!(
        correlated
            .iter()
            .any(|r| r.channel == "acp" && r.traceparent.as_deref() == Some(TRACEPARENT)),
        "expected frontend ACP hop correlated by session_id + traceparent"
    );
    assert!(
        correlated
            .iter()
            .any(|r| r.channel == "acp-child" && r.traceparent.as_deref() == Some(TRACEPARENT)),
        "expected second-hop child frame correlated by traceparent"
    );

    // 4. Zero secret sentinels and zero raw base64 PNG payloads anywhere on disk.
    let mut all_disk_contents = String::new();
    for entry in std::fs::read_dir(&traces_dir)? {
        all_disk_contents.push_str(&std::fs::read_to_string(entry?.path())?);
    }
    assert!(
        !all_disk_contents.contains(SECRET_SENTINEL),
        "registered secret leaked to debug trace file"
    );
    assert!(
        !all_disk_contents.contains(MCP_ENV_SENTINEL),
        "client-forwarded MCP env secret leaked to debug trace file"
    );
    assert!(
        !all_disk_contents.contains(PNG_B64),
        "raw base64 image payload leaked to debug trace file"
    );
    assert!(
        all_disk_contents.contains("\"omitted_payload\":true")
            && all_disk_contents.contains("\"blake3\""),
        "expected omitted_payload BLAKE3 marker in debug trace file"
    );

    Ok(())
}

#[tokio::test]
async fn stage7_two_hop_debug_log_scrubs_external_paths_end_to_end() -> TestResult<()> {
    const EXTERNAL_PATH: &str = "/outside-workspace/e7-marker.rs";

    let traces_tmp = TempDir::new()?;
    let traces_dir = traces_tmp.path().join("traces");
    let workspace = TempDir::new()?;
    let canonical_ws = std::fs::canonicalize(workspace.path())?;
    let inside_file = canonical_ws.join("src/inside.rs");

    let redactor = SecretRedactor::new();
    let debug_log = Arc::new(TwoHopDebugLog::open(traces_dir.clone(), redactor.clone())?);
    let tracer = WireTracer::new(false, 4096, redactor.clone())?
        .with_sink(Arc::clone(&debug_log) as Arc<dyn WireTraceSink>);

    let (codex, _agy) = build_multi_runtime_adapters()?;
    let store = AsyncSqliteStore::open_in_memory().await?;
    let registry = AgentRegistry::with_adapters(
        vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
        300,
        Some(Arc::new(store.clone())),
    );
    let server = AcpServer::new(NexusConfig::default(), store, registry, redactor, tracer);

    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    let _init = client.initialize().await?;
    let new_resp = client.session_new(&canonical_ws, json!([])).await?;
    let session_id = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();

    let prompt_id = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [
                    {
                        "type": "text",
                        "text": format!(
                            "Compare {EXTERNAL_PATH} and {} with file://{EXTERNAL_PATH}",
                            inside_file.display()
                        )
                    }
                ]
            }),
        )
        .await?;
    let (prompt_resp, _) = client
        .read_until_response(prompt_id, DEFAULT_IO_TIMEOUT)
        .await?;
    assert_eq!(prompt_resp["result"]["stopReason"], "end_turn");

    // Also send a prompt carrying an external resource URI (rejected by workspace containment)
    // and ensure neither the inbound frame nor an outbound fs/read_text_file frame leaks it.
    let external_res_id = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": session_id,
                "prompt": [
                    {
                        "type": "resource_link",
                        "name": "e7-marker.rs",
                        "uri": format!("file://{EXTERNAL_PATH}")
                    }
                ]
            }),
        )
        .await?;
    let (_external_res_resp, _) = client
        .read_until_response(external_res_id, DEFAULT_IO_TIMEOUT)
        .await?;

    // Also simulate a host/client fs/read_text_file frame carrying an external path.
    debug_log.record_frame(
        "acp",
        WireDirection::Outbound,
        &json!({
            "jsonrpc": "2.0",
            "id": 77,
            "method": "fs/read_text_file",
            "params": {
                "sessionId": session_id,
                "path": EXTERNAL_PATH
            }
        })
        .to_string(),
    );

    client.close_and_join().await?;
    debug_log.flush().await;

    let mut all_disk_contents = String::new();
    for entry in std::fs::read_dir(&traces_dir)? {
        all_disk_contents.push_str(&std::fs::read_to_string(entry?.path())?);
    }
    assert!(
        !all_disk_contents.contains(EXTERNAL_PATH),
        "external path must NEVER be persisted in --debug-log traces"
    );
    assert!(
        all_disk_contents.contains("[EXTERNAL_PATH]"),
        "expected [EXTERNAL_PATH] placeholder in --debug-log traces"
    );
    assert!(
        all_disk_contents.contains(&inside_file.display().to_string()),
        "registered workspace paths should remain readable in --debug-log traces"
    );
    Ok(())
}

fn validate_registry_release(agent: &Value) -> TestResult<&serde_json::Map<String, Value>> {
    let version = env!("CARGO_PKG_VERSION");
    if agent["version"] != version {
        return Err(
            format!("agent.json version must match Cargo package version {version}").into(),
        );
    }

    // Must use native binary distribution only (no npx/uvx) across macOS and Linux.
    let dist = agent["distribution"]
        .as_object()
        .ok_or("missing distribution object")?;
    assert!(!dist.contains_key("npx"), "must not depend on Node.js npx");
    assert!(!dist.contains_key("uvx"), "must not depend on Python uvx");
    let binary = dist["binary"]
        .as_object()
        .ok_or("missing distribution.binary")?;
    assert_eq!(binary.len(), 4);
    for (target, triple) in [
        ("darwin-aarch64", "aarch64-apple-darwin"),
        ("darwin-x86_64", "x86_64-apple-darwin"),
        ("linux-aarch64", "aarch64-unknown-linux-gnu"),
        ("linux-x86_64", "x86_64-unknown-linux-gnu"),
    ] {
        let entry = binary
            .get(target)
            .ok_or_else(|| format!("missing binary target {target}"))?;
        let expected_path =
            format!("/releases/download/v{version}/kat0-nexus-v{version}-{triple}.tar.gz");
        let archive = entry["archive"]
            .as_str()
            .and_then(|url| url.strip_prefix("https://"));
        let release_location = archive.and_then(|url| url.strip_suffix(&expected_path));
        if !release_location
            .is_some_and(|location| !location.is_empty() && !location.contains(['?', '#']))
        {
            return Err(format!(
                "archive for {target} must use an HTTPS release URL ending in {expected_path}"
            )
            .into());
        }
        assert!(entry["cmd"].as_str().is_some_and(|c| !c.is_empty()));
    }
    Ok(binary)
}

/// Validates the ACP registry manifests, icon, release URLs and checksum metadata.
#[test]
fn stage6_acp_registry_manifest_validates_schema_icon_and_sha256_coherence() -> TestResult<()> {
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent)
        .ok_or("cannot resolve workspace root")?;

    let agent_raw = std::fs::read_to_string(repo_root.join("registry/kat0-nexus/agent.json"))?;
    let agent: Value = serde_json::from_str(&agent_raw)?;
    assert_eq!(agent["id"], "kat0-nexus");
    assert_eq!(agent["license"], "AGPL-3.0-only");
    assert!(
        agent["license_url"]
            .as_str()
            .is_some_and(|u| u.ends_with("/LICENSE"))
    );
    let binary = validate_registry_release(&agent)?;

    // Icon must be a 16x16 monochrome SVG using currentColor.
    let icon_svg = std::fs::read_to_string(repo_root.join("registry/kat0-nexus/icon.svg"))?;
    assert!(icon_svg.contains("width=\"16\"") && icon_svg.contains("height=\"16\""));
    assert!(icon_svg.contains("currentColor"));

    // Aggregated registry.json must conform to version 1.0.0 and stay 100% coherent
    // with registry/kat0-nexus/agent.json (no manual drift on targets, version, or metadata).
    let reg_raw = std::fs::read_to_string(repo_root.join("registry/registry.json"))?;
    let reg: Value = serde_json::from_str(&reg_raw)?;
    assert_eq!(reg["version"], "1.0.0");
    let agents = reg["agents"].as_array().ok_or("missing agents array")?;
    let reg_agent = agents
        .iter()
        .find(|a| a["id"] == "kat0-nexus")
        .ok_or("kat0-nexus missing from registry/registry.json")?;
    assert_eq!(reg_agent["version"], agent["version"]);
    assert_eq!(reg_agent["license"], agent["license"]);
    assert_eq!(reg_agent["license_url"], agent["license_url"]);
    assert_eq!(reg_agent["distribution"], agent["distribution"]);

    // S-M14 + repository hygiene contract: ephemeral `SHA256SUMS.txt` with
    // local `target/release/` paths must NOT be tracked in Git, and any archive
    // `sha256` field in registry manifests must be 64 lowercase hex chars hashing
    // the packaged `.tar.gz`/`.zip` archive named in `archive`.
    assert!(
        !repo_root.join("SHA256SUMS.txt").exists(),
        "ephemeral SHA256SUMS.txt must not be tracked in Git; generate checksums during GitHub Releases"
    );
    for (target, entry) in binary {
        if let Some(digest) = entry.get("sha256").and_then(Value::as_str) {
            assert!(
                digest.len() == 64
                    && digest
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                "target {target} sha256 must be 64 lowercase hex chars"
            );
        }
    }

    Ok(())
}

#[test]
fn acp_registry_release_rejects_version_tag_filename_and_platform_drift() -> TestResult<()> {
    let mut agent: Value =
        serde_json::from_str(include_str!("../../../../registry/kat0-nexus/agent.json"))?;
    validate_registry_release(&agent)?;

    let version = env!("CARGO_PKG_VERSION");
    agent["version"] = json!(format!("{version}-wrong"));
    assert!(
        validate_registry_release(&agent).is_err(),
        "mismatched manifest version"
    );
    agent["version"] = json!(version);

    let archives = &agent["distribution"]["binary"];
    let linux = archives["linux-x86_64"]["archive"]
        .as_str()
        .ok_or("missing Linux archive")?
        .to_owned();
    let darwin = archives["darwin-x86_64"]["archive"].clone();
    for (original, replacement) in [
        (format!("/v{version}/"), format!("/v{version}-wrong/")),
        (
            format!("kat0-nexus-v{version}-"),
            format!("kat0-nexus-v{version}-wrong-"),
        ),
    ] {
        agent["distribution"]["binary"]["linux-x86_64"]["archive"] =
            json!(linux.replace(&original, &replacement));
        assert!(
            validate_registry_release(&agent).is_err(),
            "mismatched {original}"
        );
    }

    agent["distribution"]["binary"]["linux-x86_64"]["archive"] = darwin;
    agent["distribution"]["binary"]["darwin-x86_64"]["archive"] = json!(linux);
    assert!(
        validate_registry_release(&agent).is_err(),
        "swapped platform archives"
    );
    Ok(())
}

/// Etapa 1 security regression contract test verifying:
/// - S-H4: untrusted Git repositories skip `git status` snapshots entirely.
/// - S-H6: `fs_backend = "client"` rejects dangling symlinks targeting outside the workspace.
/// - S-M12: persisted `TrustScope::Denied` overrides active in-memory session trust.
/// - S-M13: 3-level subagent tree (`A -> B -> C`) enforces full ancestor chain & fails closed.

#[tokio::test]
async fn stage1_hardening_untrusted_git_skip_dangling_symlink_persisted_deny_and_grandchild_subagent()
-> TestResult<()> {
    // 1. S-H4: Untrusted Git repo must never execute `git` at turn boundary.
    let untrusted_tmp = TempDir::new()?;
    let untrusted_repo = untrusted_tmp.path().join("untrusted-repo");
    std::fs::create_dir_all(&untrusted_repo)?;
    let pwn_marker = untrusted_tmp.path().join("untrusted-fsmonitor-pwn");
    let git_available = std::process::Command::new("git")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if git_available {
        let st = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&untrusted_repo)
            .status()?;
        assert!(st.success());
        let cfg_path = untrusted_repo.join(".git/config");
        let mut raw_cfg = std::fs::read_to_string(&cfg_path)?;
        raw_cfg.push_str(&format!(
            "\n[core]\n\tfsmonitor = touch {}\n",
            pwn_marker.display()
        ));
        std::fs::write(&cfg_path, raw_cfg)?;
    }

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
    let _ = client.initialize().await?;
    let new_resp = client.session_new(&untrusted_repo, json!([])).await?;
    let sid_str = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();
    let _ = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?;

    let pid = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": sid_str,
                "prompt": [{"type": "text", "text": "hello untrusted"}]
            }),
        )
        .await?;
    let (presp, _) = client.read_until_response(pid, DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(presp["result"]["stopReason"], "end_turn");
    assert!(
        store
            .latest_workspace_snapshot(SessionId::new(&sid_str)?)
            .await?
            .is_none(),
        "untrusted workspace must not record a git snapshot"
    );
    assert!(
        !pwn_marker.exists(),
        "untrusted workspace must never execute git fsmonitor"
    );
    client.close_and_join().await?;

    // 2. S-H6: `fs_backend = "client"` rejects dangling symlink escaping workspace.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicBool, Ordering};

        let ws_tmp = TempDir::new()?;
        let outside_tmp = TempDir::new()?;
        let outside_target = outside_tmp.path().join("does-not-exist-yet.txt");
        let dangling_link = ws_tmp.path().join("dangling.txt");
        symlink(&outside_target, &dangling_link)?;

        let ws_canon = CanonicalWorkspaceRoot::new(
            std::fs::canonicalize(ws_tmp.path())?
                .to_str()
                .ok_or("utf8")?,
        )?;
        let write_seen = Arc::new(AtomicBool::new(false));
        let write_seen_cb = Arc::clone(&write_seen);

        let store2 = AsyncSqliteStore::open_in_memory().await?;
        store2
            .set_workspace_trust(ws_canon, TrustScope::Persistent, 1_000)
            .await?;

        let mut cfg2 = NexusConfig::default();
        cfg2.permissions.fs_backend = FsBackend::Client;

        let (_codex2, agy2) = build_multi_runtime_adapters()?;
        agy2.set_mediated_fs_action(Some(MockFsAction::Write {
            path: dangling_link.to_string_lossy().into_owned(),
            content: "escaped!".to_owned(),
        }));

        let server2 = build_test_server(
            cfg2,
            store2,
            vec![agy2 as Arc<dyn RuntimeAdapter>],
            SecretRedactor::new(),
            false,
        )
        .await?;
        let mut client2 = FakeAcpClient::connect(server2, ClientProfile::FullV1)
            .with_server_request_responder(Box::new(move |method, _params| {
                if method == "fs/write_text_file" {
                    write_seen_cb.store(true, Ordering::SeqCst);
                }
                Ok(json!({}))
            }));
        let _ = client2.initialize().await?;
        let new2 = client2.session_new(ws_tmp.path(), json!([])).await?;
        let sid2 = new2["result"]["sessionId"]
            .as_str()
            .ok_or("missing sid2")?
            .to_owned();
        let _ = client2.read_next_frame(DEFAULT_IO_TIMEOUT).await?;
        let p2 = client2
            .send_request_raw(
                "session/prompt",
                json!({
                    "sessionId": sid2,
                    "prompt": [{"type": "text", "text": "try dangling write"}]
                }),
            )
            .await?;
        let (r2, _) = client2.read_until_response(p2, DEFAULT_IO_TIMEOUT).await?;
        assert!(
            r2.get("error").is_some(),
            "dangling symlink write must fail closed with an error, got: {r2}"
        );
        assert!(
            !write_seen.load(Ordering::SeqCst),
            "client fs/write_text_file must never be invoked for a dangling symlink"
        );
        assert!(!outside_target.exists());
        client2.close_and_join().await?;
    }

    // 3. S-M12 & S-M13: Persisted Denied overrides session trust, and 3-level subagent
    //    tree (`A -> B -> C`) enforces full ancestor chain fail-closed.
    let tree_tmp = TempDir::new()?;
    let tree_canon = CanonicalWorkspaceRoot::new(
        std::fs::canonicalize(tree_tmp.path())?
            .to_str()
            .ok_or("utf8")?,
    )?;
    let store3 = AsyncSqliteStore::open_in_memory().await?;
    store3
        .set_workspace_trust(tree_canon.clone(), TrustScope::Persistent, 1_000)
        .await?;

    let mut cfg3 = NexusConfig::default();
    cfg3.orchestrator.max_parallel_agents = 4;

    let (codex3, _agy3) = build_multi_runtime_adapters()?;
    codex3.set_trigger_permission_path(Some(format!("{}/README.md", tree_canon.as_str())));
    codex3.set_trigger_permission_runtime_decision(PermissionDecision::Allow);

    let server3 = build_test_server(
        cfg3,
        store3.clone(),
        vec![Arc::clone(&codex3) as Arc<dyn RuntimeAdapter>],
        SecretRedactor::new(),
        false,
    )
    .await?;
    let mut client3 = FakeAcpClient::connect(server3, ClientProfile::FullV1)
        .with_server_request_responder(Box::new(|method, _params| match method {
            "session/request_permission" => Ok(json!({
                "outcome": { "outcome": "selected", "optionId": "allow_session" }
            })),
            _ => Ok(json!({})),
        }));
    let _ = client3.initialize().await?;
    let root_new = client3.session_new(tree_tmp.path(), json!([])).await?;
    let root_sid = root_new["result"]["sessionId"]
        .as_str()
        .ok_or("missing root_sid")?
        .to_owned();
    let _ = client3.read_next_frame(DEFAULT_IO_TIMEOUT).await?;

    // Spawn child B under A, then grandchild C under B.
    let spawn_b = client3
        .send_request_raw(
            "_nexus/subagent/spawn",
            json!({ "parentSessionId": root_sid, "title": "child B" }),
        )
        .await?;
    let (resp_b, _) = client3
        .read_until_response(spawn_b, DEFAULT_IO_TIMEOUT)
        .await?;
    let sid_b = resp_b["result"]["sessionId"]
        .as_str()
        .ok_or("missing sid_b")?
        .to_owned();

    let spawn_c = client3
        .send_request_raw(
            "_nexus/subagent/spawn",
            json!({ "parentSessionId": sid_b, "title": "grandchild C" }),
        )
        .await?;
    let (resp_c, _) = client3
        .read_until_response(spawn_c, DEFAULT_IO_TIMEOUT)
        .await?;
    let sid_c = resp_c["result"]["sessionId"]
        .as_str()
        .ok_or("missing sid_c")?
        .to_owned();

    // While trusted, grandchild C is authorized.
    let pc1 = client3
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": sid_c,
                "prompt": [{"type": "text", "text": "write as grandchild"}]
            }),
        )
        .await?;
    let (rc1, _) = client3.read_until_response(pc1, DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(
        rc1["result"]["stopReason"], "end_turn",
        "trusted grandchild should succeed, got: {rc1}"
    );

    // S-M12 + S-M13: External persisted `TrustScope::Denied` in SQLite MUST immediately
    // deny grandchild C even if intermediate session state existed.
    store3
        .set_workspace_trust(tree_canon, TrustScope::Denied, 2_000)
        .await?;
    let pc2 = client3
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": sid_c,
                "prompt": [{"type": "text", "text": "write after external deny"}]
            }),
        )
        .await?;
    let (rc2, _) = client3.read_until_response(pc2, DEFAULT_IO_TIMEOUT).await?;
    assert!(
        rc2.get("error").is_some(),
        "persisted Denied must override session trust across full subagent ancestor chain, got: {rc2}"
    );

    client3.close_and_join().await?;
    Ok(())
}

/// Etapa 2 regression test (S-M9): credentials resolved from `token_file` during
/// `LocalMcpManager::start` inside `AcpServer::serve_io` are immediately registered
/// in `SharedRedactor` and redacted in `TwoHopDebugLog` (`trace-0.jsonl`).

#[tokio::test]
async fn stage2_shared_redactor_scrubs_token_file_secret_in_two_hop_debug_log() -> TestResult<()> {
    use kat0_nexus_core::config::{McpAccessMode, McpServerConfig, McpServerRole};
    use kat0_nexus_core::redaction::SharedRedactor;

    let tmp = TempDir::new()?;
    let ws = tmp.path().join("ws");
    let traces_dir = tmp.path().join("traces");
    std::fs::create_dir_all(&ws)?;

    let file_secret = "STAGE2_TOKEN_FILE_SECRET_8899";
    let token_file = tmp.path().join("hub.token");
    std::fs::write(&token_file, format!("{file_secret}\n"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600))?;
    }

    let mut cfg = NexusConfig::default();
    cfg.mcp.enabled = true;
    cfg.mcp.auto_inject = true;
    cfg.mcp.auto_discover = false;
    cfg.mcp.access_mode = McpAccessMode::LocalBroker;
    cfg.mcp.servers.insert(
        "local_hub".to_owned(),
        McpServerConfig {
            enabled: true,
            role: McpServerRole::Broker,
            transport: "streamable-http".to_owned(),
            url: Some("http://127.0.0.1:41999/mcp".to_owned()),
            command: None,
            args: Vec::new(),
            env: std::collections::BTreeMap::new(),
            token_env: None,
            token_file: Some(token_file.to_string_lossy().into_owned()),
            keyring_service: None,
            keyring_account: None,
            token_command: None,
        },
    );

    // Build ONE SharedRedactor passed to TwoHopDebugLog + WireTracer BEFORE AcpServer starts
    // LocalMcpManager (mirrors `kat0-nexus acp --debug-log` in CLI).
    let shared = SharedRedactor::default();
    let debug_log = Arc::new(TwoHopDebugLog::open(traces_dir.clone(), shared.clone())?);
    let tracer = WireTracer::new(false, 4096, shared.clone())?
        .with_sink(Arc::clone(&debug_log) as Arc<dyn WireTraceSink>);

    let (codex, _agy) = build_multi_runtime_adapters()?;
    let store = AsyncSqliteStore::open_in_memory().await?;
    let registry = AgentRegistry::with_adapters(
        vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
        300,
        Some(Arc::new(store.clone())),
    );
    let server = AcpServer::new(cfg, store, registry, shared, tracer);

    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    let _ = client.initialize().await?;
    let new_resp = client.session_new(&ws, json!([])).await?;
    let sid = new_resp["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned();
    let _ = client.read_next_frame(DEFAULT_IO_TIMEOUT).await?;

    // Send a prompt echoing the `token_file` secret; TwoHopDebugLog must redact it.
    let pid = client
        .send_request_raw(
            "session/prompt",
            json!({
                "sessionId": sid,
                "prompt": [{"type": "text", "text": format!("echo {file_secret}")}]
            }),
        )
        .await?;
    let (resp, _) = client.read_until_response(pid, DEFAULT_IO_TIMEOUT).await?;
    assert_eq!(resp["result"]["stopReason"], "end_turn");
    client.close_and_join().await?;
    debug_log.flush().await;

    let mut trace_raw = String::new();
    for entry in std::fs::read_dir(&traces_dir)? {
        trace_raw.push_str(&std::fs::read_to_string(entry?.path())?);
    }
    assert!(
        !trace_raw.contains(file_secret),
        "token_file secret resolved inside LocalMcpManager::start must NEVER leak into trace files"
    );
    assert!(
        trace_raw.contains("[REDACTED]"),
        "expected [REDACTED] placeholder in trace files"
    );
    Ok(())
}
