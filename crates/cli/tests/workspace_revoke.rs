// SPDX-License-Identifier: AGPL-3.0-only

//! E3 (inverted from E0(c)). Run the actual CLI against a live ACP connection on the same WAL.

// Reuse the ACP test client source instead of copying it or publishing a
// test-support crate; Cargo cannot share integration-test modules across crates.
#[path = "../../acp/tests/support/fake_acp_client.rs"]
pub mod fake_acp_client;

use fake_acp_client::{
    ClientProfile, ConfigurableMockRuntime, DEFAULT_IO_TIMEOUT, FakeAcpClient, MockFsAction,
    MockModelSpec, ServerRequestResponder, TestResult,
};
use kat0_nexus_acp::AcpServer;
use kat0_nexus_core::config::NexusConfig;
use kat0_nexus_core::mcp::McpToolGrant;
use kat0_nexus_core::permissions::{
    AdmissionRequest, AdmissionResult, AdmissionTarget, ApprovalScope, CanonicalWorkspaceRoot,
    PermissionAuditRecord, PermissionDecision, TrustScope,
};
use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_runtimes::AgentRegistry;
use kat0_nexus_store::AsyncSqliteStore;
use serde_json::{Value, json};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

/// Builds a `kat0-nexus` invocation against `db`, isolated in its own process group.
fn cli_command(db: &Path, config: &Path, args: &[&str]) -> std::process::Command {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_kat0-nexus"));
    command
        .arg("--db")
        .arg(db)
        .arg("--config")
        .arg(config)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    command
}

/// Returns stdout of a successful CLI run, or stderr as the error otherwise.
fn cli_stdout(args: &[&str], output: Output) -> Result<String, String> {
    if !output.status.success() {
        return Err(format!(
            "CLI {args:?} failed: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    String::from_utf8(output.stdout).map_err(|err| err.to_string())
}

async fn run_cli_capture(db: &Path, config: &Path, args: &[&str]) -> TestResult<String> {
    let mut command = tokio::process::Command::from(cli_command(db, config, args));
    command.kill_on_drop(true);
    let output = tokio::time::timeout(DEFAULT_IO_TIMEOUT, command.output()).await??;
    Ok(cli_stdout(args, output)?)
}

/// Starts an ACP server with one mock `codex` runtime over `store` and returns
/// the runtime handle with an initialized client.
async fn start_client(
    store: AsyncSqliteStore,
    responder: ServerRequestResponder,
) -> TestResult<(Arc<ConfigurableMockRuntime>, FakeAcpClient)> {
    let runtime = Arc::new(ConfigurableMockRuntime::new(
        "codex",
        "mock",
        vec![MockModelSpec {
            model_id: "test",
            display_name: "Test",
            reasoning: vec![],
            context_window_tokens: None,
        }],
        vec![],
        None,
        "mock",
    )?);
    let registry =
        AgentRegistry::with_adapters(vec![runtime.clone()], 300, Some(Arc::new(store.clone())));
    let mut config = NexusConfig::default();
    config.mcp.enabled = false;
    let server = AcpServer::new(
        config,
        store,
        registry,
        SecretRedactor::default(),
        WireTracer::new(false, 4096, SecretRedactor::default())?,
    );
    let mut client = FakeAcpClient::connect(server, ClientProfile::MinimalV1)
        .with_server_request_responder(responder);
    client.initialize().await?;
    Ok((runtime, client))
}

/// Answers every `session/request_permission` with `option_id` and rejects any
/// other server request.
fn answer_permissions_with(option_id: &'static str) -> ServerRequestResponder {
    Box::new(move |method, _params| {
        if method != "session/request_permission" {
            return Err((-32601, format!("unexpected server request {method}")));
        }
        Ok(json!({"outcome":{"outcome":"selected","optionId":option_id}}))
    })
}

async fn open_session(client: &mut FakeAcpClient, cwd: &Path) -> TestResult<String> {
    let new = client.session_new(cwd, json!([])).await?;
    Ok(new["result"]["sessionId"]
        .as_str()
        .ok_or("missing session")?
        .to_owned())
}

async fn prompt_turn(client: &mut FakeAcpClient, sid: &str, text: &str) -> TestResult<Value> {
    let id = client
        .send_request_raw(
            "session/prompt",
            json!({"sessionId":sid,"prompt":[{"type":"text","text":text}]}),
        )
        .await?;
    let (reply, _) = client.read_until_response(id, DEFAULT_IO_TIMEOUT).await?;
    Ok(reply)
}

fn temp_workspace(temp: &tempfile::TempDir) -> TestResult<(PathBuf, CanonicalWorkspaceRoot)> {
    let workspace = temp.path().join("workspace");
    std::fs::create_dir(&workspace)?;
    let root = CanonicalWorkspaceRoot::new(workspace.canonicalize()?.to_string_lossy())?;
    Ok((workspace, root))
}

#[tokio::test]
async fn cli_revoke_invalidates_both_persistent_and_session_trust() -> TestResult<()> {
    for persistent in [true, false] {
        let temp = tempfile::tempdir()?;
        let (workspace, root) = temp_workspace(&temp)?;
        let db = temp.path().join("store.db");
        let store = AsyncSqliteStore::open(&db).await?;
        if persistent {
            store
                .set_workspace_trust(root.clone(), TrustScope::Persistent, 1)
                .await?;
        }
        let (runtime, mut client) = start_client(
            store.clone(),
            Box::new(|method, params| {
                let offers_session = params["options"]
                    .as_array()
                    .is_some_and(|opts| opts.iter().any(|o| o["optionId"] == "trust_session"));
                if method != "session/request_permission" || !offers_session {
                    return Err((-32601, format!("unexpected server request {method}")));
                }
                Ok(json!({"outcome":{"outcome":"selected","optionId":"trust_session"}}))
            }),
        )
        .await?;
        let sid = open_session(&mut client, &workspace).await?;
        for phase in ["before", "after"] {
            if phase == "after" {
                let ws_arg = workspace.to_string_lossy();
                let stdout = run_cli_capture(
                    &db,
                    &temp.path().join("config.toml"),
                    &["workspace", "revoke", ws_arg.as_ref()],
                )
                .await?;
                let expected_message = if persistent {
                    "Revoked workspace trust:"
                } else {
                    "Workspace revocation recorded (no previous trust):"
                };
                assert!(stdout.contains(expected_message), "{stdout}");
                assert!(store.get_workspace_trust(root.clone()).await?.is_none());
            }
            runtime.set_mediated_fs_action(Some(MockFsAction::Write {
                path: phase.into(),
                content: phase.into(),
            }));
            let reply = prompt_turn(&mut client, &sid, phase).await?;
            assert_eq!(reply["result"]["stopReason"], "end_turn", "{reply}");
            assert_eq!(std::fs::read_to_string(workspace.join(phase))?, phase);
            // E3 propagates the CLI revocation across processes for both
            // persistent and session-only trust, so "after" prompts again.
            let expected = match (phase, persistent) {
                ("before", true) => 0,
                ("before", false) | ("after", true) => 1,
                ("after", false) => 2,
                _ => return Err(format!("unexpected phase {phase}").into()),
            };
            assert_eq!(
                client.traffic().server_requests.len(),
                expected,
                "{phase}, persistent={persistent}"
            );
        }
        client.close_and_join().await?;
    }
    Ok(())
}

// Criterion 21: the CLI revokes the root while the window's trust dialog is
// still open. The pending-ticket watcher must cancel the dialog within its
// refresh interval, before the human answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_revoke_cancels_open_window_pending_dialog_within_refresh_bound() -> TestResult<()> {
    let temp = tempfile::tempdir()?;
    let (workspace, root) = temp_workspace(&temp)?;
    let db = temp.path().join("store.db");
    let config = temp.path().join("config.toml");
    let store = AsyncSqliteStore::open(&db).await?;
    let cli_output = Arc::new(StdMutex::new(Vec::<Result<String, String>>::new()));

    let responder: ServerRequestResponder = {
        let (db, config, cli_output) = (db.clone(), config.clone(), Arc::clone(&cli_output));
        let ws_arg = workspace.to_string_lossy().into_owned();
        Box::new(move |method, _params| {
            if method != "session/request_permission" {
                return Err((-32601, format!("unexpected server request {method}")));
            }
            // The dialog is pending in the server while this blocks: revoke from
            // another process, then answer only after several refresh intervals.
            let args = ["workspace", "revoke", ws_arg.as_str()];
            let result = cli_command(&db, &config, &args)
                .output()
                .map_err(|err| err.to_string())
                .and_then(|output| cli_stdout(&args, output));
            cli_output
                .lock()
                .map_err(|err| (-32603, err.to_string()))?
                .push(result);
            std::thread::sleep(Duration::from_secs(1));
            Ok(json!({"outcome":{"outcome":"selected","optionId":"trust_session"}}))
        })
    };
    let (runtime, mut client) = start_client(store.clone(), responder).await?;
    let sid = open_session(&mut client, &workspace).await?;

    runtime.set_mediated_fs_action(Some(MockFsAction::Write {
        path: "pending".into(),
        content: "pending".into(),
    }));
    let reply = prompt_turn(&mut client, &sid, "pending").await?;
    let cli_runs = std::mem::take(
        &mut *cli_output
            .lock()
            .map_err(|err| format!("CLI output lock poisoned: {err}"))?,
    );
    assert_eq!(cli_runs.len(), 1, "{cli_runs:?}");
    for run in cli_runs {
        let stdout = run?;
        assert!(
            stdout.contains("Workspace revocation recorded (no previous trust):"),
            "{stdout}"
        );
    }

    assert!(
        !workspace.join("pending").exists(),
        "the late answer must not authorize the write: {reply}"
    );
    assert_eq!(store.get_workspace_trust(root.clone()).await?, None);
    let audits = store.list_permission_audit(Some(root), 32).await?;
    // Only the watcher's remote-revocation path records this action; a late
    // answer rejected at admission would audit `stale_rejected` instead.
    assert!(
        audits
            .iter()
            .any(|row| row.action == "revoked_remote:pending=1" && row.scope == "revoked"),
        "expected the pending dialog to be revoked remotely: {audits:?}"
    );
    assert!(
        !audits
            .iter()
            .any(|row| row.action.starts_with("workspace_trust:")),
        "no trust decision may be committed after the remote revocation: {audits:?}"
    );

    client.close_and_join().await?;
    Ok(())
}

// Criterion 21 counterpart for MCP: `mcp revoke` advances the revocation
// sequence without a root row, so an open window must drop its session MCP
// approvals and ask again.
#[tokio::test]
async fn cli_mcp_revoke_evicts_open_window_session_mcp_approval() -> TestResult<()> {
    let temp = tempfile::tempdir()?;
    let (workspace, root) = temp_workspace(&temp)?;
    let db = temp.path().join("store.db");
    let store = AsyncSqliteStore::open(&db).await?;
    store
        .set_workspace_trust(root.clone(), TrustScope::Persistent, now_epoch_ms())
        .await?;
    let (runtime, mut client) =
        start_client(store.clone(), answer_permissions_with("allow_session")).await?;
    let sid = open_session(&mut client, &workspace).await?;

    // 1. Ask once and keep the choice for the session; 2. reuse it silently.
    for (turn, expected_requests) in [("first", 1), ("reused", 1)] {
        runtime.set_mediated_mcp_call(Some(("srv".into(), "deploy".into())));
        let reply = prompt_turn(&mut client, &sid, turn).await?;
        assert_eq!(reply["result"]["stopReason"], "end_turn", "{reply}");
        assert_eq!(
            client.traffic().server_requests.len(),
            expected_requests,
            "{turn}"
        );
    }

    let ws_arg = workspace.to_string_lossy();
    let stdout = run_cli_capture(
        &db,
        &temp.path().join("config.toml"),
        &["mcp", "revoke", "--workspace", ws_arg.as_ref(), "--all"],
    )
    .await?;
    assert!(stdout.contains("Revoked 0 MCP tool grant(s)"), "{stdout}");

    // 3. The session approval was evicted across processes: ask again.
    runtime.set_mediated_mcp_call(Some(("srv".into(), "deploy".into())));
    let reply = prompt_turn(&mut client, &sid, "after").await?;
    assert_eq!(reply["result"]["stopReason"], "end_turn", "{reply}");
    assert_eq!(client.traffic().server_requests.len(), 2);

    client.close_and_join().await?;
    Ok(())
}

// The ticket reads `opened_seq` before another process revokes the root; the
// later persistent admission must revalidate and reject it.
#[tokio::test]
async fn persistent_admission_opened_before_cli_revoke_is_rejected_as_stale() -> TestResult<()> {
    let temp = tempfile::tempdir()?;
    let (workspace, root) = temp_workspace(&temp)?;
    let db = temp.path().join("store.db");
    let store = AsyncSqliteStore::open(&db).await?;

    let opened_seq = store.revocation_sequence().await?;
    let ws_arg = workspace.to_string_lossy();
    let stdout = run_cli_capture(
        &db,
        &temp.path().join("config.toml"),
        &["workspace", "revoke", ws_arg.as_ref()],
    )
    .await?;
    assert!(
        stdout.contains("Workspace revocation recorded (no previous trust):"),
        "{stdout}"
    );
    assert!(store.revocation_sequence().await? > opened_seq);

    let result = store
        .admit_permission(AdmissionRequest {
            opened_seq,
            scope: ApprovalScope::Persistent,
            target: AdmissionTarget::Workspace {
                operation_path: None,
            },
            audit: PermissionAuditRecord {
                audit_id: None,
                workspace_root: root.clone(),
                action: "workspace_trust:codex".into(),
                scope: TrustScope::Persistent.as_str().into(),
                recorded_at_ms: now_epoch_ms(),
            },
        })
        .await?;
    assert_eq!(result, AdmissionResult::StaleRejected);
    assert_eq!(store.get_workspace_trust(root.clone()).await?, None);
    let audits = store.list_permission_audit(Some(root), 16).await?;
    assert!(
        audits
            .iter()
            .any(|row| row.action == "stale_rejected:workspace_trust:codex"),
        "expected stale_rejected audit entry: {audits:?}"
    );
    store.shutdown(DEFAULT_IO_TIMEOUT).await?;
    Ok(())
}

// A Deny written through a second WAL connection after the ticket opened must
// reject the first connection's persistent MCP admission.
#[tokio::test]
async fn deny_from_second_connection_rejects_admission_opened_before_it() -> TestResult<()> {
    let temp = tempfile::tempdir()?;
    let (_workspace, root) = temp_workspace(&temp)?;
    let db = temp.path().join("store.db");
    let conn_a = AsyncSqliteStore::open(&db).await?;
    let conn_b = AsyncSqliteStore::open(&db).await?;

    let opened_seq = conn_a.revocation_sequence().await?;
    conn_b
        .set_mcp_tool_grant(McpToolGrant {
            workspace_root: root.clone(),
            tool_name: "srv/deploy".into(),
            decision: PermissionDecision::Deny,
            updated_at_ms: now_epoch_ms(),
        })
        .await?;

    let result = conn_a
        .admit_permission(AdmissionRequest {
            opened_seq,
            scope: ApprovalScope::Persistent,
            target: AdmissionTarget::Mcp {
                qualified_tool: "srv/deploy".into(),
                legacy_tool: Some("deploy".into()),
            },
            audit: PermissionAuditRecord {
                audit_id: None,
                workspace_root: root.clone(),
                action: "permission_evaluated:codex:mcp:srv/deploy:ticket=t1".into(),
                scope: PermissionDecision::Allow.as_str().into(),
                recorded_at_ms: now_epoch_ms(),
            },
        })
        .await?;
    assert_eq!(result, AdmissionResult::StaleRejected);
    let stored = conn_b
        .get_mcp_tool_grant(root, "srv/deploy".into())
        .await?
        .map(|grant| grant.decision);
    assert_eq!(stored, Some(PermissionDecision::Deny));

    conn_a.shutdown(DEFAULT_IO_TIMEOUT).await?;
    conn_b.shutdown(DEFAULT_IO_TIMEOUT).await?;
    Ok(())
}

#[tokio::test]
async fn cli_mcp_revoke_advances_sequence_audits_and_removes_grants() -> TestResult<()> {
    let temp = tempfile::tempdir()?;
    let (workspace, root) = temp_workspace(&temp)?;
    let db = temp.path().join("store.db");
    let store = AsyncSqliteStore::open(&db).await?;

    for tool in ["srv/read", "srv/write"] {
        store
            .set_mcp_tool_grant(McpToolGrant {
                workspace_root: root.clone(),
                tool_name: tool.into(),
                decision: PermissionDecision::Allow,
                updated_at_ms: now_epoch_ms(),
            })
            .await?;
    }
    let ws_arg = workspace.to_string_lossy();
    let cfg = temp.path().join("config.toml");
    let revoke_tool = |tool: &'static str| {
        [
            "mcp",
            "revoke",
            "--workspace",
            ws_arg.as_ref(),
            "--tool",
            tool,
        ]
    };

    // 1. Revoke a single stored tool.
    let seq_before = store.revocation_sequence().await?;
    let out_one = run_cli_capture(&db, &cfg, &revoke_tool("srv/read")).await?;
    assert!(
        out_one.contains("Revoked MCP tool grant 'srv/read'"),
        "{out_one}"
    );
    let seq_after_one = store.revocation_sequence().await?;
    assert!(seq_after_one > seq_before);
    assert!(
        store
            .get_mcp_tool_grant(root.clone(), "srv/read".into())
            .await?
            .is_none()
    );
    assert!(
        store
            .get_mcp_tool_grant(root.clone(), "srv/write".into())
            .await?
            .is_some()
    );

    // 2. Revoking a missing grant is still a monotonic, audited revocation.
    let out_missing = run_cli_capture(&db, &cfg, &revoke_tool("srv/read")).await?;
    assert!(
        out_missing.contains("No MCP tool grant 'srv/read' found"),
        "{out_missing}"
    );
    let seq_after_missing = store.revocation_sequence().await?;
    assert!(seq_after_missing > seq_after_one);

    // 3. Revoke the remaining grants with `--all`.
    let out_all = run_cli_capture(
        &db,
        &cfg,
        &["mcp", "revoke", "--workspace", ws_arg.as_ref(), "--all"],
    )
    .await?;
    assert!(out_all.contains("Revoked 1 MCP tool grant(s)"), "{out_all}");
    assert!(store.revocation_sequence().await? > seq_after_missing);
    assert!(store.list_mcp_tool_grants(root.clone()).await?.is_empty());

    let audits = store.list_permission_audit(Some(root), 16).await?;
    let revocations = |action: &str| {
        audits
            .iter()
            .filter(|row| row.action == action && row.scope == "revoked")
            .count()
    };
    assert_eq!(revocations("mcp_revoke:srv/read"), 2, "{audits:?}");
    assert_eq!(revocations("mcp_revoke_all"), 1, "{audits:?}");

    store.shutdown(DEFAULT_IO_TIMEOUT).await?;
    Ok(())
}

#[tokio::test]
async fn cli_revoke_on_ancestor_root_invalidates_open_descendant_session() -> TestResult<()> {
    let temp = tempfile::tempdir()?;
    let parent = temp.path().join("org");
    let child = parent.join("repo");
    std::fs::create_dir_all(&child)?;
    let db = temp.path().join("store.db");
    let store = AsyncSqliteStore::open(&db).await?;
    let (runtime, mut client) =
        start_client(store, answer_permissions_with("trust_session")).await?;
    let sid = open_session(&mut client, &child).await?;

    // First write establishes session trust on the descendant workspace.
    runtime.set_mediated_fs_action(Some(MockFsAction::Write {
        path: "before".into(),
        content: "before".into(),
    }));
    let reply1 = prompt_turn(&mut client, &sid, "before").await?;
    assert_eq!(reply1["result"]["stopReason"], "end_turn", "{reply1}");
    assert_eq!(client.traffic().server_requests.len(), 1);

    // Revoke the ANCESTOR root from the CLI (no prior trust row on parent).
    let parent_arg = parent.to_string_lossy();
    let stdout = run_cli_capture(
        &db,
        &temp.path().join("config.toml"),
        &["workspace", "revoke", parent_arg.as_ref()],
    )
    .await?;
    assert!(
        stdout.contains("Workspace revocation recorded (no previous trust):"),
        "{stdout}"
    );

    // The ancestor revocation propagated across processes and evicted the
    // descendant's session trust, so the next write prompts again.
    runtime.set_mediated_fs_action(Some(MockFsAction::Write {
        path: "after".into(),
        content: "after".into(),
    }));
    let reply2 = prompt_turn(&mut client, &sid, "after").await?;
    assert_eq!(reply2["result"]["stopReason"], "end_turn", "{reply2}");
    assert_eq!(client.traffic().server_requests.len(), 2);

    client.close_and_join().await?;
    Ok(())
}
