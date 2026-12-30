// SPDX-License-Identifier: AGPL-3.0-only

//! E3 (inverted from E0(c)). Run the actual CLI against a live ACP connection on the same WAL.

// Reuse the ACP test client source instead of copying it or publishing a
// test-support crate; Cargo cannot share integration-test modules across crates.
#[path = "../../acp/tests/support/fake_acp_client.rs"]
pub mod fake_acp_client;

use fake_acp_client::{
    ClientProfile, ConfigurableMockRuntime, DEFAULT_IO_TIMEOUT, FakeAcpClient, MockFsAction,
    MockModelSpec, TestResult,
};
use kat0_nexus_acp::AcpServer;
use kat0_nexus_core::config::NexusConfig;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, TrustScope};
use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
use kat0_nexus_runtimes::AgentRegistry;
use kat0_nexus_store::AsyncSqliteStore;
use serde_json::json;
use std::process::Stdio;
use std::sync::Arc;

#[tokio::test]
async fn cli_revoke_invalidates_both_persistent_and_session_trust() -> TestResult<()> {
    for persistent in [true, false] {
        let temp = tempfile::tempdir()?;
        let workspace = temp.path().join("workspace");
        std::fs::create_dir(&workspace)?;
        let root = CanonicalWorkspaceRoot::new(workspace.canonicalize()?.to_string_lossy())?;
        let db = temp.path().join("store.db");
        let store = AsyncSqliteStore::open(&db).await?;
        if persistent {
            store
                .set_workspace_trust(root.clone(), TrustScope::Persistent, 1)
                .await?;
        }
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
            store.clone(),
            registry,
            SecretRedactor::default(),
            WireTracer::new(false, 4096, SecretRedactor::default())?,
        );
        let mut client = FakeAcpClient::connect(server, ClientProfile::MinimalV1)
            .with_server_request_responder(Box::new(|method, params| {
                assert_eq!(method, "session/request_permission");
                assert!(
                    params["options"]
                        .as_array()
                        .is_some_and(|opts| opts.iter().any(|o| o["optionId"] == "trust_session"))
                );
                Ok(json!({"outcome":{"outcome":"selected","optionId":"trust_session"}}))
            }));
        client.initialize().await?;
        let new = client.session_new(&workspace, json!([])).await?;
        let sid = new["result"]["sessionId"]
            .as_str()
            .ok_or("missing session")?;
        for phase in ["before", "after"] {
            if phase == "after" {
                let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_kat0-nexus"));
                command
                    .arg("--db")
                    .arg(&db)
                    .arg("--config")
                    .arg(temp.path().join("config.toml"))
                    .args(["workspace", "revoke"])
                    .arg(&workspace)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .kill_on_drop(true)
                    .process_group(0);
                assert!(
                    tokio::time::timeout(DEFAULT_IO_TIMEOUT, command.status())
                        .await??
                        .success()
                );
                assert!(store.get_workspace_trust(root.clone()).await?.is_none());
            }
            runtime.set_mediated_fs_action(Some(MockFsAction::Write {
                path: phase.into(),
                content: phase.into(),
            }));
            let id = client
                .send_request_raw(
                    "session/prompt",
                    json!({"sessionId":sid,"prompt":[{"type":"text","text":phase}]}),
                )
                .await?;
            let (reply, _) = client.read_until_response(id, DEFAULT_IO_TIMEOUT).await?;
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
