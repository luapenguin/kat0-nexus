// SPDX-License-Identifier: AGPL-3.0-only

//! Payload ownership, long histories, and durable turn identity contract tests.

use std::collections::HashSet;
use std::sync::Arc;

use kat0_nexus_core::config::NexusConfig;
use kat0_nexus_core::redaction::SecretRedactor;
use kat0_nexus_core::runtime::RuntimeAdapter;
use kat0_nexus_core::session::{
    Criticality, EventKind, PayloadBlob, RuntimeId, SessionId, TaskStatus, TurnId, TurnState,
};
use kat0_nexus_core::traits::NewSessionEvent;
use kat0_nexus_store::AsyncSqliteStore;
use serde_json::json;
use tempfile::TempDir;

use super::streaming::{new_session, prompt};
use crate::support::fake_acp_client::{ClientProfile, FakeAcpClient, TestResult};
use crate::support::mock_runtime::{MockRuntimeAdapter, build_test_server};

async fn connect(
    config: NexusConfig,
    store: &AsyncSqliteStore,
) -> TestResult<(FakeAcpClient, Arc<MockRuntimeAdapter>)> {
    let codex = Arc::new(MockRuntimeAdapter::new(
        "codex",
        "OpenAI",
        "gpt-5.3-codex",
        "GPT-5.3 Codex",
        vec![],
        "CODEX",
    )?);
    let server = build_test_server(
        config,
        store.clone(),
        vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
        SecretRedactor::new(),
        false,
    )
    .await?;
    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    client.initialize().await?;
    Ok((client, codex))
}

/// Event written by another runtime, so that it is always part of the next handoff.
fn foreign_event(
    session_id: &SessionId,
    criticality: Criticality,
    content: String,
) -> TestResult<NewSessionEvent> {
    Ok(NewSessionEvent {
        session_id: session_id.clone(),
        turn_id: TurnId::new("foreign")?,
        runtime_id: RuntimeId::new("antigravity")?,
        model_id: None,
        kind: EventKind::ToolResult,
        criticality,
        content,
        created_at_ms: 1_000,
    })
}

#[tokio::test]
async fn stage4_handoff_never_expands_a_payload_cited_from_another_session() -> TestResult<()> {
    let store = AsyncSqliteStore::open_in_memory().await?;
    let (mut client, codex) = connect(NexusConfig::default(), &store).await?;
    let workspace = TempDir::new()?;
    let owner = SessionId::new(&new_session(&mut client, &workspace).await?)?;
    let intruder_id = new_session(&mut client, &workspace).await?;
    let intruder = SessionId::new(&intruder_id)?;

    let private = PayloadBlob::from_bytes(b"PRIVATE_PAYLOAD_OF_A".to_vec(), 1_000);
    let own = PayloadBlob::from_bytes(b"OWN_PAYLOAD_OF_B".to_vec(), 1_000);
    let forged = format!("look at [payload_ref:{}]", private.blob_hash.as_str());
    let cited = format!("output [payload_ref:{}]", own.blob_hash.as_str());
    store
        .append_event_with_blobs(
            foreign_event(&owner, Criticality::Compressible, forged.clone())?,
            vec![private],
        )
        .await?;
    store
        .append_event(foreign_event(&intruder, Criticality::Compressible, forged)?)
        .await?;
    store
        .append_event_with_blobs(
            foreign_event(&intruder, Criticality::Compressible, cited)?,
            vec![own],
        )
        .await?;

    prompt(&mut client, &intruder_id, "continue").await?;
    client.close_and_join().await?;
    let handoff = codex
        .recorded()
        .first()
        .and_then(|turn| turn.handoff_context.clone())
        .ok_or("missing handoff")?;
    assert!(handoff.contains("OWN_PAYLOAD_OF_B"), "{handoff}");
    assert!(!handoff.contains("PRIVATE_PAYLOAD_OF_A"), "{handoff}");
    Ok(())
}

#[tokio::test]
async fn stage4_handoff_carries_every_delta_beyond_ten_thousand_events() -> TestResult<()> {
    const DELTAS: usize = 10_050;
    let store = AsyncSqliteStore::open_in_memory().await?;
    let mut config = NexusConfig::default();
    config.context.max_handoff_tokens = 2_000_000;
    let (mut client, codex) = connect(config, &store).await?;
    let workspace = TempDir::new()?;
    let session = new_session(&mut client, &workspace).await?;
    prompt(&mut client, &session, "confirmed turn").await?;

    let session_id = SessionId::new(&session)?;
    for index in 0..DELTAS {
        let marker = format!("<delta-{index}>");
        store
            .append_event(foreign_event(&session_id, Criticality::Critical, marker)?)
            .await?;
    }
    prompt(&mut client, &session, "keep going").await?;
    client.close_and_join().await?;

    let turns = codex.recorded();
    let handoff = turns
        .get(1)
        .and_then(|turn| turn.handoff_context.as_deref())
        .ok_or("missing incremental handoff")?;
    assert!(!handoff.contains("confirmed turn"));
    let markers: Vec<usize> = handoff
        .split("delta-")
        .skip(1)
        .filter_map(|rest| {
            let digits = rest.find(|c: char| !c.is_ascii_digit())?;
            rest[..digits].parse().ok()
        })
        .collect();
    assert_eq!(markers.len(), DELTAS);
    assert!(markers.into_iter().eq(0..DELTAS), "deltas out of order");
    Ok(())
}

#[tokio::test]
async fn stage4_turn_identity_survives_a_restart() -> TestResult<()> {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("restart.db");
    let workspace = TempDir::new()?;
    let mut session: Option<String> = None;

    for text in ["first unfinished", "second unfinished"] {
        let store = AsyncSqliteStore::open(&db_path).await?;
        let (mut client, codex) = connect(NexusConfig::default(), &store).await?;
        codex.set_forced_turn_state(Some(TurnState::Uncertain));
        let id = match session.take() {
            Some(id) => {
                client
                    .session_load(&id, workspace.path(), json!([]))
                    .await?;
                id
            }
            None => new_session(&mut client, &workspace).await?,
        };
        prompt(&mut client, &id, text).await?;
        client.close_and_join().await?;
        session = Some(id);
    }

    let store = AsyncSqliteStore::open(&db_path).await?;
    let sid = SessionId::new(&session.ok_or("missing session")?)?;
    let events = store.list_events_after(sid.clone(), None).await?;
    let turn_ids: HashSet<&str> = events
        .iter()
        .filter(|event| event.kind == EventKind::UserPrompt)
        .map(|event| event.turn_id.as_str())
        .collect();
    assert_eq!(turn_ids.len(), 2);

    let tasks = store.list_tasks(sid).await?;
    let titles: Vec<&str> = tasks.iter().map(|task| task.title.as_str()).collect();
    assert_eq!(titles, ["first unfinished", "second unfinished"]);
    assert!(tasks.iter().all(|task| {
        task.status == TaskStatus::Blocked
            && task
                .task_id
                .strip_prefix("open-")
                .is_some_and(|turn| turn_ids.contains(turn))
    }));
    Ok(())
}
