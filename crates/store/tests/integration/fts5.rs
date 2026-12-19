// SPDX-License-Identifier: AGPL-3.0-only

//! FTS5 search, payload blob isolation, tasks/snapshots, and session fork tests.

use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
use kat0_nexus_core::runtime::{NativeSessionHandle, PlanStep, PlanStepPriority};
use kat0_nexus_core::session::{
    Checkpoint, Criticality, EventId, EventKind, PayloadBlob, RuntimeId, RuntimeSessionStatus,
    SessionId, SessionTitle, TaskStatus, TurnId, WorkspaceSnapshot,
};
use kat0_nexus_core::traits::NewSessionEvent;
use kat0_nexus_store::AsyncSqliteStore;

#[tokio::test]
async fn tasks_workspace_snapshots_blobs_and_sanitized_fts5_roundtrip()
-> Result<(), Box<dyn std::error::Error>> {
    let store = AsyncSqliteStore::open_in_memory().await?;
    let session_id = SessionId::new("sess-stage2")?;
    let codex = RuntimeId::new("codex")?;
    let root = CanonicalWorkspaceRoot::new("/workspace/kat0-nexus")?;
    store
        .ensure_session(session_id.clone(), Some(root.clone()), 1000)
        .await?;
    assert_eq!(
        store.get_session_workspace(session_id.clone()).await?,
        Some(root)
    );

    store
        .replace_plan(
            session_id.clone(),
            EventId(0),
            vec![PlanStep {
                content: "Implement workspace drift detector".to_owned(),
                priority: PlanStepPriority::Medium,
                status: TaskStatus::InProgress,
            }],
            1100,
        )
        .await?;
    let tasks = store.list_tasks(session_id.clone()).await?;
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0].status, TaskStatus::InProgress);

    let snap = WorkspaceSnapshot::new(
        session_id.clone(),
        TurnId::new("turn-1")?,
        Some("e98b9e9".to_owned()),
        " M crates/acp/src/server.rs".to_owned(),
        " 1 file changed, 10 insertions(+)".to_owned(),
        1200,
    );
    let saved_snap = store.record_workspace_snapshot(snap).await?;
    assert!(saved_snap.snapshot_id.is_some());
    let latest = store.latest_workspace_snapshot(session_id.clone()).await?;
    assert_eq!(
        latest.map(|s| s.content_hash),
        Some(saved_snap.content_hash)
    );

    let blob = PayloadBlob::from_bytes(b"very large tool output payload".to_vec(), 1300);
    let blob_hash = blob.blob_hash.clone();
    store
        .append_event_with_blobs(
            NewSessionEvent {
                session_id: session_id.clone(),
                turn_id: TurnId::new("turn-1")?,
                runtime_id: codex.clone(),
                model_id: None,
                kind: EventKind::UserPrompt,
                criticality: Criticality::Critical,
                content: "Fix kat0-nexus::session/load (fts5)* query".to_owned(),
                created_at_ms: 1400,
            },
            vec![blob.clone()],
        )
        .await?;
    assert_eq!(store.get_payload_blob(blob_hash).await?, Some(blob));

    // Special FTS5 operators in raw queries must never fail.
    let hits = store
        .search_events(
            session_id.clone(),
            "kat0-nexus::session/load (fts5)* \"unclosed",
            5,
            None,
        )
        .await?;
    assert_eq!(hits.len(), 1);

    store
        .set_checkpoint(Checkpoint {
            session_id: session_id.clone(),
            runtime_id: codex.clone(),
            last_confirmed_event_id: EventId(1),
            updated_at_ms: 1500,
        })
        .await?;
    assert_eq!(store.list_checkpoints(session_id.clone()).await?.len(), 1);

    store
        .upsert_runtime_session(
            session_id.clone(),
            NativeSessionHandle {
                runtime_id: codex,
                native_session_id: "thread-1".to_owned(),
            },
            RuntimeSessionStatus::Active,
            1600,
        )
        .await?;
    assert_eq!(store.list_runtime_sessions(session_id).await?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn fts5_v4_porter_unicode61_stopwords_technical_anchors_and_blob_isolation()
-> Result<(), Box<dyn std::error::Error>> {
    let store = AsyncSqliteStore::open_in_memory().await?;
    let s1 = SessionId::new("sess-fts-v4-a")?;
    let s2 = SessionId::new("sess-fts-v4-b")?;
    let codex = RuntimeId::new("codex")?;
    store.ensure_session(s1.clone(), None, 1000).await?;
    store.ensure_session(s2.clone(), None, 1000).await?;

    let ev1 = store
        .append_event(NewSessionEvent {
            session_id: s1.clone(),
            turn_id: TurnId::new("t1")?,
            runtime_id: codex.clone(),
            model_id: None,
            kind: EventKind::ToolResult,
            criticality: Criticality::Critical,
            content: "La compilación falló con error[E0382] en crates/acp/src/server.rs".to_owned(),
            created_at_ms: 1001,
        })
        .await?;

    let ev2 = store
        .append_event(NewSessionEvent {
            session_id: s1.clone(),
            turn_id: TurnId::new("t2")?,
            runtime_id: codex.clone(),
            model_id: None,
            kind: EventKind::AssistantMessage,
            criticality: Criticality::Compressible,
            content: "Successfully compiled the worker thread pool".to_owned(),
            created_at_ms: 1002,
        })
        .await?;

    let _ev3 = store
        .append_event(NewSessionEvent {
            session_id: s1.clone(),
            turn_id: TurnId::new("t3")?,
            runtime_id: codex.clone(),
            model_id: None,
            kind: EventKind::Handoff,
            criticality: Criticality::Critical,
            content: "Internal handoff mentioning E0382 compilacion".to_owned(),
            created_at_ms: 1003,
        })
        .await?;

    let blob = PayloadBlob::from_bytes(b"secret-safe-log".to_vec(), 1004);
    let blob_hash = blob.blob_hash.clone();
    let _ev4 = store
        .append_event_with_blobs(
            NewSessionEvent {
                session_id: s1.clone(),
                turn_id: TurnId::new("t4")?,
                runtime_id: codex,
                model_id: None,
                kind: EventKind::ToolResult,
                criticality: Criticality::Compressible,
                content: format!("spilled log [payload_ref:{}]", blob_hash.as_str()),
                created_at_ms: 1005,
            },
            vec![blob],
        )
        .await?;

    let hits = store
        .search_events(
            s1.clone(),
            "por favor puedes revisar este problema con la y de los datos sobre la compilacion del codigo E0382",
            5,
            Some(ev2.event_id),
        )
        .await?;
    assert!(!hits.is_empty());
    assert_eq!(hits[0].event_id, ev1.event_id);
    assert!(hits.iter().all(|h| h.kind != EventKind::Handoff));

    let stem_hits = store
        .search_events(s1.clone(), "compiling", 5, None)
        .await?;
    assert_eq!(stem_hits.len(), 1);
    assert_eq!(stem_hits[0].event_id, ev2.event_id);

    assert!(store.session_references_blob(s1, blob_hash.clone()).await?);
    assert!(!store.session_references_blob(s2, blob_hash).await?);
    Ok(())
}

#[tokio::test]
async fn fork_session_copies_events_tasks_and_blob_refs_without_cloning_runtime_sessions_or_checkpoints()
-> Result<(), Box<dyn std::error::Error>> {
    let store = AsyncSqliteStore::open_in_memory().await?;
    let parent = SessionId::new("parent-sess")?;
    let child = SessionId::new("child-fork")?;
    let root = CanonicalWorkspaceRoot::new("/workspace/fork-demo")?;
    let codex = RuntimeId::new("codex")?;

    store
        .ensure_session(parent.clone(), Some(root), 1_000)
        .await?;
    let title = SessionTitle::new("Original thread")?;
    store
        .update_session_title(parent.clone(), title, 1_001)
        .await?;

    let blob = PayloadBlob::from_bytes(b"large diff payload".to_vec(), 1_002);
    let blob_hash = blob.blob_hash.clone();

    let ev1 = store
        .append_event_with_blobs(
            NewSessionEvent {
                session_id: parent.clone(),
                turn_id: TurnId::new("t-1")?,
                runtime_id: codex.clone(),
                model_id: Some("gpt-5.3".to_owned()),
                kind: EventKind::UserPrompt,
                criticality: Criticality::Critical,
                content: format!("First prompt payload_ref:{}", blob_hash.as_str()),
                created_at_ms: 1_003,
            },
            vec![blob],
        )
        .await?;
    let ev2 = store
        .append_event(NewSessionEvent {
            session_id: parent.clone(),
            turn_id: TurnId::new("t-2")?,
            runtime_id: codex.clone(),
            model_id: Some("gpt-5.3".to_owned()),
            kind: EventKind::AssistantMessage,
            criticality: Criticality::Compressible,
            content: "Second reply after cutoff".to_owned(),
            created_at_ms: 1_004,
        })
        .await?;
    store
        .replace_plan(
            parent.clone(),
            EventId(1),
            vec![PlanStep {
                content: "Verify fork".to_owned(),
                priority: PlanStepPriority::Medium,
                status: TaskStatus::InProgress,
            }],
            1_005,
        )
        .await?;
    store
        .upsert_runtime_session(
            parent.clone(),
            NativeSessionHandle {
                runtime_id: codex.clone(),
                native_session_id: "native-parent-1".to_owned(),
            },
            RuntimeSessionStatus::Active,
            1_006,
        )
        .await?;
    store
        .set_checkpoint(Checkpoint {
            session_id: parent.clone(),
            runtime_id: codex.clone(),
            last_confirmed_event_id: ev2.event_id,
            updated_at_ms: 1_007,
        })
        .await?;

    let copied = store
        .fork_session(
            parent.clone(),
            child.clone(),
            Some(ev1.event_id),
            None,
            2_000,
        )
        .await?;
    assert_eq!(copied, 1);

    let child_events = store.list_events_after(child.clone(), None).await?;
    assert_eq!(child_events.len(), 1);
    assert!(child_events[0].content.contains("First prompt"));
    assert!(
        store
            .session_references_blob(child.clone(), blob_hash)
            .await?
    );
    assert_eq!(
        store
            .search_events(child.clone(), "First prompt", 5, None)
            .await?
            .len(),
        1
    );
    assert_eq!(store.list_tasks(child.clone()).await?.len(), 1);
    assert!(store.list_runtime_sessions(child.clone()).await?.is_empty());
    assert!(store.list_checkpoints(child.clone()).await?.is_empty());

    store
        .append_event(NewSessionEvent {
            session_id: child.clone(),
            turn_id: TurnId::new("t-child")?,
            runtime_id: codex,
            model_id: None,
            kind: EventKind::UserPrompt,
            criticality: Criticality::Critical,
            content: "Child-only divergence".to_owned(),
            created_at_ms: 2_001,
        })
        .await?;
    assert_eq!(store.list_events_after(parent, None).await?.len(), 2);
    assert_eq!(store.list_events_after(child, None).await?.len(), 2);
    Ok(())
}
