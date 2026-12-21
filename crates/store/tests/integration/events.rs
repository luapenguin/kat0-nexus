// SPDX-License-Identifier: AGPL-3.0-only

//! Keyset pagination, monotonic checkpoints, and payload ownership tests.

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::session::{
    Checkpoint, Criticality, EventId, EventKind, MAX_EVENT_PAGE_SIZE, PayloadBlob, RuntimeId,
    SessionId, TurnId,
};
use kat0_nexus_core::traits::NewSessionEvent;
use kat0_nexus_store::AsyncSqliteStore;
use rusqlite::{Connection, params};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn event(session_id: &SessionId, content: String) -> Result<NewSessionEvent, CoreError> {
    Ok(NewSessionEvent {
        session_id: session_id.clone(),
        turn_id: TurnId::new("t-1")?,
        runtime_id: RuntimeId::new("codex")?,
        model_id: None,
        kind: EventKind::ToolResult,
        criticality: Criticality::Compressible,
        content,
        created_at_ms: 1_000,
    })
}

#[tokio::test]
async fn history_longer_than_ten_thousand_events_is_read_without_gaps_or_duplicates() -> TestResult
{
    for total in [9_999_u32, 10_000, 10_001, 20_050] {
        let dir = TempDir::new()?;
        let db_path = dir.path().join("events.db");
        let store = AsyncSqliteStore::open(&db_path).await?;
        let target = SessionId::new("target")?;
        let other = SessionId::new("other")?;
        store.ensure_session(target.clone(), None, 1).await?;
        store.ensure_session(other.clone(), None, 1).await?;

        // Every event of the target is followed by one of another session.
        let mut conn = Connection::open(&db_path)?;
        let tx = conn.transaction()?;
        {
            let mut insert = tx.prepare(
                "INSERT INTO session_events
                    (session_id, turn_id, runtime_id, kind, criticality, content_hash, content, created_at_ms)
                 VALUES (?1, 't', 'codex', 'tool_result', 'compressible', ?2, ?3, 1)",
            )?;
            let hash = "0".repeat(64);
            for index in 1..=total {
                insert.execute(params!["target", hash, index.to_string()])?;
                insert.execute(params!["other", hash, "noise"])?;
            }
        }
        tx.commit()?;

        assert_eq!(store.count_events(target.clone()).await?, u64::from(total));

        // Event ids of the target are odd: event `n` has id `2n - 1`.
        for confirmed in [0_u32, 1, 4_321] {
            let after = (confirmed > 0).then(|| EventId(u64::from(confirmed) * 2 - 1));
            let mut pages = store.event_pages(target.clone(), after).await?;
            let mut contents = Vec::new();
            while let Some(page) = pages.next_page().await? {
                assert!(page.len() <= MAX_EVENT_PAGE_SIZE);
                contents.extend(page.into_iter().map(|event| event.content));
            }
            let expected: Vec<String> = (confirmed + 1..=total).map(|n| n.to_string()).collect();
            assert!(contents == expected, "{total} events after {confirmed}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn event_pager_ignores_events_appended_after_it_was_created() -> TestResult {
    let store = AsyncSqliteStore::open_in_memory().await?;
    let sid = SessionId::new("bounded")?;
    store.ensure_session(sid.clone(), None, 1).await?;
    store
        .append_event(event(&sid, "before".to_owned())?)
        .await?;
    let mut pages = store.event_pages(sid.clone(), None).await?;
    store.append_event(event(&sid, "after".to_owned())?).await?;

    let page = pages.next_page().await?.ok_or("missing page")?;
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].content, "before");
    assert!(pages.next_page().await?.is_none());
    Ok(())
}

#[tokio::test]
async fn checkpoints_only_move_backwards_through_an_explicit_reset() -> TestResult {
    let store = AsyncSqliteStore::open_in_memory().await?;
    let sid = SessionId::new("checkpoints")?;
    let codex = RuntimeId::new("codex")?;
    store.ensure_session(sid.clone(), None, 1).await?;
    for (requested, expected) in [(5, 5), (2, 5), (7, 7)] {
        store
            .set_checkpoint(Checkpoint {
                session_id: sid.clone(),
                runtime_id: codex.clone(),
                last_confirmed_event_id: EventId(requested),
                updated_at_ms: 10,
            })
            .await?;
        let stored = store.get_checkpoint(sid.clone(), codex.clone()).await?;
        assert_eq!(
            stored.map(|checkpoint| checkpoint.last_confirmed_event_id),
            Some(EventId(expected))
        );
    }
    store.reset_checkpoint(sid.clone(), codex.clone()).await?;
    assert!(store.get_checkpoint(sid, codex).await?.is_none());
    Ok(())
}

#[tokio::test]
async fn payload_access_requires_ownership_and_survives_only_the_forked_range() -> TestResult {
    let store = AsyncSqliteStore::open_in_memory().await?;
    let owner = SessionId::new("owner")?;
    let intruder = SessionId::new("intruder")?;
    store.ensure_session(owner.clone(), None, 1).await?;
    store.ensure_session(intruder.clone(), None, 1).await?;

    let early = PayloadBlob::from_bytes(b"early".to_vec(), 1);
    let late = PayloadBlob::from_bytes(b"late".to_vec(), 1);
    let (early_hash, late_hash) = (early.blob_hash.clone(), late.blob_hash.clone());
    let citation = format!("[payload_ref:{}]", early_hash.as_str());
    let first = store
        .append_event_with_blobs(event(&owner, citation.clone())?, vec![early])
        .await?;
    store
        .append_event_with_blobs(event(&owner, "late".to_owned())?, vec![late])
        .await?;
    store.append_event(event(&intruder, citation)?).await?;

    assert!(
        store
            .session_references_blob(owner.clone(), early_hash.clone())
            .await?
    );
    assert!(
        !store
            .session_references_blob(intruder, early_hash.clone())
            .await?
    );

    let fork = SessionId::new("fork")?;
    store
        .fork_session(owner, fork.clone(), Some(first.event_id), None, 2)
        .await?;
    assert!(
        store
            .session_references_blob(fork.clone(), early_hash)
            .await?
    );
    assert!(!store.session_references_blob(fork, late_hash).await?);
    Ok(())
}

#[tokio::test]
async fn append_tool_exchange_commits_atomically_and_rolls_back_on_error() -> TestResult {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("exchange.db");
    let store = AsyncSqliteStore::open(&db_path).await?;
    let sid = SessionId::new("exchange")?;
    store.ensure_session(sid.clone(), None, 1).await?;

    let mut call = event(&sid, "mcp_call server=srv tool=op args={}".to_owned())?;
    call.kind = EventKind::ToolCall;
    let blob = PayloadBlob::from_bytes(b"redacted-output".to_vec(), 2);
    let blob_hash = blob.blob_hash.clone();
    let result = event(
        &sid,
        format!("preview...\n[payload_ref:{}]", blob_hash.as_str()),
    )?;
    store
        .append_tool_exchange(call.clone(), result.clone(), Some(blob))
        .await?;

    let committed = store.list_events_after(sid.clone(), None).await?;
    assert_eq!(committed.len(), 2);
    assert_eq!(committed[0].kind, EventKind::ToolCall);
    assert_eq!(committed[1].kind, EventKind::ToolResult);
    assert!(
        store
            .session_references_blob(sid.clone(), blob_hash.clone())
            .await?
    );
    assert!(store.get_payload_blob(blob_hash).await?.is_some());

    Connection::open(&db_path)?.execute_batch(
        "CREATE TRIGGER fail_result_insert BEFORE INSERT ON session_events
         WHEN NEW.kind = 'tool_result' BEGIN SELECT RAISE(ABORT, 'inject failure'); END;",
    )?;
    let rolled_back_blob = PayloadBlob::from_bytes(b"rolled-back-output".to_vec(), 3);
    let rolled_back_hash = rolled_back_blob.blob_hash.clone();
    let err = store
        .append_tool_exchange(call, result, Some(rolled_back_blob))
        .await;
    assert!(err.is_err());

    let after = store.list_events_after(sid.clone(), None).await?;
    assert_eq!(after.len(), 2);
    assert!(
        !store
            .session_references_blob(sid, rolled_back_hash.clone())
            .await?
    );
    assert!(store.get_payload_blob(rolled_back_hash).await?.is_none());
    Ok(())
}
