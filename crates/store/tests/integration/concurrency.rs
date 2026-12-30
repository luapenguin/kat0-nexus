// SPDX-License-Identifier: AGPL-3.0-only

//! WAL persistence, Unix permission hardening, and multi-instance concurrency tests.

use std::sync::Arc;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, TrustScope};
use kat0_nexus_core::session::{
    Checkpoint, ContentHash, Criticality, EventId, EventKind, RuntimeId, SessionId, TurnId,
};
use kat0_nexus_core::traits::NewSessionEvent;
use kat0_nexus_store::AsyncSqliteStore;
use rusqlite::{Connection, params};
use tempfile::TempDir;
use tokio::sync::Barrier;
use tokio::task::JoinSet;

use super::migrations::{
    EXPECTED_LATEST_SCHEMA_VERSION, LEGACY_MIGRATION_V1_DDL, LEGACY_SCHEMA_MIGRATIONS_DDL,
};

#[tokio::test]
async fn concurrent_policy_writes_advance_one_shared_revocation_sequence()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let path = dir.path().join("revocations.db");
    let first = AsyncSqliteStore::open(&path).await?;
    let second = AsyncSqliteStore::open(&path).await?;
    let root = CanonicalWorkspaceRoot::new("/workspace")?;
    let deny = async {
        for time in 0..16 {
            first
                .set_workspace_trust(root.clone(), TrustScope::Denied, time)
                .await?;
        }
        Ok::<_, CoreError>(())
    };
    let revoke = async {
        for time in 16..32 {
            second.revoke_workspace_trust(root.clone(), time).await?;
        }
        Ok::<_, CoreError>(())
    };
    tokio::try_join!(deny, revoke)?;

    let conn = Connection::open(&path)?;
    let (seq, workspace_seq, audit_count): (i64, i64, i64) = conn.query_row(
        "SELECT seq, (SELECT last_revocation_seq FROM workspace_revocations WHERE workspace_root = ?1),
                (SELECT count(*) FROM permission_audit WHERE workspace_root = ?1)
         FROM revocation_counter WHERE id = 1",
        [root.as_str()],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    assert_eq!((seq, workspace_seq, audit_count), (32, 32, 32));
    Ok(())
}

#[tokio::test]
async fn wal_fts5_checkpoints_and_isolated_trust_survive_reopen()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("kat0-nexus").join("kat0-nexus.db");

    let session_id = SessionId::new("shared-session-001")?;
    let codex = RuntimeId::new("codex")?;
    let root = CanonicalWorkspaceRoot::new("/workspace/kat0-nexus")?;

    {
        let store = AsyncSqliteStore::open(&db_path).await?;
        let health = store.health_check().await?;
        assert_eq!(health.journal_mode.to_lowercase(), "wal");
        assert!(health.fts5_ready);
        assert_eq!(health.schema_version, EXPECTED_LATEST_SCHEMA_VERSION);
        assert!(health.permissions_restricted);

        store
            .ensure_session(session_id.clone(), Some(root.clone()), 1000)
            .await?;
        let ev1 = store
            .append_event(NewSessionEvent {
                session_id: session_id.clone(),
                turn_id: TurnId::new("turn-1")?,
                runtime_id: codex.clone(),
                model_id: None,
                kind: EventKind::UserPrompt,
                criticality: Criticality::Critical,
                content: "Configure SQLite WAL and FTS5 for handoff search".to_owned(),
                created_at_ms: 1001,
            })
            .await?;
        store
            .set_checkpoint(Checkpoint {
                session_id: session_id.clone(),
                runtime_id: codex.clone(),
                last_confirmed_event_id: ev1.event_id,
                updated_at_ms: 1002,
            })
            .await?;
        store
            .set_workspace_trust(root.clone(), TrustScope::Persistent, 1003)
            .await?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let parent = db_path.parent().ok_or("missing parent dir")?;
        let dir_mode = std::fs::metadata(parent)?.permissions().mode() & 0o777;
        let file_mode = std::fs::metadata(&db_path)?.permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }

    let reopened = AsyncSqliteStore::open(&db_path).await?;
    let matches = reopened
        .search_events(session_id.clone(), "FTS5", 10, None)
        .await?;
    assert_eq!(matches.len(), 1);
    assert!(matches[0].content.contains("WAL"));

    let cp = reopened.get_checkpoint(session_id, codex).await?;
    assert_eq!(cp.map(|c| c.last_confirmed_event_id), Some(EventId(1)));

    let trust = reopened.get_workspace_trust(root.clone()).await?;
    assert_eq!(trust.map(|t| t.scope), Some(TrustScope::Persistent));
    assert!(reopened.revoke_workspace_trust(root.clone(), 2000).await?);
    assert!(reopened.get_workspace_trust(root).await?.is_none());
    Ok(())
}

#[tokio::test]
async fn async_store_supports_concurrent_multi_instance_wal_access()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("multi-instance.db");

    let inst_a = AsyncSqliteStore::open(&db_path).await?;
    let inst_b = AsyncSqliteStore::open(&db_path).await?;

    let session_a = SessionId::new("zed-window-a")?;
    let session_b = SessionId::new("zed-window-b")?;
    let codex = RuntimeId::new("codex")?;
    let agy = RuntimeId::new("antigravity")?;
    let root = CanonicalWorkspaceRoot::new("/workspace/shared")?;

    let (res_a, res_b) = tokio::join!(
        async {
            inst_a
                .ensure_session(session_a.clone(), Some(root.clone()), 1000)
                .await?;
            for idx in 0..10_u32 {
                let ev = inst_a
                    .append_event(NewSessionEvent {
                        session_id: session_a.clone(),
                        turn_id: TurnId::new(format!("turn-a-{idx}"))?,
                        runtime_id: codex.clone(),
                        model_id: None,
                        kind: EventKind::UserPrompt,
                        criticality: Criticality::Critical,
                        content: format!("Window A prompt {idx} wal_marker"),
                        created_at_ms: 1000 + i64::from(idx),
                    })
                    .await?;
                inst_a
                    .set_checkpoint(Checkpoint {
                        session_id: session_a.clone(),
                        runtime_id: codex.clone(),
                        last_confirmed_event_id: ev.event_id,
                        updated_at_ms: 2000 + i64::from(idx),
                    })
                    .await?;
            }
            inst_a
                .set_workspace_trust(root.clone(), TrustScope::Persistent, 3000)
                .await?;
            Ok::<(), kat0_nexus_core::error::CoreError>(())
        },
        async {
            inst_b
                .ensure_session(session_b.clone(), Some(root.clone()), 1000)
                .await?;
            for idx in 0..10_u32 {
                let ev = inst_b
                    .append_event(NewSessionEvent {
                        session_id: session_b.clone(),
                        turn_id: TurnId::new(format!("turn-b-{idx}"))?,
                        runtime_id: agy.clone(),
                        model_id: None,
                        kind: EventKind::AssistantMessage,
                        criticality: Criticality::Compressible,
                        content: format!("Window B reply {idx} wal_marker"),
                        created_at_ms: 1000 + i64::from(idx),
                    })
                    .await?;
                inst_b
                    .set_checkpoint(Checkpoint {
                        session_id: session_b.clone(),
                        runtime_id: agy.clone(),
                        last_confirmed_event_id: ev.event_id,
                        updated_at_ms: 2000 + i64::from(idx),
                    })
                    .await?;
            }
            Ok::<(), kat0_nexus_core::error::CoreError>(())
        }
    );

    res_a?;
    res_b?;

    let events_a = inst_a.list_events_after(session_a.clone(), None).await?;
    let events_b = inst_b.list_events_after(session_b.clone(), None).await?;
    assert_eq!(events_a.len(), 10);
    assert_eq!(events_b.len(), 10);

    let hits = inst_b
        .search_events(session_a.clone(), "wal_marker", 20, None)
        .await?;
    assert_eq!(hits.len(), 10);

    let cp_a = inst_b.get_checkpoint(session_a, codex).await?;
    assert!(cp_a.is_some());

    let trusts = inst_b.list_workspace_trusts().await?;
    assert_eq!(trusts.len(), 1);
    assert!(inst_a.get_workspace_trust(root.clone()).await?.is_some());
    assert!(inst_b.revoke_workspace_trust(root, 4000).await?);

    let in_mem = AsyncSqliteStore::open_in_memory().await?;
    let health = in_mem.health_check().await?;
    assert!(health.fts5_ready);
    assert_eq!(health.schema_version, EXPECTED_LATEST_SCHEMA_VERSION);
    Ok(())
}

#[tokio::test]
async fn concurrent_open_migrates_legacy_db_atomically_and_preserves_non_app_parent_mode()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let custom_parent = dir.path().join("custom-workspace");
    std::fs::create_dir(&custom_parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&custom_parent, std::fs::Permissions::from_mode(0o755))?;
    }
    let db_path = custom_parent.join("concurrent-legacy.db");

    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(LEGACY_SCHEMA_MIGRATIONS_DDL)?;
        conn.execute_batch(LEGACY_MIGRATION_V1_DDL)?;
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (?1, ?2)",
            params![1_i64, 100_i64],
        )?;
        conn.execute(
            "INSERT INTO sessions (session_id, workspace_root, created_at_ms) VALUES (?1, ?2, ?3)",
            params!["sess-race", "/workspace/race", 1000_i64],
        )?;
        let legacy_hash = ContentHash::from_bytes(b"legacy concurrent race event");
        conn.execute(
            "INSERT INTO session_events
                (session_id, turn_id, runtime_id, kind, criticality, content_hash, content, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                "sess-race",
                "t-1",
                "codex",
                "user_prompt",
                "critical",
                legacy_hash.as_str(),
                "legacy concurrent race event",
                1001_i64,
            ],
        )?;
    }

    const TASKS: usize = 8;
    let barrier = Arc::new(Barrier::new(TASKS));
    let mut handles = Vec::with_capacity(TASKS);
    for _ in 0..TASKS {
        let b = Arc::clone(&barrier);
        let path = db_path.clone();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let store = AsyncSqliteStore::open(&path)
                .await
                .map_err(|e| e.to_string())?;
            let health = store.health_check().await.map_err(|e| e.to_string())?;
            Ok::<u32, String>(health.schema_version)
        }));
    }

    for handle in handles {
        let version = handle.await??;
        assert_eq!(version, EXPECTED_LATEST_SCHEMA_VERSION);
    }

    {
        let conn = Connection::open(&db_path)?;
        let min_applied_v2_plus: i64 = conn.query_row(
            "SELECT MIN(applied_at_ms) FROM schema_migrations WHERE version >= 2",
            [],
            |r| r.get(0),
        )?;
        assert!(
            min_applied_v2_plus > 0,
            "expected real epoch ms timestamps in schema_migrations, got {min_applied_v2_plus}"
        );

        let has_audit_idx: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_permission_audit_workspace'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(has_audit_idx, 1);
    }

    let store = AsyncSqliteStore::open(&db_path).await?;
    let sid = SessionId::new("sess-race")?;
    let hits = store.search_events(sid, "concurrent race", 5, None).await?;
    assert_eq!(hits.len(), 1);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&custom_parent)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);

        let app_dir = dir.path().join("kat0-nexus");
        let app_db = app_dir.join("sessions.db");
        let _ = AsyncSqliteStore::open(&app_db).await?;
        let app_mode = std::fs::metadata(&app_dir)?.permissions().mode() & 0o777;
        assert_eq!(app_mode, 0o700);
    }

    Ok(())
}

#[tokio::test]
async fn concurrent_open_creates_a_new_database_at_the_latest_schema()
-> Result<(), Box<dyn std::error::Error>> {
    const TASKS: usize = 8;
    let dir = TempDir::new()?;
    let db_path = dir.path().join("fresh.db");
    let barrier = Arc::new(Barrier::new(TASKS));
    let mut tasks = JoinSet::new();
    for _ in 0..TASKS {
        let barrier = Arc::clone(&barrier);
        let path = db_path.clone();
        tasks.spawn(async move {
            barrier.wait().await;
            AsyncSqliteStore::open(&path).await?.health_check().await
        });
    }
    while let Some(health) = tasks.join_next().await {
        let health = health??;
        assert_eq!(health.journal_mode, "wal");
        assert_eq!(health.schema_version, EXPECTED_LATEST_SCHEMA_VERSION);
    }
    let applied: u32 = Connection::open(&db_path)?.query_row(
        "SELECT COUNT(*) FROM schema_migrations",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(applied, EXPECTED_LATEST_SCHEMA_VERSION);
    Ok(())
}
