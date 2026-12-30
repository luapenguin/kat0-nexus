// SPDX-License-Identifier: AGPL-3.0-only

//! Schema migration integration tests for historical upgrades and future-version rejection.

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, TrustScope};
use kat0_nexus_core::session::{
    ContentHash, Criticality, EventKind, MAX_LIST_PAGE_SIZE, RuntimeId, SessionId, SessionTitle,
    TokenMetricRecord, TokenSavingsBreakdown, TurnId,
};
use kat0_nexus_core::traits::NewSessionEvent;
use kat0_nexus_store::AsyncSqliteStore;
use rusqlite::{Connection, params};
use tempfile::TempDir;

/// Expected latest SQLite schema version supported by this release.
pub(crate) const EXPECTED_LATEST_SCHEMA_VERSION: u32 = 14;

/// Frozen historical `schema_migrations` ledger DDL for legacy migration tests.
pub(crate) const LEGACY_SCHEMA_MIGRATIONS_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at_ms INTEGER NOT NULL
);
"#;

/// Frozen historical v1 DDL used to verify lossless upgrades across versions.
pub(crate) const LEGACY_MIGRATION_V1_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    workspace_root TEXT,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS session_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    turn_id TEXT NOT NULL,
    runtime_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    criticality TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id)
);

CREATE INDEX IF NOT EXISTS idx_session_events_session_id
    ON session_events(session_id, event_id);

CREATE VIRTUAL TABLE IF NOT EXISTS session_events_fts USING fts5(
    content,
    session_id UNINDEXED,
    event_id UNINDEXED
);

CREATE TRIGGER IF NOT EXISTS trg_session_events_ai
AFTER INSERT ON session_events BEGIN
    INSERT INTO session_events_fts(content, session_id, event_id)
    VALUES (new.content, new.session_id, new.event_id);
END;

CREATE TABLE IF NOT EXISTS checkpoints (
    session_id TEXT NOT NULL,
    runtime_id TEXT NOT NULL,
    last_confirmed_event_id INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (session_id, runtime_id),
    FOREIGN KEY (session_id) REFERENCES sessions(session_id)
);

CREATE TABLE IF NOT EXISTS workspace_policies (
    workspace_root TEXT PRIMARY KEY,
    scope TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS permission_audit (
    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_root TEXT NOT NULL,
    action TEXT NOT NULL,
    scope TEXT NOT NULL,
    recorded_at_ms INTEGER NOT NULL
);
"#;

#[tokio::test]
async fn migrates_v1_database_to_v2_preserving_existing_data()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("legacy-v1.db");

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
            params!["legacy-session", "/workspace/legacy", 1000_i64],
        )?;
        conn.execute(
            "INSERT INTO workspace_policies (workspace_root, scope, updated_at_ms) VALUES (?1, ?2, ?3)",
            params!["/workspace/legacy", "persistent", 1001_i64],
        )?;
    }

    let upgraded = AsyncSqliteStore::open(&db_path).await?;
    let health = upgraded.health_check().await?;
    assert_eq!(health.schema_version, EXPECTED_LATEST_SCHEMA_VERSION);

    let sessions = upgraded.list_sessions().await?;
    assert_eq!(sessions, vec![SessionId::new("legacy-session")?]);

    let trust = upgraded
        .get_workspace_trust(CanonicalWorkspaceRoot::new("/workspace/legacy")?)
        .await?;
    assert_eq!(trust.map(|t| t.scope), Some(TrustScope::Persistent));

    let check_conn = Connection::open(&db_path)?;
    for table in [
        "runtime_sessions",
        "task_state",
        "workspace_snapshots",
        "payload_blobs",
        "mcp_tool_grants",
        "token_metrics",
        "model_cache",
    ] {
        let exists: i64 = check_conn.query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            params![table],
            |row| row.get(0),
        )?;
        assert_eq!(exists, 1, "expected v2 table '{table}' to exist");
    }
    Ok(())
}

#[tokio::test]
async fn rejects_unsupported_future_schema_version() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("future.db");
    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at_ms INTEGER NOT NULL);",
        )?;
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (?1, 0)",
            params![EXPECTED_LATEST_SCHEMA_VERSION + 1],
        )?;
    }
    let expected = format!(
        "database schema v{} is newer than supported v{EXPECTED_LATEST_SCHEMA_VERSION}",
        EXPECTED_LATEST_SCHEMA_VERSION + 1
    );
    assert!(
        matches!(AsyncSqliteStore::open(&db_path).await, Err(CoreError::Storage(message)) if message == expected)
    );
    let conn = Connection::open(&db_path)?;
    let version: u32 = conn.query_row("SELECT version FROM schema_migrations", [], |row| {
        row.get(0)
    })?;
    assert_eq!(version, EXPECTED_LATEST_SCHEMA_VERSION + 1);
    Ok(())
}

#[tokio::test]
async fn migrates_v1_to_v5_and_roundtrips_model_id_across_events_fts5_and_metrics()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("legacy-v1-to-v5.db");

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
            params!["sess-v5", "/workspace/v5", 1000_i64],
        )?;
        let legacy_hash = ContentHash::from_bytes(b"legacy v1 event");
        conn.execute(
            "INSERT INTO session_events
                (session_id, turn_id, runtime_id, kind, criticality, content_hash, content, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                "sess-v5",
                "t-legacy",
                "codex",
                "user_prompt",
                "critical",
                legacy_hash.as_str(),
                "legacy v1 event",
                1001_i64,
            ],
        )?;
    }

    let upgraded = AsyncSqliteStore::open(&db_path).await?;
    let health = upgraded.health_check().await?;
    assert_eq!(health.schema_version, EXPECTED_LATEST_SCHEMA_VERSION);

    let sid = SessionId::new("sess-v5")?;
    let agy = RuntimeId::new("antigravity")?;

    let ev_new = upgraded
        .append_event(NewSessionEvent {
            session_id: sid.clone(),
            turn_id: TurnId::new("t-2")?,
            runtime_id: agy.clone(),
            model_id: Some("gemini-4-neon".to_owned()),
            kind: EventKind::AssistantMessage,
            criticality: Criticality::Compressible,
            content: "Diagnóstico con modelo gemini-4-neon sobre E0599".to_owned(),
            created_at_ms: 1002,
        })
        .await?;
    assert_eq!(ev_new.model_id.as_deref(), Some("gemini-4-neon"));

    let all_events = upgraded.list_events_after(sid.clone(), None).await?;
    assert_eq!(all_events.len(), 2);
    assert_eq!(all_events[0].model_id, None);
    assert_eq!(all_events[1].model_id.as_deref(), Some("gemini-4-neon"));

    let hits = upgraded
        .search_events(sid.clone(), "diagnostico E0599", 5, None)
        .await?;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].model_id.as_deref(), Some("gemini-4-neon"));

    upgraded
        .record_token_metric(TokenMetricRecord {
            metric_id: None,
            session_id: sid.clone(),
            runtime_id: agy,
            model_id: Some("claude-opus-5-5".to_owned()),
            turn_id: TurnId::new("t-2")?,
            estimated_original_bytes: 100,
            estimated_final_bytes: 50,
            estimated_original_tokens: 25,
            estimated_final_tokens: 12,
            savings: TokenSavingsBreakdown::default(),
            real_input_tokens: Some(40),
            real_output_tokens: Some(15),
            cache_tokens: None,
            compression_ms: 1,
            peak_rss_kb: None,
            used_fallback: false,
            compressor_backend: "noop".to_owned(),
            recorded_at_ms: 1003,
        })
        .await?;
    let metrics = upgraded.list_token_metrics(sid).await?;
    assert_eq!(metrics.len(), 1);
    assert_eq!(metrics[0].model_id.as_deref(), Some("claude-opus-5-5"));
    Ok(())
}

#[tokio::test]
async fn migrates_v5_to_v6_backfills_updated_at_and_paginates_by_workspace()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("legacy-v5.db");

    {
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(LEGACY_SCHEMA_MIGRATIONS_DDL)?;
        conn.execute_batch(LEGACY_MIGRATION_V1_DDL)?;
        conn.execute_batch(
            r#"
            ALTER TABLE session_events ADD COLUMN model_id TEXT;
            CREATE TABLE IF NOT EXISTS runtime_sessions (
                session_id TEXT NOT NULL,
                runtime_id TEXT NOT NULL,
                native_session_id TEXT NOT NULL,
                status TEXT NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                PRIMARY KEY (session_id, runtime_id)
            );
            CREATE TABLE IF NOT EXISTS task_state (
                task_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                title TEXT NOT NULL,
                status TEXT NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                PRIMARY KEY (session_id, task_id)
            );
            CREATE TABLE IF NOT EXISTS workspace_snapshots (
                snapshot_id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                turn_id TEXT NOT NULL,
                git_head TEXT,
                git_status_summary TEXT NOT NULL,
                diff_stat TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                recorded_at_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS payload_blobs (
                blob_hash TEXT PRIMARY KEY,
                content_bytes BLOB NOT NULL,
                byte_len INTEGER NOT NULL,
                created_at_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS mcp_tool_grants (
                workspace_root TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                decision TEXT NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                PRIMARY KEY (workspace_root, tool_name)
            );
            CREATE TABLE IF NOT EXISTS token_metrics (
                metric_id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                runtime_id TEXT NOT NULL,
                turn_id TEXT NOT NULL,
                estimated_original_tokens INTEGER NOT NULL,
                estimated_final_tokens INTEGER NOT NULL,
                real_input_tokens INTEGER,
                real_output_tokens INTEGER,
                compression_ms INTEGER NOT NULL,
                used_fallback INTEGER NOT NULL,
                recorded_at_ms INTEGER NOT NULL,
                estimated_original_bytes INTEGER NOT NULL DEFAULT 0,
                estimated_final_bytes INTEGER NOT NULL DEFAULT 0,
                baseline_full_history_tokens INTEGER NOT NULL DEFAULT 0,
                checkpoint_saved_tokens INTEGER NOT NULL DEFAULT 0,
                dedup_saved_tokens INTEGER NOT NULL DEFAULT 0,
                fts5_and_ref_saved_tokens INTEGER NOT NULL DEFAULT 0,
                mcp_progressive_saved_tokens INTEGER NOT NULL DEFAULT 0,
                compression_saved_tokens INTEGER NOT NULL DEFAULT 0,
                peak_rss_kb INTEGER,
                compressor_backend TEXT NOT NULL DEFAULT 'noop',
                model_id TEXT
            );
            CREATE TABLE IF NOT EXISTS model_cache (
                runtime_id TEXT PRIMARY KEY,
                binary_version TEXT NOT NULL,
                models_json TEXT NOT NULL,
                cached_at_ms INTEGER NOT NULL,
                ttl_secs INTEGER NOT NULL
            );
            "#,
        )?;
        for version in 1_i64..=5 {
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (?1, 0)",
                params![version],
            )?;
        }
        conn.execute(
            "INSERT INTO sessions (session_id, workspace_root, created_at_ms) VALUES (?1, ?2, ?3)",
            params!["ws-a-1", "/workspace/alpha", 1_000_i64],
        )?;
        conn.execute(
            "INSERT INTO sessions (session_id, workspace_root, created_at_ms) VALUES (?1, ?2, ?3)",
            params!["ws-a-2", "/workspace/alpha", 2_000_i64],
        )?;
        conn.execute(
            "INSERT INTO sessions (session_id, workspace_root, created_at_ms) VALUES (?1, ?2, ?3)",
            params!["ws-b-1", "/workspace/beta", 3_000_i64],
        )?;
        conn.execute(
            "INSERT INTO sessions (session_id, workspace_root, created_at_ms) VALUES (?1, NULL, ?2)",
            params!["orphan-no-cwd", 4_000_i64],
        )?;
        let hash = ContentHash::from_bytes(b"v5 event");
        conn.execute(
            "INSERT INTO session_events
                (session_id, turn_id, runtime_id, model_id, kind, criticality, content_hash, content, created_at_ms)
             VALUES (?1, 't-1', 'codex', 'gpt-5.3', 'user_prompt', 'critical', ?2, 'v5 event', 5500)",
            params!["ws-a-1", hash.as_str()],
        )?;
    }

    let store = AsyncSqliteStore::open(&db_path).await?;
    let health = store.health_check().await?;
    assert!(health.schema_version >= 6);
    assert!(health.fts5_ready);

    let s_a1 = store
        .get_session_summary(SessionId::new("ws-a-1")?)
        .await?
        .ok_or("missing ws-a-1")?;
    assert_eq!(s_a1.updated_at_ms, 5_500);
    assert_eq!(s_a1.title, None);

    let s_a2 = store
        .get_session_summary(SessionId::new("ws-a-2")?)
        .await?
        .ok_or("missing ws-a-2")?;
    assert_eq!(s_a2.updated_at_ms, 2_000);

    let alpha = CanonicalWorkspaceRoot::new("/workspace/alpha")?;
    let beta = CanonicalWorkspaceRoot::new("/workspace/beta")?;

    let page1 = store
        .list_session_summaries(Some(alpha.clone()), None, 1)
        .await?;
    assert_eq!(page1.sessions.len(), 1);
    assert_eq!(page1.sessions[0].session_id.as_str(), "ws-a-1");
    let cur = page1.next_cursor.ok_or("expected next_cursor")?;

    let page2 = store
        .list_session_summaries(Some(alpha), Some(cur), 1)
        .await?;
    assert_eq!(page2.sessions.len(), 1);
    assert_eq!(page2.sessions[0].session_id.as_str(), "ws-a-2");
    assert!(page2.next_cursor.is_none());

    let beta_page = store.list_session_summaries(Some(beta), None, 10).await?;
    assert_eq!(beta_page.sessions.len(), 1);
    assert_eq!(beta_page.sessions[0].session_id.as_str(), "ws-b-1");

    let all_with_cwd = store
        .list_session_summaries_with_workspace(None, None, 10)
        .await?;
    assert_eq!(all_with_cwd.sessions.len(), 3);
    assert!(
        all_with_cwd
            .sessions
            .iter()
            .all(|s| s.workspace_root.is_some())
    );

    let new_title = SessionTitle::new("Alpha migration check")?;
    assert!(
        store
            .update_session_title(SessionId::new("ws-a-2")?, new_title, 9_000)
            .await?
    );
    let updated = store
        .get_session_summary(SessionId::new("ws-a-2")?)
        .await?
        .ok_or("missing ws-a-2")?;
    assert_eq!(updated.title.as_deref(), Some("Alpha migration check"));
    assert_eq!(updated.updated_at_ms, 9_000);

    store
        .touch_session_updated_at(SessionId::new("ws-a-2")?, 1_000)
        .await?;
    let untouched = store
        .get_session_summary(SessionId::new("ws-a-2")?)
        .await?
        .ok_or("missing ws-a-2")?;
    assert_eq!(untouched.updated_at_ms, 9_000);
    Ok(())
}

#[tokio::test]
async fn migration_v7_persists_parent_child_subagent_sessions()
-> Result<(), Box<dyn std::error::Error>> {
    let store = AsyncSqliteStore::open_in_memory().await?;
    let health = store.health_check().await?;
    assert_eq!(health.schema_version, EXPECTED_LATEST_SCHEMA_VERSION);

    let parent = SessionId::new("parent-main")?;
    let child_a = SessionId::new("sub-a")?;
    let child_b = SessionId::new("sub-b")?;
    let root = CanonicalWorkspaceRoot::new("/workspace/subagents")?;

    store
        .ensure_session(parent.clone(), Some(root.clone()), 1_000)
        .await?;
    store
        .ensure_session(child_a.clone(), Some(root.clone()), 1_010)
        .await?;
    store
        .ensure_session(child_b.clone(), Some(root), 1_020)
        .await?;

    store
        .set_session_parent(child_a.clone(), parent.clone())
        .await?;
    store
        .set_session_parent(child_b.clone(), parent.clone())
        .await?;
    assert!(
        store
            .set_session_parent(parent.clone(), parent.clone())
            .await
            .is_err()
    );

    let children = store.list_child_sessions(parent).await?;
    assert_eq!(children, vec![child_a, child_b]);
    Ok(())
}

#[tokio::test]
async fn global_session_pages_include_missing_workspaces_and_break_timestamp_ties()
-> Result<(), Box<dyn std::error::Error>> {
    let store = AsyncSqliteStore::open_in_memory().await?;
    let root = CanonicalWorkspaceRoot::new("/workspace/paged")?;
    let newest = format!("session-{MAX_LIST_PAGE_SIZE:03}");
    for i in 0..=MAX_LIST_PAGE_SIZE {
        let root = (i % 2 == 1).then(|| root.clone());
        store
            .ensure_session(SessionId::new(format!("session-{i:03}"))?, root, 100)
            .await?;
    }

    let first = store
        .list_session_summaries(None, None, MAX_LIST_PAGE_SIZE)
        .await?;
    assert_eq!(first.sessions.len(), MAX_LIST_PAGE_SIZE);
    assert_eq!(first.sessions[0].session_id.as_str(), newest);
    assert!(first.sessions[0].workspace_root.is_none());
    assert!(
        first
            .sessions
            .windows(2)
            .all(|pair| pair[0].session_id.as_str() > pair[1].session_id.as_str())
    );

    let cursor = first.next_cursor.ok_or("missing global session cursor")?;
    let next = store
        .list_session_summaries(None, Some(cursor), MAX_LIST_PAGE_SIZE)
        .await?;
    assert_eq!(next.sessions.len(), 1);
    assert_eq!(next.sessions[0].session_id.as_str(), "session-000");
    assert!(next.next_cursor.is_none());

    let first = store
        .list_session_summaries_with_workspace(None, None, 1)
        .await?;
    let cursor = first
        .next_cursor
        .ok_or("missing workspace session cursor")?;
    let next = store
        .list_session_summaries_with_workspace(None, Some(cursor), MAX_LIST_PAGE_SIZE)
        .await?;
    assert_eq!(next.sessions.len(), MAX_LIST_PAGE_SIZE / 2 - 1);
    assert!(
        next.sessions
            .iter()
            .all(|entry| entry.workspace_root.as_ref() == Some(&root))
    );
    assert!(next.next_cursor.is_none());
    Ok(())
}
