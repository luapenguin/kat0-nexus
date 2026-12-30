// SPDX-License-Identifier: AGPL-3.0-only

//! Deterministic, transactional SQLite schema migrations for `kat0-nexus`.

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::time::now_epoch_ms;
use rusqlite::{Connection, TransactionBehavior, params};

/// Latest SQLite schema version supported by this build.
pub(crate) const LATEST_SCHEMA_VERSION: u32 = 14;

/// DDL creating the `schema_migrations` ledger table.
const SCHEMA_MIGRATIONS_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at_ms INTEGER NOT NULL
);
"#;

const MIGRATION_V1: &str = r#"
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

const MIGRATION_V2: &str = r#"
CREATE TABLE IF NOT EXISTS runtime_sessions (
    session_id TEXT NOT NULL,
    runtime_id TEXT NOT NULL,
    native_session_id TEXT NOT NULL,
    status TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (session_id, runtime_id),
    FOREIGN KEY (session_id) REFERENCES sessions(session_id)
);

CREATE TABLE IF NOT EXISTS task_state (
    task_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (session_id, task_id),
    FOREIGN KEY (session_id) REFERENCES sessions(session_id)
);

CREATE TABLE IF NOT EXISTS workspace_snapshots (
    snapshot_id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    turn_id TEXT NOT NULL,
    git_head TEXT,
    git_status_summary TEXT NOT NULL,
    diff_stat TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    recorded_at_ms INTEGER NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id)
);

CREATE INDEX IF NOT EXISTS idx_workspace_snapshots_session
    ON workspace_snapshots(session_id, snapshot_id);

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
    FOREIGN KEY (session_id) REFERENCES sessions(session_id)
);

CREATE INDEX IF NOT EXISTS idx_token_metrics_session
    ON token_metrics(session_id, metric_id);

CREATE TABLE IF NOT EXISTS model_cache (
    runtime_id TEXT PRIMARY KEY,
    binary_version TEXT NOT NULL,
    models_json TEXT NOT NULL,
    cached_at_ms INTEGER NOT NULL,
    ttl_secs INTEGER NOT NULL
);
"#;

const MIGRATION_V3: &str = r#"
ALTER TABLE token_metrics ADD COLUMN estimated_original_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE token_metrics ADD COLUMN estimated_final_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE token_metrics ADD COLUMN baseline_full_history_tokens INTEGER NOT NULL DEFAULT 0;
ALTER TABLE token_metrics ADD COLUMN checkpoint_saved_tokens INTEGER NOT NULL DEFAULT 0;
ALTER TABLE token_metrics ADD COLUMN dedup_saved_tokens INTEGER NOT NULL DEFAULT 0;
ALTER TABLE token_metrics ADD COLUMN fts5_and_ref_saved_tokens INTEGER NOT NULL DEFAULT 0;
ALTER TABLE token_metrics ADD COLUMN mcp_progressive_saved_tokens INTEGER NOT NULL DEFAULT 0;
ALTER TABLE token_metrics ADD COLUMN compression_saved_tokens INTEGER NOT NULL DEFAULT 0;
ALTER TABLE token_metrics ADD COLUMN peak_rss_kb INTEGER;
ALTER TABLE token_metrics ADD COLUMN compressor_backend TEXT NOT NULL DEFAULT 'noop';
"#;

const MIGRATION_V4: &str = r#"
DROP TRIGGER IF EXISTS trg_session_events_ai;
DROP TABLE IF EXISTS session_events_fts;

CREATE VIRTUAL TABLE session_events_fts USING fts5(
    content,
    session_id UNINDEXED,
    event_id UNINDEXED,
    tokenize = 'porter unicode61 remove_diacritics 2'
);

CREATE TRIGGER trg_session_events_ai
AFTER INSERT ON session_events BEGIN
    INSERT INTO session_events_fts(content, session_id, event_id)
    VALUES (new.content, new.session_id, new.event_id);
END;

INSERT INTO session_events_fts(content, session_id, event_id)
SELECT content, session_id, event_id FROM session_events;
"#;

const MIGRATION_V5: &str = r#"
ALTER TABLE session_events ADD COLUMN model_id TEXT;
ALTER TABLE token_metrics ADD COLUMN model_id TEXT;
"#;

const MIGRATION_V6: &str = r#"
ALTER TABLE sessions ADD COLUMN title TEXT;
ALTER TABLE sessions ADD COLUMN updated_at_ms INTEGER NOT NULL DEFAULT 0;

UPDATE sessions
SET updated_at_ms = COALESCE(
    (SELECT MAX(se.created_at_ms) FROM session_events se WHERE se.session_id = sessions.session_id),
    created_at_ms
);

CREATE INDEX IF NOT EXISTS idx_sessions_workspace_updated
    ON sessions(workspace_root, updated_at_ms DESC, session_id DESC);
"#;

const MIGRATION_V7: &str = r#"
ALTER TABLE sessions ADD COLUMN parent_session_id TEXT REFERENCES sessions(session_id);

CREATE INDEX IF NOT EXISTS idx_sessions_parent
    ON sessions(parent_session_id);
"#;

const MIGRATION_V8: &str = r#"
DROP TRIGGER IF EXISTS trg_session_events_ai;
DROP TRIGGER IF EXISTS trg_session_events_ad;
DROP TRIGGER IF EXISTS trg_session_events_au;
DROP TABLE IF EXISTS session_events_fts;

CREATE VIRTUAL TABLE session_events_fts USING fts5(
    content,
    session_id,
    content = 'session_events',
    content_rowid = 'event_id',
    tokenize = 'porter unicode61 remove_diacritics 2'
);

CREATE TRIGGER trg_session_events_ai
AFTER INSERT ON session_events BEGIN
    INSERT INTO session_events_fts(rowid, content, session_id)
    VALUES (new.event_id, new.content, new.session_id);
END;

CREATE TRIGGER trg_session_events_ad
AFTER DELETE ON session_events BEGIN
    INSERT INTO session_events_fts(session_events_fts, rowid, content, session_id)
    VALUES ('delete', old.event_id, old.content, old.session_id);
END;

CREATE TRIGGER trg_session_events_au
AFTER UPDATE ON session_events BEGIN
    INSERT INTO session_events_fts(session_events_fts, rowid, content, session_id)
    VALUES ('delete', old.event_id, old.content, old.session_id);
    INSERT INTO session_events_fts(rowid, content, session_id)
    VALUES (new.event_id, new.content, new.session_id);
END;

INSERT INTO session_events_fts(session_events_fts) VALUES('rebuild');

CREATE INDEX IF NOT EXISTS idx_permission_audit_workspace
    ON permission_audit(workspace_root, audit_id DESC);
"#;

/// Adds payload ownership links, ordered plans with per-event snapshots, and the
/// workspace snapshot truncation flag.
///
/// V8 stores blobs globally and keeps references in event text. Since event text
/// cannot establish ownership, legacy events and blobs are preserved without
/// granting access. New spills link the session and blob in the event transaction.
const MIGRATION_V9: &str = r#"
CREATE TABLE session_blob_links (
    session_id TEXT NOT NULL,
    event_id INTEGER,
    blob_hash TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (session_id, blob_hash),
    FOREIGN KEY (session_id) REFERENCES sessions(session_id),
    FOREIGN KEY (blob_hash) REFERENCES payload_blobs(blob_hash)
);

CREATE INDEX idx_session_blob_links_hash
    ON session_blob_links(blob_hash);

ALTER TABLE task_state ADD COLUMN position INTEGER NOT NULL DEFAULT 0;
ALTER TABLE task_state ADD COLUMN source_event_id INTEGER;
ALTER TABLE task_state ADD COLUMN task_kind TEXT NOT NULL DEFAULT 'plan';

UPDATE task_state
SET task_kind = CASE WHEN task_id GLOB 'open-*' THEN 'blocked' ELSE 'plan' END,
    position = CASE WHEN task_id GLOB 'plan-[0-9]*' THEN CAST(substr(task_id, 6) AS INTEGER) ELSE 0 END,
    source_event_id = COALESCE(
        (SELECT MAX(se.event_id) FROM session_events se WHERE se.session_id = task_state.session_id),
        0
    );

-- A cleared plan is kept as a single row without task, so that the latest snapshot
-- at a given event is always the one in force.
CREATE TABLE plan_snapshots (
    session_id TEXT NOT NULL,
    event_id INTEGER NOT NULL,
    position INTEGER NOT NULL,
    task_id TEXT,
    title TEXT,
    status TEXT,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (session_id, event_id, position),
    FOREIGN KEY (session_id) REFERENCES sessions(session_id),
    CHECK ((task_id IS NULL) = (title IS NULL) AND (task_id IS NULL) = (status IS NULL))
);

INSERT INTO plan_snapshots (session_id, event_id, position, task_id, title, status, updated_at_ms)
SELECT session_id, source_event_id,
       ROW_NUMBER() OVER (PARTITION BY session_id ORDER BY position, updated_at_ms, task_id),
       task_id, title, status, updated_at_ms
FROM task_state
WHERE task_kind = 'plan';

ALTER TABLE workspace_snapshots ADD COLUMN snapshot_truncated INTEGER NOT NULL DEFAULT 0;
"#;

const MIGRATION_V10: &str = r#"
CREATE INDEX idx_sessions_updated ON sessions(updated_at_ms DESC, session_id DESC);
"#;

const MIGRATION_V11: &str = r#"
ALTER TABLE token_metrics ADD COLUMN real_cache_creation_input_tokens INTEGER;
ALTER TABLE token_metrics ADD COLUMN real_cache_read_input_tokens INTEGER;
"#;

const MIGRATION_V12: &str = r#"
CREATE TABLE session_file_activity (
    activity_id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(session_id),
    event_id INTEGER REFERENCES session_events(event_id),
    turn_id TEXT NOT NULL,
    runtime_id TEXT NOT NULL,
    rel_path TEXT NOT NULL CHECK (length(CAST(rel_path AS BLOB)) BETWEEN 1 AND 1024),
    line INTEGER CHECK (line IS NULL OR line BETWEEN 1 AND 4294967295),
    touch_kind TEXT NOT NULL CHECK (touch_kind IN ('read','search','edit','delete','move')),
    status TEXT NOT NULL CHECK (status IN ('completed','failed')),
    created_at_ms INTEGER NOT NULL
) STRICT;
CREATE INDEX idx_session_file_activity_session_event
    ON session_file_activity(session_id, event_id DESC, activity_id DESC);
CREATE INDEX idx_session_file_activity_session_path
    ON session_file_activity(session_id, rel_path);
"#;

const MIGRATION_V13: &str = r#"
CREATE TABLE workspace_file_signals (
    workspace_root TEXT NOT NULL,
    rel_path TEXT NOT NULL CHECK (length(CAST(rel_path AS BLOB)) BETWEEN 1 AND 1024),
    last_git_head TEXT,
    edit_weight REAL NOT NULL CHECK (edit_weight >= 0),
    read_weight REAL NOT NULL CHECK (read_weight >= 0),
    last_seen_at_ms INTEGER NOT NULL,
    terms_redacted TEXT NOT NULL CHECK (length(CAST(terms_redacted AS BLOB)) <= 256),
    PRIMARY KEY (workspace_root, rel_path)
) STRICT;
CREATE INDEX idx_workspace_signals_recent
    ON workspace_file_signals(workspace_root, last_seen_at_ms DESC, rel_path ASC);
CREATE TABLE workspace_file_cooccurrence (
    workspace_root TEXT NOT NULL,
    path_a TEXT NOT NULL CHECK (length(CAST(path_a AS BLOB)) BETWEEN 1 AND 1024),
    path_b TEXT NOT NULL CHECK (length(CAST(path_b AS BLOB)) BETWEEN 1 AND 1024),
    weight REAL NOT NULL CHECK (weight >= 0),
    last_seen_at_ms INTEGER NOT NULL,
    PRIMARY KEY (workspace_root, path_a, path_b),
    CHECK (path_a < path_b),
    FOREIGN KEY(workspace_root,path_a) REFERENCES workspace_file_signals(workspace_root,rel_path) ON DELETE CASCADE,
    FOREIGN KEY(workspace_root,path_b) REFERENCES workspace_file_signals(workspace_root,rel_path) ON DELETE CASCADE
) STRICT;
CREATE INDEX idx_workspace_cooccurrence_weight
    ON workspace_file_cooccurrence(workspace_root, path_a, weight DESC);
CREATE INDEX idx_workspace_pair_b ON workspace_file_cooccurrence(workspace_root,path_b,weight DESC);
"#;

// Start tracking new revocations without deriving them from historical policies.
const MIGRATION_V14: &str = r#"
CREATE TABLE revocation_counter (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    seq INTEGER NOT NULL CHECK (seq >= 0)
) STRICT;
INSERT INTO revocation_counter (id, seq) VALUES (1, 0);

CREATE TABLE workspace_revocations (
    workspace_root TEXT PRIMARY KEY,
    last_revocation_seq INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
"#;

const MIGRATIONS: &[(u32, &str)] = &[
    (1, MIGRATION_V1),
    (2, MIGRATION_V2),
    (3, MIGRATION_V3),
    (4, MIGRATION_V4),
    (5, MIGRATION_V5),
    (6, MIGRATION_V6),
    (7, MIGRATION_V7),
    (8, MIGRATION_V8),
    (9, MIGRATION_V9),
    (10, MIGRATION_V10),
    (11, MIGRATION_V11),
    (12, MIGRATION_V12),
    (13, MIGRATION_V13),
    (14, MIGRATION_V14),
];

/// Applies pending SQLite schema migrations atomically up to [`LATEST_SCHEMA_VERSION`]
/// under a serialized `BEGIN IMMEDIATE` transaction so concurrent multi-instance
/// connections can never race on DDL statements.
pub(crate) fn apply_migrations(conn: &mut Connection) -> Result<(), CoreError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|err| CoreError::storage("failed to begin migration tx", err))?;

    tx.execute_batch(SCHEMA_MIGRATIONS_DDL)
        .map_err(|err| CoreError::storage("failed to ensure schema_migrations", err))?;

    let current_version: u32 = tx
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )
        .map_err(|err| CoreError::storage("failed to query schema_version", err))?;

    if current_version > LATEST_SCHEMA_VERSION {
        return Err(CoreError::Storage(format!(
            "database schema v{current_version} is newer than supported v{LATEST_SCHEMA_VERSION}"
        )));
    }

    let applied_at = now_epoch_ms();
    for &(version, sql) in MIGRATIONS {
        if current_version < version {
            tx.execute_batch(sql).map_err(|err| {
                CoreError::storage(format!("failed to apply migration v{version}"), err)
            })?;
            tx.execute(
                "INSERT OR IGNORE INTO schema_migrations (version, applied_at_ms) VALUES (?1, ?2)",
                params![i64::from(version), applied_at],
            )
            .map_err(|err| {
                CoreError::storage(format!("failed to record migration v{version}"), err)
            })?;
        }
    }

    tx.commit()
        .map_err(|err| CoreError::storage("failed to commit migrations", err))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// Builds a database at the requested historical version.
    fn database_at(target: u32) -> Result<Connection, Box<dyn std::error::Error>> {
        let conn = Connection::open_in_memory()?;
        initialize_fixture(&conn, target)?;
        Ok(conn)
    }

    fn initialize_fixture(conn: &Connection, target: u32) -> TestResult {
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(SCHEMA_MIGRATIONS_DDL)?;
        for &(version, sql) in MIGRATIONS.iter().filter(|(version, _)| *version <= target) {
            conn.execute_batch(sql)?;
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (?1, 1)",
                params![version],
            )?;
        }
        Ok(())
    }

    fn assert_initial_revocation_state(conn: &Connection) -> TestResult {
        let (count, id, seq, roots): (i64, i64, i64, i64) = conn.query_row(
            "SELECT count(*), min(id), min(seq), (SELECT count(*) FROM workspace_revocations)
             FROM revocation_counter",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
        assert_eq!((count, id, seq, roots), (1, 1, 0, 0));
        Ok(())
    }

    #[test]
    fn v13_to_v14_preserves_policies_without_backfilling_revocations() -> TestResult {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("legacy.db");
        let conn = Connection::open(&path)?;
        initialize_fixture(&conn, 13)?;
        conn.execute_batch(
            "INSERT INTO workspace_policies VALUES ('/project', 'denied', 100);
             INSERT INTO mcp_tool_grants VALUES ('/project', 'fixture/tool', 'deny', 101);
             INSERT INTO permission_audit (workspace_root, action, scope, recorded_at_ms)
             VALUES ('/project', 'fixture_action', 'deny', 102);",
        )?;
        drop(conn);

        let store = crate::sqlite::SqliteStore::open(&path)?;
        assert_eq!(store.health_check()?.schema_version, 14);
        let conn = Connection::open(&path)?;
        assert_initial_revocation_state(&conn)?;
        let policy: (String, i64) = conn.query_row(
            "SELECT scope, updated_at_ms FROM workspace_policies WHERE workspace_root = '/project'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!(policy, ("denied".to_owned(), 100));
        let grant: (String, i64) = conn.query_row(
            "SELECT decision, updated_at_ms FROM mcp_tool_grants
             WHERE workspace_root = '/project' AND tool_name = 'fixture/tool'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!(grant, ("deny".to_owned(), 101));
        let audit: (String, String, i64) = conn.query_row(
            "SELECT workspace_root, scope, recorded_at_ms FROM permission_audit
             WHERE action = 'fixture_action'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        assert_eq!(audit, ("/project".to_owned(), "deny".to_owned(), 102));
        Ok(())
    }

    #[test]
    fn fresh_v14_database_initializes_revocation_tables_with_constraints() -> TestResult {
        let mut conn = Connection::open_in_memory()?;
        apply_migrations(&mut conn)?;
        let version: u32 =
            conn.query_row("SELECT max(version) FROM schema_migrations", [], |row| {
                row.get(0)
            })?;
        assert_eq!(version, 14);
        assert_initial_revocation_state(&conn)?;

        let tables = conn
            .prepare(
                "SELECT name, strict, wr FROM pragma_table_list
                 WHERE schema = 'main' AND name IN ('revocation_counter', 'workspace_revocations')
                 ORDER BY name",
            )?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect::<rusqlite::Result<Vec<(String, i64, i64)>>>()?;
        assert_eq!(
            tables,
            [
                ("revocation_counter".to_owned(), 1, 0),
                ("workspace_revocations".to_owned(), 1, 1),
            ]
        );
        for statement in [
            "INSERT INTO revocation_counter (id, seq) VALUES (2, 0)",
            "INSERT INTO revocation_counter (id, seq) VALUES (1, 0)",
            "UPDATE revocation_counter SET seq = -1 WHERE id = 1",
            "INSERT INTO workspace_revocations VALUES (NULL, 1)",
            "INSERT INTO workspace_revocations VALUES ('/project', NULL)",
            "INSERT INTO workspace_revocations VALUES ('/project', 'invalid')",
        ] {
            assert!(
                conn.execute(statement, []).is_err_and(|error| {
                    error.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation)
                }),
                "{statement}"
            );
        }
        assert_initial_revocation_state(&conn)?;
        Ok(())
    }

    #[test]
    fn reapplying_v14_preserves_the_counter_and_root_sequences() -> TestResult {
        let mut conn = database_at(13)?;
        apply_migrations(&mut conn)?;
        conn.execute_batch(
            "UPDATE revocation_counter SET seq = 9 WHERE id = 1;
             INSERT INTO workspace_revocations VALUES ('/', 9);
             UPDATE schema_migrations SET applied_at_ms = 123 WHERE version = 14;",
        )?;
        apply_migrations(&mut conn)?;
        let state: (i64, i64, i64) = conn.query_row(
            "SELECT (SELECT seq FROM revocation_counter WHERE id = 1),
                    (SELECT last_revocation_seq FROM workspace_revocations WHERE workspace_root = '/'),
                    (SELECT applied_at_ms FROM schema_migrations WHERE version = 14)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        assert_eq!(state, (9, 9, 123));
        Ok(())
    }

    #[test]
    fn v14_rolls_back_if_the_ledger_write_fails() -> TestResult {
        let mut conn = database_at(13)?;
        conn.execute_batch(
            "CREATE TRIGGER reject_v14 BEFORE INSERT ON schema_migrations
             WHEN NEW.version = 14 BEGIN
                 SELECT RAISE(ABORT, 'fixture migration error');
             END;",
        )?;
        assert!(
            apply_migrations(&mut conn).is_err_and(|error| {
                error.to_string().contains("failed to record migration v14")
            })
        );
        let (version, tables): (u32, i64) = conn.query_row(
            "SELECT (SELECT max(version) FROM schema_migrations),
                    count(*) FROM sqlite_schema
                    WHERE name IN ('revocation_counter', 'workspace_revocations')",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!((version, tables), (13, 0));
        conn.execute_batch("DROP TRIGGER reject_v14")?;
        apply_migrations(&mut conn)?;
        assert_initial_revocation_state(&conn)?;
        Ok(())
    }

    fn insert_event(conn: &Connection, session: &str, content: &str) -> rusqlite::Result<i64> {
        conn.execute(
            "INSERT INTO session_events
                (session_id, turn_id, runtime_id, kind, criticality, content_hash, content, created_at_ms)
             VALUES (?1, 't', 'codex', 'tool_result', 'compressible', 'h', ?2, 10)",
            params![session, content],
        )?;
        Ok(conn.last_insert_rowid())
    }

    #[test]
    fn file_backed_v9_through_v12_upgrade_to_latest_and_preserve_metrics() -> TestResult {
        use crate::sqlite::SqliteStore;
        use kat0_nexus_core::session::{CacheTokenUsage, SessionId};
        use kat0_nexus_core::traits::SessionStore;

        for initial in [9, 10, 11, 12] {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("legacy.db");
            let conn = Connection::open(&path)?;
            initialize_fixture(&conn, initial)?;
            conn.execute_batch(
                "INSERT INTO sessions (session_id, created_at_ms, updated_at_ms)
                 VALUES ('s', 1, 1);
                 INSERT INTO token_metrics (session_id, runtime_id, turn_id,
                    estimated_original_tokens, estimated_final_tokens, real_input_tokens,
                    compression_ms, used_fallback, recorded_at_ms)
                 VALUES ('s', 'codex', 't', 20, 10, 42, 1, 0, 1);",
            )?;
            drop(conn);

            let session = SessionId::new("s")?;
            {
                let store = SqliteStore::open(&path)?;
                let health = store.health_check()?;
                assert_eq!(health.schema_version, LATEST_SCHEMA_VERSION);
                assert_eq!(health.journal_mode, "wal");
                assert!(health.fts5_ready && health.permissions_restricted);
                let mut legacy = store
                    .latest_token_metric(&session)?
                    .ok_or("v9 token metrics lost")?;
                assert_eq!(legacy.real_input_tokens, Some(42));
                assert_eq!(legacy.cache_tokens, None);
                legacy.metric_id = None;
                legacy.cache_tokens = CacheTokenUsage::from_counts(None, Some(0));
                store.record_token_metric(&legacy)?;
            }
            let reopened = SqliteStore::open(&path)?;
            let metrics = reopened.list_token_metrics(&session)?;
            assert_eq!(metrics.len(), 2);
            assert_eq!(metrics[0].cache_tokens, None);
            assert_eq!(
                metrics[1].cache_tokens,
                CacheTokenUsage::from_counts(None, Some(0))
            );
            // Verify v12 session_file_activity works after upgrade and STRICT/CHECK rules hold.
            let touch = kat0_nexus_core::session::files::SessionFileTouch {
                session_id: session.clone(),
                event_id: None,
                turn_id: kat0_nexus_core::session::TurnId::new("t")?,
                runtime_id: kat0_nexus_core::session::RuntimeId::new("codex")?,
                rel_path: kat0_nexus_core::session::files::WorkspaceRelPath::new("src/main.rs")?,
                line: std::num::NonZeroU32::new(4),
                touch_kind: kat0_nexus_core::session::files::FileTouchKind::Edit,
                status: kat0_nexus_core::session::files::FileTouchOutcome::Completed,
                created_at_ms: 2,
            };
            reopened.append_file_activity(std::slice::from_ref(&touch), 10)?;
            assert_eq!(
                reopened.recent_file_activity(&session, 10)?,
                vec![touch.clone()]
            );
            // Verify v13 workspace memory tables work after upgrade.
            let redactor = kat0_nexus_core::redaction::SecretRedactor::new();
            reopened.remember("/ws", Some("head-1"), &[touch], &redactor, 32)?;
            let signals = reopened.signals("/ws", 32)?;
            assert_eq!(signals.len(), 1);
            assert_eq!(signals[0].path.as_str(), "src/main.rs");
            drop(reopened);

            // Reapplying migrations is a no-op and STRICT/CHECK/FK reject bad data.
            let mut verify_conn = Connection::open(&path)?;
            verify_conn.pragma_update(None, "foreign_keys", "ON")?;
            apply_migrations(&mut verify_conn)?;
            let version: u32 =
                verify_conn.query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
                    row.get(0)
                })?;
            assert_eq!(version, LATEST_SCHEMA_VERSION);
            assert!(
                verify_conn
                    .execute(
                        "INSERT INTO session_file_activity
                            (session_id, event_id, turn_id, runtime_id, rel_path, line, touch_kind, status, created_at_ms)
                         VALUES ('s', NULL, 't', 'codex', 'a', 0, 'edit', 'completed', 1)",
                        [],
                    )
                    .is_err()
            );
            assert!(
                verify_conn
                    .execute(
                        "INSERT INTO session_file_activity
                            (session_id, event_id, turn_id, runtime_id, rel_path, line, touch_kind, status, created_at_ms)
                         VALUES ('s', NULL, 't', 'codex', 'a', 1, 'unknown', 'completed', 1)",
                        [],
                    )
                    .is_err()
            );
            for bad_signal_sql in [
                "INSERT INTO workspace_file_signals VALUES ('/ws', '', NULL, 1.0, 0.0, 1, '')",
                "INSERT INTO workspace_file_signals VALUES ('/ws', 'bad', NULL, -1.0, 0.0, 1, '')",
                "INSERT INTO workspace_file_signals VALUES ('/ws', 'bad', NULL, 0.0, -0.5, 1, '')",
                "INSERT INTO workspace_file_signals VALUES ('/ws', 'bad', NULL, 'nan', 0.0, 1, '')",
            ] {
                assert!(
                    verify_conn.execute(bad_signal_sql, []).is_err(),
                    "{bad_signal_sql}"
                );
            }
            assert!(
                verify_conn
                    .execute(
                        "INSERT INTO workspace_file_signals VALUES ('/ws', ?1, NULL, 1.0, 0.0, 1, '')",
                        params!["x".repeat(1025)],
                    )
                    .is_err()
            );
            assert!(
                verify_conn
                    .execute(
                        "INSERT INTO workspace_file_signals VALUES ('/ws', 'ok.rs', NULL, 1.0, 0.0, 1, ?1)",
                        params!["a".repeat(257)],
                    )
                    .is_err()
            );
            for bad_pair_sql in [
                "INSERT INTO workspace_file_cooccurrence VALUES ('/ws', 'src/main.rs', 'src/main.rs', 1.0, 1)",
                "INSERT INTO workspace_file_cooccurrence VALUES ('/ws', 'z.rs', 'src/main.rs', 1.0, 1)",
                "INSERT INTO workspace_file_cooccurrence VALUES ('/ws', 'a.rs', 'src/main.rs', -1.0, 1)",
                "INSERT INTO workspace_file_cooccurrence VALUES ('/ws', 'orphan.rs', 'src/main.rs', 1.0, 1)",
            ] {
                assert!(
                    verify_conn.execute(bad_pair_sql, []).is_err(),
                    "{bad_pair_sql}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn v9_to_v10_indexes_existing_sessions_and_can_run_twice() -> TestResult {
        let mut conn = database_at(9)?;
        conn.execute_batch(
            "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<4096)
             INSERT INTO sessions (session_id, created_at_ms, updated_at_ms)
             SELECT printf('s-%05d', i), i, i%100 FROM n;
             ANALYZE;",
        )?;
        let sql =
            "SELECT session_id FROM sessions ORDER BY updated_at_ms DESC, session_id DESC LIMIT 2";
        let plan = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?
            .query_map([], |row| row.get::<_, String>(3))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert!(
            plan.iter().any(|step| step.contains("USE TEMP B-TREE")),
            "{plan:?}"
        );

        apply_migrations(&mut conn)?;
        apply_migrations(&mut conn)?;

        let recorded: i64 = conn.query_row(
            "SELECT COUNT(*) FROM schema_migrations WHERE version = 10",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(recorded, 1);
        let post_plan = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?
            .query_map([], |row| row.get::<_, String>(3))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(post_plan.len(), 1, "{post_plan:?}");
        assert!(
            post_plan[0].contains("USING COVERING INDEX idx_sessions_updated")
                || post_plan[0].contains("USING INDEX idx_sessions_updated"),
            "{post_plan:?}"
        );
        let sessions = conn
            .prepare(sql)?
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        assert_eq!(sessions, ["s-03999", "s-03899"]);
        let preserved: i64 =
            conn.query_row("SELECT count(*) FROM sessions", [], |row| row.get(0))?;
        assert_eq!(preserved, 4096);
        Ok(())
    }

    #[test]
    fn v8_to_v9_preserves_legacy_payloads_without_inferring_ownership_from_text() -> TestResult {
        use kat0_nexus_core::session::PayloadBlob;

        let mut conn = database_at(8)?;
        let blob = PayloadBlob::from_bytes(b"legacy payload".to_vec(), 1);
        let hash = blob.blob_hash.as_str();
        let reference = format!("[payload_ref:{hash}]");
        for session in ["first", "second"] {
            conn.execute(
                "INSERT INTO sessions (session_id, created_at_ms, updated_at_ms) VALUES (?1, 1, 1)",
                params![session],
            )?;
            insert_event(&conn, session, &reference)?;
        }
        conn.execute(
            "INSERT INTO payload_blobs (blob_hash, content_bytes, byte_len, created_at_ms)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                hash,
                blob.content_bytes,
                i64::try_from(blob.content_bytes.len())?,
                blob.created_at_ms
            ],
        )?;

        apply_migrations(&mut conn)?;

        let grants: i64 = conn.query_row("SELECT COUNT(*) FROM session_blob_links", [], |row| {
            row.get(0)
        })?;
        assert_eq!(grants, 0);
        let stored_blob: Vec<u8> = conn.query_row(
            "SELECT content_bytes FROM payload_blobs WHERE blob_hash = ?1",
            params![hash],
            |row| row.get(0),
        )?;
        assert_eq!(stored_blob, blob.content_bytes);
        let preserved_events: i64 = conn.query_row(
            "SELECT COUNT(*) FROM session_events WHERE content = ?1",
            params![reference],
            |row| row.get(0),
        )?;
        assert_eq!(preserved_events, 2);
        Ok(())
    }

    #[test]
    fn v8_to_v9_orders_plan_steps_and_separates_blocked_tasks() -> TestResult {
        let mut conn = database_at(8)?;
        conn.execute(
            "INSERT INTO sessions (session_id, created_at_ms, updated_at_ms) VALUES ('s', 1, 1)",
            [],
        )?;
        let latest = insert_event(&conn, "s", "prompt")?;
        for task_id in ["plan-10", "plan-2", "open-turn-1"] {
            conn.execute(
                "INSERT INTO task_state (task_id, session_id, title, status, updated_at_ms)
                 VALUES (?1, 's', 'title', 'blocked', 5)",
                params![task_id],
            )?;
        }

        apply_migrations(&mut conn)?;
        // A second run over an up-to-date database must be a no-op.
        apply_migrations(&mut conn)?;

        let tasks = conn
            .prepare(
                "SELECT task_id, task_kind, source_event_id FROM task_state
                 ORDER BY task_kind DESC, position",
            )?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect::<rusqlite::Result<Vec<(String, String, i64)>>>()?;
        assert_eq!(
            tasks,
            [
                ("plan-2".to_owned(), "plan".to_owned(), latest),
                ("plan-10".to_owned(), "plan".to_owned(), latest),
                ("open-turn-1".to_owned(), "blocked".to_owned(), latest),
            ]
        );
        let snapshot = conn
            .prepare("SELECT task_id FROM plan_snapshots WHERE event_id = ?1 ORDER BY position")?
            .query_map(params![latest], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        assert_eq!(snapshot, ["plan-2", "plan-10"]);
        let version: u32 =
            conn.query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
                row.get(0)
            })?;
        assert_eq!(version, LATEST_SCHEMA_VERSION);
        Ok(())
    }
}
