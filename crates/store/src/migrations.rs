// SPDX-License-Identifier: AGPL-3.0-only

//! Deterministic, transactional SQLite schema migrations for `kat0-nexus`.

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::time::now_epoch_ms;
use rusqlite::{Connection, TransactionBehavior, params};

/// Latest SQLite schema version supported by this build.
pub(crate) const LATEST_SCHEMA_VERSION: u32 = 8;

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

const MIGRATIONS: &[(u32, &str)] = &[
    (1, MIGRATION_V1),
    (2, MIGRATION_V2),
    (3, MIGRATION_V3),
    (4, MIGRATION_V4),
    (5, MIGRATION_V5),
    (6, MIGRATION_V6),
    (7, MIGRATION_V7),
    (8, MIGRATION_V8),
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
