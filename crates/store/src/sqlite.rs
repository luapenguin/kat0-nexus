// SPDX-License-Identifier: AGPL-3.0-only

//! Synchronous SQLite WAL + FTS5 store with restrictive Unix file permissions.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::mcp::McpToolGrant;
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, PermissionAuditRecord, PermissionDecision, TrustScope,
    WorkspaceTrustRecord,
};
use kat0_nexus_core::runtime::{CachedCatalogRecord, NativeSessionHandle};
use kat0_nexus_core::session::{
    Checkpoint, ContentHash, Criticality, EventId, EventKind, MAX_LIST_PAGE_SIZE, OpaqueListCursor,
    PayloadBlob, RuntimeId, RuntimeSessionStatus, SessionEvent, SessionId, SessionListPage,
    SessionSummary, SessionTitle, TaskItem, TaskStatus, TokenMetricRecord, TokenSavingsBreakdown,
    TurnId, WorkspaceSnapshot,
};
use kat0_nexus_core::traits::{NewSessionEvent, SessionStore};
use rusqlite::{Connection, OptionalExtension, params};

use crate::migrations::apply_migrations;

const BUSY_TIMEOUT_MS: u64 = 5_000;
const MAX_LIST_EVENTS_LIMIT: i64 = 10_000;

/// Health snapshot reported by [`crate::AsyncSqliteStore::health_check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreHealth {
    /// Active SQLite journal mode (for example `wal` or `memory`).
    pub journal_mode: String,
    /// Whether the FTS5 virtual table is operational.
    pub fts5_ready: bool,
    /// Latest applied schema migration version.
    pub schema_version: u32,
    /// Whether on-disk permissions are restricted to the owner (always `true` in memory).
    pub permissions_restricted: bool,
}

/// Thread-safe handle to the local SQLite database (internal to `kat0-nexus-store`;
/// external callers use [`crate::AsyncSqliteStore`] so Tokio threads never block).
#[derive(Debug)]
pub(crate) struct SqliteStore {
    conn: Mutex<Connection>,
    path: Option<PathBuf>,
}

impl SqliteStore {
    /// Opens or creates a file-backed SQLite database in WAL mode with FTS5
    /// and restrictive owner-only Unix permissions (`0700` dir / `0600` file).
    pub fn open(path: &Path) -> Result<Self, CoreError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let parent_existed = parent.exists();
            std::fs::create_dir_all(parent)
                .map_err(|err| CoreError::storage("failed to create data dir", err))?;
            if should_restrict_parent_dir(parent, parent_existed) {
                restrict_dir_permissions(parent)?;
            }
        }

        let conn = Connection::open(path)
            .map_err(|err| CoreError::storage("failed to open sqlite db", err))?;
        let store = Self::initialize(conn, Some(path.to_path_buf()), true)?;
        restrict_db_files(path)?;
        Ok(store)
    }

    /// Opens an in-memory SQLite database for deterministic unit tests.
    pub fn open_in_memory() -> Result<Self, CoreError> {
        let conn = Connection::open_in_memory()
            .map_err(|err| CoreError::storage("failed to open in-memory sqlite db", err))?;
        Self::initialize(conn, None, false)
    }

    fn initialize(
        mut conn: Connection,
        path: Option<PathBuf>,
        enable_wal: bool,
    ) -> Result<Self, CoreError> {
        conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))
            .map_err(|err| CoreError::Storage(format!("failed to set busy_timeout: {err}")))?;
        conn.pragma_update(None, "trusted_schema", "OFF")
            .map_err(|err| {
                CoreError::Storage(format!("failed to set trusted_schema=OFF: {err}"))
            })?;
        conn.pragma_update(None, "temp_store", "MEMORY")
            .map_err(|err| CoreError::Storage(format!("failed to set temp_store=MEMORY: {err}")))?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(|err| CoreError::Storage(format!("failed to enable foreign_keys: {err}")))?;
        if enable_wal {
            conn.pragma_update(None, "journal_mode", "WAL")
                .map_err(|err| CoreError::Storage(format!("failed to set WAL mode: {err}")))?;
            conn.pragma_update(None, "synchronous", "NORMAL")
                .map_err(|err| CoreError::Storage(format!("failed to set synchronous: {err}")))?;
        }

        apply_migrations(&mut conn)?;

        Ok(Self {
            conn: Mutex::new(conn),
            path,
        })
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, CoreError> {
        self.conn
            .lock()
            .map_err(|_| CoreError::Storage("sqlite mutex poisoned".to_owned()))
    }

    /// Verifies WAL mode, schema version, FTS5 readiness, and restrictive permissions.
    pub fn health_check(&self) -> Result<StoreHealth, CoreError> {
        let conn = self.lock_conn()?;
        let journal_mode: String = conn
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .map_err(|err| CoreError::Storage(format!("failed to query journal_mode: {err}")))?;

        let schema_version: u32 = conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |row| row.get(0),
            )
            .map_err(|err| CoreError::Storage(format!("failed to query schema_version: {err}")))?;

        let fts5_ready = conn
            .query_row("SELECT count(*) FROM session_events_fts", [], |row| {
                row.get::<_, i64>(0)
            })
            .is_ok();

        let permissions_restricted = match &self.path {
            Some(path) => is_file_owner_only(path)?,
            None => true,
        };

        Ok(StoreHealth {
            journal_mode,
            fts5_ready,
            schema_version,
            permissions_restricted,
        })
    }
}

fn should_restrict_parent_dir(parent: &Path, existed_before_open: bool) -> bool {
    if !existed_before_open {
        return true;
    }
    // Only tighten permissions on dedicated application directories (never chmod 0700
    // on pre-existing shared directories like `$HOME` or `/tmp` when `--db ~/custom.db`).
    parent
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name == "kat0-nexus")
}

#[cfg(unix)]
fn restrict_dir_permissions(dir: &Path) -> Result<(), CoreError> {
    use std::os::unix::fs::PermissionsExt;

    let perms = std::fs::Permissions::from_mode(0o700);
    std::fs::set_permissions(dir, perms).map_err(|err| {
        CoreError::Storage(format!(
            "failed to set 0700 permissions on '{}': {err}",
            dir.display()
        ))
    })
}

#[cfg(not(unix))]
fn restrict_dir_permissions(_dir: &Path) -> Result<(), CoreError> {
    Ok(())
}

#[cfg(unix)]
fn restrict_file_permissions(path: &Path) -> Result<(), CoreError> {
    use std::os::unix::fs::PermissionsExt;

    if path.exists() {
        let perms = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(path, perms).map_err(|err| {
            CoreError::Storage(format!(
                "failed to set 0600 permissions on '{}': {err}",
                path.display()
            ))
        })?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn restrict_file_permissions(_path: &Path) -> Result<(), CoreError> {
    Ok(())
}

fn restrict_db_files(db_path: &Path) -> Result<(), CoreError> {
    restrict_file_permissions(db_path)?;
    let mut wal = db_path.as_os_str().to_os_string();
    wal.push("-wal");
    restrict_file_permissions(Path::new(&wal))?;

    let mut shm = db_path.as_os_str().to_os_string();
    shm.push("-shm");
    restrict_file_permissions(Path::new(&shm))?;
    Ok(())
}

#[cfg(unix)]
fn is_file_owner_only(path: &Path) -> Result<bool, CoreError> {
    use std::os::unix::fs::PermissionsExt;

    let meta = std::fs::metadata(path).map_err(|err| {
        CoreError::Storage(format!(
            "failed to read metadata for '{}': {err}",
            path.display()
        ))
    })?;
    Ok((meta.permissions().mode() & 0o077) == 0)
}

#[cfg(not(unix))]
fn is_file_owner_only(_path: &Path) -> Result<bool, CoreError> {
    Ok(true)
}

fn map_event_row(row: &rusqlite::Row<'_>) -> Result<SessionEvent, CoreError> {
    let raw_id: i64 = row
        .get(0)
        .map_err(|err| CoreError::Storage(err.to_string()))?;
    let event_id = u64::try_from(raw_id)
        .map_err(|_| CoreError::Storage("negative event_id in database".to_owned()))?;
    let session_id: String = row
        .get(1)
        .map_err(|err| CoreError::Storage(err.to_string()))?;
    let turn_id: String = row
        .get(2)
        .map_err(|err| CoreError::Storage(err.to_string()))?;
    let runtime_id: String = row
        .get(3)
        .map_err(|err| CoreError::Storage(err.to_string()))?;
    let kind: String = row
        .get(4)
        .map_err(|err| CoreError::Storage(err.to_string()))?;
    let criticality: String = row
        .get(5)
        .map_err(|err| CoreError::Storage(err.to_string()))?;
    let content_hash: String = row
        .get(6)
        .map_err(|err| CoreError::Storage(err.to_string()))?;
    let content: String = row
        .get(7)
        .map_err(|err| CoreError::Storage(err.to_string()))?;
    let created_at_ms: i64 = row
        .get(8)
        .map_err(|err| CoreError::Storage(err.to_string()))?;
    let model_id: Option<String> = row
        .get(9)
        .map_err(|err| CoreError::Storage(err.to_string()))?;

    Ok(SessionEvent {
        event_id: EventId(event_id),
        session_id: SessionId::new(session_id)?,
        turn_id: TurnId::new(turn_id)?,
        runtime_id: RuntimeId::new(runtime_id)?,
        model_id,
        kind: EventKind::parse(&kind)?,
        criticality: Criticality::parse(&criticality)?,
        content_hash: ContentHash::from_hex(content_hash)?,
        content,
        created_at_ms,
    })
}

fn map_session_summary_row(row: &rusqlite::Row<'_>) -> Result<SessionSummary, CoreError> {
    let raw_id: String = row
        .get(0)
        .map_err(|err| CoreError::Storage(err.to_string()))?;
    let raw_ws: Option<String> = row
        .get(1)
        .map_err(|err| CoreError::Storage(err.to_string()))?;
    let title: Option<String> = row
        .get(2)
        .map_err(|err| CoreError::Storage(err.to_string()))?;
    let created_at_ms: i64 = row
        .get(3)
        .map_err(|err| CoreError::Storage(err.to_string()))?;
    let updated_at_ms: i64 = row
        .get(4)
        .map_err(|err| CoreError::Storage(err.to_string()))?;

    let workspace_root = match raw_ws {
        Some(path) => Some(CanonicalWorkspaceRoot::new(path)?),
        None => None,
    };

    Ok(SessionSummary {
        session_id: SessionId::new(raw_id)?,
        workspace_root,
        title,
        created_at_ms,
        updated_at_ms,
    })
}

impl SessionStore for SqliteStore {
    fn ensure_session(
        &self,
        session_id: &SessionId,
        workspace_root: Option<&CanonicalWorkspaceRoot>,
        created_at_ms: i64,
    ) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT OR IGNORE INTO sessions (session_id, workspace_root, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?3)",
            params![
                session_id.as_str(),
                workspace_root.map(CanonicalWorkspaceRoot::as_str),
                created_at_ms
            ],
        )
        .map_err(|err| CoreError::Storage(format!("failed to ensure session: {err}")))?;
        Ok(())
    }

    fn list_sessions(&self) -> Result<Vec<SessionId>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT session_id FROM sessions ORDER BY updated_at_ms DESC, session_id DESC",
            )
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        let mut rows = stmt
            .query([])
            .map_err(|err| CoreError::Storage(err.to_string()))?;

        let mut out = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|err| CoreError::Storage(err.to_string()))?
        {
            let raw: String = row
                .get(0)
                .map_err(|err| CoreError::Storage(err.to_string()))?;
            out.push(SessionId::new(raw)?);
        }
        Ok(out)
    }

    fn list_session_summaries(
        &self,
        workspace_filter: Option<&CanonicalWorkspaceRoot>,
        cursor: Option<&OpaqueListCursor>,
        limit: usize,
    ) -> Result<SessionListPage, CoreError> {
        let effective_limit = limit.clamp(1, MAX_LIST_PAGE_SIZE);
        let fetch_limit = i64::try_from(effective_limit.saturating_add(1))
            .map_err(|_| CoreError::Storage("session list limit overflow".to_owned()))?;

        let conn = self.lock_conn()?;
        let mut summaries = Vec::with_capacity(effective_limit.saturating_add(1));

        match (workspace_filter, cursor) {
            (Some(ws), None) => {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT session_id, workspace_root, title, created_at_ms, updated_at_ms
                         FROM sessions
                         WHERE workspace_root = ?1
                         ORDER BY updated_at_ms DESC, session_id DESC
                         LIMIT ?2",
                    )
                    .map_err(|err| CoreError::Storage(err.to_string()))?;
                let mut rows = stmt
                    .query(params![ws.as_str(), fetch_limit])
                    .map_err(|err| CoreError::Storage(err.to_string()))?;
                while let Some(row) = rows
                    .next()
                    .map_err(|err| CoreError::Storage(err.to_string()))?
                {
                    summaries.push(map_session_summary_row(row)?);
                }
            }
            (Some(ws), Some(cur)) => {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT session_id, workspace_root, title, created_at_ms, updated_at_ms
                         FROM sessions
                         WHERE workspace_root = ?1
                           AND (updated_at_ms < ?2 OR (updated_at_ms = ?2 AND session_id < ?3))
                         ORDER BY updated_at_ms DESC, session_id DESC
                         LIMIT ?4",
                    )
                    .map_err(|err| CoreError::Storage(err.to_string()))?;
                let mut rows = stmt
                    .query(params![
                        ws.as_str(),
                        cur.updated_at_ms,
                        cur.session_id.as_str(),
                        fetch_limit
                    ])
                    .map_err(|err| CoreError::Storage(err.to_string()))?;
                while let Some(row) = rows
                    .next()
                    .map_err(|err| CoreError::Storage(err.to_string()))?
                {
                    summaries.push(map_session_summary_row(row)?);
                }
            }
            (None, None) => {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT session_id, workspace_root, title, created_at_ms, updated_at_ms
                         FROM sessions
                         WHERE workspace_root IS NOT NULL
                         ORDER BY updated_at_ms DESC, session_id DESC
                         LIMIT ?1",
                    )
                    .map_err(|err| CoreError::Storage(err.to_string()))?;
                let mut rows = stmt
                    .query(params![fetch_limit])
                    .map_err(|err| CoreError::Storage(err.to_string()))?;
                while let Some(row) = rows
                    .next()
                    .map_err(|err| CoreError::Storage(err.to_string()))?
                {
                    summaries.push(map_session_summary_row(row)?);
                }
            }
            (None, Some(cur)) => {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT session_id, workspace_root, title, created_at_ms, updated_at_ms
                         FROM sessions
                         WHERE workspace_root IS NOT NULL
                           AND (updated_at_ms < ?1 OR (updated_at_ms = ?1 AND session_id < ?2))
                         ORDER BY updated_at_ms DESC, session_id DESC
                         LIMIT ?3",
                    )
                    .map_err(|err| CoreError::Storage(err.to_string()))?;
                let mut rows = stmt
                    .query(params![
                        cur.updated_at_ms,
                        cur.session_id.as_str(),
                        fetch_limit
                    ])
                    .map_err(|err| CoreError::Storage(err.to_string()))?;
                while let Some(row) = rows
                    .next()
                    .map_err(|err| CoreError::Storage(err.to_string()))?
                {
                    summaries.push(map_session_summary_row(row)?);
                }
            }
        }

        let has_more = summaries.len() > effective_limit;
        if has_more {
            summaries.truncate(effective_limit);
        }
        let next_cursor = if has_more {
            summaries.last().map(|last| OpaqueListCursor {
                updated_at_ms: last.updated_at_ms,
                session_id: last.session_id.clone(),
            })
        } else {
            None
        };

        Ok(SessionListPage {
            sessions: summaries,
            next_cursor,
        })
    }

    fn get_session_summary(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<SessionSummary>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT session_id, workspace_root, title, created_at_ms, updated_at_ms
                 FROM sessions
                 WHERE session_id = ?1",
            )
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        let mut rows = stmt
            .query(params![session_id.as_str()])
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        match rows
            .next()
            .map_err(|err| CoreError::Storage(err.to_string()))?
        {
            Some(row) => Ok(Some(map_session_summary_row(row)?)),
            None => Ok(None),
        }
    }

    fn update_session_title(
        &self,
        session_id: &SessionId,
        title: &SessionTitle,
        updated_at_ms: i64,
    ) -> Result<bool, CoreError> {
        let conn = self.lock_conn()?;
        let changed = conn
            .execute(
                "UPDATE sessions
                 SET title = ?2,
                     updated_at_ms = CASE WHEN updated_at_ms < ?3 THEN ?3 ELSE updated_at_ms END
                 WHERE session_id = ?1",
                params![session_id.as_str(), title.as_str(), updated_at_ms],
            )
            .map_err(|err| CoreError::Storage(format!("failed to update session title: {err}")))?;
        Ok(changed > 0)
    }

    fn touch_session_updated_at(
        &self,
        session_id: &SessionId,
        updated_at_ms: i64,
    ) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE sessions
             SET updated_at_ms = CASE WHEN updated_at_ms < ?2 THEN ?2 ELSE updated_at_ms END
             WHERE session_id = ?1",
            params![session_id.as_str(), updated_at_ms],
        )
        .map_err(|err| CoreError::Storage(format!("failed to touch session updated_at: {err}")))?;
        Ok(())
    }

    fn fork_session(
        &self,
        source_session_id: &SessionId,
        new_session_id: &SessionId,
        up_to_event_id: Option<EventId>,
        new_workspace_root: Option<&CanonicalWorkspaceRoot>,
        created_at_ms: i64,
    ) -> Result<usize, CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(|err| {
            CoreError::Storage(format!("failed to begin fork transaction: {err}"))
        })?;

        let source_row: Option<(Option<String>, Option<String>)> = tx
            .query_row(
                "SELECT workspace_root, title FROM sessions WHERE session_id = ?1",
                params![source_session_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|err| CoreError::Storage(format!("failed to lookup source session: {err}")))?;

        let Some((source_ws, source_title)) = source_row else {
            return Err(CoreError::InvalidIdentifier {
                kind: "SessionId",
                reason: "source session does not exist",
            });
        };

        let target_ws = new_workspace_root
            .map(|r| r.as_str().to_owned())
            .or(source_ws);
        let fork_title = source_title
            .as_deref()
            .and_then(|t| SessionTitle::from_prompt(&format!("Fork: {t}")))
            .map(|t| t.as_str().to_owned());

        tx.execute(
            "INSERT INTO sessions (session_id, workspace_root, title, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?4)",
            params![
                new_session_id.as_str(),
                target_ws.as_deref(),
                fork_title.as_deref(),
                created_at_ms,
            ],
        )
        .map_err(|err| CoreError::Storage(format!("failed to insert forked session: {err}")))?;

        let copied_events = match up_to_event_id {
            Some(max_id) => {
                let bound = i64::try_from(max_id.0)
                    .map_err(|_| CoreError::Storage("up_to_event_id overflow".to_owned()))?;
                tx.execute(
                    "INSERT INTO session_events
                        (session_id, turn_id, runtime_id, model_id, kind, criticality, content_hash, content, created_at_ms)
                     SELECT ?1, turn_id, runtime_id, model_id, kind, criticality, content_hash, content, created_at_ms
                     FROM session_events
                     WHERE session_id = ?2 AND event_id <= ?3
                     ORDER BY event_id ASC",
                    params![new_session_id.as_str(), source_session_id.as_str(), bound],
                )
                .map_err(|err| CoreError::Storage(format!("failed to copy forked events: {err}")))?
            }
            None => tx
                .execute(
                    "INSERT INTO session_events
                        (session_id, turn_id, runtime_id, model_id, kind, criticality, content_hash, content, created_at_ms)
                     SELECT ?1, turn_id, runtime_id, model_id, kind, criticality, content_hash, content, created_at_ms
                     FROM session_events
                     WHERE session_id = ?2
                     ORDER BY event_id ASC",
                    params![new_session_id.as_str(), source_session_id.as_str()],
                )
                .map_err(|err| CoreError::Storage(format!("failed to copy forked events: {err}")))?,
        };

        // Copy structured `task_state` while intentionally NOT cloning
        // `runtime_sessions` or `checkpoints` (clean conservative handoff).
        tx.execute(
            "INSERT INTO task_state (task_id, session_id, title, status, updated_at_ms)
             SELECT task_id, ?1, title, status, updated_at_ms
             FROM task_state
             WHERE session_id = ?2",
            params![new_session_id.as_str(), source_session_id.as_str()],
        )
        .map_err(|err| CoreError::Storage(format!("failed to copy forked task_state: {err}")))?;

        tx.commit().map_err(|err| {
            CoreError::Storage(format!("failed to commit fork transaction: {err}"))
        })?;

        Ok(copied_events)
    }

    fn set_session_parent(
        &self,
        child_session_id: &SessionId,
        parent_session_id: &SessionId,
    ) -> Result<(), CoreError> {
        if child_session_id == parent_session_id {
            return Err(CoreError::Storage(
                "session cannot be its own parent".to_owned(),
            ));
        }
        let conn = self.lock_conn()?;
        let updated = conn
            .execute(
                "UPDATE sessions SET parent_session_id = ?1 WHERE session_id = ?2",
                params![parent_session_id.as_str(), child_session_id.as_str()],
            )
            .map_err(|err| CoreError::Storage(format!("failed to set session parent: {err}")))?;
        if updated == 0 {
            return Err(CoreError::Storage(format!(
                "child session '{}' does not exist",
                child_session_id.as_str()
            )));
        }
        Ok(())
    }

    fn list_child_sessions(
        &self,
        parent_session_id: &SessionId,
    ) -> Result<Vec<SessionId>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT session_id
                 FROM sessions
                 WHERE parent_session_id = ?1
                 ORDER BY created_at_ms ASC, session_id ASC",
            )
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        let rows = stmt
            .query_map(params![parent_session_id.as_str()], |row| {
                row.get::<_, String>(0)
            })
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        let mut out = Vec::new();
        for raw in rows {
            let sid = raw.map_err(|err| CoreError::Storage(err.to_string()))?;
            out.push(SessionId::new(sid)?);
        }
        Ok(out)
    }

    fn append_event(&self, event: &NewSessionEvent) -> Result<SessionEvent, CoreError> {
        let conn = self.lock_conn()?;
        let content_hash = ContentHash::from_bytes(event.content.as_bytes());
        conn.execute(
            "INSERT INTO session_events
                (session_id, turn_id, runtime_id, model_id, kind, criticality, content_hash, content, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                event.session_id.as_str(),
                event.turn_id.as_str(),
                event.runtime_id.as_str(),
                event.model_id.as_deref(),
                event.kind.as_str(),
                event.criticality.as_str(),
                content_hash.as_str(),
                &event.content,
                event.created_at_ms,
            ],
        )
        .map_err(|err| CoreError::Storage(format!("failed to append event: {err}")))?;

        let raw_id = conn.last_insert_rowid();
        let event_id = u64::try_from(raw_id)
            .map_err(|_| CoreError::Storage("negative last_insert_rowid".to_owned()))?;

        conn.execute(
            "UPDATE sessions
             SET updated_at_ms = CASE WHEN updated_at_ms < ?2 THEN ?2 ELSE updated_at_ms END
             WHERE session_id = ?1",
            params![event.session_id.as_str(), event.created_at_ms],
        )
        .map_err(|err| CoreError::Storage(format!("failed to update session timestamp: {err}")))?;

        Ok(SessionEvent {
            event_id: EventId(event_id),
            session_id: event.session_id.clone(),
            turn_id: event.turn_id.clone(),
            runtime_id: event.runtime_id.clone(),
            model_id: event.model_id.clone(),
            kind: event.kind,
            criticality: event.criticality,
            content_hash,
            content: event.content.clone(),
            created_at_ms: event.created_at_ms,
        })
    }

    fn list_events_after(
        &self,
        session_id: &SessionId,
        after_event_id: Option<EventId>,
    ) -> Result<Vec<SessionEvent>, CoreError> {
        let conn = self.lock_conn()?;
        let threshold = i64::try_from(after_event_id.map(|id| id.0).unwrap_or(0))
            .map_err(|_| CoreError::Storage("event_id overflow".to_owned()))?;

        let mut stmt = conn
            .prepare_cached(
                "SELECT event_id, session_id, turn_id, runtime_id, kind, criticality,
                        content_hash, content, created_at_ms, model_id
                 FROM session_events
                 WHERE session_id = ?1 AND event_id > ?2
                 ORDER BY event_id ASC
                 LIMIT ?3",
            )
            .map_err(|err| CoreError::Storage(err.to_string()))?;

        let mut rows = stmt
            .query(params![
                session_id.as_str(),
                threshold,
                MAX_LIST_EVENTS_LIMIT
            ])
            .map_err(|err| CoreError::Storage(err.to_string()))?;

        let mut out = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|err| CoreError::Storage(err.to_string()))?
        {
            out.push(map_event_row(row)?);
        }
        Ok(out)
    }

    fn search_events(
        &self,
        session_id: &SessionId,
        query: &str,
        limit: usize,
        max_event_id: Option<EventId>,
    ) -> Result<Vec<SessionEvent>, CoreError> {
        let Some((strict_query, broad_query)) = build_fts5_queries(query) else {
            return Ok(Vec::new());
        };
        if limit == 0 {
            return Ok(Vec::new());
        }

        let conn = self.lock_conn()?;
        let candidate_cap = i64::try_from(limit.saturating_mul(4).clamp(10, 40))
            .map_err(|_| CoreError::Storage("search limit overflow".to_owned()))?;
        let max_id_bound = match max_event_id {
            Some(id) => Some(
                i64::try_from(id.0)
                    .map_err(|_| CoreError::Storage("max_event_id overflow".to_owned()))?,
            ),
            None => None,
        };

        let max_session_event_id: f64 = conn
            .query_row(
                "SELECT COALESCE(MAX(event_id), 1) FROM session_events WHERE session_id = ?1",
                params![session_id.as_str()],
                |row| row.get::<_, i64>(0),
            )
            .map_err(|err| CoreError::Storage(err.to_string()))?
            .max(1) as f64;

        let mut candidates: std::collections::HashMap<u64, (SessionEvent, f64)> =
            std::collections::HashMap::new();

        if let Some(strict) = &strict_query {
            collect_fts5_candidates(
                &conn,
                &Fts5CandidateQuery {
                    session_id,
                    fts_match: strict,
                    max_id_bound,
                    candidate_cap,
                    max_session_event_id,
                    strict_bonus: 0.60,
                },
                &mut candidates,
            )?;
        }

        collect_fts5_candidates(
            &conn,
            &Fts5CandidateQuery {
                session_id,
                fts_match: &broad_query,
                max_id_bound,
                candidate_cap,
                max_session_event_id,
                strict_bonus: 0.0,
            },
            &mut candidates,
        )?;

        let mut ranked: Vec<(SessionEvent, f64)> = candidates.into_values().collect();
        ranked.sort_by(|a, b| {
            b.1.total_cmp(&a.1)
                .then_with(|| b.0.event_id.0.cmp(&a.0.event_id.0))
        });
        ranked.truncate(limit);
        Ok(ranked.into_iter().map(|(ev, _)| ev).collect())
    }

    fn session_references_blob(
        &self,
        session_id: &SessionId,
        blob_hash: &ContentHash,
    ) -> Result<bool, CoreError> {
        let conn = self.lock_conn()?;
        let marker = format!("payload_ref:{}", blob_hash.as_str());
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1
                 FROM session_events
                 WHERE session_id = ?1 AND instr(content, ?2) > 0
                 LIMIT 1",
                params![session_id.as_str(), marker],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        Ok(found.is_some())
    }

    fn get_checkpoint(
        &self,
        session_id: &SessionId,
        runtime_id: &RuntimeId,
    ) -> Result<Option<Checkpoint>, CoreError> {
        let conn = self.lock_conn()?;
        let row: Option<(i64, i64)> = conn
            .query_row(
                "SELECT last_confirmed_event_id, updated_at_ms
                 FROM checkpoints
                 WHERE session_id = ?1 AND runtime_id = ?2",
                params![session_id.as_str(), runtime_id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|err| CoreError::Storage(err.to_string()))?;

        match row {
            None => Ok(None),
            Some((raw_event_id, updated_at_ms)) => {
                let id = u64::try_from(raw_event_id)
                    .map_err(|_| CoreError::Storage("negative checkpoint event_id".to_owned()))?;
                Ok(Some(Checkpoint {
                    session_id: session_id.clone(),
                    runtime_id: runtime_id.clone(),
                    last_confirmed_event_id: EventId(id),
                    updated_at_ms,
                }))
            }
        }
    }

    fn set_checkpoint(&self, checkpoint: &Checkpoint) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        let event_id_i64 = i64::try_from(checkpoint.last_confirmed_event_id.0)
            .map_err(|_| CoreError::Storage("checkpoint event_id overflow".to_owned()))?;
        conn.execute(
            "INSERT INTO checkpoints (session_id, runtime_id, last_confirmed_event_id, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(session_id, runtime_id) DO UPDATE SET
                 last_confirmed_event_id = excluded.last_confirmed_event_id,
                 updated_at_ms = excluded.updated_at_ms",
            params![
                checkpoint.session_id.as_str(),
                checkpoint.runtime_id.as_str(),
                event_id_i64,
                checkpoint.updated_at_ms
            ],
        )
        .map_err(|err| CoreError::Storage(format!("failed to persist checkpoint: {err}")))?;
        Ok(())
    }

    fn set_workspace_trust(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        scope: TrustScope,
        updated_at_ms: i64,
    ) -> Result<(), CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        tx.execute(
            "INSERT INTO workspace_policies (workspace_root, scope, updated_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(workspace_root) DO UPDATE SET
                 scope = excluded.scope,
                 updated_at_ms = excluded.updated_at_ms",
            params![workspace_root.as_str(), scope.as_str(), updated_at_ms],
        )
        .map_err(|err| CoreError::Storage(err.to_string()))?;
        tx.execute(
            "INSERT INTO permission_audit (workspace_root, action, scope, recorded_at_ms)
             VALUES (?1, 'grant', ?2, ?3)",
            params![workspace_root.as_str(), scope.as_str(), updated_at_ms],
        )
        .map_err(|err| CoreError::Storage(err.to_string()))?;
        tx.commit()
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        Ok(())
    }

    fn get_workspace_trust(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
    ) -> Result<Option<WorkspaceTrustRecord>, CoreError> {
        let conn = self.lock_conn()?;
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT scope, updated_at_ms
                 FROM workspace_policies
                 WHERE workspace_root = ?1",
                params![workspace_root.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|err| CoreError::Storage(err.to_string()))?;

        match row {
            None => Ok(None),
            Some((raw_scope, updated_at_ms)) => Ok(Some(WorkspaceTrustRecord {
                workspace_root: workspace_root.clone(),
                scope: TrustScope::parse(&raw_scope)?,
                updated_at_ms,
            })),
        }
    }

    fn list_workspace_trusts(&self) -> Result<Vec<WorkspaceTrustRecord>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT workspace_root, scope, updated_at_ms
                 FROM workspace_policies
                 ORDER BY workspace_root ASC",
            )
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        let mut rows = stmt
            .query([])
            .map_err(|err| CoreError::Storage(err.to_string()))?;

        let mut out = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|err| CoreError::Storage(err.to_string()))?
        {
            let root: String = row
                .get(0)
                .map_err(|err| CoreError::Storage(err.to_string()))?;
            let scope: String = row
                .get(1)
                .map_err(|err| CoreError::Storage(err.to_string()))?;
            let updated_at_ms: i64 = row
                .get(2)
                .map_err(|err| CoreError::Storage(err.to_string()))?;
            out.push(WorkspaceTrustRecord {
                workspace_root: CanonicalWorkspaceRoot::new(root)?,
                scope: TrustScope::parse(&scope)?,
                updated_at_ms,
            });
        }
        Ok(out)
    }

    fn revoke_workspace_trust(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        revoked_at_ms: i64,
    ) -> Result<bool, CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        let deleted = tx
            .execute(
                "DELETE FROM workspace_policies WHERE workspace_root = ?1",
                params![workspace_root.as_str()],
            )
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        if deleted > 0 {
            tx.execute(
                "INSERT INTO permission_audit (workspace_root, action, scope, recorded_at_ms)
                 VALUES (?1, 'revoke', 'denied', ?2)",
                params![workspace_root.as_str(), revoked_at_ms],
            )
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        }
        tx.commit()
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        Ok(deleted > 0)
    }

    fn get_cached_catalog(
        &self,
        runtime_id: &RuntimeId,
    ) -> Result<Option<CachedCatalogRecord>, CoreError> {
        let conn = self.lock_conn()?;
        let row: Option<(String, String, i64, i64)> = conn
            .query_row(
                "SELECT binary_version, models_json, cached_at_ms, ttl_secs
                 FROM model_cache
                 WHERE runtime_id = ?1",
                params![runtime_id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|err| CoreError::Storage(err.to_string()))?;

        match row {
            None => Ok(None),
            Some((binary_version, models_json, cached_at_ms, raw_ttl)) => {
                let ttl_secs = u64::try_from(raw_ttl)
                    .map_err(|_| CoreError::Storage("negative ttl_secs in model_cache".into()))?;
                Ok(Some(CachedCatalogRecord {
                    runtime_id: runtime_id.clone(),
                    binary_version,
                    models_json,
                    cached_at_ms,
                    ttl_secs,
                }))
            }
        }
    }

    fn put_cached_catalog(&self, record: &CachedCatalogRecord) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        let ttl_i64 = i64::try_from(record.ttl_secs)
            .map_err(|_| CoreError::Storage("ttl_secs overflow".to_owned()))?;
        conn.execute(
            "INSERT INTO model_cache (runtime_id, binary_version, models_json, cached_at_ms, ttl_secs)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(runtime_id) DO UPDATE SET
                 binary_version = excluded.binary_version,
                 models_json = excluded.models_json,
                 cached_at_ms = excluded.cached_at_ms,
                 ttl_secs = excluded.ttl_secs",
            params![
                record.runtime_id.as_str(),
                &record.binary_version,
                &record.models_json,
                record.cached_at_ms,
                ttl_i64
            ],
        )
        .map_err(|err| CoreError::Storage(format!("failed to persist model_cache: {err}")))?;
        Ok(())
    }

    fn upsert_runtime_session(
        &self,
        session_id: &SessionId,
        handle: &NativeSessionHandle,
        status: RuntimeSessionStatus,
        updated_at_ms: i64,
    ) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO runtime_sessions (session_id, runtime_id, native_session_id, status, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(session_id, runtime_id) DO UPDATE SET
                 native_session_id = excluded.native_session_id,
                 status = excluded.status,
                 updated_at_ms = excluded.updated_at_ms",
            params![
                session_id.as_str(),
                handle.runtime_id.as_str(),
                &handle.native_session_id,
                status.as_str(),
                updated_at_ms
            ],
        )
        .map_err(|err| CoreError::storage("failed to upsert runtime_session", err))?;
        Ok(())
    }

    fn get_runtime_session(
        &self,
        session_id: &SessionId,
        runtime_id: &RuntimeId,
    ) -> Result<Option<NativeSessionHandle>, CoreError> {
        let conn = self.lock_conn()?;
        let native_id: Option<String> = conn
            .query_row(
                "SELECT native_session_id
                 FROM runtime_sessions
                 WHERE session_id = ?1 AND runtime_id = ?2",
                params![session_id.as_str(), runtime_id.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|err| CoreError::Storage(err.to_string()))?;

        Ok(native_id.map(|native_session_id| NativeSessionHandle {
            runtime_id: runtime_id.clone(),
            native_session_id,
        }))
    }

    fn list_runtime_sessions(
        &self,
        session_id: &SessionId,
    ) -> Result<Vec<(NativeSessionHandle, RuntimeSessionStatus)>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT runtime_id, native_session_id, status
                 FROM runtime_sessions
                 WHERE session_id = ?1
                 ORDER BY runtime_id ASC",
            )
            .map_err(|err| CoreError::storage("failed to prepare list_runtime_sessions", err))?;
        let mut rows = stmt
            .query(params![session_id.as_str()])
            .map_err(|err| CoreError::storage("failed to query list_runtime_sessions", err))?;

        let mut out = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|err| CoreError::storage("failed to read runtime_session row", err))?
        {
            let rt: String = row
                .get(0)
                .map_err(|e| CoreError::storage("failed to read runtime_id", e))?;
            let native_session_id: String = row
                .get(1)
                .map_err(|e| CoreError::storage("failed to read native_session_id", e))?;
            let status_raw: String = row
                .get(2)
                .map_err(|e| CoreError::storage("failed to read runtime_session status", e))?;
            out.push((
                NativeSessionHandle {
                    runtime_id: RuntimeId::new(rt)?,
                    native_session_id,
                },
                RuntimeSessionStatus::parse(&status_raw)?,
            ));
        }
        Ok(out)
    }

    fn list_checkpoints(&self, session_id: &SessionId) -> Result<Vec<Checkpoint>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT runtime_id, last_confirmed_event_id, updated_at_ms
                 FROM checkpoints
                 WHERE session_id = ?1
                 ORDER BY runtime_id ASC",
            )
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        let mut rows = stmt
            .query(params![session_id.as_str()])
            .map_err(|err| CoreError::Storage(err.to_string()))?;

        let mut out = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|err| CoreError::Storage(err.to_string()))?
        {
            let rt: String = row.get(0).map_err(|e| CoreError::Storage(e.to_string()))?;
            let raw_id: i64 = row.get(1).map_err(|e| CoreError::Storage(e.to_string()))?;
            let updated_at_ms: i64 = row.get(2).map_err(|e| CoreError::Storage(e.to_string()))?;
            let id = u64::try_from(raw_id)
                .map_err(|_| CoreError::Storage("negative checkpoint event_id".to_owned()))?;
            out.push(Checkpoint {
                session_id: session_id.clone(),
                runtime_id: RuntimeId::new(rt)?,
                last_confirmed_event_id: EventId(id),
                updated_at_ms,
            });
        }
        Ok(out)
    }

    fn get_session_workspace(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<CanonicalWorkspaceRoot>, CoreError> {
        let conn = self.lock_conn()?;
        let raw: Option<Option<String>> = conn
            .query_row(
                "SELECT workspace_root FROM sessions WHERE session_id = ?1",
                params![session_id.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|err| CoreError::Storage(err.to_string()))?;

        match raw.flatten() {
            None => Ok(None),
            Some(path) => CanonicalWorkspaceRoot::new(path).map(Some),
        }
    }

    fn upsert_task(&self, task: &TaskItem) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO task_state (task_id, session_id, title, status, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(session_id, task_id) DO UPDATE SET
                 title = excluded.title,
                 status = excluded.status,
                 updated_at_ms = excluded.updated_at_ms",
            params![
                &task.task_id,
                task.session_id.as_str(),
                &task.title,
                task.status.as_str(),
                task.updated_at_ms,
            ],
        )
        .map_err(|err| CoreError::Storage(format!("failed to upsert task_state: {err}")))?;
        Ok(())
    }

    fn list_tasks(&self, session_id: &SessionId) -> Result<Vec<TaskItem>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT task_id, title, status, updated_at_ms
                 FROM task_state
                 WHERE session_id = ?1
                 ORDER BY updated_at_ms ASC, task_id ASC",
            )
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        let mut rows = stmt
            .query(params![session_id.as_str()])
            .map_err(|err| CoreError::Storage(err.to_string()))?;

        let mut out = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|err| CoreError::Storage(err.to_string()))?
        {
            let task_id: String = row.get(0).map_err(|e| CoreError::Storage(e.to_string()))?;
            let title: String = row.get(1).map_err(|e| CoreError::Storage(e.to_string()))?;
            let status_raw: String = row.get(2).map_err(|e| CoreError::Storage(e.to_string()))?;
            let updated_at_ms: i64 = row.get(3).map_err(|e| CoreError::Storage(e.to_string()))?;
            out.push(TaskItem {
                task_id,
                session_id: session_id.clone(),
                title,
                status: TaskStatus::parse(&status_raw)?,
                updated_at_ms,
            });
        }
        Ok(out)
    }

    fn record_workspace_snapshot(
        &self,
        snapshot: &WorkspaceSnapshot,
    ) -> Result<WorkspaceSnapshot, CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO workspace_snapshots
                (session_id, turn_id, git_head, git_status_summary, diff_stat, content_hash, recorded_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                snapshot.session_id.as_str(),
                snapshot.turn_id.as_str(),
                snapshot.git_head.as_deref(),
                &snapshot.git_status_summary,
                &snapshot.diff_stat,
                snapshot.content_hash.as_str(),
                snapshot.recorded_at_ms,
            ],
        )
        .map_err(|err| CoreError::Storage(format!("failed to record workspace_snapshot: {err}")))?;

        let raw_id = conn.last_insert_rowid();
        let snapshot_id = u64::try_from(raw_id)
            .map_err(|_| CoreError::Storage("negative snapshot_id".to_owned()))?;
        let mut saved = snapshot.clone();
        saved.snapshot_id = Some(snapshot_id);
        Ok(saved)
    }

    fn latest_workspace_snapshot(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<WorkspaceSnapshot>, CoreError> {
        let conn = self.lock_conn()?;
        type SnapRow = (i64, String, Option<String>, String, String, String, i64);
        let row: Option<SnapRow> = conn
            .query_row(
                "SELECT snapshot_id, turn_id, git_head, git_status_summary, diff_stat, content_hash, recorded_at_ms
                 FROM workspace_snapshots
                 WHERE session_id = ?1
                 ORDER BY snapshot_id DESC
                 LIMIT 1",
                params![session_id.as_str()],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()
            .map_err(|err| CoreError::Storage(err.to_string()))?;

        match row {
            None => Ok(None),
            Some((
                raw_id,
                turn_id,
                git_head,
                git_status_summary,
                diff_stat,
                hash,
                recorded_at_ms,
            )) => {
                let snapshot_id = u64::try_from(raw_id)
                    .map_err(|_| CoreError::Storage("negative snapshot_id".to_owned()))?;
                Ok(Some(WorkspaceSnapshot {
                    snapshot_id: Some(snapshot_id),
                    session_id: session_id.clone(),
                    turn_id: TurnId::new(turn_id)?,
                    git_head,
                    git_status_summary,
                    diff_stat,
                    content_hash: ContentHash::from_hex(hash)?,
                    recorded_at_ms,
                }))
            }
        }
    }

    fn put_payload_blob(&self, blob: &PayloadBlob) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        let byte_len = i64::try_from(blob.content_bytes.len())
            .map_err(|_| CoreError::Storage("payload blob length overflow".to_owned()))?;
        conn.execute(
            "INSERT OR IGNORE INTO payload_blobs (blob_hash, content_bytes, byte_len, created_at_ms)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                blob.blob_hash.as_str(),
                &blob.content_bytes,
                byte_len,
                blob.created_at_ms,
            ],
        )
        .map_err(|err| CoreError::Storage(format!("failed to store payload_blob: {err}")))?;
        Ok(())
    }

    fn get_payload_blob(&self, blob_hash: &ContentHash) -> Result<Option<PayloadBlob>, CoreError> {
        let conn = self.lock_conn()?;
        let row: Option<(Vec<u8>, i64)> = conn
            .query_row(
                "SELECT content_bytes, created_at_ms
                 FROM payload_blobs
                 WHERE blob_hash = ?1",
                params![blob_hash.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|err| CoreError::Storage(err.to_string()))?;

        Ok(row.map(|(content_bytes, created_at_ms)| PayloadBlob {
            blob_hash: blob_hash.clone(),
            content_bytes,
            created_at_ms,
        }))
    }

    fn set_mcp_tool_grant(&self, grant: &McpToolGrant) -> Result<(), CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|err| CoreError::Storage(format!("failed to begin grant tx: {err}")))?;
        tx.execute(
            "INSERT INTO mcp_tool_grants (workspace_root, tool_name, decision, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(workspace_root, tool_name) DO UPDATE SET
                 decision = excluded.decision,
                 updated_at_ms = excluded.updated_at_ms",
            params![
                grant.workspace_root.as_str(),
                &grant.tool_name,
                grant.decision.as_str(),
                grant.updated_at_ms,
            ],
        )
        .map_err(|err| CoreError::Storage(format!("failed to upsert mcp_tool_grant: {err}")))?;
        tx.execute(
            "INSERT INTO permission_audit (workspace_root, action, scope, recorded_at_ms)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                grant.workspace_root.as_str(),
                format!("mcp_grant:{}", grant.tool_name),
                grant.decision.as_str(),
                grant.updated_at_ms,
            ],
        )
        .map_err(|err| CoreError::Storage(format!("failed to audit mcp_tool_grant: {err}")))?;
        tx.commit()
            .map_err(|err| CoreError::Storage(format!("failed to commit grant tx: {err}")))?;
        Ok(())
    }

    fn get_mcp_tool_grant(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        tool_name: &str,
    ) -> Result<Option<McpToolGrant>, CoreError> {
        let conn = self.lock_conn()?;
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT decision, updated_at_ms
                 FROM mcp_tool_grants
                 WHERE workspace_root = ?1 AND tool_name = ?2",
                params![workspace_root.as_str(), tool_name],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|err| CoreError::Storage(err.to_string()))?;

        match row {
            None => Ok(None),
            Some((raw_decision, updated_at_ms)) => Ok(Some(McpToolGrant {
                workspace_root: workspace_root.clone(),
                tool_name: tool_name.to_owned(),
                decision: PermissionDecision::parse(&raw_decision)?,
                updated_at_ms,
            })),
        }
    }

    fn list_mcp_tool_grants(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
    ) -> Result<Vec<McpToolGrant>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT tool_name, decision, updated_at_ms
                 FROM mcp_tool_grants
                 WHERE workspace_root = ?1
                 ORDER BY tool_name ASC",
            )
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        let mut rows = stmt
            .query(params![workspace_root.as_str()])
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        let mut out = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|err| CoreError::Storage(err.to_string()))?
        {
            let tool_name: String = row.get(0).map_err(|e| CoreError::Storage(e.to_string()))?;
            let decision_raw: String = row.get(1).map_err(|e| CoreError::Storage(e.to_string()))?;
            let updated_at_ms: i64 = row.get(2).map_err(|e| CoreError::Storage(e.to_string()))?;
            out.push(McpToolGrant {
                workspace_root: workspace_root.clone(),
                tool_name,
                decision: PermissionDecision::parse(&decision_raw)?,
                updated_at_ms,
            });
        }
        Ok(out)
    }

    fn revoke_mcp_tool_grant(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        tool_name: &str,
        revoked_at_ms: i64,
    ) -> Result<bool, CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|err| CoreError::Storage(format!("failed to begin revoke tx: {err}")))?;
        let removed = tx
            .execute(
                "DELETE FROM mcp_tool_grants
                 WHERE workspace_root = ?1 AND tool_name = ?2",
                params![workspace_root.as_str(), tool_name],
            )
            .map_err(|err| CoreError::Storage(format!("failed to revoke mcp_tool_grant: {err}")))?;
        if removed > 0 {
            tx.execute(
                "INSERT INTO permission_audit (workspace_root, action, scope, recorded_at_ms)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    workspace_root.as_str(),
                    format!("mcp_revoke:{tool_name}"),
                    "revoked",
                    revoked_at_ms,
                ],
            )
            .map_err(|err| {
                CoreError::Storage(format!("failed to audit mcp_tool_grant revoke: {err}"))
            })?;
        }
        tx.commit()
            .map_err(|err| CoreError::Storage(format!("failed to commit revoke tx: {err}")))?;
        Ok(removed > 0)
    }

    fn revoke_all_mcp_tool_grants(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        revoked_at_ms: i64,
    ) -> Result<usize, CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|err| CoreError::Storage(format!("failed to begin revoke_all tx: {err}")))?;
        let removed = tx
            .execute(
                "DELETE FROM mcp_tool_grants WHERE workspace_root = ?1",
                params![workspace_root.as_str()],
            )
            .map_err(|err| {
                CoreError::Storage(format!("failed to revoke all mcp_tool_grants: {err}"))
            })?;
        if removed > 0 {
            tx.execute(
                "INSERT INTO permission_audit (workspace_root, action, scope, recorded_at_ms)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    workspace_root.as_str(),
                    "mcp_revoke_all",
                    "revoked",
                    revoked_at_ms,
                ],
            )
            .map_err(|err| CoreError::Storage(format!("failed to audit mcp_revoke_all: {err}")))?;
        }
        tx.commit()
            .map_err(|err| CoreError::Storage(format!("failed to commit revoke_all tx: {err}")))?;
        Ok(removed)
    }

    fn record_permission_audit(&self, record: &PermissionAuditRecord) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO permission_audit (workspace_root, action, scope, recorded_at_ms)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                record.workspace_root.as_str(),
                &record.action,
                &record.scope,
                record.recorded_at_ms,
            ],
        )
        .map_err(|err| CoreError::Storage(format!("failed to record permission_audit: {err}")))?;
        Ok(())
    }

    fn list_permission_audit(
        &self,
        workspace_root: Option<&CanonicalWorkspaceRoot>,
        limit: usize,
    ) -> Result<Vec<PermissionAuditRecord>, CoreError> {
        let conn = self.lock_conn()?;
        let cap = i64::try_from(limit.max(1)).unwrap_or(100);
        let mut out = Vec::new();
        if let Some(root) = workspace_root {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT audit_id, workspace_root, action, scope, recorded_at_ms
                     FROM permission_audit
                     WHERE workspace_root = ?1
                     ORDER BY audit_id DESC
                     LIMIT ?2",
                )
                .map_err(|err| CoreError::Storage(err.to_string()))?;
            let mut rows = stmt
                .query(params![root.as_str(), cap])
                .map_err(|err| CoreError::Storage(err.to_string()))?;
            while let Some(row) = rows
                .next()
                .map_err(|err| CoreError::Storage(err.to_string()))?
            {
                out.push(parse_audit_row(row)?);
            }
        } else {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT audit_id, workspace_root, action, scope, recorded_at_ms
                     FROM permission_audit
                     ORDER BY audit_id DESC
                     LIMIT ?1",
                )
                .map_err(|err| CoreError::Storage(err.to_string()))?;
            let mut rows = stmt
                .query(params![cap])
                .map_err(|err| CoreError::Storage(err.to_string()))?;
            while let Some(row) = rows
                .next()
                .map_err(|err| CoreError::Storage(err.to_string()))?
            {
                out.push(parse_audit_row(row)?);
            }
        }
        Ok(out)
    }

    fn record_token_metric(&self, metric: &TokenMetricRecord) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        let to_i64 = |val: usize, label: &str| -> Result<i64, CoreError> {
            i64::try_from(val).map_err(|_| CoreError::Storage(format!("{label} overflow")))
        };
        let to_opt_i64 = |val: Option<u64>, label: &str| -> Result<Option<i64>, CoreError> {
            val.map(|v| {
                i64::try_from(v).map_err(|_| CoreError::Storage(format!("{label} overflow")))
            })
            .transpose()
        };
        let compression_ms = i64::try_from(metric.compression_ms)
            .map_err(|_| CoreError::Storage("compression_ms overflow".to_owned()))?;

        conn.execute(
            "INSERT INTO token_metrics (
                session_id, runtime_id, turn_id,
                estimated_original_bytes, estimated_final_bytes,
                estimated_original_tokens, estimated_final_tokens,
                baseline_full_history_tokens, checkpoint_saved_tokens,
                dedup_saved_tokens, fts5_and_ref_saved_tokens,
                mcp_progressive_saved_tokens, compression_saved_tokens,
                real_input_tokens, real_output_tokens,
                compression_ms, peak_rss_kb, used_fallback,
                compressor_backend, recorded_at_ms, model_id
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21
             )",
            params![
                metric.session_id.as_str(),
                metric.runtime_id.as_str(),
                metric.turn_id.as_str(),
                to_i64(metric.estimated_original_bytes, "estimated_original_bytes")?,
                to_i64(metric.estimated_final_bytes, "estimated_final_bytes")?,
                to_i64(
                    metric.estimated_original_tokens,
                    "estimated_original_tokens"
                )?,
                to_i64(metric.estimated_final_tokens, "estimated_final_tokens")?,
                to_i64(
                    metric.savings.baseline_full_history_tokens,
                    "baseline_full_history_tokens"
                )?,
                to_i64(
                    metric.savings.checkpoint_saved_tokens,
                    "checkpoint_saved_tokens"
                )?,
                to_i64(metric.savings.dedup_saved_tokens, "dedup_saved_tokens")?,
                to_i64(
                    metric.savings.fts5_and_ref_saved_tokens,
                    "fts5_and_ref_saved_tokens"
                )?,
                to_i64(
                    metric.savings.mcp_progressive_saved_tokens,
                    "mcp_progressive_saved_tokens"
                )?,
                to_i64(
                    metric.savings.compression_saved_tokens,
                    "compression_saved_tokens"
                )?,
                to_opt_i64(metric.real_input_tokens, "real_input_tokens")?,
                to_opt_i64(metric.real_output_tokens, "real_output_tokens")?,
                compression_ms,
                to_opt_i64(metric.peak_rss_kb, "peak_rss_kb")?,
                i64::from(u8::from(metric.used_fallback)),
                &metric.compressor_backend,
                metric.recorded_at_ms,
                metric.model_id.as_deref(),
            ],
        )
        .map_err(|err| CoreError::Storage(format!("failed to record token_metric: {err}")))?;
        Ok(())
    }

    fn list_token_metrics(
        &self,
        session_id: &SessionId,
    ) -> Result<Vec<TokenMetricRecord>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT metric_id, runtime_id, turn_id,
                        estimated_original_bytes, estimated_final_bytes,
                        estimated_original_tokens, estimated_final_tokens,
                        baseline_full_history_tokens, checkpoint_saved_tokens,
                        dedup_saved_tokens, fts5_and_ref_saved_tokens,
                        mcp_progressive_saved_tokens, compression_saved_tokens,
                        real_input_tokens, real_output_tokens,
                        compression_ms, peak_rss_kb, used_fallback,
                        compressor_backend, recorded_at_ms, model_id
                 FROM token_metrics
                 WHERE session_id = ?1
                 ORDER BY metric_id ASC",
            )
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        let mut rows = stmt
            .query(params![session_id.as_str()])
            .map_err(|err| CoreError::Storage(err.to_string()))?;

        let mut out = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|err| CoreError::Storage(err.to_string()))?
        {
            out.push(parse_token_metric_row(session_id, row)?);
        }
        Ok(out)
    }
}

fn parse_token_metric_row(
    session_id: &SessionId,
    row: &rusqlite::Row<'_>,
) -> Result<TokenMetricRecord, CoreError> {
    let get_usize = |idx: usize, label: &str| -> Result<usize, CoreError> {
        let raw: i64 = row
            .get(idx)
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        usize::try_from(raw).map_err(|_| CoreError::Storage(format!("negative {label}")))
    };
    let get_opt_u64 = |idx: usize, label: &str| -> Result<Option<u64>, CoreError> {
        let raw: Option<i64> = row
            .get(idx)
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        raw.map(|v| u64::try_from(v).map_err(|_| CoreError::Storage(format!("negative {label}"))))
            .transpose()
    };

    let raw_metric_id: i64 = row.get(0).map_err(|e| CoreError::Storage(e.to_string()))?;
    let metric_id = u64::try_from(raw_metric_id)
        .map_err(|_| CoreError::Storage("negative metric_id".to_owned()))?;
    let runtime_id: String = row.get(1).map_err(|e| CoreError::Storage(e.to_string()))?;
    let turn_id: String = row.get(2).map_err(|e| CoreError::Storage(e.to_string()))?;
    let raw_compression_ms: i64 = row.get(15).map_err(|e| CoreError::Storage(e.to_string()))?;
    let compression_ms = u64::try_from(raw_compression_ms)
        .map_err(|_| CoreError::Storage("negative compression_ms".to_owned()))?;
    let used_fallback_raw: i64 = row.get(17).map_err(|e| CoreError::Storage(e.to_string()))?;
    let compressor_backend: String = row.get(18).map_err(|e| CoreError::Storage(e.to_string()))?;
    let recorded_at_ms: i64 = row.get(19).map_err(|e| CoreError::Storage(e.to_string()))?;
    let model_id: Option<String> = row.get(20).map_err(|e| CoreError::Storage(e.to_string()))?;

    Ok(TokenMetricRecord {
        metric_id: Some(metric_id),
        session_id: session_id.clone(),
        runtime_id: RuntimeId::new(runtime_id)?,
        model_id,
        turn_id: TurnId::new(turn_id)?,
        estimated_original_bytes: get_usize(3, "estimated_original_bytes")?,
        estimated_final_bytes: get_usize(4, "estimated_final_bytes")?,
        estimated_original_tokens: get_usize(5, "estimated_original_tokens")?,
        estimated_final_tokens: get_usize(6, "estimated_final_tokens")?,
        savings: TokenSavingsBreakdown {
            baseline_full_history_tokens: get_usize(7, "baseline_full_history_tokens")?,
            checkpoint_saved_tokens: get_usize(8, "checkpoint_saved_tokens")?,
            dedup_saved_tokens: get_usize(9, "dedup_saved_tokens")?,
            fts5_and_ref_saved_tokens: get_usize(10, "fts5_and_ref_saved_tokens")?,
            mcp_progressive_saved_tokens: get_usize(11, "mcp_progressive_saved_tokens")?,
            compression_saved_tokens: get_usize(12, "compression_saved_tokens")?,
        },
        real_input_tokens: get_opt_u64(13, "real_input_tokens")?,
        real_output_tokens: get_opt_u64(14, "real_output_tokens")?,
        compression_ms,
        peak_rss_kb: get_opt_u64(16, "peak_rss_kb")?,
        used_fallback: used_fallback_raw != 0,
        compressor_backend,
        recorded_at_ms,
    })
}

fn parse_audit_row(row: &rusqlite::Row<'_>) -> Result<PermissionAuditRecord, CoreError> {
    let raw_id: i64 = row.get(0).map_err(|e| CoreError::Storage(e.to_string()))?;
    let audit_id =
        u64::try_from(raw_id).map_err(|_| CoreError::Storage("negative audit_id".to_owned()))?;
    let ws: String = row.get(1).map_err(|e| CoreError::Storage(e.to_string()))?;
    let action: String = row.get(2).map_err(|e| CoreError::Storage(e.to_string()))?;
    let scope: String = row.get(3).map_err(|e| CoreError::Storage(e.to_string()))?;
    let recorded_at_ms: i64 = row.get(4).map_err(|e| CoreError::Storage(e.to_string()))?;
    Ok(PermissionAuditRecord {
        audit_id: Some(audit_id),
        workspace_root: CanonicalWorkspaceRoot::new(ws)?,
        action,
        scope,
        recorded_at_ms,
    })
}

struct Fts5CandidateQuery<'a> {
    session_id: &'a SessionId,
    fts_match: &'a str,
    max_id_bound: Option<i64>,
    candidate_cap: i64,
    max_session_event_id: f64,
    strict_bonus: f64,
}

fn collect_fts5_candidates(
    conn: &Connection,
    query: &Fts5CandidateQuery<'_>,
    out: &mut std::collections::HashMap<u64, (SessionEvent, f64)>,
) -> Result<(), CoreError> {
    let scoped_fts_match = format!(
        "session_id : \"{}\" AND content : ({})",
        query.session_id.as_str().replace('"', "\"\""),
        query.fts_match
    );
    let sql = if query.max_id_bound.is_some() {
        "SELECT e.event_id, e.session_id, e.turn_id, e.runtime_id, e.kind,
                e.criticality, e.content_hash, e.content, e.created_at_ms, e.model_id,
                bm25(session_events_fts, 1.0, 0.0) AS bm25_score
         FROM session_events_fts f
         INNER JOIN session_events e ON e.event_id = f.rowid
         WHERE e.session_id = ?1
           AND session_events_fts MATCH ?2
           AND e.event_id <= ?3
           AND e.kind NOT IN ('handoff', 'permission_decision')
         ORDER BY bm25_score ASC
         LIMIT ?4"
    } else {
        "SELECT e.event_id, e.session_id, e.turn_id, e.runtime_id, e.kind,
                e.criticality, e.content_hash, e.content, e.created_at_ms, e.model_id,
                bm25(session_events_fts, 1.0, 0.0) AS bm25_score
         FROM session_events_fts f
         INNER JOIN session_events e ON e.event_id = f.rowid
         WHERE e.session_id = ?1
           AND session_events_fts MATCH ?2
           AND e.kind NOT IN ('handoff', 'permission_decision')
         ORDER BY bm25_score ASC
         LIMIT ?3"
    };

    let mut stmt = conn
        .prepare_cached(sql)
        .map_err(|err| CoreError::storage("failed to prepare fts5 query", err))?;

    let mut rows = match query.max_id_bound {
        Some(max_id) => stmt.query(params![
            query.session_id.as_str(),
            scoped_fts_match,
            max_id,
            query.candidate_cap
        ]),
        None => stmt.query(params![
            query.session_id.as_str(),
            scoped_fts_match,
            query.candidate_cap
        ]),
    }
    .map_err(|err| CoreError::storage("fts5 query failed", err))?;

    while let Some(row) = rows
        .next()
        .map_err(|err| CoreError::storage("failed to read fts5 row", err))?
    {
        let ev = map_event_row(row)?;
        let raw_bm25: f64 = row
            .get(10)
            .map_err(|err| CoreError::storage("failed to read bm25 score", err))?;
        // SQLite FTS5 bm25() returns negative scores where more negative = stronger relevance.
        let bm25_relevance = (-raw_bm25).max(0.0);
        let recency_bonus =
            ((ev.event_id.0 as f64) / query.max_session_event_id).clamp(0.0, 1.0) * 0.45;
        let criticality_bonus = match ev.criticality {
            Criticality::Critical => 0.35,
            Criticality::Compressible => 0.0,
        };
        let kind_bonus = match ev.kind {
            EventKind::WorkspaceDiff | EventKind::ToolResult => 0.25,
            EventKind::UserPrompt => 0.20,
            EventKind::ToolCall => 0.05,
            _ => 0.0,
        };
        let score =
            bm25_relevance + query.strict_bonus + recency_bonus + criticality_bonus + kind_bonus;

        out.entry(ev.event_id.0)
            .and_modify(|(_, existing_score)| {
                if score > *existing_score {
                    *existing_score = score;
                }
            })
            .or_insert((ev, score));
    }
    Ok(())
}

/// Extracts high-signal Spanish/English + technical FTS5 queries from raw
/// user prompt text, removing stop-words and prioritizing error codes,
/// file paths, `snake_case`/`CamelCase` symbols, and domain terms over
/// filler words.
///
/// Returns `(strict_and_query, broad_or_query)`.
fn build_fts5_queries(raw: &str) -> Option<(Option<String>, String)> {
    let mut scored: Vec<(u8, usize, String)> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut position = 0usize;

    let mut push_term = |term: &str, tier: u8, pos: usize| {
        let lower = term.to_ascii_lowercase();
        if term.chars().count() < 2 || is_retrieval_stop_word(&lower) {
            return;
        }
        if seen.insert(lower) {
            scored.push((tier, pos, term.to_owned()));
        }
    };

    for raw_word in raw.split_whitespace() {
        let trimmed = raw_word.trim_matches(|c: char| {
            !c.is_alphanumeric() && c != '_' && c != '-' && c != '/' && c != '.' && c != ':'
        });
        if trimmed.is_empty() {
            continue;
        }
        let is_high_signal_raw = is_technical_anchor(trimmed);

        // Extract individual alphanumeric/underscore sub-tokens safe for FTS5 matching.
        for sub in trimmed.split(|c: char| !c.is_alphanumeric() && c != '_') {
            if sub.is_empty() {
                continue;
            }
            let tier = if is_high_signal_raw || is_technical_anchor(sub) {
                3
            } else if sub.chars().count() >= 5 {
                2
            } else {
                1
            };
            push_term(sub, tier, position);
            position = position.saturating_add(1);
        }
    }

    if scored.is_empty() {
        return None;
    }

    // Sort highest signal tier first, preserving prompt order within the same tier.
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.truncate(12);

    let quote = |t: &str| {
        let escaped = t.replace('"', "\"\"");
        format!("\"{escaped}\"")
    };

    let high_signal: Vec<String> = scored
        .iter()
        .filter(|(tier, _, _)| *tier >= 2)
        .take(3)
        .map(|(_, _, term)| quote(term))
        .collect();
    let strict_query = if high_signal.len() >= 2 {
        Some(high_signal.join(" AND "))
    } else {
        None
    };

    let broad_query = scored
        .iter()
        .map(|(_, _, term)| quote(term))
        .collect::<Vec<_>>()
        .join(" OR ");

    Some((strict_query, broad_query))
}

fn is_technical_anchor(token: &str) -> bool {
    let has_digit = token.chars().any(|c| c.is_ascii_digit());
    let has_upper_inside = token.chars().skip(1).any(|c| c.is_ascii_uppercase());
    let all_upper_acronym =
        token.len() >= 2 && token.chars().all(|c| c.is_ascii_uppercase() || c == '_');
    token.contains('_')
        || token.contains("::")
        || token.contains('/')
        || token.ends_with(".rs")
        || token.ends_with(".toml")
        || token.ends_with(".db")
        || token.ends_with(".md")
        || has_digit
        || has_upper_inside
        || all_upper_acronym
}

fn is_retrieval_stop_word(lower: &str) -> bool {
    matches!(
        lower,
        // Spanish stop-words & conversational filler
        "el" | "la"
            | "los"
            | "las"
            | "un"
            | "una"
            | "unos"
            | "unas"
            | "de"
            | "del"
            | "al"
            | "en"
            | "por"
            | "para"
            | "con"
            | "sin"
            | "que"
            | "qué"
            | "como"
            | "cómo"
            | "pero"
            | "mas"
            | "más"
            | "muy"
            | "este"
            | "esta"
            | "estos"
            | "estas"
            | "ese"
            | "esa"
            | "esos"
            | "esas"
            | "eso"
            | "esto"
            | "su"
            | "sus"
            | "se"
            | "lo"
            | "le"
            | "les"
            | "ya"
            | "si"
            | "sí"
            | "no"
            | "me"
            | "mi"
            | "tu"
            | "nos"
            | "porfa"
            | "favor"
            | "puedes"
            | "puede"
            | "quiero"
            | "necesito"
            | "sobre"
            | "desde"
            | "hacia"
            | "donde"
            | "dónde"
            | "cuando"
            | "cuándo"
            | "tambien"
            | "también"
            | "ademas"
            | "además"
            | "entonces"
            | "hay"
            | "son"
            | "fue"
            | "ser"
            | "esta_es"
            // English stop-words & conversational filler
            | "the"
            | "an"
            | "of"
            | "in"
            | "on"
            | "at"
            | "to"
            | "for"
            | "with"
            | "by"
            | "from"
            | "as"
            | "is"
            | "are"
            | "was"
            | "were"
            | "be"
            | "been"
            | "being"
            | "have"
            | "has"
            | "had"
            | "do"
            | "does"
            | "did"
            | "that"
            | "this"
            | "these"
            | "those"
            | "it"
            | "its"
            | "and"
            | "or"
            | "but"
            | "so"
            | "if"
            | "can"
            | "could"
            | "would"
            | "should"
            | "will"
            | "please"
            | "about"
            | "into"
            | "what"
            | "when"
            | "where"
            | "which"
            | "who"
            | "how"
            | "why"
            | "there"
            | "their"
            | "then"
            | "than"
            | "also"
            | "just"
            | "very"
            | "more"
            | "some"
            | "any"
            | "all"
            | "your"
            | "our"
            | "we"
            | "you"
            | "they"
    )
}
