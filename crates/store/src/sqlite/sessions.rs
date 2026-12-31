// SPDX-License-Identifier: AGPL-3.0-only

//! SessionStore implementation, session metadata, checkpoints, catalogs, and telemetry.

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::mcp::McpToolGrant;
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, PermissionAuditRecord, TrustScope, WorkspaceTrustRecord,
};
use kat0_nexus_core::runtime::{CachedCatalogRecord, NativeSessionHandle, PlanStep};
use kat0_nexus_core::session::files::SessionFileTouch;
use kat0_nexus_core::session::{
    CacheTokenUsage, Checkpoint, ContentHash, EventId, MAX_LIST_PAGE_SIZE, OpaqueListCursor,
    PayloadBlob, RuntimeId, RuntimeSessionStatus, SessionEvent, SessionId, SessionListPage,
    SessionSummary, SessionTitle, TaskItem, TokenMetricRecord, TokenSavingsBreakdown, TurnId,
    WorkspaceSnapshot,
};
use kat0_nexus_core::traits::{NewSessionEvent, SessionStore};
use rusqlite::{OptionalExtension, params};

use super::{SqliteStore, events, fork, tasks};

impl SqliteStore {
    pub(crate) fn create_subagent_session(
        &self,
        session_id: &SessionId,
        parent_id: &SessionId,
        workspace_root: &CanonicalWorkspaceRoot,
        created_at_ms: i64,
    ) -> Result<(), CoreError> {
        let inserted = self
            .lock_conn()?
            .execute(
                "INSERT INTO sessions (
                session_id, workspace_root, created_at_ms, updated_at_ms, parent_session_id
             )
             SELECT ?1, ?2, ?3, ?3, session_id FROM sessions WHERE session_id = ?4",
                params![
                    session_id.as_str(),
                    workspace_root.as_str(),
                    created_at_ms,
                    parent_id.as_str()
                ],
            )
            .map_err(|err| {
                CoreError::Storage(format!("failed to create subagent session: {err}"))
            })?;
        if inserted == 0 {
            return Err(CoreError::Storage(
                "subagent parent session does not exist".to_owned(),
            ));
        }
        Ok(())
    }
}

macro_rules! select_token_metrics {
    ($order:literal) => {
        concat!(
            "SELECT metric_id, runtime_id, turn_id,
                    estimated_original_bytes, estimated_final_bytes,
                    estimated_original_tokens, estimated_final_tokens,
                    baseline_full_history_tokens, checkpoint_saved_tokens,
                    dedup_saved_tokens, fts5_and_ref_saved_tokens,
                    mcp_progressive_saved_tokens, compression_saved_tokens,
                    real_input_tokens, real_output_tokens,
                    compression_ms, peak_rss_kb, used_fallback,
                    compressor_backend, recorded_at_ms, model_id,
                    real_cache_creation_input_tokens, real_cache_read_input_tokens
             FROM token_metrics
             WHERE session_id = ?1
             ORDER BY metric_id ",
            $order
        )
    };
}

const LATEST_TOKEN_METRIC: &str = select_token_metrics!("DESC LIMIT 1");
const LATEST_REPORTED_INPUT_TOKENS: &str = "SELECT real_input_tokens FROM token_metrics
     WHERE session_id = ?1 AND runtime_id = ?2 AND real_input_tokens IS NOT NULL
     ORDER BY metric_id DESC LIMIT 1";

macro_rules! select_session_summaries {
    ($filter:literal $(, $limit:literal)?) => {
        concat!(
            "SELECT session_id, workspace_root, title, created_at_ms, updated_at_ms FROM sessions ",
            $filter $(, " ORDER BY updated_at_ms DESC, session_id DESC LIMIT ", $limit)?
        )
    };
}

const SESSION_SUMMARY: &str = select_session_summaries!("WHERE session_id = ?1");
const GLOBAL_SESSION_PAGE: &str = select_session_summaries!("", "?1");
const GLOBAL_SESSION_PAGE_AFTER: &str =
    select_session_summaries!("WHERE (updated_at_ms, session_id) < (?1, ?2)", "?3");
const WORKSPACE_SESSION_PAGE: &str = select_session_summaries!("WHERE workspace_root = ?1", "?2");
const WORKSPACE_SESSION_PAGE_AFTER: &str = select_session_summaries!(
    "WHERE workspace_root = ?1 AND (updated_at_ms, session_id) < (?2, ?3)",
    "?4"
);
const KNOWN_WORKSPACE_SESSION_PAGE: &str =
    select_session_summaries!("WHERE workspace_root IS NOT NULL", "?1");
const KNOWN_WORKSPACE_SESSION_PAGE_AFTER: &str = select_session_summaries!(
    "WHERE workspace_root IS NOT NULL AND (updated_at_ms, session_id) < (?1, ?2)",
    "?3"
);

/// Controls whether paginated session listing requires a non-null `workspace_root`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WorkspaceScope {
    /// Include all sessions regardless of whether a workspace root is set.
    Any,
    /// Include only sessions with a non-null `workspace_root`.
    Required,
}

const LATEST_WORKSPACE_SNAPSHOT_SQL: &str =
    "SELECT snapshot_id, turn_id, git_head, git_status_summary, diff_stat, content_hash, recorded_at_ms, snapshot_truncated
     FROM workspace_snapshots
     WHERE session_id = ?1
     ORDER BY snapshot_id DESC
     LIMIT 1";

impl SqliteStore {
    /// Reads one page, optionally requiring a workspace for consumers such as ACP.
    pub(crate) fn list_summaries(
        &self,
        workspace_filter: Option<&CanonicalWorkspaceRoot>,
        cursor: Option<&OpaqueListCursor>,
        limit: usize,
        workspace_scope: WorkspaceScope,
    ) -> Result<SessionListPage, CoreError> {
        let effective_limit = limit.clamp(1, MAX_LIST_PAGE_SIZE);
        let fetch_limit = i64::try_from(effective_limit + 1)
            .map_err(|_| CoreError::Storage("session list limit overflow".to_owned()))?;
        let sql = match (workspace_filter, cursor, workspace_scope) {
            (Some(_), None, _) => WORKSPACE_SESSION_PAGE,
            (Some(_), Some(_), _) => WORKSPACE_SESSION_PAGE_AFTER,
            (None, None, WorkspaceScope::Required) => KNOWN_WORKSPACE_SESSION_PAGE,
            (None, Some(_), WorkspaceScope::Required) => KNOWN_WORKSPACE_SESSION_PAGE_AFTER,
            (None, None, WorkspaceScope::Any) => GLOBAL_SESSION_PAGE,
            (None, Some(_), WorkspaceScope::Any) => GLOBAL_SESSION_PAGE_AFTER,
        };
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(sql)
            .map_err(|err| CoreError::storage("failed to prepare session list", err))?;
        let mut rows = match (workspace_filter, cursor) {
            (Some(ws), Some(cur)) => stmt.query(params![
                ws.as_str(),
                cur.updated_at_ms,
                cur.session_id.as_str(),
                fetch_limit
            ]),
            (Some(ws), None) => stmt.query(params![ws.as_str(), fetch_limit]),
            (None, Some(cur)) => stmt.query(params![
                cur.updated_at_ms,
                cur.session_id.as_str(),
                fetch_limit
            ]),
            (None, None) => stmt.query(params![fetch_limit]),
        }
        .map_err(|err| CoreError::storage("failed to query session list", err))?;
        let mut summaries = Vec::with_capacity(effective_limit + 1);
        while let Some(row) = rows
            .next()
            .map_err(|err| CoreError::storage("failed to read session list", err))?
        {
            summaries.push(map_session_summary_row(row)?);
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
    fn append_file_activity(
        &self,
        batch: &[SessionFileTouch],
        limit: usize,
    ) -> Result<(), CoreError> {
        super::file_activity::append(&mut *self.lock_conn()?, batch, limit)
    }

    fn recent_file_activity(
        &self,
        session_id: &SessionId,
        limit: usize,
    ) -> Result<Vec<SessionFileTouch>, CoreError> {
        super::file_activity::recent(&*self.lock_conn()?, session_id, limit)
    }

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
        self.list_summaries(workspace_filter, cursor, limit, WorkspaceScope::Any)
    }

    fn get_session_summary(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<SessionSummary>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(SESSION_SUMMARY)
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
        fork::fork(
            &mut *self.lock_conn()?,
            source_session_id,
            new_session_id,
            up_to_event_id,
            new_workspace_root,
            created_at_ms,
        )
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
        self.append_event_with_blobs(event, &[])
    }

    fn append_event_with_blobs(
        &self,
        event: &NewSessionEvent,
        blobs: &[PayloadBlob],
    ) -> Result<SessionEvent, CoreError> {
        events::append(&mut *self.lock_conn()?, event, blobs)
    }

    fn list_events_page(
        &self,
        session_id: &SessionId,
        after_event_id: Option<EventId>,
        max_event_id: EventId,
        limit: usize,
    ) -> Result<Vec<SessionEvent>, CoreError> {
        events::page(
            &*self.lock_conn()?,
            session_id,
            after_event_id,
            max_event_id,
            limit,
        )
    }

    fn count_events(&self, session_id: &SessionId) -> Result<u64, CoreError> {
        events::count(&*self.lock_conn()?, session_id)
    }

    fn latest_event_id(&self, session_id: &SessionId) -> Result<Option<EventId>, CoreError> {
        events::latest_id(&*self.lock_conn()?, session_id)
    }

    fn history_bytes_up_to(
        &self,
        session_id: &SessionId,
        max_event_id: EventId,
    ) -> Result<u64, CoreError> {
        events::history_bytes_up_to(&*self.lock_conn()?, session_id, max_event_id)
    }

    fn search_events(
        &self,
        session_id: &SessionId,
        query: &str,
        limit: usize,
        max_event_id: Option<EventId>,
    ) -> Result<Vec<SessionEvent>, CoreError> {
        self.search_events_fts(session_id, query, limit, max_event_id)
    }

    fn session_references_blob(
        &self,
        session_id: &SessionId,
        blob_hash: &ContentHash,
    ) -> Result<bool, CoreError> {
        events::owns_blob(&*self.lock_conn()?, session_id, blob_hash)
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
                 updated_at_ms = excluded.updated_at_ms
             WHERE excluded.last_confirmed_event_id >= checkpoints.last_confirmed_event_id",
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

    fn reset_checkpoint(
        &self,
        session_id: &SessionId,
        runtime_id: &RuntimeId,
    ) -> Result<bool, CoreError> {
        let conn = self.lock_conn()?;
        let deleted = conn
            .execute(
                "DELETE FROM checkpoints WHERE session_id = ?1 AND runtime_id = ?2",
                params![session_id.as_str(), runtime_id.as_str()],
            )
            .map_err(|err| CoreError::storage("failed to reset checkpoint", err))?;
        Ok(deleted > 0)
    }

    fn set_workspace_trust(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        scope: TrustScope,
        updated_at_ms: i64,
    ) -> Result<(), CoreError> {
        Self::set_workspace_trust(self, workspace_root, scope, updated_at_ms)
    }

    fn get_workspace_trust(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
    ) -> Result<Option<WorkspaceTrustRecord>, CoreError> {
        Self::get_workspace_trust(self, workspace_root)
    }

    fn list_workspace_trusts(&self) -> Result<Vec<WorkspaceTrustRecord>, CoreError> {
        Self::list_workspace_trusts(self)
    }

    fn revoke_workspace_trust(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        revoked_at_ms: i64,
    ) -> Result<bool, CoreError> {
        Self::revoke_workspace_trust(self, workspace_root, revoked_at_ms)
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

    fn replace_plan(
        &self,
        session_id: &SessionId,
        source_event_id: EventId,
        steps: &[PlanStep],
        updated_at_ms: i64,
    ) -> Result<(), CoreError> {
        tasks::replace_plan(
            &mut *self.lock_conn()?,
            session_id,
            source_event_id,
            steps,
            updated_at_ms,
        )
    }

    fn record_blocked_task(
        &self,
        task: &TaskItem,
        source_event_id: EventId,
    ) -> Result<(), CoreError> {
        tasks::record_blocked(&*self.lock_conn()?, task, source_event_id)
    }

    fn list_tasks(&self, session_id: &SessionId) -> Result<Vec<TaskItem>, CoreError> {
        tasks::list(&*self.lock_conn()?, session_id)
    }

    fn record_workspace_snapshot(
        &self,
        snapshot: &WorkspaceSnapshot,
    ) -> Result<WorkspaceSnapshot, CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO workspace_snapshots
                (session_id, turn_id, git_head, git_status_summary, diff_stat, content_hash, recorded_at_ms, snapshot_truncated)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                snapshot.session_id.as_str(),
                snapshot.turn_id.as_str(),
                snapshot.git_head.as_deref(),
                &snapshot.git_status_summary,
                &snapshot.diff_stat,
                snapshot.content_hash.as_str(),
                snapshot.recorded_at_ms,
                snapshot.snapshot_truncated,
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
        type SnapRow = (
            i64,
            String,
            Option<String>,
            String,
            String,
            String,
            i64,
            bool,
        );
        let row: Option<SnapRow> = conn
            .query_row(
                LATEST_WORKSPACE_SNAPSHOT_SQL,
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
                        r.get(7)?,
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
                snapshot_truncated,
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
                    snapshot_truncated,
                    recorded_at_ms,
                }))
            }
        }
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
        Self::set_mcp_tool_grant(self, grant)
    }

    fn get_mcp_tool_grant(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        tool_name: &str,
    ) -> Result<Option<McpToolGrant>, CoreError> {
        Self::get_mcp_tool_grant(self, workspace_root, tool_name)
    }

    fn list_mcp_tool_grants(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
    ) -> Result<Vec<McpToolGrant>, CoreError> {
        Self::list_mcp_tool_grants(self, workspace_root)
    }

    fn revoke_mcp_tool_grant(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        tool_name: &str,
        revoked_at_ms: i64,
    ) -> Result<bool, CoreError> {
        Self::revoke_mcp_tool_grant(self, workspace_root, tool_name, revoked_at_ms)
    }

    fn revoke_all_mcp_tool_grants(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        revoked_at_ms: i64,
    ) -> Result<usize, CoreError> {
        Self::revoke_all_mcp_tool_grants(self, workspace_root, revoked_at_ms)
    }

    fn record_permission_audit(&self, record: &PermissionAuditRecord) -> Result<(), CoreError> {
        Self::record_permission_audit(self, record)
    }

    fn list_permission_audit(
        &self,
        workspace_root: Option<&CanonicalWorkspaceRoot>,
        limit: usize,
    ) -> Result<Vec<PermissionAuditRecord>, CoreError> {
        Self::list_permission_audit(self, workspace_root, limit)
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
                compressor_backend, recorded_at_ms, model_id,
                    real_cache_creation_input_tokens, real_cache_read_input_tokens
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23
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
                to_opt_i64(
                    metric.cache_tokens.and_then(|cache| cache.creation),
                    "real_cache_creation_input_tokens"
                )?,
                to_opt_i64(
                    metric.cache_tokens.and_then(|cache| cache.read),
                    "real_cache_read_input_tokens"
                )?,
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
            .prepare_cached(select_token_metrics!("ASC"))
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

impl SqliteStore {
    /// Reads the newest metric using the session index.
    pub(crate) fn latest_token_metric(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<TokenMetricRecord>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(LATEST_TOKEN_METRIC)
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        let mut rows = stmt
            .query([session_id.as_str()])
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        rows.next()
            .map_err(|err| CoreError::Storage(err.to_string()))?
            .map(|row| parse_token_metric_row(session_id, row))
            .transpose()
    }

    /// Reads the newest non-null input usage for the session and runtime.
    pub(crate) fn latest_reported_input_tokens(
        &self,
        session_id: &SessionId,
        runtime_id: &RuntimeId,
    ) -> Result<Option<u64>, CoreError> {
        let conn = self.lock_conn()?;
        let raw: Option<i64> = conn
            .prepare_cached(LATEST_REPORTED_INPUT_TOKENS)
            .and_then(|mut stmt| {
                stmt.query_row(params![session_id.as_str(), runtime_id.as_str()], |row| {
                    row.get(0)
                })
                .optional()
            })
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        raw.map(|value| {
            u64::try_from(value)
                .map_err(|_| CoreError::Storage("negative real_input_tokens".to_owned()))
        })
        .transpose()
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
        cache_tokens: CacheTokenUsage::from_counts(
            get_opt_u64(21, "real_cache_creation_input_tokens")?,
            get_opt_u64(22, "real_cache_read_input_tokens")?,
        ),
        compression_ms,
        peak_rss_kb: get_opt_u64(16, "peak_rss_kb")?,
        used_fallback: used_fallback_raw != 0,
        compressor_backend,
        recorded_at_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subagent_session_is_created_only_under_an_existing_parent()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = SqliteStore::open_in_memory()?;
        let root = CanonicalWorkspaceRoot::new("/workspace")?;
        let parent = SessionId::new("parent")?;
        let child = SessionId::new("child")?;
        store.ensure_session(&parent, Some(&root), 1)?;

        store.create_subagent_session(&child, &parent, &root, 2)?;
        assert_eq!(
            store.list_child_sessions(&parent)?,
            std::slice::from_ref(&child)
        );
        let summary = store.get_session_summary(&child)?.ok_or("missing child")?;
        assert_eq!(summary.workspace_root, Some(root.clone()));
        assert_eq!((summary.created_at_ms, summary.updated_at_ms), (2, 2));

        let orphan = SessionId::new("orphan")?;
        let missing = SessionId::new("missing-parent")?;
        assert!(matches!(
            store.create_subagent_session(&orphan, &missing, &root, 3),
            Err(CoreError::Storage(_))
        ));
        assert!(store.get_session_summary(&orphan)?.is_none());
        assert!(store.list_child_sessions(&missing)?.is_empty());
        assert!(
            store
                .create_subagent_session(&child, &parent, &root, 4)
                .is_err()
        );
        assert_eq!(store.list_sessions()?.len(), 2);
        Ok(())
    }

    #[test]
    fn session_summary_queries_use_indexes_without_temporary_sorting()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = SqliteStore::open_in_memory()?;
        let conn = store.lock_conn()?;
        conn.execute_batch(
            "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<4096)
             INSERT INTO sessions (session_id, workspace_root, created_at_ms, updated_at_ms)
             SELECT printf('s-%05d', i), CASE WHEN i%7<>0 THEN '/ws-'||(i%40) END, i, i%100
             FROM n;
             ANALYZE;",
        )?;

        for (sql, bindings, expected) in [
            (
                SESSION_SUMMARY,
                params!["s-00042"],
                "SEARCH sessions USING INDEX sqlite_autoindex_sessions",
            ),
            (
                GLOBAL_SESSION_PAGE,
                params![51],
                "SCAN sessions USING INDEX idx_sessions_updated",
            ),
            (
                GLOBAL_SESSION_PAGE_AFTER,
                params![50, "s-00042", 51],
                "SEARCH sessions USING INDEX idx_sessions_updated",
            ),
            (
                WORKSPACE_SESSION_PAGE,
                params!["/ws-2", 51],
                "SEARCH sessions USING INDEX idx_sessions_workspace_updated",
            ),
            (
                WORKSPACE_SESSION_PAGE_AFTER,
                params!["/ws-2", 50, "s-00042", 51],
                "SEARCH sessions USING INDEX idx_sessions_workspace_updated",
            ),
            (
                KNOWN_WORKSPACE_SESSION_PAGE,
                params![51],
                "SCAN sessions USING INDEX idx_sessions_updated",
            ),
            (
                KNOWN_WORKSPACE_SESSION_PAGE_AFTER,
                params![50, "s-00042", 51],
                "SEARCH sessions USING INDEX idx_sessions_updated",
            ),
        ] {
            let plan = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?
                .query_map(bindings, |row| row.get::<_, String>(3))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(plan.len(), 1, "{plan:?}");
            assert!(plan[0].contains(expected), "{plan:?}");
        }
        Ok(())
    }

    #[test]
    fn latest_metric_queries_use_the_session_index_in_order()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = SqliteStore::open_in_memory()?;
        let conn = store.lock_conn()?;
        for (query, bindings) in [
            (LATEST_TOKEN_METRIC, &["session"][..]),
            (LATEST_REPORTED_INPUT_TOKENS, &["session", "codex"][..]),
        ] {
            let plan = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {query}"))?
                .query_map(rusqlite::params_from_iter(bindings), |row| {
                    row.get::<_, String>(3)
                })?
                .collect::<Result<Vec<_>, _>>()?;
            assert_eq!(plan.len(), 1, "{plan:?}");
            assert!(
                plan[0].contains("SEARCH token_metrics USING INDEX idx_token_metrics_session"),
                "{plan:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn latest_workspace_snapshot_uses_session_index_without_sorting()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = SqliteStore::open_in_memory()?;
        let conn = store.lock_conn()?;
        let plan = conn
            .prepare(&format!(
                "EXPLAIN QUERY PLAN {LATEST_WORKSPACE_SNAPSHOT_SQL}"
            ))?
            .query_map(["session"], |row| row.get::<_, String>(3))?
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(plan.len(), 1, "{plan:?}");
        assert!(
            plan[0]
                .contains("SEARCH workspace_snapshots USING INDEX idx_workspace_snapshots_session"),
            "{plan:?}"
        );
        Ok(())
    }
}
