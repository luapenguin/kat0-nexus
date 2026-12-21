// SPDX-License-Identifier: AGPL-3.0-only

//! Event Store reads and writes, including the payload blobs owned by each event.

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::session::{
    ContentHash, EventId, EventKind, MAX_EVENT_PAGE_SIZE, PayloadBlob, SessionEvent, SessionId,
};
use kat0_nexus_core::traits::NewSessionEvent;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use super::{event_id_from_sql, event_id_to_sql, map_event_row};

/// Persists `event`, its spilled `blobs`, and their ownership links atomically.
pub(super) fn append(
    conn: &mut Connection,
    event: &NewSessionEvent,
    blobs: &[PayloadBlob],
) -> Result<SessionEvent, CoreError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|err| CoreError::storage("failed to begin append transaction", err))?;

    let (event_id, content_hash) = insert_event(&tx, event, blobs)?;
    tx.commit()
        .map_err(|err| CoreError::storage("failed to commit appended event", err))?;

    Ok(SessionEvent {
        event_id,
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

/// Appends the call, result, and result blobs as one observable exchange.
pub(super) fn append_tool_exchange(
    conn: &mut Connection,
    call: &NewSessionEvent,
    result: &NewSessionEvent,
    blobs: &[PayloadBlob],
) -> Result<(), CoreError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|err| CoreError::storage("failed to begin tool exchange transaction", err))?;
    insert_event(&tx, call, &[])?;
    insert_event(&tx, result, blobs)?;
    tx.commit()
        .map_err(|err| CoreError::storage("failed to commit tool exchange", err))
}

fn insert_event(
    tx: &Transaction<'_>,
    event: &NewSessionEvent,
    blobs: &[PayloadBlob],
) -> Result<(EventId, ContentHash), CoreError> {
    let content_hash = ContentHash::from_bytes(event.content.as_bytes());
    tx.prepare_cached(
        "INSERT INTO session_events
            (session_id, turn_id, runtime_id, model_id, kind, criticality, content_hash, content, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )
    .and_then(|mut stmt| {
        stmt.execute(params![
            event.session_id.as_str(),
            event.turn_id.as_str(),
            event.runtime_id.as_str(),
            event.model_id.as_deref(),
            event.kind.as_str(),
            event.criticality.as_str(),
            content_hash.as_str(),
            &event.content,
            event.created_at_ms,
        ])
    })
    .map_err(|err| CoreError::storage("failed to append event", err))?;
    let raw_event_id = tx.last_insert_rowid();

    for blob in blobs {
        insert_owned_blob(tx, &event.session_id, raw_event_id, blob)?;
    }

    tx.prepare_cached(
        "UPDATE sessions
         SET updated_at_ms = ?2
         WHERE session_id = ?1 AND updated_at_ms < ?2",
    )
    .and_then(|mut stmt| stmt.execute(params![event.session_id.as_str(), event.created_at_ms]))
    .map_err(|err| CoreError::storage("failed to update session timestamp", err))?;

    Ok((event_id_from_sql(raw_event_id)?, content_hash))
}

/// Stores `blob` unless already present and links it to the session. The first link is
/// kept, so `event_id` always names the earliest event that granted access.
fn insert_owned_blob(
    tx: &Transaction<'_>,
    session_id: &SessionId,
    raw_event_id: i64,
    blob: &PayloadBlob,
) -> Result<(), CoreError> {
    let byte_len = i64::try_from(blob.content_bytes.len())
        .map_err(|_| CoreError::Storage("payload blob length overflow".to_owned()))?;
    tx.prepare_cached(
        "INSERT INTO payload_blobs (blob_hash, content_bytes, byte_len, created_at_ms)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(blob_hash) DO NOTHING",
    )
    .and_then(|mut stmt| {
        stmt.execute(params![
            blob.blob_hash.as_str(),
            &blob.content_bytes,
            byte_len,
            blob.created_at_ms,
        ])
    })
    .map_err(|err| CoreError::storage("failed to store payload_blob", err))?;

    tx.prepare_cached(
        "INSERT INTO session_blob_links (session_id, event_id, blob_hash, created_at_ms)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(session_id, blob_hash) DO NOTHING",
    )
    .and_then(|mut stmt| {
        stmt.execute(params![
            session_id.as_str(),
            raw_event_id,
            blob.blob_hash.as_str(),
            blob.created_at_ms,
        ])
    })
    .map_err(|err| CoreError::storage("failed to link payload_blob", err))?;
    Ok(())
}

const EVENT_PAGE_SQL: &str = "SELECT event_id, session_id, turn_id, runtime_id, kind, criticality,
        content_hash, content, created_at_ms, model_id
 FROM session_events
 WHERE session_id = ?1 AND event_id > ?2 AND event_id <= ?3
 ORDER BY event_id ASC
 LIMIT ?4";

const EVENT_COUNT_SQL: &str = "SELECT COUNT(*) FROM session_events WHERE session_id = ?1";

const LATEST_EVENT_ID_SQL: &str = "SELECT MAX(event_id) FROM session_events WHERE session_id = ?1";

const HISTORY_BYTES_UP_TO_SQL: &str = "SELECT COALESCE(SUM(octet_length(content)), 0)
 FROM session_events
 WHERE session_id = ?1 AND event_id <= ?2 AND kind NOT IN (?3, ?4)";

const OWNS_BLOB_SQL: &str =
    "SELECT 1 FROM session_blob_links WHERE session_id = ?1 AND blob_hash = ?2";

/// Reads one ascending page of events in `(after_event_id, max_event_id]`.
pub(super) fn page(
    conn: &Connection,
    session_id: &SessionId,
    after_event_id: Option<EventId>,
    max_event_id: EventId,
    limit: usize,
) -> Result<Vec<SessionEvent>, CoreError> {
    let after = event_id_to_sql(after_event_id.unwrap_or(EventId(0)))?;
    let max = event_id_to_sql(max_event_id)?;
    let limit = i64::try_from(limit.min(MAX_EVENT_PAGE_SIZE))
        .map_err(|_| CoreError::Storage("event page limit overflow".to_owned()))?;

    let mut stmt = conn
        .prepare_cached(EVENT_PAGE_SQL)
        .map_err(|err| CoreError::storage("failed to prepare event page", err))?;
    let mut rows = stmt
        .query(params![session_id.as_str(), after, max, limit])
        .map_err(|err| CoreError::storage("failed to query event page", err))?;

    let mut out = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|err| CoreError::storage("failed to read event page", err))?
    {
        out.push(map_event_row(row)?);
    }
    Ok(out)
}

/// Counts every event of the session.
pub(super) fn count(conn: &Connection, session_id: &SessionId) -> Result<u64, CoreError> {
    let total: i64 = conn
        .query_row(EVENT_COUNT_SQL, params![session_id.as_str()], |row| {
            row.get(0)
        })
        .map_err(|err| CoreError::storage("failed to count events", err))?;
    u64::try_from(total).map_err(|_| CoreError::Storage("negative event count".to_owned()))
}

/// Returns the newest event identifier of the session.
pub(super) fn latest_id(
    conn: &Connection,
    session_id: &SessionId,
) -> Result<Option<EventId>, CoreError> {
    let raw: Option<i64> = conn
        .query_row(LATEST_EVENT_ID_SQL, params![session_id.as_str()], |row| {
            row.get(0)
        })
        .map_err(|err| CoreError::storage("failed to query latest event", err))?;
    raw.map(event_id_from_sql).transpose()
}

/// Sums the content size of conversation events without loading their text.
pub(super) fn history_bytes_up_to(
    conn: &Connection,
    session_id: &SessionId,
    max_event_id: EventId,
) -> Result<u64, CoreError> {
    let bytes: i64 = conn
        .query_row(
            HISTORY_BYTES_UP_TO_SQL,
            params![
                session_id.as_str(),
                event_id_to_sql(max_event_id)?,
                EventKind::Handoff.as_str(),
                EventKind::PermissionDecision.as_str(),
            ],
            |row| row.get(0),
        )
        .map_err(|err| CoreError::storage("failed to measure event history", err))?;
    u64::try_from(bytes).map_err(|_| CoreError::Storage("negative history size".to_owned()))
}

/// Checks the ownership link between the session and the blob.
pub(super) fn owns_blob(
    conn: &Connection,
    session_id: &SessionId,
    blob_hash: &ContentHash,
) -> Result<bool, CoreError> {
    conn.query_row(
        OWNS_BLOB_SQL,
        params![session_id.as_str(), blob_hash.as_str()],
        |_| Ok(()),
    )
    .optional()
    .map(|found| found.is_some())
    .map_err(|err| CoreError::storage("failed to check payload ownership", err))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::SqliteStore;

    #[test]
    fn hot_event_and_blob_queries_use_indexes_without_table_scans()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = SqliteStore::open_in_memory()?;
        let conn = store.lock_conn()?;
        for (sql, bindings, expected) in [
            (
                EVENT_PAGE_SQL,
                params!["sess-1", 0_i64, 100_i64, 50_i64],
                "SEARCH session_events USING INDEX idx_session_events_session_id",
            ),
            (
                EVENT_COUNT_SQL,
                params!["sess-1"],
                "SEARCH session_events USING COVERING INDEX idx_session_events_session_id",
            ),
            (
                LATEST_EVENT_ID_SQL,
                params!["sess-1"],
                "SEARCH session_events USING COVERING INDEX idx_session_events_session_id",
            ),
            (
                HISTORY_BYTES_UP_TO_SQL,
                params!["sess-1", 100_i64, "handoff", "permission_decision"],
                "SEARCH session_events USING INDEX idx_session_events_session_id",
            ),
            (
                OWNS_BLOB_SQL,
                params!["sess-1", "deadbeef"],
                "SEARCH session_blob_links USING COVERING INDEX sqlite_autoindex_session_blob_links",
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
}
