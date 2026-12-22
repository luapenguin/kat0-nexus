// SPDX-License-Identifier: AGPL-3.0-only

//! Transactional session file pointers, independent of the event payload.

use super::{event_id_from_sql, event_id_to_sql};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::session::files::{
    FileTouchKind, FileTouchOutcome, SessionFileTouch, WorkspaceRelPath,
};
use kat0_nexus_core::session::{MAX_EVENT_PAGE_SIZE, RuntimeId, SessionId, TurnId};
use rusqlite::{Connection, TransactionBehavior, params};

const RECENT: &str =
    "SELECT event_id,turn_id,runtime_id,rel_path,line,touch_kind,status,created_at_ms
 FROM session_file_activity WHERE session_id=?1 ORDER BY event_id DESC,activity_id DESC LIMIT ?2";

fn storage(error: rusqlite::Error) -> CoreError {
    CoreError::storage("session file activity", error)
}

pub(super) fn append(
    conn: &mut Connection,
    batch: &[SessionFileTouch],
    limit: usize,
) -> Result<(), CoreError> {
    let Some(first) = batch.first() else {
        return Ok(());
    };
    if batch.len() > limit.min(MAX_EVENT_PAGE_SIZE)
        || batch.iter().any(|item| item.session_id != first.session_id)
    {
        return Err(CoreError::Storage("invalid file activity batch".into()));
    }
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(storage)?;
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO session_file_activity
        (session_id,event_id,turn_id,runtime_id,rel_path,line,touch_kind,status,created_at_ms)
        SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9 WHERE ?2 IS NULL OR EXISTS
        (SELECT 1 FROM session_events WHERE event_id=?2 AND session_id=?1)",
            )
            .map_err(storage)?;
        for item in batch {
            let kind = match item.touch_kind {
                FileTouchKind::Read => "read",
                FileTouchKind::Edit => "edit",
                FileTouchKind::Move => "move",
                FileTouchKind::Delete => "delete",
                FileTouchKind::Search => "search",
            };
            let status = match item.status {
                FileTouchOutcome::Completed => "completed",
                FileTouchOutcome::Failed => "failed",
            };
            if stmt
                .execute(params![
                    item.session_id.as_str(),
                    item.event_id.map(event_id_to_sql).transpose()?,
                    item.turn_id.as_str(),
                    item.runtime_id.as_str(),
                    item.rel_path.as_str(),
                    item.line.map(std::num::NonZeroU32::get),
                    kind,
                    status,
                    item.created_at_ms
                ])
                .map_err(storage)?
                != 1
            {
                return Err(CoreError::Storage(
                    "event does not belong to session".into(),
                ));
            }
        }
    }
    tx.commit().map_err(storage)
}

pub(super) fn recent(
    conn: &Connection,
    session_id: &SessionId,
    limit: usize,
) -> Result<Vec<SessionFileTouch>, CoreError> {
    let mut stmt = conn.prepare_cached(RECENT).map_err(storage)?;
    let mut rows = stmt
        .query(params![
            session_id.as_str(),
            limit.min(MAX_EVENT_PAGE_SIZE) as i64
        ])
        .map_err(storage)?;
    let mut result = Vec::new();
    while let Some(row) = rows.next().map_err(storage)? {
        let touch_kind = match row.get::<_, String>(5).map_err(storage)?.as_str() {
            "read" => FileTouchKind::Read,
            "edit" => FileTouchKind::Edit,
            "move" => FileTouchKind::Move,
            "delete" => FileTouchKind::Delete,
            "search" => FileTouchKind::Search,
            _ => return Err(CoreError::Storage("invalid file operation".into())),
        };
        let status = match row.get::<_, String>(6).map_err(storage)?.as_str() {
            "completed" => FileTouchOutcome::Completed,
            "failed" => FileTouchOutcome::Failed,
            _ => return Err(CoreError::Storage("invalid file status".into())),
        };
        result.push(SessionFileTouch {
            session_id: session_id.clone(),
            event_id: row
                .get::<_, Option<i64>>(0)
                .map_err(storage)?
                .map(event_id_from_sql)
                .transpose()?,
            turn_id: TurnId::new(row.get::<_, String>(1).map_err(storage)?)?,
            runtime_id: RuntimeId::new(row.get::<_, String>(2).map_err(storage)?)?,
            rel_path: WorkspaceRelPath::try_from(row.get::<_, String>(3).map_err(storage)?)?,
            line: row.get(4).map_err(storage)?,
            touch_kind,
            status,
            created_at_ms: row.get(7).map_err(storage)?,
        });
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::SqliteStore;
    use kat0_nexus_core::session::{Criticality, EventKind};
    use kat0_nexus_core::traits::{NewSessionEvent, SessionStore};

    #[test]
    fn bounded_activity_is_atomic_indexed_and_forked() -> Result<(), Box<dyn std::error::Error>> {
        let store = SqliteStore::open_in_memory()?;
        let source = SessionId::new("source")?;
        let target = SessionId::new("target")?;
        store.ensure_session(&source, None, 1)?;
        let event = NewSessionEvent {
            session_id: source.clone(),
            turn_id: TurnId::new("turn")?,
            runtime_id: RuntimeId::new("codex")?,
            model_id: None,
            kind: EventKind::ToolResult,
            criticality: Criticality::Compressible,
            content: "activity".into(),
            created_at_ms: 1,
        };
        let first = store.append_event(&event)?;
        let second = store.append_event(&event)?;
        let a = SessionFileTouch {
            session_id: source.clone(),
            event_id: Some(first.event_id),
            turn_id: event.turn_id,
            runtime_id: event.runtime_id,
            rel_path: WorkspaceRelPath::new("src/lib.rs")?,
            line: std::num::NonZeroU32::new(7),
            touch_kind: FileTouchKind::Edit,
            status: FileTouchOutcome::Completed,
            created_at_ms: 1,
        };
        let b = SessionFileTouch {
            event_id: Some(second.event_id),
            status: FileTouchOutcome::Failed,
            ..a.clone()
        };
        let batch = [a.clone(), b.clone()];
        store.append_file_activity(&[], 0)?;
        assert!(store.append_file_activity(&batch, 1).is_err());
        store.append_file_activity(&batch, 2)?;
        assert!(store.recent_file_activity(&source, 0)?.is_empty());
        assert_eq!(store.recent_file_activity(&source, 1)?, vec![b.clone()]);
        assert_eq!(
            store.fork_session(&source, &target, a.event_id, None, 3)?,
            1
        );
        let copied = store.recent_file_activity(&target, 10)?;
        assert_eq!(copied.len(), 1);
        let fork_id = copied[0].event_id;
        assert!(fork_id.is_some() && fork_id != a.event_id);
        assert_eq!(
            copied[0],
            SessionFileTouch {
                session_id: target,
                event_id: fork_id,
                ..a.clone()
            }
        );
        assert!(
            store
                .append_file_activity(&[a.clone(), copied[0].clone()], 2)
                .is_err()
        );
        assert!(
            store
                .append_file_activity(
                    &[
                        a.clone(),
                        SessionFileTouch {
                            event_id: fork_id,
                            ..a.clone()
                        }
                    ],
                    2
                )
                .is_err()
        );
        assert_eq!(store.recent_file_activity(&source, 10)?, vec![b, a]);
        // Populate multiple sessions + ANALYZE so EXPLAIN QUERY PLAN reflects realistic statistics.
        {
            let conn = store.lock_conn()?;
            conn.execute_batch(
                "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<128)
                 INSERT INTO sessions (session_id, created_at_ms, updated_at_ms)
                 SELECT printf('bulk-%03d', i), i, i FROM n;
                 WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<1024)
                 INSERT INTO session_file_activity
                    (session_id, event_id, turn_id, runtime_id, rel_path, line, touch_kind, status, created_at_ms)
                 SELECT printf('bulk-%03d', ((i - 1) % 128) + 1), NULL, 't', 'codex',
                        printf('src/f%d.rs', i % 16), i, 'read', 'completed', i FROM n;
                 ANALYZE;",
            )?;
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {RECENT}"))?;
            let plan = stmt
                .query_map(params![source.as_str(), 10], |r| r.get::<_, String>(3))?
                .collect::<rusqlite::Result<Vec<_>>>()?
                .join(" ");
            assert!(
                plan.contains("idx_session_file_activity_session_event")
                    && !plan.contains("SCAN")
                    && !plan.contains("TEMP B-TREE"),
                "{plan}"
            );
        }
        Ok(())
    }
}
