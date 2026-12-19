// SPDX-License-Identifier: AGPL-3.0-only

//! Plans and blocked tasks: `task_state` holds the current state, while
//! `plan_snapshots` records which plan was in force since each event.

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::runtime::PlanStep;
use kat0_nexus_core::session::{EventId, SessionId, TaskItem, TaskStatus};
use rusqlite::{Connection, TransactionBehavior, params};

use super::event_id_to_sql;

/// Replaces the whole plan of the session, recording it as in force since `source_event_id`.
pub(super) fn replace_plan(
    conn: &mut Connection,
    session_id: &SessionId,
    source_event_id: EventId,
    steps: &[PlanStep],
    updated_at_ms: i64,
) -> Result<(), CoreError> {
    let sid = session_id.as_str();
    let source = event_id_to_sql(source_event_id)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|err| CoreError::storage("failed to begin plan transaction", err))?;

    tx.execute(
        "DELETE FROM task_state WHERE session_id = ?1 AND task_kind = 'plan'",
        params![sid],
    )
    .and_then(|_| {
        tx.execute(
            "DELETE FROM plan_snapshots WHERE session_id = ?1 AND event_id = ?2",
            params![sid, source],
        )
    })
    .map_err(|err| CoreError::storage("failed to retire previous plan", err))?;

    if steps.is_empty() {
        tx.execute(
            "INSERT INTO plan_snapshots (session_id, event_id, position, updated_at_ms)
             VALUES (?1, ?2, 0, ?3)",
            params![sid, source, updated_at_ms],
        )
        .map_err(|err| CoreError::storage("failed to record cleared plan", err))?;
    }
    for (position, step) in (1_i64..).zip(steps) {
        let task_id = format!("plan-{position}");
        tx.prepare_cached(
            "INSERT INTO task_state
                (session_id, source_event_id, position, task_id, title, status, updated_at_ms, task_kind)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'plan')",
        )
        .and_then(|mut stmt| {
            stmt.execute(params![
                sid,
                source,
                position,
                task_id,
                &step.content,
                step.status.as_str(),
                updated_at_ms,
            ])
        })
        .map_err(|err| CoreError::storage("failed to store plan step", err))?;
    }
    tx.execute(
        "INSERT INTO plan_snapshots
            (session_id, event_id, position, task_id, title, status, updated_at_ms)
         SELECT session_id, source_event_id, position, task_id, title, status, updated_at_ms
         FROM task_state
         WHERE session_id = ?1 AND task_kind = 'plan'",
        params![sid],
    )
    .map_err(|err| CoreError::storage("failed to snapshot plan", err))?;

    tx.commit()
        .map_err(|err| CoreError::storage("failed to commit plan", err))
}

/// Inserts or updates a blocked task, leaving the plan untouched.
pub(super) fn record_blocked(
    conn: &Connection,
    task: &TaskItem,
    source_event_id: EventId,
) -> Result<(), CoreError> {
    conn.execute(
        "INSERT INTO task_state
            (task_id, session_id, title, status, updated_at_ms, source_event_id, task_kind)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'blocked')
         ON CONFLICT(session_id, task_id) DO UPDATE SET
             title = excluded.title,
             status = excluded.status,
             updated_at_ms = excluded.updated_at_ms,
             source_event_id = excluded.source_event_id,
             task_kind = excluded.task_kind",
        params![
            &task.task_id,
            task.session_id.as_str(),
            &task.title,
            task.status.as_str(),
            task.updated_at_ms,
            event_id_to_sql(source_event_id)?,
        ],
    )
    .map_err(|err| CoreError::storage("failed to record blocked task", err))?;
    Ok(())
}

/// Lists the plan in step order followed by the blocked tasks, oldest first.
pub(super) fn list(conn: &Connection, session_id: &SessionId) -> Result<Vec<TaskItem>, CoreError> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT task_id, title, status, updated_at_ms
             FROM task_state
             WHERE session_id = ?1
             ORDER BY task_kind = 'blocked', position, updated_at_ms, task_id",
        )
        .map_err(|err| CoreError::storage("failed to prepare task list", err))?;
    let rows = stmt
        .query_map(params![session_id.as_str()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })
        .map_err(|err| CoreError::storage("failed to query tasks", err))?;

    let mut out = Vec::new();
    for row in rows {
        let (task_id, title, status, updated_at_ms) =
            row.map_err(|err| CoreError::storage("failed to read task", err))?;
        out.push(TaskItem {
            task_id,
            session_id: session_id.clone(),
            title,
            status: TaskStatus::parse(&status)?,
            updated_at_ms,
        });
    }
    Ok(out)
}
