// SPDX-License-Identifier: AGPL-3.0-only

//! Atomic fork of a logical session at a given event.

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
use kat0_nexus_core::session::{EventId, SessionId, SessionTitle};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use super::event_id_to_sql;

/// Pairs each copied event with its original by order of appearance. Expects the new
/// session as `?1`, the source session as `?2`, and the inclusive bound as `?3`.
const EVENT_MAP_CTE: &str = "
WITH source_events AS (
    SELECT event_id, ROW_NUMBER() OVER (ORDER BY event_id) AS ordinal
    FROM session_events WHERE session_id = ?2 AND event_id <= ?3
),
new_events AS (
    SELECT event_id, ROW_NUMBER() OVER (ORDER BY event_id) AS ordinal
    FROM session_events WHERE session_id = ?1
),
event_map AS (
    SELECT s.event_id AS old_id, n.event_id AS new_id
    FROM source_events s JOIN new_events n USING (ordinal)
)";

/// Copies the state of `source` in force at `up_to_event_id` into the new session `target`,
/// returning the number of copied events.
pub(super) fn fork(
    conn: &mut Connection,
    source: &SessionId,
    target: &SessionId,
    up_to_event_id: Option<EventId>,
    new_workspace_root: Option<&CanonicalWorkspaceRoot>,
    created_at_ms: i64,
) -> Result<usize, CoreError> {
    let bound = up_to_event_id.map_or(Ok(i64::MAX), event_id_to_sql)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|err| CoreError::storage("failed to begin fork transaction", err))?;

    insert_session(&tx, source, target, new_workspace_root, created_at_ms)?;
    let copied_events = tx
        .execute(
            "INSERT INTO session_events
                (session_id, turn_id, runtime_id, model_id, kind, criticality, content_hash, content, created_at_ms)
             SELECT ?1, turn_id, runtime_id, model_id, kind, criticality, content_hash, content, created_at_ms
             FROM session_events
             WHERE session_id = ?2 AND event_id <= ?3
             ORDER BY event_id ASC",
            params![target.as_str(), source.as_str(), bound],
        )
        .map_err(|err| CoreError::storage("failed to copy forked events", err))?;

    // `runtime_sessions` and `checkpoints` are intentionally NOT cloned, so the fork
    // starts from a clean conservative handoff.
    copy_mapped(
        &tx,
        "payload links",
        "INSERT INTO session_blob_links (session_id, event_id, blob_hash, created_at_ms)
         SELECT ?1, m.new_id, l.blob_hash, l.created_at_ms
         FROM session_blob_links l JOIN event_map m ON m.old_id = l.event_id
         WHERE l.session_id = ?2",
        source,
        target,
        bound,
    )?;
    copy_mapped(
        &tx,
        "plan snapshot",
        "INSERT INTO plan_snapshots
            (session_id, event_id, position, task_id, title, status, updated_at_ms)
         SELECT ?1, COALESCE(m.new_id, 0), p.position, p.task_id, p.title, p.status, p.updated_at_ms
         FROM plan_snapshots p LEFT JOIN event_map m ON m.old_id = p.event_id
         WHERE p.session_id = ?2
           AND p.event_id = (SELECT MAX(event_id) FROM plan_snapshots
                             WHERE session_id = ?2 AND event_id <= ?3)",
        source,
        target,
        bound,
    )?;
    tx.execute(
        "INSERT INTO task_state
            (task_id, session_id, title, status, updated_at_ms, position, source_event_id, task_kind)
         SELECT task_id, session_id, title, status, updated_at_ms, position, event_id, 'plan'
         FROM plan_snapshots
         WHERE session_id = ?1 AND task_id IS NOT NULL",
        params![target.as_str()],
    )
    .map_err(|err| CoreError::storage("failed to restore forked plan", err))?;
    copy_mapped(
        &tx,
        "blocked tasks",
        "INSERT INTO task_state
            (task_id, session_id, title, status, updated_at_ms, position, source_event_id, task_kind)
         SELECT t.task_id, ?1, t.title, t.status, t.updated_at_ms, t.position,
                COALESCE(m.new_id, 0), t.task_kind
         FROM task_state t LEFT JOIN event_map m ON m.old_id = t.source_event_id
         WHERE t.session_id = ?2 AND t.task_kind = 'blocked' AND t.source_event_id <= ?3",
        source,
        target,
        bound,
    )?;

    copy_mapped(
        &tx,
        "file activity",
        "INSERT INTO session_file_activity
            (session_id,event_id,turn_id,runtime_id,rel_path,line,touch_kind,status,created_at_ms)
         SELECT ?1,m.new_id,a.turn_id,a.runtime_id,a.rel_path,a.line,a.touch_kind,a.status,a.created_at_ms
         FROM session_file_activity a JOIN event_map m ON m.old_id = a.event_id
         WHERE a.session_id = ?2 AND a.event_id <= ?3 ORDER BY a.activity_id",
        source, target, bound,
    )?;
    tx.commit()
        .map_err(|err| CoreError::storage("failed to commit fork transaction", err))?;
    Ok(copied_events)
}

fn insert_session(
    tx: &Transaction<'_>,
    source: &SessionId,
    target: &SessionId,
    new_workspace_root: Option<&CanonicalWorkspaceRoot>,
    created_at_ms: i64,
) -> Result<(), CoreError> {
    let source_row: Option<(Option<String>, Option<String>)> = tx
        .query_row(
            "SELECT workspace_root, title FROM sessions WHERE session_id = ?1",
            params![source.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|err| CoreError::storage("failed to lookup source session", err))?;
    let Some((source_workspace, source_title)) = source_row else {
        return Err(CoreError::InvalidIdentifier {
            kind: "SessionId",
            reason: "source session does not exist",
        });
    };

    let workspace = new_workspace_root
        .map(|root| root.as_str().to_owned())
        .or(source_workspace);
    let title = source_title
        .as_deref()
        .and_then(|title| SessionTitle::from_prompt(&format!("Fork: {title}")));
    tx.execute(
        "INSERT INTO sessions (session_id, workspace_root, title, created_at_ms, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?4)",
        params![
            target.as_str(),
            workspace,
            title.as_ref().map(SessionTitle::as_str),
            created_at_ms,
        ],
    )
    .map_err(|err| CoreError::storage("failed to insert forked session", err))?;
    Ok(())
}

/// Runs `insert_sql` with [`EVENT_MAP_CTE`] in scope.
fn copy_mapped(
    tx: &Transaction<'_>,
    what: &str,
    insert_sql: &str,
    source: &SessionId,
    target: &SessionId,
    bound: i64,
) -> Result<(), CoreError> {
    tx.execute(
        &format!("{EVENT_MAP_CTE}\n{insert_sql}"),
        params![target.as_str(), source.as_str(), bound],
    )
    .map_err(|err| CoreError::storage(format!("failed to copy forked {what}"), err))?;
    Ok(())
}
