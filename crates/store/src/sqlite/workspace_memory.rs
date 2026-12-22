// SPDX-License-Identifier: AGPL-3.0-only

use super::SqliteStore;
use kat0_nexus_core::{
    error::CoreError,
    redaction::SecretRedactor,
    session::files::{
        FileTouchKind, FileTouchOutcome, SessionFileTouch, WorkspaceRelPath, WorkspaceSignal,
    },
};
use rusqlite::{Connection, TransactionBehavior, params};
use std::collections::BTreeMap;

const RECENT: &str = "
    SELECT rel_path, last_git_head, edit_weight + read_weight, last_seen_at_ms,
        max(coalesce((SELECT weight FROM workspace_file_cooccurrence
                      WHERE workspace_root = ?1 AND path_a = rel_path
                      ORDER BY weight DESC LIMIT 1), 0),
            coalesce((SELECT weight FROM workspace_file_cooccurrence
                      WHERE workspace_root = ?1 AND path_b = rel_path
                      ORDER BY weight DESC LIMIT 1), 0))
    FROM workspace_file_signals WHERE workspace_root = ?1
    ORDER BY last_seen_at_ms DESC, rel_path LIMIT ?2";

const UPSERT_SIGNAL: &str = "
    INSERT INTO workspace_file_signals VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
    ON CONFLICT(workspace_root, rel_path) DO UPDATE SET
        last_git_head = CASE WHEN excluded.last_seen_at_ms >= last_seen_at_ms
                             THEN excluded.last_git_head ELSE last_git_head END,
        edit_weight = edit_weight + excluded.edit_weight,
        read_weight = read_weight + excluded.read_weight,
        last_seen_at_ms = max(last_seen_at_ms, excluded.last_seen_at_ms)";

// At most 2000 prior signals and 512 incoming paths. Cascades remove both
// orientations of a pruned path before we generate this turn's pairs.
const PRUNE: &str = "
    DELETE FROM workspace_file_signals WHERE workspace_root = ?1 AND rel_path IN (
        SELECT rel_path FROM workspace_file_signals WHERE workspace_root = ?1
        ORDER BY last_seen_at_ms DESC, rel_path LIMIT 2512 OFFSET ?2
    ) RETURNING rel_path";

const UPSERT_PAIR: &str = "
    INSERT INTO workspace_file_cooccurrence VALUES (?1, ?2, ?3, ?4, ?5)
    ON CONFLICT(workspace_root, path_a, path_b) DO UPDATE SET
        weight = weight + excluded.weight,
        last_seen_at_ms = max(last_seen_at_ms, excluded.last_seen_at_ms)";

fn terms(path: &str) -> String {
    let mut result = String::new();
    for word in path
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
    {
        if result
            .split_ascii_whitespace()
            .any(|s| s.eq_ignore_ascii_case(word))
        {
            continue;
        }
        if result.len() + usize::from(!result.is_empty()) + word.len() > 256 {
            break;
        }
        if !result.is_empty() {
            result.push(' ')
        }
        result.push_str(&word.to_ascii_lowercase());
    }
    result
}

fn update(
    conn: &mut Connection,
    root: &str,
    head: Option<&str>,
    batch: &[SessionFileTouch],
    redactor: &SecretRedactor,
    limit: usize,
) -> rusqlite::Result<()> {
    let mut files = BTreeMap::new();
    for t in batch.iter().take(512) {
        if t.status != FileTouchOutcome::Completed
            || t.touch_kind == FileTouchKind::Delete
            || redactor.contains_secret(t.rel_path.as_str())
        {
            continue;
        }
        let edit = matches!(t.touch_kind, FileTouchKind::Edit | FileTouchKind::Move);
        let entry = files
            .entry(t.rel_path.as_str())
            .or_insert((false, t.created_at_ms));
        entry.0 |= edit;
        entry.1 = entry.1.max(t.created_at_ms);
    }
    if files.is_empty() {
        return Ok(());
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    {
        let mut signal = tx.prepare_cached(UPSERT_SIGNAL)?;
        for (&path, &(edit, time)) in &files {
            let (e, r) = if edit { (4., 0.) } else { (0., 1.) };
            signal.execute(params![root, path, head, e, r, time, terms(path)])?;
        }
        let mut prune = tx.prepare_cached(PRUNE)?;
        let removed = prune.query_map(params![root, limit.clamp(32, 2000) as i64], |row| {
            row.get::<_, String>(0)
        })?;
        for path in removed {
            files.remove(path?.as_str());
        }
        // Cap quadratic work at 496 pairs per turn, prioritizing edited files.
        let mut paths: Vec<_> = files.into_iter().collect();
        paths.sort_by_key(|(_, (edit, _))| !edit);
        paths.truncate(32);
        paths.sort_unstable();
        let mut pair = tx.prepare_cached(UPSERT_PAIR)?;
        for (i, &(a, (ea, ta))) in paths.iter().enumerate() {
            for &(b, (eb, tb)) in &paths[i + 1..] {
                pair.execute(params![
                    root,
                    a,
                    b,
                    if ea && eb { 4. } else { 1. },
                    ta.max(tb)
                ])?;
            }
        }
    }
    tx.commit()
}

fn storage(e: rusqlite::Error) -> CoreError {
    CoreError::storage("workspace memory", e)
}

impl SqliteStore {
    pub(crate) fn remember(
        &self,
        root: &str,
        head: Option<&str>,
        batch: &[SessionFileTouch],
        redactor: &SecretRedactor,
        limit: usize,
    ) -> Result<(), CoreError> {
        update(&mut *self.lock_conn()?, root, head, batch, redactor, limit).map_err(storage)
    }
    pub(crate) fn signals(
        &self,
        root: &str,
        limit: usize,
    ) -> Result<Vec<WorkspaceSignal>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare_cached(RECENT).map_err(storage)?;
        let rows = stmt
            .query_map(params![root, limit.min(2000) as i64], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })
            .map_err(storage)?;
        let mut result = Vec::new();
        for row in rows {
            let (path, head, weight, seen, affinity) = row.map_err(storage)?;
            result.push(WorkspaceSignal {
                path: WorkspaceRelPath::try_from(path)?,
                head,
                weight,
                seen,
                affinity,
            });
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kat0_nexus_core::session::{RuntimeId, SessionId, TurnId};
    #[test]
    fn workspace_memory_prunes_pairs_isolates_and_redacts() -> Result<(), Box<dyn std::error::Error>>
    {
        let store = SqliteStore::open_in_memory()?;
        let mut redactor = SecretRedactor::new();
        redactor.register("private-token".into());
        let mut batch = Vec::new();
        for i in 0..512 {
            batch.push(SessionFileTouch {
                session_id: SessionId::new("s")?,
                event_id: None,
                turn_id: TurnId::new("t")?,
                runtime_id: RuntimeId::new("r")?,
                rel_path: WorkspaceRelPath::new(format!("Src/src/{i:03}.rs"))?,
                line: None,
                touch_kind: FileTouchKind::Edit,
                status: FileTouchOutcome::Completed,
                created_at_ms: i,
            });
        }
        batch[0].rel_path = WorkspaceRelPath::new("private-token/file")?;
        batch[1].touch_kind = FileTouchKind::Delete;
        store.remember("/b", None, &batch[..5], &redactor, 32)?;
        store.remember("/a", Some("abc"), &batch[..34], &redactor, 32)?;
        store.remember("/a", Some("def"), &batch, &redactor, 32)?;
        let a = store.signals("/a", 500)?;
        assert_eq!(a.len(), 32);
        assert_eq!(a[0].path.as_str(), "Src/src/511.rs");
        let b = store.signals("/b", 500)?;
        // batch[0] redacted, batch[1] Delete ignored -> 3 remaining signals.
        assert_eq!(b.len(), 3);
        assert!(b.iter().all(|s| s.affinity == 4.));
        assert!(b.iter().all(|s| s.path.as_str() != "Src/src/001.rs"));
        let conn = store.lock_conn()?;
        let pairs: i64 = conn.query_row(
            "SELECT count(*) FROM workspace_file_cooccurrence WHERE workspace_root='/a'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(pairs, 32 * 31 / 2);
        let words: String = conn.query_row(
            "SELECT terms_redacted FROM workspace_file_signals
             WHERE workspace_root='/a' ORDER BY last_seen_at_ms DESC LIMIT 1",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(words, "src 511 rs");
        assert_eq!(terms(&format!("src/{}", "a".repeat(256))), "src");
        drop(conn);

        // Equal-timestamp tie-breaking keeps ascending rel_path and partially prunes pairs.
        let mut tied = Vec::new();
        for i in 0..40 {
            tied.push(SessionFileTouch {
                session_id: SessionId::new("s")?,
                event_id: None,
                turn_id: TurnId::new("t")?,
                runtime_id: RuntimeId::new("r")?,
                rel_path: WorkspaceRelPath::new(format!("src/f{i:02}.rs"))?,
                line: None,
                touch_kind: FileTouchKind::Edit,
                status: FileTouchOutcome::Completed,
                created_at_ms: 100,
            });
        }
        store.remember("/tied", Some("h1"), &tied[..32], &redactor, 32)?;
        // Introduce 2 newer files at ts=200: f30 and f31 (highest rel_path at ts=100) must prune,
        // while f00..f29 survive along with their mutual pairs.
        let newer: Vec<_> = tied[32..34]
            .iter()
            .cloned()
            .map(|mut t| {
                t.created_at_ms = 200;
                t
            })
            .collect();
        store.remember("/tied", Some("h2"), &newer, &redactor, 32)?;
        let surviving = store.signals("/tied", 64)?;
        assert_eq!(surviving.len(), 32);
        assert_eq!(surviving[0].path.as_str(), "src/f32.rs");
        assert_eq!(surviving[1].path.as_str(), "src/f33.rs");
        assert_eq!(surviving[2].path.as_str(), "src/f00.rs");
        assert_eq!(surviving[31].path.as_str(), "src/f29.rs");
        assert!(
            surviving
                .iter()
                .all(|s| !matches!(s.path.as_str(), "src/f30.rs" | "src/f31.rs"))
        );
        let conn = store.lock_conn()?;
        let tied_pairs: i64 = conn.query_row(
            "SELECT count(*) FROM workspace_file_cooccurrence WHERE workspace_root='/tied'",
            [],
            |r| r.get(0),
        )?;
        // 30 surviving old files have 30*29/2 mutual pairs + 1 pair between the 2 newer files.
        assert_eq!(tied_pairs, 30 * 29 / 2 + 1);

        // Populate multiple workspaces + ANALYZE so EXPLAIN QUERY PLAN reflects real statistics.
        conn.execute_batch(
            "WITH RECURSIVE r(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM r WHERE i<64),
             f(j) AS (VALUES(1) UNION ALL SELECT j+1 FROM f WHERE j<40)
             INSERT OR IGNORE INTO workspace_file_signals
                (workspace_root, rel_path, last_git_head, edit_weight, read_weight, last_seen_at_ms, terms_redacted)
             SELECT printf('/ws-%02d', r.i), printf('src/f%02d.rs', f.j), 'h', 4.0, 0.0, (f.j / 4) * 10, 'src'
             FROM r CROSS JOIN f;
             ANALYZE;",
        )?;
        let recent_plan = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {RECENT}"))?
            .query_map(params!["/ws-01", 32], |r| r.get::<_, String>(3))?
            .collect::<Result<Vec<_>, _>>()?
            .join(" ");
        for index in [
            "idx_workspace_signals_recent",
            "idx_workspace_cooccurrence_weight",
            "idx_workspace_pair_b",
        ] {
            assert!(recent_plan.contains(index), "{recent_plan}");
        }
        assert!(
            !recent_plan.contains("SCAN") && !recent_plan.contains("TEMP B-TREE"),
            "{recent_plan}"
        );
        let prune_plan = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {PRUNE}"))?
            .query_map(params!["/ws-01", 32], |r| r.get::<_, String>(3))?
            .collect::<Result<Vec<_>, _>>()?
            .join(" ");
        assert!(
            prune_plan.contains("idx_workspace_signals_recent")
                && !prune_plan.contains("SCAN")
                && !prune_plan.contains("TEMP B-TREE"),
            "{prune_plan}"
        );
        Ok(())
    }
}
