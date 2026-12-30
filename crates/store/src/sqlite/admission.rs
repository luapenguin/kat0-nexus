// SPDX-License-Identifier: AGPL-3.0-only

//! Conditional admission and its atomic permission audit.

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::{
    AdmissionRequest, AdmissionResult, AdmissionTarget, ApprovalScope, CanonicalWorkspaceRoot,
    PermissionAuditRecord, PermissionDecision, TrustScope, WorkspaceTrustRecord,
};
use rusqlite::{Connection, ToSql, TransactionBehavior, params, params_from_iter};

use super::SqliteStore;
use super::policies::{
    INSERT_PERMISSION_AUDIT_SQL, read_workspace_trust, upsert_mcp_tool_grant,
    upsert_workspace_trust,
};

/// Cross-process revocation snapshot read from SQLite in a single worker call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationDelta {
    /// Current monotonic `revocation_counter.seq`.
    pub seq: u64,
    /// Canonical roots with `last_revocation_seq > since_seq`, ordered ascending.
    pub revoked_roots: Vec<(CanonicalWorkspaceRoot, u64)>,
    /// Whether more than 256 roots were pending. In
    /// that case `seq` is the last returned root's sequence, so the caller
    /// resumes from it instead of skipping unread rows.
    pub truncated: bool,
}

/// Maximum workspace revocation rows returned by one delta read.
const MAX_REVOCATION_DELTA_ROWS: usize = 256;

const MAX_ANCESTORS: usize = CanonicalWorkspaceRoot::MAX_ANCESTOR_ENTRIES;
const REVOCATIONS_SINCE_SQL: &str = "SELECT workspace_root, last_revocation_seq
     FROM workspace_revocations
     WHERE last_revocation_seq > ?1
     ORDER BY last_revocation_seq ASC
     LIMIT ?2";
const MCP_DENY_SQL: &str = "SELECT EXISTS (SELECT 1 FROM mcp_tool_grants
     WHERE workspace_root = ?1 AND tool_name IN (?2, ?3) AND decision = 'deny')";

// One cached statement for all depths. Tests bind-check the 256 root slots
// against MAX_ANCESTORS, including the sequence parameter separately.
const ANCESTOR_REVOCATION_SQL: &str =
    "SELECT EXISTS (SELECT 1 FROM workspace_revocations
     WHERE last_revocation_seq > ?1 AND workspace_root IN (
         ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
         ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
         ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
         ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
         ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
         ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
         ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
         ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
     ))";

impl SqliteStore {
    pub(crate) fn revocation_sequence(&self) -> Result<u64, CoreError> {
        let conn = self.lock_conn()?;
        read_revocation_sequence(&conn)
    }

    pub(crate) fn revocation_delta(&self, since_seq: u64) -> Result<RevocationDelta, CoreError> {
        let conn = self.lock_conn()?;
        read_revocation_delta(&conn, since_seq)
    }

    pub(crate) fn get_workspace_trust_with_revocations(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        since_seq: u64,
    ) -> Result<(Option<WorkspaceTrustRecord>, RevocationDelta), CoreError> {
        // One read transaction: trust and revocations share a WAL snapshot.
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|err| CoreError::storage("failed to begin trust snapshot", err))?;
        let trust = read_workspace_trust(&tx, workspace_root)?;
        let delta = read_revocation_delta(&tx, since_seq)?;
        tx.finish()
            .map_err(|err| CoreError::storage("failed to finish trust snapshot", err))?;
        Ok((trust, delta))
    }

    pub(crate) fn admit_permission(
        &self,
        request: &AdmissionRequest,
    ) -> Result<AdmissionResult, CoreError> {
        self.admit_permission_with_audit(request, None)
    }

    pub(crate) fn admit_permission_with_audit(
        &self,
        request: &AdmissionRequest,
        evaluation: Option<&PermissionAuditRecord>,
    ) -> Result<AdmissionResult, CoreError> {
        let root = &request.audit.workspace_root;
        let root_ancestors = root.ancestors_bounded(MAX_ANCESTORS)?;
        let path_ancestors = match &request.target {
            AdmissionTarget::Workspace { operation_path } => operation_path
                .as_ref()
                .map(|path| path.ancestors_bounded(MAX_ANCESTORS))
                .transpose()?,
            AdmissionTarget::Mcp { .. } => None,
        };

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| CoreError::storage("failed to begin permission admission", err))?;
        let current_seq = read_revocation_sequence(&tx)?;
        let revoked = if current_seq > request.opened_seq {
            let mut query = tx
                .prepare_cached(ANCESTOR_REVOCATION_SQL)
                .map_err(|err| CoreError::storage("failed to prepare ancestor lookup", err))?;
            let ancestors = path_ancestors.as_deref().unwrap_or(&root_ancestors);
            let opened_seq = i64::try_from(request.opened_seq)
                .map_err(|err| CoreError::storage("invalid ticket revocation sequence", err))?;
            ancestor_was_revoked(&mut query, opened_seq, ancestors)?
                || (!ancestors.contains(&root.as_str())
                    && ancestor_was_revoked(&mut query, opened_seq, &root_ancestors)?)
        } else {
            // A snapshot from a newer database cannot authorize against this state.
            current_seq < request.opened_seq
        };
        let rejected = revoked || has_persisted_denial(&tx, root, &request.target)?;
        let audit = &request.audit;
        let stale_action;
        let (action, scope) = if rejected {
            stale_action = format!("stale_rejected:{}", audit.action);
            (stale_action.as_str(), PermissionDecision::Deny.as_str())
        } else {
            (audit.action.as_str(), audit.scope.as_str())
        };

        tx.prepare_cached(INSERT_PERMISSION_AUDIT_SQL)
            .and_then(|mut stmt| {
                stmt.execute(params![root.as_str(), action, scope, audit.recorded_at_ms])?;
                if !rejected && let Some(evaluation) = evaluation {
                    stmt.execute(params![
                        root.as_str(),
                        evaluation.action,
                        evaluation.scope,
                        evaluation.recorded_at_ms,
                    ])?;
                }
                Ok(())
            })
            .map_err(|err| CoreError::storage("failed to audit permission admission", err))?;

        if !rejected && request.scope == ApprovalScope::Persistent {
            match &request.target {
                AdmissionTarget::Workspace { .. } => {
                    upsert_workspace_trust(
                        &tx,
                        root,
                        TrustScope::Persistent,
                        audit.recorded_at_ms,
                    )?;
                }
                AdmissionTarget::Mcp { qualified_tool, .. } => upsert_mcp_tool_grant(
                    &tx,
                    root,
                    qualified_tool,
                    PermissionDecision::Allow,
                    audit.recorded_at_ms,
                )?,
            }
        }

        tx.commit()
            .map_err(|err| CoreError::storage("failed to commit permission admission", err))?;
        Ok(if rejected {
            AdmissionResult::StaleRejected
        } else {
            AdmissionResult::Committed
        })
    }
}

fn read_revocation_sequence(conn: &Connection) -> Result<u64, CoreError> {
    let seq: i64 = conn
        .query_row(
            "SELECT seq FROM revocation_counter WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .map_err(|err| CoreError::storage("failed to read revocation sequence", err))?;
    u64::try_from(seq).map_err(|err| CoreError::storage("invalid stored revocation sequence", err))
}

fn read_revocation_delta(conn: &Connection, since_seq: u64) -> Result<RevocationDelta, CoreError> {
    let seq = read_revocation_sequence(conn)?;
    if seq <= since_seq {
        return Ok(RevocationDelta {
            seq,
            revoked_roots: Vec::new(),
            truncated: false,
        });
    }
    let since = i64::try_from(since_seq)
        .map_err(|err| CoreError::storage("invalid revocation watermark", err))?;
    // One extra row detects truncation without a second query.
    let limit = i64::try_from(MAX_REVOCATION_DELTA_ROWS + 1)
        .map_err(|err| CoreError::storage("invalid revocation delta limit", err))?;
    let mut stmt = conn
        .prepare_cached(REVOCATIONS_SINCE_SQL)
        .map_err(|err| CoreError::storage("failed to prepare revocation delta query", err))?;
    let rows = stmt
        .query_map([since, limit], |row| {
            let root: String = row.get(0)?;
            let rev_seq: i64 = row.get(1)?;
            Ok((root, rev_seq))
        })
        .map_err(|err| CoreError::storage("failed to query revocation delta", err))?;
    let mut revoked_roots = Vec::new();
    for row in rows {
        let (root_str, rev_seq) =
            row.map_err(|err| CoreError::storage("failed to decode revocation delta row", err))?;
        let root = CanonicalWorkspaceRoot::new(root_str)?;
        let rev_seq = u64::try_from(rev_seq)
            .map_err(|err| CoreError::storage("invalid workspace revocation sequence", err))?;
        revoked_roots.push((root, rev_seq));
    }
    let truncated = revoked_roots.len() > MAX_REVOCATION_DELTA_ROWS;
    if !truncated {
        return Ok(RevocationDelta {
            seq,
            revoked_roots,
            truncated,
        });
    }
    revoked_roots.truncate(MAX_REVOCATION_DELTA_ROWS);
    let seq = revoked_roots
        .last()
        .map_or(since_seq, |(_, rev_seq)| *rev_seq);
    Ok(RevocationDelta {
        seq,
        revoked_roots,
        truncated,
    })
}

fn ancestor_was_revoked(
    query: &mut rusqlite::Statement<'_>,
    opened_seq: i64,
    ancestors: &[&str],
) -> Result<bool, CoreError> {
    let mut padded = [None; MAX_ANCESTORS];
    for (slot, ancestor) in padded.iter_mut().zip(ancestors) {
        *slot = Some(*ancestor);
    }
    let parameters = std::iter::once(&opened_seq as &dyn ToSql)
        .chain(padded.iter().map(|slot| slot as &dyn ToSql));
    query
        .query_row(params_from_iter(parameters), |row| row.get(0))
        .map_err(|err| CoreError::storage("failed to check ancestor revocations", err))
}

fn has_persisted_denial(
    conn: &Connection,
    root: &CanonicalWorkspaceRoot,
    target: &AdmissionTarget,
) -> Result<bool, CoreError> {
    // Trust scope is independent per effective workspace. An ancestor change is
    // checked separately against the ticket's sequence.
    let denied = conn
        .prepare_cached(
            "SELECT EXISTS (SELECT 1 FROM workspace_policies
             WHERE workspace_root = ?1 AND scope = 'denied')",
        )
        .and_then(|mut stmt| stmt.query_row([root.as_str()], |row| row.get(0)))
        .map_err(|err| CoreError::storage("failed to check persisted trust denial", err))?;
    if denied {
        return Ok(true);
    }
    if let AdmissionTarget::Mcp {
        qualified_tool,
        legacy_tool,
    } = target
    {
        let legacy = legacy_tool
            .as_deref()
            .filter(|name| *name != qualified_tool.as_str());
        return conn
            .prepare_cached(MCP_DENY_SQL)
            .and_then(|mut stmt| {
                stmt.query_row(params![root.as_str(), qualified_tool, legacy], |row| {
                    row.get(0)
                })
            })
            .map_err(|err| CoreError::storage("failed to check persisted MCP denial", err));
    }
    Ok(false)
}

#[cfg(test)]
mod tests;
