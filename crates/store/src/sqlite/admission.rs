// SPDX-License-Identifier: AGPL-3.0-only

//! Conditional admission and its atomic permission audit.

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::{
    ApprovalScope, CanonicalWorkspaceRoot, PermissionAuditRecord, PermissionDecision, TrustScope,
};
use rusqlite::{Connection, ToSql, TransactionBehavior, params, params_from_iter};

use super::SqliteStore;
use super::policies::{INSERT_PERMISSION_AUDIT_SQL, upsert_mcp_tool_grant, upsert_workspace_trust};

const MAX_ANCESTORS: usize = CanonicalWorkspaceRoot::MAX_ANCESTOR_ENTRIES;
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

/// Operation whose persisted restrictions must be checked before admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionTarget {
    /// A workspace-scoped operation or trust approval.
    Workspace {
        /// Canonical file path if the operation targets a file.
        operation_path: Option<CanonicalWorkspaceRoot>,
    },
    /// An MCP tool invocation.
    Mcp {
        /// Qualified `server/upstream` key used for reads and persistent grants.
        qualified_tool: String,
        /// Previously used exposed name, checked for a persisted denial when distinct.
        legacy_tool: Option<String>,
    },
}

/// Evidence supplied by the permission authority for an approved operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionRequest {
    /// SQLite revocation sequence observed when the ticket was opened.
    pub opened_seq: u64,
    /// Approved scope. Only `Persistent` writes a durable grant.
    pub scope: ApprovalScope,
    /// Operation under review. A persistent workspace approval grants trust to the root.
    pub target: AdmissionTarget,
    /// Redacted audit record. Its root is the effective workspace, and its timestamp
    /// is also used for any durable grant. The store assigns the audit ID.
    pub audit: PermissionAuditRecord,
}

/// Result of a committed admission transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionResult {
    /// The admission audit and any durable grant were committed.
    Committed,
    /// The stale rejection was audited and committed without a durable grant.
    StaleRejected,
}

impl SqliteStore {
    pub(crate) fn revocation_sequence(&self) -> Result<u64, CoreError> {
        let conn = self.lock_conn()?;
        read_revocation_sequence(&conn)
    }

    pub(crate) fn admit_permission(
        &self,
        request: &AdmissionRequest,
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
                stmt.execute(params![root.as_str(), action, scope, audit.recorded_at_ms])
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
