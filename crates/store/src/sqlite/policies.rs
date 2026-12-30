// SPDX-License-Identifier: AGPL-3.0-only

//! Persisted workspace trust, MCP grants, and permission audits.

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::mcp::McpToolGrant;
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, PermissionAuditRecord, PermissionDecision, TrustScope,
    WorkspaceTrustRecord,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use super::SqliteStore;

const WORKSPACE_PERMISSION_AUDIT_SQL: &str =
    "SELECT audit_id, workspace_root, action, scope, recorded_at_ms
     FROM permission_audit
     WHERE workspace_root = ?1
     ORDER BY audit_id DESC
     LIMIT ?2";

const GLOBAL_PERMISSION_AUDIT_SQL: &str =
    "SELECT audit_id, workspace_root, action, scope, recorded_at_ms
     FROM permission_audit
     ORDER BY audit_id DESC
     LIMIT ?1";

pub(super) const INSERT_PERMISSION_AUDIT_SQL: &str =
    "INSERT INTO permission_audit (workspace_root, action, scope, recorded_at_ms)
     VALUES (?1, ?2, ?3, ?4)";

pub(super) fn upsert_workspace_trust(
    tx: &Transaction<'_>,
    root: &CanonicalWorkspaceRoot,
    scope: TrustScope,
    updated_at_ms: i64,
) -> Result<(), CoreError> {
    tx.execute(
        "INSERT INTO workspace_policies (workspace_root, scope, updated_at_ms)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(workspace_root) DO UPDATE SET
             scope = excluded.scope,
             updated_at_ms = excluded.updated_at_ms",
        params![root.as_str(), scope.as_str(), updated_at_ms],
    )
    .map_err(|err| CoreError::storage("failed to upsert workspace trust", err))?;
    Ok(())
}

pub(super) fn upsert_mcp_tool_grant(
    tx: &Transaction<'_>,
    root: &CanonicalWorkspaceRoot,
    tool_name: &str,
    decision: PermissionDecision,
    updated_at_ms: i64,
) -> Result<(), CoreError> {
    tx.execute(
        "INSERT INTO mcp_tool_grants (workspace_root, tool_name, decision, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(workspace_root, tool_name) DO UPDATE SET
             decision = excluded.decision,
             updated_at_ms = excluded.updated_at_ms",
        params![root.as_str(), tool_name, decision.as_str(), updated_at_ms],
    )
    .map_err(|err| CoreError::storage("failed to upsert mcp_tool_grant", err))?;
    Ok(())
}

/// Reads the persisted trust record of `workspace_root` on `conn`.
pub(super) fn read_workspace_trust(
    conn: &Connection,
    workspace_root: &CanonicalWorkspaceRoot,
) -> Result<Option<WorkspaceTrustRecord>, CoreError> {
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

fn advance_revocation_sequence(tx: &Transaction<'_>) -> Result<i64, CoreError> {
    tx.query_row(
        "UPDATE revocation_counter SET seq = seq + 1
         WHERE id = 1 AND seq < ?1
         RETURNING seq",
        [i64::MAX],
        |row| row.get(0),
    )
    .optional()
    .map_err(|err| CoreError::storage("failed to advance revocation counter", err))?
    .ok_or_else(|| CoreError::Storage("revocation counter is missing or exhausted".to_owned()))
}

fn record_workspace_revocation(
    tx: &Transaction<'_>,
    root: &CanonicalWorkspaceRoot,
) -> Result<(), CoreError> {
    let seq = advance_revocation_sequence(tx)?;
    tx.execute(
        "INSERT INTO workspace_revocations (workspace_root, last_revocation_seq) VALUES (?1, ?2)
         ON CONFLICT(workspace_root) DO UPDATE SET last_revocation_seq = excluded.last_revocation_seq",
        params![root.as_str(), seq],
    )
    .map_err(|err| CoreError::storage("failed to record workspace revocation", err))?;
    Ok(())
}

impl SqliteStore {
    pub(super) fn set_workspace_trust(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        scope: TrustScope,
        updated_at_ms: i64,
    ) -> Result<(), CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        upsert_workspace_trust(&tx, workspace_root, scope, updated_at_ms)?;
        if scope == TrustScope::Denied {
            record_workspace_revocation(&tx, workspace_root)?;
        }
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

    pub(super) fn get_workspace_trust(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
    ) -> Result<Option<WorkspaceTrustRecord>, CoreError> {
        let conn = self.lock_conn()?;
        read_workspace_trust(&conn, workspace_root)
    }

    pub(super) fn list_workspace_trusts(&self) -> Result<Vec<WorkspaceTrustRecord>, CoreError> {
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

    pub(super) fn revoke_workspace_trust(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        revoked_at_ms: i64,
    ) -> Result<bool, CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        let deleted = tx
            .execute(
                "DELETE FROM workspace_policies WHERE workspace_root = ?1",
                params![workspace_root.as_str()],
            )
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        record_workspace_revocation(&tx, workspace_root)?;
        tx.execute(
            "INSERT INTO permission_audit (workspace_root, action, scope, recorded_at_ms)
             VALUES (?1, 'revoke', 'denied', ?2)",
            params![workspace_root.as_str(), revoked_at_ms],
        )
        .map_err(|err| CoreError::Storage(err.to_string()))?;
        tx.commit()
            .map_err(|err| CoreError::Storage(err.to_string()))?;
        Ok(deleted > 0)
    }

    pub(super) fn set_mcp_tool_grant(&self, grant: &McpToolGrant) -> Result<(), CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| CoreError::Storage(format!("failed to begin grant tx: {err}")))?;
        upsert_mcp_tool_grant(
            &tx,
            &grant.workspace_root,
            &grant.tool_name,
            grant.decision,
            grant.updated_at_ms,
        )?;
        if grant.decision == PermissionDecision::Deny {
            advance_revocation_sequence(&tx)?;
        }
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

    pub(super) fn get_mcp_tool_grant(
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

    pub(super) fn list_mcp_tool_grants(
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

    pub(super) fn revoke_mcp_tool_grant(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        tool_name: &str,
        revoked_at_ms: i64,
    ) -> Result<bool, CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| CoreError::Storage(format!("failed to begin revoke tx: {err}")))?;
        let removed = tx
            .execute(
                "DELETE FROM mcp_tool_grants
                 WHERE workspace_root = ?1 AND tool_name = ?2",
                params![workspace_root.as_str(), tool_name],
            )
            .map_err(|err| CoreError::Storage(format!("failed to revoke mcp_tool_grant: {err}")))?;
        advance_revocation_sequence(&tx)?;
        tx.execute(
            "INSERT INTO permission_audit (workspace_root, action, scope, recorded_at_ms)
             VALUES (?1, ?2, 'revoked', ?3)",
            params![
                workspace_root.as_str(),
                format!("mcp_revoke:{tool_name}"),
                revoked_at_ms,
            ],
        )
        .map_err(|err| {
            CoreError::Storage(format!("failed to audit mcp_tool_grant revoke: {err}"))
        })?;
        tx.commit()
            .map_err(|err| CoreError::Storage(format!("failed to commit revoke tx: {err}")))?;
        Ok(removed > 0)
    }

    pub(super) fn revoke_all_mcp_tool_grants(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        revoked_at_ms: i64,
    ) -> Result<usize, CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| CoreError::Storage(format!("failed to begin revoke_all tx: {err}")))?;
        let removed = tx
            .execute(
                "DELETE FROM mcp_tool_grants WHERE workspace_root = ?1",
                params![workspace_root.as_str()],
            )
            .map_err(|err| {
                CoreError::Storage(format!("failed to revoke all mcp_tool_grants: {err}"))
            })?;
        advance_revocation_sequence(&tx)?;
        tx.execute(
            "INSERT INTO permission_audit (workspace_root, action, scope, recorded_at_ms)
             VALUES (?1, 'mcp_revoke_all', 'revoked', ?2)",
            params![workspace_root.as_str(), revoked_at_ms],
        )
        .map_err(|err| CoreError::Storage(format!("failed to audit mcp_revoke_all: {err}")))?;
        tx.commit()
            .map_err(|err| CoreError::Storage(format!("failed to commit revoke_all tx: {err}")))?;
        Ok(removed)
    }

    pub(super) fn record_permission_audit(
        &self,
        record: &PermissionAuditRecord,
    ) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            INSERT_PERMISSION_AUDIT_SQL,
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

    pub(super) fn list_permission_audit(
        &self,
        workspace_root: Option<&CanonicalWorkspaceRoot>,
        limit: usize,
    ) -> Result<Vec<PermissionAuditRecord>, CoreError> {
        let conn = self.lock_conn()?;
        let cap = i64::try_from(limit.max(1)).unwrap_or(100);
        let mut out = Vec::new();
        if let Some(root) = workspace_root {
            let mut stmt = conn
                .prepare_cached(WORKSPACE_PERMISSION_AUDIT_SQL)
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
                .prepare_cached(GLOBAL_PERMISSION_AUDIT_SQL)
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

#[cfg(test)]
mod tests;
