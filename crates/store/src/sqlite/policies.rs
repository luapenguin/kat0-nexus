// SPDX-License-Identifier: AGPL-3.0-only

//! Persisted workspace trust, MCP grants, and permission audits.

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::mcp::McpToolGrant;
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, PermissionAuditRecord, PermissionDecision, TrustScope,
    WorkspaceTrustRecord,
};
use rusqlite::{OptionalExtension, params};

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

impl SqliteStore {
    pub(super) fn set_workspace_trust(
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

    pub(super) fn get_workspace_trust(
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

    pub(super) fn set_mcp_tool_grant(&self, grant: &McpToolGrant) -> Result<(), CoreError> {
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

    pub(super) fn revoke_all_mcp_tool_grants(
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

    pub(super) fn record_permission_audit(
        &self,
        record: &PermissionAuditRecord,
    ) -> Result<(), CoreError> {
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
mod tests {
    use super::*;

    #[test]
    fn permission_audit_queries_avoid_temporary_sorting() -> Result<(), Box<dyn std::error::Error>>
    {
        let store = SqliteStore::open_in_memory()?;
        let conn = store.lock_conn()?;
        let ws_plan = conn
            .prepare(&format!(
                "EXPLAIN QUERY PLAN {WORKSPACE_PERMISSION_AUDIT_SQL}"
            ))?
            .query_map(params!["/workspace/demo", 50_i64], |row| {
                row.get::<_, String>(3)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(ws_plan.len(), 1, "{ws_plan:?}");
        assert!(
            ws_plan[0]
                .contains("SEARCH permission_audit USING INDEX idx_permission_audit_workspace"),
            "{ws_plan:?}"
        );

        let global_plan = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {GLOBAL_PERMISSION_AUDIT_SQL}"))?
            .query_map(params![50_i64], |row| row.get::<_, String>(3))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(global_plan.len(), 1, "{global_plan:?}");
        assert!(
            !global_plan[0].contains("USE TEMP B-TREE"),
            "{global_plan:?}"
        );
        Ok(())
    }
}
