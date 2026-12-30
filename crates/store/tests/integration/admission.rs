// SPDX-License-Identifier: AGPL-3.0-only

//! Conditional admission through two workers using the same WAL database.

use kat0_nexus_core::permissions::{
    ApprovalScope, CanonicalWorkspaceRoot, PermissionAuditRecord, PermissionDecision,
};
use kat0_nexus_store::{AdmissionRequest, AdmissionResult, AdmissionTarget, AsyncSqliteStore};
use tempfile::TempDir;

#[tokio::test]
async fn worker_rejects_stale_mcp_ticket_and_commits_a_fresh_persistent_grant()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let path = dir.path().join("admission.db");
    let admission = AsyncSqliteStore::open(&path).await?;
    let other = AsyncSqliteStore::open(&path).await?;
    let root = CanonicalWorkspaceRoot::new("/work/project")?;
    let parent = CanonicalWorkspaceRoot::new("/work")?;
    let key = "local/tool";
    let mut ticket = AdmissionRequest {
        opened_seq: admission.revocation_sequence().await?,
        scope: ApprovalScope::Persistent,
        target: AdmissionTarget::Mcp {
            qualified_tool: key.to_owned(),
            legacy_tool: Some("tool".to_owned()),
        },
        audit: PermissionAuditRecord {
            audit_id: None,
            workspace_root: root.clone(),
            action: "mcp_approval:ticket=old".to_owned(),
            scope: "allow".to_owned(),
            recorded_at_ms: 2,
        },
    };

    assert!(!other.revoke_workspace_trust(parent, 1).await?);
    assert_eq!(
        admission.admit_permission(ticket.clone()).await?,
        AdmissionResult::StaleRejected
    );
    assert!(
        other
            .get_mcp_tool_grant(root.clone(), key.to_owned())
            .await?
            .is_none()
    );

    ticket.opened_seq = admission.revocation_sequence().await?;
    ticket.audit.action = "mcp_approval:ticket=fresh".to_owned();
    ticket.audit.recorded_at_ms = 3;
    for scope in [ApprovalScope::Once, ApprovalScope::Session] {
        ticket.scope = scope;
        assert_eq!(
            admission.admit_permission(ticket.clone()).await?,
            AdmissionResult::Committed
        );
        assert!(
            other
                .get_mcp_tool_grant(root.clone(), key.to_owned())
                .await?
                .is_none()
        );
    }
    ticket.scope = ApprovalScope::Persistent;
    assert_eq!(
        admission.admit_permission(ticket).await?,
        AdmissionResult::Committed
    );
    let grant = other
        .get_mcp_tool_grant(root.clone(), key.to_owned())
        .await?
        .ok_or("missing MCP grant")?;
    assert_eq!(
        (grant.decision, grant.updated_at_ms),
        (PermissionDecision::Allow, 3)
    );

    let audit = other.list_permission_audit(Some(root), 10).await?;
    assert_eq!(audit.len(), 4);
    assert_eq!(audit[0].action, "mcp_approval:ticket=fresh");
    assert_eq!(audit[3].action, "stale_rejected:mcp_approval:ticket=old");
    assert_eq!(audit[3].scope, "deny");
    Ok(())
}

#[tokio::test]
async fn cancellation_observed_after_commit_is_audited_without_undoing_the_grant()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let store = AsyncSqliteStore::open_in_memory().await?;
    let root = CanonicalWorkspaceRoot::new("/workspace")?;
    let probes = AtomicUsize::new(0);
    let result = store
        .admit_permission_observing(
            AdmissionRequest {
                opened_seq: store.revocation_sequence().await?,
                scope: ApprovalScope::Persistent,
                target: AdmissionTarget::Workspace {
                    operation_path: None,
                },
                audit: PermissionAuditRecord {
                    audit_id: None,
                    workspace_root: root.clone(),
                    action: "workspace_trust:ticket=cancelled".to_owned(),
                    scope: "persistent".to_owned(),
                    recorded_at_ms: 1,
                },
            },
            None,
            Arc::new(move || probes.fetch_add(1, Ordering::Relaxed) > 0),
        )
        .await?;
    assert_eq!(result, AdmissionResult::CancelledAfterCommit);
    assert!(store.get_workspace_trust(root.clone()).await?.is_some());
    let audit = store.list_permission_audit(Some(root), 10).await?;
    assert_eq!(audit.len(), 2);
    assert_eq!(
        audit[0].action,
        "cancelled_after_commit:workspace_trust:ticket=cancelled"
    );
    assert_eq!(audit[1].action, "workspace_trust:ticket=cancelled");
    Ok(())
}
