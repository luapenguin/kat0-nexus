// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use kat0_nexus_core::mcp::McpToolGrant;
use kat0_nexus_core::permissions::PermissionAuditRecord;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn request(
    root: CanonicalWorkspaceRoot,
    opened_seq: u64,
    target: AdmissionTarget,
) -> AdmissionRequest {
    AdmissionRequest {
        opened_seq,
        scope: ApprovalScope::Persistent,
        target,
        audit: PermissionAuditRecord {
            audit_id: None,
            workspace_root: root,
            action: "approval:ticket=fixture".to_owned(),
            scope: "allow".to_owned(),
            recorded_at_ms: 10,
        },
    }
}

fn workspace_target() -> AdmissionTarget {
    AdmissionTarget::Workspace {
        operation_path: None,
    }
}

fn mcp_target(legacy: &str) -> AdmissionTarget {
    AdmissionTarget::Mcp {
        qualified_tool: "local/inspect".to_owned(),
        legacy_tool: Some(legacy.to_owned()),
    }
}

#[test]
fn ancestor_revocation_rejects_all_approval_scopes_and_audits_the_ticket() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let root = CanonicalWorkspaceRoot::new("/work/project")?;
    let ancestor = CanonicalWorkspaceRoot::new("/work")?;
    let path = CanonicalWorkspaceRoot::new("/work/project/src/main.rs")?;
    let seq = store.revocation_sequence()?;
    assert!(!store.revoke_workspace_trust(&ancestor, 5)?);
    let mut input = request(
        root.clone(),
        seq,
        AdmissionTarget::Workspace {
            operation_path: Some(path),
        },
    );
    for scope in [
        ApprovalScope::Once,
        ApprovalScope::Session,
        ApprovalScope::Persistent,
    ] {
        input.scope = scope;
        assert_eq!(
            store.admit_permission(&input)?,
            AdmissionResult::StaleRejected
        );
    }
    assert!(store.get_workspace_trust(&root)?.is_none());
    let rows = store.list_permission_audit(Some(&root), 10)?;
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|row| {
        row.action == "stale_rejected:approval:ticket=fixture"
            && row.scope == "deny"
            && row.recorded_at_ms == 10
    }));
    Ok(())
}

#[test]
fn unrelated_revocations_allow_admission_and_only_persistent_scope_writes_grants() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let root = CanonicalWorkspaceRoot::new("/workspace/project")?;
    // A sibling that shares the textual prefix is not an ancestor.
    let unrelated = CanonicalWorkspaceRoot::new("/workspace/project2")?;
    let mut input = request(
        root.clone(),
        store.revocation_sequence()?,
        workspace_target(),
    );
    store.revoke_workspace_trust(&unrelated, 5)?;
    for scope in [ApprovalScope::Once, ApprovalScope::Session] {
        input.scope = scope;
        assert_eq!(store.admit_permission(&input)?, AdmissionResult::Committed);
        assert!(store.get_workspace_trust(&root)?.is_none());
    }

    input.scope = ApprovalScope::Persistent;
    assert_eq!(store.admit_permission(&input)?, AdmissionResult::Committed);
    let trust = store
        .get_workspace_trust(&root)?
        .ok_or("missing persisted trust")?;
    assert_eq!(
        (trust.scope, trust.updated_at_ms),
        (TrustScope::Persistent, 10)
    );
    assert_eq!(store.revocation_sequence()?, 1);
    assert_eq!(store.list_permission_audit(Some(&root), 10)?.len(), 3);
    Ok(())
}

#[test]
fn checks_revocations_of_operation_path_and_effective_root() -> TestResult {
    let root = CanonicalWorkspaceRoot::new("/workspace/project")?;
    let external_path = CanonicalWorkspaceRoot::new("/other/project/doc")?;
    for revoked in ["/workspace", "/other", "/"] {
        let store = SqliteStore::open_in_memory()?;
        let input = request(
            root.clone(),
            store.revocation_sequence()?,
            AdmissionTarget::Workspace {
                operation_path: Some(external_path.clone()),
            },
        );
        store.revoke_workspace_trust(&CanonicalWorkspaceRoot::new(revoked)?, 1)?;
        assert_eq!(
            store.admit_permission(&input)?,
            AdmissionResult::StaleRejected,
            "{revoked}"
        );
    }
    Ok(())
}

#[test]
fn mcp_denial_on_either_key_wins_and_equal_keys_do_not_match_a_null_slot() -> TestResult {
    let root = CanonicalWorkspaceRoot::new("/workspace/project")?;
    for denied_tool in ["inspect", "local/inspect", ""] {
        let store = SqliteStore::open_in_memory()?;
        store.set_mcp_tool_grant(&McpToolGrant {
            workspace_root: root.clone(),
            tool_name: "local/inspect".to_owned(),
            decision: PermissionDecision::Allow,
            updated_at_ms: 1,
        })?;
        let mut input = request(
            root.clone(),
            store.revocation_sequence()?,
            mcp_target("inspect"),
        );
        store.set_mcp_tool_grant(&McpToolGrant {
            workspace_root: root.clone(),
            tool_name: denied_tool.to_owned(),
            decision: PermissionDecision::Deny,
            updated_at_ms: 2,
        })?;
        if !denied_tool.is_empty() {
            assert_eq!(
                store.admit_permission(&input)?,
                AdmissionResult::StaleRejected
            );
            // The same Deny is still authoritative if already present at opening.
            input.opened_seq = store.revocation_sequence()?;
            assert_eq!(
                store.admit_permission(&input)?,
                AdmissionResult::StaleRejected
            );
            let qualified = store
                .get_mcp_tool_grant(&root, "local/inspect")?
                .ok_or("missing grant")?;
            assert!(qualified.updated_at_ms < input.audit.recorded_at_ms);
            // Restrictive grant writes add their own audit rows.
            let admissions = store
                .list_permission_audit(Some(&root), 10)?
                .into_iter()
                .filter(|row| row.action.ends_with(":ticket=fixture"))
                .collect::<Vec<_>>();
            assert_eq!(admissions.len(), 2);
            assert!(admissions.iter().all(|row| {
                row.action == "stale_rejected:approval:ticket=fixture" && row.scope == "deny"
            }));
        }

        input.target = mcp_target("local/inspect");
        let expected = if denied_tool == "local/inspect" {
            AdmissionResult::StaleRejected
        } else {
            AdmissionResult::Committed
        };
        assert_eq!(store.admit_permission(&input)?, expected);
    }

    let store = SqliteStore::open_in_memory()?;
    let conn = store.lock_conn()?;
    let plan = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {MCP_DENY_SQL}"))?
        .query_map(
            params![root.as_str(), "local/inspect", None::<&str>],
            |row| row.get::<_, String>(3),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    assert!(
        plan.iter().any(|line| {
            line.contains("SEARCH mcp_tool_grants USING INDEX sqlite_autoindex_mcp_tool_grants_1")
                && line.contains("workspace_root=? AND tool_name=?")
        }),
        "{plan:?}"
    );
    Ok(())
}

#[test]
fn stored_workspace_denial_blocks_both_targets_even_without_sequence_change() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let root = CanonicalWorkspaceRoot::new("/project")?;
    store.set_workspace_trust(&root, TrustScope::Denied, 1)?;
    let seq = store.revocation_sequence()?;
    for target in [workspace_target(), mcp_target("inspect")] {
        assert_eq!(
            store.admit_permission(&request(root.clone(), seq, target))?,
            AdmissionResult::StaleRejected
        );
    }
    assert_eq!(
        store.get_workspace_trust(&root)?.map(|record| record.scope),
        Some(TrustScope::Denied)
    );
    assert!(store.list_mcp_tool_grants(&root)?.is_empty());
    Ok(())
}

#[test]
fn ancestor_query_has_fixed_arity_and_pads_with_null_at_every_depth() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let conn = store.lock_conn()?;
    conn.execute("INSERT INTO workspace_revocations VALUES ('', 1)", [])?;
    for path in [
        "/".to_owned(),
        "/work/project/subdir".to_owned(),
        "/dir".repeat(MAX_ANCESTORS - 1),
    ] {
        let root = CanonicalWorkspaceRoot::new(path)?;
        let ancestors = root.ancestors_bounded(MAX_ANCESTORS)?;
        let mut query = conn.prepare_cached(ANCESTOR_REVOCATION_SQL)?;
        assert_eq!(query.parameter_count(), MAX_ANCESTORS + 1);
        assert!(!ancestor_was_revoked(&mut query, 0, &ancestors)?);
    }
    conn.execute("INSERT INTO workspace_revocations VALUES ('/', 2)", [])?;
    let mut query = conn.prepare_cached(ANCESTOR_REVOCATION_SQL)?;
    assert!(ancestor_was_revoked(&mut query, 1, &["/project", "/"])?);
    assert!(!ancestor_was_revoked(&mut query, 2, &["/"])?);
    Ok(())
}

#[test]
fn audit_failure_prevents_both_admission_and_stale_rejection_from_committing() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let root = CanonicalWorkspaceRoot::new("/project")?;
    let seq = store.revocation_sequence()?;
    store.lock_conn()?.execute_batch(
        "CREATE TEMP TRIGGER reject_admission_audit BEFORE INSERT ON permission_audit
         WHEN NEW.action LIKE '%:ticket=fixture'
         BEGIN SELECT RAISE(ABORT, 'fixture audit error'); END;",
    )?;
    for opened_seq in [seq, seq + 1] {
        for target in [workspace_target(), mcp_target("inspect")] {
            let input = request(root.clone(), opened_seq, target);
            assert!(store.admit_permission(&input).is_err_and(|err| {
                err.to_string()
                    .contains("failed to audit permission admission")
            }));
        }
    }
    assert!(store.get_workspace_trust(&root)?.is_none());
    assert!(store.list_mcp_tool_grants(&root)?.is_empty());
    assert!(store.list_permission_audit(Some(&root), 10)?.is_empty());
    Ok(())
}

#[test]
fn failed_grant_write_rolls_back_the_admission_audit() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let root = CanonicalWorkspaceRoot::new("/project")?;
    store.lock_conn()?.execute_batch(
        "CREATE TEMP TRIGGER reject_mcp_grant BEFORE INSERT ON mcp_tool_grants
         BEGIN SELECT RAISE(ABORT, 'fixture grant error'); END;",
    )?;
    let input = request(
        root.clone(),
        store.revocation_sequence()?,
        mcp_target("inspect"),
    );
    assert!(store.admit_permission(&input).is_err());
    assert!(store.list_mcp_tool_grants(&root)?.is_empty());
    assert!(store.list_permission_audit(Some(&root), 10)?.is_empty());
    Ok(())
}

#[test]
fn invalid_paths_fail_closed_even_without_sequence_change() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let root = CanonicalWorkspaceRoot::new("/project")?;
    let input = request(
        root.clone(),
        store.revocation_sequence()?,
        AdmissionTarget::Workspace {
            operation_path: Some(CanonicalWorkspaceRoot::new("/project/./file")?),
        },
    );
    assert!(matches!(
        store.admit_permission(&input),
        Err(CoreError::InvalidPath(_))
    ));
    assert!(store.get_workspace_trust(&root)?.is_none());
    assert!(store.list_permission_audit(Some(&root), 10)?.is_empty());
    Ok(())
}

#[test]
fn revocation_delta_pages_large_backlogs_without_skipping_rows() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let total = MAX_REVOCATION_DELTA_ROWS + 3;
    for index in 0..total {
        let root = CanonicalWorkspaceRoot::new(format!("/work/p{index}"))?;
        store.revoke_workspace_trust(&root, 1)?;
    }
    let first = store.revocation_delta(0)?;
    assert!(first.truncated);
    assert_eq!(first.revoked_roots.len(), MAX_REVOCATION_DELTA_ROWS);
    assert_eq!(
        Some(first.seq),
        first.revoked_roots.last().map(|(_, seq)| *seq)
    );

    let second = store.revocation_delta(first.seq)?;
    assert!(!second.truncated);
    assert_eq!(second.revoked_roots.len(), 3);
    assert_eq!(second.seq, store.revocation_sequence()?);
    assert!(second.revoked_roots.iter().all(|(_, seq)| *seq > first.seq));
    Ok(())
}

#[test]
fn trust_snapshot_returns_record_and_only_newer_revocations() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let trusted = CanonicalWorkspaceRoot::new("/work/trusted")?;
    let revoked = CanonicalWorkspaceRoot::new("/work/revoked")?;
    store.set_workspace_trust(&trusted, TrustScope::Persistent, 3)?;
    store.revoke_workspace_trust(&revoked, 4)?;
    let baseline = store.revocation_sequence()?;

    let (record, delta) = store.get_workspace_trust_with_revocations(&trusted, 0)?;
    assert_eq!(record.map(|r| r.scope), Some(TrustScope::Persistent));
    assert_eq!(delta.revoked_roots, vec![(revoked.clone(), baseline)]);
    assert!(!delta.truncated);

    let (_, delta) = store.get_workspace_trust_with_revocations(&trusted, baseline)?;
    assert!(delta.revoked_roots.is_empty());
    assert_eq!(delta.seq, baseline);
    Ok(())
}
