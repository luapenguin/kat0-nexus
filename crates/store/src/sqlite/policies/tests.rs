// SPDX-License-Identifier: AGPL-3.0-only

use super::*;

#[test]
fn permission_audit_queries_avoid_temporary_sorting() -> Result<(), Box<dyn std::error::Error>> {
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
        ws_plan[0].contains("SEARCH permission_audit USING INDEX idx_permission_audit_workspace"),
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

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn revocation_sequences(
    store: &SqliteStore,
    root: &CanonicalWorkspaceRoot,
) -> Result<(i64, Option<i64>), Box<dyn std::error::Error>> {
    let conn = store.lock_conn()?;
    Ok(conn.query_row(
        "SELECT seq, (SELECT last_revocation_seq FROM workspace_revocations WHERE workspace_root = ?1)
         FROM revocation_counter WHERE id = 1",
        [root.as_str()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?)
}

#[test]
fn missing_workspace_and_grant_revocations_are_recorded_and_audited() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let root = CanonicalWorkspaceRoot::new("/workspace")?;

    assert!(!store.revoke_workspace_trust(&root, 10)?);
    assert_eq!(revocation_sequences(&store, &root)?, (1, Some(1)));
    assert!(!store.revoke_mcp_tool_grant(&root, "local/tool", 20)?);
    assert_eq!(revocation_sequences(&store, &root)?, (2, Some(1)));
    assert_eq!(store.revoke_all_mcp_tool_grants(&root, 30)?, 0);
    assert_eq!(revocation_sequences(&store, &root)?, (3, Some(1)));

    assert!(store.get_workspace_trust(&root)?.is_none());
    assert!(store.list_mcp_tool_grants(&root)?.is_empty());
    let audits = store.list_permission_audit(Some(&root), 10)?;
    let events: Vec<_> = audits
        .iter()
        .map(|audit| {
            (
                audit.action.as_str(),
                audit.scope.as_str(),
                audit.recorded_at_ms,
            )
        })
        .collect();
    assert_eq!(
        events,
        [
            ("mcp_revoke_all", "revoked", 30),
            ("mcp_revoke:local/tool", "revoked", 20),
            ("revoke", "denied", 10),
        ]
    );
    Ok(())
}

#[test]
fn revocation_sequence_is_monotonic_across_generated_policy_writes() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let roots = [
        CanonicalWorkspaceRoot::new("/workspace/a")?,
        CanonicalWorkspaceRoot::new("/workspace/b")?,
    ];
    let mut expected_seq = 0;
    let mut workspace_seqs = [None; 2];
    let mut sample = 0x52a7_3401_u64;
    let mut seen = [false; 8];
    for timestamp in 1..=256 {
        sample = sample
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        let choice = ((sample >> 32) % 8) as usize;
        let index = ((sample >> 40) % 2) as usize;
        let root = &roots[index];
        seen[choice] = true;
        let grant = |decision| McpToolGrant {
            workspace_root: root.clone(),
            tool_name: "local/tool".to_owned(),
            decision,
            updated_at_ms: timestamp,
        };
        match choice {
            0 => store.set_workspace_trust(root, TrustScope::Denied, timestamp)?,
            1 => {
                store.revoke_workspace_trust(root, timestamp)?;
            }
            2 => store.set_mcp_tool_grant(&grant(PermissionDecision::Deny))?,
            3 => {
                store.revoke_mcp_tool_grant(root, "local/tool", timestamp)?;
            }
            4 => {
                store.revoke_all_mcp_tool_grants(root, timestamp)?;
            }
            5 => store.set_workspace_trust(root, TrustScope::Persistent, timestamp)?,
            6 => store.set_mcp_tool_grant(&grant(PermissionDecision::Allow))?,
            _ => store.set_mcp_tool_grant(&grant(PermissionDecision::Ask))?,
        }
        if choice <= 4 {
            expected_seq += 1;
        }
        if choice <= 1 {
            workspace_seqs[index] = Some(expected_seq);
        }
        for (root, expected_workspace_seq) in roots.iter().zip(workspace_seqs) {
            assert_eq!(
                revocation_sequences(&store, root)?,
                (expected_seq, expected_workspace_seq),
                "write {timestamp}, choice {choice}, root {root:?}"
            );
        }
    }
    assert_eq!(seen, [true; 8]);
    Ok(())
}

#[test]
fn audit_failure_rolls_back_restrictive_policy_writes() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let root = CanonicalWorkspaceRoot::new("/workspace")?;
    let grant = McpToolGrant {
        workspace_root: root.clone(),
        tool_name: "local/tool".to_owned(),
        decision: PermissionDecision::Allow,
        updated_at_ms: 1,
    };
    store.set_workspace_trust(&root, TrustScope::Persistent, 1)?;
    store.set_mcp_tool_grant(&grant)?;
    store.lock_conn()?.execute_batch(
        "CREATE TEMP TRIGGER reject_audit BEFORE INSERT ON permission_audit
         BEGIN SELECT RAISE(ABORT, 'fixture audit error'); END;",
    )?;

    let denied = McpToolGrant {
        decision: PermissionDecision::Deny,
        updated_at_ms: 2,
        ..grant.clone()
    };
    for result in [
        store.set_workspace_trust(&root, TrustScope::Denied, 2),
        store.revoke_workspace_trust(&root, 2).map(|_| ()),
        store.set_mcp_tool_grant(&denied),
        store
            .revoke_mcp_tool_grant(&root, &grant.tool_name, 2)
            .map(|_| ()),
        store.revoke_all_mcp_tool_grants(&root, 2).map(|_| ()),
    ] {
        assert!(result.is_err_and(|error| error.to_string().contains("fixture audit error")));
    }

    assert_eq!(revocation_sequences(&store, &root)?, (0, None));
    let trust = store
        .get_workspace_trust(&root)?
        .ok_or("trust was removed")?;
    assert_eq!(
        (trust.scope, trust.updated_at_ms),
        (TrustScope::Persistent, 1)
    );
    assert_eq!(store.list_mcp_tool_grants(&root)?, [grant]);
    assert_eq!(store.list_permission_audit(Some(&root), 10)?.len(), 2);
    Ok(())
}

#[test]
fn exhausted_counter_rejects_revocation_without_wrapping() -> TestResult {
    let store = SqliteStore::open_in_memory()?;
    let root = CanonicalWorkspaceRoot::new("/workspace")?;
    store.set_workspace_trust(&root, TrustScope::Persistent, 1)?;
    store.lock_conn()?.execute(
        "UPDATE revocation_counter SET seq = ?1 WHERE id = 1",
        [i64::MAX],
    )?;

    assert!(store.revoke_workspace_trust(&root, 2).is_err());
    assert_eq!(revocation_sequences(&store, &root)?, (i64::MAX, None));
    assert!(store.get_workspace_trust(&root)?.is_some());
    assert_eq!(store.list_permission_audit(Some(&root), 10)?.len(), 1);
    Ok(())
}
