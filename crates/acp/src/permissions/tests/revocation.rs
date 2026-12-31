// SPDX-License-Identifier: AGPL-3.0-only

//! Regression coverage for `RevocationCache`: ancestor and nested-root
//! revocation, cross-process pending tickets, MCP revalidation, the freshness
//! cap, and EOF shutdown.

use std::time::Duration;

use super::*;
use crate::AcpServer;
use crate::permissions::authority::AuthorityTicket;
use crate::permissions::revocation::RevocationWatcher;
use kat0_nexus_core::config::NexusConfig;
use kat0_nexus_core::permissions::TicketState;
use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_runtimes::AgentRegistry;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn hot_revoking_ancestor_root_denies_policy_allowed_descendant_operation() -> TestResult {
    let temp = tempfile::tempdir()?;
    let parent_dir = temp.path().join("org");
    let child_dir = parent_dir.join("repo");
    std::fs::create_dir_all(&child_dir)?;
    let parent_root = CanonicalWorkspaceRoot::new(parent_dir.canonicalize()?.to_string_lossy())?;
    let child_root = CanonicalWorkspaceRoot::new(child_dir.canonicalize()?.to_string_lossy())?;
    let sid = SessionId::new("ancestor-revoke")?;
    let runtime = RuntimeId::new("codex")?;
    let (manager, _rx) = test_manager(
        AsyncSqliteStore::open_in_memory().await?,
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    manager
        .record_session_trust_for_test(sid.clone(), child_root.clone(), TrustScope::Session)
        .await;

    let write_op = OperationKind::FilesystemWrite {
        path: "file.txt".into(),
    };
    let mut ticket = manager
        .authority
        .open_ticket(
            &sid,
            child_root.clone(),
            &runtime,
            &write_op,
            step_outputs::STEP_OUTPUT_RUNTIME,
        )
        .await?;
    manager
        .authority
        .apply_policy(&mut ticket, PermissionDecision::Allow);
    assert_eq!(ticket.core.state(), TicketState::AllowedByPolicy);

    // Hot-revoking the ancestor root must evict descendant session trust and
    // invalidate the already-opened PermitidaPorPolitica ticket (O-8).
    let removed = manager.revoke_workspace_hot(&parent_root).await?;
    assert!(removed);
    assert_eq!(manager.effective_trust(&sid, &child_root).await?, None);
    assert!(
        !manager
            .authority
            .is_ticket_current(&ticket, &sid, &child_root, &runtime, &write_op,)
    );
    let admitted = manager
        .authority
        .admit::<kat0_nexus_core::permissions::FsWrite>(ticket, &sid, &runtime, &write_op);
    assert!(admitted.is_err());
    Ok(())
}

#[tokio::test]
async fn cross_process_revocation_evicts_session_trust_and_cancels_pending_tickets() -> TestResult {
    let temp = tempfile::tempdir()?;
    let db_path = temp.path().join("shared.db");
    let workspace_dir = temp.path().join("project");
    std::fs::create_dir_all(&workspace_dir)?;
    let root = CanonicalWorkspaceRoot::new(workspace_dir.canonicalize()?.to_string_lossy())?;

    let store_a = AsyncSqliteStore::open(&db_path).await?;
    let store_b = AsyncSqliteStore::open(&db_path).await?;
    let (manager, mut rx) = test_manager(
        store_a.clone(),
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    let watcher = RevocationWatcher::spawn(
        manager.authority(),
        &tokio_util::sync::CancellationToken::new(),
    );

    let sid = SessionId::new("cross-proc")?;
    let runtime = RuntimeId::new("codex")?;
    manager
        .record_session_trust_for_test(sid.clone(), root.clone(), TrustScope::Session)
        .await;
    assert_eq!(
        manager.effective_trust(&sid, &root).await?,
        Some(TrustScope::Session)
    );

    // Open a pending Ask escalation dialog in process A.
    let cmd_op = OperationKind::TerminalCommand {
        command: "cargo".into(),
        args: vec!["test".into()],
    };
    let auth = manager.authorize_decision(kat0_nexus_core::permissions::GateRequest {
        session_id: &sid,
        workspace_root: &root,
        runtime_id: &runtime,
        operation: &cmd_op,
        runtime_decision: PermissionDecision::Ask,
        tool_call_id: None,
    });
    tokio::pin!(auth);
    let req = tokio::select! {
        frame = rx.recv() => frame.ok_or("missing permission request")?,
        res = &mut auth => return Err(format!("expected pending prompt, got {res:?}").into()),
    };
    assert_eq!(req["method"], "session/request_permission");

    // Process B (e.g. `kat0-nexus workspace revoke`) revokes the root in SQLite.
    store_b
        .revoke_workspace_trust(root.clone(), now_epoch_ms())
        .await?;

    // Within the 250 ms polling interval, the watcher must cancel the pending
    // ticket, evict session trust, and audit `revoked_remote`.
    let decision = tokio::time::timeout(Duration::from_secs(3), auth).await??;
    assert_eq!(decision, PermissionDecision::Deny);
    assert_eq!(manager.effective_trust(&sid, &root).await?, None);

    let audits = store_a
        .list_permission_audit(Some(root.clone()), 20)
        .await?;
    assert!(
        audits
            .iter()
            .any(|row| row.action == "revoked_remote:pending=1"),
        "expected revoked_remote audit entry, got: {audits:?}"
    );

    watcher.shutdown(Duration::from_secs(2)).await;
    store_a.shutdown(Duration::from_secs(2)).await?;
    store_b.shutdown(Duration::from_secs(2)).await?;
    Ok(())
}

// ADR-0016: without persisted trust, a mandatory-audit admission must not reuse
// a fresh-but-older cache snapshot that predates a remote revocation.
#[tokio::test]
async fn remote_revocation_within_freshness_cap_blocks_session_trusted_write() -> TestResult {
    let temp = tempfile::tempdir()?;
    let db_path = temp.path().join("shared.db");
    let workspace_dir = temp.path().join("project");
    std::fs::create_dir_all(&workspace_dir)?;
    let root = canonical_root(&workspace_dir)?;

    let store_a = AsyncSqliteStore::open(&db_path).await?;
    let store_b = AsyncSqliteStore::open(&db_path).await?;
    let (mut manager, mut rx) = test_manager(
        store_a.clone(),
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    manager.workspace_cfg.persist_trust = false;
    let sid = SessionId::new("fresh-cap")?;
    let runtime = RuntimeId::new("codex")?;
    manager
        .record_session_trust_for_test(sid.clone(), root.clone(), TrustScope::Session)
        .await;
    // Warms the cache so the next policy read is within the 1 s cap.
    assert_eq!(
        manager.effective_trust(&sid, &root).await?,
        Some(TrustScope::Session)
    );

    // Another process revokes the root; no watcher runs in this process.
    store_b
        .revoke_workspace_trust(root.clone(), now_epoch_ms())
        .await?;

    let write = OperationKind::FilesystemWrite {
        path: "file.txt".into(),
    };
    let auth = manager.authorize_decision(kat0_nexus_core::permissions::GateRequest {
        session_id: &sid,
        workspace_root: &root,
        runtime_id: &runtime,
        operation: &write,
        runtime_decision: PermissionDecision::Allow,
        tool_call_id: None,
    });
    tokio::pin!(auth);
    // Either outcome other than a silent Allow is acceptable: a trust prompt
    // or a denial both show the revocation was applied before admission.
    let silent = tokio::select! {
        frame = rx.recv() => {
            frame.ok_or("outbound channel closed")?;
            None
        }
        res = &mut auth => Some(res?),
    };
    assert_ne!(silent, Some(PermissionDecision::Allow));

    store_a.shutdown(Duration::from_secs(2)).await?;
    store_b.shutdown(Duration::from_secs(2)).await?;
    Ok(())
}

fn canonical_root(path: &std::path::Path) -> Result<CanonicalWorkspaceRoot, CoreError> {
    let canonical = path
        .canonicalize()
        .map_err(|err| CoreError::InvalidPath(err.to_string()))?;
    CanonicalWorkspaceRoot::new(canonical.to_string_lossy())
}

async fn open_policy_allowed(
    manager: &WorkspacePermissionManager,
    sid: &SessionId,
    root: &CanonicalWorkspaceRoot,
    runtime: &RuntimeId,
    operation: &OperationKind,
) -> Result<AuthorityTicket, CoreError> {
    let mut ticket = manager
        .authority
        .open_ticket(
            sid,
            root.clone(),
            runtime,
            operation,
            step_outputs::STEP_OUTPUT_RUNTIME,
        )
        .await?;
    manager
        .authority
        .apply_policy(&mut ticket, PermissionDecision::Allow);
    Ok(ticket)
}

// O-8: a revoked nested root that contains the operation path rejects the
// ticket even though the effective root itself was not revoked.
#[tokio::test]
async fn remote_revocation_of_nested_root_containing_the_path_rejects_the_ticket() -> TestResult {
    let temp = tempfile::tempdir()?;
    std::fs::create_dir_all(temp.path().join("sub"))?;
    std::fs::create_dir_all(temp.path().join("other"))?;
    let root = canonical_root(temp.path())?;
    let nested = canonical_root(&temp.path().join("sub"))?;
    let sibling = canonical_root(&temp.path().join("other"))?;
    let store = AsyncSqliteStore::open_in_memory().await?;
    let (manager, _rx) = test_manager(
        store.clone(),
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    let sid = SessionId::new("nested-revoke")?;
    let runtime = RuntimeId::new("codex")?;
    let inside = OperationKind::FilesystemRead {
        path: "./sub/notes/file.txt".into(),
    };
    let outside = OperationKind::FilesystemRead {
        path: "file.txt".into(),
    };
    let inside_ticket = open_policy_allowed(&manager, &sid, &root, &runtime, &inside).await?;
    let outside_ticket = open_policy_allowed(&manager, &sid, &root, &runtime, &outside).await?;

    // A sibling revocation leaves both tickets current.
    store
        .revoke_workspace_trust(sibling, now_epoch_ms())
        .await?;
    manager.authority.refresh_revocations(None).await?;
    assert!(
        manager
            .authority
            .is_ticket_current(&inside_ticket, &sid, &root, &runtime, &inside)
    );

    store.revoke_workspace_trust(nested, now_epoch_ms()).await?;
    manager.authority.refresh_revocations(None).await?;
    assert!(
        !manager
            .authority
            .is_ticket_current(&inside_ticket, &sid, &root, &runtime, &inside)
    );
    assert!(
        manager
            .authority
            .is_ticket_current(&outside_ticket, &sid, &root, &runtime, &outside)
    );
    Ok(())
}

// Criterion 21: an unanswered dialog whose root was revoked by another process
// closes as `Revoked`, not as a plain cancellation.
#[tokio::test]
async fn remote_revocation_closes_unanswered_pending_ticket_as_revoked() -> TestResult {
    let temp = tempfile::tempdir()?;
    let db_path = temp.path().join("pending.db");
    let root = canonical_root(temp.path())?;
    let store_a = AsyncSqliteStore::open(&db_path).await?;
    let store_b = AsyncSqliteStore::open(&db_path).await?;
    let (manager, _rx) = test_manager(
        store_a.clone(),
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    let sid = SessionId::new("pending-revoked")?;
    let runtime = RuntimeId::new("codex")?;
    let operation = OperationKind::TerminalCommand {
        command: "cargo".into(),
        args: vec!["test".into()],
    };
    let mut ticket = manager
        .authority
        .open_ticket(
            &sid,
            root.clone(),
            &runtime,
            &operation,
            step_outputs::STEP_OUTPUT_RUNTIME,
        )
        .await?;
    manager
        .authority
        .apply_policy(&mut ticket, PermissionDecision::Ask);
    assert_eq!(ticket.core.state(), TicketState::Pending);

    store_b.revoke_workspace_trust(root, now_epoch_ms()).await?;
    manager.authority.refresh_revocations(None).await?;
    manager.authority.close_unanswered(&mut ticket);
    assert_eq!(ticket.core.state(), TicketState::Revoked);

    store_a.shutdown(Duration::from_secs(2)).await?;
    store_b.shutdown(Duration::from_secs(2)).await?;
    Ok(())
}

// ADR-0016: an MCP grant change carries no root row, yet it must evict MCP
// session approvals even when the same refresh also revokes another root.
#[tokio::test]
async fn remote_mcp_change_evicts_session_approvals_even_with_root_revocations() -> TestResult {
    let temp = tempfile::tempdir()?;
    let db_path = temp.path().join("mcp.db");
    std::fs::create_dir_all(temp.path().join("a"))?;
    std::fs::create_dir_all(temp.path().join("b"))?;
    let root_a = canonical_root(&temp.path().join("a"))?;
    let root_b = canonical_root(&temp.path().join("b"))?;
    let store_a = AsyncSqliteStore::open(&db_path).await?;
    let store_b = AsyncSqliteStore::open(&db_path).await?;
    let (manager, _rx) = test_manager(
        store_a.clone(),
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    let authority = manager.authority();
    authority.refresh_revocations(None).await?;
    let identity = kat0_nexus_core::traits::McpSessionIdentity {
        session_id: SessionId::new("mcp-revalidate")?,
        workspace_root: root_a.clone(),
    };
    let generation = authority.broker_grant_generation();
    assert!(authority.commit_broker_session_grant(
        &identity,
        "local/inspect",
        generation,
        PermissionDecision::Allow,
    ));
    assert!(authority.commit_broker_session_grant(
        &identity,
        "local/modify",
        generation,
        PermissionDecision::Deny,
    ));

    // Root-only revocation elsewhere keeps the MCP session approval.
    store_b
        .revoke_workspace_trust(root_b.clone(), now_epoch_ms())
        .await?;
    authority.refresh_revocations(None).await?;
    assert_eq!(
        authority.broker_session_grant(&identity.session_id, &root_a, "local/inspect"),
        Some(PermissionDecision::Allow)
    );

    // An MCP revoke and a root revoke in one refresh still evict approvals.
    store_b
        .revoke_all_mcp_tool_grants(root_a.clone(), now_epoch_ms())
        .await?;
    store_b
        .revoke_workspace_trust(root_b, now_epoch_ms())
        .await?;
    authority.refresh_revocations(None).await?;
    assert_eq!(
        authority.broker_session_grant(&identity.session_id, &root_a, "local/inspect"),
        None
    );
    assert_eq!(
        authority.broker_session_grant(&identity.session_id, &root_a, "local/modify"),
        Some(PermissionDecision::Deny),
        "session denials are restrictions and survive revalidation"
    );
    assert!(authority.broker_grant_generation() > generation);

    store_a.shutdown(Duration::from_secs(2)).await?;
    store_b.shutdown(Duration::from_secs(2)).await?;
    Ok(())
}

// ADR-0016 freshness cap: a snapshot younger than 1 s is reused without a
// query; an expired one is refreshed before admission and denies a revoked
// policy-allowed operation; a refresh failure denies the operation.
#[tokio::test]
async fn freshness_cap_reuses_snapshot_refreshes_after_expiry_and_fails_closed() -> TestResult {
    let temp = tempfile::tempdir()?;
    let db_path = temp.path().join("freshness.db");
    let workspace_dir = temp.path().join("ws");
    std::fs::create_dir_all(&workspace_dir)?;
    std::fs::write(workspace_dir.join("note.txt"), "hello")?;
    let root = canonical_root(&workspace_dir)?;
    let store_a = AsyncSqliteStore::open(&db_path).await?;
    let store_b = AsyncSqliteStore::open(&db_path).await?;
    let (manager, _rx) = test_manager(
        store_a.clone(),
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    let sid = SessionId::new("freshness")?;
    let runtime = RuntimeId::new("codex")?;
    let operation = OperationKind::FilesystemRead {
        path: "note.txt".into(),
    };
    manager
        .record_session_trust_for_test(sid.clone(), root.clone(), TrustScope::Session)
        .await;
    assert_eq!(
        manager
            .read_file(
                sid.clone(),
                root.clone(),
                runtime.clone(),
                "note.txt".into()
            )
            .await?,
        "hello"
    );

    // Opening the ticket refreshed the snapshot, so the remote revocation is
    // not observed yet: the cap bounds this window (residual risk, SECURITY).
    let ticket = open_policy_allowed(&manager, &sid, &root, &runtime, &operation).await?;
    store_b
        .revoke_workspace_trust(root.clone(), now_epoch_ms())
        .await?;
    manager.authority.ensure_revocations_fresh().await?;
    assert!(
        manager
            .authority
            .is_ticket_current(&ticket, &sid, &root, &runtime, &operation)
    );

    // Past the cap, the admission refresh observes it and denies the ticket.
    manager.authority.expire_revocation_cache_for_test();
    manager.authority.ensure_revocations_fresh().await?;
    assert!(
        manager
            .authority
            .admit_untyped(ticket, &sid, &runtime, &operation)
            .is_err()
    );
    assert_eq!(manager.effective_trust(&sid, &root).await?, None);

    // A fresh snapshot is reused even with the store gone; an expired one
    // cannot be refreshed and the operation is denied.
    store_a.shutdown(Duration::from_secs(2)).await?;
    manager.authority.ensure_revocations_fresh().await?;
    manager.authority.expire_revocation_cache_for_test();
    assert!(manager.authority.ensure_revocations_fresh().await.is_err());
    assert!(
        manager
            .read_file(sid, root, runtime, "note.txt".into())
            .await
            .is_err()
    );
    store_b.shutdown(Duration::from_secs(2)).await?;
    Ok(())
}

// Criterion 22 / O-16: EOF joins the watcher before the store shuts down, so
// no detached task keeps the authority (and its store handle) alive.
#[tokio::test]
async fn serve_io_eof_joins_revocation_watcher_before_store_shutdown() -> TestResult {
    let mut config = NexusConfig::default();
    config.mcp.enabled = false;
    let store = AsyncSqliteStore::open_in_memory().await?;
    let server = AcpServer::new(
        config,
        store,
        AgentRegistry::with_adapters(Vec::new(), 0, None),
        SecretRedactor::default(),
        WireTracer::new(false, 512, SecretRedactor::default())?,
    );
    let (client, server_io) = tokio::io::duplex(1024);
    let (read_half, write_half) = tokio::io::split(server_io);
    let serve = server.serve_io(tokio::io::BufReader::new(read_half), write_half);
    tokio::pin!(serve);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let authority = loop {
        if let Some(services) = server.state().services() {
            break Arc::downgrade(&services.permission_manager.authority());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("connection services never started".into());
        }
        tokio::select! {
            result = &mut serve => return Err(format!("serve_io ended early: {result:?}").into()),
            () = tokio::time::sleep(Duration::from_millis(5)) => {}
        }
    };
    drop(client);
    tokio::time::timeout(Duration::from_secs(5), serve).await??;
    assert!(
        authority.upgrade().is_none(),
        "the revocation watcher outlived serve_io"
    );
    Ok(())
}

// O-16: `shutdown` joins the task before returning (not only on drop), so the
// EOF path can order it strictly before `store.shutdown()`.
#[tokio::test]
async fn watcher_shutdown_joins_the_task_before_returning() -> TestResult {
    let (manager, _rx) = test_manager(
        AsyncSqliteStore::open_in_memory().await?,
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    let authority = manager.authority();
    let baseline = Arc::strong_count(&authority);
    let watcher = RevocationWatcher::spawn(
        Arc::clone(&authority),
        &tokio_util::sync::CancellationToken::new(),
    );
    assert_eq!(Arc::strong_count(&authority), baseline + 1);
    watcher.shutdown(Duration::from_secs(2)).await;
    assert_eq!(
        Arc::strong_count(&authority),
        baseline,
        "the joined task must have released the authority"
    );
    drop(watcher);
    Ok(())
}
