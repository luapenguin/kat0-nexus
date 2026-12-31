// SPDX-License-Identifier: AGPL-3.0-only

//! Regression coverage for the gap between authorization and dispatch.

use super::*;
use crate::AcpServer;
use kat0_nexus_core::config::{FsBackend, NexusConfig};
use kat0_nexus_core::permissions::GateRequest;
use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
use kat0_nexus_runtimes::AgentRegistry;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn server_revocation_after_allow_blocks_sandbox_and_client_dispatch() -> TestResult {
    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let sid = SessionId::new("revoked")?;
    let runtime = RuntimeId::new("codex")?;
    std::fs::write(temp.path().join("input"), "private")?;
    for backend in [FsBackend::Sandbox, FsBackend::Client] {
        let mut config = NexusConfig::default();
        config.mcp.enabled = false;
        config.permissions.fs_backend = backend;
        let server = Arc::new(AcpServer::new(
            config,
            AsyncSqliteStore::open_in_memory().await?,
            AgentRegistry::with_adapters(vec![], 0, None),
            SecretRedactor::default(),
            WireTracer::new(false, 512, SecretRedactor::default())?,
        ));
        let (tx, mut rx) = mpsc::channel(16);
        let services = server
            .start_connection_services(&tx, Arc::new(OutboundClientRpc::new(tx.clone())))
            .await;
        server.state().set_services(services.clone());
        let manager = &services.permission_manager;
        {
            let mut caps = manager.client_capabilities.write().await;
            caps.fs_write_text_file = true;
            caps.fs_read_text_file = true;
        }
        assert!(
            manager
                .revoke_after_authorization
                .set(Arc::downgrade(&server))
                .is_ok()
        );
        for effect in [
            manager.write_file(
                sid.clone(),
                root.clone(),
                runtime.clone(),
                "marker".into(),
                "written".into(),
            ),
            Box::pin(async {
                manager
                    .read_file(sid.clone(), root.clone(), runtime.clone(), "input".into())
                    .await
                    .map(drop)
            }),
            Box::pin(async {
                manager
                    .run_command(
                        sid.clone(),
                        root.clone(),
                        runtime.clone(),
                        "cargo".into(),
                        vec!["check".into(), "--help".into()],
                        None,
                    )
                    .await
                    .map(drop)
            }),
        ] {
            manager
                .record_session_trust_for_test(sid.clone(), root.clone(), TrustScope::Session)
                .await;
            let result = tokio::time::timeout(std::time::Duration::from_secs(3), effect).await?;
            assert!(
                matches!(result, Err(CoreError::StaleRejected(_))),
                "{result:?}"
            );
            assert_eq!(manager.effective_trust(&sid, &root).await?, None);
            assert!(!temp.path().join("marker").exists());
            let frame = rx.try_recv()?;
            assert_eq!(frame["method"], "session/update");
            assert!(
                frame.to_string().contains("stale_permission_ticket"),
                "{frame}"
            );
            assert!(rx.try_recv().is_err());
        }
        let rows = manager
            .store
            .list_permission_audit(Some(root.clone()), 16)
            .await?;
        let ids: std::collections::HashSet<_> = rows
            .iter()
            .filter_map(|r| r.action.split_once(":ticket=").map(|(_, id)| id))
            .collect();
        assert_eq!(ids.len(), 3);
        assert!(
            ids.iter()
                .all(|id| id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        );
    }
    Ok(())
}

#[tokio::test]
async fn ticket_checks_identity_attempt_and_bounded_revocation_history() -> TestResult {
    let (manager, _rx) = test_manager(
        AsyncSqliteStore::open_in_memory().await?,
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    let sid = SessionId::new("ticket")?;
    let other = SessionId::new("other")?;
    let runtime = RuntimeId::new("codex")?;
    let root = CanonicalWorkspaceRoot::new("/workspace")?;
    let elsewhere = CanonicalWorkspaceRoot::new("/other")?;
    let op = command("cargo");
    let _attempt =
        manager.begin_permission_attempt(&sid, &tokio_util::sync::CancellationToken::new());
    let ticket = manager
        .authority
        .open_ticket(
            &sid,
            root.clone(),
            &runtime,
            &op,
            step_outputs::STEP_OUTPUT_RUNTIME,
        )
        .await?;
    for (session, workspace, agent, operation) in [
        (&other, &root, &runtime, &op),
        (&sid, &elsewhere, &runtime, &op),
        (&sid, &root, &RuntimeId::new("agy")?, &op),
        (&sid, &root, &runtime, &command("git")),
    ] {
        assert!(
            !manager
                .authority
                .is_ticket_current(&ticket, session, workspace, agent, operation)
        );
    }
    for _ in 0..64 {
        manager.authority.revoke_workspace_grants(&elsewhere);
        assert!(
            manager
                .authority
                .is_ticket_current(&ticket, &sid, &root, &runtime, &op)
        );
    }
    manager.authority.revoke_workspace_grants(&elsewhere);
    assert!(
        !manager
            .authority
            .is_ticket_current(&ticket, &sid, &root, &runtime, &op)
    );
    let live = manager
        .authority
        .open_ticket(
            &sid,
            root.clone(),
            &runtime,
            &op,
            step_outputs::STEP_OUTPUT_RUNTIME,
        )
        .await?;
    manager.cancel_session_permissions(&sid);
    let _next = manager.begin_permission_attempt(&sid, &tokio_util::sync::CancellationToken::new());
    assert!(
        !manager
            .authority
            .is_ticket_current(&live, &sid, &root, &runtime, &op)
    );
    Ok(())
}

#[tokio::test]
async fn allow_once_rechecks_revocation_even_without_a_session_grant() -> TestResult {
    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let sid = SessionId::new("once")?;
    let runtime = RuntimeId::new("codex")?;
    let (manager, mut rx) = test_manager(
        AsyncSqliteStore::open_in_memory().await?,
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    manager
        .record_session_trust_for_test(sid.clone(), root.clone(), TrustScope::Session)
        .await;
    for operation in [
        OperationKind::FilesystemWrite {
            path: "marker".into(),
        },
        OperationKind::TerminalCommand {
            command: "cargo".into(),
            args: vec!["test".into()],
        },
    ] {
        let auth = manager.authorize_decision(GateRequest {
            session_id: &sid,
            workspace_root: &root,
            runtime_id: &runtime,
            operation: &operation,
            runtime_decision: PermissionDecision::Ask,
            tool_call_id: None,
        });
        tokio::pin!(auth);
        let req = tokio::select! {
            frame = rx.recv() => frame.ok_or("missing escalation")?,
            _ = &mut auth => return Err("expected an escalation".into()),
        };
        // Isolate the generation check from pending-dialog cancellation.
        manager.authority.revoke_workspace_grants(&root);
        manager.rpc.resolve_response(
            req["id"].clone(),
            Some(json!({"outcome":{"outcome":"selected","optionId":"allow_once"}})),
            None,
        );
        let decision = auth.await?;
        assert_eq!(decision, PermissionDecision::Deny);
        assert_eq!(rx.try_recv()?["params"]["update"]["status"], "failed");
        assert!(
            rx.try_recv()?
                .to_string()
                .contains("stale_permission_ticket")
        );
    }
    Ok(())
}

#[tokio::test]
async fn server_revocation_after_allow_blocks_step_output_reads() -> TestResult {
    let temp = tempfile::tempdir()?;
    let home = temp.path().canonicalize()?;
    std::fs::create_dir(home.join("project"))?;
    let root = CanonicalWorkspaceRoot::new(home.join("project").to_string_lossy())?;
    let sid = SessionId::new("steps")?;
    let runtime = RuntimeId::new("antigravity")?;
    let scope = ProtectedCredentialRoots::new(Some(home.clone()), Vec::new())
        .step_output_scope("active-1")
        .ok_or("missing step output scope")?;
    let output = home.join(".gemini/antigravity-cli/brain/active-1/.system_generated/steps/26");
    std::fs::create_dir_all(&output)?;
    let output = output.join("output.txt");
    std::fs::write(&output, "truncated tail")?;
    let mut config = NexusConfig::default();
    config.mcp.enabled = false;
    let server = Arc::new(AcpServer::new(
        config,
        AsyncSqliteStore::open_in_memory().await?,
        AgentRegistry::with_adapters(vec![], 0, None),
        SecretRedactor::default(),
        WireTracer::new(false, 512, SecretRedactor::default())?,
    ));
    let (tx, mut rx) = mpsc::channel(16);
    let services = server
        .start_connection_services(&tx, Arc::new(OutboundClientRpc::new(tx.clone())))
        .await;
    server.state().set_services(services.clone());
    let manager = &services.permission_manager;
    manager.authority.set_step_output(sid.clone(), Some(scope));
    manager
        .record_session_trust_for_test(sid.clone(), root.clone(), TrustScope::Session)
        .await;
    assert!(
        manager
            .revoke_after_authorization
            .set(Arc::downgrade(&server))
            .is_ok()
    );

    let read = manager.read_file(
        sid.clone(),
        root.clone(),
        runtime,
        output.to_string_lossy().into_owned(),
    );
    tokio::pin!(read);
    let result = loop {
        tokio::select! {
            result = &mut read => break result,
            frame = rx.recv() => {
                let frame = frame.ok_or("connection closed")?;
                if frame["method"] == "session/request_permission" {
                    manager.rpc.resolve_response(
                        frame["id"].clone(),
                        Some(json!({"outcome":{"outcome":"selected","optionId":"allow_once"}})),
                        None,
                    );
                }
            }
        }
    };
    assert!(
        matches!(result, Err(CoreError::StaleRejected(_))),
        "{result:?}"
    );
    assert_eq!(manager.effective_trust(&sid, &root).await?, None);
    let mut denied = false;
    while let Ok(frame) = rx.try_recv() {
        denied |= frame.to_string().contains("stale_permission_ticket");
    }
    assert!(denied, "missing stale_permission_ticket notice");
    Ok(())
}

/// Client delegate that lets the test revoke while the client decides and then declines.
struct DecliningClientFs {
    reached: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl DecliningClientFs {
    async fn decline<T>(&self) -> Result<Option<T>, CoreError> {
        self.reached.notify_one();
        self.release.notified().await;
        Ok(None)
    }
}

impl ClientFsDelegate for DecliningClientFs {
    fn try_read_text_file(
        &self,
        _session_id: SessionId,
        _workspace_root: CanonicalWorkspaceRoot,
        _path: String,
    ) -> kat0_nexus_core::runtime::BoxFuture<'_, Result<Option<String>, CoreError>> {
        Box::pin(self.decline())
    }

    fn try_write_text_file(
        &self,
        _session_id: SessionId,
        _workspace_root: CanonicalWorkspaceRoot,
        _path: String,
        _content: String,
    ) -> kat0_nexus_core::runtime::BoxFuture<'_, Result<Option<()>, CoreError>> {
        Box::pin(self.decline())
    }
}

#[tokio::test]
async fn revocation_while_the_client_declines_blocks_the_sandbox_fallback() -> TestResult {
    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    std::fs::write(temp.path().join("input"), "private")?;
    let sid = SessionId::new("declined")?;
    let runtime = RuntimeId::new("codex")?;
    let reached = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let config = PermissionsConfig {
        fs_backend: FsBackend::Client,
        ..PermissionsConfig::default()
    };
    let (manager, mut rx) = test_manager_with_client_fs(
        AsyncSqliteStore::open_in_memory().await?,
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        config,
        Some(Arc::new(DecliningClientFs {
            reached: Arc::clone(&reached),
            release: Arc::clone(&release),
        })),
    );
    let revoke_while_client_decides = async || {
        reached.notified().await;
        manager.authority.revoke_workspace_grants(&root);
        release.notify_one();
    };
    for effect in [
        manager.write_file(
            sid.clone(),
            root.clone(),
            runtime.clone(),
            "marker".into(),
            "written".into(),
        ),
        Box::pin(async {
            manager
                .read_file(sid.clone(), root.clone(), runtime.clone(), "input".into())
                .await
                .map(drop)
        }),
    ] {
        manager
            .record_session_trust_for_test(sid.clone(), root.clone(), TrustScope::Session)
            .await;
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            tokio::join!(effect, revoke_while_client_decides())
        })
        .await?;
        assert!(
            matches!(result, Err(CoreError::StaleRejected(_))),
            "{result:?}"
        );
        assert!(!temp.path().join("marker").exists());
        let frame = rx.try_recv()?;
        assert!(
            frame.to_string().contains("stale_permission_ticket"),
            "{frame}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn permission_gate_issues_typed_permits_and_exposes_gate_via_mediator() -> TestResult {
    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let sid = SessionId::new("gate-typed")?;
    let runtime = RuntimeId::new("codex")?;
    let (manager, mut rx) = test_manager(
        AsyncSqliteStore::open_in_memory().await?,
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    manager
        .record_session_trust_for_test(sid.clone(), root.clone(), TrustScope::Session)
        .await;

    let gate = manager
        .permission_gate()
        .ok_or("RuntimeHostMediator must expose PermissionGate")?;

    let write_op = OperationKind::FilesystemWrite {
        path: "ok.txt".into(),
    };
    let write_permit = gate
        .authorize_fs_write(GateRequest {
            session_id: &sid,
            workspace_root: &root,
            runtime_id: &runtime,
            operation: &write_op,
            runtime_decision: PermissionDecision::Allow,
            tool_call_id: None,
        })
        .await?
        .ok_or("expected FsWrite permit")?;
    assert_eq!(write_permit.consume().operation(), &write_op);

    let cmd_op = OperationKind::TerminalCommand {
        command: "cargo".into(),
        args: vec!["check".into()],
    };
    let cmd_permit = gate
        .authorize_command(GateRequest {
            session_id: &sid,
            workspace_root: &root,
            runtime_id: &runtime,
            operation: &cmd_op,
            runtime_decision: PermissionDecision::Allow,
            tool_call_id: None,
        })
        .await?
        .ok_or("expected Command permit")?;
    assert_eq!(cmd_permit.consume().operation(), &cmd_op);

    let mcp_op = OperationKind::McpTool {
        server_name: "srv".into(),
        tool_name: "read_only".into(),
        sensitive: false,
        external_resource: false,
    };
    let mcp_auth = gate.authorize_mcp_call(GateRequest {
        session_id: &sid,
        workspace_root: &root,
        runtime_id: &runtime,
        operation: &mcp_op,
        runtime_decision: PermissionDecision::Allow,
        tool_call_id: None,
    });
    tokio::pin!(mcp_auth);
    let mcp_req = tokio::select! {
        frame = rx.recv() => frame.ok_or("missing MCP permission request")?,
        res = &mut mcp_auth => return Err(format!("expected MCP escalation, got {res:?}").into()),
    };
    manager.rpc.resolve_response(
        mcp_req["id"].clone(),
        Some(json!({"outcome":{"outcome":"selected","optionId":"allow_once"}})),
        None,
    );
    let mcp_permit = mcp_auth.await?.ok_or("expected McpCall permit")?;
    assert_eq!(mcp_permit.consume().operation(), &mcp_op);

    // Denied operation yields Ok(None) with no permit.
    let denied = gate
        .authorize_fs_write(GateRequest {
            session_id: &sid,
            workspace_root: &root,
            runtime_id: &runtime,
            operation: &write_op,
            runtime_decision: PermissionDecision::Deny,
            tool_call_id: None,
        })
        .await?;
    assert!(denied.is_none());
    Ok(())
}

#[tokio::test]
async fn authority_tool_event_recorder_denies_and_audits_missing_identity_or_active_turn()
-> TestResult {
    use kat0_nexus_core::traits::McpSessionIdentity;
    use kat0_nexus_mcp::ToolEventRecorder;

    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let store = AsyncSqliteStore::open_in_memory().await?;
    let (manager, _rx) = test_manager(
        store.clone(),
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    let authority = manager.authority();

    let missing_id = authority.resolve_turn(None).await;
    assert!(matches!(missing_id, Err(CoreError::PermissionDenied(_))));
    let root_rows = store
        .list_permission_audit(Some(CanonicalWorkspaceRoot::new("/")?), 10)
        .await?;
    assert!(
        root_rows
            .iter()
            .any(|row| row.action == "mcp_call_without_session_identity"),
        "expected mcp_call_without_session_identity audit row: {root_rows:?}"
    );

    let identity = McpSessionIdentity {
        session_id: SessionId::new("no-active-turn")?,
        workspace_root: root.clone(),
    };
    let missing_turn = authority.resolve_turn(Some(&identity)).await;
    assert!(matches!(missing_turn, Err(CoreError::PermissionDenied(_))));
    let ws_rows = store.list_permission_audit(Some(root), 10).await?;
    assert!(
        ws_rows
            .iter()
            .any(|row| row.action == "mcp_call_without_active_turn"),
        "expected mcp_call_without_active_turn audit row: {ws_rows:?}"
    );
    Ok(())
}

#[tokio::test]
async fn attempt_prompted_is_set_after_pending_dialog_to_exclude_replay() -> TestResult {
    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let sid = SessionId::new("replay-guard")?;
    let runtime = RuntimeId::new("codex")?;
    let (manager, mut rx) = test_manager(
        AsyncSqliteStore::open_in_memory().await?,
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    manager
        .record_session_trust_for_test(sid.clone(), root.clone(), TrustScope::Session)
        .await;

    let attempt =
        manager.begin_permission_attempt(&sid, &tokio_util::sync::CancellationToken::new());
    assert!(!attempt.prompted());

    // Policy-allowed operation does not open Pending, so replay stays eligible.
    let allowed = manager
        .authorize_decision(GateRequest {
            session_id: &sid,
            workspace_root: &root,
            runtime_id: &runtime,
            operation: &OperationKind::FilesystemWrite {
                path: "auto.txt".into(),
            },
            runtime_decision: PermissionDecision::Allow,
            tool_call_id: None,
        })
        .await?;
    assert_eq!(allowed, PermissionDecision::Allow);
    assert!(!attempt.prompted());

    // Escalated dialog enters Pending and marks attempt.prompted() == true (Rule 15).
    let operation = OperationKind::TerminalCommand {
        command: "cargo".into(),
        args: vec!["test".into()],
    };
    let auth = manager.authorize_decision(GateRequest {
        session_id: &sid,
        workspace_root: &root,
        runtime_id: &runtime,
        operation: &operation,
        runtime_decision: PermissionDecision::Ask,
        tool_call_id: None,
    });
    tokio::pin!(auth);
    let req = tokio::select! {
        frame = rx.recv() => frame.ok_or("missing permission request")?,
        res = &mut auth => return Err(format!("expected escalation, got {res:?}").into()),
    };
    manager.rpc.resolve_response(
        req["id"].clone(),
        Some(json!({"outcome":{"outcome":"selected","optionId":"allow_once"}})),
        None,
    );
    assert_eq!(auth.await?, PermissionDecision::Allow);
    assert!(attempt.prompted());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn unanswered_pending_tickets_close_as_revoked_expired_or_cancelled() -> TestResult {
    use kat0_nexus_core::permissions::TicketState;
    use kat0_nexus_core::timeouts::MAX_INTERACTIVE_APPROVAL_WAIT;

    let (manager, _rx) = test_manager(
        AsyncSqliteStore::open_in_memory().await?,
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    let sid = SessionId::new("unanswered")?;
    let runtime = RuntimeId::new("codex")?;
    let root = CanonicalWorkspaceRoot::new("/workspace")?;
    let op = command("cargo");
    let open_pending = async || -> Result<authority::AuthorityTicket, CoreError> {
        let mut ticket = manager
            .authority
            .open_ticket(
                &sid,
                root.clone(),
                &runtime,
                &op,
                step_outputs::STEP_OUTPUT_RUNTIME,
            )
            .await?;
        manager
            .authority
            .apply_policy(&mut ticket, PermissionDecision::Ask);
        Ok(ticket)
    };

    let mut cancelled = open_pending().await?;
    assert_eq!(cancelled.core.state(), TicketState::Pending);
    manager.authority.close_unanswered(&mut cancelled);
    assert_eq!(cancelled.core.state(), TicketState::Cancelled);

    // A revocation observed while the dialog was open prevails over cancellation.
    let mut revoked = open_pending().await?;
    manager.authority.revoke_workspace_grants(&root);
    manager.authority.close_unanswered(&mut revoked);
    assert_eq!(revoked.core.state(), TicketState::Revoked);

    // A dialog that reached the 8 h interactive cap expires instead.
    let mut expired = open_pending().await?;
    tokio::time::advance(MAX_INTERACTIVE_APPROVAL_WAIT).await;
    manager.authority.close_unanswered(&mut expired);
    assert_eq!(expired.core.state(), TicketState::Expired);
    Ok(())
}

// E3 criterion 12: an approved AllowSession ticket whose admission is
// cancelled, rejected or not audited never reaches `Consumed`.
#[tokio::test]
async fn failed_admissions_close_approved_session_tickets_per_diagram_03() -> TestResult {
    use kat0_nexus_core::permissions::{AdmissionResult, ApprovalScope, TicketState};

    let (manager, _rx) = test_manager(
        AsyncSqliteStore::open_in_memory().await?,
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    let sid = SessionId::new("failed-admission")?;
    let runtime = RuntimeId::new("codex")?;
    let root = CanonicalWorkspaceRoot::new("/workspace")?;
    let op = command("cargo");
    for (result, expected) in [
        (
            Some(AdmissionResult::CancelledAfterCommit),
            TicketState::Cancelled,
        ),
        (
            Some(AdmissionResult::CancelledBeforeCommit),
            TicketState::Cancelled,
        ),
        (Some(AdmissionResult::StaleRejected), TicketState::Rejected),
        (None, TicketState::AuditFailed),
    ] {
        let mut ticket = manager
            .authority
            .open_ticket(
                &sid,
                root.clone(),
                &runtime,
                &op,
                step_outputs::STEP_OUTPUT_RUNTIME,
            )
            .await?;
        manager
            .authority
            .apply_policy(&mut ticket, PermissionDecision::Ask);
        manager
            .authority
            .approve_pending(&mut ticket, ApprovalScope::Session);
        assert_eq!(ticket.core.state(), TicketState::Approved);
        ticket.finish_failed_admission(result);
        assert_eq!(ticket.core.state(), expected, "{result:?}");
    }
    Ok(())
}
