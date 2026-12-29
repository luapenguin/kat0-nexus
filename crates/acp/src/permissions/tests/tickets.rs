// SPDX-License-Identifier: AGPL-3.0-only

//! Regression coverage for the gap between authorization and dispatch.

use super::*;
use crate::AcpServer;
use kat0_nexus_core::config::{FsBackend, NexusConfig};
use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
use kat0_nexus_runtimes::AgentRegistry;
use ticket::PermissionTicket;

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
                matches!(result, Err(CoreError::PermissionDenied(_))),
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
    let _attempt = manager.begin_permission_attempt(&sid);
    let ticket = PermissionTicket::open(&manager, &sid, root.clone(), &runtime, &op).await?;
    for (session, workspace, agent, operation) in [
        (&other, &root, &runtime, &op),
        (&sid, &elsewhere, &runtime, &op),
        (&sid, &root, &RuntimeId::new("agy")?, &op),
        (&sid, &root, &runtime, &command("git")),
    ] {
        assert!(matches!(
            ticket
                .validate(&manager, session, workspace, agent, operation)
                .await,
            Err(CoreError::PermissionDenied(_))
        ));
    }
    for _ in 0..64 {
        manager
            .session_grants
            .write()
            .await
            .revoke_workspace(&elsewhere);
        ticket
            .validate(&manager, &sid, &root, &runtime, &op)
            .await?;
    }
    manager
        .session_grants
        .write()
        .await
        .revoke_workspace(&elsewhere);
    assert!(
        ticket
            .validate(&manager, &sid, &root, &runtime, &op)
            .await
            .is_err()
    );
    let live = PermissionTicket::open(&manager, &sid, root.clone(), &runtime, &op).await?;
    manager.cancel_session_permissions(&sid);
    let _next = manager.begin_permission_attempt(&sid);
    assert!(
        live.validate(&manager, &sid, &root, &runtime, &op)
            .await
            .is_err()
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
        let auth = manager.authorize_operation(
            sid.clone(),
            root.clone(),
            runtime.clone(),
            operation,
            PermissionDecision::Ask,
        );
        tokio::pin!(auth);
        let req = tokio::select! {
            frame = rx.recv() => frame.ok_or("missing escalation")?,
            _ = &mut auth => return Err("expected an escalation".into()),
        };
        // Isolate the generation check from pending-dialog cancellation.
        manager.session_grants.write().await.revoke_workspace(&root);
        manager.rpc.resolve_response(
            req["id"].clone(),
            Some(json!({"outcome":{"outcome":"selected","optionId":"allow_once"}})),
            None,
        );
        let decision = auth.await?;
        assert_eq!(decision, PermissionDecision::Deny);
        assert_eq!(rx.try_recv()?["params"]["update"]["status"], "failed");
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
    manager
        .step_outputs
        .write()
        .await
        .insert(sid.clone(), scope);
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
        matches!(result, Err(CoreError::PermissionDenied(_))),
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
        manager.session_grants.write().await.revoke_workspace(&root);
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
            matches!(result, Err(CoreError::PermissionDenied(_))),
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
