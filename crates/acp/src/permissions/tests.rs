// SPDX-License-Identifier: AGPL-3.0-only

//! Permission manager regression tests.

use std::io::{self, Write};
use std::sync::Mutex;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::{OperationKind, PermissionDecision};
use kat0_nexus_core::runtime::RuntimeHostMediator;
use kat0_nexus_core::session::RuntimeId;
use tracing::instrument::WithSubscriber;

use super::*;

#[derive(Clone, Default)]
struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

impl Write for CapturedLogs {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("log capture lock poisoned"))?
            .write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn audit_storage_failure_blocks_mutations_and_redacts_the_warning()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let db_path = temp.path().join("audit.sqlite");
    let store = AsyncSqliteStore::open(&db_path).await?;
    let redactor = SharedRedactor::default();
    redactor.register("stage5-injected-audit-secret".into());
    let connection = rusqlite::Connection::open(db_path)?;
    connection.execute_batch(
        "CREATE TRIGGER fail_audit BEFORE INSERT ON permission_audit
         BEGIN SELECT RAISE(ABORT, 'stage5-injected-audit-secret'); END;",
    )?;
    let (out_tx, _out_rx) = mpsc::channel(1);
    let rpc = Arc::new(OutboundClientRpc::new(out_tx.clone()));
    let client_capabilities = Arc::new(RwLock::new(NegotiatedClientCapabilities::default()));
    let elicitation_broker = Arc::new(ElicitationBroker::new(
        Arc::clone(&rpc),
        out_tx.clone(),
        Arc::clone(&client_capabilities),
        redactor.clone(),
    ));
    let manager = WorkspacePermissionManager::new(PermissionManagerInit {
        credential_roots: Default::default(),
        permissions_cfg: PermissionsConfig::default(),
        workspace_cfg: WorkspaceConfig::default(),
        limits: PayloadLimits::default(),
        store,
        redactor,
        rpc,
        out_tx,
        client_capabilities,
        client_fs: None,
        elicitation_broker,
    });

    let session_id = SessionId::new("audit-test")?;
    let runtime_id = RuntimeId::new("audit-test")?;
    manager
        .session_trusts
        .write()
        .await
        .insert((session_id.clone(), root.clone()), TrustScope::Session);
    let logs = CapturedLogs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_writer(move || writer.clone())
        .finish();
    async {
        let write = manager
            .write_file(
                session_id.clone(),
                root.clone(),
                runtime_id.clone(),
                "blocked.txt".to_owned(),
                "would mutate the workspace".to_owned(),
            )
            .await;
        assert!(matches!(write, Err(CoreError::PermissionDenied(_))));
        assert!(!temp.path().join("blocked.txt").exists());

        let cmd = manager
            .run_command(
                session_id.clone(),
                root.clone(),
                runtime_id.clone(),
                "cargo".to_owned(),
                vec!["check".to_owned()],
            )
            .await;
        assert!(matches!(cmd, Err(CoreError::PermissionDenied(_))));

        let read = manager
            .authorize_operation(
                session_id,
                root,
                runtime_id,
                OperationKind::TerminalCommand {
                    command: "git".to_owned(),
                    args: vec!["status".to_owned()],
                },
                PermissionDecision::Allow,
            )
            .await?;
        assert_eq!(read, PermissionDecision::Allow);
        Ok::<_, CoreError>(())
    }
    .with_subscriber(subscriber)
    .await?;
    let captured = logs
        .0
        .lock()
        .map_err(|_| io::Error::other("log capture lock poisoned"))?;
    let captured = std::str::from_utf8(&captured)?;
    assert_eq!(
        captured
            .matches("permission audit persistence failed")
            .count(),
        3
    );
    assert!(captured.contains("[REDACTED]"), "{captured}");
    assert!(
        !captured.contains("stage5-injected-audit-secret"),
        "{captured}"
    );
    Ok(())
}

#[tokio::test]
async fn workspace_inside_configuration_root_allows_files_and_blocks_credentials()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let home = temp.path().canonicalize()?;
    let config_root = home.join(".codex");
    let project = config_root.join("worktrees/ab/app");
    std::fs::create_dir_all(&project)?;
    std::fs::write(project.join("lib.rs"), "fixture")?;
    std::fs::write(project.join("auth.json"), "fixture")?;
    std::fs::write(config_root.join("history.jsonl"), "fixture")?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(config_root.join("history.jsonl"), project.join("alias"))?;
    let root = CanonicalWorkspaceRoot::new(project.to_string_lossy())?;

    let redactor = SharedRedactor::default();
    let (out_tx, _out_rx) = mpsc::channel(1);
    let rpc = Arc::new(OutboundClientRpc::new(out_tx.clone()));
    let client_capabilities = Arc::new(RwLock::new(NegotiatedClientCapabilities::default()));
    let elicitation_broker = Arc::new(ElicitationBroker::new(
        Arc::clone(&rpc),
        out_tx.clone(),
        Arc::clone(&client_capabilities),
        redactor.clone(),
    ));
    let manager = WorkspacePermissionManager::new(PermissionManagerInit {
        credential_roots: ProtectedCredentialRoots::new(Some(home), vec![config_root.clone()]),
        permissions_cfg: PermissionsConfig::default(),
        workspace_cfg: WorkspaceConfig::default(),
        limits: PayloadLimits::default(),
        store: AsyncSqliteStore::open(&temp.path().join("audit.sqlite")).await?,
        redactor,
        rpc,
        out_tx,
        client_capabilities,
        client_fs: None,
        elicitation_broker,
    });
    let session_id = SessionId::new("nested-test")?;
    let runtime_id = RuntimeId::new("nested-test")?;
    manager
        .session_trusts
        .write()
        .await
        .insert((session_id.clone(), root.clone()), TrustScope::Session);
    let read = |path: String| {
        manager.read_file(session_id.clone(), root.clone(), runtime_id.clone(), path)
    };

    for path in [
        "lib.rs".to_owned(),
        project.join("lib.rs").to_string_lossy().into_owned(),
    ] {
        assert_eq!(read(path).await?, "fixture");
    }
    manager
        .write_file(
            session_id.clone(),
            root.clone(),
            runtime_id.clone(),
            "new.rs".to_owned(),
            "written".to_owned(),
        )
        .await?;
    assert_eq!(std::fs::read_to_string(project.join("new.rs"))?, "written");

    let mut blocked = vec![
        "auth.json".to_owned(),
        project.join("auth.json").to_string_lossy().into_owned(),
        config_root
            .join("history.jsonl")
            .to_string_lossy()
            .into_owned(),
    ];
    if cfg!(unix) {
        blocked.push("alias".to_owned());
    }
    for path in blocked {
        assert!(
            matches!(
                read(path.clone()).await,
                Err(CoreError::PermissionDenied(_))
            ),
            "{path}"
        );
    }
    Ok(())
}
