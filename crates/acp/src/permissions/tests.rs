// SPDX-License-Identifier: AGPL-3.0-only

//! Permission manager regression tests.

use std::io::{self, Write};
use std::sync::Mutex;
use tokio::sync::mpsc;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::JsonRpcError;
use kat0_nexus_core::permissions::{OperationKind, PermissionDecision};
use kat0_nexus_core::rules::PermissionRule;
use kat0_nexus_core::runtime::RuntimeHostMediator;
use kat0_nexus_core::session::RuntimeId;
use serde_json::{Value, json};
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

fn test_manager(
    store: AsyncSqliteStore,
    redactor: SharedRedactor,
    credential_roots: ProtectedCredentialRoots,
    permissions_cfg: PermissionsConfig,
) -> (WorkspacePermissionManager, mpsc::Receiver<Value>) {
    let (out_tx, out_rx) = mpsc::channel(16);
    let rpc = Arc::new(OutboundClientRpc::new(out_tx.clone()));
    let client_capabilities = Arc::new(RwLock::new(NegotiatedClientCapabilities::default()));
    let elicitation_broker = Arc::new(ElicitationBroker::new(
        Arc::clone(&rpc),
        out_tx,
        Arc::clone(&client_capabilities),
        redactor.clone(),
    ));
    let manager = WorkspacePermissionManager::new(PermissionManagerInit {
        credential_roots,
        permissions_cfg,
        workspace_cfg: WorkspaceConfig::default(),
        limits: PayloadLimits::default(),
        store,
        redactor,
        rpc,
        client_capabilities,
        client_fs: None,
        elicitation_broker,
    });
    (manager, out_rx)
}

fn command(line: &str) -> OperationKind {
    OperationKind::TerminalCommand {
        command: line.to_owned(),
        args: Vec::new(),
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
    let (manager, _out_rx) = test_manager(
        store,
        redactor,
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );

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
    let (manager, _out_rx) = test_manager(
        AsyncSqliteStore::open(&temp.path().join("audit.sqlite")).await?,
        redactor,
        ProtectedCredentialRoots::new(Some(home), vec![config_root.clone()]),
        PermissionsConfig::default(),
    );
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

#[tokio::test]
async fn denials_without_a_dialog_send_one_redacted_bounded_notice()
-> Result<(), Box<dyn std::error::Error>> {
    const SECRET: &str = "notice-secret-value";
    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    std::fs::create_dir(temp.path().join(".ssh"))?;
    std::fs::write(
        temp.path().join(".ssh/id_ed25519"),
        "protected-file-content",
    )?;
    let redactor = SharedRedactor::default();
    redactor.register(SECRET.into());
    let mut config = PermissionsConfig::default();
    config.rules.deny.push(PermissionRule::Exec {
        id: Some(format!("`{SECRET}`{}", "x".repeat(400))),
        program: "make".to_owned(),
        arg_patterns: Vec::new(),
    });
    let (manager, mut out_rx) = test_manager(
        AsyncSqliteStore::open_in_memory().await?,
        redactor,
        ProtectedCredentialRoots::default(),
        config,
    );
    let session_id = SessionId::new("notice-test")?;
    let runtime_id = RuntimeId::new("any-runtime")?;
    manager
        .session_trusts
        .write()
        .await
        .insert((session_id.clone(), root.clone()), TrustScope::Session);
    let authorize = |operation| {
        manager.authorize_operation(
            session_id.clone(),
            root.clone(),
            runtime_id.clone(),
            operation,
            PermissionDecision::Allow,
        )
    };

    let read = |path: &str| OperationKind::FilesystemRead {
        path: path.to_owned(),
    };
    let write = |path: &str| OperationKind::FilesystemWrite {
        path: path.to_owned(),
    };
    for (operation, category) in [
        (command("sudo ls /tmp/"), "terminal_sudo"),
        (command("   "), "terminal_other"),
        (
            command("curl --unix-socket /run/x http://localhost/"),
            "unix_socket_access",
        ),
        (command("make"), "terminal_"),
        (command("ls \u{202E}x"), "unicode_confusable_denied"),
        (read(".ssh/id_ed25519"), "personal_credential_access"),
        (write(".git/config"), "git_metadata_write_blocked"),
        (write("../x"), "symlink_write_blocked"),
    ] {
        let label = format!("{operation:?}");
        let decision = authorize(operation).await?;
        assert_eq!(decision, PermissionDecision::Deny, "{label}");
        let frame = out_rx.try_recv()?;
        assert!(out_rx.try_recv().is_err(), "{label}");
        assert_eq!(frame["method"], "session/update", "{label}");
        assert_eq!(frame["params"]["sessionId"], "notice-test");
        let update = &frame["params"]["update"];
        assert_eq!(update["sessionUpdate"], "agent_message_chunk");
        let text = update["content"]["text"].as_str().ok_or("missing text")?;
        assert!(text.contains(category), "{label}: {text}");
        assert!(!text.contains(SECRET), "{text}");
        assert!(!text.contains("protected-file-content"), "{text}");
        assert_eq!(text.matches('`').count(), 2, "{text}");
        assert!(text.len() < 400, "{text}");
        if label.contains("make") {
            assert!(text.contains("[REDACTED]"), "{text}");
            assert!(text.contains('…'), "{text}");
        }
    }

    let allowed = OperationKind::TerminalCommand {
        command: "git".to_owned(),
        args: vec!["status".to_owned()],
    };
    assert_eq!(authorize(allowed).await?, PermissionDecision::Allow);
    assert!(out_rx.try_recv().is_err());
    Ok(())
}

#[tokio::test]
async fn trailing_slash_command_asks_and_only_unanswered_requests_send_a_notice()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let (manager, mut out_rx) = test_manager(
        AsyncSqliteStore::open_in_memory().await?,
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    let session_id = SessionId::new("dialog-test")?;
    for trusted in [true, false] {
        if trusted {
            manager
                .session_trusts
                .write()
                .await
                .insert((session_id.clone(), root.clone()), TrustScope::Session);
        } else {
            manager.session_trusts.write().await.clear();
        }
        for rejected_by_user in [true, false] {
            let answer = async {
                let request = out_rx.recv().await.ok_or("missing request")?;
                assert_eq!(request["method"], "session/request_permission");
                let (result, error) = if rejected_by_user {
                    let outcome = json!({"outcome": "selected", "optionId": "reject_once"});
                    (Some(json!({ "outcome": outcome })), None)
                } else {
                    (None, Some(JsonRpcError::new(-32601, "unsupported")))
                };
                manager
                    .rpc
                    .resolve_response(request["id"].clone(), result, error)
                    .await;
                Ok::<_, Box<dyn std::error::Error>>(())
            };
            let (decision, answered) = tokio::join!(
                manager.authorize_operation(
                    session_id.clone(),
                    root.clone(),
                    RuntimeId::new("any-runtime")?,
                    command(r#"rg -n "foo|bar" crates/runtimes/src/"#),
                    PermissionDecision::Allow,
                ),
                answer
            );
            answered?;
            assert_eq!(decision?, PermissionDecision::Deny);
            let notice = out_rx.try_recv().ok();
            assert_eq!(notice.is_none(), rejected_by_user, "{notice:?}");
            if let Some(notice) = notice {
                assert!(notice.to_string().contains("approval_unavailable"));
            }
        }
    }
    Ok(())
}
