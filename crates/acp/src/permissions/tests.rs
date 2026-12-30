// SPDX-License-Identifier: AGPL-3.0-only

//! Permission manager regression tests.

mod cards;
mod mcp;
mod revocation;
mod tickets;

use std::io::{self, Write};
use std::sync::Mutex;
use tokio::sync::mpsc;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::JsonRpcError;
use kat0_nexus_core::permissions::{GateRequest, PermissionGate};
use kat0_nexus_core::permissions::{
    OperationKind, PermissionDecision, SessionPermissionMode, WorkspaceRootSet,
};
use kat0_nexus_core::rules::PermissionRule;
use kat0_nexus_core::runtime::{NativeSessionHandle, RuntimeHostMediator};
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
    test_manager_with_client_fs(store, redactor, credential_roots, permissions_cfg, None)
}

fn test_manager_with_client_fs(
    store: AsyncSqliteStore,
    redactor: SharedRedactor,
    credential_roots: ProtectedCredentialRoots,
    permissions_cfg: PermissionsConfig,
    client_fs: Option<Arc<dyn ClientFsDelegate>>,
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
        command_timeout: kat0_nexus_runtimes::DEFAULT_COMMAND_TIMEOUT,
        credential_roots,
        permissions_cfg,
        workspace_cfg: WorkspaceConfig::default(),
        limits: PayloadLimits::default(),
        store,
        redactor,
        tracer: None,
        rpc,
        client_capabilities,
        client_fs,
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
    std::fs::write(temp.path().join("read.txt"), "readable")?;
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
        .authority
        .insert_session_trust(session_id.clone(), root.clone(), TrustScope::Session);
    let logs = CapturedLogs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_writer(move || writer.clone())
        .finish();
    let _log_guard = crate::lock_log_capture().await;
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
                None,
            )
            .await;
        assert!(matches!(cmd, Err(CoreError::PermissionDenied(_))));

        assert_eq!(
            manager
                .read_file(
                    session_id.clone(),
                    root.clone(),
                    runtime_id.clone(),
                    "read.txt".into()
                )
                .await?,
            "readable"
        );
        let read = manager
            .authorize_decision(GateRequest {
                session_id: &session_id,
                workspace_root: &root,
                runtime_id: &runtime_id,
                operation: &OperationKind::TerminalCommand {
                    command: "git".to_owned(),
                    args: vec!["status".to_owned()],
                },
                runtime_decision: PermissionDecision::Allow,
                tool_call_id: None,
            })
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
        4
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
        .authority
        .insert_session_trust(session_id.clone(), root.clone(), TrustScope::Session);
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
    std::os::unix::fs::symlink("missing-target", temp.path().join("dangling"))?;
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
        .authority
        .insert_session_trust(session_id.clone(), root.clone(), TrustScope::Session);
    let authorize = |operation| {
        let manager = &manager;
        let root = &root;
        let session_id = &session_id;
        let runtime_id = &runtime_id;
        Box::pin(async move {
            manager
                .authorize_decision(GateRequest {
                    session_id,
                    workspace_root: root,
                    runtime_id,
                    operation: &operation,
                    runtime_decision: PermissionDecision::Allow,
                    tool_call_id: None,
                })
                .await
        })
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
        (read("dangling"), "path_resolution_not_found"),
        (write("dangling"), "path_resolution_not_found"),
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
        assert!(
            text.contains("Operation blocked without asking"),
            "{label}: {text}"
        );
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
            manager.authority.insert_session_trust(
                session_id.clone(),
                root.clone(),
                TrustScope::Session,
            );
        } else {
            manager.authority.clear_session_trusts_for_test();
        }
        for rejected_by_user in [true, false] {
            let answer = async {
                let request = out_rx.recv().await.ok_or("missing request")?;
                assert_eq!(request["method"], "session/request_permission");
                let (result, error) = if rejected_by_user {
                    let outcome = if trusted {
                        json!({"outcome": "selected", "optionId": "reject_once"})
                    } else {
                        json!({"outcome": "cancelled"})
                    };
                    (Some(json!({ "outcome": outcome })), None)
                } else {
                    (None, Some(JsonRpcError::new(-32601, "unsupported")))
                };
                manager
                    .rpc
                    .resolve_response(request["id"].clone(), result, error);
                Ok::<_, Box<dyn std::error::Error>>(())
            };
            let runtime = RuntimeId::new("any-runtime")?;
            let operation = command(r#"rg -n "foo|bar" crates/runtimes/src/"#);
            let (decision, answered) = tokio::join!(
                manager.authorize_decision(GateRequest {
                    session_id: &session_id,
                    workspace_root: &root,
                    runtime_id: &runtime,
                    operation: &operation,
                    runtime_decision: PermissionDecision::Allow,
                    tool_call_id: None,
                }),
                answer
            );
            answered?;
            assert_eq!(decision?, PermissionDecision::Deny);
            let card = out_rx.try_recv()?;
            assert_eq!(card["params"]["update"]["status"], "failed");
            let notice = out_rx.try_recv().ok();
            assert_eq!(notice.is_none(), rejected_by_user, "{notice:?}");
            if let Some(notice) = notice {
                assert!(notice.to_string().contains("approval_rpc_error"));
                assert!(!notice.to_string().contains("without asking"));
                assert!(!notice.to_string().contains("unsupported"));
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn concurrent_revocation_discards_a_trust_choice_waiting_to_be_persisted()
-> Result<(), Box<dyn std::error::Error>> {
    let root = CanonicalWorkspaceRoot::new("/workspace")?;
    let session = SessionId::new("trust-revocation")?;
    let runtime = RuntimeId::new("test-runtime")?;
    let (manager, mut out_rx) = test_manager(
        AsyncSqliteStore::open_in_memory().await?,
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    let trust = manager.prompt_lazy_workspace_trust(&session, &root, &runtime);
    tokio::pin!(trust);
    let request = tokio::select! {
        frame = out_rx.recv() => frame.ok_or("missing trust request")?,
        result = &mut trust => return Err(format!("unexpected trust decision: {result:?}").into()),
    };
    // A second writer revokes the workspace while the trust dialog is open.
    let revoked = manager.store.revoke_workspace_trust(root.clone(), 10).await;
    manager.rpc.resolve_response(
        request["id"].clone(),
        Some(json!({"outcome":{"outcome":"selected","optionId":"trust_persistent"}})),
        None,
    );
    let trust = trust.await;
    assert!(trust.is_err());
    assert!(!revoked?);
    assert_eq!(manager.effective_trust(&session, &root).await?, None);
    assert!(
        manager
            .store
            .get_workspace_trust(root.clone())
            .await?
            .is_none()
    );
    Ok(())
}

/// Fake home with the native `agy` sessions `active-1` and `other-2`.
struct StepOutputFixture {
    _temp: tempfile::TempDir,
    home: std::path::PathBuf,
    root: CanonicalWorkspaceRoot,
    session_id: SessionId,
    manager: WorkspacePermissionManager,
    out_rx: mpsc::Receiver<Value>,
}

impl StepOutputFixture {
    async fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let home = temp.path().canonicalize()?;
        std::fs::create_dir(home.join("project"))?;
        let root = CanonicalWorkspaceRoot::new(home.join("project").to_string_lossy())?;
        let (manager, out_rx) = test_manager(
            AsyncSqliteStore::open_in_memory().await?,
            SharedRedactor::default(),
            ProtectedCredentialRoots::new(Some(home.clone()), Vec::new()),
            PermissionsConfig::default(),
        );
        let fixture = Self {
            _temp: temp,
            home,
            root,
            session_id: SessionId::new("step-test")?,
            manager,
            out_rx,
        };
        for (path, content) in [
            (fixture.step("active-1", "26/output.txt"), "truncated tail"),
            (fixture.step("other-2", "1/output.txt"), "other session"),
            (
                fixture.step("active-1", "../logs/transcript.jsonl"),
                "transcript",
            ),
            (fixture.home_path(".gemini/oauth_creds.json"), "oauth"),
            (fixture.home_path(".gemini/config/mcp_config.json"), "mcp"),
            (fixture.home_path(".ssh/id_ed25519"), "key"),
        ] {
            let path = std::path::PathBuf::from(path);
            std::fs::create_dir_all(path.parent().ok_or("missing parent")?)?;
            std::fs::write(path, content)?;
        }
        fixture.trust(&fixture.session_id).await;
        fixture.bind("antigravity", "active-1").await?;
        Ok(fixture)
    }

    fn home_path(&self, relative: &str) -> String {
        self.home.join(relative).to_string_lossy().into_owned()
    }

    fn step(&self, native_session: &str, output: &str) -> String {
        self.home_path(&format!(
            ".gemini/antigravity-cli/brain/{native_session}/.system_generated/steps/{output}"
        ))
    }

    async fn trust(&self, session_id: &SessionId) {
        self.manager.authority.insert_session_trust(
            session_id.clone(),
            self.root.clone(),
            TrustScope::Session,
        );
    }

    async fn bind(
        &self,
        runtime: &str,
        native_session: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let native_session = NativeSessionHandle {
            runtime_id: RuntimeId::new(runtime)?,
            native_session_id: native_session.to_owned(),
        };
        self.manager
            .bind_step_outputs(&self.session_id, &native_session)
            .await;
        Ok(())
    }

    /// Authorizes `operation`, approving its dialog after running `before_answer`.
    async fn authorize(
        &mut self,
        session_id: &SessionId,
        runtime: &str,
        operation: OperationKind,
        before_answer: impl AsyncFnOnce(&WorkspacePermissionManager) -> io::Result<()>,
    ) -> Result<(PermissionDecision, bool), Box<dyn std::error::Error>> {
        let Self {
            manager,
            out_rx,
            root,
            ..
        } = self;
        let runtime_id = RuntimeId::new(runtime)?;
        let mut authorization = manager.authorize_decision(GateRequest {
            session_id,
            workspace_root: root,
            runtime_id: &runtime_id,
            operation: &operation,
            runtime_decision: PermissionDecision::Allow,
            tool_call_id: None,
        });
        let decision = tokio::select! {
            biased;
            decision = &mut authorization => decision?,
            Some(request) = out_rx.recv() => {
                if request["method"] == "session/request_permission" {
                    before_answer(manager).await?;
                    manager.rpc.resolve_response(
                        request["id"].clone(),
                        Some(json!({"outcome": {"outcome": "selected", "optionId": "allow_once"}})),
                        None,
                    );
                    let decision = authorization.await?;
                    while out_rx.try_recv().is_ok() {}
                    return Ok((decision, true));
                }
                authorization.await?
            }
        };
        let notice = out_rx.try_recv();
        if let Ok(notice) = &notice {
            let text = notice["params"]["update"]["content"]["text"].as_str();
            assert!(
                text.is_some_and(|text| text.contains("personal_credential_access")),
                "{text:?}"
            );
        }
        Ok((decision, false))
    }

    async fn assert_blocked(
        &mut self,
        runtime: &str,
        operation: OperationKind,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let label = format!("{runtime}: {operation:?}");
        let session_id = self.session_id.clone();
        let outcome = self
            .authorize(&session_id, runtime, operation, async |_| Ok(()))
            .await?;
        assert_eq!(outcome, (PermissionDecision::Deny, false), "{label}");
        Ok(())
    }

    async fn assert_asks(
        &mut self,
        operation: OperationKind,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let label = format!("{operation:?}");
        let session_id = self.session_id.clone();
        let outcome = self
            .authorize(&session_id, "antigravity", operation, async |_| Ok(()))
            .await?;
        assert_eq!(outcome, (PermissionDecision::Allow, true), "{label}");
        Ok(())
    }
}

fn read_operation(path: &str) -> OperationKind {
    OperationKind::FilesystemRead {
        path: path.to_owned(),
    }
}

#[tokio::test]
async fn agy_reads_only_the_step_outputs_of_its_active_session()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = StepOutputFixture::new().await?;
    let output = fixture.step("active-1", "26/output.txt");
    fixture.assert_asks(read_operation(&output)).await?;
    fixture
        .assert_asks(command(&format!("rg -n \"tail|head\" {output}")))
        .await?;

    let ssh_link = fixture.step("active-1", "26/ssh.txt");
    let other_link = fixture.step("active-1", "26/other.txt");
    std::os::unix::fs::symlink(fixture.home_path(".ssh/id_ed25519"), &ssh_link)?;
    std::os::unix::fs::symlink(fixture.step("other-2", "1/output.txt"), &other_link)?;
    for path in [
        fixture.home_path(".gemini/oauth_creds.json"),
        fixture.home_path(".gemini/config/mcp_config.json"),
        fixture.step("other-2", "1/output.txt"),
        fixture.step("active-1", "../logs/transcript.jsonl"),
        fixture.step("active-1", "../../oauth_creds.json"),
        fixture.step("active-1", "26/missing.txt"),
        ssh_link,
        other_link,
    ] {
        fixture
            .assert_blocked("antigravity", read_operation(&path))
            .await?;
        fixture
            .assert_blocked("antigravity", command(&format!("rg 'a|b' {path}")))
            .await?;
    }
    for operation in [
        OperationKind::FilesystemWrite {
            path: output.clone(),
        },
        command(&format!("echo x > {output}")),
        command(&format!("rm -f {output}")),
    ] {
        fixture.assert_blocked("antigravity", operation).await?;
    }
    fixture
        .assert_blocked("codex", read_operation(&output))
        .await
}

#[tokio::test]
async fn only_antigravity_can_read_lazy_mcp_schemas() -> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = StepOutputFixture::new().await?;
    let directory = fixture.home_path(".gemini/antigravity-cli/mcp");
    let server = format!("{directory}/example");
    let schema = format!("{server}/lookup.json");
    std::fs::create_dir_all(&server)?;
    std::fs::write(&schema, "{}")?;
    fixture.assert_asks(read_operation(&schema)).await?;
    fixture
        .assert_asks(command(&format!("ls -l --all {server}")))
        .await?;
    fixture
        .assert_asks(command(&format!("ls -la {server}")))
        .await?;
    fixture
        .assert_asks(command(&format!("cat {schema}")))
        .await?;
    fixture
        .assert_asks(command(&format!("head -n 20 {schema}")))
        .await?;
    fixture
        .assert_asks(command(&format!("wc -l {schema}")))
        .await?;
    fixture
        .assert_asks(command("ls ~/.gemini/antigravity-cli/mcp/"))
        .await?;

    let scope = fixture
        .manager
        .step_output_scope(&fixture.session_id, &RuntimeId::new("antigravity")?)
        .await
        .ok_or("missing Antigravity scope")?;
    let (root, relative) = scope.read_target(&schema).ok_or("missing schema scope")?;
    assert_eq!(
        fixture
            .manager
            .read_scoped_output(&scope, root, relative)
            .await?,
        "{}"
    );

    for (alias, target) in [
        ("oauth.json", ".gemini/oauth_creds.json"),
        ("config.json", ".gemini/config/mcp_config.json"),
    ] {
        let alias = format!("{server}/{alias}");
        std::os::unix::fs::symlink(fixture.home_path(target), &alias)?;
        fixture
            .assert_blocked("antigravity", read_operation(&alias))
            .await?;
        fixture
            .assert_blocked("antigravity", command(&format!("cat {alias}")))
            .await?;
    }

    for operation in [
        command(&format!("ls -L {server}")),
        command(&format!("ls -lL {server}")),
        command(&format!("ls --dereference {server}")),
        command(&format!("tail -f {schema}")),
        command(&format!("head -n /etc/passwd {schema}")),
        command(&format!("touch {schema}")),
        command(&format!("ls {server} > {schema}")),
        read_operation(&directory),
        read_operation(&format!("{directory}/../../oauth_creds.json")),
        OperationKind::FilesystemWrite {
            path: schema.clone(),
        },
    ] {
        fixture.assert_blocked("antigravity", operation).await?;
    }
    for runtime in ["codex", "claude"] {
        fixture
            .assert_blocked(runtime, read_operation(&schema))
            .await?;
        fixture
            .assert_blocked(runtime, command(&format!("ls {server}")))
            .await?;
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn run_command_caps_output_byte_limit_to_host_limit() -> Result<(), Box<dyn std::error::Error>>
{
    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let store = AsyncSqliteStore::open_in_memory().await?;
    let redactor = SharedRedactor::default();
    let mut permissions_cfg = PermissionsConfig::default();
    permissions_cfg.rules.allow.push(PermissionRule::Exec {
        id: Some("allow-echo".to_owned()),
        program: "echo".to_owned(),
        arg_patterns: vec!["**".to_owned()],
    });
    let host_limit = 64_usize;
    let (out_tx, _out_rx) = mpsc::channel(16);
    let rpc = Arc::new(OutboundClientRpc::new(out_tx.clone()));
    let client_capabilities = Arc::new(RwLock::new(NegotiatedClientCapabilities::default()));
    let elicitation_broker = Arc::new(ElicitationBroker::new(
        Arc::clone(&rpc),
        out_tx,
        Arc::clone(&client_capabilities),
        redactor.clone(),
    ));
    let manager = WorkspacePermissionManager::new(PermissionManagerInit {
        command_timeout: kat0_nexus_runtimes::DEFAULT_COMMAND_TIMEOUT,
        credential_roots: ProtectedCredentialRoots::default(),
        permissions_cfg,
        workspace_cfg: WorkspaceConfig::default(),
        limits: PayloadLimits {
            max_tool_output_bytes: host_limit,
            ..PayloadLimits::default()
        },
        store,
        redactor,
        tracer: None,
        rpc,
        client_capabilities,
        client_fs: None,
        elicitation_broker,
    });
    let session_id = SessionId::new("limit-test")?;
    let runtime_id = RuntimeId::new("antigravity")?;
    manager
        .authority
        .insert_session_trust(session_id.clone(), root.clone(), TrustScope::Session);

    let payload = format!("start-{}é界", "a".repeat(host_limit * 2));
    // Requested limit above host_limit is capped to host_limit (suffix preserved).
    let capped = manager
        .run_command(
            session_id.clone(),
            root.clone(),
            runtime_id.clone(),
            "echo".to_owned(),
            vec!["-n".to_owned(), payload.clone()],
            Some(host_limit * 2),
        )
        .await?;
    assert!(capped.truncated);
    assert!(capped.output.len() <= host_limit);
    assert!(capped.output.ends_with("é界"));

    // Smaller explicit limit keeps complete UTF-8 suffix.
    let small = manager
        .run_command(
            session_id.clone(),
            root.clone(),
            runtime_id.clone(),
            "echo".to_owned(),
            vec!["-n".to_owned(), payload.clone()],
            Some(4),
        )
        .await?;
    assert!(small.truncated);
    assert_eq!(small.output, "界");

    // Zero limit returns empty output with truncated = true when output existed.
    let zero = manager
        .run_command(
            session_id.clone(),
            root.clone(),
            runtime_id.clone(),
            "echo".to_owned(),
            vec!["-n".to_owned(), payload.clone()],
            Some(0),
        )
        .await?;
    assert!(zero.truncated);
    assert!(zero.output.is_empty());

    // Absent limit uses head + omission marker + tail within host_limit.
    let unbounded = manager
        .run_command(
            session_id,
            root,
            runtime_id,
            "echo".to_owned(),
            vec!["-n".to_owned(), payload],
            None,
        )
        .await?;
    assert!(unbounded.truncated);
    assert!(unbounded.output.len() <= host_limit);
    assert!(unbounded.output.starts_with("start-"));
    assert!(unbounded.output.contains("bytes omitted"));
    assert!(unbounded.output.ends_with("é界"));
    Ok(())
}

#[tokio::test]
async fn mediated_command_normalizes_model_output_and_preserves_live_chunks()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::terminal_stream::{MEDIATED_TERMINAL_CONTEXT, MediatedTerminalContext};
    use kat0_nexus_core::runtime::{TurnEvent, TurnEventSink};

    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let store = AsyncSqliteStore::open_in_memory().await?;
    let redactor = SharedRedactor::default();
    redactor.register("test-command-secret".into());
    let mut config = PermissionsConfig::default();
    config.rules.allow.push(PermissionRule::Exec {
        id: None,
        program: "printf".to_owned(),
        arg_patterns: vec!["**".to_owned()],
    });
    let (manager, _out_rx) =
        test_manager(store, redactor, ProtectedCredentialRoots::default(), config);
    manager
        .client_capabilities
        .write()
        .await
        .terminal_output_meta = true;
    let session = SessionId::new("terminal-normalization")?;
    manager
        .authority
        .insert_session_trust(session.clone(), root.clone(), TrustScope::Session);
    let (_cancel, cancelled) = tokio::sync::watch::channel(false);
    let live = Arc::new(Mutex::new(String::new()));
    let captured = Arc::clone(&live);
    let sink: TurnEventSink = Box::new(move |event| {
        if let TurnEvent::TerminalOutputDelta { chunk, .. } = event {
            captured
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push_str(&chunk);
        }
    });
    let output = MEDIATED_TERMINAL_CONTEXT
        .scope(
            MediatedTerminalContext {
                sink: Mutex::new(sink),
                cancelled,
            },
            manager.run_command(
                session,
                root,
                RuntimeId::new("antigravity")?,
                "printf".to_owned(),
                vec![
                    r"old\r\033[32m%s\033[0m\r\n".to_owned(),
                    "test-command-secret".to_owned(),
                ],
                None,
            ),
        )
        .await?;
    assert_eq!(output.output, "[REDACTED]\n");
    assert_eq!(
        live.lock()
            .map_err(|_| "live terminal lock poisoned")?
            .as_str(),
        "old\r\x1b[32m[REDACTED]\x1b[0m\r\n"
    );
    Ok(())
}

#[tokio::test]
async fn step_outputs_are_not_shared_and_end_with_the_native_session()
-> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = StepOutputFixture::new().await?;
    let output = fixture.step("active-1", "26/output.txt");
    let other_session = SessionId::new("other-logical")?;
    fixture.trust(&other_session).await;
    let outcome = fixture
        .authorize(
            &other_session,
            "antigravity",
            read_operation(&output),
            async |_| Ok(()),
        )
        .await?;
    assert_eq!(outcome, (PermissionDecision::Deny, false));

    fixture.bind("antigravity", "other-2").await?;
    fixture
        .assert_blocked("antigravity", read_operation(&output))
        .await?;
    let replacement = fixture.step("other-2", "1/output.txt");
    fixture.assert_asks(read_operation(&replacement)).await?;

    for (runtime, native_session) in [("codex", "active-1"), ("antigravity", "../active-1")] {
        fixture.bind("antigravity", "active-1").await?;
        fixture.bind(runtime, native_session).await?;
        fixture
            .assert_blocked("antigravity", read_operation(&output))
            .await?;
    }

    fixture.bind("antigravity", "active-1").await?;
    let session_id = fixture.session_id.clone();
    fixture.manager.clear_session_trust(&session_id).await;
    fixture.trust(&session_id).await;
    fixture
        .assert_blocked("antigravity", read_operation(&output))
        .await
}

#[tokio::test]
async fn step_outputs_are_verified_again_after_the_dialog() -> Result<(), Box<dyn std::error::Error>>
{
    let mut fixture = StepOutputFixture::new().await?;
    let session_id = fixture.session_id.clone();
    let output = fixture.step("active-1", "26/output.txt");
    let key = fixture.home_path(".ssh/id_ed25519");

    let revoked = fixture
        .authorize(
            &session_id,
            "antigravity",
            read_operation(&output),
            async |manager| {
                manager.revoke_step_outputs(&session_id).await;
                Ok(())
            },
        )
        .await?;
    assert_eq!(revoked, (PermissionDecision::Deny, true));

    fixture.bind("antigravity", "active-1").await?;
    let swapped = fixture
        .authorize(
            &session_id,
            "antigravity",
            command(&format!("rg 'a|b' {output}")),
            async |_| {
                std::fs::remove_file(&output)?;
                std::os::unix::fs::symlink(&key, &output)
            },
        )
        .await?;
    assert_eq!(swapped, (PermissionDecision::Deny, true));
    Ok(())
}

#[tokio::test]
async fn step_output_reads_cannot_leave_their_directory() -> Result<(), Box<dyn std::error::Error>>
{
    let mut fixture = StepOutputFixture::new().await?;
    let output = fixture.step("active-1", "26/output.txt");
    let StepOutputFixture {
        manager,
        out_rx,
        root,
        session_id,
        ..
    } = &mut fixture;
    let approve = async {
        let request = out_rx.recv().await.ok_or("missing request")?;
        manager.rpc.resolve_response(
            request["id"].clone(),
            Some(json!({"outcome": {"outcome": "selected", "optionId": "allow_once"}})),
            None,
        );
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let agy = RuntimeId::new("antigravity")?;
    let (content, approved) = tokio::join!(
        manager.read_file(session_id.clone(), root.clone(), agy.clone(), output),
        approve
    );
    approved?;
    assert_eq!(content?, "truncated tail");

    let scope = manager
        .step_output_scope(session_id, &agy)
        .await
        .ok_or("missing scope")?;
    let directory = std::path::PathBuf::from(scope.directory());
    std::os::unix::fs::symlink(
        "../../../../other-2/.system_generated/steps/1/output.txt",
        directory.join("26/alias.txt"),
    )?;
    assert!(directory.join("26/alias.txt").is_file());
    assert!(
        manager
            .read_scoped_output(&scope, scope.directory(), "26/alias.txt")
            .await
            .is_err()
    );

    let moved = directory.with_file_name("moved");
    std::fs::rename(&directory, &moved)?;
    std::os::unix::fs::symlink(&moved, &directory)?;
    assert!(
        manager
            .read_scoped_output(&scope, scope.directory(), "26/output.txt")
            .await
            .is_err()
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn mediated_command_uses_the_derived_timeout() -> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(workspace.path().canonicalize()?.to_string_lossy())?;
    let session = SessionId::new("command-timeout")?;
    let mut config = PermissionsConfig::default();
    config.rules.allow.push(PermissionRule::Exec {
        id: Some("allow-sleep".to_owned()),
        program: "sleep".to_owned(),
        arg_patterns: vec!["30".to_owned()],
    });
    let (mut manager, _notifications) = test_manager(
        AsyncSqliteStore::open_in_memory().await?,
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        config,
    );
    manager.command_timeout =
        kat0_nexus_core::timeouts::derive_timeouts(Duration::from_secs(1), Duration::from_secs(5))
            .command_timeout;
    manager
        .authority
        .insert_session_trust(session.clone(), root.clone(), TrustScope::Session);

    tokio::time::pause();
    let result = manager
        .run_command(
            session,
            root,
            RuntimeId::new("antigravity")?,
            "sleep".to_owned(),
            vec!["30".to_owned()],
            None,
        )
        .await;
    assert!(
        matches!(result, Err(CoreError::Runtime(message)) if message.contains("timed out after 1s"))
    );
    Ok(())
}

#[tokio::test]
async fn workspace_session_grant_is_reused_and_revoked() -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let session = SessionId::new("grant-session")?;
    let runtime = RuntimeId::new("test-runtime")?;
    let mut config = PermissionsConfig::default();
    config.filesystem.write = false;
    let (manager, mut out_rx) = test_manager(
        AsyncSqliteStore::open_in_memory().await?,
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        config,
    );
    manager
        .authority
        .insert_session_trust(session.clone(), root.clone(), TrustScope::Session);
    let authorize = |path: &str| {
        let manager = &manager;
        let root = &root;
        let session = &session;
        let runtime = &runtime;
        let operation = OperationKind::FilesystemWrite {
            path: path.to_owned(),
        };
        Box::pin(async move {
            manager
                .authorize_decision(GateRequest {
                    session_id: session,
                    workspace_root: root,
                    runtime_id: runtime,
                    operation: &operation,
                    runtime_decision: PermissionDecision::Allow,
                    tool_call_id: None,
                })
                .await
        })
    };
    let mut first = authorize("one.txt");
    let request = tokio::select! {
        frame = out_rx.recv() => frame.ok_or("permission channel closed")?,
        result = &mut first => return Err(format!("expected an escalation, got {result:?}").into()),
    };
    assert_eq!(request["method"], "session/request_permission");
    assert!(
        request["params"]["options"]
            .as_array()
            .is_some_and(|options| {
                options
                    .iter()
                    .any(|option| option["optionId"] == "allow_session")
            })
    );
    manager.rpc.resolve_response(
        request["id"].clone(),
        Some(json!({"outcome":{"outcome":"selected","optionId":"allow_session"}})),
        None,
    );
    assert_eq!(first.await?, PermissionDecision::Allow);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), authorize("two.txt")).await??,
        PermissionDecision::Allow,
    );
    assert_eq!(authorize(".git/config").await?, PermissionDecision::Deny);
    let _notice = out_rx.try_recv()?;
    manager.clear_session_trust(&session).await;
    assert_eq!(
        manager.authority.lookup_grant(
            &session,
            &root,
            &session_grants::GrantKey::WorkspaceWriteDir(Default::default()),
        ),
        None
    );
    Ok(())
}

#[tokio::test]
async fn session_deny_overrides_accept_edits_and_auto_while_allow_survives_dont_ask()
-> Result<(), Box<dyn std::error::Error>> {
    use kat0_nexus_core::permissions::SessionPermissionMode;

    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let session = SessionId::new("precedence-session")?;
    let runtime = RuntimeId::new("test-runtime")?;
    let config = PermissionsConfig::default();
    let (manager, mut out_rx) = test_manager(
        AsyncSqliteStore::open_in_memory().await?,
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        config,
    );
    manager
        .register_session_roots(
            session.clone(),
            WorkspaceRootSet::new(root.clone(), Vec::new())?,
        )
        .await;
    manager
        .authority
        .insert_session_trust(session.clone(), root.clone(), TrustScope::Session);
    manager
        .authority
        .set_session_mode(session.clone(), SessionPermissionMode::Ask);

    // 1. Deny writes in `.` for this session while in Ask mode.
    let denied_write_operation = OperationKind::FilesystemWrite {
        path: "a.txt".to_owned(),
    };
    let mut denied_write = manager.authorize_decision(GateRequest {
        session_id: &session,
        workspace_root: &root,
        runtime_id: &runtime,
        operation: &denied_write_operation,
        runtime_decision: PermissionDecision::Allow,
        tool_call_id: None,
    });
    let req = tokio::select! {
        frame = out_rx.recv() => frame.ok_or("channel closed")?,
        res = &mut denied_write => return Err(format!("expected prompt, got {res:?}").into()),
    };
    manager.rpc.resolve_response(
        req["id"].clone(),
        Some(json!({"outcome":{"outcome":"selected","optionId":"deny_session"}})),
        None,
    );
    assert_eq!(denied_write.await?, PermissionDecision::Deny);
    assert_eq!(out_rx.try_recv()?["params"]["update"]["status"], "failed");

    // Switching to AcceptEdits or Auto must still enforce the session Deny.
    for mode in [
        SessionPermissionMode::AcceptEdits,
        SessionPermissionMode::Auto,
    ] {
        manager.authority.set_session_mode(session.clone(), mode);
        assert_eq!(
            manager
                .authorize_decision(GateRequest {
                    session_id: &session,
                    workspace_root: &root,
                    runtime_id: &runtime,
                    operation: &OperationKind::FilesystemWrite {
                        path: "b.txt".to_owned(),
                    },
                    runtime_decision: PermissionDecision::Allow,
                    tool_call_id: None,
                })
                .await?,
            PermissionDecision::Deny,
            "session Deny must hold in {mode:?}"
        );
        let _ = out_rx.try_recv();
    }

    // 2. Allow `cargo test ...` for this session, then switch to DontAsk.
    manager
        .authority
        .set_session_mode(session.clone(), SessionPermissionMode::Ask);
    let allowed_cmd_operation = OperationKind::TerminalCommand {
        command: "cargo".to_owned(),
        args: vec!["test".to_owned(), "unit".to_owned()],
    };
    let mut allowed_cmd = manager.authorize_decision(GateRequest {
        session_id: &session,
        workspace_root: &root,
        runtime_id: &runtime,
        operation: &allowed_cmd_operation,
        runtime_decision: PermissionDecision::Allow,
        tool_call_id: None,
    });
    let req = tokio::select! {
        frame = out_rx.recv() => frame.ok_or("channel closed")?,
        res = &mut allowed_cmd => return Err(format!("expected prompt, got {res:?}").into()),
    };
    manager.rpc.resolve_response(
        req["id"].clone(),
        Some(json!({"outcome":{"outcome":"selected","optionId":"allow_session"}})),
        None,
    );
    assert_eq!(allowed_cmd.await?, PermissionDecision::Allow);

    manager
        .authority
        .set_session_mode(session.clone(), SessionPermissionMode::DontAsk);
    // Already-allowed CommandPrefix continues working in DontAsk without prompting.
    assert_eq!(
        tokio::time::timeout(
            Duration::from_secs(2),
            manager.authorize_decision(GateRequest {
                session_id: &session,
                workspace_root: &root,
                runtime_id: &runtime,
                operation: &OperationKind::TerminalCommand {
                    command: "cargo".to_owned(),
                    args: vec!["test".to_owned(), "other".to_owned()],
                },
                runtime_decision: PermissionDecision::Allow,
                tool_call_id: None,
            }),
        )
        .await??,
        PermissionDecision::Allow
    );
    // Unapproved command is denied immediately in DontAsk.
    assert_eq!(
        manager
            .authorize_decision(GateRequest {
                session_id: &session,
                workspace_root: &root,
                runtime_id: &runtime,
                operation: &OperationKind::TerminalCommand {
                    command: "python3".to_owned(),
                    args: vec!["script.py".to_owned()],
                },
                runtime_decision: PermissionDecision::Allow,
                tool_call_id: None,
            })
            .await?,
        PermissionDecision::Deny
    );
    Ok(())
}

#[tokio::test]
async fn session_grants_exclude_high_risk_support_relative_exact_paths_and_enforce_fifo_cap()
-> Result<(), Box<dyn std::error::Error>> {
    use kat0_nexus_core::permissions::SessionPermissionMode;

    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let session = SessionId::new("scope-session")?;
    let child = SessionId::new("child-scope-session")?;
    let runtime = RuntimeId::new("test-runtime")?;
    let mut config = PermissionsConfig::default();
    config.filesystem.write = false;
    config.terminal.build = PermissionDecision::Ask;
    config.terminal.test = PermissionDecision::Ask;
    config.terminal.lint = PermissionDecision::Ask;
    let (manager, mut out_rx) = test_manager(
        AsyncSqliteStore::open_in_memory().await?,
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        config,
    );
    manager
        .register_session_roots(
            session.clone(),
            WorkspaceRootSet::new(root.clone(), Vec::new())?,
        )
        .await;
    manager
        .register_session_roots(
            child.clone(),
            WorkspaceRootSet::new(root.clone(), Vec::new())?,
        )
        .await;
    manager
        .authority
        .insert_session_trust(session.clone(), root.clone(), TrustScope::Session);
    manager
        .authority
        .insert_session_trust(child.clone(), root.clone(), TrustScope::Session);
    manager
        .register_subagent_parent(child.clone(), session.clone())
        .await;

    // 1. Relative path in ExactCommand (`pytest tests/unit/test_auth.py`) offers session grant;
    //    `..` and absolute paths do not.
    let relative_op = OperationKind::TerminalCommand {
        command: "pytest".to_owned(),
        args: vec!["tests/unit/test_auth.py".to_owned()],
    };
    let mut relative_fut = manager.authorize_decision(GateRequest {
        session_id: &session,
        workspace_root: &root,
        runtime_id: &runtime,
        operation: &relative_op,
        runtime_decision: PermissionDecision::Allow,
        tool_call_id: None,
    });
    let req = tokio::select! {
        frame = out_rx.recv() => frame.ok_or("channel closed")?,
        res = &mut relative_fut => return Err(format!("expected prompt, got {res:?}").into()),
    };
    assert!(req["params"]["options"].as_array().is_some_and(|opts| {
        opts.iter().any(|opt| opt["optionId"] == "allow_session")
            && opts.iter().any(|opt| opt["optionId"] == "deny_session")
    }));
    manager.rpc.resolve_response(
        req["id"].clone(),
        Some(json!({"outcome":{"outcome":"selected","optionId":"allow_once"}})),
        None,
    );
    assert_eq!(relative_fut.await?, PermissionDecision::Allow);
    assert_eq!(
        out_rx.try_recv()?["params"]["update"]["status"],
        "completed"
    );

    // 2. High-risk operations (`git push`, `.claude/settings.json`, traversal arg, subagent)
    //    must NEVER offer `allow_session` / `deny_session`.
    for (sid, op) in [
        (
            session.clone(),
            OperationKind::TerminalCommand {
                command: "git".to_owned(),
                args: vec!["push".to_owned()],
            },
        ),
        (
            session.clone(),
            OperationKind::FilesystemWrite {
                path: ".claude/settings.json".to_owned(),
            },
        ),
        (
            session.clone(),
            OperationKind::TerminalCommand {
                command: "cargo".to_owned(),
                args: vec!["test".to_owned(), "../escape".to_owned()],
            },
        ),
        (
            child.clone(),
            OperationKind::FilesystemWrite {
                path: "subagent.txt".to_owned(),
            },
        ),
    ] {
        let mut fut = manager.authorize_decision(GateRequest {
            session_id: &sid,
            workspace_root: &root,
            runtime_id: &runtime,
            operation: &op,
            runtime_decision: PermissionDecision::Allow,
            tool_call_id: None,
        });
        let req = tokio::select! {
            frame = out_rx.recv() => frame.ok_or("channel closed")?,
            res = &mut fut => return Err(format!("expected prompt for {op:?}, got {res:?}").into()),
        };
        assert!(
            req["params"]["options"].as_array().is_some_and(|opts| {
                opts.iter().all(|opt| {
                    !matches!(
                        opt["optionId"].as_str(),
                        Some("allow_session" | "deny_session")
                    )
                })
            }),
            "high-risk operation {op:?} offered session grant: {req}"
        );
        // Even if a malicious client forces `allow_session`, host fails closed to Deny.
        manager.rpc.resolve_response(
            req["id"].clone(),
            Some(json!({"outcome":{"outcome":"selected","optionId":"allow_session"}})),
            None,
        );
        assert_eq!(fut.await?, PermissionDecision::Deny);
        assert_eq!(out_rx.try_recv()?["params"]["update"]["status"], "failed");
        assert!(
            out_rx
                .try_recv()?
                .to_string()
                .contains("approval_unknown_option")
        );
    }

    // 3. Compound shell expression is denied when any declarative Exec deny rule exists (C-3).
    let mut deny_cfg = PermissionsConfig::default();
    deny_cfg.rules.deny.push(PermissionRule::Exec {
        id: Some("deny-rm".to_owned()),
        program: "rm".to_owned(),
        arg_patterns: vec!["**".to_owned()],
    });
    let (deny_mgr, _) = test_manager(
        AsyncSqliteStore::open_in_memory().await?,
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        deny_cfg,
    );
    deny_mgr
        .authority
        .insert_session_trust(session.clone(), root.clone(), TrustScope::Session);
    assert_eq!(
        deny_mgr
            .authorize_decision(GateRequest {
                session_id: &session,
                workspace_root: &root,
                runtime_id: &runtime,
                operation: &OperationKind::TerminalCommand {
                    command: "echo hi && rm -rf tmp".to_owned(),
                    args: Vec::new(),
                },
                runtime_decision: PermissionDecision::Ask,
                tool_call_id: None,
            })
            .await?,
        PermissionDecision::Deny
    );

    // 4. FIFO eviction at MAX_SESSION_GRANTS = 128.
    let mut grants = session_grants::SessionGrants::default();
    for i in 0..=128 {
        grants.insert(
            session.clone(),
            root.clone(),
            session_grants::GrantKey::ExactCommand("cargo".to_owned(), vec![format!("t{i}")]),
            PermissionDecision::Allow,
        );
    }
    assert_eq!(
        grants.lookup(
            &session,
            &root,
            &session_grants::GrantKey::ExactCommand("cargo".to_owned(), vec!["t0".to_owned()]),
        ),
        None
    );
    assert_eq!(
        grants.lookup(
            &session,
            &root,
            &session_grants::GrantKey::ExactCommand("cargo".to_owned(), vec!["t1".to_owned()]),
        ),
        Some(PermissionDecision::Allow)
    );

    // 5. Parent DontAsk caps subagent even if child requests a write.
    manager
        .authority
        .set_session_mode(session.clone(), SessionPermissionMode::DontAsk);
    assert_eq!(
        manager
            .authorize_decision(GateRequest {
                session_id: &child,
                workspace_root: &root,
                runtime_id: &runtime,
                operation: &OperationKind::FilesystemWrite {
                    path: "capped.txt".to_owned(),
                },
                runtime_decision: PermissionDecision::Allow,
                tool_call_id: None,
            })
            .await?,
        PermissionDecision::Deny
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn external_system_alias_blocks_workspace_and_credential_targets_and_allows_verified_alias()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let session = SessionId::new("alias-session")?;
    let runtime = RuntimeId::new("test-runtime")?;
    let mut config = PermissionsConfig::default();
    config.filesystem.outside_workspace = PermissionDecision::Ask;
    let cred_dir = tempfile::tempdir()?;
    let cred_root = cred_dir.path().canonicalize()?;
    let cred_roots = ProtectedCredentialRoots::new(None, vec![cred_root.clone()]);
    let (manager, mut out_rx) = test_manager(
        AsyncSqliteStore::open_in_memory().await?,
        SharedRedactor::default(),
        cred_roots,
        config,
    );
    manager
        .register_session_roots(
            session.clone(),
            WorkspaceRootSet::new(root.clone(), Vec::new())?,
        )
        .await;
    manager
        .authority
        .insert_session_trust(session.clone(), root.clone(), TrustScope::Session);

    // An arbitrary external symlink is still blocked.
    let ext_dir = tempfile::tempdir()?;
    let real_target = ext_dir.path().join("real.txt");
    let custom_link = ext_dir.path().join("link.txt");
    std::fs::write(&real_target, "data")?;
    std::os::unix::fs::symlink(&real_target, &custom_link)?;
    assert_eq!(
        manager
            .authorize_decision(GateRequest {
                session_id: &session,
                workspace_root: &root,
                runtime_id: &runtime,
                operation: &OperationKind::FilesystemWrite {
                    path: custom_link.to_string_lossy().into_owned(),
                },
                runtime_decision: PermissionDecision::Allow,
                tool_call_id: None,
            })
            .await?,
        PermissionDecision::Deny
    );
    let _ = out_rx.try_recv();

    // Recognized OS alias (Linux `/var/run` -> `/run`) escalates cleanly when `/var/run` is a symlink.
    #[cfg(target_os = "linux")]
    if tokio::fs::symlink_metadata("/var/run")
        .await
        .is_ok_and(|meta| meta.is_symlink())
    {
        let alias_path = "/var/run/kat0-nexus-nonexistent-test-probe.pid";
        let operation = OperationKind::FilesystemWrite {
            path: alias_path.to_owned(),
        };
        let mut fut = manager.authorize_decision(GateRequest {
            session_id: &session,
            workspace_root: &root,
            runtime_id: &runtime,
            operation: &operation,
            runtime_decision: PermissionDecision::Allow,
            tool_call_id: None,
        });
        let req = tokio::select! {
            frame = out_rx.recv() => frame.ok_or("channel closed")?,
            res = &mut fut => return Err(format!("expected escalation for OS alias, got {res:?}").into()),
        };
        assert_eq!(req["method"], "session/request_permission");
        manager.rpc.resolve_response(
            req["id"].clone(),
            Some(json!({"outcome":{"outcome":"selected","optionId":"allow_once"}})),
            None,
        );
        assert_eq!(fut.await?, PermissionDecision::Allow);
    }
    Ok(())
}

#[tokio::test]
async fn post_choice_audit_failure_closes_card_as_failed_and_hides_sentinel_secret()
-> Result<(), Box<dyn std::error::Error>> {
    const SENTINEL: &str = "e1-audit-sentinel-secret-999";
    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let db_path = temp.path().join("post-choice-audit.sqlite");
    let store = AsyncSqliteStore::open(&db_path).await?;
    let redactor = SharedRedactor::default();
    redactor.register(SENTINEL.into());
    let conn = rusqlite::Connection::open(&db_path)?;
    conn.execute_batch(&format!(
        "CREATE TRIGGER fail_audit_sentinel BEFORE INSERT ON permission_audit
         BEGIN SELECT RAISE(ABORT, '{SENTINEL}'); END;"
    ))?;
    let (manager, mut out_rx) = test_manager(
        store,
        redactor,
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    let session = SessionId::new("post-choice-audit")?;
    let runtime = RuntimeId::new("test-runtime")?;
    manager
        .authority
        .insert_session_trust(session.clone(), root.clone(), TrustScope::Session);

    let logs = CapturedLogs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_writer(move || writer.clone())
        .finish();

    let _log_guard = crate::lock_log_capture().await;
    let (decision, answered) = async {
        let operation = OperationKind::TerminalCommand {
            command: "git".to_owned(),
            args: vec!["push".to_owned()],
        };
        let auth = manager.authorize_decision(GateRequest {
            session_id: &session,
            workspace_root: &root,
            runtime_id: &runtime,
            operation: &operation,
            runtime_decision: PermissionDecision::Allow,
            tool_call_id: None,
        });
        let reply = async {
            let req = out_rx.recv().await.ok_or("missing escalation request")?;
            assert_eq!(req["method"], "session/request_permission");
            manager.rpc.resolve_response(
                req["id"].clone(),
                Some(json!({"outcome":{"outcome":"selected","optionId":"allow_once"}})),
                None,
            );
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        tokio::join!(auth, reply)
    }
    .with_subscriber(subscriber)
    .await;
    answered?;
    assert_eq!(decision?, PermissionDecision::Deny);

    let card = out_rx.try_recv()?;
    assert_eq!(card["method"], "session/update");
    assert_eq!(card["params"]["update"]["status"], "failed");
    let notice = out_rx.try_recv()?;
    let notice_text = notice.to_string();
    assert!(
        notice_text.contains("Operation blocked because approval failed"),
        "{notice_text}"
    );
    assert!(notice_text.contains("audit_unavailable"), "{notice_text}");
    assert!(!notice_text.contains("without asking"), "{notice_text}");
    assert!(!notice_text.contains(SENTINEL), "{notice_text}");

    let captured = logs
        .0
        .lock()
        .map_err(|_| io::Error::other("log capture lock poisoned"))?;
    let captured = std::str::from_utf8(&captured)?;
    assert!(!captured.contains(SENTINEL), "{captured}");
    assert_eq!(manager.rpc.pending_len(), 0);
    assert_eq!(manager.rpc.permissions.total_pending_count(), 0);
    Ok(())
}

#[tokio::test]
async fn trust_persistence_failure_after_dialog_closes_card_as_failed_with_approval_failed_notice()
-> Result<(), Box<dyn std::error::Error>> {
    const SENTINEL: &str = "e1-trust-persist-sentinel-secret";
    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let db_path = temp.path().join("trust-persist-fail.sqlite");
    let store = AsyncSqliteStore::open(&db_path).await?;
    let redactor = SharedRedactor::default();
    redactor.register(SENTINEL.into());
    let conn = rusqlite::Connection::open(&db_path)?;
    conn.execute_batch(&format!(
        "CREATE TRIGGER fail_trust_insert BEFORE INSERT ON workspace_policies
         BEGIN SELECT RAISE(ABORT, '{SENTINEL}'); END;"
    ))?;
    let (manager, mut out_rx) = test_manager(
        store,
        redactor,
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    let session = SessionId::new("trust-persist-fail")?;
    let runtime = RuntimeId::new("test-runtime")?;

    let operation = OperationKind::FilesystemRead {
        path: "README.md".to_owned(),
    };
    let auth = manager.authorize_decision(GateRequest {
        session_id: &session,
        workspace_root: &root,
        runtime_id: &runtime,
        operation: &operation,
        runtime_decision: PermissionDecision::Allow,
        tool_call_id: None,
    });
    let reply = async {
        let req = out_rx.recv().await.ok_or("missing trust request")?;
        assert_eq!(req["method"], "session/request_permission");
        manager.rpc.resolve_response(
            req["id"].clone(),
            Some(json!({"outcome":{"outcome":"selected","optionId":"trust_persistent"}})),
            None,
        );
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let (result, answered) = tokio::join!(auth, reply);
    answered?;
    assert!(result.is_err());

    let card = out_rx.try_recv()?;
    assert_eq!(card["method"], "session/update");
    assert_eq!(card["params"]["update"]["status"], "failed");
    let notice = out_rx.try_recv()?;
    let notice_text = notice.to_string();
    assert!(
        notice_text.contains("Operation blocked because approval failed"),
        "{notice_text}"
    );
    assert!(
        notice_text.contains("approval_persistence_failed"),
        "{notice_text}"
    );
    assert!(!notice_text.contains("without asking"), "{notice_text}");
    assert!(!notice_text.contains(SENTINEL), "{notice_text}");
    assert_eq!(manager.rpc.pending_len(), 0);
    assert_eq!(manager.rpc.permissions.total_pending_count(), 0);
    Ok(())
}

#[tokio::test]
async fn concurrent_revocation_during_escalation_denies_and_closes_card_as_failed()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let mut cfg = PermissionsConfig::default();
    cfg.terminal.test = PermissionDecision::Ask;
    let (manager, mut out_rx) = test_manager(
        AsyncSqliteStore::open_in_memory().await?,
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        cfg,
    );
    let session = SessionId::new("escalation-revoke")?;
    let runtime = RuntimeId::new("test-runtime")?;
    manager
        .authority
        .insert_session_trust(session.clone(), root.clone(), TrustScope::Session);

    let operation = OperationKind::TerminalCommand {
        command: "cargo".to_owned(),
        args: vec!["test".to_owned()],
    };
    let auth = manager.authorize_decision(GateRequest {
        session_id: &session,
        workspace_root: &root,
        runtime_id: &runtime,
        operation: &operation,
        runtime_decision: PermissionDecision::Allow,
        tool_call_id: None,
    });
    tokio::pin!(auth);
    let req = tokio::select! {
        frame = out_rx.recv() => frame.ok_or("missing escalation request")?,
        res = &mut auth => return Err(format!("unexpected completion: {res:?}").into()),
    };
    // Revoke after the user answered and both audits were recorded, right before
    // `apply_operation_decision` commits the session grant: the commit must see
    // the stale ticket, deny, and close the synthetic card as failed.
    let revoked_root = root.clone();
    let hooked = manager
        .before_session_grant_commit
        .set(Box::new(move |manager| {
            manager.authority.revoke_workspace_grants(&revoked_root);
            manager.cancel_root_permissions(&revoked_root);
        }));
    assert!(hooked.is_ok());
    manager.rpc.resolve_response(
        req["id"].clone(),
        Some(json!({"outcome":{"outcome":"selected","optionId":"allow_session"}})),
        None,
    );

    assert_eq!(auth.await?, PermissionDecision::Deny);
    assert_eq!(
        manager.authority.lookup_grant(
            &session,
            &root,
            &session_grants::GrantKey::CommandPrefix("cargo".to_owned(), "test".to_owned()),
        ),
        None,
        "a revoked escalation must not install its session grant"
    );
    let card = out_rx.try_recv()?;
    assert_eq!(card["method"], "session/update");
    assert_eq!(card["params"]["update"]["status"], "failed");
    assert_eq!(manager.rpc.pending_len(), 0);
    assert_eq!(manager.rpc.permissions.total_pending_count(), 0);
    Ok(())
}

// E3 criterion 9: a revocation written only to SQLite, as another process
// would, rejects prompted AllowOnce and AllowSession operations at admission.
#[tokio::test]
async fn sqlite_only_revocation_rejects_prompted_once_and_session_operations()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let mut cfg = PermissionsConfig::default();
    cfg.terminal.test = PermissionDecision::Ask;
    let (manager, mut out_rx) = test_manager(
        AsyncSqliteStore::open_in_memory().await?,
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        cfg,
    );
    let session = SessionId::new("cross-process-revoke")?;
    let runtime = RuntimeId::new("test-runtime")?;
    let operation = OperationKind::TerminalCommand {
        command: "cargo".to_owned(),
        args: vec!["test".to_owned()],
    };
    for choice in ["allow_once", "allow_session"] {
        // Observe any prior SQLite-only revocation before re-trusting the
        // workspace for the next scenario, matching a fresh trust grant.
        manager.authority.refresh_revocations(None).await?;
        manager
            .authority
            .insert_session_trust(session.clone(), root.clone(), TrustScope::Session);
        let auth = manager.authorize_decision(GateRequest {
            session_id: &session,
            workspace_root: &root,
            runtime_id: &runtime,
            operation: &operation,
            runtime_decision: PermissionDecision::Allow,
            tool_call_id: None,
        });
        tokio::pin!(auth);
        let req = tokio::select! {
            frame = out_rx.recv() => frame.ok_or("missing escalation request")?,
            res = &mut auth => return Err(format!("unexpected completion: {res:?}").into()),
        };
        // Bypasses `revoke_workspace_hot`, so in-memory epochs stay current.
        manager
            .store
            .revoke_workspace_trust(root.clone(), kat0_nexus_core::time::now_epoch_ms())
            .await?;
        manager.rpc.resolve_response(
            req["id"].clone(),
            Some(json!({"outcome":{"outcome":"selected","optionId":choice}})),
            None,
        );
        assert_eq!(auth.await?, PermissionDecision::Deny, "{choice}");
        assert_eq!(
            manager.authority.lookup_grant(
                &session,
                &root,
                &session_grants::GrantKey::CommandPrefix("cargo".to_owned(), "test".to_owned()),
            ),
            None,
            "{choice} must not install a session grant"
        );
        while out_rx.try_recv().is_ok() {}
    }
    let stale = manager
        .store
        .list_permission_audit(Some(root.clone()), 32)
        .await?
        .into_iter()
        .filter(|entry| entry.action.starts_with("stale_rejected:escalation"))
        .count();
    assert_eq!(stale, 2, "each rejected admission is audited once");
    assert_eq!(manager.rpc.permissions.total_pending_count(), 0);
    Ok(())
}

#[tokio::test]
async fn dialog_level_65th_permission_denies_with_approval_failed_and_no_prompt()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let (manager, mut out_rx) = test_manager(
        AsyncSqliteStore::open_in_memory().await?,
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    let session = SessionId::new("capacity-65")?;
    let runtime = RuntimeId::new("test-runtime")?;
    manager
        .authority
        .insert_session_trust(session.clone(), root.clone(), TrustScope::Session);

    let mut held = Vec::new();
    for _ in 0..64 {
        held.push(manager.rpc.permissions.register(&session, &root)?);
    }

    let decision = manager
        .authorize_decision(GateRequest {
            session_id: &session,
            workspace_root: &root,
            runtime_id: &runtime,
            operation: &OperationKind::TerminalCommand {
                command: "git".to_owned(),
                args: vec!["push".to_owned()],
            },
            runtime_decision: PermissionDecision::Allow,
            tool_call_id: None,
        })
        .await?;
    assert_eq!(decision, PermissionDecision::Deny);

    let notice = out_rx.try_recv()?;
    assert_eq!(notice["method"], "session/update");
    let notice_text = notice.to_string();
    assert!(
        notice_text.contains("Operation blocked because approval failed"),
        "{notice_text}"
    );
    assert!(notice_text.contains("approval_capacity"), "{notice_text}");
    assert!(!notice_text.contains("without asking"), "{notice_text}");
    // No `session/request_permission`, no `$/cancel_request`, and no extra frames.
    assert!(out_rx.try_recv().is_err());

    drop(held);
    assert_eq!(manager.rpc.permissions.pending_count(&session), 0);
    Ok(())
}

#[tokio::test]
async fn client_rpc_error_sentinel_secret_never_leaks_to_notices_logs_or_sqlite()
-> Result<(), Box<dyn std::error::Error>> {
    const SENTINEL: &str = "e1-client-rpc-sentinel-secret-42";
    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let db_path = temp.path().join("sentinel-rpc.sqlite");
    let store = AsyncSqliteStore::open(&db_path).await?;
    let redactor = SharedRedactor::default();
    redactor.register(SENTINEL.into());
    let (manager, mut out_rx) = test_manager(
        store,
        redactor,
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    let session = SessionId::new("sentinel-rpc")?;
    let runtime = RuntimeId::new("test-runtime")?;
    manager
        .authority
        .insert_session_trust(session.clone(), root.clone(), TrustScope::Session);

    let logs = CapturedLogs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_writer(move || writer.clone())
        .finish();

    let _log_guard = crate::lock_log_capture().await;
    let (decision, answered) = async {
        let operation = OperationKind::TerminalCommand {
            command: "git".to_owned(),
            args: vec!["push".to_owned()],
        };
        let auth = manager.authorize_decision(GateRequest {
            session_id: &session,
            workspace_root: &root,
            runtime_id: &runtime,
            operation: &operation,
            runtime_decision: PermissionDecision::Allow,
            tool_call_id: None,
        });
        let reply = async {
            let req = out_rx.recv().await.ok_or("missing request")?;
            manager.rpc.resolve_response(
                req["id"].clone(),
                None,
                Some(JsonRpcError::new(-32001, format!("client leak {SENTINEL}"))),
            );
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        tokio::join!(auth, reply)
    }
    .with_subscriber(subscriber)
    .await;
    answered?;
    assert_eq!(decision?, PermissionDecision::Deny);

    let card = out_rx.try_recv()?;
    assert_eq!(card["params"]["update"]["status"], "failed");
    let notice = out_rx.try_recv()?;
    let notice_text = notice.to_string();
    assert!(notice_text.contains("approval_rpc_error"), "{notice_text}");
    assert!(!notice_text.contains(SENTINEL), "{notice_text}");

    let captured = logs
        .0
        .lock()
        .map_err(|_| io::Error::other("log capture lock poisoned"))?;
    let captured = std::str::from_utf8(&captured)?;
    assert!(!captured.contains(SENTINEL), "{captured}");

    let conn = rusqlite::Connection::open(&db_path)?;
    let leaked_rows: i64 = conn.query_row(
        "SELECT COUNT(*) FROM permission_audit WHERE action LIKE ?1 OR scope LIKE ?1",
        [format!("%{SENTINEL}%")],
        |row| row.get(0),
    )?;
    assert_eq!(leaked_rows, 0);
    Ok(())
}

#[tokio::test]
async fn audit_unavailable_distinguishes_auto_allowed_writes_from_prompted_escalations()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let db_path = temp.path().join("audit-origin.sqlite");
    let store = AsyncSqliteStore::open(&db_path).await?;
    let connection = rusqlite::Connection::open(&db_path)?;
    connection.execute_batch(
        "CREATE TRIGGER fail_audit BEFORE INSERT ON permission_audit
         BEGIN SELECT RAISE(ABORT, 'simulated audit failure'); END;",
    )?;
    let (manager, mut out_rx) = test_manager(
        store,
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    let session = SessionId::new("audit-origin")?;
    let runtime = RuntimeId::new("test-runtime")?;
    manager
        .authority
        .insert_session_trust(session.clone(), root.clone(), TrustScope::Session);

    // 1. Auto-permitted workspace write (no dialog opened): must report "without asking".
    let write = manager
        .write_file(
            session.clone(),
            root.clone(),
            runtime.clone(),
            "auto.txt".to_owned(),
            "blocked-by-audit".to_owned(),
        )
        .await;
    assert!(matches!(write, Err(CoreError::PermissionDenied(_))));
    let auto_notice = out_rx.try_recv()?.to_string();
    assert!(
        auto_notice.contains("Operation blocked without asking"),
        "{auto_notice}"
    );
    assert!(auto_notice.contains("audit_unavailable"), "{auto_notice}");
    assert!(!auto_notice.contains("approval failed"), "{auto_notice}");
    assert!(out_rx.try_recv().is_err());

    // 2. Prompted escalation (`git push`): must report "approval failed" and close card.
    let operation = OperationKind::TerminalCommand {
        command: "git".to_owned(),
        args: vec!["push".to_owned()],
    };
    let auth = manager.authorize_decision(GateRequest {
        session_id: &session,
        workspace_root: &root,
        runtime_id: &runtime,
        operation: &operation,
        runtime_decision: PermissionDecision::Allow,
        tool_call_id: None,
    });
    let reply = async {
        let req = out_rx.recv().await.ok_or("missing escalation request")?;
        manager.rpc.resolve_response(
            req["id"].clone(),
            Some(json!({"outcome":{"outcome":"selected","optionId":"allow_once"}})),
            None,
        );
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let (decision, answered) = tokio::join!(auth, reply);
    answered?;
    assert_eq!(decision?, PermissionDecision::Deny);
    let card = out_rx.try_recv()?;
    assert_eq!(card["params"]["update"]["status"], "failed");
    let prompted_notice = out_rx.try_recv()?.to_string();
    assert!(
        prompted_notice.contains("Operation blocked because approval failed"),
        "{prompted_notice}"
    );
    assert!(
        prompted_notice.contains("audit_unavailable"),
        "{prompted_notice}"
    );
    assert!(
        !prompted_notice.contains("without asking"),
        "{prompted_notice}"
    );
    assert!(out_rx.try_recv().is_err());
    Ok(())
}

#[tokio::test]
async fn lazy_workspace_denial_is_kept_locally_when_its_audit_fails()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("permissions.db");
    let store = AsyncSqliteStore::open(&path).await?;
    rusqlite::Connection::open(&path)?.execute_batch(
        "CREATE TRIGGER reject_workspace_audit BEFORE INSERT ON permission_audit
         BEGIN SELECT RAISE(ABORT, 'fixture audit failure'); END;",
    )?;
    let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
    let (manager, mut out_rx) = test_manager(
        store,
        SharedRedactor::default(),
        ProtectedCredentialRoots::default(),
        PermissionsConfig::default(),
    );
    let session = SessionId::new("deny-failed-audit")?;
    let runtime = RuntimeId::new("codex")?;
    let response = async {
        let request = out_rx.recv().await.ok_or("missing trust request")?;
        assert_eq!(request["method"], "session/request_permission");
        manager.rpc.resolve_response(
            request["id"].clone(),
            Some(json!({"outcome":{"outcome":"selected","optionId":"deny_workspace"}})),
            None,
        );
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let (trust, answered) = tokio::join!(
        manager.prompt_lazy_workspace_trust(&session, &root, &runtime),
        response
    );
    answered?;
    assert!(matches!(trust, Ok(Some(TrustScope::Denied))));
    assert_eq!(
        manager.effective_trust(&session, &root).await?,
        Some(TrustScope::Denied)
    );
    Ok(())
}
