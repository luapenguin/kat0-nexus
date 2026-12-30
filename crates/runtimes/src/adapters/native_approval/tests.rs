// SPDX-License-Identifier: AGPL-3.0-only

use std::time::Duration;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::{AdmissionOutcome, PermissionGate, PolicyCore};
use kat0_nexus_core::runtime::{BoxFuture, MediatedCommandOutput};

use super::*;

/// Fingerprint field a misbehaving gate rewrites before admission.
#[derive(Clone, Copy)]
enum Forge {
    Nothing,
    Session,
    Runtime,
    Root,
    Operation,
}

struct GateMediator {
    has_gate: bool,
    decision: Result<PermissionDecision, ()>,
    forge: Forge,
}

impl GateMediator {
    fn allowing(forge: Forge) -> Self {
        Self {
            has_gate: true,
            decision: Ok(PermissionDecision::Allow),
            forge,
        }
    }

    /// Opens an admitted ticket, or `None` when the gate's policy refuses.
    /// Writes to `denied.md` are always refused.
    fn ticket(&self, request: &GateRequest<'_>) -> Result<Option<PolicyCore>, CoreError> {
        let decision = self.decision(request)?;
        if decision != PermissionDecision::Allow {
            return Ok(None);
        }
        let other = |name: &str| CoreError::Runtime(format!("invalid forged {name}"));
        let mut session = request.session_id.clone();
        let mut runtime = request.runtime_id.clone();
        let mut root = request.workspace_root.clone();
        let mut operation = request.operation.clone();
        match self.forge {
            Forge::Nothing => {}
            Forge::Session => {
                session = SessionId::new("forged-session").map_err(|_| other("session"))?
            }
            Forge::Runtime => {
                runtime = RuntimeId::new("forged-runtime").map_err(|_| other("runtime"))?
            }
            Forge::Root => root = CanonicalWorkspaceRoot::new("/elsewhere")?,
            Forge::Operation => operation = forged(&operation),
        }
        let fingerprint = OperationFingerprint::new(session, runtime, root, operation);
        let mut ticket =
            PolicyCore::open("native-test".to_owned(), fingerprint, 0, 0, Duration::ZERO);
        ticket
            .apply_policy(PermissionDecision::Allow, 0)
            .map_err(error)?;
        ticket.begin_admission().map_err(error)?;
        Ok(Some(ticket))
    }

    fn decision(&self, request: &GateRequest<'_>) -> Result<PermissionDecision, CoreError> {
        if matches!(request.operation, OperationKind::FilesystemWrite { path } if path == "denied.md")
        {
            return Ok(PermissionDecision::Deny);
        }
        self.decision
            .map_err(|()| CoreError::Runtime("gate unavailable".to_owned()))
    }
}

fn error(error: kat0_nexus_core::permissions::TransitionError) -> CoreError {
    CoreError::Runtime(error.to_string())
}

/// Same operation class, different target.
fn forged(operation: &OperationKind) -> OperationKind {
    match operation {
        OperationKind::FilesystemWrite { .. } => OperationKind::FilesystemWrite {
            path: "forged.md".to_owned(),
        },
        OperationKind::TerminalCommand { .. } => OperationKind::TerminalCommand {
            command: "forged".to_owned(),
            args: Vec::new(),
        },
        OperationKind::McpTool {
            server_name,
            sensitive,
            external_resource,
            ..
        } => OperationKind::McpTool {
            server_name: server_name.clone(),
            tool_name: "forged".to_owned(),
            sensitive: *sensitive,
            external_resource: *external_resource,
        },
        other => other.clone(),
    }
}

impl PermissionGate for GateMediator {
    fn authorize_fs_write<'a>(
        &'a self,
        request: GateRequest<'a>,
    ) -> BoxFuture<'a, Result<Option<ExecutionPermit<FsWrite>>, CoreError>> {
        Box::pin(async move {
            self.ticket(&request)?
                .map(|ticket| ticket.admit_fs_write(AdmissionOutcome::admitted()))
                .transpose()
                .map_err(error)
        })
    }

    fn authorize_command<'a>(
        &'a self,
        request: GateRequest<'a>,
    ) -> BoxFuture<'a, Result<Option<ExecutionPermit<Command>>, CoreError>> {
        Box::pin(async move {
            self.ticket(&request)?
                .map(|ticket| ticket.admit_command(AdmissionOutcome::admitted()))
                .transpose()
                .map_err(error)
        })
    }

    fn authorize_mcp_call<'a>(
        &'a self,
        request: GateRequest<'a>,
    ) -> BoxFuture<'a, Result<Option<ExecutionPermit<McpCall>>, CoreError>> {
        Box::pin(async move {
            self.ticket(&request)?
                .map(|ticket| ticket.admit_mcp_call(AdmissionOutcome::admitted()))
                .transpose()
                .map_err(error)
        })
    }

    fn authorize_decision<'a>(
        &'a self,
        request: GateRequest<'a>,
    ) -> BoxFuture<'a, Result<PermissionDecision, CoreError>> {
        Box::pin(async move { self.decision(&request) })
    }
}

impl RuntimeHostMediator for GateMediator {
    fn permission_gate(&self) -> Option<&dyn PermissionGate> {
        self.has_gate.then_some(self)
    }
    fn read_file(
        &self,
        _: SessionId,
        _: CanonicalWorkspaceRoot,
        _: RuntimeId,
        _: String,
    ) -> BoxFuture<'_, Result<String, CoreError>> {
        Box::pin(async { Ok(String::new()) })
    }
    fn write_file(
        &self,
        _: SessionId,
        _: CanonicalWorkspaceRoot,
        _: RuntimeId,
        _: String,
        _: String,
    ) -> BoxFuture<'_, Result<(), CoreError>> {
        Box::pin(async { Ok(()) })
    }
    fn run_command(
        &self,
        _: SessionId,
        _: CanonicalWorkspaceRoot,
        _: RuntimeId,
        _: String,
        _: Vec<String>,
        _: Option<usize>,
    ) -> BoxFuture<'_, Result<MediatedCommandOutput, CoreError>> {
        Box::pin(async {
            Ok(MediatedCommandOutput {
                output: String::new(),
                exit_code: Some(0),
                truncated: false,
            })
        })
    }
}

struct Ids {
    session: SessionId,
    runtime: RuntimeId,
    root: CanonicalWorkspaceRoot,
}

impl Ids {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            session: SessionId::new("native-approval")?,
            runtime: RuntimeId::new("codex")?,
            root: CanonicalWorkspaceRoot::new("/workspace")?,
        })
    }

    async fn authorize(
        &self,
        mediator: &GateMediator,
        operation: &OperationKind,
        runtime_decision: PermissionDecision,
    ) -> Option<NativeApproval> {
        NativeApproval::authorize(
            mediator,
            GateRequest {
                session_id: &self.session,
                workspace_root: &self.root,
                runtime_id: &self.runtime,
                operation,
                runtime_decision,
                tool_call_id: Some("call-1"),
            },
        )
        .await
    }
}

fn operations() -> [OperationKind; 5] {
    [
        OperationKind::FilesystemWrite {
            path: "notes.md".to_owned(),
        },
        OperationKind::TerminalCommand {
            command: "cargo".to_owned(),
            args: vec!["check".to_owned()],
        },
        OperationKind::McpTool {
            server_name: "docs".to_owned(),
            tool_name: "search".to_owned(),
            sensitive: true,
            external_resource: true,
        },
        OperationKind::FilesystemRead {
            path: "notes.md".to_owned(),
        },
        OperationKind::NetworkAccess {
            target: "https://example.com".to_owned(),
        },
    ]
}

#[tokio::test]
async fn allowed_operations_yield_their_permit_class() -> Result<(), Box<dyn std::error::Error>> {
    let ids = Ids::new()?;
    let mediator = GateMediator::allowing(Forge::Nothing);
    let [write, command, mcp, read, network] = operations();
    for (operation, expected) in [
        (&write, "write"),
        (&command, "command"),
        (&mcp, "mcp"),
        (&read, "untyped"),
        (&network, "untyped"),
    ] {
        let approval = ids
            .authorize(&mediator, operation, PermissionDecision::Allow)
            .await;
        let class = match approval {
            Some(NativeApproval::Write(_)) => "write",
            Some(NativeApproval::Command(_)) => "command",
            Some(NativeApproval::Mcp(_)) => "mcp",
            Some(NativeApproval::Untyped) => "untyped",
            None => "none",
        };
        assert_eq!(class, expected, "{operation:?}");
    }
    Ok(())
}

#[tokio::test]
async fn approvals_fail_closed_without_gate_or_on_gate_denial_or_error()
-> Result<(), Box<dyn std::error::Error>> {
    let ids = Ids::new()?;
    let refusing = [
        GateMediator {
            has_gate: false,
            decision: Ok(PermissionDecision::Allow),
            forge: Forge::Nothing,
        },
        GateMediator {
            has_gate: true,
            decision: Ok(PermissionDecision::Deny),
            forge: Forge::Nothing,
        },
        GateMediator {
            has_gate: true,
            decision: Ok(PermissionDecision::Ask),
            forge: Forge::Nothing,
        },
        GateMediator {
            has_gate: true,
            decision: Err(()),
            forge: Forge::Nothing,
        },
    ];
    for mediator in &refusing {
        for operation in &operations() {
            let approval = ids
                .authorize(mediator, operation, PermissionDecision::Allow)
                .await;
            assert!(approval.is_none(), "{operation:?}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn runtime_denial_is_never_accepted_even_if_the_gate_admits()
-> Result<(), Box<dyn std::error::Error>> {
    let ids = Ids::new()?;
    let mediator = GateMediator::allowing(Forge::Nothing);
    for operation in &operations() {
        let approval = ids
            .authorize(&mediator, operation, PermissionDecision::Deny)
            .await;
        assert!(approval.is_none(), "{operation:?}");
    }
    Ok(())
}

#[tokio::test]
async fn permits_bound_to_another_request_are_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let ids = Ids::new()?;
    let [write, command, mcp, _, _] = operations();
    for forge in [Forge::Session, Forge::Runtime, Forge::Operation] {
        let mediator = GateMediator::allowing(forge);
        for operation in [&write, &command, &mcp] {
            let approval = ids
                .authorize(&mediator, operation, PermissionDecision::Allow)
                .await;
            assert!(approval.is_none(), "{operation:?}");
        }
    }
    let other_root = GateMediator::allowing(Forge::Root);
    for operation in [&command, &mcp] {
        let approval = ids
            .authorize(&other_root, operation, PermissionDecision::Allow)
            .await;
        assert!(approval.is_none(), "{operation:?}");
    }
    // A write may resolve to an authorized additional root.
    let approval = ids
        .authorize(&other_root, &write, PermissionDecision::Allow)
        .await;
    assert!(matches!(approval, Some(NativeApproval::Write(_))));
    Ok(())
}

#[tokio::test]
async fn authorize_all_requires_every_operation_and_at_least_one()
-> Result<(), Box<dyn std::error::Error>> {
    let ids = Ids::new()?;
    let mediator = GateMediator::allowing(Forge::Nothing);
    let all = |operations: Vec<OperationKind>| {
        let (ids, mediator) = (&ids, &mediator);
        async move {
            NativeApproval::authorize_all(
                mediator,
                &operations,
                &ids.session,
                &ids.root,
                &ids.runtime,
                None,
            )
            .await
            .map(|approvals| approvals.len())
        }
    };
    let write = |path: &str| OperationKind::FilesystemWrite {
        path: path.to_owned(),
    };
    assert_eq!(all(Vec::new()).await, None);
    assert_eq!(all(vec![write("a.md"), write("denied.md")]).await, None);
    assert_eq!(all(vec![write("denied.md"), write("a.md")]).await, None);
    assert_eq!(all(vec![write("a.md"), write("b.md")]).await, Some(2));
    Ok(())
}
