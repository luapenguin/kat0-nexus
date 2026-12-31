// SPDX-License-Identifier: AGPL-3.0-only

//! Correlated ACP bridge connecting `kat0-nexus-mcp`'s local broker to the
//! frontend ACP stream (`session/request_permission` for `Ask` escalations and
//! redacted `Event Store` recording for authorized MCP tool calls/results).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};

use agent_client_protocol::v1::schema::{
    PermissionOption, PermissionOptionId, PermissionOptionKind, RequestPermissionRequest,
    SessionId as AcpSessionId, ToolCallId, ToolCallStatus, ToolCallUpdate, ToolCallUpdateFields,
    ToolKind,
};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, Command, ExecutionPermit, FsWrite, GateRequest, McpCall, OperationKind,
    PermissionDecision, PermissionGate, SessionPermissionMode,
};
use kat0_nexus_core::runtime::BoxFuture;
use kat0_nexus_core::session::SessionId;
use kat0_nexus_core::traits::McpSessionIdentity;
use kat0_nexus_mcp::{
    McpApproval, McpApprovalCompletion, McpApprovalOutcome, McpApprovalRequest, McpCallAdmission,
    McpCallGate, qualified_tool_key,
};
use serde_json::Value;

use crate::outbound_rpc::OutboundClientRpc;
use crate::permissions::authority::PermissionAuthority;
use crate::permissions::denial::PolicyDenial;
use crate::server::{ServerState, TurnLifecycle};

/// Connects the broker to ACP permission dialogs and the session authority.
pub(crate) struct AcpMcpGate {
    rpc: Arc<OutboundClientRpc>,
    call_seq: AtomicU64,
    authority: Arc<PermissionAuthority>,
    state: Weak<ServerState>,
}

impl AcpMcpGate {
    /// Session grants apply only while the session trusts the workspace.
    async fn is_workspace_trusted(
        &self,
        session_id: &SessionId,
        root: &CanonicalWorkspaceRoot,
    ) -> bool {
        let Some(manager) = self
            .state
            .upgrade()
            .and_then(|state| state.permission_manager())
        else {
            return false;
        };
        manager
            .native_sandbox_policy(session_id, root)
            .await
            .workspace_trusted
    }

    pub(crate) fn new(
        rpc: Arc<OutboundClientRpc>,
        state: Weak<ServerState>,
        authority: Arc<PermissionAuthority>,
    ) -> Self {
        Self {
            rpc,
            call_seq: AtomicU64::new(1),
            authority,
            state,
        }
    }
}

impl PermissionGate for AcpMcpGate {
    fn authorize_fs_write<'a>(
        &'a self,
        _request: GateRequest<'a>,
    ) -> BoxFuture<'a, Result<Option<ExecutionPermit<FsWrite>>, CoreError>> {
        Box::pin(async { Ok(None) })
    }

    fn authorize_command<'a>(
        &'a self,
        _request: GateRequest<'a>,
    ) -> BoxFuture<'a, Result<Option<ExecutionPermit<Command>>, CoreError>> {
        Box::pin(async { Ok(None) })
    }

    fn authorize_mcp_call<'a>(
        &'a self,
        request: GateRequest<'a>,
    ) -> BoxFuture<'a, Result<Option<ExecutionPermit<McpCall>>, CoreError>> {
        Box::pin(async move { self.authority.admit_broker_call(request).await })
    }

    /// Applies the session grant of `(session, root, server/tool)` to the
    /// broker's policy decision while the workspace stays trusted. Opens no
    /// ticket and writes no audit: admission happens in `authorize_mcp_call`.
    fn authorize_decision<'a>(
        &'a self,
        request: GateRequest<'a>,
    ) -> BoxFuture<'a, Result<PermissionDecision, CoreError>> {
        Box::pin(async move {
            let OperationKind::McpTool {
                server_name,
                tool_name,
                ..
            } = request.operation
            else {
                return Ok(PermissionDecision::Deny);
            };
            if request.runtime_decision == PermissionDecision::Deny {
                return Ok(PermissionDecision::Deny);
            }
            let Some(grant) = self.authority.broker_session_grant(
                request.session_id,
                request.workspace_root,
                &qualified_tool_key(server_name, tool_name),
            ) else {
                return Ok(request.runtime_decision);
            };
            Ok(
                if self
                    .is_workspace_trusted(request.session_id, request.workspace_root)
                    .await
                {
                    grant
                } else {
                    request.runtime_decision
                },
            )
        })
    }
}

impl McpCallGate for AcpMcpGate {
    fn permission_gate(&self) -> &dyn PermissionGate {
        self
    }

    fn admit_tool<'a>(
        &'a self,
        admission: McpCallAdmission<'a>,
    ) -> BoxFuture<'a, Result<Option<ExecutionPermit<McpCall>>, CoreError>> {
        Box::pin(self.authority.admit_broker_tool(admission))
    }

    fn grant_generation(&self) -> u64 {
        self.authority.broker_grant_generation()
    }

    fn commit_session_grant(
        &self,
        identity: &McpSessionIdentity,
        qualified_tool: &str,
        generation: u64,
        decision: PermissionDecision,
    ) -> bool {
        self.authority
            .commit_broker_session_grant(identity, qualified_tool, generation, decision)
    }

    fn revoke_session(&self, session: &SessionId) {
        self.authority.revoke_broker_session(session);
    }

    fn prepare_approval(
        &self,
        request: McpApprovalRequest,
    ) -> BoxFuture<'_, Result<McpApproval<'_>, CoreError>> {
        Box::pin(async move {
            let Some(turn) = request.turn else {
                return Ok((McpApprovalOutcome::Deny, None));
            };

            let Some(state) = self.state.upgrade() else {
                return Ok((McpApprovalOutcome::Deny, None));
            };
            let (can_grant_session, pending) = {
                let sessions = state.sessions.lock().await;
                let Some(session) = sessions.get(&turn.session.session_id) else {
                    return Ok((McpApprovalOutcome::Deny, None));
                };
                if !matches!(&session.lifecycle, TurnLifecycle::Running { turn_id } if turn_id == &turn.turn_id)
                    || !session.active_turn.as_ref().is_some_and(|active| {
                        active.runtime_id == turn.runtime_id && !active.cancelled.is_cancelled()
                    })
                    || session.selection.permission_mode == SessionPermissionMode::DontAsk
                {
                    return Ok((McpApprovalOutcome::Deny, None));
                }
                let can_grant = session.parent_session_id.is_none()
                    && turn.workspace_trusted
                    && request.workspace_root.as_ref() == Some(&turn.session.workspace_root);
                let pending = self.rpc.permissions.register_for_attempt(
                    &turn.session.session_id,
                    request
                        .workspace_root
                        .as_ref()
                        .unwrap_or(&turn.session.workspace_root),
                );
                (can_grant, pending)
            };

            let seq = self.call_seq.fetch_add(1, Ordering::Relaxed);
            let title = format!(
                "MCP tool '{}' (local server '{}')",
                request.tool_name, request.server_name
            );
            let fields = ToolCallUpdateFields::new()
                .title(title)
                .kind(ToolKind::Other)
                .status(ToolCallStatus::Pending)
                .raw_input(Value::String(request.redacted_arguments));
            let tool_call = ToolCallUpdate::new(ToolCallId::new(format!("mcp-call-{seq}")), fields);

            let mut options = vec![
                PermissionOption::new(
                    PermissionOptionId::new("allow_once"),
                    "Allow once",
                    PermissionOptionKind::AllowOnce,
                ),
                PermissionOption::new(
                    PermissionOptionId::new("allow_always"),
                    "Allow for this workspace",
                    PermissionOptionKind::AllowAlways,
                ),
                PermissionOption::new(
                    PermissionOptionId::new("reject_once"),
                    "Deny",
                    PermissionOptionKind::RejectOnce,
                ),
            ];

            if can_grant_session {
                options.extend([
                    PermissionOption::new(
                        PermissionOptionId::new("allow_session"),
                        "Allow for this session",
                        PermissionOptionKind::AllowAlways,
                    ),
                    PermissionOption::new(
                        PermissionOptionId::new("deny_session"),
                        "Deny for this session",
                        PermissionOptionKind::RejectAlways,
                    ),
                ]);
            }

            let acp_req = RequestPermissionRequest::new(
                AcpSessionId::new(turn.session.session_id.as_str()),
                tool_call,
                options,
            );
            let choice = match pending {
                Ok(pending) => pending
                    .ask_interactive(&self.rpc, &acp_req)
                    .await
                    .map(|(choice, card)| (choice, card, pending)),
                Err(err) => Err(err),
            };
            match choice {
                Ok((choice, card, pending)) => {
                    let outcome = match choice.as_str() {
                        "allow_always" => McpApprovalOutcome::AllowPersistent,
                        "allow_once" => McpApprovalOutcome::AllowOnce,
                        "allow_session" => McpApprovalOutcome::AllowSession,
                        "deny_session" => McpApprovalOutcome::DenySession,
                        _ => McpApprovalOutcome::Deny,
                    };
                    let cancelled = pending.cancellation_signal();
                    let complete = McpApprovalCompletion::new(
                        move || !cancelled.is_cancelled(),
                        move |granted| {
                            Box::pin(async move {
                                let granted = granted && !pending.is_cancelled();
                                card.finish(granted).await;
                                granted && !pending.is_cancelled()
                            })
                        },
                    );
                    Ok((outcome, Some(complete)))
                }
                Err(err) => {
                    let denial = PolicyDenial::approval_failure("mcp", &err);
                    if let Some(manager) = state.permission_manager() {
                        manager
                            .notify_denial(&turn.session.session_id, &denial)
                            .await;
                    }
                    Ok((McpApprovalOutcome::Deny, None))
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    mod characterization;
    mod contract;
    use std::io::{self, Write};
    use std::sync::Mutex;

    use kat0_nexus_core::config::NexusConfig;
    use kat0_nexus_core::jsonrpc::JsonRpcError;
    use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, TrustScope};
    use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
    use kat0_nexus_core::runtime::NativeSessionHandle;
    use kat0_nexus_core::session::{RuntimeId, SessionId, TurnId};
    use kat0_nexus_core::traits::{McpSessionIdentity, McpTurnContext};
    use kat0_nexus_runtimes::AgentRegistry;
    use kat0_nexus_store::AsyncSqliteStore;
    use serde_json::json;
    use tokio::sync::mpsc;
    use tracing::instrument::WithSubscriber;

    use super::*;
    use crate::AcpServer;
    use crate::config_options::SessionSelection;
    use crate::server::{ActiveTurn, LogicalSessionState};

    #[derive(Clone, Default)]
    struct LogBuf(Arc<Mutex<Vec<u8>>>);

    impl Write for LogBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .map_err(|_| io::Error::other("log buffer poisoned"))?
                .write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct GateHarness {
        server: Arc<AcpServer>,
        rpc: Arc<OutboundClientRpc>,
        out_rx: mpsc::Receiver<Value>,
        gate: AcpMcpGate,
        session_id: SessionId,
        root: CanonicalWorkspaceRoot,
        turn: McpTurnContext,
        _temp: tempfile::TempDir,
    }

    async fn setup_gate(sentinel: Option<&str>) -> Result<GateHarness, Box<dyn std::error::Error>> {
        setup_gate_with_store(sentinel, AsyncSqliteStore::open_in_memory().await?).await
    }

    async fn setup_gate_with_store(
        sentinel: Option<&str>,
        store: AsyncSqliteStore,
    ) -> Result<GateHarness, Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
        let mut config = NexusConfig::default();
        config.mcp.enabled = false;
        let mut redactor = SecretRedactor::default();
        if let Some(secret) = sentinel {
            redactor.register(secret.to_owned().into());
        }
        let server = Arc::new(AcpServer::new(
            config,
            store,
            AgentRegistry::with_adapters(Vec::new(), 0, None),
            redactor.clone(),
            WireTracer::new(false, 512, redactor)?,
        ));
        let (out_tx, out_rx) = mpsc::channel(32);
        let rpc = Arc::new(OutboundClientRpc::new(out_tx.clone()));
        let services = server
            .start_connection_services(&out_tx, Arc::clone(&rpc))
            .await;
        server.state().set_services(services);

        let session_id = SessionId::new("mcp-gate-test")?;
        let turn_id = TurnId::new("turn-1")?;
        let runtime_id = RuntimeId::new("codex")?;
        let cancel_tx = tokio_util::sync::CancellationToken::new();
        let mut logical = LogicalSessionState::new(
            root.clone(),
            SessionSelection::initial(&Default::default(), "codex", false),
            false,
            &server.state().cancellation,
        );
        logical.lifecycle = TurnLifecycle::Running {
            turn_id: turn_id.clone(),
        };
        logical.active_turn = Some(ActiveTurn {
            model_id: "gpt-test".to_owned(),
            runtime_id: runtime_id.clone(),
            native_session: NativeSessionHandle {
                runtime_id: runtime_id.clone(),
                native_session_id: "native-1".to_owned(),
            },
            cancelled: cancel_tx,
        });
        server
            .state()
            .sessions
            .lock()
            .await
            .insert(session_id.clone(), logical);
        if let Some(mgr) = server.state().permission_manager() {
            mgr.record_session_trust_for_test(
                session_id.clone(),
                root.clone(),
                TrustScope::Session,
            )
            .await;
        }
        let authority = server
            .state()
            .permission_manager()
            .ok_or("missing permission manager")?
            .authority();
        let gate = AcpMcpGate::new(Arc::clone(&rpc), Arc::downgrade(server.state()), authority);
        let turn = McpTurnContext {
            session: McpSessionIdentity {
                session_id: session_id.clone(),
                workspace_root: root.clone(),
            },
            turn_id,
            runtime_id,
            model_id: "gpt-test".to_owned(),
            workspace_trusted: true,
        };
        Ok(GateHarness {
            server,
            rpc,
            out_rx,
            gate,
            session_id,
            root,
            turn,
            _temp: temp,
        })
    }

    fn approval_request(
        root: &CanonicalWorkspaceRoot,
        turn: &McpTurnContext,
    ) -> McpApprovalRequest {
        McpApprovalRequest {
            server_name: "local-srv".to_owned(),
            tool_name: "inspect".to_owned(),
            description: Some("inspect tool".to_owned()),
            redacted_arguments: "{}".to_owned(),
            workspace_root: Some(root.clone()),
            turn: Some(turn.clone()),
        }
    }

    #[tokio::test]
    async fn prepare_approval_rpc_error_logs_warn_closes_card_and_notifies()
    -> Result<(), Box<dyn std::error::Error>> {
        const SENTINEL: &str = "mcp-bridge-sentinel-secret-99";
        let GateHarness {
            server: _server,
            rpc,
            mut out_rx,
            gate,
            session_id,
            root,
            turn,
            _temp,
        } = setup_gate(Some(SENTINEL)).await?;
        let _attempt = rpc.permissions.begin_attempt(&session_id);
        let logs = LogBuf::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_writer(move || writer.clone())
            .finish();

        let _log_guard = crate::lock_log_capture().await;
        let (result, answered) = async {
            let req = approval_request(&root, &turn);
            let prepare = gate.prepare_approval(req);
            let reply = async {
                let frame = out_rx.recv().await.ok_or("missing permission request")?;
                assert_eq!(frame["method"], "session/request_permission");
                let call_id = frame["params"]["toolCall"]["toolCallId"]
                    .as_str()
                    .ok_or("missing toolCallId")?
                    .to_owned();
                assert!(call_id.starts_with("mcp-call-"), "{call_id}");
                rpc.resolve_response(
                    frame["id"].clone(),
                    None,
                    Some(JsonRpcError::new(-32001, format!("client leak {SENTINEL}"))),
                );
                Ok::<_, Box<dyn std::error::Error>>(call_id)
            };
            tokio::join!(prepare, reply)
        }
        .with_subscriber(subscriber)
        .await;
        let call_id = answered?;
        let (outcome, completion) = result?;
        assert_eq!(outcome, McpApprovalOutcome::Deny);
        assert!(completion.is_none());

        let card = out_rx.try_recv()?;
        assert_eq!(card["method"], "session/update");
        assert_eq!(card["params"]["update"]["toolCallId"], call_id);
        assert_eq!(card["params"]["update"]["status"], "failed");

        let notice = out_rx.try_recv()?.to_string();
        assert!(
            notice.contains("Operation blocked because approval failed"),
            "{notice}"
        );
        assert!(notice.contains("approval_rpc_error"), "{notice}");
        assert!(!notice.contains(SENTINEL), "{notice}");
        assert!(out_rx.try_recv().is_err());

        let captured = logs.0.lock().map_err(|_| io::Error::other("poisoned"))?;
        let captured = std::str::from_utf8(&captured)?;
        assert!(captured.contains("approval_rpc_error"), "{captured}");
        assert!(!captured.contains(SENTINEL), "{captured}");
        assert_eq!(rpc.pending_len(), 0);
        assert_eq!(rpc.permissions.total_pending_count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn prepare_approval_cancelled_outcome_is_silent_and_closes_card()
    -> Result<(), Box<dyn std::error::Error>> {
        let GateHarness {
            server: _server,
            rpc,
            mut out_rx,
            gate,
            session_id,
            root,
            turn,
            _temp,
        } = setup_gate(None).await?;
        let _attempt = rpc.permissions.begin_attempt(&session_id);
        let req = approval_request(&root, &turn);
        let prepare = gate.prepare_approval(req);
        let reply = async {
            let frame = out_rx.recv().await.ok_or("missing permission request")?;
            rpc.resolve_response(
                frame["id"].clone(),
                Some(json!({"outcome": {"outcome": "cancelled"}})),
                None,
            );
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        let (result, answered) = tokio::join!(prepare, reply);
        answered?;
        let (outcome, completion) = result?;
        assert_eq!(outcome, McpApprovalOutcome::Deny);
        assert!(completion.is_none());

        let card = out_rx.try_recv()?;
        assert_eq!(card["params"]["update"]["status"], "failed");
        assert!(
            out_rx.try_recv().is_err(),
            "cancelled MCP prompt must not emit a failure notice"
        );
        assert_eq!(rpc.pending_len(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn prepare_approval_completion_closes_card_with_completed_or_failed()
    -> Result<(), Box<dyn std::error::Error>> {
        let GateHarness {
            server: _server,
            rpc,
            mut out_rx,
            gate,
            session_id,
            root,
            turn,
            _temp,
        } = setup_gate(None).await?;
        let _attempt = rpc.permissions.begin_attempt(&session_id);
        for granted in [true, false] {
            let req = approval_request(&root, &turn);
            let prepare = gate.prepare_approval(req);
            let reply = async {
                let frame = out_rx.recv().await.ok_or("missing permission request")?;
                rpc.resolve_response(
                    frame["id"].clone(),
                    Some(json!({"outcome": {"outcome": "selected", "optionId": "allow_once"}})),
                    None,
                );
                Ok::<_, Box<dyn std::error::Error>>(())
            };
            let (result, answered) = tokio::join!(prepare, reply);
            answered?;
            let (outcome, completion) = result?;
            assert_eq!(outcome, McpApprovalOutcome::AllowOnce);
            let complete = completion.ok_or("expected completion callback")?;
            assert!(complete.is_live());
            assert_eq!(complete.finish(granted).await, granted);

            let card = out_rx.try_recv()?;
            assert_eq!(
                card["params"]["update"]["status"],
                if granted { "completed" } else { "failed" }
            );
            if granted {
                assert_eq!(card["params"]["update"]["title"], "Permission granted");
            }
            assert!(out_rx.try_recv().is_err());
        }
        assert_eq!(rpc.pending_len(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn prepare_approval_aborts_when_attempt_ends_while_dialog_is_open()
    -> Result<(), Box<dyn std::error::Error>> {
        let GateHarness {
            server: _server,
            rpc,
            mut out_rx,
            gate,
            session_id,
            root,
            turn,
            _temp,
        } = setup_gate(None).await?;
        let attempt = rpc.permissions.begin_attempt(&session_id);
        let observer = rpc
            .permissions
            .human_wait_observer(&session_id)
            .ok_or("expected human wait observer for active attempt")?;
        assert!(!observer.pause_state().0);
        let req = approval_request(&root, &turn);
        let prepare = gate.prepare_approval(req);
        tokio::pin!(prepare);

        let frame = tokio::select! {
            frame = out_rx.recv() => frame.ok_or("missing permission request")?,
            res = &mut prepare => {
                let outcome = res.map(|(outcome, _)| outcome);
                return Err(format!("unexpected early return: {outcome:?}").into());
            }
        };
        assert_eq!(frame["method"], "session/request_permission");
        let req_id = frame["id"].clone();
        assert!(
            observer.pause_state().0,
            "AcpMcpGate dialog must activate the attempt's human_wait_observer"
        );

        // Simulate turn / runtime exit while the MCP dialog is still open.
        drop(attempt);
        let (outcome, completion) = prepare.await?;
        assert!(!observer.pause_state().0);
        assert_eq!(outcome, McpApprovalOutcome::Deny);
        assert!(completion.is_none());

        let mut saw_cancel = false;
        let mut saw_failed_card = false;
        while let Ok(msg) = out_rx.try_recv() {
            match msg.get("method").and_then(Value::as_str) {
                Some("$/cancel_request") if msg["params"]["requestId"] == req_id => {
                    saw_cancel = true;
                }
                Some("session/update") if msg["params"]["update"]["status"] == "failed" => {
                    saw_failed_card = true;
                }
                other => {
                    return Err(
                        format!("unexpected extra frame on attempt drop: {other:?} {msg}").into(),
                    );
                }
            }
        }
        assert!(saw_cancel, "expected $/cancel_request when attempt dropped");
        assert!(saw_failed_card, "expected failed synthetic card update");
        assert_eq!(rpc.pending_len(), 0);
        assert_eq!(rpc.permissions.total_pending_count(), 0);
        Ok(())
    }

    /// Decision the gate returns for `local/{tool}` given the broker's policy decision.
    async fn broker_decision(
        gate: &AcpMcpGate,
        session_id: &SessionId,
        root: &CanonicalWorkspaceRoot,
        tool: &str,
        runtime_decision: PermissionDecision,
    ) -> Result<PermissionDecision, CoreError> {
        let operation = OperationKind::McpTool {
            server_name: "local".to_owned(),
            tool_name: tool.to_owned(),
            sensitive: false,
            external_resource: false,
        };
        gate.authorize_decision(GateRequest {
            session_id,
            workspace_root: root,
            runtime_id: &RuntimeId::new("codex")?,
            operation: &operation,
            runtime_decision,
            tool_call_id: None,
        })
        .await
    }

    #[tokio::test]
    async fn broker_grants_are_scoped_to_session_and_root_and_reject_stale_commits()
    -> Result<(), Box<dyn std::error::Error>> {
        use PermissionDecision::{Allow, Ask, Deny};

        let harness = setup_gate(None).await?;
        let gate = &harness.gate;
        let identity = &harness.turn.session;
        let (session, root) = (&identity.session_id, &identity.workspace_root);
        let other_session = SessionId::new("another-session")?;
        let other_root = CanonicalWorkspaceRoot::new("/another-workspace")?;
        let tool = "local/inspect";
        let generation = gate.grant_generation();

        assert!(gate.commit_session_grant(identity, tool, generation, Allow));
        assert_eq!(
            broker_decision(gate, session, root, "inspect", Ask).await?,
            Allow
        );
        assert_eq!(
            broker_decision(gate, session, root, "another", Ask).await?,
            Ask
        );
        assert_eq!(
            broker_decision(gate, &other_session, root, "inspect", Ask).await?,
            Ask
        );
        assert_eq!(
            broker_decision(gate, session, &other_root, "inspect", Ask).await?,
            Ask
        );
        // A session grant never overrides a policy Deny.
        assert_eq!(
            broker_decision(gate, session, root, "inspect", Deny).await?,
            Deny
        );

        // Without workspace trust, the grant is ignored rather than applied.
        gate.authority.clear_session_trusts_for_test();
        assert_eq!(
            broker_decision(gate, session, root, "inspect", Ask).await?,
            Ask
        );
        let manager = harness
            .server
            .state()
            .permission_manager()
            .ok_or("missing permission manager")?;
        manager
            .record_session_trust_for_test(session.clone(), root.clone(), TrustScope::Session)
            .await;
        assert_eq!(
            broker_decision(gate, session, root, "inspect", Ask).await?,
            Allow
        );

        assert!(gate.commit_session_grant(identity, tool, generation, Deny));
        assert_eq!(
            broker_decision(gate, session, root, "inspect", Allow).await?,
            Deny
        );
        assert!(!gate.commit_session_grant(identity, tool, generation, Allow));
        gate.revoke_session(session);
        assert_eq!(
            broker_decision(gate, session, root, "inspect", Ask).await?,
            Ask
        );
        assert!(!gate.commit_session_grant(identity, tool, generation, Allow));
        Ok(())
    }

    #[tokio::test]
    async fn native_session_grant_on_the_broker_wrapper_never_skips_upstream_approval()
    -> Result<(), Box<dyn std::error::Error>> {
        use kat0_nexus_core::permissions::{OperationKind, PermissionDecision};

        let GateHarness {
            server,
            rpc,
            mut out_rx,
            gate,
            session_id,
            root,
            turn,
            _temp,
        } = setup_gate(None).await?;
        let manager = server
            .state()
            .permission_manager()
            .ok_or("missing permission manager")?;
        let _attempt = rpc.permissions.begin_attempt(&session_id);
        let operation = OperationKind::McpTool {
            server_name: "kat0-nexus".to_owned(),
            tool_name: kat0_nexus_mcp::PROGRESSIVE_CALL_TOOL.to_owned(),
            sensitive: true,
            external_resource: true,
        };
        let wrapper = || {
            manager.authorize_decision(GateRequest {
                session_id: &session_id,
                workspace_root: &root,
                runtime_id: &turn.runtime_id,
                operation: &operation,
                runtime_decision: PermissionDecision::Allow,
                tool_call_id: None,
            })
        };
        let reply = async {
            let frame = loop {
                let frame = out_rx.recv().await.ok_or("missing native prompt")?;
                if frame["method"] == "session/request_permission" {
                    break frame;
                }
            };
            rpc.resolve_response(
                frame["id"].clone(),
                Some(json!({"outcome": {"outcome": "selected", "optionId": "allow_session"}})),
                None,
            );
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        let (granted, answered) = tokio::join!(wrapper(), reply);
        answered?;
        assert_eq!(granted?, PermissionDecision::Allow);
        // The native session grant is in place: the wrapper no longer asks.
        assert_eq!(wrapper().await?, PermissionDecision::Allow);
        while let Ok(frame) = out_rx.try_recv() {
            assert_ne!(frame["method"], "session/request_permission", "{frame}");
        }

        // The broker still asks before the upstream tool runs.
        let prepare = gate.prepare_approval(approval_request(&root, &turn));
        let reply = async {
            let frame = out_rx.recv().await.ok_or("missing broker prompt")?;
            assert_eq!(frame["method"], "session/request_permission");
            rpc.resolve_response(
                frame["id"].clone(),
                Some(json!({"outcome": {"outcome": "selected", "optionId": "reject_once"}})),
                None,
            );
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        let (result, answered) = tokio::join!(prepare, reply);
        answered?;
        let (outcome, completion) = result?;
        assert_eq!(outcome, McpApprovalOutcome::Deny);
        let complete = completion.ok_or("expected completion callback")?;
        assert!(!complete.finish(false).await);
        assert_eq!(rpc.pending_len(), 0);
        Ok(())
    }
}
