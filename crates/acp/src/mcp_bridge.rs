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
use kat0_nexus_core::mcp::format_untrusted_mcp_output;
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, PermissionAuditRecord, SessionPermissionMode,
};
use kat0_nexus_core::redaction::{REDACT_BLOCKING_THRESHOLD_BYTES, SharedRedactor};
use kat0_nexus_core::runtime::BoxFuture;
use kat0_nexus_core::session::{ContentHash, Criticality, EventKind};
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_core::traits::{McpSessionIdentity, McpTurnContext, NewSessionEvent};
use kat0_nexus_mcp::{
    MAX_MCP_INLINE_BYTES, MAX_MCP_PREVIEW_BYTES, McpApproval, McpApprovalCompletion,
    McpApprovalOutcome, McpApprovalRequest, McpPermissionPrompter, ToolEventRecorder,
};
use kat0_nexus_store::AsyncSqliteStore;
use serde_json::Value;

use crate::outbound_rpc::OutboundClientRpc;
use crate::payload_spill::spill_output;
use crate::permissions::denial::PolicyDenial;
use crate::server::{ServerState, TurnLifecycle};

/// Bridges MCP broker `Ask` decisions to ACP `session/request_permission`
/// correlated with the currently active logical session.
pub(crate) struct AcpMcpPrompter {
    rpc: Arc<OutboundClientRpc>,
    call_seq: AtomicU64,
    state: Weak<ServerState>,
}

impl AcpMcpPrompter {
    pub(crate) fn new(rpc: Arc<OutboundClientRpc>, state: Weak<ServerState>) -> Self {
        Self {
            rpc,
            call_seq: AtomicU64::new(1),
            state,
        }
    }
}

impl McpPermissionPrompter for AcpMcpPrompter {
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
                        active.runtime_id == turn.runtime_id && !*active.cancelled.borrow()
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
                        move || !*cancelled.borrow(),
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

/// Records authorized MCP tool calls and redacted untrusted results into the
/// shared SQLite `Event Store`, spilling oversized outputs to `payload_blobs`.
pub(crate) struct AcpMcpEventRecorder {
    store: AsyncSqliteStore,
    redactor: SharedRedactor,
    state: Weak<ServerState>,
}

impl AcpMcpEventRecorder {
    pub(crate) fn new(
        store: AsyncSqliteStore,
        redactor: SharedRedactor,
        state: Weak<ServerState>,
    ) -> Self {
        Self {
            store,
            redactor,
            state,
        }
    }

    async fn audit_denied_call(&self, workspace_root: CanonicalWorkspaceRoot, action: &str) {
        if let Err(err) = self
            .store
            .record_permission_audit(PermissionAuditRecord {
                audit_id: None,
                workspace_root,
                action: action.to_owned(),
                scope: "deny".to_owned(),
                recorded_at_ms: now_epoch_ms(),
            })
            .await
        {
            tracing::warn!(
                "failed recording denied MCP call: {}",
                self.redactor.redact(&err.to_string())
            );
        }
    }
}

impl ToolEventRecorder for AcpMcpEventRecorder {
    fn resolve_turn(
        &self,
        identity: Option<&McpSessionIdentity>,
    ) -> BoxFuture<'_, Result<Option<McpTurnContext>, CoreError>> {
        let identity = identity.cloned();
        Box::pin(async move {
            let Some(identity) = identity else {
                tracing::warn!("denied MCP call without an authenticated session identity");
                // The audit schema requires a root. Use the broker-wide scope
                // and a distinct action for calls that carry no project identity.
                self.audit_denied_call(
                    CanonicalWorkspaceRoot::new("/")?,
                    "mcp_call_without_session_identity",
                )
                .await;
                return Err(CoreError::PermissionDenied(
                    "MCP call has no authenticated session".to_owned(),
                ));
            };
            if let Some(state) = self.state.upgrade() {
                let active = {
                    let sessions = state.sessions.lock().await;
                    sessions.get(&identity.session_id).and_then(|session| {
                        if session.cwd == identity.workspace_root
                            && let TurnLifecycle::Running { turn_id } = &session.lifecycle
                            && let Some(active) = &session.active_turn
                        {
                            return Some((
                                turn_id.clone(),
                                active.runtime_id.clone(),
                                active.model_id.clone(),
                            ));
                        }
                        None
                    })
                };
                if let Some((turn_id, runtime_id, model_id)) = active {
                    let workspace_trusted = if let Some(manager) = state.permission_manager() {
                        manager
                            .native_sandbox_policy(&identity.session_id, &identity.workspace_root)
                            .await
                            .workspace_trusted
                    } else {
                        false
                    };
                    return Ok(Some(McpTurnContext {
                        session: identity,
                        turn_id,
                        runtime_id,
                        model_id,
                        workspace_trusted,
                    }));
                }
            }
            tracing::warn!(session_id = %identity.session_id, "denied MCP call without an active turn in the authenticated workspace");
            self.audit_denied_call(identity.workspace_root, "mcp_call_without_active_turn")
                .await;
            Err(CoreError::PermissionDenied(
                "MCP call has no active turn in the authenticated workspace".to_owned(),
            ))
        })
    }

    fn record_tool_exchange<'a>(
        &'a self,
        turn: Option<McpTurnContext>,
        server_name: String,
        tool_name: String,
        redacted_args: String,
        redacted_output: &'a str,
        is_error: bool,
    ) -> BoxFuture<'a, Option<ContentHash>> {
        Box::pin(async move {
            let attr = turn?;
            let event = |kind, criticality, content| NewSessionEvent {
                session_id: attr.session.session_id.clone(),
                turn_id: attr.turn_id.clone(),
                runtime_id: attr.runtime_id.clone(),
                model_id: Some(attr.model_id.clone()),
                kind,
                criticality,
                content,
                created_at_ms: now_epoch_ms(),
            };
            let call = event(
                EventKind::ToolCall,
                Criticality::Compressible,
                self.redactor.redact(&format!(
                    "mcp_call server={server_name} tool={tool_name} args={redacted_args}"
                )),
            );

            let (output, blob) = if !is_error && redacted_output.len() > MAX_MCP_INLINE_BYTES {
                let text = redacted_output.to_owned();
                let (preview, blob) = if text.len() > REDACT_BLOCKING_THRESHOLD_BYTES {
                    match tokio::task::spawn_blocking(move || {
                        spill_output(text, MAX_MCP_PREVIEW_BYTES)
                    })
                    .await
                    {
                        Ok(spilled) => spilled,
                        Err(err) => {
                            tracing::warn!(
                                "failed to spill MCP payload: {}",
                                self.redactor.redact(&err.to_string())
                            );
                            return None;
                        }
                    }
                } else {
                    spill_output(text, MAX_MCP_PREVIEW_BYTES)
                };
                (
                    format_untrusted_mcp_output(&server_name, &tool_name, &preview),
                    Some(blob),
                )
            } else {
                (
                    format_untrusted_mcp_output(&server_name, &tool_name, redacted_output),
                    None,
                )
            };

            let hash = blob.as_ref().map(|blob| blob.blob_hash.clone());
            let result = event(
                EventKind::ToolResult,
                if is_error {
                    Criticality::Critical
                } else {
                    Criticality::Compressible
                },
                output,
            );
            if let Err(err) = self.store.append_tool_exchange(call, result, blob).await {
                tracing::warn!(
                    "failed to record MCP exchange: {}",
                    self.redactor.redact(&err.to_string())
                );
                return None;
            }
            hash
        })
    }
}

#[cfg(test)]
mod tests {
    mod characterization;
    use std::io::{self, Write};
    use std::sync::Mutex;

    use kat0_nexus_core::config::NexusConfig;
    use kat0_nexus_core::jsonrpc::JsonRpcError;
    use kat0_nexus_core::permissions::TrustScope;
    use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
    use kat0_nexus_core::runtime::NativeSessionHandle;
    use kat0_nexus_core::session::{RuntimeId, SessionId, TurnId};
    use kat0_nexus_runtimes::AgentRegistry;
    use serde_json::json;
    use tokio::sync::{mpsc, watch};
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

    struct PrompterHarness {
        server: Arc<AcpServer>,
        rpc: Arc<OutboundClientRpc>,
        out_rx: mpsc::Receiver<Value>,
        prompter: AcpMcpPrompter,
        session_id: SessionId,
        root: CanonicalWorkspaceRoot,
        turn: McpTurnContext,
        _temp: tempfile::TempDir,
    }

    async fn setup_prompter(
        sentinel: Option<&str>,
    ) -> Result<PrompterHarness, Box<dyn std::error::Error>> {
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
            AsyncSqliteStore::open_in_memory().await?,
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

        let session_id = SessionId::new("mcp-prompter-test")?;
        let turn_id = TurnId::new("turn-1")?;
        let runtime_id = RuntimeId::new("codex")?;
        let (cancel_tx, _cancel_rx) = watch::channel(false);
        let mut logical = LogicalSessionState::new(
            root.clone(),
            SessionSelection::initial(&Default::default(), "codex", false),
            false,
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
        let prompter = AcpMcpPrompter::new(Arc::clone(&rpc), Arc::downgrade(server.state()));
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
        Ok(PrompterHarness {
            server,
            rpc,
            out_rx,
            prompter,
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
        let PrompterHarness {
            server: _server,
            rpc,
            mut out_rx,
            prompter,
            session_id,
            root,
            turn,
            _temp,
        } = setup_prompter(Some(SENTINEL)).await?;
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
            let prepare = prompter.prepare_approval(req);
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
        let PrompterHarness {
            server: _server,
            rpc,
            mut out_rx,
            prompter,
            session_id,
            root,
            turn,
            _temp,
        } = setup_prompter(None).await?;
        let _attempt = rpc.permissions.begin_attempt(&session_id);
        let req = approval_request(&root, &turn);
        let prepare = prompter.prepare_approval(req);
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
        let PrompterHarness {
            server: _server,
            rpc,
            mut out_rx,
            prompter,
            session_id,
            root,
            turn,
            _temp,
        } = setup_prompter(None).await?;
        let _attempt = rpc.permissions.begin_attempt(&session_id);
        for granted in [true, false] {
            let req = approval_request(&root, &turn);
            let prepare = prompter.prepare_approval(req);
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
        let PrompterHarness {
            server: _server,
            rpc,
            mut out_rx,
            prompter,
            session_id,
            root,
            turn,
            _temp,
        } = setup_prompter(None).await?;
        let attempt = rpc.permissions.begin_attempt(&session_id);
        let observer = rpc
            .permissions
            .human_wait_observer(&session_id)
            .ok_or("expected human wait observer for active attempt")?;
        assert!(!observer.pause_state().0);
        let req = approval_request(&root, &turn);
        let prepare = prompter.prepare_approval(req);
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
            "AcpMcpPrompter dialog must activate the attempt's human_wait_observer"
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

    #[tokio::test]
    async fn native_session_grant_on_the_broker_wrapper_never_skips_upstream_approval()
    -> Result<(), Box<dyn std::error::Error>> {
        use kat0_nexus_core::permissions::{OperationKind, PermissionDecision};
        use kat0_nexus_core::runtime::RuntimeHostMediator;

        let PrompterHarness {
            server,
            rpc,
            mut out_rx,
            prompter,
            session_id,
            root,
            turn,
            _temp,
        } = setup_prompter(None).await?;
        let manager = server
            .state()
            .permission_manager()
            .ok_or("missing permission manager")?;
        let _attempt = rpc.permissions.begin_attempt(&session_id);
        let wrapper = || {
            manager.authorize_operation(
                session_id.clone(),
                root.clone(),
                turn.runtime_id.clone(),
                OperationKind::McpTool {
                    server_name: "kat0-nexus".to_owned(),
                    tool_name: kat0_nexus_mcp::PROGRESSIVE_CALL_TOOL.to_owned(),
                    sensitive: true,
                    external_resource: true,
                },
                PermissionDecision::Allow,
            )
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
        let prepare = prompter.prepare_approval(approval_request(&root, &turn));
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
