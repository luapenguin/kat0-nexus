// SPDX-License-Identifier: AGPL-3.0-only

//! E0. Exercise the real ACP approval lifecycle and scoped loopback broker.

use super::*;
use kat0_nexus_core::config::{McpPermissions, ToolDiscoveryMode};
use kat0_nexus_core::mcp::{McpToolDescriptor, McpToolGrant};
use kat0_nexus_core::permissions::PermissionDecision;
use kat0_nexus_core::redaction::SharedRedactor;
use kat0_nexus_core::session::{ContentHash, EventId, PayloadBlob, SessionEvent};
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_core::traits::{McpGrantStore, SessionRecallStore};
use kat0_nexus_mcp::{
    BrokerBindTarget, LocalHttpBroker, McpBrokerService, McpBrokerServiceConfig, McpBrokerStores,
    McpToolInvocationResult, McpUpstreamClient, ToolRegistry,
};
use secrecy::ExposeSecret;
use tokio::sync::Notify;
use tokio::time::{Duration, Instant, timeout};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[derive(Default)]
struct Gate {
    entered: Notify,
    resume: Notify,
}

impl Gate {
    async fn pause(&self) {
        self.entered.notify_one();
        self.resume.notified().await;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PauseAt {
    BeforeCommit,
    AfterCommit,
}

// Schedules a second writer or cancellation at the transaction boundary.
struct PausedWriter {
    store: AsyncSqliteStore,
    boundary: Gate,
    pause: Option<PauseAt>,
}

impl McpGrantStore for PausedWriter {
    fn get_mcp_tool_grant(
        &self,
        root: CanonicalWorkspaceRoot,
        name: String,
    ) -> BoxFuture<'_, Result<Option<McpToolGrant>, CoreError>> {
        McpGrantStore::get_mcp_tool_grant(&self.store, root, name)
    }

    fn revocation_sequence(&self) -> BoxFuture<'_, Result<u64, CoreError>> {
        Box::pin(self.store.revocation_sequence())
    }

    fn admit_mcp_permission(
        &self,
        request: kat0_nexus_core::permissions::AdmissionRequest,
        cancelled: kat0_nexus_core::permissions::AdmissionCancellation,
    ) -> BoxFuture<'_, Result<kat0_nexus_core::permissions::AdmissionResult, CoreError>> {
        Box::pin(async move {
            if self.pause == Some(PauseAt::BeforeCommit) {
                self.boundary.pause().await;
            }
            let result = self
                .store
                .admit_permission_observing(request, None, cancelled)
                .await?;
            if self.pause == Some(PauseAt::AfterCommit) {
                self.boundary.pause().await;
            }
            Ok(result)
        })
    }

    fn revoke_all_mcp_tool_grants(
        &self,
        root: CanonicalWorkspaceRoot,
        time: i64,
    ) -> BoxFuture<'_, Result<usize, CoreError>> {
        McpGrantStore::revoke_all_mcp_tool_grants(&self.store, root, time)
    }
}

impl SessionRecallStore for PausedWriter {
    fn search_events(
        &self,
        id: SessionId,
        query: String,
        limit: usize,
        max: Option<EventId>,
    ) -> BoxFuture<'_, Result<Vec<SessionEvent>, CoreError>> {
        SessionRecallStore::search_events(&self.store, id, query, limit, max)
    }

    fn get_payload_blob(
        &self,
        hash: ContentHash,
    ) -> BoxFuture<'_, Result<Option<PayloadBlob>, CoreError>> {
        SessionRecallStore::get_payload_blob(&self.store, hash)
    }

    fn session_references_blob(
        &self,
        id: SessionId,
        hash: ContentHash,
    ) -> BoxFuture<'_, Result<bool, CoreError>> {
        SessionRecallStore::session_references_blob(&self.store, id, hash)
    }
}

#[derive(Default)]
struct Upstream {
    in_flight: Gate,
    calls: AtomicU64,
}

impl McpUpstreamClient for Upstream {
    fn server_name(&self) -> &str {
        "local"
    }

    fn list_tools(&self) -> BoxFuture<'_, Result<Vec<McpToolDescriptor>, CoreError>> {
        Box::pin(async {
            Ok(vec![McpToolDescriptor {
                server_name: "local".into(),
                name: "inspect".into(),
                upstream_name: "inspect".into(),
                description: None,
                input_schema: json!({"type":"object"}),
                sensitive: true,
                external_resource: false,
            }])
        })
    }

    fn call_tool(
        &self,
        _: &str,
        _: Option<serde_json::Map<String, Value>>,
        _: Instant,
    ) -> BoxFuture<'_, Result<McpToolInvocationResult, CoreError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.in_flight.pause().await;
            Ok(McpToolInvocationResult {
                text: "inspection-finished".into(),
                structured: None,
                is_error: false,
            })
        })
    }
}

#[derive(Clone, Copy)]
enum Interleaving {
    DenyBeforeWrite,
    DenyBeforeOnce,
    RevokeBeforeSession,
    CancelAfterCommit,
    CancelSessionAfterCommit,
    CancelInFlight,
}

impl Interleaving {
    const fn choice(self) -> &'static str {
        match self {
            Self::DenyBeforeWrite | Self::CancelAfterCommit => "allow_always",
            Self::RevokeBeforeSession | Self::CancelSessionAfterCommit => "allow_session",
            Self::DenyBeforeOnce | Self::CancelInFlight => "allow_once",
        }
    }

    const fn pause(self) -> Option<PauseAt> {
        match self {
            Self::DenyBeforeWrite | Self::DenyBeforeOnce | Self::RevokeBeforeSession => {
                Some(PauseAt::BeforeCommit)
            }
            Self::CancelAfterCommit | Self::CancelSessionAfterCommit => Some(PauseAt::AfterCommit),
            Self::CancelInFlight => None,
        }
    }
}

async fn start_broker(
    server: &AcpServer,
    gate: AcpMcpGate,
    writer: Arc<PausedWriter>,
    upstream: Arc<Upstream>,
) -> Result<LocalHttpBroker, CoreError> {
    let registry = ToolRegistry::new(vec![upstream]);
    assert!(registry.refresh().await.is_empty());
    let state = server.state();
    let recorder = state
        .permission_manager()
        .ok_or_else(|| CoreError::Runtime("missing permission manager".into()))?
        .authority();
    let service = McpBrokerService::new(
        registry,
        McpBrokerServiceConfig {
            broker_budget: Duration::from_secs(10),
            discovery_mode: ToolDiscoveryMode::Direct,
            permissions: McpPermissions::default(),
            read_only: false,
            limits: Default::default(),
        },
        SharedRedactor::default(),
        McpBrokerStores::shared(writer),
        None,
        Arc::new(gate),
        recorder,
    );
    LocalHttpBroker::start_scoped(BrokerBindTarget::ephemeral_loopback(), true, service).await
}

async fn run_call(case: Interleaving) -> TestResult {
    let db_dir = tempfile::tempdir()?;
    let path = db_dir.path().join("grants.db");
    let store = AsyncSqliteStore::open(&path).await?;
    let GateHarness {
        server,
        rpc,
        mut out_rx,
        gate,
        session_id,
        root,
        ..
    } = setup_gate_with_store(None, store.clone()).await?;
    let _attempt = rpc.permissions.begin_attempt(&session_id);
    let writer = Arc::new(PausedWriter {
        store,
        boundary: Gate::default(),
        pause: case.pause(),
    });
    let other = AsyncSqliteStore::open(&path).await?;
    let upstream = Arc::new(Upstream::default());
    let mut broker = start_broker(&server, gate, writer.clone(), upstream.clone()).await?;
    let token = broker.issue_session_token(session_id.clone(), root.clone())?;
    let call = reqwest::Client::builder()
        .no_proxy()
        .build()?
        .post(broker.endpoint_url())
        .bearer_auth(token.expose_secret())
        .header("accept", "application/json, text/event-stream")
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"inspect"}}));
    let response = async {
        let body = call.send().await?.error_for_status()?.text().await?;
        Ok::<_, Box<dyn std::error::Error>>(body)
    };
    let control = async {
        let request = out_rx.recv().await.ok_or("missing permission request")?;
        assert_eq!(request["method"], "session/request_permission");
        rpc.resolve_response(
            request["id"].clone(),
            Some(json!({"outcome":{"outcome":"selected","optionId":case.choice()}})),
            None,
        );
        match case {
            Interleaving::DenyBeforeWrite | Interleaving::DenyBeforeOnce => {
                writer.boundary.entered.notified().await;
                other
                    .set_mcp_tool_grant(McpToolGrant {
                        workspace_root: root.clone(),
                        tool_name: "local/inspect".into(),
                        decision: PermissionDecision::Deny,
                        updated_at_ms: now_epoch_ms(),
                    })
                    .await?;
                let observed = writer
                    .store
                    .get_mcp_tool_grant(root.clone(), "local/inspect".into())
                    .await?;
                assert_eq!(observed.map(|g| g.decision), Some(PermissionDecision::Deny));
                writer.boundary.resume.notify_one();
            }
            Interleaving::RevokeBeforeSession => {
                writer.boundary.entered.notified().await;
                // Another process revokes the root's trust: only SQLite records it.
                // Dropping MCP grants only advances the sequence and lets it continue.
                other
                    .revoke_workspace_trust(root.clone(), now_epoch_ms())
                    .await?;
                writer.boundary.resume.notify_one();
            }
            Interleaving::CancelAfterCommit | Interleaving::CancelSessionAfterCommit => {
                writer.boundary.entered.notified().await;
                server.cancel_session_for_test(&session_id).await;
                writer.boundary.resume.notify_one();
            }
            Interleaving::CancelInFlight => {
                upstream.in_flight.entered.notified().await;
                server.cancel_session_for_test(&session_id).await;
                let sessions = server.state().sessions.lock().await;
                let active = sessions[&session_id]
                    .active_turn
                    .as_ref()
                    .ok_or("missing turn")?;
                assert!(active.cancelled.is_cancelled());
            }
        }
        upstream.in_flight.resume.notify_one();
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let result = timeout(Duration::from_secs(5), async {
        tokio::try_join!(response, control)
    })
    .await;
    broker.shutdown().await;
    let (body, ()) = result??;
    let grant = other
        .get_mcp_tool_grant(root.clone(), "local/inspect".into())
        .await?
        .map(|g| g.decision);
    let calls = upstream.calls.load(Ordering::Relaxed);
    let session_grant = server
        .state()
        .permission_manager()
        .ok_or("missing permission manager")?
        .authority()
        .broker_session_grant(
            &session_id,
            &root,
            &kat0_nexus_mcp::qualified_tool_key("local", "inspect"),
        );
    let audited = |prefix: &'static str| {
        let other = &other;
        let root = root.clone();
        async move {
            Ok::<_, CoreError>(
                other
                    .list_permission_audit(Some(root), 32)
                    .await?
                    .iter()
                    .any(|entry| entry.action.starts_with(prefix)),
            )
        }
    };
    match case {
        Interleaving::CancelAfterCommit | Interleaving::CancelSessionAfterCommit => {
            assert_eq!(calls, 0);
            assert!(body.contains("approval expired"), "{body}");
            let persisted = matches!(case, Interleaving::CancelAfterCommit)
                .then_some(PermissionDecision::Allow);
            assert_eq!(grant, persisted);
            assert_eq!(session_grant, None);
            assert!(audited("cancelled_after_commit:permission_evaluated:").await?);
        }
        Interleaving::DenyBeforeWrite
        | Interleaving::DenyBeforeOnce
        | Interleaving::RevokeBeforeSession => {
            assert_eq!(calls, 0);
            assert!(body.contains("policy denied"), "{body}");
            let persisted = (!matches!(case, Interleaving::RevokeBeforeSession))
                .then_some(PermissionDecision::Deny);
            assert_eq!(grant, persisted);
            assert_eq!(session_grant, None);
            assert!(audited("stale_rejected:permission_evaluated:").await?);
        }
        Interleaving::CancelInFlight => {
            assert_eq!(calls, 1);
            assert!(body.contains("inspection-finished"), "{body}");
            assert_eq!(grant, None);
        }
    }
    Ok(())
}

// E3 inverts the E0(b) characterization.
#[tokio::test]
async fn persistent_approval_preserves_a_deny_written_before_admission() -> TestResult {
    run_call(Interleaving::DenyBeforeWrite).await
}

// E3 criterion 9: a persisted deny rejects a one-time MCP approval.
#[tokio::test]
async fn one_time_approval_is_rejected_by_a_deny_written_before_admission() -> TestResult {
    run_call(Interleaving::DenyBeforeOnce).await
}

// E3 criterion 9: a root revocation recorded only in SQLite rejects AllowSession.
#[tokio::test]
async fn session_approval_is_rejected_by_a_cross_process_revocation() -> TestResult {
    run_call(Interleaving::RevokeBeforeSession).await
}

// E3 adds the E0(d) cancellation audit.
#[tokio::test]
async fn cancellation_after_commit_keeps_grant_and_blocks_call() -> TestResult {
    run_call(Interleaving::CancelAfterCommit).await
}

// E3 criterion 12: AllowSession cancelled after COMMIT installs no session grant.
#[tokio::test]
async fn session_approval_cancelled_after_commit_installs_no_session_grant() -> TestResult {
    run_call(Interleaving::CancelSessionAfterCommit).await
}

// E0(f). Invert in E4 when the call gets a child of the turn token.
#[tokio::test]
async fn e0_session_cancel_does_not_stop_an_in_flight_mcp_call() -> TestResult {
    run_call(Interleaving::CancelInFlight).await
}

// E0(g). In E4 both late requests must fail before reaching the client.
#[tokio::test(start_paused = true)]
async fn e0_late_elicitation_after_cancel_or_close_still_waits_for_the_client() -> TestResult {
    use kat0_nexus_core::runtime::RuntimeHostMediator;

    for close in [false, true] {
        let GateHarness {
            server,
            session_id,
            turn,
            mut out_rx,
            _temp,
            ..
        } = setup_gate(None).await?;
        let state = server.state();
        state.client_capabilities.write().await.elicitation_url = true;
        let manager = state.permission_manager().ok_or("missing mediator")?;
        if close {
            crate::session_lifecycle::handle_session_close(
                state,
                json!({"sessionId":session_id.as_str()}),
            )
            .await
            .map_err(|e| e.message)?;
            assert!(!state.sessions.lock().await.contains_key(&session_id));
        } else {
            server.cancel_session_for_test(&session_id).await;
            assert!(
                state.sessions.lock().await[&session_id]
                    .lifecycle
                    .is_cancelling()
            );
        }
        let late = manager.request_elicitation(
            session_id.clone(),
            turn.runtime_id,
            json!({
                "mode": "url",
                "elicitationId": "late",
                "message": "Confirm",
                "url": "https://example.com/confirm"
            }),
        );
        tokio::pin!(late);
        let started = Instant::now();
        let frame = tokio::select! {
            frame = out_rx.recv() => frame.ok_or("missing elicitation")?,
            result = &mut late => return Err(format!("early completion: {result:?}").into()),
        };
        assert_eq!(frame["method"], "elicitation/create");
        assert_eq!(frame["params"]["sessionId"], session_id.as_str());
        let result = timeout(Duration::from_secs(121), late).await?;
        assert!(
            matches!(&result, Err(CoreError::PermissionDenied(message)) if message.contains("deadline")),
            "{result:?}"
        );
        assert!(started.elapsed() >= Duration::from_secs(120));
    }
    Ok(())
}

// E2(O-46). Approval completing after the originating turn changed must fail
// with "MCP approval expired with its originating turn." and never invoke upstream.
#[tokio::test]
async fn approval_completing_after_turn_change_fails_as_expired() -> TestResult {
    let GateHarness {
        server,
        rpc,
        mut out_rx,
        gate,
        session_id,
        root,
        _temp: temp,
        ..
    } = setup_gate(None).await?;
    let _attempt = rpc.permissions.begin_attempt(&session_id);
    let path = temp.path().join("grants-turn-change.db");
    let writer = Arc::new(PausedWriter {
        store: AsyncSqliteStore::open(&path).await?,
        boundary: Gate::default(),
        pause: None,
    });
    let upstream = Arc::new(Upstream::default());
    let mut broker = start_broker(&server, gate, writer, upstream.clone()).await?;
    let token = broker.issue_session_token(session_id.clone(), root)?;
    let call = reqwest::Client::builder()
        .no_proxy()
        .build()?
        .post(broker.endpoint_url())
        .bearer_auth(token.expose_secret())
        .header("accept", "application/json, text/event-stream")
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"inspect"}}));
    let response = async {
        let body = call.send().await?.error_for_status()?.text().await?;
        Ok::<_, Box<dyn std::error::Error>>(body)
    };
    let control = async {
        let request = out_rx.recv().await.ok_or("missing permission request")?;
        assert_eq!(request["method"], "session/request_permission");
        {
            let mut sessions = server.state().sessions.lock().await;
            let session = sessions
                .get_mut(&session_id)
                .ok_or("missing logical session")?;
            session.lifecycle = TurnLifecycle::Running {
                turn_id: TurnId::new("turn-2")?,
            };
        }
        rpc.resolve_response(
            request["id"].clone(),
            Some(json!({"outcome":{"outcome":"selected","optionId":"allow_once"}})),
            None,
        );
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let result = timeout(Duration::from_secs(5), async {
        tokio::try_join!(response, control)
    })
    .await;
    broker.shutdown().await;
    let (body, ()) = result??;
    assert_eq!(upstream.calls.load(Ordering::Relaxed), 0);
    assert!(
        body.contains("MCP approval expired with its originating turn."),
        "{body}"
    );
    Ok(())
}
