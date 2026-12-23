// SPDX-License-Identifier: AGPL-3.0-only

//! Adapter → sink → ACP permission ordering on the same bounded channel.

use std::time::Duration;

use super::super::*;
use super::{AtomicU64, RuntimeId, permission_card, with_permission_cards};
use crate::server::response_label::PendingLabel;
use crate::server::turn::delivery::TurnDelivery;
use tokio::sync::mpsc;
use tokio::time::timeout;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn channel(
    tx: mpsc::Sender<Value>,
    session: &SessionId,
    root: &CanonicalWorkspaceRoot,
    redactor: &SecretRedactor,
) -> (
    TurnDelivery,
    TurnEventSink,
    Arc<StdMutex<TurnEventForwarder>>,
) {
    let delivery = TurnDelivery::new(
        tx,
        session,
        "message".into(),
        PendingLabel::default(),
        PayloadLimits::default(),
        redactor,
    );
    let (sink, state) = make_turn_sink(TurnSinkContext {
        caps: Default::default(),
        session_id: session,
        roots: WorkspaceRootSet::single(root.clone()),
        credentials: Default::default(),
        limits: Default::default(),
        redactor,
        tracker: &TurnActivityTracker::default(),
        outbox: delivery.outbox(),
    })
    .into_shared();
    (delivery, sink, state)
}

fn start(id: &str) -> TurnEvent {
    TurnEvent::ToolCallStarted {
        call_id: id.into(),
        title: "native".into(),
        kind: ToolCallEventKind::Other,
        status: ToolCallEventStatus::InProgress,
        locations: vec![],
        diff: None,
    }
}

#[tokio::test]
async fn only_dispatched_open_unique_ids_in_the_current_attempt_can_be_borrowed() -> TestResult {
    let session = SessionId::new("one")?;
    let other = SessionId::new("two")?;
    let runtime = RuntimeId::new("codex")?;
    let switched = RuntimeId::new("claude")?;
    let root = CanonicalWorkspaceRoot::new("/workspace")?;
    let seq = AtomicU64::new(1);
    let mut redactor = SecretRedactor::new();
    redactor.register("private-one".into());
    redactor.register("private-two".into());
    let (tx, mut rx) = mpsc::channel(1);
    let (delivery, mut sink, state) = channel(tx, &session, &root, &redactor);
    let card = |id: Option<&str>| permission_card(&session, &runtime, id, &seq);
    let id = "ws-escalate-1";
    with_permission_cards(&session, &runtime, state, async {
        sink(start(id));
        assert_eq!(card(Some(id)), (id.to_owned(), false));
        assert_eq!(card(None), ("ws-escalate-2".to_owned(), true));
        assert!(permission_card(&other, &runtime, Some(id), &seq).1);
        assert!(permission_card(&session, &switched, Some(id), &seq).1);
        sink(start("queued"));
        assert!(card(Some("queued")).1);
        assert_eq!(rx.try_recv()?["params"]["update"]["toolCallId"], id);
        let frame = timeout(Duration::from_secs(2), delivery.drive(rx.recv()))
            .await?
            .ok_or("closed")?;
        assert_eq!(frame["params"]["update"]["toolCallId"], "queued");
        assert!(!card(Some("queued")).1);
        sink(start("queued"));
        assert!(card(Some("queued")).1);
        for (name, status) in [
            (id, ToolCallEventStatus::Completed),
            ("early", ToolCallEventStatus::InProgress),
        ] {
            sink(TurnEvent::ToolCallUpdated {
                call_id: name.into(),
                title: None,
                kind: None,
                status: Some(status),
                locations: vec![],
                output: None,
                diff: None,
            });
            rx.try_recv()?;
            sink(start(name));
            assert!(card(Some(name)).1);
        }
        for name in [
            "",
            " ",
            "bad\nid",
            &"x".repeat(1025),
            "private-one",
            "private-two",
        ] {
            sink(start(name));
            assert!(card(Some(name)).1);
            assert!(card(Some(&redactor.redact(name))).1);
            let _ = rx.try_recv();
        }
        Ok::<_, Box<dyn std::error::Error>>(())
    })
    .await?;
    assert!(card(Some(id)).1);
    let (tx, _rx) = mpsc::channel(1);
    let (_, mut sink, state) = channel(tx, &other, &root, &redactor);
    with_permission_cards(&other, &runtime, state, async {
        assert!(permission_card(&other, &runtime, Some(id), &seq).1);
        sink(start(id));
        assert!(!permission_card(&other, &runtime, Some(id), &seq).1);
        assert!(card(Some(id)).1);
    })
    .await;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn native_callbacks_reuse_one_ordered_card_per_operation() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir()?;
    let script = dir.path().join("peer");
    std::fs::write(
        &script,
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/approval-cards.sh"
        )),
    )?;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))?;
    // A warning forces a dedicated card even when the runtime announced one.
    for (agent, model, expected, cards) in [
        ("codex", "gpt-5.4", &["patch", "patch", "legacy"][..], 2),
        (
            "antigravity",
            "gemini-3-pro",
            &["move", "move", "mcp", "dedicated"][..],
            4,
        ),
        ("claude", "sonnet", &["bash"][..], 1),
    ] {
        timeout(
            Duration::from_secs(10),
            run_peer(&script, agent, model, expected, cards),
        )
        .await??;
    }
    Ok(())
}

#[cfg(unix)]
async fn run_peer(
    script: &std::path::Path,
    agent: &str,
    model: &str,
    expected: &[&str],
    card_count: usize,
) -> TestResult {
    use crate::{AcpServer, outbound_rpc::OutboundClientRpc};
    use kat0_nexus_core::{
        config::NexusConfig,
        permissions::{NativeSandboxPolicy, TrustScope},
        redaction::WireTracer,
        runtime::PromptInput,
        session::TurnId,
    };
    use kat0_nexus_runtimes::AgentRegistry;
    use kat0_nexus_store::AsyncSqliteStore;

    let dir = tempfile::tempdir()?;
    let root = CanonicalWorkspaceRoot::new(dir.path().canonicalize()?.to_string_lossy())?;
    let sid = SessionId::new("cards")?;
    let runtime = RuntimeId::new(agent)?;
    let mut cfg = NexusConfig::default();
    cfg.mcp.enabled = false;
    cfg.permissions.filesystem.write = false;
    cfg.agents.retain(|name, _| name == agent);
    cfg.agents.get_mut(agent).ok_or("agent missing")?.command =
        script.to_string_lossy().into_owned();
    let redactor = SecretRedactor::new();
    let tracer = WireTracer::new(false, 4096, redactor.clone())?;
    let registry = AgentRegistry::from_config(&cfg, tracer.clone(), None)?;
    let adapter = registry.adapter(&runtime).ok_or("missing adapter")?;
    let sandbox = NativeSandboxPolicy::from_config(&cfg.permissions, true);
    let store = AsyncSqliteStore::open_in_memory().await?;
    let server = AcpServer::new(cfg, store.clone(), registry, redactor.clone(), tracer);
    let (tx, mut rx) = mpsc::channel(32);
    let rpc = Arc::new(OutboundClientRpc::new(tx.clone()));
    let services = server.start_connection_services(&tx, rpc.clone()).await;
    let manager = services.permission_manager.clone();
    manager
        .record_session_trust_for_test(sid.clone(), root.clone(), TrustScope::Session)
        .await;
    let (delivery, sink, state) = channel(tx, &sid, &root, &redactor);
    let native_session = adapter
        .start_session(&sid, &root, model, None, &[], &sandbox)
        .await?;
    let input = PromptInput {
        service_tier_for_turn: None,
        context_window: None,
        session_id: sid.clone(),
        workspace_root: root.clone(),
        turn_id: TurnId::new("turn")?,
        native_session,
        model_id: model.into(),
        reasoning_effort: None,
        mode_id: None,
        handoff_context: None,
        prompt: "run".into(),
        images: Arc::from([]),
        embedded_resources: Arc::from([]),
        host_mediator: Some(manager),
        traceparent: None,
    };
    let run = async {
        delivery
            .drive(with_permission_cards(
                &sid,
                &runtime,
                state.clone(),
                adapter.run_turn(input, sink),
            ))
            .await?;
        state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .finish(ToolCallEventStatus::Completed);
        assert_eq!(delivery.finish().await, Ok(()));
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    tokio::pin!(run);
    let mut finished = false;
    let mut cards = BTreeMap::new();
    let mut prompts = Vec::new();
    loop {
        let frame = tokio::select! {
            biased;
            frame = rx.recv() => frame.ok_or("closed")?,
            result = &mut run, if !finished => { result?; finished = true; continue; },
            _ = std::future::ready(()), if finished => break,
        };
        assert!(!frame.to_string().contains("private-canary"));
        if frame["method"] == "session/request_permission" {
            let call = &frame["params"]["toolCall"];
            let id = call["toolCallId"].as_str().ok_or("missing ID")?;
            let dedicated = !cards.contains_key(id);
            if dedicated {
                assert!(id.starts_with("ws-escalate-"), "{agent} {frame}");
                assert!(
                    call["title"]
                        .as_str()
                        .is_some_and(|title| title.starts_with("[WARNING:")),
                    "{frame}"
                );
                cards.insert(id.to_owned(), false);
            } else {
                assert_eq!(cards.get(id), Some(&false), "{agent} {frame}");
                assert!(
                    ["title", "status", "kind"]
                        .iter()
                        .all(|key| call.get(key).is_none())
                );
                // A bare native title (`Bash`, `Lookup`) must not hide the
                // operation; file cards keep their own diff and locations.
                let shown = call["content"][0]["content"]["text"].as_str();
                let expected = match id {
                    "bash" => Some(["Execute command: ", "echo ok"]),
                    "mcp" => Some(["MCP tool 'query' ", "(srv)"]),
                    _ => None,
                };
                match expected {
                    Some(parts) => assert!(
                        shown.is_some_and(|text| parts.iter().all(|part| text.contains(part))),
                        "{agent} {frame}"
                    ),
                    None => assert!(call.get("content").is_none(), "{agent} {frame}"),
                }
            }
            assert!(call["rawInput"].is_object());
            let choice = if id == "mcp" {
                "allow_session"
            } else if prompts.last().is_some_and(|last| last == id) {
                "reject_once"
            } else {
                "allow_once"
            };
            prompts.push(if dedicated { "dedicated" } else { id }.to_owned());
            rpc.resolve_response(
                frame["id"].clone(),
                Some(serde_json::json!({"outcome":{"outcome":"selected","optionId":choice}})),
                None,
            );
        } else {
            let update = &frame["params"]["update"];
            let Some(id) = update["toolCallId"].as_str() else {
                continue;
            };
            if update["sessionUpdate"] == "tool_call" {
                assert_eq!(cards.insert(id.to_owned(), false), None);
            } else if matches!(update["status"].as_str(), Some("completed" | "failed")) {
                assert_eq!(cards.insert(id.to_owned(), true), Some(false));
            }
        }
    }
    assert_eq!(prompts, expected, "{agent}");
    assert!(cards.values().all(|closed| *closed));
    assert_eq!(cards.len(), card_count, "{agent}");
    for row in store.list_permission_audit(Some(root), 50).await? {
        assert!(!row.action.contains("private-canary"));
    }
    adapter.shutdown().await?;
    Ok(())
}
