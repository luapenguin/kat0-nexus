// SPDX-License-Identifier: AGPL-3.0-only

//! Runtime probe, bounded frame reader, and idle-timeout recycle tests.

use std::collections::BTreeMap;

use kat0_nexus_core::config::{AgentConfig, NexusConfig, PayloadLimits, RuntimeType};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
use kat0_nexus_runtimes::{
    AgentRegistry, DiscoveryFailureKind, jsonrpc::read_bounded_line, probe_configured_runtimes,
};
use tokio::io::BufReader;

#[tokio::test]
async fn missing_binary_reports_unavailable_cleanly() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = NexusConfig {
        agents: BTreeMap::from([(
            "missing".to_owned(),
            AgentConfig {
                enabled: true,
                runtime_type: RuntimeType::Acp,
                command: "kat0-nexus-nonexistent-binary-test".to_owned(),
                args: vec!["acp".to_owned()],
                discover_models: true,
            },
        )]),
        ..NexusConfig::default()
    };
    let reports = probe_configured_runtimes(&cfg).await;
    assert_eq!(reports.len(), 1);
    assert!(!reports[0].available);
    assert!(reports[0].detail.is_some());
    assert_eq!(reports[0].failure, Some(DiscoveryFailureKind::NotInstalled));

    let tracer = WireTracer::new(false, 512, SecretRedactor::default())?;
    let catalog = AgentRegistry::from_config(&cfg, tracer, None)?
        .discover_all(false)
        .await;
    assert_eq!(catalog.failures.len(), 1);
    assert_eq!(catalog.failures[0].kind, DiscoveryFailureKind::NotInstalled);
    Ok(())
}

#[tokio::test]
async fn disabled_runtime_skips_execution() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = NexusConfig {
        agents: BTreeMap::from([(
            "opencode".to_owned(),
            AgentConfig {
                enabled: false,
                runtime_type: RuntimeType::Acp,
                command: "opencode".to_owned(),
                args: vec!["acp".to_owned()],
                discover_models: true,
            },
        )]),
        ..NexusConfig::default()
    };
    let reports = probe_configured_runtimes(&cfg).await;
    assert_eq!(reports.len(), 1);
    assert!(!reports[0].enabled);
    assert!(!reports[0].available);
    Ok(())
}

#[tokio::test]
async fn read_bounded_line_enforces_frame_limit_and_handles_eof()
-> Result<(), Box<dyn std::error::Error>> {
    let limits = PayloadLimits {
        max_message_bytes: 16,
        max_tool_output_bytes: 128,
        max_trace_line_bytes: 64,
        ..PayloadLimits::default()
    };
    let input = b"short-line\r\nthis-line-exceeds-sixteen-bytes\nok\n";
    let mut reader = BufReader::new(&input[..]);

    assert_eq!(
        read_bounded_line(&mut reader, limits).await?,
        Some("short-line".to_owned())
    );
    assert!(matches!(
        read_bounded_line(&mut reader, limits).await,
        Err(CoreError::BudgetExceeded { .. })
    ));
    assert_eq!(
        read_bounded_line(&mut reader, limits).await?,
        Some("ok".to_owned())
    );
    assert_eq!(read_bounded_line(&mut reader, limits).await?, None);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn idle_timeout_resets_on_activity_and_recycles_hung_child_process()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::{Arc, Mutex as StdMutex};

    use kat0_nexus_core::config::PermissionsConfig;
    use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, NativeSandboxPolicy};
    use kat0_nexus_core::runtime::{PromptInput, TurnEvent};
    use kat0_nexus_core::session::{SessionId, TurnId, TurnState};
    use tempfile::TempDir;

    use super::support::{build_adapter, write_executable_script};

    let dir = TempDir::new()?;
    let spawns_log = dir.path().join("spawns.log");
    let agy_script = dir.path().join("mock-agy-idle.sh");
    // Emits rich updates every 350ms (total 1.4s > 1s idle timeout) for "active",
    // hangs silently for "hang", and responds immediately for "after-recycle".
    write_executable_script(
        &agy_script,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "1.5.27"; exit 0; fi
echo "spawned $$" >> "{0}"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"protocolVersion":1,"agentCapabilities":{{"loadSession":true}}}}}}\n' "$id"
      ;;
    *'"method":"session/new"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"sessionId":"agy-idle-1"}}}}\n' "$id"
      ;;
    *'"method":"session/set_config_option"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"configOptions":[]}}}}\n' "$id"
      ;;
    *'"method":"session/prompt"'*)
      case "$line" in
        *'"hang"'*)
          sleep 5
          ;;
        *'"active"'*)
          sleep 0.35
          printf '{{"jsonrpc":"2.0","method":"session/update","params":{{"sessionId":"agy-idle-1","update":{{"sessionUpdate":"agent_thought_chunk","content":{{"type":"text","text":"thinking..."}}}}}}}}\n'
          sleep 0.35
          printf '{{"jsonrpc":"2.0","method":"session/update","params":{{"sessionId":"agy-idle-1","update":{{"sessionUpdate":"tool_call","toolCallId":"t1","title":"Read lib.rs","kind":"read","status":"in_progress"}}}}}}\n'
          sleep 0.35
          printf '{{"jsonrpc":"2.0","method":"session/update","params":{{"sessionId":"agy-idle-1","update":{{"sessionUpdate":"tool_call_update","toolCallId":"t1","status":"completed"}}}}}}\n'
          sleep 0.35
          printf '{{"jsonrpc":"2.0","method":"session/update","params":{{"sessionId":"agy-idle-1","update":{{"sessionUpdate":"plan","entries":[{{"content":"Step A","priority":"high","status":"completed"}}]}} }}}}\n'
          printf '{{"jsonrpc":"2.0","method":"session/update","params":{{"sessionId":"agy-idle-1","update":{{"sessionUpdate":"agent_message_chunk","content":{{"type":"text","text":"active-ok"}}}}}}}}\n'
          printf '{{"jsonrpc":"2.0","id":%s,"result":{{"stopReason":"end_turn"}}}}\n' "$id"
          ;;
        *)
          printf '{{"jsonrpc":"2.0","method":"session/update","params":{{"sessionId":"agy-idle-1","update":{{"sessionUpdate":"agent_message_chunk","content":{{"type":"text","text":"recycled-ok"}}}}}}}}\n'
          printf '{{"jsonrpc":"2.0","id":%s,"result":{{"stopReason":"end_turn"}}}}\n' "$id"
          ;;
      esac
      ;;
  esac
done
"#,
            spawns_log.display()
        ),
    )?;

    let cwd = CanonicalWorkspaceRoot::new(
        dir.path()
            .canonicalize()?
            .to_str()
            .ok_or("non-utf8 tempdir")?,
    )?;
    let sandbox = NativeSandboxPolicy::from_config(&PermissionsConfig::default(), true);
    let agy = build_adapter(
        "antigravity",
        RuntimeType::Acp,
        &agy_script,
        vec!["acp".to_owned()],
        Some(1),
    )?;

    let sess = agy
        .start_session(
            &SessionId::new("s-idle")?,
            &cwd,
            "gemini-3-pro",
            None,
            &[],
            &sandbox,
        )
        .await?;

    let seen = Arc::new(StdMutex::new(Vec::<TurnEvent>::new()));
    let seen_clone = Arc::clone(&seen);
    let out1 = agy
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s-idle")?,
                workspace_root: cwd.clone(),
                turn_id: TurnId::new("t1")?,
                native_session: sess.clone(),
                model_id: "gemini-3-pro".to_owned(),
                reasoning_effort: None,
                mode_id: None,
                handoff_context: None,
                prompt: "active".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: None,
                traceparent: None,
            },
            Box::new(move |ev| {
                if let Ok(mut g) = seen_clone.lock() {
                    g.push(ev);
                }
            }),
        )
        .await?;
    assert_eq!(out1.state, TurnState::Completed);
    assert_eq!(out1.final_text, "active-ok");
    {
        let recorded = seen.lock().map(|g| g.clone()).unwrap_or_default();
        assert!(
            recorded
                .iter()
                .any(|e| matches!(e, TurnEvent::ThoughtDelta(_)))
        );
        assert!(
            recorded
                .iter()
                .any(|e| matches!(e, TurnEvent::ToolCallStarted { .. }))
        );
        assert!(
            recorded
                .iter()
                .any(|e| matches!(e, TurnEvent::ToolCallUpdated { .. }))
        );
        assert!(
            recorded
                .iter()
                .any(|e| matches!(e, TurnEvent::PlanUpdated(_)))
        );
    }

    let err = agy
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s-idle")?,
                workspace_root: cwd.clone(),
                turn_id: TurnId::new("t2")?,
                native_session: sess,
                model_id: "gemini-3-pro".to_owned(),
                reasoning_effort: None,
                mode_id: None,
                handoff_context: None,
                prompt: "hang".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: None,
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await;
    let err_msg = match err {
        Err(e) => e.to_string(),
        Ok(_) => return Err("expected idle timeout error on hung turn".into()),
    };
    assert!(
        err_msg.contains("idle timeout"),
        "unexpected error: {err_msg}"
    );

    let sess2 = agy
        .start_session(
            &SessionId::new("s-idle")?,
            &cwd,
            "gemini-3-pro",
            None,
            &[],
            &sandbox,
        )
        .await?;
    let out3 = agy
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s-idle")?,
                workspace_root: cwd,
                turn_id: TurnId::new("t3")?,
                native_session: sess2,
                model_id: "gemini-3-pro".to_owned(),
                reasoning_effort: None,
                mode_id: None,
                handoff_context: None,
                prompt: "after-recycle".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: None,
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(out3.state, TurnState::Completed);
    assert_eq!(out3.final_text, "recycled-ok");
    agy.shutdown().await?;

    let spawn_count = std::fs::read_to_string(&spawns_log)?.lines().count();
    assert_eq!(
        spawn_count, 2,
        "expected hung child to be recycled into a fresh second process"
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn three_runtimes_pause_turn_clocks_during_native_approval_and_timeout_when_silent()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex as StdMutex};
    use std::time::Duration;

    use kat0_nexus_core::config::PermissionsConfig;
    use kat0_nexus_core::permissions::{
        CanonicalWorkspaceRoot, NativeSandboxPolicy, PermissionDecision,
    };
    use kat0_nexus_core::runtime::{
        BoxFuture, HumanWaitObserver, MediatedCommandOutput, PromptInput, RuntimeHostMediator,
    };
    use kat0_nexus_core::session::{RuntimeId, SessionId, TurnId, TurnState};
    use kat0_nexus_core::timeouts::{HumanWaitTracker, MAX_INTERACTIVE_APPROVAL_WAIT};
    use tempfile::TempDir;

    use super::support::{build_adapter, write_executable_script};

    struct SlowApprovalObserver {
        origin: tokio::time::Instant,
        tracker: StdMutex<HumanWaitTracker>,
        version: tokio::sync::watch::Sender<u64>,
    }

    impl SlowApprovalObserver {
        fn new() -> Arc<Self> {
            let (version, _) = tokio::sync::watch::channel(0_u64);
            Arc::new(Self {
                origin: tokio::time::Instant::now(),
                tracker: StdMutex::new(HumanWaitTracker::new(MAX_INTERACTIVE_APPROVAL_WAIT)),
                version,
            })
        }
        fn enter(&self) {
            let now = self.origin.elapsed();
            if let Ok(mut guard) = self.tracker.lock() {
                guard.enter(now);
            }
            self.version.send_modify(|v| *v = v.saturating_add(1));
        }
        fn leave(&self) {
            let now = self.origin.elapsed();
            if let Ok(mut guard) = self.tracker.lock() {
                guard.leave(now);
            }
            self.version.send_modify(|v| *v = v.saturating_add(1));
        }
    }

    impl HumanWaitObserver for SlowApprovalObserver {
        fn pause_state(&self) -> (bool, Duration, u64) {
            let now = self.origin.elapsed();
            let version = *self.version.borrow();
            let (active, total) = self
                .tracker
                .lock()
                .map(|t| (t.is_active(), t.paused_total(now)))
                .unwrap_or((false, Duration::ZERO));
            (active, total, version)
        }
        fn wait_for_change(&self, since_version: u64) -> BoxFuture<'_, ()> {
            let mut rx = self.version.subscribe();
            Box::pin(async move {
                let _ = rx.wait_for(|v| *v != since_version).await;
            })
        }
    }

    struct PausingMediator {
        observer: Arc<SlowApprovalObserver>,
        delay: Duration,
        calls: AtomicUsize,
    }

    impl PausingMediator {
        fn test_decision(
            &self,
            _request: kat0_nexus_core::permissions::GateRequest<'_>,
        ) -> BoxFuture<'_, Result<PermissionDecision, CoreError>> {
            let observer = Arc::clone(&self.observer);
            let delay = self.delay;
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                observer.enter();
                tokio::time::sleep(delay).await;
                observer.leave();
                Ok(PermissionDecision::Allow)
            })
        }
    }
    crate::test_permission_gate::test_permission_gate!(PausingMediator);

    impl RuntimeHostMediator for PausingMediator {
        fn permission_gate(&self) -> Option<&dyn kat0_nexus_core::permissions::PermissionGate> {
            Some(self)
        }
        fn read_file(
            &self,
            _session_id: SessionId,
            _workspace_root: CanonicalWorkspaceRoot,
            _runtime_id: RuntimeId,
            _path: String,
        ) -> BoxFuture<'_, Result<String, CoreError>> {
            Box::pin(async { Err(CoreError::PermissionDenied("not used".to_owned())) })
        }

        fn write_file(
            &self,
            _session_id: SessionId,
            _workspace_root: CanonicalWorkspaceRoot,
            _runtime_id: RuntimeId,
            _path: String,
            _content: String,
        ) -> BoxFuture<'_, Result<(), CoreError>> {
            Box::pin(async { Err(CoreError::PermissionDenied("not used".to_owned())) })
        }

        fn run_command(
            &self,
            _session_id: SessionId,
            _workspace_root: CanonicalWorkspaceRoot,
            _runtime_id: RuntimeId,
            _command: String,
            _args: Vec<String>,
            _max_output_bytes: Option<usize>,
        ) -> BoxFuture<'_, Result<MediatedCommandOutput, CoreError>> {
            Box::pin(async { Err(CoreError::PermissionDenied("not used".to_owned())) })
        }

        fn human_wait_observer(
            &self,
            _session_id: &SessionId,
        ) -> Option<Arc<dyn HumanWaitObserver>> {
            Some(Arc::clone(&self.observer) as Arc<dyn HumanWaitObserver>)
        }
    }

    let dir = TempDir::new()?;
    let cwd = CanonicalWorkspaceRoot::new(
        dir.path()
            .canonicalize()?
            .to_str()
            .ok_or("non-utf8 tempdir")?,
    )?;
    let sandbox = NativeSandboxPolicy::from_config(&PermissionsConfig::default(), true);
    let pause_delay = Duration::from_millis(1_500);

    // 1. Codex: approval during streaming lasts 1.5s > 1s idle timeout and succeeds once.
    let codex_script = dir.path().join("mock-codex-pause.sh");
    write_executable_script(
        &codex_script,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "codex-cli 0.121.0"; exit 0; fi
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"userAgent":"mock"}}\n' "$id"
      ;;
    *'"method":"thread/start"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"thread":{"id":"th-pause"}}}\n' "$id"
      ;;
    *'"method":"turn/start"'*)
      case "$line" in
        *'"during-start"'*)
          printf '{"jsonrpc":"2.0","id":"codex-start-ask","method":"item/commandExecution/requestApproval","params":{"command":"echo start","cwd":"%s"}}\n' "$PWD"
          IFS= read -r reply || exit 1
          case "$reply" in
            *'"decision":"accept"'*)
              printf '{"jsonrpc":"2.0","id":%s,"result":{"turn":{"id":"turn-start-pause"}}}\n' "$id"
              printf '{"jsonrpc":"2.0","method":"item/agentMessage/delta","params":{"delta":"codex-start-paused-ok"}}\n'
              printf '{"jsonrpc":"2.0","method":"turn/completed","params":{"turn":{"id":"turn-start-pause","status":"completed"}}}\n'
              ;;
            *) exit 2 ;;
          esac
          ;;
        *)
          printf '{"jsonrpc":"2.0","id":%s,"result":{"turn":{"id":"turn-pause"}}}\n' "$id"
          printf '{"jsonrpc":"2.0","id":"codex-ask-1","method":"item/commandExecution/requestApproval","params":{"command":"echo ok","cwd":"%s"}}\n' "$PWD"
          IFS= read -r reply || exit 1
          case "$reply" in
            *'"decision":"accept"'*)
              printf '{"jsonrpc":"2.0","method":"item/agentMessage/delta","params":{"delta":"codex-paused-ok"}}\n'
              printf '{"jsonrpc":"2.0","method":"turn/completed","params":{"turn":{"id":"turn-pause","status":"completed"}}}\n'
              ;;
            *) exit 2 ;;
          esac
          ;;
      esac
      ;;
  esac
done
"#,
    )?;
    let codex = build_adapter(
        "codex",
        RuntimeType::CodexAppServer,
        &codex_script,
        vec!["app-server".to_owned()],
        Some(1),
    )?;
    let codex_mediator = Arc::new(PausingMediator {
        observer: SlowApprovalObserver::new(),
        delay: pause_delay,
        calls: AtomicUsize::new(0),
    });
    let codex_sess = codex
        .start_session(
            &SessionId::new("s-codex-pause")?,
            &cwd,
            "gpt-5.4",
            None,
            &[],
            &sandbox,
        )
        .await?;
    let codex_out = codex
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s-codex-pause")?,
                workspace_root: cwd.clone(),
                turn_id: TurnId::new("t-codex-1")?,
                native_session: codex_sess.clone(),
                model_id: "gpt-5.4".to_owned(),
                reasoning_effort: None,
                mode_id: None,
                handoff_context: None,
                prompt: "run".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: Some(codex_mediator.clone()),
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(codex_out.state, TurnState::Completed);
    assert_eq!(codex_out.final_text, "codex-paused-ok");
    assert!(codex_mediator.calls.load(Ordering::SeqCst) >= 1);

    let codex_start_out = codex
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s-codex-pause")?,
                workspace_root: cwd.clone(),
                turn_id: TurnId::new("t-codex-2")?,
                native_session: codex_sess,
                model_id: "gpt-5.4".to_owned(),
                reasoning_effort: None,
                mode_id: None,
                handoff_context: None,
                prompt: "during-start".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: Some(codex_mediator.clone()),
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(codex_start_out.state, TurnState::Completed);
    assert_eq!(codex_start_out.final_text, "codex-start-paused-ok");
    codex.shutdown().await?;

    // 2. Antigravity: native session/request_permission lasts 1.5s > 1s idle timeout and succeeds once.
    let agy_script = dir.path().join("mock-agy-pause.sh");
    write_executable_script(
        &agy_script,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "1.5.27"; exit 0; fi
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":true}}}\n' "$id"
      ;;
    *'"method":"session/new"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"sessionId":"agy-pause-1"}}\n' "$id"
      ;;
    *'"method":"session/set_config_option"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"configOptions":[]}}\n' "$id"
      ;;
    *'"method":"session/prompt"'*)
      printf '{"jsonrpc":"2.0","id":"agy-ask-1","method":"session/request_permission","params":{"sessionId":"agy-pause-1","toolCall":{"toolCallId":"tc-1","title":"Run echo","kind":"execute"},"options":[{"optionId":"allow_once","name":"Allow","kind":"allow_once"},{"optionId":"reject_once","name":"Deny","kind":"reject_once"}]}}\n'
      IFS= read -r reply || exit 1
      case "$reply" in
        *'"optionId":"allow_once"'*)
          printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"agy-pause-1","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"agy-paused-ok"}}}}\n'
          printf '{"jsonrpc":"2.0","id":%s,"result":{"stopReason":"end_turn"}}\n' "$id"
          ;;
        *) exit 2 ;;
      esac
      ;;
  esac
done
"#,
    )?;
    let agy = build_adapter(
        "antigravity",
        RuntimeType::Acp,
        &agy_script,
        vec!["acp".to_owned()],
        Some(1),
    )?;
    let agy_mediator = Arc::new(PausingMediator {
        observer: SlowApprovalObserver::new(),
        delay: pause_delay,
        calls: AtomicUsize::new(0),
    });
    let agy_sess = agy
        .start_session(
            &SessionId::new("s-agy-pause")?,
            &cwd,
            "gemini-3-pro",
            None,
            &[],
            &sandbox,
        )
        .await?;
    let agy_out = agy
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s-agy-pause")?,
                workspace_root: cwd.clone(),
                turn_id: TurnId::new("t-agy-1")?,
                native_session: agy_sess,
                model_id: "gemini-3-pro".to_owned(),
                reasoning_effort: None,
                mode_id: None,
                handoff_context: None,
                prompt: "run".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: Some(agy_mediator.clone()),
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(agy_out.state, TurnState::Completed);
    assert_eq!(agy_out.final_text, "agy-paused-ok");
    assert_eq!(agy_mediator.calls.load(Ordering::SeqCst), 1);
    agy.shutdown().await?;

    // 3. Claude: control_request can_use_tool lasts 1.5s > 1s idle timeout and succeeds once;
    //    silent child without dialog still times out at idle.
    let claude_script = dir.path().join("mock-claude-pause.sh");
    write_executable_script(
        &claude_script,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "2.1.353 (Claude Code)"; exit 0; fi
sid="cl-pause-1"
while [ $# -gt 0 ]; do
  if [ "$1" = "--session-id" ] && [ $# -ge 2 ]; then sid="$2"; shift 2; continue; fi
  shift
done
while IFS= read -r line; do
  case "$line" in
    *'"type":"control_request"'*'"subtype":"initialize"'*)
      req_id=$(printf '%s' "$line" | sed -n 's/.*"request_id":"\([^"]*\)".*/\1/p')
      printf '{"type":"control_response","response":{"subtype":"success","request_id":"%s","response":{"sandbox_enabled":true,"models":[{"value":"sonnet","displayName":"Sonnet"}]}}}\n' "$req_id"
      ;;
    *'"type":"control_request"'*)
      req_id=$(printf '%s' "$line" | sed -n 's/.*"request_id":"\([^"]*\)".*/\1/p')
      printf '{"type":"control_response","response":{"subtype":"success","request_id":"%s","response":{}}}\n' "$req_id"
      ;;
    *'"type":"user"'*'"hang"'*)
      sleep 5
      ;;
    *'"type":"user"'*)
      printf '{"type":"control_request","request_id":"cl-ask-1","request":{"subtype":"can_use_tool","tool_name":"Bash","input":{"command":"echo ok"},"tool_use_id":"tu-1"}}\n'
      IFS= read -r reply || exit 1
      case "$reply" in
        *'"behavior":"allow"'*)
          printf '{"type":"assistant","message":{"id":"a1","model":"sonnet","content":[{"type":"text","text":"claude-paused-ok"}]}}\n'
          printf '{"type":"result","subtype":"success","is_error":false,"session_id":"%s","result":"claude-paused-ok"}\n' "$sid"
          ;;
        *) exit 2 ;;
      esac
      ;;
  esac
done
"#,
    )?;
    let claude = build_adapter(
        "claude",
        RuntimeType::ClaudeCode,
        &claude_script,
        vec![],
        Some(1),
    )?;
    let claude_mediator = Arc::new(PausingMediator {
        observer: SlowApprovalObserver::new(),
        delay: pause_delay,
        calls: AtomicUsize::new(0),
    });
    let claude_sess = claude
        .start_session(
            &SessionId::new("s-claude-pause")?,
            &cwd,
            "sonnet",
            None,
            &[],
            &sandbox,
        )
        .await?;
    let claude_out = claude
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s-claude-pause")?,
                workspace_root: cwd.clone(),
                turn_id: TurnId::new("t-claude-1")?,
                native_session: claude_sess.clone(),
                model_id: "sonnet".to_owned(),
                reasoning_effort: None,
                mode_id: None,
                handoff_context: None,
                prompt: "run".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: Some(claude_mediator.clone()),
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(
        claude_out.state,
        TurnState::Completed,
        "claude paused turn error: {:?}",
        claude_out.error
    );
    assert_eq!(claude_out.final_text, "claude-paused-ok");
    assert_eq!(claude_mediator.calls.load(Ordering::SeqCst), 1);

    let claude_hang_sess = claude
        .start_session(
            &SessionId::new("s-claude-hang")?,
            &cwd,
            "sonnet",
            None,
            &[],
            &sandbox,
        )
        .await?;
    let claude_hang = claude
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s-claude-hang")?,
                workspace_root: cwd,
                turn_id: TurnId::new("t-claude-2")?,
                native_session: claude_hang_sess,
                model_id: "sonnet".to_owned(),
                reasoning_effort: None,
                mode_id: None,
                handoff_context: None,
                prompt: "hang".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: Some(claude_mediator),
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(claude_hang.state, TurnState::Uncertain);
    let claude_err_msg = claude_hang
        .error
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_default();
    assert!(
        claude_err_msg.contains("timed out") || claude_err_msg.contains("timeout"),
        "expected idle timeout on silent Claude child, got {claude_err_msg}"
    );
    claude.shutdown().await?;
    Ok(())
}
