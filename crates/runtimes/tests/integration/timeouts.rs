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
