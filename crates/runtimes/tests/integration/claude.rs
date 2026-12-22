// SPDX-License-Identifier: AGPL-3.0-only

//! Claude stream-JSON contract over real supervised pipes.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kat0_nexus_core::config::{AgentConfig, NexusConfig, RuntimeType};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, NativeSandboxPolicy};
use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
use kat0_nexus_core::runtime::{
    PromptImage, PromptInput, PromptResource, SessionConfigRequest, TurnEvent,
};
use kat0_nexus_core::session::{CacheTokenUsage, RuntimeId, SessionId, TurnId, TurnState};
use kat0_nexus_runtimes::{AgentRegistry, DiscoveryFailureKind};

fn registry(binary: &Path) -> Result<AgentRegistry, CoreError> {
    let mut config = NexusConfig::default();
    config.orchestrator.turn_idle_timeout_secs = 1;
    config.orchestrator.turn_max_timeout_secs = 5;
    config.agents.clear();
    config.agents.insert(
        "claude".to_owned(),
        AgentConfig {
            command: binary.to_string_lossy().into_owned(),
            runtime_type: RuntimeType::ClaudeCode,
            enabled: true,
            args: Vec::new(),
            discover_models: true,
        },
    );
    let tracer = WireTracer::new(false, 512, SecretRedactor::default())?;
    AgentRegistry::from_config(&config, tracer, None)
}

#[tokio::test]
async fn claude_catalog_turn_resume_timeout_and_cancellation()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let bin = dir.path().join("fake-claude");
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake_claude.rs");
    let compilation = tokio::process::Command::new("rustc")
        .args(["--edition=2024", "--crate-name", "fake_claude"])
        .arg(fixture)
        .arg("-o")
        .arg(&bin)
        .output()
        .await?;
    assert!(
        compilation.status.success(),
        "{}",
        String::from_utf8_lossy(&compilation.stderr)
    );

    for (suffix, expected) in [
        ("-old", DiscoveryFailureKind::UnsupportedVersion),
        ("-signed-out", DiscoveryFailureKind::AuthRequired),
        ("-missing", DiscoveryFailureKind::NotInstalled),
    ] {
        let path = dir.path().join(format!("fake-claude{suffix}"));
        if suffix != "-missing" {
            std::os::unix::fs::symlink(&bin, &path)?;
        }
        let discovery = registry(&path)?.discover_all(true).await;
        assert_eq!(discovery.failures.len(), 1, "{discovery:?}");
        assert_eq!(discovery.failures[0].kind, expected);
    }

    let registry = registry(&bin)?;
    let discovery = registry.discover_all(true).await;
    assert!(discovery.failures.is_empty(), "{discovery:?}");
    assert_eq!(discovery.all_models()[0].reasoning_options[2].id, "xhigh");
    assert_eq!(discovery.runtimes[0].catalog.modes[0].id, "manual");

    let runtime_id = RuntimeId::new("claude")?;
    let adapter = registry
        .adapter(&runtime_id)
        .ok_or("Claude adapter missing")?;
    let session_id = SessionId::new("claude-test")?;
    let cwd = CanonicalWorkspaceRoot::new(dir.path().canonicalize()?.to_string_lossy())?;
    let sandbox = NativeSandboxPolicy::from_config(&NexusConfig::default().permissions, false);
    let native = adapter
        .start_session(&session_id, &cwd, "sonnet", Some("xhigh"), &[], &sandbox)
        .await?;
    let trusted = NativeSandboxPolicy {
        workspace_trusted: true,
        ..sandbox.clone()
    };
    let policy_changed = adapter
        .configure_session(
            &session_id,
            &native,
            SessionConfigRequest {
                sandbox: Some(&trusted),
                model_id: "sonnet",
                reasoning_effort: Some("xhigh"),
                mode_id: Some("plan"),
            },
        )
        .await;
    assert!(matches!(
        policy_changed,
        Err(CoreError::NativeSessionLost(_))
    ));
    let input = PromptInput {
        service_tier_for_turn: None,
        context_window: None,
        session_id: session_id.clone(),
        workspace_root: cwd.clone(),
        turn_id: TurnId::new("t1")?,
        native_session: native,
        model_id: "sonnet".to_owned(),
        reasoning_effort: Some("xhigh".to_owned()),
        mode_id: Some("plan".to_owned()),
        handoff_context: Some("context-from-handoff".to_owned()),
        prompt: "read @data.txt".to_owned(),
        host_mediator: None,
        traceparent: None,
        images: vec![PromptImage::new("aGVsbG8=", "image/png", None)?].into(),
        embedded_resources: vec![PromptResource::resource_link(
            "@data.txt",
            "file:///workspace/data.txt",
            None,
        )?]
        .into(),
    };
    let events = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&events);
    let result = adapter
        .run_turn(
            input.clone(),
            Box::new(move |event| {
                if let Ok(mut events) = captured.lock() {
                    events.push(event);
                }
            }),
        )
        .await?;
    assert_eq!(result.state, TurnState::Completed, "{result:?}");
    assert_eq!(result.final_text, "Hello world");
    assert_eq!(result.real_input_tokens, Some(8));
    assert_eq!(result.real_output_tokens, Some(23));
    assert_eq!(
        result.cache_tokens,
        CacheTokenUsage::from_counts(Some(18), None)
    );
    assert_eq!(result.context_used_tokens, Some(12));
    assert_eq!(result.context_window_tokens, Some(1234));
    {
        let events = events.lock().map_err(|_| "event lock poisoned")?;
        assert_eq!(
            events
                .iter()
                .filter(|evt| matches!(evt, TurnEvent::ToolCallStarted { .. }))
                .count(),
            2
        );
        assert_eq!(
            events
                .iter()
                .filter(|evt| matches!(evt, TurnEvent::ToolCallUpdated { .. }))
                .count(),
            2
        );
        assert_eq!(
            events
                .iter()
                .filter(|evt| matches!(evt, TurnEvent::ThoughtDelta(_)))
                .count(),
            1
        );
    }

    std::fs::write(dir.path().join("lose-session"), "")?;
    assert!(matches!(
        adapter.run_turn(input.clone(), Box::new(|_| {})).await,
        Err(CoreError::NativeSessionLost(_))
    ));
    std::fs::remove_file(dir.path().join("lose-session"))?;

    let mut cancelled = input.clone();
    cancelled.native_session = adapter
        .start_session(&session_id, &cwd, "sonnet", Some("xhigh"), &[], &sandbox)
        .await?;
    cancelled.prompt = "block-for-cancel".to_owned();
    let for_cancel = cancelled.native_session.clone();
    let stopper = async {
        let marker = dir.path().join("waiting");
        let pgid = tokio::time::timeout(Duration::from_millis(900), async {
            loop {
                if let Ok(pid) = tokio::fs::read_to_string(&marker).await
                    && let Ok(raw) = pid.parse::<i32>()
                    && let Some(pid) = rustix::process::Pid::from_raw(raw)
                {
                    break pid;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        adapter.cancel_turn(&session_id, &for_cancel).await?;
        Ok::<_, Box<dyn std::error::Error>>(pgid)
    };
    let (result, pgid) = tokio::join!(adapter.run_turn(cancelled, Box::new(|_| {})), stopper);
    assert_eq!(result?.state, TurnState::Cancelled);
    assert!(dir.path().join("interrupted").exists());
    assert!(rustix::process::test_kill_process_group(pgid?).is_err());

    let mut timed_out = input;
    timed_out.native_session = adapter
        .start_session(&session_id, &cwd, "sonnet", Some("xhigh"), &[], &sandbox)
        .await?;
    timed_out.prompt = "block-for-timeout".to_owned();
    let outcome = adapter.run_turn(timed_out, Box::new(|_| {})).await?;
    assert_eq!(outcome.state, TurnState::Uncertain);
    assert!(matches!(outcome.error, Some(CoreError::RuntimeTimedOut(_))));
    adapter.close_session(&session_id).await;
    registry.shutdown_all().await;
    Ok(())
}

#[tokio::test]
async fn claude_fast_mode_and_context_window_controls_isolate_env_and_never_write_config_dir()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir()?;
    let config_dir = dir.path().join("isolated-claude-home");
    std::fs::create_dir_all(&config_dir)?;
    let log_file = dir.path().join("claude-invocations.log");
    let script = dir.path().join("fake-claude-controls.sh");
    std::fs::write(
        &script,
        format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "2.1.353 (Claude Code)"
  exit 0
fi
printf 'ENV=%s ARGS=%s\n' "${{CLAUDE_CODE_DISABLE_1M_CONTEXT:-unset}}" "$*" >> "{}"
while IFS= read -r line; do
  case "$line" in
    *'"subtype":"initialize"'*)
      printf '%s\n' '{{"type":"control_response","response":{{"subtype":"success","request_id":"init","response":{{"account":{{"tokenSource":"oauth"}},"fast_mode_state":"off","fast_mode_disabled_reason":"sdk_opt_in_required","models":[{{"value":"fable","resolvedModel":"claude-fable-5-2","displayName":"Fable 5.2","supportsFastMode":true}},{{"value":"claude-opus-4-6","resolvedModel":"claude-opus-4-6","displayName":"Opus 4.6"}}]}}}}}}'
      ;;
    *'"subtype":"set_model"'*)
      printf '%s\n' '{{"type":"control_response","response":{{"subtype":"success","request_id":"model","response":{{}}}}}}'
      ;;
    *'"type":"user"'*)
      sid=$(printf '%s' "$line" | sed -n 's/.*"session_id":"\([^"]*\)".*/\1/p')
      printf '{{"type":"result","subtype":"success","is_error":false,"session_id":"%s","result":"ok","usage":{{"output_tokens":1}},"modelUsage":{{}}}}\n' "$sid"
      exit 0
      ;;
  esac
done
"#,
            log_file.display()
        ),
    )?;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))?;

    let mut config = NexusConfig::default();
    config.orchestrator.turn_idle_timeout_secs = 5;
    config.orchestrator.turn_max_timeout_secs = 10;
    config.agents.clear();
    config.agents.insert(
        "claude".to_owned(),
        AgentConfig {
            command: script.to_string_lossy().into_owned(),
            runtime_type: RuntimeType::ClaudeCode,
            enabled: true,
            args: Vec::new(),
            discover_models: true,
        },
    );
    let tracer = WireTracer::new(false, 512, SecretRedactor::default())?;
    let registry = AgentRegistry::from_config(&config, tracer, None)?;
    let catalog = registry.discover_all(true).await;
    assert!(catalog.failures.is_empty(), "{:?}", catalog.failures);
    let fable = catalog
        .all_models()
        .into_iter()
        .find(|m| m.model_id == "fable")
        .ok_or("missing fable")?;
    assert_eq!(
        fable.fast_mode.as_ref().map(|c| c.tier_id.as_str()),
        Some("fast")
    );
    assert_eq!(fable.context_window_options.len(), 2);

    let rt = RuntimeId::new("claude")?;
    let adapter = registry.adapter(&rt).ok_or("missing claude adapter")?;
    let cwd = CanonicalWorkspaceRoot::new(dir.path().canonicalize()?.to_string_lossy())?;
    let sandbox = NativeSandboxPolicy::from_config(&config.permissions, true);

    // 1. Default 1M + Fast Mode ON on fable.
    let sid1 = SessionId::new("s-claude-fast")?;
    let n1 = adapter
        .start_session(&sid1, &cwd, "fable", None, &[], &sandbox)
        .await?;
    let out1 = adapter
        .run_turn(
            PromptInput {
                service_tier_for_turn: Some("fast".to_owned()),
                context_window: None,
                session_id: sid1.clone(),
                workspace_root: cwd.clone(),
                turn_id: TurnId::new("t1")?,
                native_session: n1,
                model_id: "fable".to_owned(),
                reasoning_effort: None,
                mode_id: None,
                handoff_context: None,
                prompt: "hi".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: None,
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(out1.state, TurnState::Completed);

    // 2. 200K selected + Fast Mode OFF on fable.
    let sid2 = SessionId::new("s-claude-200k")?;
    let n2 = adapter
        .start_session(&sid2, &cwd, "fable", None, &[], &sandbox)
        .await?;
    let out2 = adapter
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: Some("200k".to_owned()),
                session_id: sid2.clone(),
                workspace_root: cwd.clone(),
                turn_id: TurnId::new("t2")?,
                native_session: n2,
                model_id: "fable".to_owned(),
                reasoning_effort: None,
                mode_id: None,
                handoff_context: None,
                prompt: "hi".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: None,
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(out2.state, TurnState::Completed);

    // 3. Suffix [1m] selected on claude-opus-4-6.
    let sid3 = SessionId::new("s-claude-suffix")?;
    let n3 = adapter
        .start_session(&sid3, &cwd, "claude-opus-4-6", None, &[], &sandbox)
        .await?;
    let out3 = adapter
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: Some("1m".to_owned()),
                session_id: sid3.clone(),
                workspace_root: cwd,
                turn_id: TurnId::new("t3")?,
                native_session: n3,
                model_id: "claude-opus-4-6".to_owned(),
                reasoning_effort: None,
                mode_id: None,
                handoff_context: None,
                prompt: "hi".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: None,
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(out3.state, TurnState::Completed);

    let log = std::fs::read_to_string(&log_file)?;
    let turn_lines: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("--session-id"))
        .collect();
    assert_eq!(turn_lines.len(), 3, "log:\n{log}");
    assert!(turn_lines[0].starts_with("ENV=unset "));
    assert!(turn_lines[0].contains(r#""fastMode":true"#));
    assert!(turn_lines[1].starts_with("ENV=1 "));
    assert!(!turn_lines[1].contains(r#""fastMode":true"#));
    assert!(turn_lines[2].starts_with("ENV=unset "));
    assert!(turn_lines[2].contains("--model claude-opus-4-6[1m]"));
    assert_eq!(std::fs::read_dir(&config_dir)?.count(), 0);

    registry.shutdown_all().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires an installed official Claude Code CLI and local login"]
async fn real_claude_initialize_contract() -> Result<(), Box<dyn std::error::Error>> {
    let registry = registry(Path::new("claude"))?;
    let catalog = registry.discover_all(true).await;
    assert!(catalog.failures.is_empty(), "{:?}", catalog.failures);
    assert!(!catalog.all_models().is_empty());
    registry.shutdown_all().await;
    Ok(())
}
