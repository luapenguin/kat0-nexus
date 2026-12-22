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
#[ignore = "requires an installed official Claude Code CLI and local login"]
async fn real_claude_initialize_contract() -> Result<(), Box<dyn std::error::Error>> {
    let registry = registry(Path::new("claude"))?;
    let catalog = registry.discover_all(true).await;
    assert!(catalog.failures.is_empty(), "{:?}", catalog.failures);
    assert!(!catalog.all_models().is_empty());
    registry.shutdown_all().await;
    Ok(())
}
