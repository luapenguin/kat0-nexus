// SPDX-License-Identifier: AGPL-3.0-only

//! Model hot-switching, thought-level clamping, and native collaboration mode sync tests.

#[cfg(unix)]
#[tokio::test]
async fn antigravity_hot_switches_model_clamps_thought_level_and_rejects_invalid_or_unconfirmed()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Arc;

    use kat0_nexus_core::config::{PermissionsConfig, RuntimeType};
    use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, NativeSandboxPolicy};
    use kat0_nexus_core::runtime::{PromptInput, SessionConfigRequest};
    use kat0_nexus_core::session::{SessionId, TurnId, TurnState};
    use tempfile::TempDir;

    use super::support::{build_adapter, write_executable_script};

    let dir = TempDir::new()?;
    let script = dir.path().join("mock-agy-hot-switch.sh");
    write_executable_script(
        &script,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "1.5.27"
  exit 0
fi
ACTIVE_MODEL="claude-opus-5-5"
ACTIVE_THOUGHT="high"
emit_config_options() {
  if [ "$ACTIVE_MODEL" = "gemini-4-neon" ]; then
    THOUGHT_OPTS='[{"value":"low","name":"Low"},{"value":"medium","name":"Medium"},{"value":"high","name":"High"},{"value":"xhigh","name":"Extra"}]'
  else
    THOUGHT_OPTS='[{"value":"low","name":"Low"},{"value":"medium","name":"Medium"},{"value":"high","name":"High"}]'
  fi
  printf '[{"id":"model","name":"Model","category":"model","type":"select","currentValue":"%s","options":[{"value":"claude-opus-5-5","name":"Claude Opus 5.5"},{"value":"gemini-4-neon","name":"Gemini 4 Neon"},{"value":"gemini-4-carbon","name":"Gemini 4 Carbon"}]},{"id":"thought_level","name":"Thinking Level","category":"thought_level","type":"select","currentValue":"%s","options":%s}]' "$ACTIVE_MODEL" "$ACTIVE_THOUGHT" "$THOUGHT_OPTS"
}
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":true}}}\n' "$id"
      ;;
    *'"method":"session/new"'*)
      opts=$(emit_config_options)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"sessionId":"agy-hot-1","configOptions":%s}}\n' "$id" "$opts"
      ;;
    *'"method":"session/set_config_option"'*)
      cfg_id=$(printf '%s' "$line" | sed -n 's/.*"configId":"\([^"]*\)".*/\1/p')
      val=$(printf '%s' "$line" | sed -n 's/.*"value":"\([^"]*\)".*/\1/p')
      if [ "$cfg_id" = "model" ]; then
        case "$val" in
          claude-opus-5-5|gemini-4-neon|gemini-4-carbon)
            ACTIVE_MODEL="$val"
            if [ "$ACTIVE_MODEL" != "gemini-4-neon" ] && [ "$ACTIVE_THOUGHT" = "xhigh" ]; then
              ACTIVE_THOUGHT="high"
            fi
            opts=$(emit_config_options)
            printf '{"jsonrpc":"2.0","id":%s,"result":{"configOptions":%s}}\n' "$id" "$opts"
            ;;
          silent-ignore-model)
            opts=$(emit_config_options)
            printf '{"jsonrpc":"2.0","id":%s,"result":{"configOptions":%s}}\n' "$id" "$opts"
            ;;
          *)
            printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32602,"message":"Unknown model ID: %s"}}\n' "$id" "$val"
            ;;
        esac
      elif [ "$cfg_id" = "thought_level" ]; then
        if [ "$val" = "xhigh" ] && [ "$ACTIVE_MODEL" != "gemini-4-neon" ]; then
          printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32602,"message":"Unsupported thought_level xhigh for %s"}}\n' "$id" "$ACTIVE_MODEL"
        else
          ACTIVE_THOUGHT="$val"
          opts=$(emit_config_options)
          printf '{"jsonrpc":"2.0","id":%s,"result":{"configOptions":%s}}\n' "$id" "$opts"
        fi
      fi
      ;;
    *'"method":"session/prompt"'*)
      printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"agy-hot-1","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"active=%s/%s"}}}}\n' "$ACTIVE_MODEL" "$ACTIVE_THOUGHT"
      printf '{"jsonrpc":"2.0","id":%s,"result":{"stopReason":"end_turn"}}\n' "$id"
      ;;
  esac
done
"#,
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
        &script,
        vec!["acp".to_owned()],
        None,
    )?;

    let sess = agy
        .start_session(
            &SessionId::new("s-hot")?,
            &cwd,
            "claude-opus-5-5",
            Some("high"),
            &[],
            &sandbox,
        )
        .await?;

    let out1 = agy
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s-hot")?,
                workspace_root: cwd.clone(),
                turn_id: TurnId::new("t1")?,
                native_session: sess.clone(),
                model_id: "claude-opus-5-5".to_owned(),
                reasoning_effort: Some("high".to_owned()),
                mode_id: None,
                handoff_context: None,
                prompt: "who are you".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: None,
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(out1.state, TurnState::Completed);
    assert_eq!(out1.final_text, "active=claude-opus-5-5/high");
    assert_eq!(out1.confirmed_model_id.as_deref(), Some("claude-opus-5-5"));

    let out2 = agy
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s-hot")?,
                workspace_root: cwd.clone(),
                turn_id: TurnId::new("t2")?,
                native_session: sess.clone(),
                model_id: "gemini-4-neon".to_owned(),
                reasoning_effort: Some("xhigh".to_owned()),
                mode_id: None,
                handoff_context: None,
                prompt: "now who are you".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: None,
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(out2.state, TurnState::Completed);
    assert_eq!(out2.final_text, "active=gemini-4-neon/xhigh");
    assert_eq!(out2.confirmed_model_id.as_deref(), Some("gemini-4-neon"));

    let confirmed = agy
        .configure_session(
            &SessionId::new("s-hot")?,
            &sess,
            SessionConfigRequest {
                sandbox: None,
                model_id: "gemini-4-carbon",
                reasoning_effort: Some("xhigh"),
                mode_id: None,
            },
        )
        .await?;
    assert_eq!(confirmed.model_id, "gemini-4-carbon");
    assert_eq!(confirmed.reasoning_effort.as_deref(), Some("high"));
    assert!(confirmed.verified_by_runtime);

    let out3 = agy
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s-hot")?,
                workspace_root: cwd,
                turn_id: TurnId::new("t3")?,
                native_session: sess.clone(),
                model_id: "gemini-4-carbon".to_owned(),
                reasoning_effort: Some("xhigh".to_owned()),
                mode_id: None,
                handoff_context: None,
                prompt: "confirm clamped".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: None,
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(out3.final_text, "active=gemini-4-carbon/high");
    assert_eq!(out3.confirmed_model_id.as_deref(), Some("gemini-4-carbon"));

    let err_unknown = agy
        .configure_session(
            &SessionId::new("s-hot")?,
            &sess,
            SessionConfigRequest {
                sandbox: None,
                model_id: "nonexistent-model-xyz",
                reasoning_effort: None,
                mode_id: None,
            },
        )
        .await;
    assert!(err_unknown.is_err());
    assert!(
        err_unknown
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default()
            .contains("Unknown model ID")
    );

    let err_unconfirmed = agy
        .configure_session(
            &SessionId::new("s-hot")?,
            &sess,
            SessionConfigRequest {
                sandbox: None,
                model_id: "silent-ignore-model",
                reasoning_effort: None,
                mode_id: None,
            },
        )
        .await;
    assert!(err_unconfirmed.is_err());
    assert!(
        err_unconfirmed
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default()
            .contains("active model remains 'gemini-4-carbon'")
    );

    agy.shutdown().await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn codex_switches_model_per_turn_and_confirms_effective_model_id()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Arc;

    use kat0_nexus_core::config::{PermissionsConfig, RuntimeType};
    use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, NativeSandboxPolicy};
    use kat0_nexus_core::runtime::{PromptInput, SessionConfigRequest};
    use kat0_nexus_core::session::{SessionId, TurnId, TurnState};
    use tempfile::TempDir;

    use super::support::{build_adapter, write_executable_script};

    let dir = TempDir::new()?;
    let script = dir.path().join("mock-codex-model-switch.sh");
    write_executable_script(
        &script,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "codex-cli 0.175.0"
  exit 0
fi
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"serverInfo":{"name":"mock-codex"}}}\n' "$id"
      ;;
    *'"method":"thread/start"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"thread":{"id":"thread-switch-1"},"model":"gpt-5.3-codex"}}\n' "$id"
      ;;
    *'"method":"turn/start"'*)
      model=$(printf '%s' "$line" | sed -n 's/.*"model":"\([^"]*\)".*/\1/p')
      printf '{"jsonrpc":"2.0","id":%s,"result":{"turn":{"id":"turn-1","model":"%s"}}}\n' "$id" "$model"
      printf '{"jsonrpc":"2.0","method":"item/agentMessage/delta","params":{"delta":"codex-model=%s"}}\n' "$model"
      printf '{"jsonrpc":"2.0","method":"turn/completed","params":{"status":"completed","usage":{"inputTokens":20,"outputTokens":7}}}\n'
      ;;
  esac
done
"#,
    )?;

    let cwd = CanonicalWorkspaceRoot::new(
        dir.path()
            .canonicalize()?
            .to_str()
            .ok_or("non-utf8 tempdir")?,
    )?;
    let sandbox = NativeSandboxPolicy::from_config(&PermissionsConfig::default(), true);
    let codex = build_adapter(
        "codex",
        RuntimeType::CodexAppServer,
        &script,
        vec!["app-server".to_owned()],
        None,
    )?;

    let sess = codex
        .start_session(
            &SessionId::new("s-codex-sw")?,
            &cwd,
            "gpt-5.3-codex",
            Some("high"),
            &[],
            &sandbox,
        )
        .await?;

    let untrusted = NativeSandboxPolicy {
        workspace_trusted: false,
        ..sandbox.clone()
    };
    let policy_changed = codex
        .configure_session(
            &SessionId::new("s-codex-sw")?,
            &sess,
            SessionConfigRequest {
                sandbox: Some(&untrusted),
                model_id: "gpt-5.3-codex",
                reasoning_effort: Some("high"),
                mode_id: None,
            },
        )
        .await;
    assert!(matches!(
        policy_changed,
        Err(kat0_nexus_core::error::CoreError::NativeSessionLost(_))
    ));

    let out1 = codex
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s-codex-sw")?,
                workspace_root: cwd.clone(),
                turn_id: TurnId::new("t1")?,
                native_session: sess.clone(),
                model_id: "gpt-5.3-codex".to_owned(),
                reasoning_effort: Some("high".to_owned()),
                mode_id: None,
                handoff_context: None,
                prompt: "first".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: None,
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(out1.state, TurnState::Completed);
    assert_eq!(out1.final_text, "codex-model=gpt-5.3-codex");
    assert_eq!(out1.confirmed_model_id.as_deref(), Some("gpt-5.3-codex"));

    let cfg = codex
        .configure_session(
            &SessionId::new("s-codex-sw")?,
            &sess,
            SessionConfigRequest {
                sandbox: Some(&sandbox),
                model_id: "gpt-6.2-sol",
                reasoning_effort: Some("low"),
                mode_id: None,
            },
        )
        .await?;
    assert_eq!(cfg.model_id, "gpt-6.2-sol");
    assert_eq!(cfg.reasoning_effort.as_deref(), Some("low"));

    let out2 = codex
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s-codex-sw")?,
                workspace_root: cwd,
                turn_id: TurnId::new("t2")?,
                native_session: sess,
                model_id: "gpt-6.2-sol".to_owned(),
                reasoning_effort: Some("low".to_owned()),
                mode_id: None,
                handoff_context: None,
                prompt: "second".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: None,
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(out2.state, TurnState::Completed);
    assert_eq!(out2.final_text, "codex-model=gpt-6.2-sol");
    assert_eq!(out2.confirmed_model_id.as_deref(), Some("gpt-6.2-sol"));

    codex.shutdown().await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn antigravity_discovers_and_syncs_native_modes_with_legacy_fallback_and_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Arc;

    use kat0_nexus_core::config::{PermissionsConfig, RuntimeType};
    use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, NativeSandboxPolicy};
    use kat0_nexus_core::runtime::{PromptInput, SessionConfigRequest};
    use kat0_nexus_core::session::{SessionId, TurnId, TurnState};
    use tempfile::TempDir;

    use super::support::{build_adapter, write_executable_script};

    let dir = TempDir::new()?;
    let modern_script = dir.path().join("mock-agy-modes-modern.sh");
    write_executable_script(
        &modern_script,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "1.5.28"
  exit 0
fi
ACTIVE_MODEL="gemini-4-neon"
ACTIVE_THOUGHT="high"
ACTIVE_MODE="default"
emit_config_options() {
  printf '[{"id":"model","name":"Model","category":"model","type":"select","currentValue":"%s","options":[{"value":"gemini-4-neon","name":"Gemini 4 Neon"},{"value":"claude-opus-5-5","name":"Claude Opus 5.5"}]},{"id":"thought_level","name":"Thinking Level","category":"thought_level","type":"select","currentValue":"%s","options":[{"value":"high","name":"High"}]},{"id":"mode","name":"Mode","category":"mode","type":"select","currentValue":"%s","options":[{"value":"default","name":"Default","description":"Ask before edits."},{"value":"accept-edits","name":"Accept edits","description":"Approve workspace edits."},{"value":"auto","name":"Auto","description":"Approve safe commands."},{"value":"plan","name":"Plan","description":"Plan first."}]}]' "$ACTIVE_MODEL" "$ACTIVE_THOUGHT" "$ACTIVE_MODE"
}
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":true}}}\n' "$id"
      ;;
    *'"method":"session/new"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"sessionId":"agy-mode-1","configOptions":%s}}\n' "$id" "$(emit_config_options)"
      ;;
    *'"method":"session/set_config_option"'*)
      cfg=$(printf '%s' "$line" | sed -n 's/.*"configId":"\([^"]*\)".*/\1/p')
      val=$(printf '%s' "$line" | sed -n 's/.*"value":"\([^"]*\)".*/\1/p')
      if [ "$cfg" = "model" ]; then
        ACTIVE_MODEL="$val"
        printf '{"jsonrpc":"2.0","id":%s,"result":{"configOptions":%s}}\n' "$id" "$(emit_config_options)"
      elif [ "$cfg" = "mode" ]; then
        case "$val" in
          default|accept-edits|auto|plan)
            ACTIVE_MODE="$val"
            printf '{"jsonrpc":"2.0","id":%s,"result":{"configOptions":%s}}\n' "$id" "$(emit_config_options)"
            ;;
          silent-ignore-mode)
            printf '{"jsonrpc":"2.0","id":%s,"result":{"configOptions":%s}}\n' "$id" "$(emit_config_options)"
            ;;
          *)
            printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32602,"message":"Unknown mode: %s"}}\n' "$id" "$val"
            ;;
        esac
      fi
      ;;
    *'"method":"session/prompt"'*)
      printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"agy-mode-1","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"active=%s/%s/%s"}}}}\n' "$ACTIVE_MODEL" "$ACTIVE_THOUGHT" "$ACTIVE_MODE"
      printf '{"jsonrpc":"2.0","id":%s,"result":{"stopReason":"end_turn"}}\n' "$id"
      ;;
  esac
done
"#,
    )?;

    let legacy_script = dir.path().join("mock-agy-modes-legacy.sh");
    write_executable_script(
        &legacy_script,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "1.5.20"
  exit 0
fi
ACTIVE_MODE="default"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":true}}}\n' "$id"
      ;;
    *'"method":"session/new"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"sessionId":"agy-legacy-1","models":{"currentModelId":"gemini-4-neon","availableModels":[{"modelId":"gemini-4-neon","name":"Gemini 4 Neon"}]},"modes":{"currentModeId":"%s","availableModes":[{"id":"default","name":"Default"},{"id":"plan","name":"Plan"}]}}}\n' "$id" "$ACTIVE_MODE"
      ;;
    *'"method":"session/set_mode"'*)
      val=$(printf '%s' "$line" | sed -n 's/.*"modeId":"\([^"]*\)".*/\1/p')
      case "$val" in
        default|plan)
          ACTIVE_MODE="$val"
          printf '{"jsonrpc":"2.0","id":%s,"result":{}}\n' "$id"
          ;;
        *)
          printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32602,"message":"Unknown mode: %s"}}\n' "$id" "$val"
          ;;
      esac
      ;;
    *'"method":"session/set_model"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{}}\n' "$id"
      ;;
    *'"method":"session/prompt"'*)
      printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"agy-legacy-1","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"legacy-mode=%s"}}}}\n' "$ACTIVE_MODE"
      printf '{"jsonrpc":"2.0","id":%s,"result":{"stopReason":"end_turn"}}\n' "$id"
      ;;
  esac
done
"#,
    )?;

    let cwd = CanonicalWorkspaceRoot::new(
        dir.path()
            .canonicalize()?
            .to_str()
            .ok_or("non-utf8 tempdir")?,
    )?;
    let sandbox = NativeSandboxPolicy::from_config(&PermissionsConfig::default(), true);

    let agy_modern = build_adapter(
        "antigravity",
        RuntimeType::Acp,
        &modern_script,
        vec!["acp".to_owned()],
        None,
    )?;
    let catalog = agy_modern.discover_models().await?;
    assert_eq!(catalog.modes.len(), 4);
    assert_eq!(catalog.default_mode.as_deref(), Some("default"));
    assert_eq!(catalog.modes[1].id, "accept-edits");

    let sess = agy_modern
        .start_session(
            &SessionId::new("s-mode-modern")?,
            &cwd,
            "gemini-4-neon",
            Some("high"),
            &[],
            &sandbox,
        )
        .await?;

    let confirmed_plan = agy_modern
        .configure_session(
            &SessionId::new("s-mode-modern")?,
            &sess,
            SessionConfigRequest {
                sandbox: None,
                model_id: "gemini-4-neon",
                reasoning_effort: Some("high"),
                mode_id: Some("plan"),
            },
        )
        .await?;
    assert_eq!(confirmed_plan.confirmed_mode_id.as_deref(), Some("plan"));
    assert!(confirmed_plan.verified_by_runtime);

    let out = agy_modern
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s-mode-modern")?,
                workspace_root: cwd.clone(),
                turn_id: TurnId::new("t1")?,
                native_session: sess.clone(),
                model_id: "claude-opus-5-5".to_owned(),
                reasoning_effort: Some("high".to_owned()),
                mode_id: Some("plan".to_owned()),
                handoff_context: None,
                prompt: "check active mode".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: None,
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(out.state, TurnState::Completed);
    assert_eq!(out.final_text, "active=claude-opus-5-5/high/plan");

    let bad_mode = agy_modern
        .configure_session(
            &SessionId::new("s-mode-modern")?,
            &sess,
            SessionConfigRequest {
                sandbox: None,
                model_id: "claude-opus-5-5",
                reasoning_effort: Some("high"),
                mode_id: Some("__invalid_mode__"),
            },
        )
        .await;
    assert!(bad_mode.is_err());
    assert!(
        bad_mode
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default()
            .contains("Unknown mode")
    );

    let unconfirmed_mode = agy_modern
        .configure_session(
            &SessionId::new("s-mode-modern")?,
            &sess,
            SessionConfigRequest {
                sandbox: None,
                model_id: "claude-opus-5-5",
                reasoning_effort: Some("high"),
                mode_id: Some("silent-ignore-mode"),
            },
        )
        .await;
    assert!(unconfirmed_mode.is_err());
    assert!(
        unconfirmed_mode
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default()
            .contains("active mode remains 'plan'")
    );
    agy_modern.shutdown().await?;

    let agy_legacy = build_adapter(
        "antigravity",
        RuntimeType::Acp,
        &legacy_script,
        vec!["acp".to_owned()],
        None,
    )?;
    let legacy_cat = agy_legacy.discover_models().await?;
    assert_eq!(legacy_cat.modes.len(), 2);
    assert_eq!(legacy_cat.default_mode.as_deref(), Some("default"));

    let legacy_sess = agy_legacy
        .start_session(
            &SessionId::new("s-mode-legacy")?,
            &cwd,
            "gemini-4-neon",
            None,
            &[],
            &sandbox,
        )
        .await?;
    let legacy_cfg = agy_legacy
        .configure_session(
            &SessionId::new("s-mode-legacy")?,
            &legacy_sess,
            SessionConfigRequest {
                sandbox: None,
                model_id: "gemini-4-neon",
                reasoning_effort: None,
                mode_id: Some("plan"),
            },
        )
        .await?;
    assert_eq!(legacy_cfg.confirmed_mode_id.as_deref(), Some("plan"));

    let legacy_out = agy_legacy
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s-mode-legacy")?,
                workspace_root: cwd,
                turn_id: TurnId::new("t1")?,
                native_session: legacy_sess,
                model_id: "gemini-4-neon".to_owned(),
                reasoning_effort: None,
                mode_id: Some("plan".to_owned()),
                handoff_context: None,
                prompt: "check legacy mode".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: None,
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(legacy_out.state, TurnState::Completed);
    assert_eq!(legacy_out.final_text, "legacy-mode=plan");
    agy_legacy.shutdown().await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn codex_discovers_collaboration_modes_degrades_on_method_not_found_and_applies_mode_in_turn_start()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Arc;

    use kat0_nexus_core::config::{PermissionsConfig, RuntimeType};
    use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, NativeSandboxPolicy};
    use kat0_nexus_core::runtime::PromptInput;
    use kat0_nexus_core::session::{SessionId, TurnId, TurnState};
    use tempfile::TempDir;

    use super::support::{build_adapter, write_executable_script};

    let dir = TempDir::new()?;
    let modes_script = dir.path().join("mock-codex-modes.sh");
    write_executable_script(
        &modes_script,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "codex-cli 0.175.0"
  exit 0
fi
HAS_EXP=0
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      case "$line" in
        *'"experimentalApi":true'*) HAS_EXP=1 ;;
      esac
      printf '{"jsonrpc":"2.0","id":%s,"result":{"userAgent":"mock-codex/0.175.0"}}\n' "$id"
      ;;
    *'"method":"model/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"data":[{"id":"gpt-5.3-codex","displayName":"GPT-5.3 Codex","supportedReasoningEfforts":["medium","high"],"defaultReasoningEffort":"high"}]}}\n' "$id"
      ;;
    *'"method":"collaborationMode/list"'*)
      if [ "$HAS_EXP" = "1" ]; then
        printf '{"jsonrpc":"2.0","id":%s,"result":{"data":[{"name":"Plan","mode":"plan","model":null,"reasoning_effort":"medium"},{"name":"Default","mode":"default","model":null,"reasoning_effort":null}]}}\n' "$id"
      else
        printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32600,"message":"collaborationMode/list requires experimentalApi capability"}}\n' "$id"
      fi
      ;;
    *'"method":"thread/start"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"thread":{"id":"thread-mode-1"},"model":"gpt-5.3-codex"}}\n' "$id"
      ;;
    *'"method":"turn/start"'*)
      cmode=$(printf '%s' "$line" | sed -n 's/.*"collaborationMode":{"mode":"\([^"]*\)".*/\1/p')
      model=$(printf '%s' "$line" | sed -n 's/.*"settings":{[^}]*"model":"\([^"]*\)".*/\1/p')
      printf '{"jsonrpc":"2.0","id":%s,"result":{"turn":{"id":"turn-1","model":"%s"}}}\n' "$id" "$model"
      printf '{"jsonrpc":"2.0","method":"item/agentMessage/delta","params":{"delta":"codex-mode=%s/%s"}}\n' "$cmode" "$model"
      printf '{"jsonrpc":"2.0","method":"turn/completed","params":{"status":"completed","usage":{"inputTokens":15,"outputTokens":6}}}\n'
      ;;
  esac
done
"#,
    )?;

    let legacy_script = dir.path().join("mock-codex-no-modes.sh");
    write_executable_script(
        &legacy_script,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "codex-cli 0.140.0"
  exit 0
fi
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"userAgent":"mock-codex/0.140.0"}}\n' "$id"
      ;;
    *'"method":"model/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"data":[{"id":"gpt-5.3-codex","displayName":"GPT-5.3 Codex"}]}}\n' "$id"
      ;;
    *'"method":"collaborationMode/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"Method not found"}}\n' "$id"
      ;;
  esac
done
"#,
    )?;

    let cwd = CanonicalWorkspaceRoot::new(
        dir.path()
            .canonicalize()?
            .to_str()
            .ok_or("non-utf8 tempdir")?,
    )?;
    let sandbox = NativeSandboxPolicy::from_config(&PermissionsConfig::default(), true);

    let codex = build_adapter(
        "codex",
        RuntimeType::CodexAppServer,
        &modes_script,
        vec!["app-server".to_owned()],
        None,
    )?;
    let catalog = codex.discover_models().await?;
    assert_eq!(catalog.modes.len(), 2);
    assert_eq!(catalog.modes[0].id, "plan");
    assert_eq!(catalog.modes[1].id, "default");
    assert_eq!(catalog.default_mode.as_deref(), Some("default"));

    let sess = codex
        .start_session(
            &SessionId::new("s-codex-modes")?,
            &cwd,
            "gpt-5.3-codex",
            Some("high"),
            &[],
            &sandbox,
        )
        .await?;
    let out = codex
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s-codex-modes")?,
                workspace_root: cwd,
                turn_id: TurnId::new("t1")?,
                native_session: sess,
                model_id: "gpt-5.3-codex".to_owned(),
                reasoning_effort: Some("high".to_owned()),
                mode_id: Some("plan".to_owned()),
                handoff_context: None,
                prompt: "plan refactor".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: None,
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(out.state, TurnState::Completed);
    assert_eq!(out.final_text, "codex-mode=plan/gpt-5.3-codex");
    codex.shutdown().await?;

    let codex_legacy = build_adapter(
        "codex",
        RuntimeType::CodexAppServer,
        &legacy_script,
        vec!["app-server".to_owned()],
        None,
    )?;
    let legacy_cat = codex_legacy.discover_models().await?;
    assert_eq!(legacy_cat.models.len(), 1);
    assert!(legacy_cat.modes.is_empty());
    assert_eq!(legacy_cat.default_mode, None);
    codex_legacy.shutdown().await?;
    Ok(())
}
