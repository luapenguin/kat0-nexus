// SPDX-License-Identifier: AGPL-3.0-only

//! Claude prompt encoding and the bounded, cancelable turn loop.

use std::borrow::Cow;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::runtime::{PromptInput, TurnEventSink, TurnOutcome};
use kat0_nexus_core::session::TurnState;
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::time::Instant;

use super::{ClaudeCodeAdapter, NativeSession, catalog, events, launch, wire};
use crate::adapters::common::{extract_context_window, restrict_session_retry};
use crate::supervisor::DEFAULT_SHUTDOWN_GRACE;

fn prompt(input: &PromptInput) -> Value {
    let effective = input.effective_prompt();
    let include_text =
        !effective.is_empty() || (input.images.is_empty() && input.embedded_resources.is_empty());
    let mut content = Vec::with_capacity(
        usize::from(include_text) + input.embedded_resources.len() + input.images.len(),
    );
    if include_text {
        content.push(json!({"type":"text", "text":effective}));
    }
    content.extend(
        input
            .embedded_resources
            .iter()
            .map(|resource| json!({"type":"text", "text":resource.format_untrusted_block()})),
    );
    content.extend(input.images.iter().map(|image| json!({
        "type":"image",
        "source":{"type":"base64", "media_type":if image.mime_type() == "image/jpg" { "image/jpeg" } else { image.mime_type() },
            "data":image.data()}
    })));
    json!({"type":"user", "session_id":input.native_session.native_session_id,
        "parent_tool_use_id":null, "message":{"role":"user", "content":content}})
}

pub(super) fn permission_mode(mode: Option<&str>) -> Result<wire::PermissionMode, CoreError> {
    match mode {
        None | Some("manual") => Ok(wire::PermissionMode::Manual),
        Some("plan") => Ok(wire::PermissionMode::Plan),
        _ => Err(CoreError::InvalidConfig(
            "unsupported Claude mode".to_owned(),
        )),
    }
}

pub(super) fn effective_claude_model<'a>(
    model_id: &'a str,
    context_window: Option<&str>,
) -> Cow<'a, str> {
    if context_window == Some("1m")
        && catalog::context_mode(model_id, None, None) == catalog::ClaudeContextMode::Suffix1m
    {
        Cow::Owned(format!("{model_id}[1m]"))
    } else {
        Cow::Borrowed(model_id)
    }
}

pub(super) async fn run(
    adapter: &ClaudeCodeAdapter,
    native: &mut NativeSession,
    input: PromptInput,
    mut sink: TurnEventSink,
    mut cancel: watch::Receiver<bool>,
) -> Result<TurnOutcome, CoreError> {
    let mode = permission_mode(input.mode_id.as_deref())?;
    let total_deadline = Instant::now() + adapter.timeouts.max_total;
    let workspace = std::path::Path::new(native.cwd.as_str());
    let canonical = tokio::fs::canonicalize(workspace)
        .await
        .map_err(|e| CoreError::InvalidPath(format!("cannot open Claude workspace: {e}")))?;
    if canonical != workspace {
        return Err(CoreError::InvalidPath(
            "Claude workspace root changed".to_owned(),
        ));
    }
    let effective_model = effective_claude_model(&input.model_id, input.context_window.as_deref());
    let selection = launch::Selection {
        fast_mode: input.service_tier_for_turn.as_deref() == Some("fast"),
        context_window: input.context_window.as_deref(),
        model: effective_model.as_ref(),
        effort: input.reasoning_effort.as_deref(),
        native_id: &native.id,
        resume: native.confirmed,
        host_mediation: input.host_mediator.is_some(),
        sandbox: &native.sandbox,
    };
    let empty_mcp = super::mcp::SessionMcp::default();
    let active_mcp = if input.host_mediator.is_some() {
        &native.mcp
    } else {
        &empty_mcp
    };
    let mut child =
        launch::Child::spawn(adapter, Some(workspace), Some(selection), active_mcp).await?;
    let mut events = events::Events::new(adapter);
    let mut submitted = false;
    let result = tokio::select! {
        biased;
        _ = cancel.wait_for(|value| *value) => None,
        result = async {
            let deadline = || total_deadline.min(Instant::now() + adapter.timeouts.idle);
            let sdk = Some((active_mcp, &input));
            let initialization = child.control_with_sdk("init", wire::Request::Initialize, deadline(), sdk).await
                .map_err(|e| match e {
                    CoreError::Runtime(detail) => events::classify_error(adapter, "", vec![detail], None),
                    CoreError::RuntimeExited(detail) => {
                        match events::classify_error(adapter, "", vec![detail], None) {
                            CoreError::Runtime(detail) => CoreError::RuntimeExited(detail),
                            typed => typed,
                        }
                    }
                    typed => typed,
                })?;
            let bash_sandboxed = initialization.is_some_and(|value| value["sandbox_enabled"] == true);
            if !effective_model.is_empty() {
                child.control_with_sdk("model", wire::Request::SetModel { model: effective_model.as_ref() }, deadline(), sdk).await?;
            }
            if matches!(mode, wire::PermissionMode::Plan) {
                child.control_with_sdk("mode", wire::Request::SetPermissionMode { mode }, deadline(), sdk).await?;
            }
            let frame = prompt(&input);
            // Once a write starts, even a failed write can leave an ambiguous turn.
            submitted = true;
            child.send(&frame, deadline()).await?;
            let pause_observer = input
                .host_mediator
                .as_ref()
                .and_then(|mediator| mediator.human_wait_observer(&input.session_id));
            let remaining_max = total_deadline.saturating_duration_since(Instant::now());
            let max_budget =
                crate::jsonrpc::PauseAwareBudget::new(remaining_max, pause_observer.clone());
            loop {
                match child
                    .receive_with_pause(adapter.timeouts.idle, &max_budget, pause_observer.as_ref())
                    .await?
                {
                    wire::Frame::System { subtype, session_id } if subtype == "init" => {
                        if session_id.as_deref().is_some_and(|id| id != native.id) {
                            return Err(CoreError::Runtime("Claude reported a different session ID".to_owned()));
                        }
                    }
                    wire::Frame::StreamEvent { event, parent_tool_use_id: None } => {
                        events.stream(&event, adapter, &mut sink);
                    }
                    wire::Frame::Assistant { message, parent_tool_use_id: None, error } => {
                        if let Some(error) = error {
                            return Err(events::classify_error(adapter, &error, Vec::new(), None));
                        }
                        events.assistant(message, adapter, &mut sink)?;
                    }
                    wire::Frame::User { message, parent_tool_use_id: None } => {
                        events.tool_results(message, adapter, &mut sink);
                    }
                    wire::Frame::ControlRequest { request_id, request } => {
                        let decision = child.host_callback_with_pause(&max_budget, async {
                            if request["subtype"] == "mcp_message" {
                                let tool_name = request["message"]["params"]["name"].as_str();
                                let discovery = tool_name
                                    .is_some_and(kat0_nexus_core::mcp::is_broker_discovery_tool);
                                let read_only_builtin = tool_name.is_some_and(|name| {
                                    matches!(name, "session_recall" | "resolve_payload_ref")
                                });
                                let tools_enabled = discovery
                                    || (native.sandbox.workspace_trusted
                                        && (!matches!(mode, wire::PermissionMode::Plan)
                                            || read_only_builtin));
                                active_mcp.sdk_response(&input, &request_id, &request, tools_enabled).await
                            } else {
                                super::approvals::respond(adapter, native, &input, &request_id, &request, bash_sandboxed).await
                            }
                        }).await?;
                        let send_budget = adapter.timeouts.idle.min(max_budget.remaining());
                        if send_budget.is_zero() {
                            return Err(CoreError::RuntimeTimedOut("Claude stream timed out".to_owned()));
                        }
                        child.send(&decision, Instant::now() + send_budget).await?;
                    }
                    wire::Frame::Result { subtype, is_error, usage, errors, result, session_id, model_usage } => {
                        if is_error || subtype != "success" {
                            return Err(events::classify_error(adapter, &subtype, errors, result));
                        }
                        if session_id != native.id {
                            return Err(CoreError::Runtime("Claude result did not confirm the expected session".to_owned()));
                        }
                        events.finish_text(result.as_deref(), adapter.limits.max_message_bytes, &mut sink);
                        let window = events.model.as_deref().and_then(|model| model_usage.get(model))
                            .or_else(|| (model_usage.len() == 1).then(|| model_usage.values().next()).flatten())
                            .and_then(extract_context_window);
                        return Ok((usage.output_tokens, window));
                    }
                    _ => {}
                }
            }
        } => Some(result),
    };

    if result.is_none() {
        let _ = child
            .control(
                "cancel",
                wire::Request::Interrupt,
                Instant::now() + DEFAULT_SHUTDOWN_GRACE,
            )
            .await;
    }
    if matches!(result, Some(Ok(_))) {
        child.finish().await;
    } else {
        child.shutdown().await;
    }
    let (state, error, output, window) = match result {
        Some(Ok((output, window))) => {
            native.confirmed = true;
            (TurnState::Completed, None, output, window)
        }
        Some(Err(error)) if !submitted => {
            native.invalid = matches!(error, CoreError::NativeSessionLost(_));
            return Err(error);
        }
        Some(Err(error)) => (
            TurnState::Uncertain,
            Some(restrict_session_retry(error, false)),
            None,
            None,
        ),
        None => (TurnState::Cancelled, None, None, None),
    };
    native.invalid = submitted && state != TurnState::Completed;
    events.finish_text(None, adapter.limits.max_message_bytes, &mut sink);
    let (input, cache, used) = events.reported_usage();
    Ok(TurnOutcome {
        state,
        final_text: adapter.tracer.redact(&events.text),
        real_input_tokens: input,
        cache_tokens: cache,
        real_output_tokens: output,
        context_used_tokens: used,
        context_window_tokens: window,
        error,
        confirmed_model_id: events.model.map(|model| adapter.tracer.redact(&model)),
    })
}

#[cfg(test)]
mod tests {
    use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
    use kat0_nexus_core::runtime::{NativeSessionHandle, PromptImage};
    use kat0_nexus_core::session::{RuntimeId, SessionId, TurnId};

    use super::*;

    #[test]
    fn image_only_prompt_omits_empty_text_block() -> Result<(), CoreError> {
        let input = PromptInput {
            service_tier_for_turn: None,
            context_window: None,
            session_id: SessionId::new("s1")?,
            workspace_root: CanonicalWorkspaceRoot::new("/tmp")?,
            turn_id: TurnId::new("t1")?,
            native_session: NativeSessionHandle {
                runtime_id: RuntimeId::new("claude")?,
                native_session_id: "native-1".to_owned(),
            },
            model_id: "sonnet".to_owned(),
            reasoning_effort: None,
            mode_id: None,
            handoff_context: None,
            prompt: String::new(),
            host_mediator: None,
            traceparent: None,
            images: vec![PromptImage::new("aGVsbG8=", "image/jpg", None)?].into(),
            embedded_resources: Vec::new().into(),
        };
        let encoded = prompt(&input);
        let blocks = encoded["message"]["content"]
            .as_array()
            .ok_or_else(|| CoreError::Runtime("missing content array".to_owned()))?;
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0]["type"], "image");
        assert_eq!(blocks[0]["source"]["media_type"], "image/jpeg");
        Ok(())
    }

    #[test]
    fn effective_claude_model_appends_1m_only_for_suffix_models() {
        assert_eq!(
            effective_claude_model("claude-opus-4-6", Some("1m")),
            "claude-opus-4-6[1m]"
        );
        assert_eq!(
            effective_claude_model("claude-opus-4-6", Some("200k")),
            "claude-opus-4-6"
        );
        assert_eq!(
            effective_claude_model("claude-opus-5-6", Some("1m")),
            "claude-opus-5-6"
        );
        assert_eq!(
            effective_claude_model("claude-haiku-5-5", Some("1m")),
            "claude-haiku-5-5"
        );
    }
}
