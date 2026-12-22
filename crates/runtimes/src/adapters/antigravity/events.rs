// SPDX-License-Identifier: AGPL-3.0-only

//! Streaming `session/update` notification mapping for ACP v1 runtimes.

use std::path::PathBuf;

use agent_client_protocol::v1::schema::{
    ContentBlock, EmbeddedResource, EmbeddedResourceResource, EnvVariable, HttpHeader,
    ImageContent, McpServer, McpServerHttp, McpServerStdio, NewSessionResponse, PlanEntryPriority,
    PlanEntryStatus, PromptRequest, PromptResponse, ResourceLink, SessionNotification,
    SessionUpdate, StopReason, TextContent, TextResourceContents, ToolCallContent,
    ToolCallLocation, ToolCallStatus, ToolKind,
};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::mcp::McpServerInjection;
use kat0_nexus_core::runtime::{
    PlanStep, PlanStepPriority, PromptInput, PromptResourceKind, ToolCallEventKind,
    ToolCallEventStatus, ToolDiff, ToolLocation, TurnEvent,
};
use kat0_nexus_core::session::{TaskStatus, TurnState};
use secrecy::ExposeSecret;
use serde_json::Value;

#[derive(Default)]
pub(super) struct ContextUsage {
    pub(super) used: Option<u64>,
    pub(super) size: Option<u64>,
}

impl ContextUsage {
    pub(super) fn observe(&mut self, params: &Value, session_id: &str) {
        let update = &params["update"];
        if params["sessionId"] != session_id || update["sessionUpdate"] != "usage_update" {
            return;
        }
        const MAX_TOKENS: u64 = u32::MAX as u64;
        if let Some(used) = update["used"].as_u64().filter(|used| *used <= MAX_TOKENS) {
            self.used = Some(used);
        }
        if let Some(size) = update["size"]
            .as_u64()
            .filter(|size| (1..=MAX_TOKENS).contains(size))
        {
            self.size = Some(size);
        }
    }
}

pub(super) fn handle_acp_session_update(
    params: &Value,
    accumulated: &mut String,
    sink: &mut dyn FnMut(TurnEvent),
) {
    if let Ok(notif) = serde_json::from_value::<SessionNotification>(params.clone()) {
        handle_typed_session_update(notif.update, accumulated, sink);
        return;
    }
    handle_fallback_session_update(params, accumulated, sink);
}

fn handle_typed_session_update(
    update: SessionUpdate,
    accumulated: &mut String,
    sink: &mut dyn FnMut(TurnEvent),
) {
    match update {
        SessionUpdate::AgentMessageChunk(chunk) => {
            if let ContentBlock::Text(text) = chunk.content
                && !text.text.is_empty()
            {
                accumulated.push_str(&text.text);
                sink(TurnEvent::TextDelta(text.text));
            }
        }
        SessionUpdate::AgentThoughtChunk(chunk) => {
            if let ContentBlock::Text(text) = chunk.content
                && !text.text.is_empty()
            {
                sink(TurnEvent::ThoughtDelta(text.text));
            }
        }
        SessionUpdate::ToolCall(tc) => {
            let locations = map_acp_tool_locations(&tc.locations);
            let diff = extract_tool_call_diff(&tc.content);
            sink(TurnEvent::ToolCallStarted {
                call_id: tc.tool_call_id.0.to_string(),
                title: tc.title,
                kind: map_acp_tool_kind(tc.kind),
                status: map_acp_tool_status(tc.status),
                locations,
                diff,
            });
        }
        SessionUpdate::ToolCallUpdate(upd) => {
            let output = upd
                .fields
                .content
                .as_deref()
                .and_then(extract_tool_call_content_text);
            let diff = upd
                .fields
                .content
                .as_deref()
                .and_then(extract_tool_call_diff);
            let locations = upd
                .fields
                .locations
                .as_deref()
                .map(map_acp_tool_locations)
                .unwrap_or_default();
            sink(TurnEvent::ToolCallUpdated {
                call_id: upd.tool_call_id.0.to_string(),
                title: upd.fields.title,
                kind: upd.fields.kind.map(map_acp_tool_kind),
                status: upd.fields.status.map(map_acp_tool_status),
                output,
                locations,
                diff,
            });
        }
        SessionUpdate::Plan(plan) => {
            let steps: Vec<PlanStep> = plan
                .entries
                .into_iter()
                .map(|entry| PlanStep {
                    content: entry.content,
                    priority: map_acp_plan_priority(&entry.priority),
                    status: map_acp_plan_status(&entry.status),
                })
                .collect();
            sink(TurnEvent::PlanUpdated(steps));
        }
        _ => {}
    }
}

fn handle_fallback_session_update(
    params: &Value,
    accumulated: &mut String,
    sink: &mut dyn FnMut(TurnEvent),
) {
    let Some(update) = params.get("update") else {
        return;
    };
    let text = update
        .get("content")
        .and_then(|c| c.get("text"))
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty());
    match (update.get("sessionUpdate").and_then(Value::as_str), text) {
        (Some("agent_message_chunk"), Some(text)) => {
            accumulated.push_str(text);
            sink(TurnEvent::TextDelta(text.to_owned()));
        }
        (Some("agent_thought_chunk"), Some(text)) => {
            sink(TurnEvent::ThoughtDelta(text.to_owned()));
        }
        _ => {}
    }
}

fn map_acp_tool_kind(kind: ToolKind) -> ToolCallEventKind {
    match kind {
        ToolKind::Read => ToolCallEventKind::Read,
        ToolKind::Edit => ToolCallEventKind::Edit,
        ToolKind::Delete => ToolCallEventKind::Delete,
        ToolKind::Move => ToolCallEventKind::Move,
        ToolKind::Search => ToolCallEventKind::Search,
        ToolKind::Execute => ToolCallEventKind::Execute,
        ToolKind::Think => ToolCallEventKind::Think,
        ToolKind::Fetch => ToolCallEventKind::Fetch,
        _ => ToolCallEventKind::Other,
    }
}

fn map_acp_tool_status(status: ToolCallStatus) -> ToolCallEventStatus {
    match status {
        ToolCallStatus::Pending => ToolCallEventStatus::Pending,
        ToolCallStatus::InProgress => ToolCallEventStatus::InProgress,
        ToolCallStatus::Completed => ToolCallEventStatus::Completed,
        ToolCallStatus::Failed => ToolCallEventStatus::Failed,
        _ => ToolCallEventStatus::InProgress,
    }
}

fn map_acp_plan_priority(priority: &PlanEntryPriority) -> PlanStepPriority {
    match priority {
        PlanEntryPriority::High => PlanStepPriority::High,
        PlanEntryPriority::Medium => PlanStepPriority::Medium,
        PlanEntryPriority::Low => PlanStepPriority::Low,
        _ => PlanStepPriority::Medium,
    }
}

fn map_acp_plan_status(status: &PlanEntryStatus) -> TaskStatus {
    match status {
        PlanEntryStatus::Pending => TaskStatus::Pending,
        PlanEntryStatus::InProgress => TaskStatus::InProgress,
        PlanEntryStatus::Completed => TaskStatus::Completed,
        _ => TaskStatus::InProgress,
    }
}

fn extract_tool_call_content_text(items: &[ToolCallContent]) -> Option<String> {
    let mut parts = Vec::new();
    for item in items {
        if let ToolCallContent::Content(content) = item
            && let ContentBlock::Text(text) = &content.content
            && !text.text.trim().is_empty()
        {
            parts.push(text.text.as_str());
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n"))
    }
}

fn extract_tool_call_diff(items: &[ToolCallContent]) -> Option<ToolDiff> {
    items.iter().find_map(|item| {
        if let ToolCallContent::Diff(diff) = item {
            Some(ToolDiff {
                path: diff.path.to_string_lossy().into_owned(),
                old_text: diff.old_text.clone(),
                new_text: diff.new_text.clone(),
            })
        } else {
            None
        }
    })
}

fn map_acp_tool_locations(locations: &[ToolCallLocation]) -> Vec<ToolLocation> {
    locations
        .iter()
        .map(|loc| ToolLocation {
            path: loc.path.to_string_lossy().into_owned(),
            line: loc.line,
        })
        .collect()
}

pub(super) fn map_stop_reason(reason: StopReason) -> TurnState {
    match reason {
        StopReason::EndTurn | StopReason::MaxTokens | StopReason::MaxTurnRequests => {
            TurnState::Completed
        }
        StopReason::Cancelled => TurnState::Cancelled,
        StopReason::Refusal => TurnState::Failed,
        _ => TurnState::Uncertain,
    }
}

pub(super) fn extract_acp_session_id(raw: &Value) -> Result<String, CoreError> {
    serde_json::from_value::<NewSessionResponse>(raw.clone())
        .map(|r| r.session_id.0.to_string())
        .or_else(|_| {
            raw.get("sessionId")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| CoreError::Runtime("ACP session/new missing sessionId".to_owned()))
        })
}

pub(super) fn build_acp_prompt_params(input: &PromptInput) -> Result<Value, CoreError> {
    let effective_prompt = input.effective_prompt();
    let mut blocks = Vec::with_capacity(input.images.len() + input.embedded_resources.len() + 1);
    if !effective_prompt.is_empty()
        || (input.images.is_empty() && input.embedded_resources.is_empty())
    {
        blocks.push(ContentBlock::Text(TextContent::new(effective_prompt)));
    }
    for resource in input.embedded_resources.iter() {
        match resource.kind() {
            PromptResourceKind::EmbeddedText => {
                let mut text_res =
                    TextResourceContents::new(resource.text().unwrap_or_default(), resource.uri());
                if let Some(mime) = resource.mime_type() {
                    text_res = text_res.mime_type(mime.to_owned());
                }
                blocks.push(ContentBlock::Resource(EmbeddedResource::new(
                    EmbeddedResourceResource::TextResourceContents(text_res),
                )));
            }
            PromptResourceKind::ResourceLink => {
                let mut link =
                    ResourceLink::new(resource.name().unwrap_or(resource.uri()), resource.uri());
                if let Some(mime) = resource.mime_type() {
                    link = link.mime_type(mime.to_owned());
                }
                blocks.push(ContentBlock::ResourceLink(link));
            }
        }
    }
    for img in input.images.iter() {
        let mut image_block = ImageContent::new(img.data(), img.mime_type());
        if let Some(uri) = img.uri() {
            image_block = image_block.uri(uri.to_owned());
        }
        blocks.push(ContentBlock::Image(image_block));
    }

    let prompt_req = PromptRequest::new(input.native_session.native_session_id.clone(), blocks);
    let mut params = serde_json::to_value(&prompt_req).map_err(|err| {
        CoreError::Runtime(format!("failed to serialize ACP session/prompt: {err}"))
    })?;
    if let Some(ref traceparent) = input.traceparent
        && let Some(obj) = params.as_object_mut()
    {
        let meta_entry = obj
            .entry("_meta".to_owned())
            .or_insert_with(|| serde_json::json!({}));
        if let Some(meta_obj) = meta_entry.as_object_mut() {
            meta_obj.insert(
                "traceparent".to_owned(),
                Value::String(traceparent.as_str().to_owned()),
            );
        }
    }
    Ok(params)
}

pub(super) fn parse_prompt_stop_state(raw_resp: &Value) -> TurnState {
    match serde_json::from_value::<PromptResponse>(raw_resp.clone()) {
        Ok(parsed) => map_stop_reason(parsed.stop_reason),
        Err(_) => match raw_resp.get("stopReason").and_then(Value::as_str) {
            Some("end_turn" | "max_tokens" | "max_turn_requests") => TurnState::Completed,
            Some("cancelled") => TurnState::Cancelled,
            Some("refusal") => TurnState::Failed,
            _ => TurnState::Uncertain,
        },
    }
}

pub(super) fn to_acp_mcp_server(injection: &McpServerInjection) -> McpServer {
    match injection {
        McpServerInjection::LoopbackHttp {
            name,
            url,
            ephemeral_session_token,
        } => {
            let mut headers = Vec::new();
            if let Some(tok) = ephemeral_session_token {
                headers.push(HttpHeader::new(
                    "Authorization",
                    format!("Bearer {}", tok.expose_secret()),
                ));
            }
            McpServer::Http(McpServerHttp::new(name.clone(), url.clone()).headers(headers))
        }
        McpServerInjection::Stdio {
            name,
            command,
            args,
            env,
        } => {
            let env_vars: Vec<EnvVariable> = env
                .iter()
                .map(|(k, v)| EnvVariable::new(k.clone(), v.clone()))
                .collect();
            McpServer::Stdio(
                McpServerStdio::new(name.clone(), PathBuf::from(command))
                    .args(args.clone())
                    .env(env_vars),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn context_usage_is_bounded_and_scoped_to_the_active_session() {
        let mut usage = super::ContextUsage::default();
        usage.observe(&json!({"sessionId":"other","update":{"sessionUpdate":"usage_update","used":5,"size":10}}), "active");
        assert_eq!((usage.used, usage.size), (None, None));
        usage.observe(&json!({"sessionId":"active","update":{"sessionUpdate":"usage_update","used":0,"size":200000,"future":true}}), "active");
        assert_eq!((usage.used, usage.size), (Some(0), Some(200000)));
        usage.observe(&json!({"sessionId":"active","update":{"sessionUpdate":"usage_update","used":-1,"size":4294967296_u64}}), "active");
        assert_eq!((usage.used, usage.size), (Some(0), Some(200000)));
        let mut partial = super::ContextUsage::default();
        partial.observe(
            &json!({"sessionId":"active","update":{"sessionUpdate":"usage_update","used":12}}),
            "active",
        );
        assert_eq!((partial.used, partial.size), (Some(12), None));
    }

    #[test]
    fn handle_acp_session_update_preserves_structured_diff_and_locations() {
        let mut accumulated = String::new();
        let mut events = Vec::new();
        let mut sink = |ev: TurnEvent| events.push(ev);

        let tool_call_params = json!({
            "sessionId": "native-1",
            "update": {
                "sessionUpdate": "tool_call",
                "toolCallId": "edit-1",
                "title": "Edit src/lib.rs",
                "kind": "edit",
                "status": "in_progress",
                "locations": [{ "path": "/workspace/src/lib.rs", "line": 12 }],
                "content": [{
                    "type": "diff",
                    "path": "/workspace/src/lib.rs",
                    "oldText": "fn a() {}\n",
                    "newText": "pub fn a() {}\n"
                }]
            }
        });
        handle_acp_session_update(&tool_call_params, &mut accumulated, &mut sink);

        let tool_upd_params = json!({
            "sessionId": "native-1",
            "update": {
                "sessionUpdate": "tool_call_update",
                "toolCallId": "edit-1",
                "status": "completed",
                "locations": [{ "path": "/workspace/src/lib.rs", "line": 12 }],
                "content": [{
                    "type": "diff",
                    "path": "/workspace/src/lib.rs",
                    "oldText": "fn a() {}\n",
                    "newText": "pub fn a() {}\n"
                }]
            }
        });
        handle_acp_session_update(&tool_upd_params, &mut accumulated, &mut sink);

        assert!(matches!(
            events.first(),
            Some(TurnEvent::ToolCallStarted {
                call_id,
                locations,
                diff: Some(diff),
                ..
            }) if call_id == "edit-1"
                && locations.len() == 1
                && locations[0].path == "/workspace/src/lib.rs"
                && locations[0].line == Some(12)
                && diff.path == "/workspace/src/lib.rs"
                && diff.old_text.as_deref() == Some("fn a() {}\n")
                && diff.new_text == "pub fn a() {}\n"
        ));
        assert!(matches!(
            events.get(1),
            Some(TurnEvent::ToolCallUpdated {
                call_id,
                status: Some(ToolCallEventStatus::Completed),
                locations,
                diff: Some(diff),
                ..
            }) if call_id == "edit-1"
                && locations.len() == 1
                && diff.new_text == "pub fn a() {}\n"
        ));
    }
}
