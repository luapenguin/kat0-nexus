// SPDX-License-Identifier: AGPL-3.0-only

//! Turn-local Claude streaming events and reported token accounting.

use std::collections::{HashMap, HashSet};

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::redaction::StreamingRedactor;
use kat0_nexus_core::runtime::{ToolCallEventStatus, TurnEvent, TurnEventSink};
use kat0_nexus_core::session::{CacheTokenUsage, ContentHash};
use kat0_nexus_core::text::truncate_utf8;
use serde_json::Value;

use super::{ClaudeCodeAdapter, tools, wire};
use crate::adapters::common::classify_session_error;

const MAX_ITEMS: usize = 4_096;

pub(super) fn classify_error(
    adapter: &ClaudeCodeAdapter,
    subtype: &str,
    errors: Vec<String>,
    result: Option<String>,
) -> CoreError {
    let detail = errors
        .first()
        .map(String::as_str)
        .or(result.as_deref())
        .unwrap_or(subtype);
    let redacted = adapter.tracer.redact(detail);
    let detail = truncate_utf8(&redacted, 2048).to_owned();
    match subtype {
        "authentication_failed" => CoreError::RuntimeAuthRequired {
            runtime: adapter.id.to_string(),
            detail,
        },
        "rate_limit" | "billing_error" => CoreError::RuntimeQuotaExhausted {
            runtime: adapter.id.to_string(),
            detail,
        },
        "prompt_too_long" | "context_length_exceeded" => CoreError::RuntimeContextExceeded(detail),
        _ if [
            "prompt is too long",
            "context window exceeded",
            "context length exceeded",
        ]
        .iter()
        .any(|marker| detail.to_ascii_lowercase().contains(marker)) =>
        {
            CoreError::RuntimeContextExceeded(detail)
        }
        _ => classify_session_error(
            adapter.id.as_str(),
            CoreError::Runtime(detail),
            &[
                "no conversation found with session id",
                "session not found",
                "unknown session",
            ],
        ),
    }
}

pub(super) struct Events {
    pub(super) text: String,
    text_redactor: StreamingRedactor,
    saw_text: bool,
    pub(super) model: Option<String>,
    usage: HashMap<String, wire::Usage>,
    last_id: Option<String>,
    tools: HashSet<String>,
    streamed_blocks: HashSet<u64>,
    stream_owner: Option<String>,
    message_blocks: HashMap<String, Vec<(u8, ContentHash)>>,
}

impl Events {
    pub(super) fn new(adapter: &ClaudeCodeAdapter) -> Self {
        Self {
            text: String::new(),
            text_redactor: StreamingRedactor::new(
                adapter.tracer.shared_redactor().snapshot().as_ref().clone(),
            ),
            saw_text: false,
            model: None,
            usage: HashMap::new(),
            last_id: None,
            tools: HashSet::new(),
            streamed_blocks: HashSet::new(),
            stream_owner: None,
            message_blocks: HashMap::new(),
        }
    }

    pub(super) fn push_text(&mut self, text: &str, limit: usize, sink: &mut TurnEventSink) {
        self.saw_text |= !text.is_empty();
        let safe = self.text_redactor.push_chunk(text);
        self.retain_text(&safe, limit, sink);
    }

    pub(super) fn finish_text(
        &mut self,
        fallback: Option<&str>,
        limit: usize,
        sink: &mut TurnEventSink,
    ) {
        if !self.saw_text
            && let Some(text) = fallback
        {
            self.push_text(text, limit, sink);
        }
        let safe = self.text_redactor.finish();
        self.retain_text(&safe, limit, sink);
    }

    fn retain_text(&mut self, safe: &str, limit: usize, sink: &mut TurnEventSink) {
        let retained = truncate_utf8(safe, limit.saturating_sub(self.text.len()));
        if !retained.is_empty() {
            self.text.push_str(retained);
            sink(TurnEvent::TextDelta(retained.to_owned()));
        }
    }

    pub(super) fn stream(
        &mut self,
        event: &Value,
        adapter: &ClaudeCodeAdapter,
        sink: &mut TurnEventSink,
    ) {
        if event["type"] == "message_start" {
            self.streamed_blocks.clear();
            self.stream_owner = None;
        }
        if event["type"] != "content_block_delta" {
            return;
        }
        let delta = &event["delta"];
        let Some(index) = event["index"]
            .as_u64()
            .filter(|index| *index < MAX_ITEMS as u64)
        else {
            return;
        };
        if self.emit_text(delta, adapter, sink) {
            self.streamed_blocks.insert(index);
        }
    }

    fn emit_text(
        &mut self,
        block: &Value,
        adapter: &ClaudeCodeAdapter,
        sink: &mut TurnEventSink,
    ) -> bool {
        match block["type"].as_str() {
            Some("text_delta" | "text") => {
                if let Some(text) = block["text"].as_str() {
                    self.push_text(text, adapter.limits.max_message_bytes, sink);
                    return true;
                }
            }
            Some("thinking_delta" | "thinking") => {
                if let Some(thought) = block["thinking"].as_str() {
                    sink(TurnEvent::ThoughtDelta(thought.to_owned()));
                    return true;
                }
            }
            _ => {}
        }
        false
    }

    pub(super) fn assistant(
        &mut self,
        message: wire::Message,
        adapter: &ClaudeCodeAdapter,
        sink: &mut TurnEventSink,
    ) -> Result<(), CoreError> {
        let Some(id) = message.id.filter(|id| !id.is_empty() && id.len() <= 256) else {
            return Ok(());
        };
        if !self.usage.contains_key(&id) {
            if self.usage.len() == MAX_ITEMS {
                return Err(CoreError::BudgetExceeded {
                    requested: MAX_ITEMS + 1,
                    limit: MAX_ITEMS,
                });
            }
            self.last_id = Some(id.clone());
        }
        if let Some(model) = message
            .model
            .filter(|model| !model.is_empty() && model.len() <= 256)
        {
            self.model = Some(model);
        }
        let usage = self.usage.entry(id.clone()).or_default();
        usage.input_tokens = usage.input_tokens.max(message.usage.input_tokens);
        usage.cache_creation_input_tokens = usage
            .cache_creation_input_tokens
            .max(message.usage.cache_creation_input_tokens);
        usage.cache_read_input_tokens = usage
            .cache_read_input_tokens
            .max(message.usage.cache_read_input_tokens);
        // Reset streamed block indices when a new assistant message arrives without
        // an intervening `message_start` frame.
        if self.stream_owner.as_deref() != Some(id.as_str()) {
            if self.stream_owner.is_some() {
                self.streamed_blocks.clear();
            }
            self.stream_owner = Some(id.clone());
        }
        // Claude may emit either per-block assistant frames or cumulative snapshots
        // under the same message ID. With partial messages enabled, complete text
        // blocks serve as a fallback only for blocks not already streamed.
        let content = message.content.as_array().map_or(&[][..], Vec::as_slice);
        let fingerprints: Vec<_> = content.iter().map(block_fingerprint).collect();
        let (start_in_frame, first_logical_idx) = {
            let seen = self.message_blocks.entry(id).or_default();
            let is_cumulative = !seen.is_empty()
                && fingerprints.len() >= seen.len()
                && fingerprints[..seen.len()] == seen[..];
            let start = if is_cumulative { seen.len() } else { 0 };
            let logical = seen.len();
            let remaining_cap = MAX_ITEMS.saturating_sub(seen.len());
            seen.extend(fingerprints[start..].iter().take(remaining_cap).cloned());
            (start, logical)
        };
        for (offset, block) in content[start_in_frame..].iter().enumerate() {
            let logical_idx = first_logical_idx.saturating_add(offset);
            if block["type"] == "tool_use" {
                let (Some(id), Some(name)) = (block["id"].as_str(), block["name"].as_str()) else {
                    continue;
                };
                if id.len() <= 256
                    && self.tools.len() < MAX_ITEMS
                    && self.tools.insert(id.to_owned())
                {
                    sink(TurnEvent::ToolCallStarted {
                        call_id: adapter.tracer.redact(id),
                        title: truncate_utf8(&adapter.tracer.redact(name), 256).to_owned(),
                        kind: tools::event_kind(name),
                        status: ToolCallEventStatus::Pending,
                        locations: tools::locations(name, &block["input"], &adapter.tracer),
                        diff: None,
                    });
                }
            } else if !self.streamed_blocks.contains(&(logical_idx as u64)) {
                self.emit_text(block, adapter, sink);
            }
        }
        Ok(())
    }

    pub(super) fn tool_results(
        &self,
        message: wire::Message,
        adapter: &ClaudeCodeAdapter,
        sink: &mut TurnEventSink,
    ) {
        for block in message.content.as_array().into_iter().flatten() {
            if block["type"] != "tool_result" {
                continue;
            }
            let Some(id) = block["tool_use_id"]
                .as_str()
                .filter(|id| self.tools.contains(*id))
            else {
                continue;
            };
            let status = if block["is_error"] == true {
                ToolCallEventStatus::Failed
            } else {
                ToolCallEventStatus::Completed
            };
            let content = &block["content"];
            let output = content
                .as_str()
                .map(str::to_owned)
                .or_else(|| (!content.is_null()).then(|| content.to_string()));
            sink(TurnEvent::ToolCallUpdated {
                call_id: adapter.tracer.redact(id),
                title: None,
                kind: None,
                status: Some(status),
                output: output.map(|s| {
                    truncate_utf8(
                        &adapter.tracer.redact(&s),
                        adapter.limits.max_tool_output_bytes,
                    )
                    .to_owned()
                }),
                locations: Vec::new(),
                diff: None,
            });
        }
    }

    pub(super) fn reported_usage(&self) -> (Option<u64>, Option<CacheTokenUsage>, Option<u64>) {
        fn sum(values: impl Iterator<Item = Option<u64>>) -> Option<u64> {
            values.flatten().reduce(u64::saturating_add)
        }
        let input = sum(self.usage.values().map(|u| u.input_tokens));
        let cache = CacheTokenUsage::from_counts(
            sum(self.usage.values().map(|u| u.cache_creation_input_tokens)),
            sum(self.usage.values().map(|u| u.cache_read_input_tokens)),
        );
        let used = self
            .last_id
            .as_ref()
            .and_then(|id| self.usage.get(id))
            .and_then(|u| {
                sum([
                    u.input_tokens,
                    u.cache_creation_input_tokens,
                    u.cache_read_input_tokens,
                ]
                .into_iter())
            });
        (input, cache, used)
    }
}

fn block_fingerprint(block: &Value) -> (u8, ContentHash) {
    match block["type"].as_str() {
        Some("text" | "text_delta") => (
            1,
            ContentHash::from_bytes(block["text"].as_str().unwrap_or_default().as_bytes()),
        ),
        Some("thinking" | "thinking_delta") => (
            2,
            ContentHash::from_bytes(block["thinking"].as_str().unwrap_or_default().as_bytes()),
        ),
        Some("tool_use") => (
            3,
            ContentHash::from_bytes(block["id"].as_str().unwrap_or_default().as_bytes()),
        ),
        _ => (0, ContentHash::from_bytes(block.to_string().as_bytes())),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use kat0_nexus_core::config::{AgentConfig, PayloadLimits, RuntimeType};
    use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
    use kat0_nexus_core::session::RuntimeId;
    use serde_json::json;

    use super::*;
    use crate::jsonrpc::TurnTimeouts;

    fn test_adapter() -> Result<ClaudeCodeAdapter, CoreError> {
        Ok(ClaudeCodeAdapter::new(
            RuntimeId::new("claude")?,
            AgentConfig {
                enabled: true,
                runtime_type: RuntimeType::ClaudeCode,
                command: "claude".to_owned(),
                args: Vec::new(),
                discover_models: true,
            },
            PayloadLimits::default(),
            WireTracer::new(false, 512, SecretRedactor::default())?,
            TurnTimeouts::new(Duration::from_secs(5), Duration::from_secs(10)),
            super::super::ClaudeLaunchOptions {
                blocked_env_vars: Vec::new(),
                config_override: None,
                mcp_mode: kat0_nexus_core::config::McpAccessMode::LocalBroker,
                use_sdk_broker: false,
            },
        ))
    }

    #[test]
    fn assistant_frames_deduplicate_cumulative_and_emit_unstreamed_blocks() -> Result<(), CoreError>
    {
        let adapter = test_adapter()?;
        let mut events = Events::new(&adapter);
        let captured = Arc::new(Mutex::new(Vec::new()));
        let out = Arc::clone(&captured);
        let mut sink: TurnEventSink = Box::new(move |event| {
            if let Ok(mut list) = out.lock() {
                list.push(event);
            }
        });

        // Partial streaming: block 0 (thinking) streamed, block 1 (text) arrives only in a second assistant frame.
        events.stream(&json!({"type": "message_start"}), &adapter, &mut sink);
        events.stream(
            &json!({"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "plan"}}),
            &adapter,
            &mut sink,
        );
        events.assistant(
            wire::Message {
                id: Some("m1".to_owned()),
                model: Some("claude-sonnet".to_owned()),
                usage: wire::Usage::default(),
                content: json!([{"type": "thinking", "thinking": "plan"}]),
            },
            &adapter,
            &mut sink,
        )?;
        events.assistant(
            wire::Message {
                id: Some("m1".to_owned()),
                model: None,
                usage: wire::Usage::default(),
                content: json!([{"type": "text", "text": "Hello"}]),
            },
            &adapter,
            &mut sink,
        )?;

        // New message without intervening message_start, delivered cumulatively twice.
        events.assistant(
            wire::Message {
                id: Some("m2".to_owned()),
                model: None,
                usage: wire::Usage::default(),
                content: json!([{"type": "text", "text": " world"}]),
            },
            &adapter,
            &mut sink,
        )?;
        events.assistant(
            wire::Message {
                id: Some("m2".to_owned()),
                model: None,
                usage: wire::Usage::default(),
                content: json!([
                    {"type": "text", "text": " world"},
                    {"type": "tool_use", "id": "t1", "name": "Read", "input": {"file_path": "src/lib.rs", "offset": 12}},
                    {"type": "tool_use", "id": "t2", "name": "Grep", "input": {"path": "src", "offset": 5}}
                ]),
            },
            &adapter,
            &mut sink,
        )?;
        events.finish_text(None, adapter.limits.max_message_bytes, &mut sink);

        assert_eq!(events.text, "Hello world");
        assert_eq!(events.model.as_deref(), Some("claude-sonnet"));
        let recorded = captured
            .lock()
            .map_err(|_| CoreError::Runtime("lock poisoned".to_owned()))?;
        assert_eq!(
            recorded
                .iter()
                .filter(|evt| matches!(evt, TurnEvent::ThoughtDelta(_)))
                .count(),
            1
        );
        let started: Vec<_> = recorded
            .iter()
            .filter_map(|evt| match evt {
                TurnEvent::ToolCallStarted {
                    call_id, locations, ..
                } => Some((call_id.as_str(), locations)),
                _ => None,
            })
            .collect();
        assert_eq!(started.len(), 2);
        assert_eq!(started[0].0, "t1");
        assert_eq!(started[0].1.len(), 1);
        assert_eq!(started[0].1[0].path, "src/lib.rs");
        assert_eq!(started[0].1[0].line, Some(12));
        assert_eq!(started[1].0, "t2");
        assert_eq!(started[1].1.len(), 1);
        assert_eq!(started[1].1[0].path, "src");
        assert_eq!(started[1].1[0].line, None);
        Ok(())
    }
}
