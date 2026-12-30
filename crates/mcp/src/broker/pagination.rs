// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded session recall and chunked payload retrieval.

use std::sync::atomic::Ordering;

use kat0_nexus_core::config::MAX_TOOL_OUTPUT_BYTES_CAP;
use kat0_nexus_core::mcp::format_untrusted_mcp_output;
use kat0_nexus_core::session::ContentHash;
use rmcp::model::{CallToolResponse, CallToolResult, ContentBlock, ErrorData};
use serde_json::{Map, Value, json};

use crate::output::redact_async;
use crate::{RESOLVE_PAYLOAD_REF_TOOL, SESSION_RECALL_TOOL};

use super::{BrokerSessionBinding, McpBrokerService};
use kat0_nexus_core::text::truncate_utf8;

const MAX_UTF8_CHAR_BYTES: usize = 4;

impl McpBrokerService {
    pub(super) async fn handle_session_recall(
        &self,
        arguments: Option<Map<String, Value>>,
        explicit_binding: Option<&BrokerSessionBinding>,
    ) -> Result<CallToolResponse, ErrorData> {
        if self.revoked.load(Ordering::Acquire) {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text(
                    "MCP access has been centrally revoked for this session; tool call denied.",
                ),
            ])));
        }

        let Some(store) = &self.recall_store else {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text("session_recall unavailable: no local session store attached."),
            ])));
        };
        let Some(session_id) = Self::resolve_session_id(explicit_binding) else {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text("session_recall denied: no active session bound to broker."),
            ])));
        };

        let Some(query) = arguments
            .as_ref()
            .and_then(|m| m.get("query"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(ErrorData::invalid_params(
                "missing required non-empty string parameter 'query'",
                None,
            ));
        };
        let bounded_query = truncate_utf8(query, 1024).to_owned();
        let limit = arguments
            .as_ref()
            .and_then(|m| m.get("limit"))
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(5)
            .clamp(1, 10);

        let events = match store
            .search_events(session_id.clone(), bounded_query, limit, None)
            .await
        {
            Ok(ev) => ev,
            Err(err) => {
                let redacted = self.redact_str(&format!("session_recall query error: {err}"));
                return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                    ContentBlock::text(redacted),
                ])));
            }
        };

        let mut items = Vec::with_capacity(events.len());
        for ev in events {
            let safe_content = self.redact_str(&ev.content);
            items.push(json!({
                "event_id": ev.event_id.0,
                "kind": ev.kind.as_str(),
                "criticality": ev.criticality.as_str(),
                "runtime_id": ev.runtime_id.as_str(),
                "model_id": ev.model_id,
                "created_at_ms": ev.created_at_ms,
                "content": safe_content,
            }));
        }

        let raw_json = serde_json::to_string_pretty(&json!({
            "session_id": session_id.as_str(),
            "match_count": items.len(),
            "events": items,
        }))
        .unwrap_or_else(|_| "{\"events\":[]}".to_owned());

        let max_bytes = self.config.limits.max_tool_output_bytes;
        let bounded = if raw_json.len() > max_bytes {
            let truncated = truncate_utf8(&raw_json, max_bytes);
            format!("{truncated}\n[truncated to {max_bytes} bytes by kat0-nexus payload limits]")
        } else {
            raw_json
        };

        let framed = format_untrusted_mcp_output("kat0-nexus", SESSION_RECALL_TOOL, &bounded);
        Ok(CallToolResponse::Complete(CallToolResult::success(vec![
            ContentBlock::text(framed),
        ])))
    }

    pub(super) async fn handle_resolve_payload_ref(
        &self,
        arguments: Option<Map<String, Value>>,
        explicit_binding: Option<&BrokerSessionBinding>,
    ) -> Result<CallToolResponse, ErrorData> {
        if self.revoked.load(Ordering::Acquire) {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text(
                    "MCP access has been centrally revoked for this session; tool call denied.",
                ),
            ])));
        }

        let Some(store) = &self.recall_store else {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text(
                    "resolve_payload_ref unavailable: no local session store attached.",
                ),
            ])));
        };
        let Some(session_id) = Self::resolve_session_id(explicit_binding) else {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text(
                    "resolve_payload_ref denied: no active session bound to broker.",
                ),
            ])));
        };

        let Some(raw_hash) = arguments
            .as_ref()
            .and_then(|m| m.get("blob_hash"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(ErrorData::invalid_params(
                "missing required non-empty string parameter 'blob_hash'",
                None,
            ));
        };
        let stripped = raw_hash.strip_prefix("payload_ref:").unwrap_or(raw_hash);
        let hash = match ContentHash::from_hex(stripped) {
            Ok(h) => h,
            Err(err) => {
                return Err(ErrorData::invalid_params(
                    format!("invalid 'blob_hash': {err}"),
                    None,
                ));
            }
        };

        // Strict per-session isolation: refuse blobs not referenced by the active session.
        let allowed = match store
            .session_references_blob(session_id.clone(), hash.clone())
            .await
        {
            Ok(v) => v,
            Err(err) => {
                let redacted =
                    self.redact_str(&format!("resolve_payload_ref authorization error: {err}"));
                return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                    ContentBlock::text(redacted),
                ])));
            }
        };
        if !allowed {
            return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text(format!(
                    "access denied: payload_ref '{}' is not referenced by the active session",
                    hash.as_str()
                )),
            ])));
        }

        let blob = match store.get_payload_blob(hash.clone()).await {
            Ok(Some(b)) => b,
            Ok(None) => {
                return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                    ContentBlock::text(format!(
                        "payload_ref '{}' not found in local store",
                        hash.as_str()
                    )),
                ])));
            }
            Err(err) => {
                let redacted = self.redact_str(&format!("resolve_payload_ref read error: {err}"));
                return Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                    ContentBlock::text(redacted),
                ])));
            }
        };

        let raw_text = String::from_utf8(blob.content_bytes)
            .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned());
        let redacted_content = redact_async(self.redactor.snapshot(), raw_text).await;
        // A window must fit any character, or pagination could never advance.
        let limit_cap = self
            .config
            .limits
            .max_tool_output_bytes
            .clamp(MAX_UTF8_CHAR_BYTES, MAX_TOOL_OUTPUT_BYTES_CAP);
        let requested_max = arguments
            .as_ref()
            .and_then(|m| m.get("max_bytes"))
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(limit_cap)
            .clamp(1, limit_cap);
        let offset = arguments
            .as_ref()
            .and_then(|m| m.get("offset"))
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0);

        let (slice, start_byte, end_byte) =
            slice_utf8_window(&redacted_content, offset, requested_max).map_err(|min_bytes| {
                ErrorData::invalid_params(
                    format!("'max_bytes' must be at least {min_bytes} at offset {offset}"),
                    None,
                )
            })?;
        let has_more = end_byte < redacted_content.len();
        let body = format!(
            "payload_ref:{} total_bytes={} slice={}..{} has_more={}\n{}",
            hash.as_str(),
            redacted_content.len(),
            start_byte,
            end_byte,
            has_more,
            slice
        );
        let bounded = truncate_utf8(&body, limit_cap.saturating_add(256));
        let framed = format_untrusted_mcp_output("kat0-nexus", RESOLVE_PAYLOAD_REF_TOOL, bounded);
        Ok(CallToolResponse::Complete(CallToolResult::success(vec![
            ContentBlock::text(framed),
        ])))
    }
}

/// Returns the slice of at most `max_bytes` starting at the first character at or
/// after `offset`, with its bounds.
///
/// Fails with the minimum `max_bytes` when the next character does not fit, so a
/// successful window always advances until the end of `input`.
fn slice_utf8_window(
    input: &str,
    offset: usize,
    max_bytes: usize,
) -> Result<(&str, usize, usize), usize> {
    let mut start = offset.min(input.len());
    while !input.is_char_boundary(start) {
        start += 1;
    }
    let tail = &input[start..];
    let slice = truncate_utf8(tail, max_bytes);
    if slice.is_empty()
        && let Some(next) = tail.chars().next()
    {
        return Err(next.len_utf8());
    }
    Ok((slice, start, start + slice.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_window_advances_or_reports_the_bytes_it_needs() {
        assert_eq!(slice_utf8_window("é", 0, 1), Err(2));
        assert_eq!(slice_utf8_window("🚀", 0, 1), Err(4));
        assert_eq!(slice_utf8_window("", 0, 1), Ok(("", 0, 0)));
        assert_eq!(slice_utf8_window("é", 9, 1), Ok(("", 2, 2)));

        let text = "aé🚀z";
        let (mut offset, mut rebuilt) = (0, String::new());
        while offset < text.len() {
            let Ok((slice, start, end)) = slice_utf8_window(text, offset, 4) else {
                unreachable!("four bytes fit any character");
            };
            assert!(end > start);
            rebuilt.push_str(slice);
            offset = end;
        }
        assert_eq!(rebuilt, text);
    }
}
