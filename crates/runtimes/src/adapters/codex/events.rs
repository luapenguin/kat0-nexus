// SPDX-License-Identifier: AGPL-3.0-only

//! Streaming notification parsers for `codex app-server`.

use kat0_nexus_core::runtime::{
    PlanStep, PlanStepPriority, ToolCallEventKind, ToolCallEventStatus, ToolDiff, ToolLocation,
    TurnEvent,
};
use kat0_nexus_core::session::{TaskStatus, TurnState};
use serde_json::Value;

use crate::adapters::common::extract_string_field;

pub(super) fn handle_codex_notification(
    method: &str,
    params: &Value,
    accumulated: &mut String,
    completion: &mut Option<(TurnState, Option<u64>, Option<u64>)>,
    sink: &mut dyn FnMut(TurnEvent),
) {
    if handle_delta_notification(method, params, accumulated, sink) {
        return;
    }
    if handle_item_notification(method, params, sink) {
        return;
    }
    handle_turn_lifecycle_notification(method, params, completion, sink);
}

fn handle_delta_notification(
    method: &str,
    params: &Value,
    accumulated: &mut String,
    sink: &mut dyn FnMut(TurnEvent),
) -> bool {
    match method {
        "item/agentMessage/delta" | "turn/delta" | "agent_message_delta" => {
            if let Some(delta) = extract_string_field(params, &["delta", "text", "content"])
                && !delta.is_empty()
            {
                accumulated.push_str(&delta);
                sink(TurnEvent::TextDelta(delta));
            }
            true
        }
        "item/reasoning/delta"
        | "item/reasoning/summaryTextDelta"
        | "item/reasoning/textDelta"
        | "reasoning/delta" => {
            if let Some(delta) = extract_string_field(params, &["delta", "text", "summary"])
                && !delta.is_empty()
            {
                sink(TurnEvent::ThoughtDelta(delta));
            }
            true
        }
        "item/commandExecution/outputDelta"
        | "commandExecution/outputDelta"
        | "item/command/outputDelta" => {
            if let Some(delta) = extract_string_field(params, &["delta", "output", "text"])
                && !delta.is_empty()
            {
                let call_id = extract_string_field(params, &["itemId", "callId", "id"])
                    .unwrap_or_else(|| "codex-commandExecution".to_owned());
                let terminal_id = format!("term-{call_id}");
                sink(TurnEvent::TerminalOutputDelta {
                    call_id,
                    terminal_id,
                    chunk: delta,
                });
            }
            true
        }
        _ => false,
    }
}

fn handle_item_notification(method: &str, params: &Value, sink: &mut dyn FnMut(TurnEvent)) -> bool {
    match method {
        "item/started" => {
            if let Some(ev) = parse_codex_tool_started(params) {
                sink(ev);
            }
            true
        }
        "item/completed" => {
            if let Some(exit_ev) = parse_codex_terminal_exited(params) {
                sink(exit_ev);
            }
            if let Some(ev) = parse_codex_tool_completed(params) {
                sink(ev);
            }
            true
        }
        _ => false,
    }
}

fn handle_turn_lifecycle_notification(
    method: &str,
    params: &Value,
    completion: &mut Option<(TurnState, Option<u64>, Option<u64>)>,
    sink: &mut dyn FnMut(TurnEvent),
) {
    match method {
        "turn/plan/updated" => {
            if let Some(steps) = parse_codex_plan_steps(params) {
                sink(TurnEvent::PlanUpdated(steps));
            }
        }
        "turn/completed" => {
            *completion = Some(parse_turn_completed(params));
        }
        "turn/cancelled" => {
            *completion = Some((TurnState::Cancelled, None, None));
        }
        "turn/failed" => {
            *completion = Some((TurnState::Failed, None, None));
        }
        _ => {}
    }
}

fn parse_turn_completed(params: &Value) -> (TurnState, Option<u64>, Option<u64>) {
    let status = extract_string_field(params, &["status"])
        .or_else(|| {
            params
                .get("turn")
                .and_then(|t| extract_string_field(t, &["status"]))
        })
        .unwrap_or_else(|| "completed".to_owned());
    let state = match status.to_ascii_lowercase().as_str() {
        "completed" | "success" | "ok" => TurnState::Completed,
        "cancelled" | "canceled" | "interrupted" => TurnState::Cancelled,
        "failed" | "error" => TurnState::Failed,
        _ => TurnState::Uncertain,
    };
    let (real_in, real_out) = extract_usage(params);
    (state, real_in, real_out)
}

fn parse_codex_tool_started(params: &Value) -> Option<TurnEvent> {
    let item = params.get("item").unwrap_or(params);
    let item_type = extract_string_field(item, &["type"])?;
    let (kind, title) = match item_type.as_str() {
        "commandExecution" => {
            let cmd = extract_string_field(item, &["command"]).unwrap_or_else(|| "command".into());
            (ToolCallEventKind::Execute, format!("Execute: {cmd}"))
        }
        "fileChange" => {
            let path = extract_string_field(item, &["path"])
                .or_else(|| {
                    item.get("changes")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first())
                        .and_then(|c| extract_string_field(c, &["path"]))
                })
                .unwrap_or_else(|| "files".into());
            (ToolCallEventKind::Edit, format!("Edit: {path}"))
        }
        "mcpToolCall" => {
            let tool =
                extract_string_field(item, &["tool", "name"]).unwrap_or_else(|| "mcp_tool".into());
            let title = match extract_string_field(item, &["server"]) {
                Some(srv) => format!("MCP {srv}/{tool}"),
                None => format!("MCP {tool}"),
            };
            (ToolCallEventKind::Other, title)
        }
        "webSearch" => {
            let query = extract_string_field(item, &["query"]).unwrap_or_else(|| "web".into());
            (ToolCallEventKind::Fetch, format!("Search: {query}"))
        }
        _ => return None,
    };
    let (locations, diff) = if item_type == "fileChange" {
        extract_codex_file_change_details(item)
    } else {
        (Vec::new(), None)
    };
    let call_id = extract_string_field(item, &["id", "callId"])
        .unwrap_or_else(|| format!("codex-{item_type}"));
    Some(TurnEvent::ToolCallStarted {
        call_id,
        title,
        kind,
        status: ToolCallEventStatus::InProgress,
        locations,
        diff,
    })
}

fn parse_codex_terminal_exited(params: &Value) -> Option<TurnEvent> {
    let item = params.get("item").unwrap_or(params);
    let item_type = extract_string_field(item, &["type"])?;
    if item_type != "commandExecution" {
        return None;
    }
    let call_id = extract_string_field(item, &["id", "callId"])
        .unwrap_or_else(|| "codex-commandExecution".to_owned());
    let exit_code = item
        .get("exitCode")
        .and_then(Value::as_i64)
        .and_then(|code| i32::try_from(code).ok());
    Some(TurnEvent::TerminalExited {
        terminal_id: format!("term-{call_id}"),
        call_id,
        exit_code,
        truncated: false,
    })
}

fn parse_codex_tool_completed(params: &Value) -> Option<TurnEvent> {
    let item = params.get("item").unwrap_or(params);
    let item_type = extract_string_field(item, &["type"])?;
    if !matches!(
        item_type.as_str(),
        "commandExecution" | "fileChange" | "mcpToolCall" | "webSearch"
    ) {
        return None;
    }
    let call_id = extract_string_field(item, &["id", "callId"])
        .unwrap_or_else(|| format!("codex-{item_type}"));
    let exit_failed = item
        .get("exitCode")
        .and_then(Value::as_i64)
        .is_some_and(|code| code != 0);
    let status_failed = extract_string_field(item, &["status"]).is_some_and(|s| {
        matches!(
            s.to_ascii_lowercase().as_str(),
            "failed" | "error" | "declined"
        )
    });
    let status = if exit_failed || status_failed {
        ToolCallEventStatus::Failed
    } else {
        ToolCallEventStatus::Completed
    };
    let output = extract_string_field(item, &["aggregatedOutput", "output", "error"]);
    let (locations, diff) = if item_type == "fileChange" {
        extract_codex_file_change_details(item)
    } else {
        (Vec::new(), None)
    };
    Some(TurnEvent::ToolCallUpdated {
        call_id,
        title: None,
        kind: None,
        status: Some(status),
        output,
        locations,
        diff,
    })
}

fn collect_single_file_change(
    entry: &Value,
    locations: &mut Vec<ToolLocation>,
    diff: &mut Option<ToolDiff>,
) {
    let Some(path) = extract_string_field(entry, &["path", "filePath"]) else {
        return;
    };
    let line = entry
        .get("line")
        .or_else(|| entry.get("startLine"))
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    locations.push(ToolLocation {
        path: path.clone(),
        line,
    });
    if diff.is_none()
        && let Some(new_text) = extract_string_field(
            entry,
            &["newText", "after", "updatedContent", "content", "diff"],
        )
    {
        let old_text = extract_string_field(entry, &["oldText", "before", "originalContent"]);
        *diff = Some(ToolDiff {
            path,
            old_text,
            new_text,
        });
    }
}

fn extract_codex_file_change_details(item: &Value) -> (Vec<ToolLocation>, Option<ToolDiff>) {
    let mut locations = Vec::new();
    let mut diff = None;

    if let Some(changes) = item.get("changes").and_then(Value::as_array) {
        for change in changes {
            collect_single_file_change(change, &mut locations, &mut diff);
        }
    }
    if locations.is_empty() {
        collect_single_file_change(item, &mut locations, &mut diff);
    }

    (locations, diff)
}

fn parse_codex_plan_steps(params: &Value) -> Option<Vec<PlanStep>> {
    let entries = params.get("plan").and_then(Value::as_array)?;
    let mut steps = Vec::with_capacity(entries.len());
    for entry in entries {
        let Some(content) = extract_string_field(entry, &["step", "content", "title"]) else {
            continue;
        };
        let status_raw = extract_string_field(entry, &["status"]).unwrap_or_default();
        let status = match status_raw.to_ascii_lowercase().as_str() {
            "completed" | "done" => TaskStatus::Completed,
            "in_progress" | "inprogress" => TaskStatus::InProgress,
            "blocked" | "failed" => TaskStatus::Blocked,
            _ => TaskStatus::Pending,
        };
        steps.push(PlanStep {
            content,
            priority: PlanStepPriority::Medium,
            status,
        });
    }
    Some(steps)
}

pub(super) fn extract_codex_model(value: &Value) -> Option<String> {
    extract_string_field(value, &["model"]).or_else(|| {
        value
            .get("turn")
            .and_then(|t| extract_string_field(t, &["model"]))
    })
}

pub(super) fn extract_usage(value: &Value) -> (Option<u64>, Option<u64>) {
    let usage = value.get("usage").unwrap_or(value);
    let input = usage
        .get("inputTokens")
        .or_else(|| usage.get("input_tokens"))
        .and_then(Value::as_u64);
    let output = usage
        .get("outputTokens")
        .or_else(|| usage.get("output_tokens"))
        .and_then(Value::as_u64);
    (input, output)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn codex_notification_parser_emits_thoughts_tools_and_plan() {
        let mut accumulated = String::new();
        let mut completion = None;
        let mut events: Vec<TurnEvent> = Vec::new();
        let mut sink = |ev: TurnEvent| events.push(ev);

        handle_codex_notification(
            "item/reasoning/delta",
            &json!({ "delta": "Checking SQLite FTS5 filter..." }),
            &mut accumulated,
            &mut completion,
            &mut sink,
        );
        handle_codex_notification(
            "item/started",
            &json!({ "item": { "id": "cmd-1", "type": "commandExecution", "command": "cargo test" } }),
            &mut accumulated,
            &mut completion,
            &mut sink,
        );
        handle_codex_notification(
            "item/commandExecution/outputDelta",
            &json!({ "itemId": "cmd-1", "delta": "running 1 test...\n" }),
            &mut accumulated,
            &mut completion,
            &mut sink,
        );
        handle_codex_notification(
            "item/completed",
            &json!({ "item": { "id": "cmd-1", "type": "commandExecution", "exitCode": 101, "aggregatedOutput": "test failed" } }),
            &mut accumulated,
            &mut completion,
            &mut sink,
        );
        handle_codex_notification(
            "turn/plan/updated",
            &json!({
                "plan": [
                    { "step": "Fix FTS5 filter", "status": "completed" },
                    { "step": "Run pipeline", "status": "in_progress" }
                ]
            }),
            &mut accumulated,
            &mut completion,
            &mut sink,
        );

        assert!(matches!(
            events.first(),
            Some(TurnEvent::ThoughtDelta(t)) if t.contains("FTS5")
        ));
        assert!(matches!(
            events.get(1),
            Some(TurnEvent::ToolCallStarted {
                call_id,
                kind: ToolCallEventKind::Execute,
                status: ToolCallEventStatus::InProgress,
                ..
            }) if call_id == "cmd-1"
        ));
        assert!(matches!(
            events.get(2),
            Some(TurnEvent::TerminalOutputDelta {
                call_id,
                terminal_id,
                chunk,
            }) if call_id == "cmd-1" && terminal_id == "term-cmd-1" && chunk.contains("running 1 test")
        ));
        assert!(matches!(
            events.get(3),
            Some(TurnEvent::TerminalExited {
                call_id,
                exit_code: Some(101),
                ..
            }) if call_id == "cmd-1"
        ));
        assert!(matches!(
            events.get(4),
            Some(TurnEvent::ToolCallUpdated {
                call_id,
                status: Some(ToolCallEventStatus::Failed),
                output: Some(out),
                ..
            }) if call_id == "cmd-1" && out == "test failed"
        ));
        assert!(matches!(
            events.get(5),
            Some(TurnEvent::PlanUpdated(steps))
                if steps.len() == 2
                    && steps[0].status == TaskStatus::Completed
                    && steps[1].status == TaskStatus::InProgress
        ));
    }

    #[test]
    fn parse_codex_file_change_extracts_locations_and_structured_diff() {
        let mut accumulated = String::new();
        let mut completion = None;
        let mut events = Vec::new();
        let mut sink = |ev: TurnEvent| events.push(ev);

        handle_codex_notification(
            "item/completed",
            &json!({
                "item": {
                    "id": "fc-42",
                    "type": "fileChange",
                    "status": "completed",
                    "changes": [
                        {
                            "path": "/workspace/src/main.rs",
                            "line": 7,
                            "oldText": "fn main() {}\n",
                            "newText": "fn main() { println!(\"ok\"); }\n"
                        }
                    ]
                }
            }),
            &mut accumulated,
            &mut completion,
            &mut sink,
        );

        assert!(matches!(
            events.first(),
            Some(TurnEvent::ToolCallUpdated {
                call_id,
                status: Some(ToolCallEventStatus::Completed),
                locations,
                diff: Some(diff),
                ..
            }) if call_id == "fc-42"
                && locations.len() == 1
                && locations[0].path == "/workspace/src/main.rs"
                && locations[0].line == Some(7)
                && diff.path == "/workspace/src/main.rs"
                && diff.old_text.as_deref() == Some("fn main() {}\n")
                && diff.new_text == "fn main() { println!(\"ok\"); }\n"
        ));
    }
}
