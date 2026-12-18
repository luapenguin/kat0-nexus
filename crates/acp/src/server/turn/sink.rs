// SPDX-License-Identifier: AGPL-3.0-only

//! Streaming turn event sink, activity summary tracker, and ACP tool/plan/diff
//! notification mappers.

use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use agent_client_protocol::v1::schema::{
    ContentBlock, ContentChunk, Diff, Plan, PlanEntry, PlanEntryPriority, PlanEntryStatus,
    SessionId as AcpSessionId, SessionNotification, SessionUpdate, TextContent, ToolCall,
    ToolCallContent, ToolCallLocation, ToolCallStatus, ToolCallUpdate, ToolCallUpdateFields,
    ToolKind,
};
use kat0_nexus_core::capabilities::NegotiatedClientCapabilities;
use kat0_nexus_core::config::PayloadLimits;
use kat0_nexus_core::jsonrpc::build_notification;
use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
use kat0_nexus_core::redaction::SecretRedactor;
use kat0_nexus_core::runtime::{
    PlanStep, PlanStepPriority, ToolCallEventKind, ToolCallEventStatus, ToolDiff, ToolLocation,
    TurnEvent, TurnEventSink,
};
use kat0_nexus_core::session::{SessionId, TaskStatus};
use serde_json::Value;
use tokio::sync::mpsc;

use crate::fs_bridge::resolve_contained_workspace_path;
use crate::terminal_stream::AgentTerminalStreamer;

use super::super::prompt_content::truncate_utf8;

/// Maximum UTF-8 byte length for synthesized blocked task titles and tool output previews.
pub(super) const MAX_COMPACT_PREVIEW_BYTES: usize = 160;
/// Maximum UTF-8 byte length for persisted per-turn tool activity summaries.
const MAX_TOOL_SUMMARY_BYTES: usize = 1_536;
/// Maximum number of tool activity records retained per turn for structured summaries.
const MAX_TRACKED_TOOLS_PER_TURN: usize = 32;

#[derive(Debug, Clone)]
struct RecordedToolActivity {
    call_id: String,
    title: String,
    status: ToolCallEventStatus,
    output_preview: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub(super) struct TurnActivitySnapshot {
    pub(super) latest_plan: Option<Vec<PlanStep>>,
    tools: Vec<RecordedToolActivity>,
}

impl TurnActivitySnapshot {
    pub(super) fn render_tool_summary(&self) -> Option<(String, bool)> {
        if self.tools.is_empty() {
            return None;
        }
        let mut had_failure = false;
        let mut lines = Vec::with_capacity(self.tools.len() + 1);
        lines.push("Turn tool activity summary:".to_owned());
        for tool in &self.tools {
            let status_tag = match tool.status {
                ToolCallEventStatus::Pending => "pending",
                ToolCallEventStatus::InProgress => "in_progress",
                ToolCallEventStatus::Completed => "completed",
                ToolCallEventStatus::Failed => {
                    had_failure = true;
                    "failed"
                }
            };
            match &tool.output_preview {
                Some(preview) if !preview.is_empty() => {
                    lines.push(format!("- [{status_tag}] {} :: {preview}", tool.title));
                }
                _ => {
                    lines.push(format!("- [{status_tag}] {}", tool.title));
                }
            }
        }
        let joined = lines.join("\n");
        Some((
            truncate_utf8(&joined, MAX_TOOL_SUMMARY_BYTES).to_owned(),
            had_failure,
        ))
    }
}

#[derive(Debug, Default, Clone)]
pub(super) struct TurnActivityTracker {
    inner: Arc<StdMutex<TurnActivitySnapshot>>,
}

impl TurnActivityTracker {
    fn record_tool_started(&self, call_id: String, title: String, status: ToolCallEventStatus) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = guard.tools.iter_mut().find(|t| t.call_id == call_id) {
            existing.title = title;
            existing.status = status;
            return;
        }
        if guard.tools.len() < MAX_TRACKED_TOOLS_PER_TURN {
            guard.tools.push(RecordedToolActivity {
                call_id,
                title,
                status,
                output_preview: None,
            });
        }
    }

    fn record_tool_updated(
        &self,
        call_id: &str,
        title: Option<&str>,
        status: Option<ToolCallEventStatus>,
        output: Option<&str>,
    ) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let preview = output.map(|o| {
            let single = o.replace(['\r', '\n'], " ");
            truncate_utf8(single.trim(), MAX_COMPACT_PREVIEW_BYTES).to_owned()
        });
        if let Some(existing) = guard.tools.iter_mut().find(|t| t.call_id == call_id) {
            if let Some(t) = title {
                existing.title = t.to_owned();
            }
            if let Some(s) = status {
                existing.status = s;
            }
            if let Some(p) = preview
                && !p.is_empty()
            {
                existing.output_preview = Some(p);
            }
        } else if guard.tools.len() < MAX_TRACKED_TOOLS_PER_TURN {
            guard.tools.push(RecordedToolActivity {
                call_id: call_id.to_owned(),
                title: title.unwrap_or("tool").to_owned(),
                status: status.unwrap_or(ToolCallEventStatus::InProgress),
                output_preview: preview.filter(|p| !p.is_empty()),
            });
        }
    }

    fn record_plan(&self, steps: Vec<PlanStep>) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.latest_plan = Some(steps);
    }

    pub(super) fn snapshot(&self) -> TurnActivitySnapshot {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

pub(super) struct TurnSinkContext<'a> {
    pub(super) caps: NegotiatedClientCapabilities,
    pub(super) out_tx: &'a mpsc::Sender<Value>,
    pub(super) session_id: &'a SessionId,
    pub(super) cwd: &'a CanonicalWorkspaceRoot,
    pub(super) limits: PayloadLimits,
    pub(super) redactor: &'a SecretRedactor,
    pub(super) tracker: &'a TurnActivityTracker,
    pub(super) message_id: String,
}

pub(super) fn make_turn_sink(ctx: TurnSinkContext<'_>) -> TurnEventSink {
    let TurnSinkContext {
        caps,
        out_tx,
        session_id,
        cwd,
        limits,
        redactor,
        tracker,
        message_id,
    } = ctx;
    let chunk_tx = out_tx.clone();
    let acp_session_id = AcpSessionId::new(session_id.as_str());
    let sink_cwd = cwd.clone();
    let chunk_redactor = redactor.clone();
    let tracker = tracker.clone();
    let mut terminal_streamer = AgentTerminalStreamer::new(
        caps,
        session_id.clone(),
        cwd.clone(),
        limits.max_terminal_stream_bytes,
        redactor.clone(),
        out_tx.clone(),
    );

    Box::new(move |event: TurnEvent| match event {
        TurnEvent::TerminalOutputDelta {
            call_id,
            terminal_id,
            chunk,
        } => {
            terminal_streamer.on_chunk(&call_id, &terminal_id, &chunk);
        }
        TurnEvent::TerminalExited {
            call_id,
            terminal_id,
            exit_code,
            truncated,
        } => {
            terminal_streamer.on_exit(&call_id, &terminal_id, exit_code, truncated);
        }
        other => {
            let (update, attach_message_id) = map_turn_event_to_session_update(
                other,
                &sink_cwd,
                limits,
                &chunk_redactor,
                &tracker,
            );
            let notif = SessionNotification::new(acp_session_id.clone(), update);
            if let Ok(mut notif_val) = serde_json::to_value(&notif) {
                if attach_message_id
                    && let Some(upd_obj) =
                        notif_val.get_mut("update").and_then(Value::as_object_mut)
                {
                    upd_obj.insert("messageId".to_owned(), Value::String(message_id.clone()));
                }
                let _ = chunk_tx.try_send(build_notification("session/update", notif_val));
            }
        }
    })
}

fn map_turn_event_to_session_update(
    event: TurnEvent,
    sink_cwd: &CanonicalWorkspaceRoot,
    limits: PayloadLimits,
    redactor: &SecretRedactor,
    tracker: &TurnActivityTracker,
) -> (SessionUpdate, bool) {
    match event {
        TurnEvent::TextDelta(text) => {
            let safe_text = redactor.redact(&text);
            (
                SessionUpdate::AgentMessageChunk(ContentChunk::new(ContentBlock::Text(
                    TextContent::new(safe_text),
                ))),
                true,
            )
        }
        TurnEvent::ThoughtDelta(thought) => {
            let safe_thought = redactor.redact(&thought);
            (
                SessionUpdate::AgentThoughtChunk(ContentChunk::new(ContentBlock::Text(
                    TextContent::new(safe_thought),
                ))),
                false,
            )
        }
        TurnEvent::ToolCallStarted {
            call_id,
            title,
            kind,
            status,
            locations,
            diff,
        } => {
            let safe_title = redactor.redact(&title);
            tracker.record_tool_started(call_id.clone(), safe_title.clone(), status);
            let mut tc = ToolCall::new(call_id, safe_title)
                .kind(map_tool_kind_to_acp(kind))
                .status(map_tool_status_to_acp(status));
            let safe_locs = sanitize_tool_locations(sink_cwd, locations);
            if !safe_locs.is_empty() {
                tc = tc.locations(safe_locs);
            }
            if let Some(d) = diff
                && let Some(content_item) = sanitize_tool_diff(sink_cwd, limits, redactor, d)
            {
                tc = tc.content(vec![content_item]);
            }
            (SessionUpdate::ToolCall(tc), false)
        }
        TurnEvent::ToolCallUpdated {
            call_id,
            title,
            kind,
            status,
            output,
            locations,
            diff,
        } => {
            let safe_title = title.map(|t| redactor.redact(&t));
            let safe_output = output.map(|o| redactor.redact(&o));
            tracker.record_tool_updated(
                &call_id,
                safe_title.as_deref(),
                status,
                safe_output.as_deref(),
            );
            let fields = build_tool_call_update_fields(ToolCallUpdateBuild {
                sink_cwd,
                limits,
                redactor,
                safe_title,
                kind,
                status,
                safe_output,
                locations,
                diff,
            });
            (
                SessionUpdate::ToolCallUpdate(ToolCallUpdate::new(call_id, fields)),
                false,
            )
        }
        TurnEvent::PlanUpdated(steps) => {
            let safe_steps: Vec<PlanStep> = steps
                .into_iter()
                .map(|mut s| {
                    s.content = redactor.redact(&s.content);
                    s
                })
                .collect();
            let entries: Vec<PlanEntry> = safe_steps
                .iter()
                .map(|s| {
                    PlanEntry::new(
                        s.content.clone(),
                        map_plan_priority_to_acp(s.priority),
                        map_task_status_to_acp_plan(s.status),
                    )
                })
                .collect();
            tracker.record_plan(safe_steps);
            (SessionUpdate::Plan(Plan::new(entries)), false)
        }
        TurnEvent::TerminalOutputDelta { .. } | TurnEvent::TerminalExited { .. } => {
            // Terminal streaming variants are handled directly in `make_turn_sink`.
            (SessionUpdate::Plan(Plan::new(Vec::new())), false)
        }
    }
}

struct ToolCallUpdateBuild<'a> {
    sink_cwd: &'a CanonicalWorkspaceRoot,
    limits: PayloadLimits,
    redactor: &'a SecretRedactor,
    safe_title: Option<String>,
    kind: Option<ToolCallEventKind>,
    status: Option<ToolCallEventStatus>,
    safe_output: Option<String>,
    locations: Vec<ToolLocation>,
    diff: Option<ToolDiff>,
}

fn build_tool_call_update_fields(input: ToolCallUpdateBuild<'_>) -> ToolCallUpdateFields {
    let ToolCallUpdateBuild {
        sink_cwd,
        limits,
        redactor,
        safe_title,
        kind,
        status,
        safe_output,
        locations,
        diff,
    } = input;
    let mut fields = ToolCallUpdateFields::new();
    if let Some(t) = safe_title {
        fields = fields.title(t);
    }
    if let Some(k) = kind {
        fields = fields.kind(map_tool_kind_to_acp(k));
    }
    if let Some(s) = status {
        fields = fields.status(map_tool_status_to_acp(s));
    }
    let safe_locs = sanitize_tool_locations(sink_cwd, locations);
    if !safe_locs.is_empty() {
        fields = fields.locations(safe_locs);
    }
    let mut content_items = Vec::new();
    if let Some(d) = diff
        && let Some(content_item) = sanitize_tool_diff(sink_cwd, limits, redactor, d)
    {
        content_items.push(content_item);
    }
    if let Some(o) = safe_output
        && !o.trim().is_empty()
    {
        content_items.push(ToolCallContent::from(ContentBlock::Text(TextContent::new(
            o,
        ))));
    }
    if !content_items.is_empty() {
        fields = fields.content(content_items);
    }
    fields
}

fn map_tool_kind_to_acp(kind: ToolCallEventKind) -> ToolKind {
    match kind {
        ToolCallEventKind::Read => ToolKind::Read,
        ToolCallEventKind::Edit => ToolKind::Edit,
        ToolCallEventKind::Delete => ToolKind::Delete,
        ToolCallEventKind::Move => ToolKind::Move,
        ToolCallEventKind::Search => ToolKind::Search,
        ToolCallEventKind::Execute => ToolKind::Execute,
        ToolCallEventKind::Think => ToolKind::Think,
        ToolCallEventKind::Fetch => ToolKind::Fetch,
        ToolCallEventKind::Other => ToolKind::Other,
    }
}

fn map_tool_status_to_acp(status: ToolCallEventStatus) -> ToolCallStatus {
    match status {
        ToolCallEventStatus::Pending => ToolCallStatus::Pending,
        ToolCallEventStatus::InProgress => ToolCallStatus::InProgress,
        ToolCallEventStatus::Completed => ToolCallStatus::Completed,
        ToolCallEventStatus::Failed => ToolCallStatus::Failed,
    }
}

fn map_plan_priority_to_acp(priority: PlanStepPriority) -> PlanEntryPriority {
    match priority {
        PlanStepPriority::High => PlanEntryPriority::High,
        PlanStepPriority::Medium => PlanEntryPriority::Medium,
        PlanStepPriority::Low => PlanEntryPriority::Low,
    }
}

fn map_task_status_to_acp_plan(status: TaskStatus) -> PlanEntryStatus {
    match status {
        TaskStatus::Pending | TaskStatus::Blocked => PlanEntryStatus::Pending,
        TaskStatus::InProgress => PlanEntryStatus::InProgress,
        TaskStatus::Completed => PlanEntryStatus::Completed,
    }
}

fn sanitize_tool_locations(
    cwd: &CanonicalWorkspaceRoot,
    locations: Vec<ToolLocation>,
) -> Vec<ToolCallLocation> {
    let mut out = Vec::with_capacity(locations.len());
    for loc in locations {
        if let Ok(resolved) = resolve_contained_workspace_path(cwd, &loc.path) {
            let mut acp_loc = ToolCallLocation::new(resolved);
            if let Some(line) = loc.line {
                acp_loc = acp_loc.line(line);
            }
            out.push(acp_loc);
        }
    }
    out
}

fn sanitize_tool_diff(
    cwd: &CanonicalWorkspaceRoot,
    limits: PayloadLimits,
    redactor: &SecretRedactor,
    diff: ToolDiff,
) -> Option<ToolCallContent> {
    let resolved = resolve_contained_workspace_path(cwd, &diff.path).ok()?;
    let safe_old = diff.old_text.map(|old| redactor.redact(&old));
    let safe_new = redactor.redact(&diff.new_text);
    let total_bytes = safe_old
        .as_ref()
        .map_or(0, String::len)
        .saturating_add(safe_new.len());
    if total_bytes > limits.max_tool_output_bytes {
        let summary = format!(
            "[kat0-nexus] inline diff for '{resolved}' ({total_bytes} bytes) exceeded max_tool_output_bytes ({}); omitted inline diff payload.",
            limits.max_tool_output_bytes
        );
        return Some(ToolCallContent::from(ContentBlock::Text(TextContent::new(
            summary,
        ))));
    }
    let mut acp_diff = Diff::new(resolved, safe_new);
    if let Some(old) = safe_old {
        acp_diff = acp_diff.old_text(old);
    }
    Some(ToolCallContent::Diff(acp_diff))
}
