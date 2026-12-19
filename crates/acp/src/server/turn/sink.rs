// SPDX-License-Identifier: AGPL-3.0-only

//! Streaming turn event sink, activity summary tracker, and ACP tool/plan/diff
//! notification mappers.

use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use agent_client_protocol::v1::schema::{
    ContentBlock, Diff, Plan, PlanEntry, PlanEntryPriority, PlanEntryStatus, SessionUpdate,
    TextContent, ToolCall, ToolCallContent, ToolCallLocation, ToolCallStatus, ToolCallUpdate,
    ToolCallUpdateFields, ToolKind,
};
use kat0_nexus_core::capabilities::NegotiatedClientCapabilities;
use kat0_nexus_core::config::PayloadLimits;
use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
use kat0_nexus_core::redaction::SecretRedactor;
use kat0_nexus_core::runtime::{
    PlanStep, PlanStepPriority, ToolCallEventKind, ToolCallEventStatus, ToolDiff, ToolLocation,
    TurnEvent, TurnEventSink,
};
use kat0_nexus_core::session::{SessionId, TaskStatus};

use crate::fs_bridge::resolve_contained_workspace_path;
use crate::terminal_stream::AgentTerminalStreamer;

use super::super::prompt_content::truncate_utf8;
use super::delivery::{Outbox, TextStream};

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
    pub(super) session_id: &'a SessionId,
    pub(super) cwd: &'a CanonicalWorkspaceRoot,
    pub(super) limits: PayloadLimits,
    pub(super) redactor: &'a SecretRedactor,
    pub(super) tracker: &'a TurnActivityTracker,
    pub(super) outbox: Arc<Outbox>,
}

pub(super) fn make_turn_sink(ctx: TurnSinkContext<'_>) -> TurnEventSink {
    let mut forwarder = TurnEventForwarder {
        terminals: AgentTerminalStreamer::new(
            ctx.caps,
            ctx.session_id.clone(),
            ctx.cwd.clone(),
            ctx.limits.max_terminal_stream_bytes,
            ctx.redactor.clone(),
        ),
        cwd: ctx.cwd.clone(),
        limits: ctx.limits,
        redactor: ctx.redactor.clone(),
        tracker: ctx.tracker.clone(),
        outbox: ctx.outbox,
    };
    Box::new(move |event: TurnEvent| forwarder.forward(event))
}

/// Maps runtime turn events to redacted ACP updates and hands them to the outbox.
struct TurnEventForwarder {
    terminals: AgentTerminalStreamer,
    cwd: CanonicalWorkspaceRoot,
    limits: PayloadLimits,
    redactor: SecretRedactor,
    tracker: TurnActivityTracker,
    outbox: Arc<Outbox>,
}

impl TurnEventForwarder {
    fn forward(&mut self, event: TurnEvent) {
        match event {
            TurnEvent::TextDelta(text) => self.outbox.push_text(TextStream::Message, &text),
            TurnEvent::ThoughtDelta(thought) => {
                self.outbox.push_text(TextStream::Thought, &thought);
            }
            TurnEvent::TerminalOutputDelta {
                call_id,
                terminal_id,
                chunk,
            } => {
                for frame in self.terminals.on_chunk(&call_id, &terminal_id, &chunk) {
                    self.outbox.push_frame(frame);
                }
            }
            TurnEvent::TerminalExited {
                call_id,
                terminal_id,
                exit_code,
                truncated,
            } => {
                for frame in self
                    .terminals
                    .on_exit(&call_id, &terminal_id, exit_code, truncated)
                {
                    self.outbox.push_frame(frame);
                }
            }
            TurnEvent::ToolCallStarted {
                call_id,
                title,
                kind,
                status,
                locations,
                diff,
            } => {
                let safe_title = self.redactor.redact(&title);
                self.tracker
                    .record_tool_started(call_id.clone(), safe_title.clone(), status);
                let mut tc = ToolCall::new(call_id, safe_title)
                    .kind(map_tool_kind_to_acp(kind))
                    .status(map_tool_status_to_acp(status));
                let safe_locs = sanitize_tool_locations(&self.cwd, locations);
                if !safe_locs.is_empty() {
                    tc = tc.locations(safe_locs);
                }
                if let Some(d) = diff
                    && let Some(content_item) =
                        sanitize_tool_diff(&self.cwd, self.limits, &self.redactor, d)
                {
                    tc = tc.content(vec![content_item]);
                }
                self.outbox.push_update(SessionUpdate::ToolCall(tc));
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
                let safe_title = title.map(|t| self.redactor.redact(&t));
                let safe_output = output.map(|o| self.redactor.redact(&o));
                self.tracker.record_tool_updated(
                    &call_id,
                    safe_title.as_deref(),
                    status,
                    safe_output.as_deref(),
                );
                let fields = build_tool_call_update_fields(ToolCallUpdateBuild {
                    sink_cwd: &self.cwd,
                    limits: self.limits,
                    redactor: &self.redactor,
                    safe_title,
                    kind,
                    status,
                    safe_output,
                    locations,
                    diff,
                });
                self.outbox
                    .push_update(SessionUpdate::ToolCallUpdate(ToolCallUpdate::new(
                        call_id, fields,
                    )));
            }
            TurnEvent::PlanUpdated(mut steps) => {
                for step in &mut steps {
                    step.content = self.redactor.redact(&step.content);
                }
                let entries: Vec<PlanEntry> = steps
                    .iter()
                    .map(|s| {
                        PlanEntry::new(
                            s.content.clone(),
                            map_plan_priority_to_acp(s.priority),
                            map_task_status_to_acp_plan(s.status),
                        )
                    })
                    .collect();
                self.tracker.record_plan(steps);
                self.outbox
                    .push_update(SessionUpdate::Plan(Plan::new(entries)));
            }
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
