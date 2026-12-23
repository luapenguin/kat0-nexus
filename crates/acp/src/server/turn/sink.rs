// SPDX-License-Identifier: AGPL-3.0-only

//! Streaming turn event sink, activity summary tracker, and ACP tool/plan/diff
//! notification mappers.

mod calls;
mod files;

use calls::ToolState;
pub(crate) use calls::permission_card;
pub(super) use calls::with_permission_cards;

pub(super) use files::MAX_FILE_ACTIVITY;
use files::{FileLocation, MAX_LOCATIONS, sanitize_tool_locations};

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use agent_client_protocol::v1::schema::{
    ContentBlock, Diff, Plan, PlanEntry, PlanEntryPriority, PlanEntryStatus, SessionUpdate,
    TextContent, ToolCall, ToolCallContent, ToolCallLocation, ToolCallStatus, ToolCallUpdate,
    ToolCallUpdateFields, ToolKind,
};
use kat0_nexus_core::capabilities::NegotiatedClientCapabilities;
use kat0_nexus_core::config::PayloadLimits;
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, ProtectedCredentialRoots, WorkspaceRootSet,
};
use kat0_nexus_core::redaction::SecretRedactor;
use kat0_nexus_core::runtime::{
    PlanStep, PlanStepPriority, ToolCallEventKind, ToolCallEventStatus, ToolDiff, TurnEvent,
    TurnEventSink,
};
use kat0_nexus_core::session::{SessionId, TaskStatus};
use serde_json::Value;

use crate::fs_bridge::resolve_contained_workspace_path;
use crate::terminal_stream::{AgentTerminalStreamer, MAX_ACTIVITY_IDS, activity_id_is_bounded};

use super::delivery::{Outbox, TextStream};
use kat0_nexus_core::text::truncate_utf8;

/// Maximum UTF-8 byte length for synthesized blocked task titles and tool output previews.
pub(super) const MAX_COMPACT_PREVIEW_BYTES: usize = 160;
/// Maximum UTF-8 byte length for persisted per-turn tool activity summaries.
const MAX_TOOL_SUMMARY_BYTES: usize = 1_536;
/// Maximum number of tool activity records retained per turn for structured summaries.
const MAX_TRACKED_TOOLS_PER_TURN: usize = 32;
#[derive(Debug, Clone)]
struct RecordedToolActivity {
    kind: Option<ToolCallEventKind>,
    locations: Vec<FileLocation>,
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
    fn record_tool_updated(
        &self,
        call_id: &str,
        title: Option<&str>,
        status: Option<ToolCallEventStatus>,
        output: Option<&str>,
        kind: Option<ToolCallEventKind>,
        locations: Vec<FileLocation>,
    ) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let preview = output.map(|o| {
            let single = o.replace(['\r', '\n'], " ");
            truncate_utf8(single.trim(), MAX_COMPACT_PREVIEW_BYTES).to_owned()
        });
        if let Some(existing) = guard.tools.iter_mut().find(|t| t.call_id == call_id) {
            if kind.is_some() {
                existing.kind = kind;
            }
            for loc in locations {
                if existing.locations.len() < MAX_LOCATIONS && !existing.locations.contains(&loc) {
                    existing.locations.push(loc);
                }
            }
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
                kind,
                locations,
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
    pub(super) roots: WorkspaceRootSet,
    pub(super) credentials: ProtectedCredentialRoots,
    pub(super) limits: PayloadLimits,
    pub(super) redactor: &'a SecretRedactor,
    pub(super) tracker: &'a TurnActivityTracker,
    pub(super) outbox: Arc<Outbox>,
}

pub(super) fn make_turn_sink(ctx: TurnSinkContext<'_>) -> TurnEventForwarder {
    TurnEventForwarder {
        terminals: AgentTerminalStreamer::new(
            ctx.caps,
            ctx.session_id.clone(),
            ctx.roots.primary().clone(),
            ctx.limits.max_terminal_stream_bytes,
            ctx.redactor.clone(),
        ),
        roots: ctx.roots,
        credentials: ctx.credentials,
        limits: ctx.limits,
        redactor: ctx.redactor.clone(),
        tracker: ctx.tracker.clone(),
        outbox: ctx.outbox,
        tools: BTreeMap::new(),
        finished: false,
        observed_activity: false,
    }
}

/// Maps runtime turn events to redacted ACP updates and hands them to the outbox.
pub(super) struct TurnEventForwarder {
    terminals: AgentTerminalStreamer,
    roots: WorkspaceRootSet,
    credentials: ProtectedCredentialRoots,
    limits: PayloadLimits,
    redactor: SecretRedactor,
    tracker: TurnActivityTracker,
    outbox: Arc<Outbox>,
    tools: BTreeMap<String, ToolState>,
    finished: bool,
    observed_activity: bool,
}

impl TurnEventForwarder {
    pub(super) fn finish(&mut self, status: ToolCallEventStatus) -> bool {
        if !self.finished {
            self.finished = true;
            for frame in self.terminals.finish() {
                self.outbox.push_terminal_frame(frame);
            }
            if self.terminals.rejected_activity() {
                self.outbox.reject_activity();
            }
            for (call_id, state) in std::mem::take(&mut self.tools) {
                if state != ToolState::Closed {
                    self.tracker.record_tool_updated(
                        &call_id,
                        None,
                        Some(status),
                        None,
                        None,
                        Vec::new(),
                    );
                    let update = tool_status_update(call_id, status);
                    self.outbox.push_tool_closure(update.clone(), update);
                }
            }
        }
        self.observed_activity
    }

    pub(super) fn into_shared(self) -> (TurnEventSink, Arc<StdMutex<Self>>) {
        let state = Arc::new(StdMutex::new(self));
        let sender = Arc::clone(&state);
        (
            Box::new(move |event| {
                sender
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .forward(event)
            }),
            state,
        )
    }

    fn can_admit_new_tool(&mut self, call_id: &str) -> bool {
        if !self.outbox.accepts_input() {
            return false;
        }
        if self.tools.len() >= MAX_ACTIVITY_IDS || !activity_id_is_bounded(call_id) {
            self.outbox.reject_activity();
            return false;
        }
        true
    }

    fn forward_terminal_frames(&mut self, terminal_id: &str, frames: Vec<Value>) {
        for frame in frames {
            let is_info = frame["params"]["update"]["_meta"]
                .get("terminal_info")
                .is_some();
            let sent = self.outbox.push_terminal_frame(frame);
            if is_info && !sent {
                self.terminals.discard_unannounced(terminal_id);
                break;
            }
        }
    }

    pub(super) fn forward(&mut self, event: TurnEvent) {
        if self.finished {
            return;
        }
        self.observed_activity = true;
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
                if !self.terminals.is_open(&terminal_id) && !self.outbox.accepts_input() {
                    return;
                }
                let frames = self.terminals.on_chunk(&call_id, &terminal_id, &chunk);
                self.forward_terminal_frames(&terminal_id, frames);
            }
            TurnEvent::TerminalExited {
                call_id,
                terminal_id,
                exit_code,
                truncated,
            } => {
                if !self.terminals.is_open(&terminal_id) && !self.outbox.accepts_input() {
                    return;
                }
                let frames = self
                    .terminals
                    .on_exit(&call_id, &terminal_id, exit_code, truncated);
                self.forward_terminal_frames(&terminal_id, frames);
            }
            TurnEvent::ToolCallStarted {
                call_id,
                title,
                kind,
                status,
                locations,
                diff,
            } => {
                let call_id = self.redactor.redact(&call_id);
                if let Some(state) = self.tools.get_mut(&call_id) {
                    if *state != ToolState::Closed {
                        *state = ToolState::Uncorrelated;
                    }
                    return;
                }
                if !self.can_admit_new_tool(&call_id) {
                    return;
                }
                let safe_title = self.redactor.redact(&title);
                let mut tc = ToolCall::new(call_id.clone(), safe_title.clone())
                    .kind(map_tool_kind_to_acp(kind))
                    .status(map_tool_status_to_acp(status));
                let (safe_locs, files) = sanitize_tool_locations(
                    &self.roots,
                    &self.credentials,
                    &self.redactor,
                    locations,
                );
                if !safe_locs.is_empty() {
                    tc = tc.locations(safe_locs);
                }
                if let Some(d) = diff
                    && let Some(content_item) =
                        sanitize_tool_diff(self.roots.primary(), self.limits, &self.redactor, d)
                {
                    tc = tc.content(vec![content_item]);
                }
                if let Some(position) = self.outbox.push_tool_start(tc) {
                    let state = if is_final(status) {
                        ToolState::Closed
                    } else {
                        ToolState::Started(position)
                    };
                    self.tools.insert(call_id.clone(), state);
                    self.tracker.record_tool_updated(
                        &call_id,
                        Some(&safe_title),
                        Some(status),
                        None,
                        Some(kind),
                        files,
                    );
                }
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
                let call_id = self.redactor.redact(&call_id);
                let already_known = match self.tools.get(&call_id) {
                    Some(ToolState::Closed) => return,
                    Some(_) => true,
                    None => {
                        if !self.can_admit_new_tool(&call_id) {
                            return;
                        }
                        false
                    }
                };
                let safe_title = title.map(|t| self.redactor.redact(&t));
                let safe_output = output.map(|o| self.redactor.redact(&o));
                let (locations, files) = sanitize_tool_locations(
                    &self.roots,
                    &self.credentials,
                    &self.redactor,
                    locations,
                );
                let fields = build_tool_call_update_fields(ToolCallUpdateBuild {
                    sink_cwd: self.roots.primary(),
                    limits: self.limits,
                    redactor: &self.redactor,
                    safe_title: safe_title.clone(),
                    kind,
                    status,
                    safe_output: safe_output.clone(),
                    locations,
                    diff,
                });
                let update =
                    SessionUpdate::ToolCallUpdate(ToolCallUpdate::new(call_id.clone(), fields));
                let final_status = status.filter(|status| is_final(*status));
                let delivered = if already_known {
                    if let Some(status) = final_status {
                        self.outbox
                            .push_tool_closure(update, tool_status_update(call_id.clone(), status));
                    } else {
                        let _ = self.outbox.push_update(update);
                    }
                    true
                } else {
                    self.outbox.push_update(update)
                };
                if delivered {
                    if final_status.is_some() {
                        self.tools.insert(call_id.clone(), ToolState::Closed);
                    } else if !already_known {
                        self.tools.insert(call_id.clone(), ToolState::Uncorrelated);
                    }
                    self.tracker.record_tool_updated(
                        &call_id,
                        safe_title.as_deref(),
                        status,
                        safe_output.as_deref(),
                        kind,
                        files,
                    );
                }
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
                let _ = self
                    .outbox
                    .push_update(SessionUpdate::Plan(Plan::new(entries)));
            }
        }
    }
}

fn is_final(status: ToolCallEventStatus) -> bool {
    matches!(
        status,
        ToolCallEventStatus::Completed | ToolCallEventStatus::Failed
    )
}

fn tool_status_update(call_id: String, status: ToolCallEventStatus) -> SessionUpdate {
    SessionUpdate::ToolCallUpdate(ToolCallUpdate::new(
        call_id,
        ToolCallUpdateFields::new().status(map_tool_status_to_acp(status)),
    ))
}

struct ToolCallUpdateBuild<'a> {
    sink_cwd: &'a CanonicalWorkspaceRoot,
    limits: PayloadLimits,
    redactor: &'a SecretRedactor,
    safe_title: Option<String>,
    kind: Option<ToolCallEventKind>,
    status: Option<ToolCallEventStatus>,
    safe_output: Option<String>,
    locations: Vec<ToolCallLocation>,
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
    if !locations.is_empty() {
        fields = fields.locations(locations);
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

#[cfg(test)]
mod tests {
    use super::super::super::response_label::PendingLabel;
    use super::super::delivery::DeliveryFailure;
    use super::*;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn closes_all_announced_tools_once_beyond_summary_limit()
    -> Result<(), Box<dyn std::error::Error>> {
        for status in [ToolCallEventStatus::Completed, ToolCallEventStatus::Failed] {
            let (tx, mut rx) = mpsc::channel(256);
            let sid = SessionId::new("closure-test")?;
            let cwd = CanonicalWorkspaceRoot::new("/workspace".to_owned())?;
            let redactor = SecretRedactor::new();
            let tracker = TurnActivityTracker::default();
            let limits = PayloadLimits::default();
            let delivery = super::super::delivery::TurnDelivery::new(
                tx.clone(),
                &sid,
                "message".to_owned(),
                PendingLabel::default(),
                limits,
                &redactor,
            );
            let mut sink = make_turn_sink(TurnSinkContext {
                caps: NegotiatedClientCapabilities::default(),
                session_id: &sid,
                roots: WorkspaceRootSet::single(cwd.clone()),
                credentials: Default::default(),
                limits,
                redactor: &redactor,
                tracker: &tracker,
                outbox: delivery.outbox(),
            });
            for i in 0..70 {
                sink.forward(TurnEvent::ToolCallStarted {
                    call_id: format!("tool-{i}"),
                    title: "tool".to_owned(),
                    kind: ToolCallEventKind::Other,
                    status: ToolCallEventStatus::InProgress,
                    locations: vec![],
                    diff: None,
                });
            }
            let done = TurnEvent::ToolCallUpdated {
                call_id: "tool-0".to_owned(),
                title: None,
                kind: None,
                status: Some(ToolCallEventStatus::Completed),
                locations: vec![],
                output: None,
                diff: None,
            };
            sink.forward(done.clone());
            sink.forward(done.clone());
            assert!(sink.finish(status));
            assert!(sink.finish(status));
            sink.forward(done);
            assert_eq!(delivery.finish().await, Ok(()));
            tx.send(serde_json::json!({ "id": 1, "result": {} }))
                .await?;
            let mut finals = BTreeMap::new();
            while let Ok(frame) = rx.try_recv() {
                if frame.get("result").is_some() {
                    assert_eq!(finals.len(), 70);
                    assert!(rx.try_recv().is_err());
                    break;
                }
                let update = &frame["params"]["update"];
                if update["sessionUpdate"] == "tool_call_update" {
                    let id = update["toolCallId"].as_str().ok_or("missing tool ID")?;
                    let expected = if id == "tool-0" || status == ToolCallEventStatus::Completed {
                        "completed"
                    } else {
                        "failed"
                    };
                    assert_eq!(update["status"], expected);
                    assert_eq!(finals.insert(id.to_owned(), Value::Null), None);
                }
            }
            assert_eq!(finals.len(), 70);
            assert_eq!(tracker.snapshot().tools.len(), MAX_TRACKED_TOOLS_PER_TURN);
        }
        Ok(())
    }

    #[tokio::test]
    async fn overflowed_outbox_closes_announced_activities_without_orphans()
    -> Result<(), Box<dyn std::error::Error>> {
        let (tx, mut rx) = mpsc::channel(1);
        let sid = SessionId::new("overflow-closure")?;
        let cwd = CanonicalWorkspaceRoot::new("/workspace".to_owned())?;
        let redactor = SecretRedactor::new();
        let tracker = TurnActivityTracker::default();
        let limits = PayloadLimits::default();
        let delivery = super::super::delivery::TurnDelivery::new(
            tx,
            &sid,
            "message".to_owned(),
            PendingLabel::default(),
            limits,
            &redactor,
        );
        let mut sink = make_turn_sink(TurnSinkContext {
            caps: NegotiatedClientCapabilities {
                terminal_output_meta: true,
                ..NegotiatedClientCapabilities::default()
            },
            session_id: &sid,
            roots: WorkspaceRootSet::single(cwd.clone()),
            credentials: Default::default(),
            limits,
            redactor: &redactor,
            tracker: &tracker,
            outbox: delivery.outbox(),
        });

        // Start one tool and one terminal BEFORE the outbox overflows.
        sink.forward(TurnEvent::ToolCallStarted {
            call_id: "before-overflow-tool".to_owned(),
            title: "before".to_owned(),
            kind: ToolCallEventKind::Execute,
            status: ToolCallEventStatus::InProgress,
            locations: vec![],
            diff: None,
        });
        sink.forward(TurnEvent::TerminalOutputDelta {
            call_id: "before-overflow-tool".to_owned(),
            terminal_id: "before-overflow-term".to_owned(),
            chunk: "hi".to_owned(),
        });

        // Force PendingLimitExceeded (> 8 MiB buffered while receiver is idle).
        let big = "a ".repeat(512 * 1024);
        for _ in 0..12 {
            sink.forward(TurnEvent::TextDelta(big.clone()));
        }

        // Activities started AFTER overflow must not be announced or closed later.
        sink.forward(TurnEvent::ToolCallStarted {
            call_id: "after-overflow-tool".to_owned(),
            title: "after".to_owned(),
            kind: ToolCallEventKind::Other,
            status: ToolCallEventStatus::InProgress,
            locations: vec![],
            diff: None,
        });
        sink.forward(TurnEvent::TerminalOutputDelta {
            call_id: "after-overflow-tool".to_owned(),
            terminal_id: "after-overflow-term".to_owned(),
            chunk: "dropped".to_owned(),
        });
        sink.forward(TurnEvent::ToolCallUpdated {
            call_id: "after-overflow-tool".to_owned(),
            title: None,
            kind: None,
            status: Some(ToolCallEventStatus::Completed),
            locations: vec![],
            output: None,
            diff: None,
        });

        assert!(sink.finish(ToolCallEventStatus::Failed));
        drop(sink);
        let (finished, frames) = tokio::join!(delivery.finish(), async {
            let mut frames = Vec::new();
            while let Some(frame) = rx.recv().await {
                frames.push(frame);
            }
            frames
        });
        assert_eq!(finished, Err(DeliveryFailure::PendingLimitExceeded));

        let mut before_tool_closed = 0usize;
        let mut before_term_closed = 0usize;
        for frame in &frames {
            let update = &frame["params"]["update"];
            assert_ne!(update["toolCallId"], "after-overflow-tool");
            assert_ne!(
                update["_meta"]["terminal_exit"]["terminal_id"],
                "after-overflow-term"
            );
            if update["toolCallId"] == "before-overflow-tool" && update["status"] == "failed" {
                before_tool_closed += 1;
            }
            if update["_meta"]["terminal_exit"]["terminal_id"] == "before-overflow-term" {
                before_term_closed += 1;
            }
        }
        assert_eq!(before_tool_closed, 1);
        assert_eq!(before_term_closed, 1);
        Ok(())
    }

    #[tokio::test]
    async fn oversized_activity_id_reports_activity_limit_exceeded()
    -> Result<(), Box<dyn std::error::Error>> {
        let (tx, mut rx) = mpsc::channel(16);
        let sid = SessionId::new("activity-limit")?;
        let cwd = CanonicalWorkspaceRoot::new("/workspace".to_owned())?;
        let redactor = SecretRedactor::new();
        let tracker = TurnActivityTracker::default();
        let limits = PayloadLimits::default();
        let delivery = super::super::delivery::TurnDelivery::new(
            tx,
            &sid,
            "message".to_owned(),
            PendingLabel::default(),
            limits,
            &redactor,
        );
        let mut sink = make_turn_sink(TurnSinkContext {
            caps: NegotiatedClientCapabilities::default(),
            session_id: &sid,
            roots: WorkspaceRootSet::single(cwd.clone()),
            credentials: Default::default(),
            limits,
            redactor: &redactor,
            tracker: &tracker,
            outbox: delivery.outbox(),
        });

        sink.forward(TurnEvent::ToolCallStarted {
            call_id: "x".repeat(2048),
            title: "oversized".to_owned(),
            kind: ToolCallEventKind::Other,
            status: ToolCallEventStatus::InProgress,
            locations: vec![],
            diff: None,
        });
        assert!(sink.finish(ToolCallEventStatus::Completed));
        assert_eq!(
            delivery.finish().await,
            Err(DeliveryFailure::ActivityLimitExceeded)
        );
        assert!(rx.try_recv().is_err());
        Ok(())
    }

    #[tokio::test]
    async fn closes_parallel_cards_once_on_success_and_failure_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        for (label, final_status, expected_wire) in [
            ("success", ToolCallEventStatus::Completed, "completed"),
            ("failure", ToolCallEventStatus::Failed, "failed"),
        ] {
            let (tx, mut rx) = mpsc::channel(64);
            let sid = SessionId::new(format!("parallel-cards-{label}"))?;
            let cwd = CanonicalWorkspaceRoot::new("/workspace".to_owned())?;
            let redactor = SecretRedactor::new();
            let tracker = TurnActivityTracker::default();
            let limits = PayloadLimits::default();
            let delivery = super::super::delivery::TurnDelivery::new(
                tx,
                &sid,
                "message".to_owned(),
                PendingLabel::default(),
                limits,
                &redactor,
            );
            let mut sink = make_turn_sink(TurnSinkContext {
                caps: NegotiatedClientCapabilities::default(),
                session_id: &sid,
                roots: WorkspaceRootSet::single(cwd),
                credentials: Default::default(),
                limits,
                redactor: &redactor,
                tracker: &tracker,
                outbox: delivery.outbox(),
            });

            for idx in 1..=3 {
                sink.forward(TurnEvent::ToolCallStarted {
                    call_id: format!("parallel-{idx}"),
                    title: format!("Tool {idx}"),
                    kind: ToolCallEventKind::Execute,
                    status: ToolCallEventStatus::InProgress,
                    locations: vec![],
                    diff: None,
                });
            }
            assert!(sink.finish(final_status));
            // Calling finish a second time must be a no-op (single closure per card).
            assert!(sink.finish(final_status));
            drop(sink);

            let (finished, frames) = tokio::join!(delivery.finish(), async {
                let mut frames = Vec::new();
                while let Some(frame) = rx.recv().await {
                    frames.push(frame);
                }
                frames
            });
            assert_eq!(finished, Ok(()));

            for idx in 1..=3 {
                let call_id = format!("parallel-{idx}");
                let closures = frames
                    .iter()
                    .filter(|f| {
                        f["params"]["update"]["sessionUpdate"] == "tool_call_update"
                            && f["params"]["update"]["toolCallId"] == call_id
                            && f["params"]["update"]["status"] == expected_wire
                    })
                    .count();
                assert_eq!(closures, 1, "expected 1 closure for {call_id} in {label}");
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn rejects_tool_beyond_max_activity_ids_without_announcing_or_closing()
    -> Result<(), Box<dyn std::error::Error>> {
        let (tx, mut rx) = mpsc::channel(16);
        let sid = SessionId::new("activity-cap-4096")?;
        let cwd = CanonicalWorkspaceRoot::new("/workspace".to_owned())?;
        let redactor = SecretRedactor::new();
        let tracker = TurnActivityTracker::default();
        let limits = PayloadLimits::default();
        let delivery = super::super::delivery::TurnDelivery::new(
            tx,
            &sid,
            "message".to_owned(),
            PendingLabel::default(),
            limits,
            &redactor,
        );
        let mut sink = make_turn_sink(TurnSinkContext {
            caps: NegotiatedClientCapabilities::default(),
            session_id: &sid,
            roots: WorkspaceRootSet::single(cwd),
            credentials: Default::default(),
            limits,
            redactor: &redactor,
            tracker: &tracker,
            outbox: delivery.outbox(),
        });

        let drain = tokio::spawn(async move {
            let mut frames = Vec::new();
            while let Some(frame) = rx.recv().await {
                frames.push(frame);
            }
            frames
        });

        for idx in 0..MAX_ACTIVITY_IDS {
            sink.forward(TurnEvent::ToolCallStarted {
                call_id: format!("t-{idx}"),
                title: "ok".to_owned(),
                kind: ToolCallEventKind::Read,
                status: ToolCallEventStatus::InProgress,
                locations: vec![],
                diff: None,
            });
            sink.forward(TurnEvent::ToolCallUpdated {
                call_id: format!("t-{idx}"),
                title: None,
                kind: None,
                status: Some(ToolCallEventStatus::Completed),
                locations: vec![],
                output: None,
                diff: None,
            });
        }
        // The 4097th distinct tool ID exceeds MAX_ACTIVITY_IDS and must never be announced or closed.
        sink.forward(TurnEvent::ToolCallStarted {
            call_id: "overflow-4097".to_owned(),
            title: "rejected".to_owned(),
            kind: ToolCallEventKind::Execute,
            status: ToolCallEventStatus::InProgress,
            locations: vec![],
            diff: None,
        });
        assert!(sink.finish(ToolCallEventStatus::Failed));
        drop(sink);

        assert_eq!(
            delivery.finish().await,
            Err(DeliveryFailure::ActivityLimitExceeded)
        );
        let frames = drain.await?;
        assert!(
            !frames
                .iter()
                .any(|f| f["params"]["update"]["toolCallId"] == "overflow-4097"),
            "4097th tool ID must never be announced or closed"
        );
        Ok(())
    }
}
