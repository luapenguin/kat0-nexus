// SPDX-License-Identifier: AGPL-3.0-only

//! Lossless, ordered delivery of streamed turn updates to the ACP client.
//!
//! Runtime adapters emit events through a synchronous sink, so they cannot await
//! room in the bounded outbound queue. Updates that do not fit are kept in order
//! in a bounded [`Outbox`], coalescing consecutive text, and are pumped while the
//! turn runs. [`TurnDelivery::finish`] drains it before the prompt response, and
//! whatever could not be delivered is reported as a [`DeliveryFailure`].

use std::collections::VecDeque;
use std::future::Future;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError};

use agent_client_protocol::v1::schema::{
    ContentBlock, ContentChunk, SessionId as AcpSessionId, SessionNotification, SessionUpdate,
    TextContent, ToolCall,
};
use kat0_nexus_core::config::PayloadLimits;
use kat0_nexus_core::jsonrpc::{ERR_INTERNAL, JsonRpcError, build_notification};
use kat0_nexus_core::redaction::{SecretRedactor, StreamingRedactor};
use kat0_nexus_core::session::SessionId;
use serde_json::Value;
use tokio::sync::Notify;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

use kat0_nexus_core::text::truncate_utf8;

use super::super::response_label::{PendingLabel, has_visible_text};

/// Maximum text bytes carried by a single `session/update` frame.
const MAX_TEXT_FRAME_BYTES: usize = 32 * 1024;
/// Worst-case growth of text once JSON-escaped (`\u00XX`), with envelope slack.
const JSON_ESCAPE_HEADROOM: usize = 8;
/// Hard limit for updates buffered while the client does not keep up.
const MAX_PENDING_BYTES: usize = 8 * 1024 * 1024;

/// Reason why part of the output of a turn never reached the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DeliveryFailure {
    /// The outbound channel was closed by the transport.
    ChannelClosed,
    /// The client fell behind by more than [`MAX_PENDING_BYTES`].
    PendingLimitExceeded,
    /// The runtime exceeded the per-attempt activity tracking limits.
    ActivityLimitExceeded,
}

impl From<DeliveryFailure> for JsonRpcError {
    fn from(failure: DeliveryFailure) -> Self {
        let message = match failure {
            DeliveryFailure::ChannelClosed => {
                "turn output is incomplete: the client connection closed before delivery finished"
                    .to_owned()
            }
            DeliveryFailure::ActivityLimitExceeded => {
                "turn output was truncated: runtime activity tracking limit exceeded".to_owned()
            }
            DeliveryFailure::PendingLimitExceeded => format!(
                "turn output was truncated: the client fell more than {MAX_PENDING_BYTES} bytes behind"
            ),
        };
        Self::new(ERR_INTERNAL, message)
    }
}

/// Streamed text channel of a turn. Each one is redacted independently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TextStream {
    /// User-visible agent reply.
    Message,
    /// Agent reasoning.
    Thought,
}

enum PendingFrame {
    Text { stream: TextStream, text: String },
    Raw { frame: Value, bytes: usize },
}

struct OutboxState {
    message_redactor: StreamingRedactor,
    thought_redactor: StreamingRedactor,
    /// Blank start of the reply, held until the label can precede visible text.
    leading_blank: String,
    pending: VecDeque<PendingFrame>,
    // Monotonic position in the FIFO. Immediate sends need no extra receipt.
    drained: u64,
    pending_bytes: usize,
    failure: Option<DeliveryFailure>,
    finished: bool,
    rejected_activity: bool,
}

impl OutboxState {
    fn accepts_input(&self) -> bool {
        !self.finished && self.failure.is_none()
    }

    /// Accounts for `bytes` more pending bytes, or records the overflow.
    fn reserve_pending(&mut self, bytes: usize) -> bool {
        let total = self.pending_bytes.saturating_add(bytes);
        if total > MAX_PENDING_BYTES {
            self.failure = Some(DeliveryFailure::PendingLimitExceeded);
            return false;
        }
        self.pending_bytes = total;
        true
    }

    fn take_leading_blank(&mut self) -> String {
        let blank = std::mem::take(&mut self.leading_blank);
        self.pending_bytes = self.pending_bytes.saturating_sub(blank.len());
        blank
    }

    /// Records that the transport is gone; nothing pending can be delivered.
    fn close(&mut self) {
        self.failure = Some(DeliveryFailure::ChannelClosed);
        self.pending.clear();
        self.pending_bytes = 0;
    }
}

/// Ordered outbound buffer shared by the turn sink and its [`TurnDelivery`].
pub(super) struct Outbox {
    out_tx: mpsc::Sender<Value>,
    session_id: AcpSessionId,
    message_id: String,
    label: PendingLabel,
    max_text_bytes: usize,
    state: StdMutex<OutboxState>,
    wakeup: Notify,
}

impl Outbox {
    pub(super) fn reject_activity(&self) {
        self.lock().rejected_activity = true;
    }

    pub(super) fn accepts_input(&self) -> bool {
        self.lock().accepts_input()
    }

    /// Redacts and enqueues a streamed text delta.
    pub(super) fn push_text(&self, stream: TextStream, delta: &str) {
        let mut state = self.lock();
        if !state.accepts_input() {
            return;
        }
        if has_visible_text(delta) {
            self.enqueue_label(&mut state);
        }
        let safe = match stream {
            TextStream::Message => state.message_redactor.push_chunk(delta),
            TextStream::Thought => state.thought_redactor.push_chunk(delta),
        };
        if matches!(stream, TextStream::Message) && self.label.is_pending() {
            if state.reserve_pending(safe.len()) {
                state.leading_blank.push_str(&safe);
            }
        } else {
            self.enqueue_text(&mut state, stream, &safe);
        }
    }

    fn enqueue_label(&self, state: &mut OutboxState) {
        if let Some(label) = self.label.take() {
            let mut remaining = label.as_str();
            while !remaining.is_empty() {
                let (head, tail) = split_at_boundary(remaining, self.max_text_bytes);
                let Some(frame) = self.render_text(TextStream::Message, head) else {
                    break;
                };
                if !self.enqueue_frame(state, frame) {
                    break;
                }
                remaining = tail;
            }
            let blank = state.take_leading_blank();
            self.enqueue_text(state, TextStream::Message, &blank);
        }
    }

    /// Enqueues an already redacted `session/update` notification.
    ///
    /// Returns `true` when the frame was sent or queued, or `false` when the
    /// outbox is finished, closed, or exceeded [`MAX_PENDING_BYTES`].
    pub(super) fn push_frame(&self, frame: Value) -> bool {
        let mut state = self.lock();
        self.enqueue_frame(&mut state, frame)
    }

    fn enqueue_frame(&self, state: &mut OutboxState, frame: Value) -> bool {
        if !state.accepts_input() {
            return false;
        }
        let Some(frame) = self.send_if_idle(state, frame) else {
            return state.failure.is_none();
        };
        let bytes = frame.to_string().len();
        if state.reserve_pending(bytes) {
            state.pending.push_back(PendingFrame::Raw { frame, bytes });
            self.wakeup.notify_one();
            return true;
        }
        false
    }

    /// Preserves a bounded activity closure even after normal output overflows.
    ///
    /// Only admitted activities can enqueue these frames, once each. Their
    /// compact payloads and total count are bounded by the activity trackers.
    fn push_closure(&self, frame: Value, compact: impl FnOnce(Value) -> Option<Value>) {
        let mut state = self.lock();
        if state.finished || state.failure == Some(DeliveryFailure::ChannelClosed) {
            return;
        }
        let frame = if state.failure.is_none() {
            let Some(frame) = self.send_if_idle(&mut state, frame) else {
                return;
            };
            let bytes = frame.to_string().len();
            if state.reserve_pending(bytes) {
                state.pending.push_back(PendingFrame::Raw { frame, bytes });
                self.wakeup.notify_one();
                return;
            }
            frame
        } else {
            frame
        };
        if let Some(frame) = compact(frame) {
            // This frame does not count against the normal output budget.
            state
                .pending
                .push_back(PendingFrame::Raw { frame, bytes: 0 });
            self.wakeup.notify_one();
        }
    }

    /// Enqueues the terminal exit independently of its optional output tail.
    pub(super) fn push_terminal_frame(&self, frame: Value) -> bool {
        if frame["params"]["update"]["_meta"]
            .get("terminal_exit")
            .is_some()
        {
            self.push_closure(frame, Some);
            true
        } else {
            self.push_frame(frame)
        }
    }

    /// Keeps the final status if accompanying output or diffs exceed the queue budget.
    pub(super) fn push_tool_closure(&self, update: SessionUpdate, compact: SessionUpdate) {
        if let Some(frame) = self.render_update(update, false) {
            self.push_closure(frame, |_| self.render_update(compact, false));
        }
    }

    /// Enqueues a typed session update.
    pub(super) fn push_update(&self, update: SessionUpdate) -> bool {
        self.render_update(update, false)
            .is_some_and(|frame| self.push_frame(frame))
    }

    /// Sends the label before an admitted tool start.
    /// Returns the FIFO position that must have drained before reusing the ID.
    pub(super) fn push_tool_start(&self, update: ToolCall) -> Option<u64> {
        let frame = self.render_update(SessionUpdate::ToolCall(update), false)?;
        let mut state = self.lock();
        if !state.accepts_input() {
            return None;
        }
        self.enqueue_label(&mut state);
        self.enqueue_frame(&mut state, frame)
            .then(|| state.drained + state.pending.len() as u64)
    }

    pub(super) fn dispatched(&self, position: u64) -> bool {
        let state = self.lock();
        state.accepts_input() && position <= state.drained
    }

    fn enqueue_text(&self, state: &mut OutboxState, stream: TextStream, mut text: &str) {
        while !text.is_empty() && state.failure.is_none() {
            if state.pending.is_empty() {
                let (head, tail) = split_at_boundary(text, self.max_text_bytes);
                let Some(frame) = self.render_text(stream, head) else {
                    return;
                };
                if self.send_if_idle(state, frame).is_none() {
                    text = tail;
                    continue;
                }
            }
            if !state.reserve_pending(text.len()) {
                return;
            }
            self.queue_text(state, stream, text);
            self.wakeup.notify_one();
            return;
        }
    }

    /// Appends accounted `text`, extending the last frame when it has room.
    fn queue_text(&self, state: &mut OutboxState, stream: TextStream, mut text: &str) {
        if let Some(PendingFrame::Text {
            stream: last_stream,
            text: last_text,
        }) = state.pending.back_mut()
            && *last_stream == stream
        {
            let room = self.max_text_bytes.saturating_sub(last_text.len());
            let (head, tail) = text.split_at(truncate_utf8(text, room).len());
            last_text.push_str(head);
            text = tail;
        }
        while !text.is_empty() {
            let (head, tail) = split_at_boundary(text, self.max_text_bytes);
            state.pending.push_back(PendingFrame::Text {
                stream,
                text: head.to_owned(),
            });
            text = tail;
        }
    }

    /// Sends `frame` right away unless older frames are pending or the queue is
    /// full, in which case it is handed back.
    fn send_if_idle(&self, state: &mut OutboxState, frame: Value) -> Option<Value> {
        if !state.pending.is_empty() {
            return Some(frame);
        }
        match self.out_tx.try_send(frame) {
            Ok(()) => None,
            Err(TrySendError::Full(frame)) => Some(frame),
            Err(TrySendError::Closed(_)) => {
                state.close();
                None
            }
        }
    }

    /// Delivers the oldest pending frame, awaiting room in the outbound queue.
    /// Returns `false` when nothing is pending. Cancel-safe: a frame leaves the
    /// buffer only once its slot in the queue is secured.
    async fn deliver_next(&self) -> bool {
        if self.lock().pending.is_empty() {
            return false;
        }
        let permit = self.out_tx.reserve().await;
        // The lock is held while sending so a concurrent push cannot overtake it.
        let mut state = self.lock();
        let Ok(permit) = permit else {
            state.close();
            return false;
        };
        let frame = match state.pending.pop_front() {
            Some(PendingFrame::Text { stream, text }) => {
                state.pending_bytes = state.pending_bytes.saturating_sub(text.len());
                self.render_text(stream, &text)
            }
            Some(PendingFrame::Raw { frame, bytes }) => {
                state.pending_bytes = state.pending_bytes.saturating_sub(bytes);
                Some(frame)
            }
            None => None,
        };
        if let Some(frame) = frame {
            permit.send(frame);
        }
        state.drained += 1;
        true
    }

    fn render_text(&self, stream: TextStream, text: &str) -> Option<Value> {
        let chunk = ContentChunk::new(ContentBlock::Text(TextContent::new(text)));
        match stream {
            TextStream::Message => {
                self.render_update(SessionUpdate::AgentMessageChunk(chunk), true)
            }
            TextStream::Thought => {
                self.render_update(SessionUpdate::AgentThoughtChunk(chunk), false)
            }
        }
    }

    fn render_update(&self, update: SessionUpdate, attach_message_id: bool) -> Option<Value> {
        let notification = SessionNotification::new(self.session_id.clone(), update);
        let mut params = match serde_json::to_value(&notification) {
            Ok(params) => params,
            Err(err) => {
                tracing::error!("failed to serialize session/update: {err}");
                return None;
            }
        };
        if attach_message_id
            && let Some(update) = params.get_mut("update").and_then(Value::as_object_mut)
        {
            update.insert(
                "messageId".to_owned(),
                Value::String(self.message_id.clone()),
            );
        }
        Some(build_notification("session/update", params))
    }

    fn lock(&self) -> MutexGuard<'_, OutboxState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Turn-side handle that keeps the [`Outbox`] flowing and guarantees its drain.
pub(super) struct TurnDelivery {
    outbox: Arc<Outbox>,
}

impl TurnDelivery {
    pub(super) fn new(
        out_tx: mpsc::Sender<Value>,
        session_id: &SessionId,
        message_id: String,
        label: PendingLabel,
        limits: PayloadLimits,
        redactor: &SecretRedactor,
    ) -> Self {
        Self {
            outbox: Arc::new(Outbox {
                out_tx,
                session_id: AcpSessionId::new(session_id.as_str()),
                message_id,
                label,
                max_text_bytes: MAX_TEXT_FRAME_BYTES
                    .min(limits.max_message_bytes / JSON_ESCAPE_HEADROOM)
                    .max(1),
                state: StdMutex::new(OutboxState {
                    message_redactor: StreamingRedactor::new(redactor.clone()),
                    thought_redactor: StreamingRedactor::new(redactor.clone()),
                    leading_blank: String::new(),
                    pending: VecDeque::new(),
                    drained: 0,
                    pending_bytes: 0,
                    failure: None,
                    finished: false,
                    rejected_activity: false,
                }),
                wakeup: Notify::new(),
            }),
        }
    }

    /// Returns the buffer the turn sink pushes into.
    pub(super) fn outbox(&self) -> Arc<Outbox> {
        Arc::clone(&self.outbox)
    }

    /// Runs `turn` to completion while delivering buffered updates.
    pub(super) async fn drive<F: Future>(&self, turn: F) -> F::Output {
        tokio::pin!(turn);
        loop {
            let pump = async {
                if !self.outbox.deliver_next().await {
                    self.outbox.wakeup.notified().await;
                }
            };
            tokio::select! {
                output = &mut turn => return output,
                () = pump => {}
            }
        }
    }

    /// Releases the text withheld by both redactors and awaits the delivery of
    /// everything pending. Events emitted afterwards are discarded.
    pub(super) async fn finish(self) -> Result<(), DeliveryFailure> {
        {
            let mut state = self.outbox.lock();
            if state.accepts_input() {
                let thought = state.thought_redactor.finish();
                self.outbox
                    .enqueue_text(&mut state, TextStream::Thought, &thought);
                let message = state.message_redactor.finish();
                let blank = state.take_leading_blank();
                for text in [&blank, &message] {
                    self.outbox
                        .enqueue_text(&mut state, TextStream::Message, text);
                }
            }
            state.finished = true;
        }
        while self.outbox.deliver_next().await {}
        let state = self.outbox.lock();
        state
            .failure
            .or_else(|| {
                state
                    .rejected_activity
                    .then_some(DeliveryFailure::ActivityLimitExceeded)
            })
            .map_or(Ok(()), Err)
    }
}

/// Splits non-empty `text` so the head takes at most `max` bytes, but at least
/// one whole character.
fn split_at_boundary(text: &str, max: usize) -> (&str, &str) {
    let cut = match truncate_utf8(text, max).len() {
        0 => text.chars().next().map_or(0, char::len_utf8),
        cut => cut,
    };
    text.split_at(cut)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use secrecy::SecretString;
    use serde_json::json;

    use super::*;

    const SECRET: &str = "split-me-token-4711";

    fn delivery(capacity: usize) -> Result<(TurnDelivery, mpsc::Receiver<Value>), JsonRpcError> {
        labeled_delivery(capacity, PendingLabel::default())
    }

    fn labeled_delivery(
        capacity: usize,
        label: PendingLabel,
    ) -> Result<(TurnDelivery, mpsc::Receiver<Value>), JsonRpcError> {
        let (out_tx, out_rx) = mpsc::channel(capacity);
        let session_id = SessionId::new("sess-delivery")
            .map_err(|err| JsonRpcError::new(ERR_INTERNAL, err.to_string()))?;
        let mut redactor = SecretRedactor::new();
        redactor.register(SecretString::from(SECRET.to_owned()));
        let delivery = TurnDelivery::new(
            out_tx,
            &session_id,
            "msg-1".to_owned(),
            label,
            PayloadLimits::default(),
            &redactor,
        );
        Ok((delivery, out_rx))
    }

    /// Renders received frames as `kind:text`, keeping their order.
    async fn received(mut out_rx: mpsc::Receiver<Value>) -> Vec<String> {
        let mut frames = Vec::new();
        while let Some(frame) = out_rx.recv().await {
            let update = &frame["params"]["update"];
            frames.push(match update["sessionUpdate"].as_str() {
                Some("agent_message_chunk") => {
                    assert_eq!(update["messageId"], "msg-1");
                    format!("M:{}", update["content"]["text"].as_str().unwrap_or(""))
                }
                Some("agent_thought_chunk") => {
                    assert!(update.get("messageId").is_none());
                    format!("T:{}", update["content"]["text"].as_str().unwrap_or(""))
                }
                _ => format!("R:{}", frame["raw"]),
            });
        }
        frames
    }

    #[tokio::test]
    async fn backpressure_coalesces_text_and_preserves_order() -> Result<(), JsonRpcError> {
        let (delivery, out_rx) = delivery(1)?;
        let outbox = delivery.outbox();
        for text in ["a1 ", "a2 ", "a3 "] {
            outbox.push_text(TextStream::Message, text);
        }
        outbox.push_frame(json!({ "raw": 1 }));
        outbox.push_text(TextStream::Thought, "b1 ");
        outbox.push_text(TextStream::Thought, "b2 ");
        outbox.push_text(TextStream::Message, "a4 ");
        drop(outbox);

        let (finished, frames) = tokio::join!(delivery.finish(), received(out_rx));
        assert_eq!(finished, Ok(()));
        assert_eq!(frames, ["M:a1 ", "M:a2 a3 ", "R:1", "T:b1 b2 ", "M:a4 "]);
        Ok(())
    }

    #[tokio::test]
    async fn pending_updates_flow_while_the_turn_is_still_running() -> Result<(), JsonRpcError> {
        let (delivery, mut out_rx) = delivery(1)?;
        let outbox = delivery.outbox();
        let turn = async {
            for index in 0..10 {
                outbox.push_frame(json!({ "raw": index }));
            }
            let mut seen = 0;
            while seen < 10 && out_rx.recv().await.is_some() {
                seen += 1;
            }
            seen
        };
        let seen = tokio::time::timeout(Duration::from_secs(5), delivery.drive(turn)).await;
        assert_eq!(seen.ok(), Some(10));
        Ok(())
    }

    #[tokio::test]
    async fn secrets_split_at_any_byte_never_leak_from_either_stream() -> Result<(), JsonRpcError> {
        for capacity in [1, 64] {
            for cut in 1..SECRET.len() {
                let (head, tail) = SECRET.split_at(cut);
                let (delivery, out_rx) = delivery(capacity)?;
                let outbox = delivery.outbox();
                // Interleaving proves that the streams do not share a window.
                outbox.push_text(TextStream::Message, &format!("x {head}"));
                outbox.push_text(TextStream::Thought, &format!("y {head}"));
                outbox.push_text(TextStream::Message, &format!("{tail} z"));
                outbox.push_text(TextStream::Thought, &format!("{tail} z"));
                drop(outbox);
                let (finished, frames) = tokio::join!(delivery.finish(), received(out_rx));
                assert_eq!(finished, Ok(()));
                for (prefix, expected) in [("M:", "x [REDACTED] z"), ("T:", "y [REDACTED] z")] {
                    let text: String = frames
                        .iter()
                        .filter_map(|frame| frame.strip_prefix(prefix))
                        .collect();
                    assert_eq!(text, expected, "cut at {cut}");
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn oversized_deltas_are_split_into_bounded_frames() -> Result<(), JsonRpcError> {
        let (delivery, out_rx) = delivery(1)?;
        let text = "ñ€".repeat(MAX_TEXT_FRAME_BYTES);
        delivery.outbox().push_text(TextStream::Message, &text);
        let (finished, frames) = tokio::join!(delivery.finish(), received(out_rx));
        assert_eq!(finished, Ok(()));
        assert!(
            frames
                .iter()
                .all(|frame| frame.len() <= MAX_TEXT_FRAME_BYTES + 2)
        );
        let joined: String = frames.iter().map(|frame| &frame[2..]).collect();
        assert_eq!(joined, text);
        Ok(())
    }

    #[tokio::test]
    async fn label_precedes_the_first_visible_text_once_per_turn() -> Result<(), JsonRpcError> {
        for (deltas, expected) in [
            (vec!["hi ", "there "], "L\n\nhi there "),
            (vec!["\n", "    ", "code "], "L\n\n\n    code "),
            (vec!["", "\n "], "\n "),
            (vec![], ""),
        ] {
            let label = PendingLabel::new("L\n\n".to_owned());
            let (delivery, out_rx) = labeled_delivery(64, label.clone())?;
            let outbox = delivery.outbox();
            for delta in deltas {
                outbox.push_text(TextStream::Message, delta);
            }
            drop(outbox);
            let (finished, frames) = tokio::join!(delivery.finish(), received(out_rx));
            assert_eq!(finished, Ok(()));
            let text: String = frames
                .iter()
                .filter_map(|frame| frame.strip_prefix("M:"))
                .collect();
            assert_eq!(text, expected);

            // A retry of the same turn shares the label with the first attempt.
            let was_shown = !label.is_pending();
            let (retry, out_rx) = labeled_delivery(64, label)?;
            retry.outbox().push_text(TextStream::Message, "again");
            let (finished, frames) = tokio::join!(retry.finish(), received(out_rx));
            assert_eq!(finished, Ok(()));
            assert_eq!(
                frames.first().is_some_and(|frame| frame == "M:L\n\n"),
                !was_shown
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn exceeding_the_pending_limit_is_reported_and_keeps_the_prefix()
    -> Result<(), JsonRpcError> {
        let (delivery, out_rx) = delivery(1)?;
        let outbox = delivery.outbox();
        let chunk = "w ".repeat(512 * 1024);
        for _ in 0..12 {
            outbox.push_text(TextStream::Message, &chunk);
        }
        assert!(outbox.lock().pending_bytes <= MAX_PENDING_BYTES);
        outbox.push_text(TextStream::Message, "after the gap");
        outbox.push_closure(json!({"raw": "large final"}), |_| {
            Some(json!({"raw": "compact final"}))
        });
        drop(outbox);
        let (finished, frames) = tokio::join!(delivery.finish(), received(out_rx));
        assert_eq!(finished, Err(DeliveryFailure::PendingLimitExceeded));
        assert!(!frames.is_empty());
        assert!(!frames.iter().any(|frame| frame.contains("after the gap")));
        assert_eq!(
            frames.last().map(String::as_str),
            Some(r#"R:"compact final""#)
        );
        Ok(())
    }

    #[tokio::test]
    async fn closed_channel_is_reported_instead_of_a_silent_success() -> Result<(), JsonRpcError> {
        let (delivery, mut out_rx) = delivery(1)?;
        let outbox = delivery.outbox();
        outbox.push_text(TextStream::Message, "sent ");
        outbox.push_text(TextStream::Message, "pending ");
        out_rx.close();
        assert_eq!(delivery.finish().await, Err(DeliveryFailure::ChannelClosed));
        Ok(())
    }
}
