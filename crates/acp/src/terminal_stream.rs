// SPDX-License-Identifier: AGPL-3.0-only

//! Agent-owned live terminal streaming (`_meta.terminal_info`,
//! `_meta.terminal_output`, `_meta.terminal_exit`) for ACP clients that
//! advertise `clientCapabilities._meta.terminal_output = true`.
//!
//! Execution ALWAYS stays inside `WorkspaceSandbox` or the native runtime —
//! commands are never delegated to client `terminal/create`. Every streamed
//! chunk passes through [`StreamingRedactor`] with an overlap window so secrets
//! split across chunk boundaries can never leak, and total streamed bytes are
//! strictly bounded by `PayloadLimits::max_terminal_stream_bytes`.

use std::collections::HashMap;
use std::time::Duration;

use kat0_nexus_core::capabilities::NegotiatedClientCapabilities;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::build_notification;
use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
use kat0_nexus_core::redaction::{SecretRedactor, StreamingRedactor};
use kat0_nexus_core::runtime::MediatedCommandOutput;
use kat0_nexus_core::session::SessionId;
use kat0_nexus_runtimes::WorkspaceSandbox;
use serde_json::{Value, json};
use tokio::sync::mpsc;

/// Bounded backpressure capacity for sandbox -> ACP live terminal chunks.
const TERMINAL_STREAM_CHANNEL_CAPACITY: usize = 64;
/// Maximum number of concurrent terminal streams tracked per turn.
const MAX_ACTIVE_TERMINAL_STREAMS: usize = 64;

struct TerminalStreamState {
    redactor: StreamingRedactor,
    emitted_bytes: usize,
    truncated: bool,
    info_emitted: bool,
}

/// Per-turn stateful emitter for agent-owned live terminal streams.
pub(crate) struct AgentTerminalStreamer {
    session_id: SessionId,
    cwd: CanonicalWorkspaceRoot,
    max_stream_bytes: usize,
    base_redactor: SecretRedactor,
    enabled: bool,
    out_tx: mpsc::Sender<Value>,
    streams: HashMap<String, TerminalStreamState>,
}

impl AgentTerminalStreamer {
    /// Creates a new [`AgentTerminalStreamer`] gated on `caps.terminal_output_meta`.
    #[must_use]
    pub(crate) fn new(
        caps: NegotiatedClientCapabilities,
        session_id: SessionId,
        cwd: CanonicalWorkspaceRoot,
        max_stream_bytes: usize,
        base_redactor: SecretRedactor,
        out_tx: mpsc::Sender<Value>,
    ) -> Self {
        Self {
            session_id,
            cwd,
            max_stream_bytes: max_stream_bytes.max(1),
            base_redactor,
            enabled: caps.terminal_output_meta,
            out_tx,
            streams: HashMap::new(),
        }
    }

    /// Marks `_meta.terminal_info` as already emitted for `terminal_id` (used
    /// when the initial `tool_call` frame already carries `_meta.terminal_info`
    /// so we never emit a duplicate `terminal_info` frame).
    pub(crate) fn mark_terminal_info_emitted(&mut self, terminal_id: &str) {
        if !self.enabled {
            return;
        }
        self.evict_if_full(terminal_id);
        let entry = self
            .streams
            .entry(terminal_id.to_owned())
            .or_insert_with(|| TerminalStreamState {
                redactor: StreamingRedactor::new(self.base_redactor.clone()),
                emitted_bytes: 0,
                truncated: false,
                info_emitted: true,
            });
        entry.info_emitted = true;
    }

    fn evict_if_full(&mut self, incoming_id: &str) {
        if self.streams.len() >= MAX_ACTIVE_TERMINAL_STREAMS
            && !self.streams.contains_key(incoming_id)
            && let Some(evict_key) = self.streams.keys().next().cloned()
        {
            self.streams.remove(&evict_key);
        }
    }

    /// Emits `_meta.terminal_info` once for `(call_id, terminal_id)` when enabled.
    pub(crate) fn ensure_terminal_info(&mut self, call_id: &str, terminal_id: &str) {
        if !self.enabled {
            return;
        }
        self.evict_if_full(terminal_id);
        let entry = self
            .streams
            .entry(terminal_id.to_owned())
            .or_insert_with(|| TerminalStreamState {
                redactor: StreamingRedactor::new(self.base_redactor.clone()),
                emitted_bytes: 0,
                truncated: false,
                info_emitted: false,
            });
        if entry.info_emitted {
            return;
        }
        entry.info_emitted = true;
        let notif = build_notification(
            "session/update",
            json!({
                "sessionId": self.session_id.as_str(),
                "update": {
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": call_id,
                    "content": [
                        {
                            "type": "terminal",
                            "terminalId": terminal_id,
                        }
                    ],
                    "_meta": {
                        "terminal_info": {
                            "terminal_id": terminal_id,
                            "cwd": self.cwd.as_str(),
                        }
                    }
                }
            }),
        );
        send_lifecycle_frame(&self.out_tx, notif);
    }

    /// Processes a raw output chunk through [`StreamingRedactor`], enforces
    /// `max_stream_bytes`, and emits `_meta.terminal_output` when bytes are ready.
    pub(crate) fn on_chunk(&mut self, call_id: &str, terminal_id: &str, raw_chunk: &str) {
        if !self.enabled || raw_chunk.is_empty() {
            return;
        }
        self.ensure_terminal_info(call_id, terminal_id);

        let Some(entry) = self.streams.get_mut(terminal_id) else {
            return;
        };
        if entry.truncated {
            return;
        }
        let redacted = entry.redactor.push_chunk(raw_chunk);
        if redacted.is_empty() {
            return;
        }
        if let Some(bounded) = take_within_budget(
            &mut entry.emitted_bytes,
            &mut entry.truncated,
            &redacted,
            self.max_stream_bytes,
        ) {
            emit_terminal_output_frame(
                &self.out_tx,
                &self.session_id,
                call_id,
                terminal_id,
                &bounded,
            );
        }
    }

    /// Flushes any buffered [`StreamingRedactor`] overlap suffix and emits
    /// `_meta.terminal_exit`.
    pub(crate) fn on_exit(
        &mut self,
        call_id: &str,
        terminal_id: &str,
        exit_code: Option<i32>,
        upstream_truncated: bool,
    ) {
        if let Some((tail_frame, exit_frame)) =
            self.prepare_exit_frames(call_id, terminal_id, exit_code, upstream_truncated)
        {
            if let Some(tail) = tail_frame {
                let _ = self.out_tx.try_send(tail);
            }
            send_lifecycle_frame(&self.out_tx, exit_frame);
        }
    }

    /// Async variant of [`Self::on_exit`] guaranteeing delivery of `_meta.terminal_exit`
    /// under backpressure without dropping lifecycle frames.
    pub(crate) async fn on_exit_async(
        &mut self,
        call_id: &str,
        terminal_id: &str,
        exit_code: Option<i32>,
        upstream_truncated: bool,
    ) {
        if let Some((tail_frame, exit_frame)) =
            self.prepare_exit_frames(call_id, terminal_id, exit_code, upstream_truncated)
        {
            if let Some(tail) = tail_frame {
                let _ = self.out_tx.send(tail).await;
            }
            let _ = self.out_tx.send(exit_frame).await;
        }
    }

    fn prepare_exit_frames(
        &mut self,
        call_id: &str,
        terminal_id: &str,
        exit_code: Option<i32>,
        upstream_truncated: bool,
    ) -> Option<(Option<Value>, Value)> {
        if !self.enabled {
            return None;
        }
        let mut truncated = upstream_truncated;
        let mut tail_frame = None;
        if let Some(TerminalStreamState {
            redactor,
            mut emitted_bytes,
            truncated: mut stream_truncated,
            ..
        }) = self.streams.remove(terminal_id)
        {
            let tail = redactor.finish();
            if !tail.is_empty()
                && !stream_truncated
                && let Some(bounded) = take_within_budget(
                    &mut emitted_bytes,
                    &mut stream_truncated,
                    &tail,
                    self.max_stream_bytes,
                )
            {
                tail_frame = Some(build_terminal_output_frame(
                    &self.session_id,
                    call_id,
                    terminal_id,
                    &bounded,
                ));
            }
            truncated |= stream_truncated;
        }
        let exit_frame = build_notification(
            "session/update",
            json!({
                "sessionId": self.session_id.as_str(),
                "update": {
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": call_id,
                    "_meta": {
                        "terminal_exit": {
                            "terminal_id": terminal_id,
                            "exit_code": exit_code,
                            "truncated": truncated,
                        }
                    }
                }
            }),
        );
        Some((tail_frame, exit_frame))
    }
}

fn send_lifecycle_frame(out_tx: &mpsc::Sender<Value>, notif: Value) {
    if let Err(mpsc::error::TrySendError::Full(unsent)) = out_tx.try_send(notif) {
        let tx = out_tx.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = tx.send(unsent).await;
            });
        }
    }
}

fn take_within_budget(
    emitted_bytes: &mut usize,
    truncated: &mut bool,
    text: &str,
    max_stream_bytes: usize,
) -> Option<String> {
    let remaining = max_stream_bytes.saturating_sub(*emitted_bytes);
    if remaining == 0 {
        *truncated = true;
        return None;
    }
    if text.len() <= remaining {
        *emitted_bytes = emitted_bytes.saturating_add(text.len());
        return Some(text.to_owned());
    }

    let mut cut = remaining;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    *emitted_bytes = max_stream_bytes;
    *truncated = true;
    if cut == 0 {
        None
    } else {
        Some(text[..cut].to_owned())
    }
}

fn build_terminal_output_frame(
    session_id: &SessionId,
    call_id: &str,
    terminal_id: &str,
    data: &str,
) -> Value {
    build_notification(
        "session/update",
        json!({
            "sessionId": session_id.as_str(),
            "update": {
                "sessionUpdate": "tool_call_update",
                "toolCallId": call_id,
                "_meta": {
                    "terminal_output": {
                        "terminal_id": terminal_id,
                        "data": data,
                    }
                }
            }
        }),
    )
}

fn emit_terminal_output_frame(
    out_tx: &mpsc::Sender<Value>,
    session_id: &SessionId,
    call_id: &str,
    terminal_id: &str,
    data: &str,
) {
    let notif = build_terminal_output_frame(session_id, call_id, terminal_id, data);
    let _ = out_tx.try_send(notif);
}

/// Parameters for [`run_sandbox_command_with_live_terminal`].
pub(crate) struct LiveTerminalRunParams<'a> {
    pub(crate) caps: NegotiatedClientCapabilities,
    pub(crate) out_tx: &'a mpsc::Sender<Value>,
    pub(crate) session_id: &'a SessionId,
    pub(crate) workspace_root: &'a CanonicalWorkspaceRoot,
    pub(crate) call_id: &'a str,
    pub(crate) terminal_id: &'a str,
    pub(crate) command: &'a str,
    pub(crate) args: &'a [String],
    pub(crate) timeout: Duration,
    pub(crate) max_output_bytes: usize,
    pub(crate) max_stream_bytes: usize,
    pub(crate) redactor: &'a SecretRedactor,
}

/// Executes an authorized command strictly inside [`WorkspaceSandbox`] while
/// streaming live redacted output via `_meta.terminal_*` when the connected ACP
/// client advertised `clientCapabilities._meta.terminal_output = true`.
pub(crate) async fn run_sandbox_command_with_live_terminal(
    params: LiveTerminalRunParams<'_>,
) -> Result<MediatedCommandOutput, CoreError> {
    let LiveTerminalRunParams {
        caps,
        out_tx,
        session_id,
        workspace_root,
        call_id,
        terminal_id,
        command,
        args,
        timeout,
        max_output_bytes,
        max_stream_bytes,
        redactor,
    } = params;
    if !caps.terminal_output_meta {
        return WorkspaceSandbox::run_command(
            workspace_root,
            command,
            args,
            timeout,
            max_output_bytes,
        )
        .await;
    }

    let safe_title = redactor.redact(&format!("Execute: {command}"));
    let started_frame = build_notification(
        "session/update",
        json!({
            "sessionId": session_id.as_str(),
            "update": {
                "sessionUpdate": "tool_call",
                "toolCallId": call_id,
                "title": safe_title,
                "kind": "execute",
                "status": "in_progress",
                "content": [
                    {
                        "type": "terminal",
                        "terminalId": terminal_id,
                    }
                ],
                "_meta": {
                    "terminal_info": {
                        "terminal_id": terminal_id,
                        "cwd": workspace_root.as_str(),
                    }
                }
            }
        }),
    );
    let _ = out_tx.send(started_frame).await;

    let (chunk_tx, mut chunk_rx) = mpsc::channel::<String>(TERMINAL_STREAM_CHANNEL_CAPACITY);
    let mut streamer = AgentTerminalStreamer::new(
        caps,
        session_id.clone(),
        workspace_root.clone(),
        max_stream_bytes,
        redactor.clone(),
        out_tx.clone(),
    );
    streamer.mark_terminal_info_emitted(terminal_id);

    let owned_call_id = call_id.to_owned();
    let owned_term_id = terminal_id.to_owned();
    let consumer = tokio::spawn(async move {
        while let Some(chunk) = chunk_rx.recv().await {
            streamer.on_chunk(&owned_call_id, &owned_term_id, &chunk);
        }
        streamer
    });

    let run_result = WorkspaceSandbox::run_command_streaming(
        workspace_root,
        command,
        args,
        timeout,
        max_output_bytes,
        Some(chunk_tx),
    )
    .await;

    let mut streamer = match consumer.await {
        Ok(s) => s,
        Err(_) => AgentTerminalStreamer::new(
            caps,
            session_id.clone(),
            workspace_root.clone(),
            max_stream_bytes,
            redactor.clone(),
            out_tx.clone(),
        ),
    };

    match &run_result {
        Ok(out) => {
            streamer
                .on_exit_async(call_id, terminal_id, out.exit_code, out.truncated)
                .await;
            let status = if out.exit_code.unwrap_or(0) == 0 {
                "completed"
            } else {
                "failed"
            };
            let done_frame = build_notification(
                "session/update",
                json!({
                    "sessionId": session_id.as_str(),
                    "update": {
                        "sessionUpdate": "tool_call_update",
                        "toolCallId": call_id,
                        "status": status,
                    }
                }),
            );
            let _ = out_tx.send(done_frame).await;
        }
        Err(_) => {
            streamer
                .on_exit_async(call_id, terminal_id, None, false)
                .await;
            let fail_frame = build_notification(
                "session/update",
                json!({
                    "sessionId": session_id.as_str(),
                    "update": {
                        "sessionUpdate": "tool_call_update",
                        "toolCallId": call_id,
                        "status": "failed",
                    }
                }),
            );
            let _ = out_tx.send(fail_frame).await;
        }
    }

    run_result
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn live_terminal_run_emits_terminal_info_and_exit_exactly_once()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::TempDir::new()?;
        let canonical = std::fs::canonicalize(dir.path())?;
        let root = CanonicalWorkspaceRoot::new(canonical.to_string_lossy().into_owned())?;
        let sid = SessionId::new("sess-term-once")?;
        let (out_tx, mut out_rx) = mpsc::channel::<Value>(64);
        let caps = NegotiatedClientCapabilities {
            terminal_output_meta: true,
            ..NegotiatedClientCapabilities::default()
        };

        let result = run_sandbox_command_with_live_terminal(LiveTerminalRunParams {
            caps,
            out_tx: &out_tx,
            session_id: &sid,
            workspace_root: &root,
            call_id: "call-term-1",
            terminal_id: "term-1",
            command: "/bin/sh",
            args: &[
                "-c".to_owned(),
                "printf 'hello-live-terminal\\n'".to_owned(),
            ],
            timeout: Duration::from_secs(5),
            max_output_bytes: 64 * 1024,
            max_stream_bytes: 64 * 1024,
            redactor: &SecretRedactor::new(),
        })
        .await?;
        assert_eq!(result.exit_code, Some(0));

        let mut info_count = 0usize;
        let mut exit_count = 0usize;
        let mut output_text = String::new();
        while let Ok(frame) = out_rx.try_recv() {
            let meta = &frame["params"]["update"]["_meta"];
            if meta.get("terminal_info").is_some() {
                info_count += 1;
            }
            if let Some(data) = meta["terminal_output"]["data"].as_str() {
                output_text.push_str(data);
            }
            if meta.get("terminal_exit").is_some() {
                exit_count += 1;
                assert_eq!(meta["terminal_exit"]["exit_code"], 0);
            }
        }
        assert_eq!(info_count, 1, "expected exact 1 _meta.terminal_info frame");
        assert_eq!(exit_count, 1, "expected exact 1 _meta.terminal_exit frame");
        assert!(output_text.contains("hello-live-terminal"));
        Ok(())
    }
}
