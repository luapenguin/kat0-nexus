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

use kat0_nexus_core::text::truncate_utf8;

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

impl TerminalStreamState {
    /// Returns the part of `text` that still fits in `max_stream_bytes`, marking
    /// the stream as truncated when some of it does not.
    fn take_within_budget<'t>(
        &mut self,
        text: &'t str,
        max_stream_bytes: usize,
    ) -> Option<&'t str> {
        let remaining = max_stream_bytes.saturating_sub(self.emitted_bytes);
        let bounded = truncate_utf8(text, remaining);
        self.truncated |= bounded.len() < text.len();
        self.emitted_bytes = self.emitted_bytes.saturating_add(bounded.len());
        (!bounded.is_empty()).then_some(bounded)
    }
}

/// Per-turn stateful renderer for agent-owned live terminal streams.
///
/// It only builds ordered frames: each caller delivers them under its own
/// backpressure policy.
pub(crate) struct AgentTerminalStreamer {
    session_id: SessionId,
    cwd: CanonicalWorkspaceRoot,
    max_stream_bytes: usize,
    base_redactor: SecretRedactor,
    enabled: bool,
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
    ) -> Self {
        Self {
            session_id,
            cwd,
            max_stream_bytes: max_stream_bytes.max(1),
            base_redactor,
            enabled: caps.terminal_output_meta,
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

    /// Renders `_meta.terminal_info` the first time `terminal_id` is seen.
    fn terminal_info_frame(&mut self, call_id: &str, terminal_id: &str) -> Option<Value> {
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
            return None;
        }
        entry.info_emitted = true;
        Some(build_notification(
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
        ))
    }

    /// Processes a raw output chunk through [`StreamingRedactor`], enforces
    /// `max_stream_bytes`, and renders `_meta.terminal_output` when bytes are ready.
    #[must_use]
    pub(crate) fn on_chunk(
        &mut self,
        call_id: &str,
        terminal_id: &str,
        raw_chunk: &str,
    ) -> Vec<Value> {
        let mut frames = Vec::new();
        if !self.enabled || raw_chunk.is_empty() {
            return frames;
        }
        frames.extend(self.terminal_info_frame(call_id, terminal_id));

        let Some(entry) = self.streams.get_mut(terminal_id) else {
            return frames;
        };
        if entry.truncated {
            return frames;
        }
        let redacted = entry.redactor.push_chunk(raw_chunk);
        if let Some(bounded) = entry.take_within_budget(&redacted, self.max_stream_bytes) {
            frames.push(build_terminal_output_frame(
                &self.session_id,
                call_id,
                terminal_id,
                bounded,
            ));
        }
        frames
    }

    /// Renders any buffered [`StreamingRedactor`] suffix followed by
    /// `_meta.terminal_exit`.
    #[must_use]
    pub(crate) fn on_exit(
        &mut self,
        call_id: &str,
        terminal_id: &str,
        exit_code: Option<i32>,
        upstream_truncated: bool,
    ) -> Vec<Value> {
        let mut frames = Vec::new();
        if !self.enabled {
            return frames;
        }
        let mut truncated = upstream_truncated;
        if let Some(mut entry) = self.streams.remove(terminal_id) {
            let tail = entry.redactor.finish();
            if !entry.truncated
                && let Some(bounded) = entry.take_within_budget(&tail, self.max_stream_bytes)
            {
                frames.push(build_terminal_output_frame(
                    &self.session_id,
                    call_id,
                    terminal_id,
                    bounded,
                ));
            }
            truncated |= entry.truncated;
        }
        frames.push(build_notification(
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
        ));
        frames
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
    );
    streamer.mark_terminal_info_emitted(terminal_id);

    // Awaiting each frame propagates backpressure to the command instead of
    // silently dropping output. Once the client is gone the receiver is dropped
    // and the command still runs to completion.
    let forward_chunks = async {
        while let Some(chunk) = chunk_rx.recv().await {
            let frames = streamer.on_chunk(call_id, terminal_id, &chunk);
            if !send_all(out_tx, frames).await {
                break;
            }
        }
        drop(chunk_rx);
    };
    let (run_result, ()) = tokio::join!(
        WorkspaceSandbox::run_command_streaming(
            workspace_root,
            command,
            args,
            timeout,
            max_output_bytes,
            Some(chunk_tx),
        ),
        forward_chunks,
    );

    let (exit_code, truncated, status) = match &run_result {
        Ok(out) if out.exit_code.unwrap_or(0) == 0 => (out.exit_code, out.truncated, "completed"),
        Ok(out) => (out.exit_code, out.truncated, "failed"),
        Err(_) => (None, false, "failed"),
    };
    let mut closing_frames = streamer.on_exit(call_id, terminal_id, exit_code, truncated);
    closing_frames.push(build_notification(
        "session/update",
        json!({
            "sessionId": session_id.as_str(),
            "update": {
                "sessionUpdate": "tool_call_update",
                "toolCallId": call_id,
                "status": status,
            }
        }),
    ));
    if !send_all(out_tx, closing_frames).await {
        tracing::warn!("client disconnected before live terminal output was fully delivered");
    }

    run_result
}

/// Sends `frames` in order, awaiting queue room. Returns `false` once the
/// outbound channel is closed.
async fn send_all(out_tx: &mpsc::Sender<Value>, frames: Vec<Value>) -> bool {
    for frame in frames {
        if out_tx.send(frame).await.is_err() {
            return false;
        }
    }
    true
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
