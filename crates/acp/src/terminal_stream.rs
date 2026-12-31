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

use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;
use std::time::Duration;

use kat0_nexus_core::capabilities::NegotiatedClientCapabilities;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::build_notification;
use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
use kat0_nexus_core::redaction::{SecretRedactor, StreamingRedactor};
use kat0_nexus_core::runtime::{
    MediatedCommandOutput, ToolCallEventKind, ToolCallEventStatus, TurnEvent, TurnEventSink,
};
use kat0_nexus_core::session::SessionId;
use kat0_nexus_runtimes::{CommandCaptureOptions, WorkspaceSandbox};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use kat0_nexus_core::text::truncate_utf8;

/// Bounded backpressure capacity for sandbox -> ACP live terminal chunks.
const TERMINAL_STREAM_CHANNEL_CAPACITY: usize = 64;
/// Maximum number of concurrent terminal streams tracked per turn.
const MAX_ACTIVE_TERMINAL_STREAMS: usize = 64;
/// Maximum distinct activity identifiers remembered per attempt.
pub(crate) const MAX_ACTIVITY_IDS: usize = 4096;

/// Bounds the retained size of each activity identifier.
pub(crate) fn activity_id_is_bounded(id: &str) -> bool {
    id.len() <= 1024
}

/// Attempt-local delivery and cancellation for inline mediated commands.
pub(crate) struct MediatedTerminalContext {
    pub(crate) sink: Mutex<TurnEventSink>,
    pub(crate) cancelled: CancellationToken,
}

tokio::task_local! {
    /// Routes inline runtime callbacks into the same ordered attempt stream.
    pub(crate) static MEDIATED_TERMINAL_CONTEXT: MediatedTerminalContext;
}

fn emit_mediated_event(event: TurnEvent) {
    let _ = MEDIATED_TERMINAL_CONTEXT.try_with(|ctx| {
        ctx.sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)(event);
    });
}

struct TerminalStreamState {
    redactor: StreamingRedactor,
    emitted_bytes: usize,
    truncated: bool,
    call_id: String,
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
    streams: BTreeMap<String, TerminalStreamState>,
    closed: HashSet<String>,
    rejected: bool,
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
            streams: BTreeMap::new(),
            closed: HashSet::new(),
            rejected: false,
        }
    }

    /// Indicates that some terminal activity could not be admitted.
    pub(crate) fn rejected_activity(&self) -> bool {
        self.rejected
    }

    /// Returns whether `terminal_id` currently has an open, announced stream.
    pub(crate) fn is_open(&self, terminal_id: &str) -> bool {
        self.streams.contains_key(terminal_id)
    }

    /// Drops a stream whose initial `_meta.terminal_info` frame was never queued.
    pub(crate) fn discard_unannounced(&mut self, terminal_id: &str) {
        self.streams.remove(terminal_id);
    }

    fn terminal_info_frame(&self, call_id: &str, terminal_id: &str) -> Value {
        build_notification(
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
        )
    }

    fn open(&mut self, call_id: &str, terminal_id: &str, frames: &mut Vec<Value>) -> bool {
        if !self.enabled || self.closed.contains(terminal_id) {
            return false;
        }
        if let Some(entry) = self.streams.get(terminal_id) {
            return entry.call_id == call_id;
        }
        if self.closed.len() + self.streams.len() >= MAX_ACTIVITY_IDS
            || !activity_id_is_bounded(call_id)
            || !activity_id_is_bounded(terminal_id)
        {
            self.rejected = true;
            return false;
        }
        if self.streams.len() >= MAX_ACTIVE_TERMINAL_STREAMS
            && let Some(key) = self.streams.keys().next().cloned()
        {
            frames.extend(self.close(&key, None, true));
        }
        self.streams.insert(
            terminal_id.to_owned(),
            TerminalStreamState {
                redactor: StreamingRedactor::new(self.base_redactor.clone()),
                emitted_bytes: 0,
                truncated: false,
                call_id: call_id.to_owned(),
            },
        );
        frames.push(self.terminal_info_frame(call_id, terminal_id));
        true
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
        if !self.open(call_id, terminal_id, &mut frames) || raw_chunk.is_empty() {
            return frames;
        }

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
        if self.open(call_id, terminal_id, &mut frames) {
            frames.extend(self.close(terminal_id, exit_code, upstream_truncated));
        }
        frames
    }

    /// Closes each still-open stream and drops any incomplete redaction suffix.
    pub(crate) fn finish(&mut self) -> Vec<Value> {
        let mut frames = Vec::new();
        while let Some(id) = self.streams.keys().next().cloned() {
            frames.extend(self.close(&id, None, true));
        }
        frames
    }

    fn close(&mut self, terminal_id: &str, exit_code: Option<i32>, truncated: bool) -> Vec<Value> {
        let mut frames = Vec::new();
        let Some(mut entry) = self.streams.remove(terminal_id) else {
            return frames;
        };
        self.closed.insert(terminal_id.to_owned());
        // A forced exit has no reliable continuation for a partial secret.
        if exit_code.is_some() || !truncated {
            let tail = entry.redactor.finish();
            if !entry.truncated
                && let Some(bounded) = entry.take_within_budget(&tail, self.max_stream_bytes)
            {
                frames.push(build_terminal_output_frame(
                    &self.session_id,
                    &entry.call_id,
                    terminal_id,
                    bounded,
                ));
            }
        }
        let truncated = truncated || entry.truncated;
        frames.push(build_notification(
            "session/update",
            json!({
                "sessionId": self.session_id.as_str(),
                "update": {
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": entry.call_id,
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
    pub(crate) workspace_root: &'a CanonicalWorkspaceRoot,
    pub(crate) call_id: &'a str,
    pub(crate) terminal_id: &'a str,
    pub(crate) command: &'a str,
    pub(crate) args: &'a [String],
    pub(crate) timeout: Duration,
    pub(crate) max_output_bytes: usize,
    pub(crate) suffix_only: bool,
    pub(crate) redactor: &'a SecretRedactor,
}

/// Executes an authorized command strictly inside [`WorkspaceSandbox`] while
/// streaming live redacted output via `_meta.terminal_*` when the connected ACP
/// client advertised `clientCapabilities._meta.terminal_output = true`.
pub(crate) async fn run_sandbox_command_with_live_terminal(
    params: LiveTerminalRunParams<'_>,
) -> Result<MediatedCommandOutput, CoreError> {
    let context = MEDIATED_TERMINAL_CONTEXT
        .try_with(|ctx| ctx.cancelled.clone())
        .ok();
    let stream_output = params.caps.terminal_output_meta && context.is_some();
    let cancelled = async move {
        if let Some(cancelled) = context {
            cancelled.cancelled().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    let LiveTerminalRunParams {
        workspace_root,
        call_id,
        terminal_id,
        command,
        args,
        timeout,
        max_output_bytes,
        suffix_only,
        redactor,
        ..
    } = params;
    let run = |chunk_tx| {
        WorkspaceSandbox::run_command_until(
            workspace_root,
            command,
            args,
            timeout,
            CommandCaptureOptions {
                max_bytes: max_output_bytes,
                suffix_only,
                redactor,
                chunk_tx,
            },
            cancelled,
        )
    };
    if !stream_output {
        return run(None).await;
    }

    emit_mediated_event(TurnEvent::ToolCallStarted {
        call_id: call_id.to_owned(),
        title: format!("Execute: {command}"),
        kind: ToolCallEventKind::Execute,
        status: ToolCallEventStatus::InProgress,
        locations: Vec::new(),
        diff: None,
    });
    emit_mediated_event(TurnEvent::TerminalOutputDelta {
        call_id: call_id.to_owned(),
        terminal_id: terminal_id.to_owned(),
        chunk: String::new(),
    });
    let (chunk_tx, mut chunk_rx) = mpsc::channel::<String>(TERMINAL_STREAM_CHANNEL_CAPACITY);
    let forward_chunks = async {
        while let Some(chunk) = chunk_rx.recv().await {
            emit_mediated_event(TurnEvent::TerminalOutputDelta {
                call_id: call_id.to_owned(),
                terminal_id: terminal_id.to_owned(),
                chunk,
            });
        }
    };
    let (run_result, ()) = tokio::join!(run(Some(chunk_tx)), forward_chunks);

    let (exit_code, truncated) = match &run_result {
        Ok(out) => (out.exit_code, out.truncated),
        Err(_) => (None, true),
    };
    emit_mediated_event(TurnEvent::TerminalExited {
        call_id: call_id.to_owned(),
        terminal_id: terminal_id.to_owned(),
        exit_code,
        truncated,
    });
    emit_mediated_event(TurnEvent::ToolCallUpdated {
        call_id: call_id.to_owned(),
        title: None,
        kind: None,
        status: Some(if exit_code == Some(0) {
            ToolCallEventStatus::Completed
        } else {
            ToolCallEventStatus::Failed
        }),
        output: None,
        locations: Vec::new(),
        diff: None,
    });
    run_result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eviction_closes_the_stream_and_late_events_cannot_reopen_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut streamer = AgentTerminalStreamer::new(
            NegotiatedClientCapabilities {
                terminal_output_meta: true,
                ..NegotiatedClientCapabilities::default()
            },
            SessionId::new("capacity-test")?,
            CanonicalWorkspaceRoot::new("/workspace".to_owned())?,
            1024,
            SecretRedactor::new(),
        );
        for i in 0..MAX_ACTIVE_TERMINAL_STREAMS {
            let id = format!("{i:02}");
            assert!(!streamer.on_chunk(&id, &id, "data").is_empty());
        }
        let frames = streamer.on_chunk("new", "new", "data");
        let first = frames.first().ok_or("missing eviction frame")?;
        let exit = &first["params"]["update"]["_meta"]["terminal_exit"];
        assert_eq!(first["params"]["update"]["toolCallId"], "00");
        assert_eq!(exit["terminal_id"], "00");
        assert_eq!(exit["truncated"], true);
        assert!(exit["exit_code"].is_null());
        assert!(streamer.on_chunk("00", "00", "late").is_empty());
        assert!(streamer.on_exit("00", "00", Some(0), false).is_empty());
        assert_eq!(streamer.finish().len(), MAX_ACTIVE_TERMINAL_STREAMS);
        assert!(streamer.finish().is_empty());
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelling_a_running_mediated_command_terminates_the_process()
    -> Result<(), Box<dyn std::error::Error>> {
        let workspace = tempfile::tempdir()?;
        let cwd = workspace.path().canonicalize()?;
        let root = CanonicalWorkspaceRoot::new(cwd.to_string_lossy().into_owned())?;
        let cancel = CancellationToken::new();
        let cancelled = cancel.clone();
        let (pid_tx, pid_rx) = tokio::sync::oneshot::channel();
        let mut pid_tx = Some(pid_tx);
        let sink: TurnEventSink = Box::new(move |event| {
            if let TurnEvent::TerminalOutputDelta { chunk, .. } = event
                && let Ok(pid) = chunk.trim().parse::<u32>()
                && let Some(tx) = pid_tx.take()
            {
                let _ = tx.send(pid);
            }
        });
        let args = [
            "-c".to_owned(),
            r#"printf '%s\n' "$$"; exec /bin/sleep 30"#.to_owned(),
        ];
        let redactor = SecretRedactor::new();
        let command = MEDIATED_TERMINAL_CONTEXT.scope(
            MediatedTerminalContext {
                sink: Mutex::new(sink),
                cancelled,
            },
            run_sandbox_command_with_live_terminal(LiveTerminalRunParams {
                caps: NegotiatedClientCapabilities {
                    terminal_output_meta: true,
                    ..NegotiatedClientCapabilities::default()
                },
                workspace_root: &root,
                call_id: "cancelled-command",
                terminal_id: "cancelled-terminal",
                command: "/bin/sh",
                args: &args,
                timeout: Duration::from_secs(30),
                max_output_bytes: 1024,
                suffix_only: false,
                redactor: &redactor,
            }),
        );
        let (result, pid) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(command, async {
                let pid = pid_rx.await;
                cancel.cancel();
                pid
            })
        })
        .await
        .map_err(|_| "mediated command did not start and stop within the test deadline")?;
        assert!(
            matches!(result, Err(CoreError::Runtime(message)) if message == "mediated command cancelled")
        );
        let pid = pid?.to_string();
        let status = tokio::process::Command::new("/bin/kill")
            .args(["-0", &pid])
            .stderr(std::process::Stdio::null())
            .status()
            .await?;
        assert!(
            !status.success(),
            "mediated process {pid} was still present"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mediated_command_under_a_cancelled_session_turn_stops_immediately()
    -> Result<(), Box<dyn std::error::Error>> {
        let workspace = tempfile::tempdir()?;
        let cwd = workspace.path().canonicalize()?;
        let root = CanonicalWorkspaceRoot::new(cwd.to_string_lossy().into_owned())?;
        // The turn token inherits a cancellation that happened before the
        // command started, as after `session/cancel` or a session close.
        let session = CancellationToken::new();
        let turn = session.child_token();
        session.cancel();
        let sink: TurnEventSink = Box::new(|_| {});
        let args = ["-c".to_owned(), "exec /bin/sleep 30".to_owned()];
        let redactor = SecretRedactor::new();
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            MEDIATED_TERMINAL_CONTEXT.scope(
                MediatedTerminalContext {
                    sink: Mutex::new(sink),
                    cancelled: turn,
                },
                run_sandbox_command_with_live_terminal(LiveTerminalRunParams {
                    caps: NegotiatedClientCapabilities::default(),
                    workspace_root: &root,
                    call_id: "pre-cancelled-command",
                    terminal_id: "pre-cancelled-terminal",
                    command: "/bin/sh",
                    args: &args,
                    timeout: Duration::from_secs(30),
                    max_output_bytes: 1024,
                    suffix_only: false,
                    redactor: &redactor,
                }),
            ),
        )
        .await
        .map_err(|_| "a cancelled turn still ran its mediated command")?;
        assert!(
            matches!(result, Err(CoreError::Runtime(message)) if message == "mediated command cancelled")
        );
        Ok(())
    }
}
