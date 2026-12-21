// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded inbound framing and diagnostic capture for child output pipes.

use std::sync::Arc;
use std::time::Duration;

use kat0_nexus_core::config::PayloadLimits;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::redaction::{WireDirection, WireTracer};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::{ChildStderr, ChildStdout};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

const MAX_STDERR_TAIL_BYTES: usize = 2_048;

/// Reads one newline-delimited frame enforcing `limits.max_message_bytes`
/// without allocating unbounded memory.
///
/// Returns `Ok(None)` on clean EOF.
pub async fn read_bounded_line<R>(
    reader: &mut R,
    limits: PayloadLimits,
) -> Result<Option<String>, CoreError>
where
    R: AsyncBufRead + Unpin,
{
    let max_bytes = limits.max_message_bytes;
    let mut collected = Vec::new();
    let mut exceeded = false;
    let mut total_seen: usize = 0;

    loop {
        let available = reader.fill_buf().await.map_err(|err| {
            CoreError::Runtime(format!("I/O error reading JSON-RPC frame: {err}"))
        })?;

        if available.is_empty() {
            if exceeded {
                return Err(CoreError::BudgetExceeded {
                    requested: total_seen,
                    limit: max_bytes,
                });
            }
            if collected.is_empty() {
                return Ok(None);
            }
            break;
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let segment = &available[..nl_pos];
            total_seen = total_seen.saturating_add(segment.len());
            if !exceeded {
                if collected.len().saturating_add(segment.len()) > max_bytes {
                    exceeded = true;
                } else {
                    collected.extend_from_slice(segment);
                }
            }
            reader.consume(nl_pos + 1);
            if exceeded {
                return Err(CoreError::BudgetExceeded {
                    requested: total_seen,
                    limit: max_bytes,
                });
            }
            break;
        }

        let len = available.len();
        total_seen = total_seen.saturating_add(len);
        if !exceeded {
            if collected.len().saturating_add(len) > max_bytes {
                exceeded = true;
                collected.clear();
            } else {
                collected.extend_from_slice(available);
            }
        }
        reader.consume(len);
    }

    if collected.last() == Some(&b'\r') {
        collected.pop();
    }

    String::from_utf8(collected)
        .map(Some)
        .map_err(|err| CoreError::Runtime(format!("non-UTF-8 JSON-RPC frame: {err}")))
}

/// Owns the read side of a transport and its background diagnostics.
#[derive(Debug)]
pub(crate) struct ChildReader {
    stdout: BufReader<ChildStdout>,
    stderr_tail: Arc<Mutex<Vec<u8>>>,
    stderr_task: Option<JoinHandle<()>>,
    limits: PayloadLimits,
    tracer: WireTracer,
}

impl ChildReader {
    /// Attaches the child output pipes and starts capturing bounded stderr.
    pub(crate) fn new(
        stdout: ChildStdout,
        stderr: Option<ChildStderr>,
        channel: &str,
        limits: PayloadLimits,
        tracer: WireTracer,
    ) -> Self {
        let stderr_tail = Arc::new(Mutex::new(Vec::new()));
        let stderr_tracer = tracer.clone();
        let stderr_channel = format!("{channel}-stderr");
        let stderr_task = stderr.map(|mut stderr_pipe| {
            let tail = Arc::clone(&stderr_tail);
            tokio::spawn(async move {
                let mut chunk = [0_u8; 512];
                loop {
                    match stderr_pipe.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stderr_tracer.has_sink() {
                                let text = String::from_utf8_lossy(&chunk[..n]);
                                for line in text.lines() {
                                    let trimmed = line.trim();
                                    if !trimmed.is_empty() {
                                        stderr_tracer.record_stderr(&stderr_channel, trimmed);
                                    }
                                }
                            }
                            let mut guard = tail.lock().await;
                            guard.extend_from_slice(&chunk[..n]);
                            if guard.len() > MAX_STDERR_TAIL_BYTES {
                                let excess = guard.len() - MAX_STDERR_TAIL_BYTES;
                                guard.drain(..excess);
                            }
                        }
                    }
                }
            })
        });

        Self {
            stdout: BufReader::new(stdout),
            stderr_tail,
            stderr_task,
            limits,
            tracer,
        }
    }

    /// Reads a single frame under the caller's timeout.
    pub(crate) async fn read_line(&mut self) -> Result<Option<String>, CoreError> {
        read_bounded_line(&mut self.stdout, self.limits).await
    }

    /// Emits a redacted inbound trace for a received frame when enabled.
    pub(crate) fn trace_frame(&self, channel: &str, line: &str) {
        if let Some(trace_line) = self
            .tracer
            .format_frame(channel, WireDirection::Inbound, line)
        {
            eprintln!("{trace_line}");
        }
    }

    /// Returns a bounded, redacted stderr tail for EOF diagnostics.
    pub(crate) async fn redacted_stderr_summary(&mut self) -> Option<String> {
        if let Some(handle) = self.stderr_task.as_mut()
            && tokio::time::timeout(Duration::from_millis(50), handle)
                .await
                .is_ok()
        {
            self.stderr_task = None;
        }
        let guard = self.stderr_tail.lock().await;
        if guard.is_empty() {
            return None;
        }
        let raw = String::from_utf8_lossy(&guard);
        let redacted = self.tracer.redact(raw.trim());
        if redacted.is_empty() {
            None
        } else {
            Some(redacted.replace('\r', " ").replace('\n', " | "))
        }
    }

    /// Stops the background stderr task once the process is closed.
    pub(super) fn abort_stderr_capture(&mut self) {
        if let Some(handle) = self.stderr_task.take() {
            handle.abort();
        }
    }
}

impl Drop for ChildReader {
    fn drop(&mut self) {
        self.abort_stderr_capture();
    }
}
