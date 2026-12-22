// SPDX-License-Identifier: AGPL-3.0-only

//! Outbound framing and serialization of concurrent writes to child stdin.

use std::sync::Arc;

use kat0_nexus_core::config::PayloadLimits;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::build_notification;
use kat0_nexus_core::redaction::{WireDirection, WireTracer};
use serde_json::Value;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::process::ChildStdin;
use tokio::sync::Mutex;

/// Serializes and writes one newline-delimited JSON-RPC frame, enforcing
/// `limits.max_message_bytes` and emitting a redacted `--trace-wire` line when enabled.
pub async fn write_bounded_frame<W>(
    writer: &mut W,
    frame: &Value,
    channel: &str,
    limits: PayloadLimits,
    tracer: &WireTracer,
) -> Result<(), CoreError>
where
    W: AsyncWrite + Unpin,
{
    let serialized = serde_json::to_string(frame)
        .map_err(|err| CoreError::Runtime(format!("failed to serialize JSON-RPC frame: {err}")))?;
    limits.check_message_bytes(serialized.len())?;

    if let Some(trace_line) = tracer.format_frame(channel, WireDirection::Outbound, &serialized) {
        eprintln!("{trace_line}");
    }

    writer
        .write_all(serialized.as_bytes())
        .await
        .map_err(|err| CoreError::Runtime(format!("I/O error writing JSON-RPC frame: {err}")))?;
    writer
        .write_all(b"\n")
        .await
        .map_err(|err| CoreError::Runtime(format!("I/O error writing frame newline: {err}")))?;
    writer
        .flush()
        .await
        .map_err(|err| CoreError::Runtime(format!("I/O error flushing JSON-RPC stream: {err}")))?;
    Ok(())
}

/// Cloneable, short-lock handle for writing JSON-RPC messages to a child's `stdin` concurrently while
/// another task awaits `stdout`.
#[derive(Debug, Clone)]
pub(crate) struct ChildStdinHandle {
    channel: &'static str,
    stdin: Arc<Mutex<Option<ChildStdin>>>,
    limits: PayloadLimits,
    tracer: WireTracer,
}

impl ChildStdinHandle {
    /// Binds a child input pipe to its frame limits and tracing configuration.
    pub(super) fn new(
        stdin: ChildStdin,
        channel: &'static str,
        limits: PayloadLimits,
        tracer: WireTracer,
    ) -> Self {
        Self {
            channel,
            stdin: Arc::new(Mutex::new(Some(stdin))),
            limits,
            tracer,
        }
    }

    /// Closes the underlying child `stdin` pipe so subsequent writes fail immediately.
    pub(crate) async fn close(&self) {
        self.stdin.lock().await.take();
    }

    /// Writes a single JSON-RPC notification frame immediately to child `stdin`.
    pub(crate) async fn send_notification(
        &self,
        method: &str,
        params: Value,
    ) -> Result<(), CoreError> {
        self.write_frame(&build_notification(method, params)).await
    }

    /// Serializes writes from all handles sharing this pipe.
    pub(crate) async fn write_frame(&self, frame: &Value) -> Result<(), CoreError> {
        let mut guard = self.stdin.lock().await;
        let Some(stdin) = guard.as_mut() else {
            return Err(CoreError::Runtime(format!(
                "I/O error writing JSON-RPC frame: '{}' stdin is closed",
                self.channel
            )));
        };
        write_bounded_frame(stdin, frame, self.channel, self.limits, &self.tracer).await
    }
}
