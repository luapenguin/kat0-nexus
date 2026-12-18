// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded, secret-redacting NDJSON JSON-RPC 2.0 framing and child-process
//! client shared across ACP and App Server adapters.

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use kat0_nexus_core::config::PayloadLimits;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::{
    ERR_METHOD_NOT_FOUND, InboundFrame, JsonRpcError, build_notification, build_request,
    build_response_err, build_response_ok, parse_frame,
};
use kat0_nexus_core::redaction::{WireDirection, WireTracer};
use serde_json::{Value, json};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::process::{ChildStdin, ChildStdout};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::supervisor::{ChildEnvPolicy, ManagedProcess, ProcessSpawnSpec, ShutdownStage};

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

/// Cloneable, short-lock handle for writing JSON-RPC notifications (such as
/// `session/cancel` or `turn/cancel`) to a child's `stdin` concurrently while
/// another task awaits `stdout`.
#[derive(Debug, Clone)]
pub(crate) struct ChildStdinHandle {
    channel: &'static str,
    stdin: Arc<Mutex<ChildStdin>>,
    limits: PayloadLimits,
    tracer: WireTracer,
}

impl ChildStdinHandle {
    /// Writes a single JSON-RPC notification frame immediately to child `stdin`.
    pub(crate) async fn send_notification(
        &self,
        method: &str,
        params: Value,
    ) -> Result<(), CoreError> {
        let frame = build_notification(method, params);
        let mut stdin = self.stdin.lock().await;
        write_bounded_frame(&mut *stdin, &frame, self.channel, self.limits, &self.tracer).await
    }

    async fn write_frame(&self, frame: &Value) -> Result<(), CoreError> {
        let mut stdin = self.stdin.lock().await;
        write_bounded_frame(&mut *stdin, frame, self.channel, self.limits, &self.tracer).await
    }
}

/// Upper bound on captured child `stderr` bytes retained for startup/crash diagnostics.
const MAX_STDERR_TAIL_BYTES: usize = 2_048;

/// Activity-aware timeout budget for child JSON-RPC turns.
///
/// `idle` resets on every frame received from the child runtime, while
/// `max_total` enforces an absolute upper bound for the entire turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TurnTimeouts {
    /// Maximum silence between consecutive inbound frames or callbacks.
    pub(crate) idle: Duration,
    /// Hard wall-clock ceiling for the entire request/turn.
    pub(crate) max_total: Duration,
}

impl TurnTimeouts {
    /// Creates a fixed timeout where `idle == max_total` (suitable for short RPCs).
    #[must_use]
    pub(crate) const fn fixed(timeout: Duration) -> Self {
        Self {
            idle: timeout,
            max_total: timeout,
        }
    }

    /// Creates an activity-aware budget ensuring `idle <= max_total`.
    #[must_use]
    pub(crate) fn new(idle: Duration, max_total: Duration) -> Self {
        let clamped_max = max_total.max(Duration::from_millis(1));
        let clamped_idle = idle.max(Duration::from_millis(1)).min(clamped_max);
        Self {
            idle: clamped_idle,
            max_total: clamped_max,
        }
    }
}

/// Returns `true` when `err` represents a runtime RPC/turn timeout so adapters
/// can cleanly recycle a potentially desynchronized child process.
pub(crate) fn is_runtime_timeout_error(err: &CoreError) -> bool {
    matches!(err, CoreError::Runtime(msg) if msg.contains("timed out") || msg.contains("idle timeout") || msg.contains("max turn timeout"))
}

/// Supervised child-process JSON-RPC 2.0 client over STDIO pipes.
#[derive(Debug)]
pub(crate) struct ChildJsonRpcClient {
    channel: &'static str,
    process: ManagedProcess,
    stdin: ChildStdinHandle,
    stdout: BufReader<ChildStdout>,
    stderr_tail: Arc<Mutex<Vec<u8>>>,
    stderr_task: Option<JoinHandle<()>>,
    limits: PayloadLimits,
    tracer: WireTracer,
    next_id: u64,
}

/// Spawn configuration for [`ChildJsonRpcClient::spawn_with_env`].
pub(crate) struct ChildJsonRpcSpawn<'a> {
    pub(crate) channel: &'static str,
    pub(crate) program: &'a str,
    pub(crate) args: &'a [String],
    pub(crate) extra_env: &'a [(String, String)],
    pub(crate) blocked_env_vars: &'a [String],
    pub(crate) limits: PayloadLimits,
    pub(crate) tracer: WireTracer,
}

impl ChildJsonRpcClient {
    /// Spawns a child process with explicit extra environment variables inside
    /// its own Unix process group, removing any configured secret `blocked_env_vars`,
    /// and attaches bounded NDJSON JSON-RPC pipes.
    pub(crate) async fn spawn_with_env(spec: ChildJsonRpcSpawn<'_>) -> Result<Self, CoreError> {
        let ChildJsonRpcSpawn {
            channel,
            program,
            args,
            extra_env,
            blocked_env_vars,
            limits,
            tracer,
        } = spec;
        let mut process = ManagedProcess::spawn_with_policy(ProcessSpawnSpec {
            program,
            args,
            current_dir: None,
            env_policy: ChildEnvPolicy::InheritExcluding(blocked_env_vars),
            extra_env,
            stdin: Stdio::piped(),
            stdout: Stdio::piped(),
            stderr: Stdio::piped(),
        })
        .await
        .map_err(|err| CoreError::Runtime(format!("failed to spawn runtime '{program}': {err}")))?;

        let stdin_pipe = process
            .take_stdin()
            .ok_or_else(|| CoreError::Runtime("child process missing piped stdin".to_owned()))?;
        let stdout = process
            .take_stdout()
            .ok_or_else(|| CoreError::Runtime("child process missing piped stdout".to_owned()))?;
        let stderr_tail = Arc::new(Mutex::new(Vec::new()));
        let stderr_tracer = tracer.clone();
        let stderr_channel = format!("{channel}-stderr");
        let stderr_task = process.take_stderr().map(|mut stderr_pipe| {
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

        let stdin = ChildStdinHandle {
            channel,
            stdin: Arc::new(Mutex::new(stdin_pipe)),
            limits,
            tracer: tracer.clone(),
        };

        Ok(Self {
            channel,
            process,
            stdin,
            stdout: BufReader::new(stdout),
            stderr_tail,
            stderr_task,
            limits,
            tracer,
            next_id: 1,
        })
    }

    /// Returns a cloneable writer handle safe to use concurrently during active turns.
    pub(crate) fn stdin_handle(&self) -> ChildStdinHandle {
        self.stdin.clone()
    }

    /// Sends a JSON-RPC notification without awaiting a response.
    pub(crate) async fn send_notification(
        &mut self,
        method: &str,
        params: Value,
    ) -> Result<(), CoreError> {
        self.stdin.send_notification(method, params).await
    }

    /// Sends a JSON-RPC request and awaits the matching response within `timeout`,
    /// forwarding any interleaved notifications to `on_notification`.
    pub(crate) async fn send_request(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
        on_notification: impl FnMut(&str, &Value),
    ) -> Result<Value, CoreError> {
        self.send_request_with_handler(
            method,
            params,
            TurnTimeouts::fixed(timeout),
            on_notification,
            |req_m, _| {
                let msg = format!("client callback '{req_m}' is not handled in this context");
                Box::pin(async move { Err(JsonRpcError::new(ERR_METHOD_NOT_FOUND, msg)) })
            },
        )
        .await
    }

    /// Sends a JSON-RPC request and awaits the matching response using an
    /// activity-aware [`TurnTimeouts`] budget (`idle` resets on every inbound
    /// frame while `max_total` enforces a hard wall-clock ceiling), forwarding
    /// notifications to `on_notification` and mediating inbound child-initiated
    /// requests (`requestApproval`, `session/request_permission`, `fs/*`,
    /// `terminal/*`) via `on_request`.
    pub(crate) async fn send_request_with_handler<F>(
        &mut self,
        method: &str,
        params: Value,
        timeouts: TurnTimeouts,
        mut on_notification: impl FnMut(&str, &Value),
        mut on_request: F,
    ) -> Result<Value, CoreError>
    where
        F: FnMut(
            String,
            Value,
        )
            -> kat0_nexus_core::runtime::BoxFuture<'static, Result<Value, JsonRpcError>>,
    {
        let request_id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let expected_id = json!(request_id);

        let frame = build_request(request_id, method, params);
        self.stdin.write_frame(&frame).await?;

        let hard_deadline = tokio::time::Instant::now() + timeouts.max_total;

        loop {
            let now = tokio::time::Instant::now();
            if now >= hard_deadline {
                return Err(CoreError::Runtime(format!(
                    "{} exceeded max turn timeout ({}ms) waiting for '{method}'",
                    self.channel,
                    timeouts.max_total.as_millis()
                )));
            }
            let remaining = hard_deadline.saturating_duration_since(now);
            let step_budget = timeouts.idle.min(remaining);

            let maybe_line = match tokio::time::timeout(
                step_budget,
                read_bounded_line(&mut self.stdout, self.limits),
            )
            .await
            {
                Ok(read_res) => read_res?,
                Err(_) => {
                    if tokio::time::Instant::now() >= hard_deadline {
                        return Err(CoreError::Runtime(format!(
                            "{} exceeded max turn timeout ({}ms) waiting for '{method}'",
                            self.channel,
                            timeouts.max_total.as_millis()
                        )));
                    }
                    return Err(CoreError::Runtime(format!(
                        "{} idle timeout after {}ms without activity waiting for '{method}'",
                        self.channel,
                        timeouts.idle.as_millis()
                    )));
                }
            };

            let Some(line) = maybe_line else {
                let detail = self.redacted_stderr_summary().await;
                return Err(CoreError::Runtime(match detail {
                    Some(stderr_msg) => format!(
                        "{} runtime closed stdout before responding to '{method}': {stderr_msg}",
                        self.channel
                    ),
                    None => format!(
                        "{} runtime closed stdout before responding to '{method}'",
                        self.channel
                    ),
                }));
            };
            if line.trim().is_empty() {
                continue;
            }
            if let Some(trace_line) =
                self.tracer
                    .format_frame(self.channel, WireDirection::Inbound, &line)
            {
                eprintln!("{trace_line}");
            }
            let parsed = match parse_frame(&line) {
                Ok(frame) => frame,
                Err(err) => {
                    tracing::warn!(
                        channel = self.channel,
                        code = err.code,
                        "ignoring non-JSON-RPC line from runtime"
                    );
                    continue;
                }
            };
            match parsed {
                InboundFrame::Notification {
                    method: notif_method,
                    params: notif_params,
                } => {
                    on_notification(&notif_method, &notif_params);
                }
                InboundFrame::Request {
                    id,
                    method: req_m,
                    params: req_p,
                } => {
                    let cb_remaining =
                        hard_deadline.saturating_duration_since(tokio::time::Instant::now());
                    if cb_remaining.is_zero() {
                        return Err(CoreError::Runtime(format!(
                            "{} exceeded max turn timeout ({}ms) while handling '{req_m}'",
                            self.channel,
                            timeouts.max_total.as_millis()
                        )));
                    }
                    let resp =
                        match tokio::time::timeout(cb_remaining, on_request(req_m, req_p)).await {
                            Ok(Ok(val)) => build_response_ok(id, val),
                            Ok(Err(err)) => build_response_err(id, &err),
                            Err(_) => {
                                return Err(CoreError::Runtime(format!(
                                    "{} exceeded max turn timeout ({}ms) waiting on host callback",
                                    self.channel,
                                    timeouts.max_total.as_millis()
                                )));
                            }
                        };
                    self.stdin.write_frame(&resp).await?;
                }
                InboundFrame::Response { id, result, error } => {
                    if id != expected_id {
                        continue;
                    }
                    if let Some(err) = error {
                        return Err(CoreError::Runtime(format!(
                            "{} RPC error {} on '{method}': {}",
                            self.channel, err.code, err.message
                        )));
                    }
                    return Ok(result.unwrap_or(Value::Null));
                }
            }
        }
    }

    /// Reads notifications until `on_notification` returns `Some(T)` using an
    /// activity-aware [`TurnTimeouts`] budget, mediating any interleaved
    /// child-initiated requests via `on_request`.
    pub(crate) async fn read_notifications_until_with_handler<T, F>(
        &mut self,
        timeouts: TurnTimeouts,
        mut on_notification: impl FnMut(&str, &Value) -> Option<T>,
        mut on_request: F,
    ) -> Result<T, CoreError>
    where
        F: FnMut(
            String,
            Value,
        )
            -> kat0_nexus_core::runtime::BoxFuture<'static, Result<Value, JsonRpcError>>,
    {
        let hard_deadline = tokio::time::Instant::now() + timeouts.max_total;

        loop {
            let now = tokio::time::Instant::now();
            if now >= hard_deadline {
                return Err(CoreError::Runtime(format!(
                    "{} exceeded max turn timeout ({}ms) while streaming turn",
                    self.channel,
                    timeouts.max_total.as_millis()
                )));
            }
            let remaining = hard_deadline.saturating_duration_since(now);
            let step_budget = timeouts.idle.min(remaining);

            let maybe_line = match tokio::time::timeout(
                step_budget,
                read_bounded_line(&mut self.stdout, self.limits),
            )
            .await
            {
                Ok(read_res) => read_res?,
                Err(_) => {
                    if tokio::time::Instant::now() >= hard_deadline {
                        return Err(CoreError::Runtime(format!(
                            "{} exceeded max turn timeout ({}ms) while streaming turn",
                            self.channel,
                            timeouts.max_total.as_millis()
                        )));
                    }
                    return Err(CoreError::Runtime(format!(
                        "{} idle timeout after {}ms without activity while streaming turn",
                        self.channel,
                        timeouts.idle.as_millis()
                    )));
                }
            };

            let Some(line) = maybe_line else {
                let detail = self.redacted_stderr_summary().await;
                return Err(CoreError::Runtime(match detail {
                    Some(stderr_msg) => format!(
                        "{} runtime exited while streaming turn: {stderr_msg}",
                        self.channel
                    ),
                    None => format!("{} runtime exited while streaming turn", self.channel),
                }));
            };
            if line.trim().is_empty() {
                continue;
            }
            if let Some(trace_line) =
                self.tracer
                    .format_frame(self.channel, WireDirection::Inbound, &line)
            {
                eprintln!("{trace_line}");
            }
            let Ok(parsed) = parse_frame(&line) else {
                continue;
            };
            match parsed {
                InboundFrame::Notification { method, params } => {
                    if let Some(done) = on_notification(&method, &params) {
                        return Ok(done);
                    }
                }
                InboundFrame::Request { id, method, params } => {
                    let cb_remaining =
                        hard_deadline.saturating_duration_since(tokio::time::Instant::now());
                    if cb_remaining.is_zero() {
                        return Err(CoreError::Runtime(format!(
                            "{} exceeded max turn timeout ({}ms) while handling '{method}'",
                            self.channel,
                            timeouts.max_total.as_millis()
                        )));
                    }
                    let resp = match tokio::time::timeout(cb_remaining, on_request(method, params))
                        .await
                    {
                        Ok(Ok(val)) => build_response_ok(id, val),
                        Ok(Err(err)) => build_response_err(id, &err),
                        Err(_) => {
                            return Err(CoreError::Runtime(format!(
                                "{} exceeded max turn timeout ({}ms) waiting on host callback",
                                self.channel,
                                timeouts.max_total.as_millis()
                            )));
                        }
                    };
                    self.stdin.write_frame(&resp).await?;
                }
                InboundFrame::Response { .. } => {}
            }
        }
    }

    async fn redacted_stderr_summary(&mut self) -> Option<String> {
        if let Some(handle) = self.stderr_task.take() {
            let _ = tokio::time::timeout(Duration::from_millis(50), handle).await;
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

    /// Terminates the supervised child process group cleanly (`SIGTERM -> grace -> SIGKILL`).
    pub(crate) async fn shutdown(&mut self, grace: Duration) -> ShutdownStage {
        let stage = self.process.shutdown_gracefully(grace).await;
        if let Some(handle) = self.stderr_task.take() {
            handle.abort();
        }
        stage
    }
}

impl Drop for ChildJsonRpcClient {
    fn drop(&mut self) {
        if let Some(handle) = self.stderr_task.take() {
            handle.abort();
        }
    }
}
