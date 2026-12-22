// SPDX-License-Identifier: AGPL-3.0-only

//! Opt-in two-hop traffic inspector (`kat0-nexus acp --debug-log`).
//!
//! Disabled by default. When enabled, captures both ACP frontend traffic
//! (`Client ↔ kat0-nexus`) and backend child runtime traffic (`kat0-nexus ↔ codex/agy`
//! plus child `stderr`) correlated by `session_id` and `traceparent` into:
//! - a strictly bounded in-memory ring buffer (`MAX_RING_BUFFER_ENTRIES`), and
//! - bounded rotating JSONL files in `~/.local/share/kat0-nexus/traces/` created
//!   with restrictive owner-only Unix permissions (`0700` dir / `0600` file) and
//!   written asynchronously by a dedicated background writer thread so Tokio
//!   worker threads never perform blocking disk I/O.
//!
//! Multi-instance safety:
//! - Each [`TwoHopDebugLog`] instance writes to its own per-process/per-instance
//!   rotated file series (`trace-<pid>-<instance>-0.jsonl`..`trace-<pid>-<instance>-4.jsonl`),
//!   eliminating concurrent `rename` races across parallel `kat0-nexus` instances.
//! - [`read_session_trace_records`] reads all `trace-*.jsonl` files in the traces
//!   directory with bounded line length and record caps.
//!
//! Security guarantees (see ADR-0008):
//! - Applies inbound MCP credential scrubbing and longest-first `SecretRedactor`
//!   masking at source before writing to memory or disk.
//! - Sanitizes external filesystem paths outside registered canonical workspace
//!   roots before writing to memory or disk.
//! - Strips raw base64 / image / binary / oversized (`> 4 KiB`) payloads,
//!   recording only `{ "omitted_payload": true, "blake3": "<hex>", "bytes": N }`.

mod path_sanitize;

use std::collections::{HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::thread::JoinHandle;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::{MAX_JSON_TRAVERSAL_DEPTH, omit_json_subtree};
use kat0_nexus_core::mcp::scrub_inbound_acp_line_for_trace;
use kat0_nexus_core::redaction::{SecretRedactor, SharedRedactor, WireDirection, WireTraceSink};
use kat0_nexus_core::session::ContentHash;
use kat0_nexus_core::time::now_epoch_ms;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

/// Maximum number of entries retained in the in-memory ring buffer.
const MAX_RING_BUFFER_ENTRIES: usize = 512;

/// Maximum number of rotated JSONL trace files kept on disk per instance.
const MAX_TRACE_FILES: usize = 5;

/// Default maximum byte size per rotated trace file (`2 MiB`).
const DEFAULT_MAX_TRACE_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum string payload byte length retained inline in debug traces (`4 KiB`).
const MAX_INLINE_FIELD_BYTES: usize = 4096;

/// Bounded queue depth between synchronous [`WireTraceSink::record_frame`] callers
/// and the dedicated background file writer thread.
const DEBUG_LOG_QUEUE_CAPACITY: usize = 1024;

/// Maximum byte length of a single JSONL line accepted by [`read_session_trace_records`].
const MAX_TRACE_READ_LINE_BYTES: usize = 128 * 1024;

/// Maximum total parsed records retained in memory by [`read_session_trace_records`].
const MAX_TRACE_READ_RECORDS: usize = 50_000;

static NEXT_INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Single correlated two-hop traffic record stored in the ring buffer and
/// rotating JSONL files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugTraceRecord {
    /// Timestamp in Unix epoch milliseconds.
    pub timestamp_ms: i64,
    /// Traffic channel (`acp`, `codex`, `acp-child`, `codex-stderr`, etc.).
    pub channel: String,
    /// Direction (`inbound` or `outbound`).
    pub direction: String,
    /// Correlated logical or native session identifier, if present on the frame.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Correlated W3C `traceparent`, if present on the frame.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
    /// JSON-RPC method name, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Sanitized, secret-redacted, blob-stripped JSON payload (or plain text).
    pub payload: Value,
}

enum DebugWriteCommand {
    WriteLine(String),
    Flush(oneshot::Sender<()>),
}

struct BackgroundTraceWriter {
    traces_dir: PathBuf,
    file_prefix: String,
    max_file_bytes: u64,
    active_file: File,
    active_file_bytes: u64,
}

impl BackgroundTraceWriter {
    fn active_path(&self) -> PathBuf {
        self.traces_dir
            .join(format!("{}-0.jsonl", self.file_prefix))
    }

    fn write_line(&mut self, line: &str) {
        let line_bytes = u64::try_from(line.len()).unwrap_or(u64::MAX);
        if self.active_file_bytes.saturating_add(line_bytes) > self.max_file_bytes
            && self.rotate_files().is_ok()
        {
            self.active_file_bytes = 0;
        }
        if self.active_file.write_all(line.as_bytes()).is_ok() {
            let _ = self.active_file.flush();
            self.active_file_bytes = self.active_file_bytes.saturating_add(line_bytes);
        }
    }

    fn rotate_files(&mut self) -> Result<(), CoreError> {
        // Shift `<prefix>-(N-2).jsonl` -> `<prefix>-(N-1).jsonl` ... `<prefix>-0.jsonl` -> `<prefix>-1.jsonl`.
        let _ = self.active_file.flush();
        for idx in (0..MAX_TRACE_FILES.saturating_sub(1)).rev() {
            let src = self
                .traces_dir
                .join(format!("{}-{idx}.jsonl", self.file_prefix));
            let dst = self
                .traces_dir
                .join(format!("{}-{}.jsonl", self.file_prefix, idx + 1));
            if src.exists() {
                fs::rename(&src, &dst).map_err(|err| {
                    CoreError::Storage(format!(
                        "failed to rotate debug trace file '{}': {err}",
                        src.display()
                    ))
                })?;
            }
        }
        self.active_file = open_restrictive_truncate(&self.active_path())?;
        Ok(())
    }

    fn run(mut self, mut rx: mpsc::Receiver<DebugWriteCommand>) {
        while let Some(cmd) = rx.blocking_recv() {
            match cmd {
                DebugWriteCommand::WriteLine(line) => self.write_line(&line),
                DebugWriteCommand::Flush(reply) => {
                    let _ = self.active_file.flush();
                    let _ = reply.send(());
                }
            }
        }
        let _ = self.active_file.flush();
    }
}

/// Bounded in-memory + asynchronously rotating on-disk two-hop traffic inspector
/// implementing [`WireTraceSink`].
pub struct TwoHopDebugLog {
    traces_dir: PathBuf,
    file_prefix: String,
    max_file_bytes: u64,
    max_ring_entries: usize,
    redactor: SharedRedactor,
    allowed_roots: Mutex<Vec<String>>,
    ring: Mutex<VecDeque<DebugTraceRecord>>,
    dropped_frames: AtomicU64,
    writer_tx: Mutex<Option<mpsc::Sender<DebugWriteCommand>>>,
    writer_handle: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for TwoHopDebugLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TwoHopDebugLog")
            .field("traces_dir", &self.traces_dir)
            .field("file_prefix", &self.file_prefix)
            .field("max_file_bytes", &self.max_file_bytes)
            .field("max_ring_entries", &self.max_ring_entries)
            .field(
                "dropped_frames",
                &self.dropped_frames.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl TwoHopDebugLog {
    /// Opens or creates the restrictive `0700` traces directory and initializes
    /// a bounded asynchronously rotating `0600` JSONL inspector.
    pub fn open(
        traces_dir: PathBuf,
        redactor: impl Into<SharedRedactor>,
    ) -> Result<Self, CoreError> {
        Self::open_with_limits(
            traces_dir,
            DEFAULT_MAX_TRACE_FILE_BYTES,
            MAX_RING_BUFFER_ENTRIES,
            redactor,
        )
    }

    /// Opens a [`TwoHopDebugLog`] with explicit rotation and ring-buffer limits
    /// (useful for deterministic unit and contract testing).
    pub fn open_with_limits(
        traces_dir: PathBuf,
        max_file_bytes: u64,
        max_ring_entries: usize,
        redactor: impl Into<SharedRedactor>,
    ) -> Result<Self, CoreError> {
        if max_file_bytes == 0 || max_ring_entries == 0 {
            return Err(CoreError::InvalidConfig(
                "debug log rotation and ring limits must be > 0".to_owned(),
            ));
        }
        ensure_restrictive_dir(&traces_dir)?;
        let instance_seq = NEXT_INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
        let file_prefix = format!("trace-{}-{instance_seq}", std::process::id());
        let active_path = traces_dir.join(format!("{file_prefix}-0.jsonl"));
        let active_file = open_restrictive_append(&active_path)?;
        let active_file_bytes = active_file.metadata().map(|m| m.len()).unwrap_or(0);

        let (tx, rx) = mpsc::channel(DEBUG_LOG_QUEUE_CAPACITY);
        let writer = BackgroundTraceWriter {
            traces_dir: traces_dir.clone(),
            file_prefix: file_prefix.clone(),
            max_file_bytes,
            active_file,
            active_file_bytes,
        };
        let handle = std::thread::Builder::new()
            .name("nexus-debug-log-writer".to_owned())
            .spawn(move || writer.run(rx))
            .map_err(|err| {
                CoreError::Storage(format!(
                    "failed to spawn debug log background writer thread: {err}"
                ))
            })?;

        Ok(Self {
            traces_dir,
            file_prefix,
            max_file_bytes,
            max_ring_entries,
            redactor: redactor.into(),
            allowed_roots: Mutex::new(Vec::new()),
            ring: Mutex::new(VecDeque::with_capacity(max_ring_entries.min(512))),
            dropped_frames: AtomicU64::new(0),
            writer_tx: Mutex::new(Some(tx)),
            writer_handle: Mutex::new(Some(handle)),
        })
    }

    /// Registers a canonical workspace root whose paths may appear inside traces.
    ///
    /// Paths outside all registered roots are replaced with `[EXTERNAL_PATH]`
    /// before entering the ring buffer or JSONL trace files.
    pub fn register_workspace_root(&self, root: &str) {
        let Some(normalized) = path_sanitize::normalize_allowed_root(root) else {
            return;
        };
        let mut guard = self
            .allowed_roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.len() < path_sanitize::MAX_ALLOWED_ROOTS
            && !guard.iter().any(|existing| existing == &normalized)
        {
            guard.push(normalized);
        }
    }

    /// Returns the path of the traces directory managed by this inspector.
    #[must_use]
    pub fn traces_dir(&self) -> &Path {
        &self.traces_dir
    }

    /// Returns the number of frames dropped due to bounded queue backpressure.
    #[must_use]
    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames.load(Ordering::Relaxed)
    }

    /// Returns a snapshot of the bounded in-memory ring buffer.
    #[must_use]
    pub fn ring_snapshot(&self) -> Vec<DebugTraceRecord> {
        let guard = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
        guard.iter().cloned().collect()
    }

    /// Waits asynchronously until all frames currently enqueued have been
    /// written and flushed to disk by the background writer thread.
    pub async fn flush(&self) {
        let tx = {
            let guard = self
                .writer_tx
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.clone()
        };
        if let Some(sender) = tx {
            let (reply_tx, reply_rx) = oneshot::channel();
            if sender
                .send(DebugWriteCommand::Flush(reply_tx))
                .await
                .is_ok()
            {
                let _ = reply_rx.await;
            }
        }
    }
}

impl Drop for TwoHopDebugLog {
    fn drop(&mut self) {
        // Drop sender first so the background thread drains all queued lines and exits.
        if let Ok(mut tx_slot) = self.writer_tx.lock() {
            *tx_slot = None;
        }
        if let Ok(mut handle_slot) = self.writer_handle.lock()
            && let Some(handle) = handle_slot.take()
        {
            let _ = handle.join();
        }
    }
}

impl WireTraceSink for TwoHopDebugLog {
    fn record_frame(&self, channel: &str, direction: WireDirection, payload: &str) {
        let redactor_snap = self.redactor.snapshot();
        let allowed_roots = self
            .allowed_roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let record =
            build_sanitized_record(channel, direction, payload, &redactor_snap, &allowed_roots);
        let Ok(mut line) = serde_json::to_string(&record) else {
            return;
        };
        line.push('\n');

        {
            let mut guard = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.len() >= self.max_ring_entries {
                guard.pop_front();
            }
            guard.push_back(record);
        }

        let tx_opt = {
            let guard = self
                .writer_tx
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.clone()
        };
        if let Some(tx) = tx_opt
            && tx.try_send(DebugWriteCommand::WriteLine(line)).is_err()
        {
            self.dropped_frames.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn register_workspace_root(&self, root: &str) {
        TwoHopDebugLog::register_workspace_root(self, root);
    }
}

/// Reads rotated JSONL trace files (`trace-*.jsonl`) from `traces_dir` in
/// chronological order and returns up to `limit` records matching `session_id`
/// (plus any child-hop frames sharing a `traceparent` observed on `session_id`).
pub fn read_session_trace_records(
    traces_dir: &Path,
    session_id: &str,
    limit: usize,
) -> Result<Vec<DebugTraceRecord>, CoreError> {
    if !traces_dir.exists() {
        return Ok(Vec::new());
    }
    let trace_files = collect_sorted_trace_files(traces_dir)?;
    let mut all_records = Vec::new();

    for path in trace_files {
        read_records_from_file(&path, &mut all_records)?;
        if all_records.len() >= MAX_TRACE_READ_RECORDS {
            break;
        }
    }

    // Preserve chronological order across multiple concurrent instance files.
    all_records.sort_by_key(|rec| rec.timestamp_ms);

    // Collect every W3C `traceparent` observed on `session_id` so second-hop
    // child frames carrying the same `traceparent` are correlated too.
    let session_traceparents: HashSet<String> = all_records
        .iter()
        .filter(|r| r.session_id.as_deref() == Some(session_id))
        .filter_map(|r| r.traceparent.clone())
        .collect();

    let mut matched: Vec<DebugTraceRecord> = all_records
        .into_iter()
        .filter(|r| {
            r.session_id.as_deref() == Some(session_id)
                || r.traceparent
                    .as_ref()
                    .is_some_and(|tp| session_traceparents.contains(tp))
        })
        .collect();

    if limit > 0 && matched.len() > limit {
        let keep_from = matched.len() - limit;
        matched.drain(..keep_from);
    }
    Ok(matched)
}

fn collect_sorted_trace_files(traces_dir: &Path) -> Result<Vec<PathBuf>, CoreError> {
    let entries = fs::read_dir(traces_dir).map_err(|err| {
        CoreError::Storage(format!(
            "failed to read traces directory '{}': {err}",
            traces_dir.display()
        ))
    })?;
    let mut keyed: Vec<(String, std::cmp::Reverse<u64>, PathBuf)> = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(stem) = name
            .strip_prefix("trace-")
            .and_then(|s| s.strip_suffix(".jsonl"))
        else {
            continue;
        };
        let (prefix, idx) = match stem.rsplit_once('-') {
            Some((pfx, num)) => (pfx.to_owned(), num.parse::<u64>().unwrap_or(0)),
            None => (String::new(), stem.parse::<u64>().unwrap_or(0)),
        };
        // Within each instance prefix, read oldest rotated index first (`4` down to `0`).
        keyed.push((prefix, std::cmp::Reverse(idx), path));
    }
    keyed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(keyed.into_iter().map(|(_, _, path)| path).collect())
}

fn read_records_from_file(path: &Path, out: &mut Vec<DebugTraceRecord>) -> Result<(), CoreError> {
    let file = File::open(path).map_err(|err| {
        CoreError::Storage(format!(
            "failed to open trace file '{}': {err}",
            path.display()
        ))
    })?;
    let mut reader = BufReader::new(file);
    let mut buf = Vec::new();

    while out.len() < MAX_TRACE_READ_RECORDS {
        buf.clear();
        let mut bounded =
            (&mut reader).take(u64::try_from(MAX_TRACE_READ_LINE_BYTES + 1).unwrap_or(u64::MAX));
        let bytes_read = match bounded.read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        if bytes_read > MAX_TRACE_READ_LINE_BYTES {
            // Skip oversized/corrupted line up to the next newline without allocating unbounded memory.
            let mut discard = Vec::new();
            let _ = reader.read_until(b'\n', &mut discard);
            continue;
        }
        let Ok(raw) = std::str::from_utf8(&buf) else {
            continue;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(rec) = serde_json::from_str::<DebugTraceRecord>(trimmed) {
            out.push(rec);
        }
    }
    Ok(())
}

fn build_sanitized_record(
    channel: &str,
    direction: WireDirection,
    raw_payload: &str,
    redactor: &SecretRedactor,
    allowed_roots: &[String],
) -> DebugTraceRecord {
    let scrubbed = scrub_inbound_acp_line_for_trace(raw_payload);
    let redacted = redactor.redact(&scrubbed);

    let (session_id, traceparent, method, payload_val) =
        match serde_json::from_str::<Value>(&redacted) {
            Ok(mut val) => {
                let sid = extract_session_id(&val);
                let tp = extract_traceparent(&val);
                let method = val.get("method").and_then(Value::as_str).map(str::to_owned);
                sanitize_json_payload(&mut val, allowed_roots);
                (sid, tp, method, val)
            }
            Err(_) => {
                let sanitized =
                    path_sanitize::sanitize_text_external_paths(&redacted, allowed_roots);
                let val = if sanitized.len() > MAX_INLINE_FIELD_BYTES {
                    omitted_payload_marker(sanitized.as_bytes())
                } else {
                    Value::String(sanitized.into_owned())
                };
                (None, None, None, val)
            }
        };

    DebugTraceRecord {
        timestamp_ms: now_epoch_ms(),
        channel: channel.to_owned(),
        direction: match direction {
            WireDirection::Inbound => "inbound".to_owned(),
            WireDirection::Outbound => "outbound".to_owned(),
        },
        session_id,
        traceparent,
        method,
        payload: payload_val,
    }
}

fn extract_session_id(val: &Value) -> Option<String> {
    val.get("params")
        .and_then(|p| p.get("sessionId").or_else(|| p.get("parentSessionId")))
        .and_then(Value::as_str)
        .or_else(|| {
            val.get("result")
                .and_then(|r| r.get("sessionId"))
                .and_then(Value::as_str)
        })
        .map(str::to_owned)
}

fn extract_traceparent(val: &Value) -> Option<String> {
    val.get("params")
        .and_then(|p| p.get("_meta"))
        .and_then(|m| m.get("traceparent"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn sanitize_json_payload(value: &mut Value, allowed_roots: &[String]) {
    sanitize_payload_at_depth(value, MAX_JSON_TRAVERSAL_DEPTH, false, allowed_roots);
}

/// Strips large payloads and sanitizes external paths with a budget of
/// [`MAX_JSON_TRAVERSAL_DEPTH`] JSON levels. Each recursive call spends one
/// level. At zero, the subtree is omitted.
fn sanitize_payload_at_depth(
    value: &mut Value,
    remaining: usize,
    in_path_field: bool,
    allowed_roots: &[String],
) {
    if remaining == 0 {
        omit_json_subtree(value);
        return;
    }
    match value {
        Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                let is_binary_key = matches!(
                    key.as_str(),
                    "data" | "blob" | "image" | "base64" | "content_bytes"
                );
                if let Value::String(s) = child
                    && (is_binary_key
                        || s.starts_with("data:image/")
                        || s.len() > MAX_INLINE_FIELD_BYTES)
                {
                    *child = omitted_payload_marker(s.as_bytes());
                    continue;
                }
                let child_is_path = in_path_field || path_sanitize::is_path_field_key(key);
                sanitize_payload_at_depth(child, remaining - 1, child_is_path, allowed_roots);
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                sanitize_payload_at_depth(item, remaining - 1, in_path_field, allowed_roots);
            }
        }
        Value::String(s) => {
            if s.len() > MAX_INLINE_FIELD_BYTES || s.starts_with("data:image/") {
                *value = omitted_payload_marker(s.as_bytes());
                return;
            }
            let sanitized = if in_path_field {
                path_sanitize::sanitize_path_field_value(s, allowed_roots)
            } else {
                path_sanitize::sanitize_text_external_paths(s, allowed_roots)
            };
            if let std::borrow::Cow::Owned(updated) = sanitized {
                *s = updated;
            } else if sanitized.as_ref() != s.as_str() {
                *s = sanitized.into_owned();
            }
        }
        _ => {}
    }
}

fn omitted_payload_marker(bytes: &[u8]) -> Value {
    let digest = ContentHash::from_bytes(bytes);
    json!({
        "omitted_payload": true,
        "blake3": digest.as_str(),
        "bytes": bytes.len(),
    })
}

fn ensure_restrictive_dir(dir: &Path) -> Result<(), CoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.exists() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|err| {
                    CoreError::Storage(format!(
                        "failed to create traces directory '{}': {err}",
                        dir.display()
                    ))
                })?;
        }
        let perms = fs::Permissions::from_mode(0o700);
        fs::set_permissions(dir, perms).map_err(|err| {
            CoreError::Storage(format!(
                "failed to enforce 0700 permissions on '{}': {err}",
                dir.display()
            ))
        })?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).map_err(|err| {
            CoreError::Storage(format!(
                "failed to create traces directory '{}': {err}",
                dir.display()
            ))
        })?;
    }
    Ok(())
}

fn open_restrictive_append(path: &Path) -> Result<File, CoreError> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path).map_err(|err| {
        CoreError::Storage(format!(
            "failed to open debug trace file '{}': {err}",
            path.display()
        ))
    })?;
    enforce_file_handle_mode_0600(&file, path)?;
    Ok(file)
}

fn open_restrictive_truncate(path: &Path) -> Result<File, CoreError> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path).map_err(|err| {
        CoreError::Storage(format!(
            "failed to create rotated debug trace file '{}': {err}",
            path.display()
        ))
    })?;
    enforce_file_handle_mode_0600(&file, path)?;
    Ok(file)
}

fn enforce_file_handle_mode_0600(file: &File, path: &Path) -> Result<(), CoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        file.set_permissions(perms).map_err(|err| {
            CoreError::Storage(format!(
                "failed to enforce 0600 permissions on '{}': {err}",
                path.display()
            ))
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = (file, path);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn stripping_truncates_deep_payloads() {
        let mut value = (0..200).fold(Value::String("deep-payload".to_owned()), |child, _| {
            Value::Array(vec![child])
        });
        sanitize_json_payload(&mut value, &[]);
        for _ in 0..MAX_JSON_TRAVERSAL_DEPTH {
            value = value[0].take();
        }
        assert!(value.is_null());
    }

    #[tokio::test]
    async fn debug_log_scrubs_external_paths_in_prompts_fs_requests_and_stderr()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let traces_dir = dir.path().join("traces");
        let log = TwoHopDebugLog::open(traces_dir.clone(), SharedRedactor::default())?;
        log.register_workspace_root("/workspace/allowed");

        let prompt_frame = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session/prompt",
            "params": {
                "sessionId": "sess-e7-paths",
                "prompt": [
                    { "type": "text", "text": "Inspect /outside-workspace/e7-marker.rs and /workspace/allowed/src/lib.rs" },
                    { "type": "resource", "uri": "file:///outside-workspace/e7-marker.rs" }
                ]
            }
        })
        .to_string();
        log.record_frame("acp", WireDirection::Inbound, &prompt_frame);

        let fs_frame = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "fs/read_text_file",
            "params": {
                "sessionId": "sess-e7-paths",
                "path": "/outside-workspace/e7-marker.rs"
            }
        })
        .to_string();
        log.record_frame("acp", WireDirection::Outbound, &fs_frame);

        log.record_frame(
            "codex-stderr",
            WireDirection::Inbound,
            "denied /outside-workspace/e7-marker.rs and ~/.ssh/id_rsa",
        );

        log.flush().await;

        let ring_json = serde_json::to_string(&log.ring_snapshot())?;
        assert!(!ring_json.contains("/outside-workspace/e7-marker.rs"));
        assert!(!ring_json.contains("~/.ssh/id_rsa"));
        assert!(ring_json.contains("[EXTERNAL_PATH]"));
        assert!(ring_json.contains("/workspace/allowed/src/lib.rs"));

        let mut disk_contents = String::new();
        for entry in fs::read_dir(&traces_dir)? {
            disk_contents.push_str(&fs::read_to_string(entry?.path())?);
        }
        assert!(
            !disk_contents.contains("/outside-workspace/e7-marker.rs"),
            "external path leaked into JSONL trace"
        );
        assert!(
            !disk_contents.contains("~/.ssh/id_rsa"),
            "home path leaked into JSONL trace"
        );
        assert!(disk_contents.contains("[EXTERNAL_PATH]"));
        assert!(disk_contents.contains("/workspace/allowed/src/lib.rs"));
        Ok(())
    }

    #[tokio::test]
    async fn stage5_concurrent_multi_instance_debug_log_rotation_is_race_free()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let traces_dir = dir.path().join("traces");
        let redactor = SharedRedactor::default();

        let mut handles = Vec::new();
        for inst_idx in 0..4usize {
            let log = Arc::new(TwoHopDebugLog::open_with_limits(
                traces_dir.clone(),
                512,
                32,
                redactor.clone(),
            )?);
            let session_id = format!("multi-inst-sess-{inst_idx}");
            handles.push(tokio::spawn(async move {
                for frame_idx in 0..40usize {
                    let payload = json!({
                        "jsonrpc": "2.0",
                        "method": "session/prompt",
                        "params": {
                            "sessionId": session_id,
                            "seq": frame_idx,
                            "text": format!("concurrent-frame-{inst_idx}-{frame_idx}-padding-payload")
                        }
                    })
                    .to_string();
                    log.record_frame("acp", WireDirection::Inbound, &payload);
                }
                log.flush().await;
                assert_eq!(log.dropped_frames(), 0);
            }));
        }

        for h in handles {
            h.await?;
        }

        // Every generated JSONL line across all rotated files must parse cleanly and obey 0600.
        let mut total_files = 0usize;
        let mut total_lines = 0usize;
        for entry in fs::read_dir(&traces_dir)? {
            let entry = entry?;
            total_files += 1;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = entry.metadata()?.permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
            let content = fs::read_to_string(entry.path())?;
            for line in content.lines().filter(|l| !l.trim().is_empty()) {
                let _: DebugTraceRecord = serde_json::from_str(line)?;
                total_lines += 1;
            }
        }
        assert!(total_files >= 4, "expected rotated files from 4 instances");
        assert!(total_lines > 0, "expected persisted debug trace lines");

        for inst_idx in 0..4usize {
            let recs = read_session_trace_records(
                &traces_dir,
                &format!("multi-inst-sess-{inst_idx}"),
                100,
            )?;
            assert!(
                !recs.is_empty(),
                "expected correlated records for multi-inst-sess-{inst_idx}"
            );
        }
        Ok(())
    }
}
