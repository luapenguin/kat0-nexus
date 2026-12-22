// SPDX-License-Identifier: AGPL-3.0-only

//! Centralized secret redaction with longest-first masking, opaque `Debug`,
//! and bounded protocol wire tracing (`--trace-wire`).

use std::cmp::Reverse;
use std::fmt;
use std::sync::{Arc, PoisonError, RwLock};

use secrecy::{ExposeSecret, SecretString};

use crate::error::CoreError;
use crate::text::truncate_utf8;

/// Byte threshold above which asynchronous callers offload redaction.
pub const REDACT_BLOCKING_THRESHOLD_BYTES: usize = 64 * 1024;

/// Text replacing every registered secret.
const REDACTED_MARKER: &str = "[REDACTED]";

/// Redactor that masks registered secrets before persistence, logging, or handoff.
///
/// # Examples
///
/// ```
/// use kat0_nexus_core::redaction::SecretRedactor;
/// use secrecy::SecretString;
///
/// let mut redactor = SecretRedactor::new();
/// redactor.register(SecretString::from("tok_secret_value"));
///
/// let sanitized = redactor.redact("Authorization: Bearer tok_secret_value");
/// assert_eq!(sanitized, "Authorization: Bearer [REDACTED]");
/// assert!(!sanitized.contains("tok_secret_value"));
/// ```
#[derive(Clone, Default)]
pub struct SecretRedactor {
    secrets: Vec<SecretString>,
    ephemeral: Vec<SecretString>,
}

impl SecretRedactor {
    /// Creates an empty redactor.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a secret value for masking (along with its JSON-escaped form
    /// when different, so secrets containing quotes or backslashes cannot leak
    /// inside serialized JSON frames).
    ///
    /// Secrets are deduplicated and sorted longest-first.
    pub fn register(&mut self, secret: SecretString) {
        let raw = secret.expose_secret();
        if raw.is_empty() {
            return;
        }
        let json_escaped = serde_json::to_string(raw)
            .ok()
            .and_then(|quoted| {
                quoted
                    .strip_prefix('"')?
                    .strip_suffix('"')
                    .map(str::to_owned)
            })
            .filter(|escaped| escaped != raw && !escaped.is_empty());

        self.push_unique(secret);
        if let Some(escaped) = json_escaped {
            self.push_unique(SecretString::from(escaped));
        }
        self.secrets
            .sort_by_key(|item| Reverse(item.expose_secret().len()));
    }

    fn push_unique(&mut self, secret: SecretString) {
        let needle = secret.expose_secret();
        if self
            .secrets
            .iter()
            .any(|existing| existing.expose_secret() == needle)
        {
            return;
        }
        self.secrets.push(secret);
    }

    /// Extends this redactor with all secrets registered in `other`.
    pub fn merge_from(&mut self, other: &Self) {
        for secret in &other.secrets {
            self.push_unique(secret.clone());
        }
        self.secrets
            .sort_by_key(|item| Reverse(item.expose_secret().len()));
    }

    /// Replaces all registered secrets found in `input` with `[REDACTED]` in a
    /// single pass after merging overlapping match intervals (preventing partial
    /// suffix leaks when two registered secrets overlap in `input`).
    #[must_use]
    pub fn redact(&self, input: &str) -> String {
        if (self.secrets.is_empty() && self.ephemeral.is_empty()) || input.is_empty() {
            return input.to_owned();
        }

        let spans = self.masked_spans(input, 0);
        if spans.is_empty() {
            return input.to_owned();
        }

        let mut output = String::with_capacity(input.len());
        let mut cursor = 0_usize;
        for (start, end) in spans {
            output.push_str(&input[cursor..start]);
            output.push_str(REDACTED_MARKER);
            cursor = end;
        }
        output.push_str(&input[cursor..]);
        output
    }

    /// Returns the merged byte intervals of `input` covered by registered
    /// secrets, seeded with an already masked prefix of `masked_prefix` bytes.
    fn masked_spans(&self, input: &str, masked_prefix: usize) -> Vec<(usize, usize)> {
        let mut spans: Vec<(usize, usize)> = Vec::new();
        if masked_prefix > 0 {
            spans.push((0, masked_prefix));
        }
        for secret in self.secrets.iter().chain(&self.ephemeral) {
            let needle = secret.expose_secret();
            if needle.is_empty() || needle.len() > input.len() {
                continue;
            }
            for (start, matched) in input.match_indices(needle) {
                spans.push((start, start + matched.len()));
            }
        }
        spans.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));

        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
        for (start, end) in spans {
            if let Some(last) = merged.last_mut()
                && start < last.1
            {
                last.1 = last.1.max(end);
            } else {
                merged.push((start, end));
            }
        }
        merged
    }

    /// Returns the offset of the longest suffix of `input` that could still grow
    /// into a registered secret (`input.len()` when no suffix can).
    fn incomplete_match_start(&self, input: &str) -> usize {
        let mut window_start = input.len().saturating_sub(self.max_secret_len());
        while !input.is_char_boundary(window_start) {
            window_start += 1;
        }
        input[window_start..]
            .char_indices()
            .map(|(offset, _)| window_start + offset)
            .find(|start| {
                let suffix = &input[*start..];
                self.secrets.iter().chain(&self.ephemeral).any(|secret| {
                    let secret = secret.expose_secret();
                    secret.len() > suffix.len() && secret.starts_with(suffix)
                })
            })
            .unwrap_or(input.len())
    }

    /// Checks whether text contains a registered secret without transforming it.
    #[must_use]
    pub fn contains_secret(&self, input: &str) -> bool {
        self.secrets
            .iter()
            .chain(&self.ephemeral)
            .any(|secret| input.contains(secret.expose_secret()))
    }

    /// Returns the byte length of the longest registered secret (`0` if empty).
    #[must_use]
    pub fn max_secret_len(&self) -> usize {
        let permanent = self
            .secrets
            .first()
            .map_or(0, |secret| secret.expose_secret().len());
        self.ephemeral
            .iter()
            .map(|secret| secret.expose_secret().len())
            .fold(permanent, usize::max)
    }
}

/// Cheaply cloneable, live-updating handle to a shared [`SecretRedactor`].
///
/// Uses an atomic `Arc<SecretRedactor>` swap inside a synchronous `RwLock` so
/// synchronous sinks (`WireTracer`, `TwoHopDebugLog`) and async components
/// (`AcpServer`, `McpBrokerService`, `ElicitationBroker`, `ClientFsBridge`)
/// always observe newly resolved MCP credentials and ephemeral broker tokens
/// in $O(1)$ read time without cloning the secret vector.
#[derive(Clone)]
pub struct SharedRedactor {
    inner: Arc<RwLock<Arc<SecretRedactor>>>,
}

impl Default for SharedRedactor {
    fn default() -> Self {
        Self::new(SecretRedactor::new())
    }
}

impl From<SecretRedactor> for SharedRedactor {
    fn from(redactor: SecretRedactor) -> Self {
        Self::new(redactor)
    }
}

impl fmt::Debug for SharedRedactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let snap = self.snapshot();
        f.debug_struct("SharedRedactor")
            .field(
                "registered_count",
                &(snap.secrets.len() + snap.ephemeral.len()),
            )
            .finish()
    }
}

/// Keeps an opaque ephemeral token redacted until its last owner releases it.
#[derive(Debug)]
pub struct EphemeralRedaction {
    owner: SharedRedactor,
    token: SecretString,
}

impl Drop for EphemeralRedaction {
    fn drop(&mut self) {
        let mut guard = self
            .owner
            .inner
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let updated = Arc::make_mut(&mut guard);
        if let Some(index) = updated
            .ephemeral
            .iter()
            .position(|token| token.expose_secret() == self.token.expose_secret())
        {
            updated.ephemeral.swap_remove(index);
        }
    }
}

impl SharedRedactor {
    /// Creates a new [`SharedRedactor`] initialized with `initial`.
    #[must_use]
    pub fn new(initial: SecretRedactor) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(initial))),
        }
    }

    /// Registers a new secret into the shared redactor so all holders observe it immediately.
    pub fn register(&self, secret: SecretString) {
        if secret.expose_secret().is_empty() {
            return;
        }
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let mut updated = (**guard).clone();
        updated.register(secret);
        *guard = Arc::new(updated);
    }

    /// Registers an opaque bearer token for the lifetime of the returned guard.
    ///
    /// The token must have the same representation in raw text and serialized JSON.
    pub fn register_ephemeral_token(
        &self,
        token: SecretString,
    ) -> Result<EphemeralRedaction, CoreError> {
        if token.expose_secret().is_empty()
            || !token
                .expose_secret()
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b'"' && byte != b'\\')
        {
            return Err(CoreError::Credential(
                "invalid opaque token for redaction".to_owned(),
            ));
        }
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        Arc::make_mut(&mut guard).ephemeral.push(token.clone());
        Ok(EphemeralRedaction {
            owner: self.clone(),
            token,
        })
    }

    /// Returns the current number of ephemeral token registrations.
    #[must_use]
    pub fn ephemeral_token_count(&self) -> usize {
        self.snapshot().ephemeral.len()
    }

    /// Merges all secrets from `other` into the shared redactor.
    pub fn merge_from(&self, other: &SecretRedactor) {
        if other.secrets.is_empty() {
            return;
        }
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let mut updated = (**guard).clone();
        updated.merge_from(other);
        *guard = Arc::new(updated);
    }

    /// Returns a cheap `Arc` snapshot of the current [`SecretRedactor`].
    #[must_use]
    pub fn snapshot(&self) -> Arc<SecretRedactor> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&guard)
    }

    /// Redacts all registered secrets currently known to this shared handle.
    #[must_use]
    pub fn redact(&self, input: &str) -> String {
        self.snapshot().redact(input)
    }
}

/// Stateful streaming redactor preventing registered secrets split across chunk
/// boundaries from leaking unredacted.
///
/// Only the trailing bytes that could still grow into a registered secret are
/// retained (always fewer than `max_secret_len`), so ordinary text is emitted
/// without delay and keeps its order relative to other turn events.
pub struct StreamingRedactor {
    redactor: SecretRedactor,
    /// Raw retained suffix; never emitted before it is proven safe.
    pending: String,
    /// Leading bytes of `pending` already represented by an emitted marker.
    masked_prefix: usize,
}

impl StreamingRedactor {
    /// Creates a new [`StreamingRedactor`] backed by `redactor`.
    #[must_use]
    pub fn new(redactor: SecretRedactor) -> Self {
        Self {
            redactor,
            pending: String::new(),
            masked_prefix: 0,
        }
    }

    /// Feeds the next UTF-8 text chunk and returns the guaranteed-safe redacted
    /// prefix ready for immediate emission.
    #[must_use]
    pub fn push_chunk(&mut self, chunk: &str) -> String {
        if chunk.is_empty() {
            return String::new();
        }
        self.pending.push_str(chunk);
        let cut = self.redactor.incomplete_match_start(&self.pending);
        self.drain_until(cut)
    }

    /// Flushes and redacts any remaining buffered bytes at end-of-stream,
    /// leaving the redactor ready for a new stream.
    #[must_use]
    pub fn finish(&mut self) -> String {
        self.drain_until(self.pending.len())
    }

    fn drain_until(&mut self, cut: usize) -> String {
        if cut == 0 {
            return String::new();
        }
        let mut output = String::with_capacity(cut);
        let mut cursor = 0_usize;
        for (start, end) in self
            .redactor
            .masked_spans(&self.pending, self.masked_prefix)
        {
            if start >= cut {
                break;
            }
            output.push_str(&self.pending[cursor..start]);
            if start > 0 || self.masked_prefix == 0 {
                output.push_str(REDACTED_MARKER);
            }
            cursor = end;
        }
        if cursor < cut {
            output.push_str(&self.pending[cursor..cut]);
        }
        self.masked_prefix = cursor.saturating_sub(cut);
        self.pending.drain(..cut);
        output
    }
}

impl fmt::Debug for StreamingRedactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamingRedactor")
            .field("pending_len", &self.pending.len())
            .finish()
    }
}

impl fmt::Debug for SecretRedactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretRedactor")
            .field(
                "registered_count",
                &(self.secrets.len() + self.ephemeral.len()),
            )
            .finish()
    }
}

/// Direction of an observed JSON-RPC / ACP / MCP wire frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireDirection {
    /// Inbound frame received from an editor or external runtime.
    Inbound,
    /// Outbound frame transmitted to an editor or external runtime.
    Outbound,
}

impl WireDirection {
    const fn arrow(self) -> &'static str {
        match self {
            Self::Inbound => "<-",
            Self::Outbound => "->",
        }
    }
}

/// Optional structured sink receiving already-redacted protocol frames and
/// child `stderr` lines for opt-in two-hop traffic inspection (`--debug-log`).
pub trait WireTraceSink: Send + Sync {
    /// Records a single redacted frame or child diagnostic line.
    fn record_frame(&self, channel: &str, direction: WireDirection, payload: &str);

    /// Registers a canonical workspace root whose paths may appear inside traces.
    fn register_workspace_root(&self, _root: &str) {}
}

/// Pure, secret-redacting wire tracer with UTF-8-safe bounded truncation and
/// optional structured `--debug-log` sink.
///
/// Secrets are always masked **before** truncation so a split token suffix can
/// never escape redaction.
#[derive(Clone)]
pub struct WireTracer {
    enabled: bool,
    max_line_bytes: usize,
    redactor: SharedRedactor,
    sink: Option<Arc<dyn WireTraceSink>>,
    _ephemeral_tokens: Arc<[EphemeralRedaction]>,
}

impl fmt::Debug for WireTracer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireTracer")
            .field("enabled", &self.enabled)
            .field("max_line_bytes", &self.max_line_bytes)
            .field("redactor", &self.redactor)
            .field("has_sink", &self.sink.is_some())
            .finish()
    }
}

impl WireTracer {
    /// Creates a new `WireTracer` with a strictly positive line budget.
    pub fn new(
        enabled: bool,
        max_line_bytes: usize,
        redactor: impl Into<SharedRedactor>,
    ) -> Result<Self, CoreError> {
        if max_line_bytes == 0 {
            return Err(CoreError::InvalidConfig(
                "max_trace_line_bytes must be > 0".to_owned(),
            ));
        }
        Ok(Self {
            enabled,
            max_line_bytes,
            redactor: redactor.into(),
            sink: None,
            _ephemeral_tokens: Arc::default(),
        })
    }

    /// Keeps child credentials redacted while the child and its diagnostics are live.
    pub fn retaining_ephemeral_tokens<'a>(
        &self,
        tokens: impl Iterator<Item = &'a SecretString>,
    ) -> Result<Self, CoreError> {
        let mut tracer = self.clone();
        tracer._ephemeral_tokens = tokens
            .map(|token| self.redactor.register_ephemeral_token(token.clone()))
            .collect::<Result<Vec<_>, _>>()?
            .into();
        Ok(tracer)
    }

    /// Returns a clone of the shared live [`SharedRedactor`] backing this tracer.
    #[must_use]
    pub fn shared_redactor(&self) -> SharedRedactor {
        self.redactor.clone()
    }

    /// Attaches an optional [`WireTraceSink`] (used by opt-in `--debug-log`).
    #[must_use]
    pub fn with_sink(mut self, sink: Arc<dyn WireTraceSink>) -> Self {
        self.sink = Some(sink);
        self
    }

    /// Registers a canonical workspace root with the attached trace sink, if any,
    /// so external filesystem paths can be sanitized from `--debug-log` traces.
    pub fn register_workspace_root(&self, root: &str) {
        if let Some(sink) = &self.sink {
            sink.register_workspace_root(root);
        }
    }

    /// Returns whether stderr `--trace-wire` printing is enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Returns whether a structured `--debug-log` sink is attached.
    #[must_use]
    pub fn has_sink(&self) -> bool {
        self.sink.is_some()
    }

    /// Redacts registered secrets from diagnostic text (for example child `stderr`).
    #[must_use]
    pub fn redact(&self, input: &str) -> String {
        self.redactor.redact(input)
    }

    /// Records a redacted child `stderr` diagnostic line to the attached sink,
    /// if any.
    pub fn record_stderr(&self, channel: &str, raw_line: &str) {
        if let Some(sink) = &self.sink {
            let redacted = self.redactor.redact(raw_line);
            sink.record_frame(channel, WireDirection::Inbound, &redacted);
        }
    }

    /// Formats a single redacted, single-line diagnostic wire trace entry and
    /// forwards the redacted payload to any attached [`WireTraceSink`].
    ///
    /// Returns `None` when stderr `--trace-wire` printing is disabled.
    #[must_use]
    pub fn format_frame(
        &self,
        channel: &str,
        direction: WireDirection,
        payload: &str,
    ) -> Option<String> {
        if !self.enabled && self.sink.is_none() {
            return None;
        }
        let redacted = self.redactor.redact(payload);
        if let Some(sink) = &self.sink {
            sink.record_frame(channel, direction, &redacted);
        }
        if !self.enabled {
            return None;
        }
        let single_line = redacted.replace('\r', "\\r").replace('\n', "\\n");
        let bounded = truncate_utf8(&single_line, self.max_line_bytes);
        let suffix = if bounded.len() < single_line.len() {
            "...[truncated]"
        } else {
            ""
        };
        Some(format!(
            "[wire:{channel}] {} {bounded}{suffix}",
            direction.arrow()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_longest_secret_first_and_hides_debug() {
        let mut redactor = SecretRedactor::new();
        redactor.register(SecretString::from("abc"));
        redactor.register(SecretString::from("abcdef-secret-token"));

        let sanitized = redactor.redact("Authorization: Bearer abcdef-secret-token and abc");
        assert_eq!(sanitized, "Authorization: Bearer [REDACTED] and [REDACTED]");

        let debug_repr = format!("{redactor:?}");
        assert!(!debug_repr.contains("abcdef"));
        assert!(!debug_repr.contains("abc"));
    }

    #[test]
    fn wire_tracer_redacts_before_truncation_and_neutralizes_newlines()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut redactor = SecretRedactor::new();
        redactor.register(SecretString::from("super-secret-mcphub-token"));

        let disabled = WireTracer::new(false, 64, redactor.clone())?;
        assert!(!disabled.is_enabled());
        assert!(
            disabled
                .format_frame("acp", WireDirection::Inbound, "hello")
                .is_none()
        );

        let enabled = WireTracer::new(true, 24, redactor)?;
        let line = enabled
            .format_frame(
                "acp",
                WireDirection::Outbound,
                "Auth: super-secret-mcphub-token\nacción rápida",
            )
            .ok_or("expected trace line")?;
        assert!(!line.contains("super-secret"));
        assert!(line.contains("[REDACTED]"));
        assert!(!line.contains('\n'));
        assert!(line.ends_with("...[truncated]"));
        assert!(WireTracer::new(true, 0, SecretRedactor::new()).is_err());
        Ok(())
    }

    #[test]
    fn streaming_redactor_masks_secrets_split_at_every_possible_boundary_and_utf8() {
        let secret = "sk-live-secret-token-987654";
        let mut base = SecretRedactor::new();
        base.register(SecretString::from(secret.to_owned()));
        base.register(SecretString::from("short-tok".to_owned()));

        let full_payload = format!("prefix áéíóú 🚀 {secret} middle short-tok 漢字 suffix");

        // Test splitting at every valid UTF-8 character boundary of the payload.
        for (split_idx, _) in full_payload.char_indices() {
            let mut stream = StreamingRedactor::new(base.clone());
            let mut out = String::new();
            out.push_str(&stream.push_chunk(&full_payload[..split_idx]));
            out.push_str(&stream.push_chunk(&full_payload[split_idx..]));
            out.push_str(&stream.finish());
            assert_eq!(
                out, "prefix áéíóú 🚀 [REDACTED] middle [REDACTED] 漢字 suffix",
                "failed at split_idx={split_idx}"
            );
            assert!(!out.contains(secret));
            assert!(!out.contains("short-tok"));
        }

        // Test 1-char-at-a-time streaming (worst-case fragmentation).
        let mut char_stream = StreamingRedactor::new(base.clone());
        let mut char_out = String::new();
        for ch in full_payload.chars() {
            let mut buf = [0_u8; 4];
            let s = ch.encode_utf8(&mut buf);
            char_out.push_str(&char_stream.push_chunk(s));
        }
        char_out.push_str(&char_stream.finish());
        assert_eq!(
            char_out,
            "prefix áéíóú 🚀 [REDACTED] middle [REDACTED] 漢字 suffix"
        );

        // Text that cannot grow into a secret is never delayed.
        assert_eq!(char_stream.push_chunk("plain text"), "plain text");

        // Debug representation must stay opaque.
        let dbg_str = format!("{:?}", StreamingRedactor::new(base));
        assert!(!dbg_str.contains(secret));
    }

    #[test]
    fn stage3_streaming_redactor_matches_batch_for_overlapping_and_prefix_secrets() {
        let mut base = SecretRedactor::new();
        for secret in ["abcd", "cdef", "tok", "token-long", "añb"] {
            base.register(SecretString::from(secret.to_owned()));
        }
        for payload in [
            "x abcdef y",
            "x abcdcdefx",
            "abcdx tok token-lon token-long",
            "cdabcd añ añb",
            "ab",
        ] {
            let expected = base.redact(payload);
            let cuts: Vec<usize> = payload.char_indices().map(|(index, _)| index).collect();
            for first in &cuts {
                for second in cuts.iter().filter(|second| *second >= first) {
                    let mut stream = StreamingRedactor::new(base.clone());
                    let mut out = stream.push_chunk(&payload[..*first]);
                    out.push_str(&stream.push_chunk(&payload[*first..*second]));
                    out.push_str(&stream.push_chunk(&payload[*second..]));
                    out.push_str(&stream.finish());
                    assert_eq!(out, expected, "payload={payload:?} cuts={first},{second}");
                }
            }
        }
    }

    #[test]
    fn stage2_overlapping_secrets_json_escaped_and_shared_redactor_updates()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut r = SecretRedactor::new();
        r.register(SecretString::from("abcd".to_owned()));
        r.register(SecretString::from("cdef".to_owned()));
        assert_eq!(r.redact("abcdef"), "[REDACTED]");
        assert_eq!(r.redact("prefix abcdef suffix"), "prefix [REDACTED] suffix");

        // JSON-escaped secrets (containing quotes/backslashes) are also redacted.
        let tricky = "sec\"ret\\line";
        r.register(SecretString::from(tricky.to_owned()));
        let json_payload = serde_json::json!({ "token": tricky }).to_string();
        let redacted_json = r.redact(&json_payload);
        assert!(!redacted_json.contains("sec"));
        assert!(redacted_json.contains("[REDACTED]"));

        // SharedRedactor propagates newly registered secrets to WireTracer immediately.
        let shared = SharedRedactor::new(r);
        let tracer = WireTracer::new(true, 256, shared.clone())?;
        shared.register(SecretString::from("late-resolved-token-9999".to_owned()));
        let frame = tracer
            .format_frame(
                "mcp",
                WireDirection::Outbound,
                "Bearer late-resolved-token-9999",
            )
            .ok_or("expected enabled frame")?;
        assert!(!frame.contains("late-resolved-token-9999"));
        assert!(frame.contains("[REDACTED]"));
        Ok(())
    }
}
