// SPDX-License-Identifier: AGPL-3.0-only

//! Shared Session Engine domain types: identifiers, append-only events,
//! conservative checkpoints, turn states, and handoff envelopes.

/// File activity and handoff pointers.
pub mod files;

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::text::truncate_utf8;

use crate::error::CoreError;

fn validate_identifier(kind: &'static str, value: &str) -> Result<String, CoreError> {
    if value.is_empty() {
        return Err(CoreError::InvalidIdentifier {
            kind,
            reason: "must not be empty",
        });
    }
    if value.len() > 128 {
        return Err(CoreError::InvalidIdentifier {
            kind,
            reason: "must not exceed 128 bytes",
        });
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(CoreError::InvalidIdentifier {
            kind,
            reason: "contains disallowed characters",
        });
    }
    Ok(value.to_owned())
}

/// Stable logical session identifier owned by `kat0-nexus`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SessionId(String);

impl SessionId {
    /// Creates a validated `SessionId`.
    pub fn new(value: impl AsRef<str>) -> Result<Self, CoreError> {
        validate_identifier("SessionId", value.as_ref()).map(Self)
    }

    /// Returns the inner string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Identifier for an external runtime adapter (for example `codex`, `antigravity`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RuntimeId(String);

impl RuntimeId {
    /// Creates a validated `RuntimeId`.
    pub fn new(value: impl AsRef<str>) -> Result<Self, CoreError> {
        validate_identifier("RuntimeId", value.as_ref()).map(Self)
    }

    /// Returns the inner string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RuntimeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Identifier for a single conversational turn within a logical session.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TurnId(String);

impl TurnId {
    /// Creates a validated `TurnId`.
    pub fn new(value: impl AsRef<str>) -> Result<Self, CoreError> {
        validate_identifier("TurnId", value.as_ref()).map(Self)
    }

    /// Returns the inner string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Monotonic event sequence number inside a logical session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EventId(pub u64);

/// Maximum UTF-8 byte length allowed for a logical session title.
const MAX_SESSION_TITLE_BYTES: usize = 120;

/// Hard upper bound on sessions returned per `session/list` page.
pub const MAX_LIST_PAGE_SIZE: usize = 50;

/// Maximum number of events returned by one Event Store page.
pub const MAX_EVENT_PAGE_SIZE: usize = 1_000;

/// Maximum encoded byte length accepted for an [`OpaqueListCursor`].
const MAX_OPAQUE_CURSOR_BYTES: usize = 256;

/// Validated, single-line UTF-8 session title (`<= 120` bytes, no control characters).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionTitle(String);

impl SessionTitle {
    /// Validates an explicit user/client-supplied session title.
    pub fn new(raw: impl AsRef<str>) -> Result<Self, CoreError> {
        let cleaned = normalize_title_whitespace(raw.as_ref());
        if cleaned.is_empty() {
            return Err(CoreError::InvalidIdentifier {
                kind: "SessionTitle",
                reason: "must not be empty",
            });
        }
        if cleaned.len() > MAX_SESSION_TITLE_BYTES {
            return Err(CoreError::InvalidIdentifier {
                kind: "SessionTitle",
                reason: "must not exceed 120 UTF-8 bytes",
            });
        }
        Ok(Self(cleaned))
    }

    /// Derives a safe truncated session title from an initial user prompt.
    ///
    /// Returns `None` if the prompt contains no visible characters after stripping
    /// control characters and collapsing whitespace.
    #[must_use]
    pub fn from_prompt(raw: &str) -> Option<Self> {
        let first_non_empty = raw
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or(raw);
        let cleaned = normalize_title_whitespace(first_non_empty);
        if cleaned.is_empty() {
            return None;
        }
        let prefix = truncate_utf8(&cleaned, MAX_SESSION_TITLE_BYTES);
        let truncated = prefix.trim_end();
        if truncated.is_empty() {
            None
        } else {
            Some(Self(truncated.to_owned()))
        }
    }

    /// Returns the validated title string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SessionTitle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn normalize_title_whitespace(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_SESSION_TITLE_BYTES));
    let mut prev_space = true;
    for ch in raw.chars() {
        if ch.is_control() {
            if matches!(ch, '\n' | '\r' | '\t') && !prev_space {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Summary metadata for a logical session returned by `session/list` and `session_info_update`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    /// Logical session identifier.
    pub session_id: SessionId,
    /// Canonical absolute workspace root associated with the session, if known.
    pub workspace_root: Option<crate::permissions::CanonicalWorkspaceRoot>,
    /// Optional validated and redacted session title.
    pub title: Option<String>,
    /// Session creation timestamp in Unix epoch milliseconds.
    pub created_at_ms: i64,
    /// Last activity or metadata update timestamp in Unix epoch milliseconds.
    pub updated_at_ms: i64,
}

/// Validated opaque keyset pagination cursor for `session/list` ordered by
/// `(updated_at_ms DESC, session_id DESC)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpaqueListCursor {
    /// Last seen `updated_at_ms` from the previous page.
    pub updated_at_ms: i64,
    /// Last seen `session_id` tie-breaker from the previous page.
    pub session_id: SessionId,
}

impl OpaqueListCursor {
    /// Encodes the cursor as URL-safe base64 (without padding).
    #[must_use]
    pub fn encode(&self) -> String {
        let payload = format!("v1:{}:{}", self.updated_at_ms, self.session_id.as_str());
        base64url_encode(payload.as_bytes())
    }

    /// Strictly decodes and validates an opaque cursor string.
    pub fn decode(raw: &str) -> Result<Self, CoreError> {
        if raw.is_empty() || raw.len() > MAX_OPAQUE_CURSOR_BYTES {
            return Err(CoreError::InvalidIdentifier {
                kind: "OpaqueListCursor",
                reason: "cursor is empty or exceeds maximum length",
            });
        }
        let decoded_bytes = base64url_decode(raw).ok_or(CoreError::InvalidIdentifier {
            kind: "OpaqueListCursor",
            reason: "cursor is not valid base64url",
        })?;
        let text = String::from_utf8(decoded_bytes).map_err(|_| CoreError::InvalidIdentifier {
            kind: "OpaqueListCursor",
            reason: "cursor payload is not valid UTF-8",
        })?;
        let rest = text
            .strip_prefix("v1:")
            .ok_or(CoreError::InvalidIdentifier {
                kind: "OpaqueListCursor",
                reason: "unsupported cursor version",
            })?;
        let (ts_raw, session_raw) = rest.split_once(':').ok_or(CoreError::InvalidIdentifier {
            kind: "OpaqueListCursor",
            reason: "malformed cursor structure",
        })?;
        let updated_at_ms = ts_raw
            .parse::<i64>()
            .map_err(|_| CoreError::InvalidIdentifier {
                kind: "OpaqueListCursor",
                reason: "invalid cursor timestamp",
            })?;
        let session_id = SessionId::new(session_raw)?;
        Ok(Self {
            updated_at_ms,
            session_id,
        })
    }
}

/// Paginated slice of [`SessionSummary`] records returned by [`crate::traits::SessionStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionListPage {
    /// Sessions on the requested page.
    pub sessions: Vec<SessionSummary>,
    /// Opaque cursor for fetching the next page, if more sessions remain.
    pub next_cursor: Option<OpaqueListCursor>,
}

/// Formats a Unix epoch millisecond timestamp as an RFC 3339 / ISO-8601 UTC
/// string (`YYYY-MM-DDTHH:MM:SS.mmmZ`) without external date crates.
#[must_use]
pub fn format_epoch_ms_iso8601(epoch_ms: i64) -> String {
    let clamped = epoch_ms.max(0);
    let total_secs = clamped / 1_000;
    let millis = clamped % 1_000;
    let days = total_secs / 86_400;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Howard Hinnant's civil-from-days conversion (proleptic Gregorian calendar).
fn civil_from_days(days_since_unix_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_unix_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let b2 = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(
            BASE64URL_ALPHABET[((triple >> 18) & 0x3F) as usize],
        ));
        out.push(char::from(
            BASE64URL_ALPHABET[((triple >> 12) & 0x3F) as usize],
        ));
        if chunk.len() > 1 {
            out.push(char::from(
                BASE64URL_ALPHABET[((triple >> 6) & 0x3F) as usize],
            ));
        }
        if chunk.len() > 2 {
            out.push(char::from(BASE64URL_ALPHABET[(triple & 0x3F) as usize]));
        }
    }
    out
}

fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    for chunk in bytes.chunks(4) {
        let mut vals = [0_u32; 4];
        for (idx, &b) in chunk.iter().enumerate() {
            vals[idx] = match b {
                b'A'..=b'Z' => u32::from(b - b'A'),
                b'a'..=b'z' => u32::from(b - b'a') + 26,
                b'0'..=b'9' => u32::from(b - b'0') + 52,
                b'-' => 62,
                b'_' => 63,
                _ => return None,
            };
        }
        let triple = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push(((triple >> 16) & 0xFF) as u8);
        if chunk.len() >= 3 {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if chunk.len() == 4 {
            out.push((triple & 0xFF) as u8);
        }
    }
    Some(out)
}

/// Hex-encoded BLAKE3 digest used for deduplication and integrity checks.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ContentHash(String);

impl ContentHash {
    /// Computes the deterministic BLAKE3 digest of `content`.
    #[must_use]
    pub fn from_bytes(content: &[u8]) -> Self {
        Self(blake3::hash(content).to_hex().to_string())
    }

    /// Reconstructs a `ContentHash` from a stored hex string.
    pub fn from_hex(hex: impl Into<String>) -> Result<Self, CoreError> {
        let hex = hex.into();
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CoreError::InvalidIdentifier {
                kind: "ContentHash",
                reason: "must be a 64-character hex string",
            });
        }
        Ok(Self(hex))
    }

    /// Returns the hex string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Incremental BLAKE3 hasher for content that must not be buffered whole.
#[derive(Debug, Clone, Default)]
pub struct ContentHasher(blake3::Hasher);

impl ContentHasher {
    /// Absorbs raw `bytes`, equivalent to hashing the concatenation of all chunks.
    pub fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    /// Absorbs `field` prefixed by its length, so adjacent fields cannot be
    /// shifted into each other and still produce the same digest.
    pub fn update_framed(&mut self, field: &[u8]) {
        self.0.update(&(field.len() as u64).to_le_bytes());
        self.0.update(field);
    }

    /// Returns the digest of everything absorbed so far.
    #[must_use]
    pub fn finish(&self) -> ContentHash {
        ContentHash(self.0.finalize().to_hex().to_string())
    }
}

/// Structural classification of an observable event in the Event Store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// Direct user prompt or constraint.
    UserPrompt,
    /// Assistant narrative response.
    AssistantMessage,
    /// Structured task/plan update emitted by a runtime.
    PlanUpdate,
    /// Observable tool invocation request.
    ToolCall,
    /// Observable tool execution output.
    ToolResult,
    /// Workspace diff or external edit snapshot.
    WorkspaceDiff,
    /// Internal handoff envelope delivered when switching runtimes.
    Handoff,
    /// Permission approval, denial, or revocation record.
    PermissionDecision,
}

impl EventKind {
    /// Structural default criticality (without requiring an LLM classifier).
    ///
    /// User prompts, plans, diffs, tool calls, handoffs, and permission
    /// decisions are protected by default. Producers may explicitly tag an MCP
    /// broker's invocation summary as compressible, independently of tool results
    /// and critical user directives.
    #[must_use]
    pub const fn default_criticality(self) -> Criticality {
        match self {
            Self::UserPrompt
            | Self::PlanUpdate
            | Self::ToolCall
            | Self::WorkspaceDiff
            | Self::Handoff
            | Self::PermissionDecision => Criticality::Critical,
            Self::AssistantMessage | Self::ToolResult => Criticality::Compressible,
        }
    }

    /// Stable wire/database string tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UserPrompt => "user_prompt",
            Self::AssistantMessage => "assistant_message",
            Self::PlanUpdate => "plan_update",
            Self::ToolCall => "tool_call",
            Self::ToolResult => "tool_result",
            Self::WorkspaceDiff => "workspace_diff",
            Self::Handoff => "handoff",
            Self::PermissionDecision => "permission_decision",
        }
    }

    /// Parses a stored database tag back into an `EventKind`.
    pub fn parse(value: &str) -> Result<Self, CoreError> {
        match value {
            "user_prompt" => Ok(Self::UserPrompt),
            "assistant_message" => Ok(Self::AssistantMessage),
            "plan_update" => Ok(Self::PlanUpdate),
            "tool_call" => Ok(Self::ToolCall),
            "tool_result" => Ok(Self::ToolResult),
            "workspace_diff" => Ok(Self::WorkspaceDiff),
            "handoff" => Ok(Self::Handoff),
            "permission_decision" => Ok(Self::PermissionDecision),
            _ => Err(CoreError::InvalidIdentifier {
                kind: "EventKind",
                reason: "unknown event kind",
            }),
        }
    }
}

/// Whether an event must remain verbatim or may be lossily compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Criticality {
    /// Must never undergo lossy compression.
    Critical,
    /// Eligible for local extractive compression or excerpting.
    Compressible,
}

impl Criticality {
    /// Stable database string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::Compressible => "compressible",
        }
    }

    /// Parses a stored criticality tag.
    pub fn parse(value: &str) -> Result<Self, CoreError> {
        match value {
            "critical" => Ok(Self::Critical),
            "compressible" => Ok(Self::Compressible),
            _ => Err(CoreError::InvalidIdentifier {
                kind: "Criticality",
                reason: "unknown criticality",
            }),
        }
    }
}

/// Lifecycle state of an active or finished turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnState {
    /// Turn is actively executing on a runtime.
    Running,
    /// Turn completed and was confirmed by the runtime.
    Completed,
    /// Turn was explicitly cancelled before completion.
    Cancelled,
    /// Turn terminated with a known error prior to side effects.
    Failed,
    /// Outcome or external side effects could not be confirmed.
    Uncertain,
}

impl TurnState {
    /// Conservative rule: only confirmed completed turns advance a checkpoint.
    #[must_use]
    pub const fn may_advance_checkpoint(self) -> bool {
        matches!(self, Self::Completed)
    }

    /// Safety rule: never automatically retry turns with uncertain side effects.
    #[must_use]
    pub const fn may_auto_retry(self) -> bool {
        matches!(self, Self::Failed)
    }
}

/// An append-only observable event stored in a logical session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEvent {
    /// Monotonic identifier assigned by the store.
    pub event_id: EventId,
    /// Logical session this event belongs to.
    pub session_id: SessionId,
    /// Turn identifier that produced this event.
    pub turn_id: TurnId,
    /// Runtime that emitted or received this event.
    pub runtime_id: RuntimeId,
    /// Effective model identifier active for this event, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    /// Structural event kind.
    pub kind: EventKind,
    /// Protection level against lossy compression.
    pub criticality: Criticality,
    /// Deterministic BLAKE3 digest of `content`.
    pub content_hash: ContentHash,
    /// Redacted observable payload.
    pub content: String,
    /// Event timestamp in Unix epoch milliseconds.
    pub created_at_ms: i64,
}

/// Last event confirmed as delivered to a specific native runtime session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    /// Logical session identifier.
    pub session_id: SessionId,
    /// Target runtime identifier.
    pub runtime_id: RuntimeId,
    /// Last confirmed event sequence number.
    pub last_confirmed_event_id: EventId,
    /// Update timestamp in Unix epoch milliseconds.
    pub updated_at_ms: i64,
}

/// Bounded token budget for building handoff packages.
///
/// # Examples
///
/// ```
/// use kat0_nexus_core::session::TokenBudget;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let budget = TokenBudget::new(4_096)?;
/// assert_eq!(budget.max_tokens(), 4_096);
/// assert!(TokenBudget::new(0).is_err());
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenBudget {
    max_tokens: usize,
}

impl TokenBudget {
    /// Creates a validated non-zero token budget.
    pub fn new(max_tokens: usize) -> Result<Self, CoreError> {
        if max_tokens == 0 {
            return Err(CoreError::InvalidConfig(
                "max_handoff_tokens must be greater than zero".to_owned(),
            ));
        }
        Ok(Self { max_tokens })
    }

    /// Returns the configured upper bound in estimated tokens.
    #[must_use]
    pub const fn max_tokens(self) -> usize {
        self.max_tokens
    }
}

/// Lifecycle status of a native runtime session mapping stored in SQLite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeSessionStatus {
    /// Native runtime session handle is believed to be live and reusable.
    Active,
    /// Native runtime session expired or was rejected by the runtime and must be reconstructed.
    Lost,
}

impl RuntimeSessionStatus {
    /// Stable database and diagnostic string tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Lost => "lost",
        }
    }

    /// Parses a stored runtime session status tag.
    pub fn parse(value: &str) -> Result<Self, CoreError> {
        match value {
            "active" => Ok(Self::Active),
            "lost" => Ok(Self::Lost),
            _ => Err(CoreError::InvalidIdentifier {
                kind: "RuntimeSessionStatus",
                reason: "unknown runtime session status",
            }),
        }
    }
}

impl fmt::Display for RuntimeSessionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lifecycle status of a tracked task inside a logical session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    /// Not started yet.
    Pending,
    /// Actively being worked on.
    InProgress,
    /// Finished and verified.
    Completed,
    /// Waiting on a dependency or user input.
    Blocked,
}

impl TaskStatus {
    /// Stable database and handoff string tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InProgress => "in_progress",
            Self::Completed => "completed",
            Self::Blocked => "blocked",
        }
    }

    /// Parses a stored task status tag.
    pub fn parse(value: &str) -> Result<Self, CoreError> {
        match value {
            "pending" => Ok(Self::Pending),
            "in_progress" => Ok(Self::InProgress),
            "completed" => Ok(Self::Completed),
            "blocked" => Ok(Self::Blocked),
            _ => Err(CoreError::InvalidIdentifier {
                kind: "TaskStatus",
                reason: "unknown task status",
            }),
        }
    }
}

/// Structured task tracked across agent switches in `task_state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskItem {
    /// Unique task identifier within the logical session.
    pub task_id: String,
    /// Owning logical session identifier.
    pub session_id: SessionId,
    /// Human-readable task summary (always protected from lossy compression).
    pub title: String,
    /// Current task lifecycle state.
    pub status: TaskStatus,
    /// Last update timestamp in Unix epoch milliseconds.
    pub updated_at_ms: i64,
}

/// Lightweight workspace drift snapshot captured at turn boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSnapshot {
    /// Monotonic snapshot row ID assigned by SQLite (`None` before persistence).
    pub snapshot_id: Option<u64>,
    /// Logical session identifier.
    pub session_id: SessionId,
    /// Turn boundary at which this snapshot was captured.
    pub turn_id: TurnId,
    /// Short Git `HEAD` commit hash, when inside a Git repository.
    pub git_head: Option<String>,
    /// Output of `git status --porcelain=v1` (or non-git indicator).
    pub git_status_summary: String,
    /// Output of `git diff --stat`.
    pub diff_stat: String,
    /// Deterministic BLAKE3 digest over `(git_head, git_status_summary, diff_stat)`
    /// and, when captured, the fingerprint of the modified contents.
    pub content_hash: ContentHash,
    /// Whether the content fingerprint covers only part of the modified contents.
    pub snapshot_truncated: bool,
    /// Capture timestamp in Unix epoch milliseconds.
    pub recorded_at_ms: i64,
}

impl WorkspaceSnapshot {
    /// Constructs a [`WorkspaceSnapshot`] and computes its deterministic drift hash.
    #[must_use]
    pub fn new(
        session_id: SessionId,
        turn_id: TurnId,
        git_head: Option<String>,
        git_status_summary: String,
        diff_stat: String,
        recorded_at_ms: i64,
    ) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(git_head.as_deref().unwrap_or("").as_bytes());
        hasher.update(b"\0");
        hasher.update(git_status_summary.as_bytes());
        hasher.update(b"\0");
        hasher.update(diff_stat.as_bytes());
        let content_hash = ContentHash(hasher.finalize().to_hex().to_string());

        Self {
            snapshot_id: None,
            session_id,
            turn_id,
            git_head,
            git_status_summary,
            diff_stat,
            content_hash,
            snapshot_truncated: false,
            recorded_at_ms,
        }
    }

    /// Folds a digest of the modified contents into the drift hash, so edits that
    /// leave the status and line counts unchanged are still detected.
    ///
    /// Only the digest is kept: the underlying diff may hold sensitive data.
    #[must_use]
    pub fn with_content_fingerprint(mut self, fingerprint: &ContentHash, truncated: bool) -> Self {
        let mut hasher = ContentHasher::default();
        hasher.update_framed(self.content_hash.as_str().as_bytes());
        hasher.update_framed(fingerprint.as_str().as_bytes());
        self.content_hash = hasher.finish();
        self.snapshot_truncated = truncated;
        self
    }

    /// Formats a concise human- and model-readable summary for `<workspace_diff>`.
    #[must_use]
    pub fn render_summary(&self) -> String {
        let mut lines = Vec::new();
        if let Some(head) = &self.git_head {
            lines.push(format!("HEAD: {head}"));
        } else {
            lines.push("HEAD: (none)".to_owned());
        }
        if !self.git_status_summary.trim().is_empty() {
            lines.push(format!("status:\n{}", self.git_status_summary.trim_end()));
        } else {
            lines.push("status: clean".to_owned());
        }
        if !self.diff_stat.trim().is_empty() {
            lines.push(format!("diff_stat:\n{}", self.diff_stat.trim_end()));
        }
        if self.snapshot_truncated {
            lines.push("snapshot_truncated: true (some edits may go undetected)".to_owned());
        }
        lines.join("\n")
    }
}

/// Large spilled payload stored separately in `payload_blobs` and referenced by hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadBlob {
    /// BLAKE3 digest of `content_bytes`.
    pub blob_hash: ContentHash,
    /// Raw UTF-8 or binary payload bytes (already secret-redacted).
    pub content_bytes: Vec<u8>,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at_ms: i64,
}

impl PayloadBlob {
    /// Creates a [`PayloadBlob`] computing its deterministic BLAKE3 hash.
    #[must_use]
    pub fn from_bytes(content_bytes: Vec<u8>, created_at_ms: i64) -> Self {
        let blob_hash = ContentHash::from_bytes(&content_bytes);
        Self {
            blob_hash,
            content_bytes,
            created_at_ms,
        }
    }
}

/// Reference to a spilled large output stored in `payload_blobs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolOutputRef {
    /// BLAKE3 digest key inside `payload_blobs`.
    pub blob_hash: ContentHash,
    /// Original byte size of the spilled output.
    pub byte_len: usize,
    /// Short redacted preview excerpt.
    pub preview: String,
}

/// Disaggregated, non-double-counted token savings attribution for a handoff.
///
/// Every bucket represents a disjoint reduction stage so their sum never
/// double-counts overlapping optimizations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenSavingsBreakdown {
    /// Estimated token count of naive full-history replay before optimization.
    pub baseline_full_history_tokens: usize,
    /// Tokens omitted because earlier events were already confirmed by checkpoint.
    pub checkpoint_saved_tokens: usize,
    /// Tokens eliminated by `blake3` deduplication of repeated non-critical events.
    pub dedup_saved_tokens: usize,
    /// Tokens saved by spilling oversized outputs to `payload_blobs` and selective FTS5.
    pub fts5_and_ref_saved_tokens: usize,
    /// Tokens saved by progressive MCP tool discovery relative to full schema injection.
    pub mcp_progressive_saved_tokens: usize,
    /// Net tokens eliminated by local prompt compression on eligible narrative.
    pub compression_saved_tokens: usize,
}

impl TokenSavingsBreakdown {
    /// Returns the total attributed savings across all disjoint stages, capped
    /// strictly at `baseline_full_history_tokens` to prevent double counting.
    #[must_use]
    pub fn total_attributed_saved_tokens(&self) -> usize {
        let raw_sum = self
            .checkpoint_saved_tokens
            .saturating_add(self.dedup_saved_tokens)
            .saturating_add(self.fts5_and_ref_saved_tokens)
            .saturating_add(self.mcp_progressive_saved_tokens)
            .saturating_add(self.compression_saved_tokens);
        if self.baseline_full_history_tokens == 0 {
            raw_sum
        } else {
            raw_sum.min(self.baseline_full_history_tokens)
        }
    }
}

/// Prompt cache token counts reported by a runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheTokenUsage {
    /// Reported tokens written to the prompt cache.
    pub creation: Option<u64>,
    /// Reported tokens read from the prompt cache.
    pub read: Option<u64>,
}

impl CacheTokenUsage {
    /// Constructs a metric only when at least one counter was reported.
    #[must_use]
    pub const fn from_counts(creation: Option<u64>, read: Option<u64>) -> Option<Self> {
        if creation.is_none() && read.is_none() {
            None
        } else {
            Some(Self { creation, read })
        }
    }
}

/// Persisted telemetry record in SQLite `token_metrics`.
///
/// Strictly separates estimated handoff savings from real token usage reported
/// by each external runtime (never conflated with subscription quotas).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenMetricRecord {
    /// Monotonic SQLite row identifier, populated on read.
    pub metric_id: Option<u64>,
    /// Logical session identifier.
    pub session_id: SessionId,
    /// Runtime that executed the turn.
    pub runtime_id: RuntimeId,
    /// Effective model identifier confirmed for the turn, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    /// Turn identifier.
    pub turn_id: TurnId,
    /// Estimated raw handoff bytes before optimization.
    pub estimated_original_bytes: usize,
    /// Estimated final handoff bytes after optimization.
    pub estimated_final_bytes: usize,
    /// Estimated token count before compression (delta input).
    pub estimated_original_tokens: usize,
    /// Estimated token count of final rendered handoff.
    pub estimated_final_tokens: usize,
    /// Disaggregated savings attribution without double counting.
    pub savings: TokenSavingsBreakdown,
    /// Real input tokens reported directly by the runtime (never estimated).
    pub real_input_tokens: Option<u64>,
    /// Real output tokens reported directly by the runtime (never estimated).
    pub real_output_tokens: Option<u64>,
    /// Independent cache creation and read counters reported by the runtime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_tokens: Option<CacheTokenUsage>,
    /// Elapsed local compression latency in milliseconds.
    pub compression_ms: u64,
    /// Optional process peak resident memory (RSS) in KiB observed on host.
    pub peak_rss_kb: Option<u64>,
    /// `true` when local compression failed/skipped and safe uncompressed fallback ran.
    pub used_fallback: bool,
    /// Compression backend label (`noop`, `lexical`, or a legacy stored label).
    pub compressor_backend: String,
    /// Timestamp in Unix epoch milliseconds.
    pub recorded_at_ms: i64,
}

/// A rendered handoff package prepared for a target runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffPackage {
    /// Logical session being transferred.
    pub session_id: SessionId,
    /// Destination runtime receiving the handoff.
    pub target_runtime: RuntimeId,
    /// Last event included in this handoff.
    pub through_event_id: Option<EventId>,
    /// Delimited handoff payload (never echoed as a user chat message).
    pub rendered: String,
    /// Estimated byte size before optimization.
    pub estimated_original_bytes: usize,
    /// Estimated byte size of final rendered handoff.
    pub estimated_final_bytes: usize,
    /// Estimated token count before compression.
    pub estimated_original_tokens: usize,
    /// Estimated token count after optimization.
    pub estimated_final_tokens: usize,
    /// Disaggregated savings attribution without double counting.
    pub savings: TokenSavingsBreakdown,
    /// Number of duplicate non-critical events skipped via `blake3`.
    pub deduplicated_events: usize,
    /// Elapsed compression latency in milliseconds.
    pub compression_ms: u64,
    /// Whether the compressor failed and safe uncompressed fallback was used.
    pub used_fallback: bool,
    /// `true` when rebuilt conservatively without relying on a prior checkpoint.
    pub reconstructed: bool,
    /// Newest narrative event trimmed from the delta to respect the token budget.
    ///
    /// Every compressible event up to it may be missing from `rendered`, so it is
    /// the inclusive upper bound for a full-text recovery pass.
    pub trimmed_through_event_id: Option<EventId>,
    /// Critical diffs and failure summaries replaced by a `payload_ref` in
    /// `rendered`. The caller must persist them before delivering the handoff.
    pub degraded_payloads: Vec<String>,
    /// `true` when user directives and tasks alone exceed the token budget (they
    /// are never truncated).
    pub critical_overflow: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turn_state_enforces_conservative_rules() {
        assert!(TurnState::Completed.may_advance_checkpoint());
        assert!(!TurnState::Uncertain.may_advance_checkpoint());
        assert!(!TurnState::Cancelled.may_advance_checkpoint());
        assert!(!TurnState::Uncertain.may_auto_retry());
        assert!(TurnState::Failed.may_auto_retry());
    }

    macro_rules! event_criticality_tests {
        ($($test:ident: $variant:ident => $expected:ident),+ $(,)?) => {
            $(
                #[test]
                fn $test() {
                    assert_eq!(EventKind::$variant.default_criticality(), Criticality::$expected);
                }
            )+
        };
    }

    event_criticality_tests! {
        user_prompt_criticality: UserPrompt => Critical,
        assistant_message_criticality: AssistantMessage => Compressible,
        plan_update_criticality: PlanUpdate => Critical,
        tool_call_criticality: ToolCall => Critical,
        tool_result_criticality: ToolResult => Compressible,
        workspace_diff_criticality: WorkspaceDiff => Critical,
        handoff_criticality: Handoff => Critical,
        permission_decision_criticality: PermissionDecision => Critical,
    }

    #[test]
    fn rejects_invalid_identifiers() {
        assert!(SessionId::new("").is_err());
        assert!(SessionId::new("bad/path/../id").is_err());
        assert!(SessionId::new("shared-session-001").is_ok());
    }

    #[test]
    fn token_savings_breakdown_prevents_double_counting() {
        let breakdown = TokenSavingsBreakdown {
            baseline_full_history_tokens: 1_000,
            checkpoint_saved_tokens: 600,
            dedup_saved_tokens: 150,
            fts5_and_ref_saved_tokens: 100,
            mcp_progressive_saved_tokens: 50,
            compression_saved_tokens: 80,
        };
        assert_eq!(breakdown.total_attributed_saved_tokens(), 980);

        let capped = TokenSavingsBreakdown {
            baseline_full_history_tokens: 500,
            checkpoint_saved_tokens: 400,
            dedup_saved_tokens: 200,
            fts5_and_ref_saved_tokens: 0,
            mcp_progressive_saved_tokens: 0,
            compression_saved_tokens: 100,
        };
        assert_eq!(capped.total_attributed_saved_tokens(), 500);
    }

    #[test]
    fn session_event_and_token_metric_model_id_is_serde_backward_compatible()
    -> Result<(), Box<dyn std::error::Error>> {
        let ev = SessionEvent {
            event_id: EventId(7),
            session_id: SessionId::new("sess-m1")?,
            turn_id: TurnId::new("turn-1")?,
            runtime_id: RuntimeId::new("antigravity")?,
            model_id: Some("gemini-4-neon".to_owned()),
            kind: EventKind::AssistantMessage,
            criticality: Criticality::Compressible,
            content_hash: ContentHash::from_bytes(b"hello"),
            content: "hello".to_owned(),
            created_at_ms: 1_750_000_000_000,
        };
        let encoded = serde_json::to_string(&ev)?;
        assert!(encoded.contains("\"model_id\":\"gemini-4-neon\""));
        let decoded: SessionEvent = serde_json::from_str(&encoded)?;
        assert_eq!(decoded, ev);

        // Legacy JSON without `model_id` must deserialize cleanly to `None`.
        let legacy_json = encoded.replace(",\"model_id\":\"gemini-4-neon\"", "");
        let legacy: SessionEvent = serde_json::from_str(&legacy_json)?;
        assert_eq!(legacy.model_id, None);
        Ok(())
    }

    #[test]
    fn session_title_validates_and_truncates_utf8_safely() -> Result<(), Box<dyn std::error::Error>>
    {
        assert!(SessionTitle::new("   \n\t  ").is_err());
        assert!(SessionTitle::new("a".repeat(MAX_SESSION_TITLE_BYTES + 1)).is_err());

        let valid = SessionTitle::new("  Fix\tSQLite\nmigration  ")?;
        assert_eq!(valid.as_str(), "Fix SQLite migration");

        let multibyte = "á".repeat(80); // 160 bytes
        let derived = SessionTitle::from_prompt(&multibyte).ok_or("expected derived title")?;
        assert!(derived.as_str().len() <= MAX_SESSION_TITLE_BYTES);
        assert!(derived.as_str().chars().all(|c| c == 'á'));
        assert!(SessionTitle::from_prompt("\x00\x07  ").is_none());
        Ok(())
    }

    #[test]
    fn opaque_list_cursor_round_trips_and_rejects_tampering()
    -> Result<(), Box<dyn std::error::Error>> {
        let cursor = OpaqueListCursor {
            updated_at_ms: 1_750_123_456_789,
            session_id: SessionId::new("sess-page-1")?,
        };
        let encoded = cursor.encode();
        assert_eq!(OpaqueListCursor::decode(&encoded)?, cursor);

        assert!(OpaqueListCursor::decode("").is_err());
        assert!(OpaqueListCursor::decode("not!valid!base64").is_err());
        assert!(OpaqueListCursor::decode(&base64url_encode(b"v2:100:sess")).is_err());
        assert!(OpaqueListCursor::decode(&base64url_encode(b"v1:nan:sess")).is_err());
        assert!(OpaqueListCursor::decode(&base64url_encode(b"v1:100:bad/id")).is_err());
        Ok(())
    }

    #[test]
    fn format_epoch_ms_iso8601_formats_known_utc_timestamps() {
        assert_eq!(format_epoch_ms_iso8601(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(format_epoch_ms_iso8601(-5), "1970-01-01T00:00:00.000Z");
        // 2024-02-29T12:34:56.789Z (leap day)
        assert_eq!(
            format_epoch_ms_iso8601(1_709_210_096_789),
            "2024-02-29T12:34:56.789Z"
        );
    }

    #[test]
    fn runtime_session_status_roundtrips_and_rejects_unknown_tags()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            RuntimeSessionStatus::parse(RuntimeSessionStatus::Active.as_str())?,
            RuntimeSessionStatus::Active
        );
        assert_eq!(
            RuntimeSessionStatus::parse(RuntimeSessionStatus::Lost.as_str())?,
            RuntimeSessionStatus::Lost
        );
        assert!(RuntimeSessionStatus::parse("stale").is_err());
        Ok(())
    }
}
