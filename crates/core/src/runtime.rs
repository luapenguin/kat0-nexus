// SPDX-License-Identifier: AGPL-3.0-only

//! Pure domain contracts for native runtime adapters, unified model catalogs,
//! catalog caching, and conversational turns (Layer 0/1, zero I/O).

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::capabilities::TraceParent;
use crate::error::CoreError;
use crate::framing::{generate_framing_nonce, neutralize_closing_tags};
use crate::mcp::McpServerInjection;
use crate::permissions::{
    CanonicalWorkspaceRoot, NativeSandboxPolicy, OperationKind, PermissionDecision,
    SessionPermissionMode,
};
use crate::session::{RuntimeId, SessionId, TaskStatus, TurnId, TurnState};

/// Boxed `Send` future alias keeping [`RuntimeAdapter`] dyn-compatible without
/// requiring `async-trait` or Tokio inside `kat0-nexus-core`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Streaming callback receiving observable [`TurnEvent`] updates during a turn.
pub type TurnEventSink = Box<dyn FnMut(TurnEvent) + Send>;

/// Capabilities negotiated or supported by an external runtime adapter.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RuntimeCapabilities {
    /// Supports `session/load` with history replay.
    pub load_session: bool,
    /// Supports `session/resume` without replaying history.
    pub resume_session: bool,
    /// Exposes selectable reasoning/thinking effort options.
    pub reasoning_options: bool,
    /// Supports per-session MCP server injection.
    pub mcp_injection: bool,
}

/// Selectable reasoning or thinking-effort option advertised for a model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReasoningOption {
    /// Wire identifier expected by the runtime (for example `"low"`, `"medium"`, `"high"`).
    pub id: String,
    /// Human-readable label presented in Zed's config selector.
    pub label: String,
    /// Optional short description of the reasoning profile.
    #[serde(default)]
    pub description: Option<String>,
}

/// Selectable native execution or collaboration mode advertised by a runtime
/// (for example Antigravity's `"default"`, `"accept-edits"`, `"auto"`, `"plan"`
/// or Codex's `"default"`, `"plan"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeOption {
    /// Wire identifier expected by the runtime (for example `"default"`, `"plan"`).
    pub id: String,
    /// Human-readable label presented in the client's mode selector.
    pub label: String,
    /// Optional short description explaining the mode's behavior.
    #[serde(default)]
    pub description: Option<String>,
}

/// Current version of the serialized model discovery cache.
pub const CURRENT_CATALOG_FORMAT: u32 = 2;

/// Fast service tier advertised for a model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FastModeCapability {
    /// Native tier identifier.
    pub tier_id: String,
}

/// Selectable context window for a model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextWindowOption {
    /// Stable selector value.
    pub id: String,
    /// Context capacity in tokens.
    pub tokens: u64,
}

/// Single discovered model tied explicitly to its owning runtime and provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelDescriptor {
    /// Fast mode available for this model, if verified.
    #[serde(default)]
    pub fast_mode: Option<FastModeCapability>,
    /// Context windows available for this model.
    #[serde(default)]
    pub context_window_options: Vec<ContextWindowOption>,
    /// Logical runtime adapter owning this model (for example `codex`, `antigravity`).
    pub runtime_id: RuntimeId,
    /// Provider display name (for example `"OpenAI"`, `"Google"`).
    pub provider: String,
    /// Native model identifier sent to the runtime.
    pub model_id: String,
    /// Human-readable display label presented to the user.
    pub display_name: String,
    /// Reasoning effort options supported by this model, if any.
    #[serde(default)]
    pub reasoning_options: Vec<ReasoningOption>,
    /// Default reasoning option identifier, when supported.
    #[serde(default)]
    pub default_reasoning: Option<String>,
    /// Real context window size in tokens explicitly reported by the runtime,
    /// if known. Never fabricated or guessed.
    #[serde(default)]
    pub context_window_tokens: Option<u64>,
}

impl ModelDescriptor {
    /// Returns the unambiguous `<runtime_id>:<model_id>` identifier used in
    /// unified ACP `configOptions`.
    #[must_use]
    pub fn qualified_id(&self) -> String {
        format!("{}:{}", self.runtime_id.as_str(), self.model_id)
    }

    /// Parses a `<runtime_id>:<model_id>` qualified model identifier.
    pub fn parse_qualified_id(value: &str) -> Result<(RuntimeId, String), CoreError> {
        let Some((raw_runtime, raw_model)) = value.split_once(':') else {
            return Err(CoreError::InvalidIdentifier {
                kind: "QualifiedModelId",
                reason: "expected '<runtime_id>:<model_id>' format",
            });
        };
        if raw_model.trim().is_empty() {
            return Err(CoreError::InvalidIdentifier {
                kind: "QualifiedModelId",
                reason: "model id segment must not be empty",
            });
        }
        let runtime_id = RuntimeId::new(raw_runtime)?;
        Ok((runtime_id, raw_model.to_owned()))
    }
}

/// Catalog of models and capabilities discovered from a single runtime adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeCatalog {
    /// Format version. Older cached entries deserialize as version zero.
    #[serde(default)]
    pub catalog_format: u32,
    /// Owning runtime adapter identifier.
    pub runtime_id: RuntimeId,
    /// Binary version string observed during discovery (cache invalidation key).
    pub binary_version: String,
    /// Negotiated runtime capabilities.
    pub capabilities: RuntimeCapabilities,
    /// Discovered models available on this runtime.
    pub models: Vec<ModelDescriptor>,
    /// Native execution or collaboration modes advertised by this runtime, if any.
    ///
    /// Remains empty when the runtime exposes no native modes so callers omit
    /// the ACP `mode` selector rather than fabricating synthetic options.
    #[serde(default)]
    pub modes: Vec<ModeOption>,
    /// Default native mode identifier advertised by this runtime, when supported.
    #[serde(default)]
    pub default_mode: Option<String>,
    /// Discovery timestamp in Unix epoch milliseconds.
    pub discovered_at_ms: i64,
}

/// Persisted cache record stored in SQLite `model_cache`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedCatalogRecord {
    /// Owning runtime identifier.
    pub runtime_id: RuntimeId,
    /// Binary version string recorded when the cache entry was written.
    pub binary_version: String,
    /// Serialized JSON representation of [`RuntimeCatalog`].
    pub models_json: String,
    /// Write timestamp in Unix epoch milliseconds.
    pub cached_at_ms: i64,
    /// Time-to-live in seconds.
    pub ttl_secs: u64,
}

impl CachedCatalogRecord {
    /// Returns `true` when the cached entry matches `current_binary_version`
    /// and has not exceeded its configured TTL at `now_ms`.
    #[must_use]
    pub fn is_fresh(&self, current_binary_version: &str, now_ms: i64) -> bool {
        if self.binary_version != current_binary_version || self.ttl_secs == 0 {
            return false;
        }
        let Some(elapsed_ms) = now_ms.checked_sub(self.cached_at_ms) else {
            return false;
        };
        if elapsed_ms < 0 {
            return false;
        }
        let Ok(elapsed_u64) = u64::try_from(elapsed_ms) else {
            return false;
        };
        let ttl_ms = self.ttl_secs.saturating_mul(1_000);
        elapsed_u64 < ttl_ms
    }
}

/// Mapping from a logical session to an external runtime's native session/thread.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeSessionHandle {
    /// Owning runtime identifier.
    pub runtime_id: RuntimeId,
    /// Native thread or session identifier assigned by the external runtime.
    pub native_session_id: String,
}

/// Mediated result of a sandboxed workspace command executed on behalf of a runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediatedCommandOutput {
    /// Process exit code, when terminated normally.
    pub exit_code: Option<i32>,
    /// Bounded, redacted combined stdout/stderr output.
    pub output: String,
    /// `true` when output was truncated to configured limits.
    pub truncated: bool,
}

/// Local safety checks that can reject a runtime tool before policy evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimePermissionDenial {
    /// The runtime did not provide the required command sandbox.
    CommandSandboxRequired,
    /// The filesystem path failed native containment checks.
    InvalidWorkspacePath,
    /// The native tool request could not be mediated safely.
    UnsupportedToolRequest,
}

/// Read-only view of interactive human approval pauses for the active runtime
/// attempt so adapters can discount human wait time from turn deadlines without
/// depending on `kat0-nexus-acp` or wall-clock I/O.
pub trait HumanWaitObserver: Send + Sync {
    /// Returns `(is_waiting, cumulative_paused_duration, monotonic_version)` at
    /// the current runtime clock.
    fn pause_state(&self) -> (bool, std::time::Duration, u64);

    /// Resolves once the monotonic pause version differs from `since_version`.
    fn wait_for_change(&self, since_version: u64) -> BoxFuture<'_, ()>;
}

/// Bidirectional host-mediation boundary (`proxy-approver`) injected into
/// runtime adapters during turns so `codex app-server` (`requestApproval`) and
/// ACP runtimes (`session/request_permission`, `fs/*`, `terminal/*`) enforce
/// the exact same centralized workspace policy, `cap-std` containment, and
/// `kat0-nexus ∩ runtime` intersection.
pub trait RuntimeHostMediator: Send + Sync {
    /// Returns the focused [`PermissionGate`](crate::permissions::PermissionGate)
    /// view of this host mediator. Native approvals require this gate.
    fn permission_gate(&self) -> Option<&dyn crate::permissions::PermissionGate> {
        None
    }

    /// Returns the human-wait pause observer for the active attempt of `session_id`, if any.
    fn human_wait_observer(&self, _session_id: &SessionId) -> Option<Arc<dyn HumanWaitObserver>> {
        None
    }

    /// Reports a runtime-side denial using a fixed, host-rendered category.
    fn notify_runtime_denial(
        &self,
        _session_id: SessionId,
        _category: RuntimePermissionDenial,
    ) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    /// Returns the active interactive session permission mode for `session_id`.
    fn session_permission_mode(
        &self,
        _session_id: SessionId,
    ) -> BoxFuture<'_, SessionPermissionMode> {
        Box::pin(async { SessionPermissionMode::Auto })
    }

    /// Resolves the registered additional root owning an absolute native path.
    fn additional_workspace_root(
        &self,
        _session_id: SessionId,
        _path: String,
    ) -> BoxFuture<'_, Option<CanonicalWorkspaceRoot>> {
        Box::pin(async { None })
    }

    /// Authorizes `operation` within `workspace_root`, escalating to the user
    /// when effective policy evaluates to `Ask` and never weakening `Deny`.
    ///
    /// Transitional: this returns a bare decision, never an execution permit,
    /// so runtime adapters must not use it to answer native approvals; they go
    /// through [`Self::permission_gate`]. The plan's cleanup PR (ADR-0015)
    /// retires it once its remaining test callers migrate to the gate.
    fn authorize_operation(
        &self,
        session_id: SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        runtime_id: RuntimeId,
        operation: OperationKind,
        runtime_decision: PermissionDecision,
    ) -> BoxFuture<'_, Result<PermissionDecision, CoreError>> {
        Box::pin(async move {
            let Some(gate) = self.permission_gate() else {
                return Ok(PermissionDecision::Deny);
            };
            gate.authorize_decision(crate::permissions::GateRequest {
                session_id: &session_id,
                workspace_root: &workspace_root,
                runtime_id: &runtime_id,
                operation: &operation,
                runtime_decision,
                tool_call_id: None,
            })
            .await
        })
    }

    /// Reads a workspace file strictly through `cap-std` after authorization.
    fn read_file(
        &self,
        session_id: SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        runtime_id: RuntimeId,
        path: String,
    ) -> BoxFuture<'_, Result<String, CoreError>>;

    /// Writes a workspace file strictly through `cap-std` after authorization.
    fn write_file(
        &self,
        session_id: SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        runtime_id: RuntimeId,
        path: String,
        content: String,
    ) -> BoxFuture<'_, Result<(), CoreError>>;

    /// Runs a command after authorization. An explicit output limit requests
    /// the most recent output, capped further by the host policy.
    fn run_command(
        &self,
        session_id: SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        runtime_id: RuntimeId,
        command: String,
        args: Vec<String>,
        output_byte_limit: Option<usize>,
    ) -> BoxFuture<'_, Result<MediatedCommandOutput, CoreError>>;

    /// Relays a host-backed MCP message using the logical turn's session identity.
    fn broker_message(
        &self,
        _session_id: SessionId,
        _workspace_root: CanonicalWorkspaceRoot,
        _message: serde_json::Value,
    ) -> BoxFuture<'_, Result<serde_json::Value, CoreError>> {
        Box::pin(async {
            Err(CoreError::PermissionDenied(
                "host MCP transport unavailable".into(),
            ))
        })
    }

    /// Mediates an `elicitation/create` (`form` or `url`) request originated by
    /// a child runtime to the frontend ACP client after schema, size, URL, and
    /// secret-field validation.
    fn request_elicitation(
        &self,
        _session_id: SessionId,
        _runtime_id: RuntimeId,
        _params: serde_json::Value,
    ) -> BoxFuture<'_, Result<serde_json::Value, CoreError>> {
        Box::pin(async move {
            Err(CoreError::PermissionDenied(
                "elicitation is not supported by this host mediator".to_owned(),
            ))
        })
    }
}

/// Maximum number of image blocks accepted in a single ACP `session/prompt` turn.
pub const MAX_PROMPT_IMAGES: usize = 8;

/// Validated inline base64 image block attached to a user turn.
///
/// Enforces a strict raster MIME allowlist (`image/png`, `image/jpeg`,
/// `image/jpg`, `image/webp`, `image/gif`) and validates base64 characters so
/// arbitrary MIME types (such as `image/svg+xml` or `text/html`) and header
/// injection payloads are rejected at the ACP boundary.
#[derive(Clone, PartialEq, Eq)]
pub struct PromptImage {
    data: String,
    mime_type: String,
    uri: Option<String>,
}

impl PromptImage {
    /// Constructs and validates an inline base64 image payload.
    pub fn new(
        raw_data: impl AsRef<str>,
        raw_mime_type: impl AsRef<str>,
        uri: Option<String>,
    ) -> Result<Self, CoreError> {
        let mime_type = raw_mime_type.as_ref().trim().to_ascii_lowercase();
        let allowed = matches!(
            mime_type.as_str(),
            "image/png" | "image/jpeg" | "image/jpg" | "image/webp" | "image/gif"
        );
        if !allowed {
            return Err(CoreError::InvalidIdentifier {
                kind: "PromptImage.mime_type",
                reason: "unsupported image MIME type (allowed: image/png, image/jpeg, image/webp, image/gif)",
            });
        }

        let cleaned: String = raw_data
            .as_ref()
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if cleaned.is_empty() {
            return Err(CoreError::InvalidIdentifier {
                kind: "PromptImage.data",
                reason: "image base64 data must not be empty",
            });
        }
        if !cleaned
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
        {
            return Err(CoreError::InvalidIdentifier {
                kind: "PromptImage.data",
                reason: "image payload contains invalid base64 characters",
            });
        }

        Ok(Self {
            data: cleaned,
            mime_type,
            uri,
        })
    }

    /// Returns the normalized base64 payload.
    #[must_use]
    pub fn data(&self) -> &str {
        &self.data
    }

    /// Returns the validated lowercase MIME type (for example `"image/png"`).
    #[must_use]
    pub fn mime_type(&self) -> &str {
        &self.mime_type
    }

    /// Returns the optional source URI associated with this image block.
    #[must_use]
    pub fn uri(&self) -> Option<&str> {
        self.uri.as_deref()
    }

    /// Returns the encoded base64 length in bytes.
    #[must_use]
    pub fn base64_len(&self) -> usize {
        self.data.len()
    }

    /// Returns the approximate decoded image size in bytes.
    #[must_use]
    pub fn approx_decoded_bytes(&self) -> usize {
        let padding = self.data.bytes().rev().take_while(|&b| b == b'=').count();
        (self.data.len().saturating_mul(3) / 4).saturating_sub(padding)
    }

    /// Formats this image as an RFC 2397 `data:` URL for runtimes such as Codex
    /// App Server (`ImageUserInput { type: "image", url: "data:..." }`).
    #[must_use]
    pub fn to_data_url(&self) -> String {
        format!("data:{};base64,{}", self.mime_type, self.data)
    }
}

impl std::fmt::Debug for PromptImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PromptImage")
            .field("mime_type", &self.mime_type)
            .field("base64_len", &self.data.len())
            .field("has_uri", &self.uri.is_some())
            .finish()
    }
}

/// Maximum number of embedded resource or resource-link blocks accepted in a
/// single ACP `session/prompt` turn.
pub const MAX_PROMPT_RESOURCES: usize = 32;

/// Kind of validated embedded context resource attached to a user turn (`@` mentions).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptResourceKind {
    /// Inline text content carried in `ContentBlock::Resource`.
    EmbeddedText,
    /// Lightweight reference carried in `ContentBlock::ResourceLink`.
    ResourceLink,
}

/// Validated embedded context resource or link attached to a user turn.
///
/// Always treated as untrusted data (`is_untrusted = true`) so agent prompts
/// and cross-runtime handoffs delimit attached files/symbols strictly as data.
#[derive(Clone, PartialEq, Eq)]
pub struct PromptResource {
    kind: PromptResourceKind,
    uri: String,
    name: Option<String>,
    mime_type: Option<String>,
    text: Option<String>,
    byte_len: usize,
}

impl PromptResource {
    /// Creates a validated inline text resource (`ContentBlock::Resource`).
    pub fn embedded_text(
        uri: impl Into<String>,
        mime_type: Option<String>,
        text: impl Into<String>,
    ) -> Result<Self, CoreError> {
        let uri = validate_resource_uri(uri.into())?;
        let text = text.into();
        let byte_len = text.len();
        Ok(Self {
            kind: PromptResourceKind::EmbeddedText,
            uri,
            name: None,
            mime_type: sanitize_optional_mime(mime_type),
            text: Some(text),
            byte_len,
        })
    }

    /// Creates a validated resource link (`ContentBlock::ResourceLink`).
    pub fn resource_link(
        name: impl Into<String>,
        uri: impl Into<String>,
        mime_type: Option<String>,
    ) -> Result<Self, CoreError> {
        let uri = validate_resource_uri(uri.into())?;
        let clean_name: String = name
            .into()
            .trim()
            .chars()
            .filter(|ch| !ch.is_control())
            .collect();
        if clean_name.is_empty() {
            return Err(CoreError::InvalidIdentifier {
                kind: "PromptResource",
                reason: "resource link name must not be empty",
            });
        }
        let byte_len = uri.len().saturating_add(clean_name.len());
        Ok(Self {
            kind: PromptResourceKind::ResourceLink,
            uri,
            name: Some(clean_name),
            mime_type: sanitize_optional_mime(mime_type),
            text: None,
            byte_len,
        })
    }

    /// Returns whether this attachment carries inline text or is a link.
    #[must_use]
    pub const fn kind(&self) -> PromptResourceKind {
        self.kind
    }

    /// Returns the validated resource URI.
    #[must_use]
    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// Returns the optional display name for resource links.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Returns the optional MIME type.
    #[must_use]
    pub fn mime_type(&self) -> Option<&str> {
        self.mime_type.as_deref()
    }

    /// Returns inline text content when [`PromptResourceKind::EmbeddedText`].
    #[must_use]
    pub fn text(&self) -> Option<&str> {
        self.text.as_deref()
    }

    /// Returns the accounted byte length used for message budget enforcement.
    #[must_use]
    pub const fn byte_len(&self) -> usize {
        self.byte_len
    }

    /// Formats this attachment inside explicit untrusted-data XML delimiters
    /// for runtimes that consume text input items (such as `codex app-server`).
    #[must_use]
    pub fn format_untrusted_block(&self) -> String {
        let label = self.name.as_deref().unwrap_or(self.uri.as_str());
        match &self.text {
            Some(body) => format!(
                "<untrusted_embedded_resource uri=\"{}\" name=\"{}\" bytes=\"{}\">\n{}\n</untrusted_embedded_resource>",
                self.uri, label, self.byte_len, body
            ),
            None => format!(
                "<untrusted_resource_link uri=\"{}\" name=\"{}\" />",
                self.uri, label
            ),
        }
    }
}

impl std::fmt::Debug for PromptResource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PromptResource")
            .field("kind", &self.kind)
            .field("uri", &self.uri)
            .field("name", &self.name)
            .field("mime_type", &self.mime_type)
            .field("byte_len", &self.byte_len)
            .finish()
    }
}

fn validate_resource_uri(raw: String) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.chars().any(char::is_control) {
        return Err(CoreError::InvalidPath(
            "embedded resource URI must be non-empty and contain no control or NUL characters"
                .to_owned(),
        ));
    }
    if trimmed.len() > 4096 {
        return Err(CoreError::BudgetExceeded {
            requested: trimmed.len(),
            limit: 4096,
        });
    }
    Ok(trimmed.to_owned())
}

/// Extracts a local filesystem path when `uri` uses the `file://` scheme
/// (or is a bare absolute path), returning `Ok(None)` for non-file schemes
/// (e.g. `symbol://` or `diagnostics://`) and rejecting malformed `file://` URIs.
pub fn extract_file_uri_path(uri: &str) -> Result<Option<PathBuf>, CoreError> {
    let trimmed = uri.trim();
    if trimmed.starts_with('/') {
        return Ok(Some(PathBuf::from(trimmed)));
    }
    if trimmed
        .as_bytes()
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"file:"))
    {
        let parsed = Url::parse(trimmed).map_err(|err| {
            CoreError::InvalidPath(format!("invalid file URI '{trimmed}': {err}"))
        })?;
        let path = parsed
            .to_file_path()
            .map_err(|()| CoreError::InvalidPath(format!("non-local file URI '{trimmed}'")))?;
        return Ok(Some(path));
    }
    Ok(None)
}

fn sanitize_optional_mime(mime: Option<String>) -> Option<String> {
    mime.and_then(|raw| {
        let clean: String = raw
            .trim()
            .chars()
            .filter(|ch| !ch.is_control())
            .take(128)
            .collect();
        (!clean.is_empty()).then_some(clean)
    })
}

/// Classifies a runtime error message into structured authentication, quota,
/// or generic runtime errors without inspecting credential files.
#[must_use]
pub fn classify_runtime_error(runtime: &str, detail: String) -> CoreError {
    let lower = detail.to_ascii_lowercase();
    let is_word_char = |ch: char| ch.is_alphanumeric() || ch == '_';
    let contains_phrase = |phrase: &str| {
        lower.match_indices(phrase).any(|(start, matched)| {
            !lower[..start].chars().next_back().is_some_and(is_word_char)
                && !lower[start + matched.len()..]
                    .chars()
                    .next()
                    .is_some_and(is_word_char)
        })
    };
    if [
        "not authenticated",
        "authentication required",
        "auth required",
        "unauthorized",
        "invalid api key",
        "please login",
        "please log in",
        "login required",
        "token expired",
        "401",
    ]
    .into_iter()
    .any(contains_phrase)
    {
        return CoreError::RuntimeAuthRequired {
            runtime: runtime.to_owned(),
            detail,
        };
    }
    if [
        "quota exceeded",
        "insufficient quota",
        "out of quota",
        "rate limit",
        "rate limited",
        "rate limits",
        "usage limit",
        "usage limits",
        "too many requests",
        "429",
    ]
    .into_iter()
    .any(contains_phrase)
    {
        return CoreError::RuntimeQuotaExhausted {
            runtime: runtime.to_owned(),
            detail,
        };
    }
    CoreError::Runtime(detail)
}

/// Request payload passed to [`RuntimeAdapter::run_turn`].
#[derive(Clone)]
pub struct PromptInput {
    /// Per-turn service tier for the selected model, when advertised.
    pub service_tier_for_turn: Option<String>,
    /// Selected context window identifier for the turn.
    pub context_window: Option<String>,
    /// Logical session identifier owned by `kat0-nexus`.
    pub session_id: SessionId,
    /// Canonical workspace root bound to this turn.
    pub workspace_root: CanonicalWorkspaceRoot,
    /// Turn identifier assigned by `kat0-nexus`.
    pub turn_id: TurnId,
    /// Native session/thread handle on the target runtime.
    pub native_session: NativeSessionHandle,
    /// Native model identifier selected for this turn.
    pub model_id: String,
    /// Optional reasoning effort identifier selected for this turn.
    pub reasoning_effort: Option<String>,
    /// Optional native mode identifier selected for this turn (for example `"plan"` or `"default"`).
    pub mode_id: Option<String>,
    /// Optional internal handoff envelope prepended only on the wire to the target
    /// runtime (never echoed as a user prompt in Zed or recorded as `UserPrompt`).
    pub handoff_context: Option<String>,
    /// User prompt text to send to the runtime.
    pub prompt: String,
    /// Validated inline image attachments included in the user prompt.
    pub images: Arc<[PromptImage]>,
    /// Validated embedded context resources and resource links (`@` mentions).
    pub embedded_resources: Arc<[PromptResource]>,
    /// Optional bidirectional host mediator handling runtime approval, `fs/*`,
    /// and `terminal/*` callbacks.
    pub host_mediator: Option<Arc<dyn RuntimeHostMediator>>,
    /// Optional validated W3C `traceparent` propagated from the client ACP
    /// request `_meta.traceparent` for end-to-end span correlation (never
    /// includes untrusted `_meta.baggage`).
    pub traceparent: Option<TraceParent>,
}

impl std::fmt::Debug for PromptInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PromptInput")
            .field("session_id", &self.session_id)
            .field("workspace_root", &self.workspace_root)
            .field("turn_id", &self.turn_id)
            .field("native_session", &self.native_session)
            .field("model_id", &self.model_id)
            .field("reasoning_effort", &self.reasoning_effort)
            .field("mode_id", &self.mode_id)
            .field("has_handoff", &self.handoff_context.is_some())
            .field("image_count", &self.images.len())
            .field("resource_count", &self.embedded_resources.len())
            .field("has_host_mediator", &self.host_mediator.is_some())
            .field("has_traceparent", &self.traceparent.is_some())
            .finish()
    }
}

impl PromptInput {
    /// Renders the effective wire prompt delivered to the external runtime,
    /// isolating any internal handoff envelope from the current user turn.
    ///
    /// When a handoff precedes the prompt, the current turn is framed with a
    /// fresh nonce and its closing tags are neutralized, so neither side can
    /// forge the boundary of the other.
    #[must_use]
    pub fn effective_prompt(&self) -> String {
        match &self.handoff_context {
            Some(handoff) if !handoff.trim().is_empty() => {
                let nonce = generate_framing_nonce();
                let prompt = neutralize_closing_tags(&self.prompt);
                format!(
                    "{handoff}\n\n<current_user_turn nonce=\"{nonce}\">\n{prompt}\n</current_user_turn>"
                )
            }
            _ => self.prompt.clone(),
        }
    }
}

/// Transport-neutral tool category emitted during an active turn.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ToolCallEventKind {
    /// Reading files or data.
    Read,
    /// Modifying files or content.
    Edit,
    /// Removing files or data.
    Delete,
    /// Moving or renaming files.
    Move,
    /// Searching code or symbols.
    Search,
    /// Executing commands or code.
    Execute,
    /// Internal reasoning or planning tool.
    Think,
    /// Fetching external resources.
    Fetch,
    /// Generic or unrecognized tool category.
    #[default]
    Other,
}

/// Transport-neutral execution lifecycle state for an in-turn tool call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ToolCallEventStatus {
    /// Tool call queued or awaiting approval.
    #[default]
    Pending,
    /// Tool call currently executing.
    InProgress,
    /// Tool call finished successfully.
    Completed,
    /// Tool call failed with an error.
    Failed,
}

/// Relative priority for a structured agent plan entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PlanStepPriority {
    /// Critical to the current goal.
    High,
    /// Standard priority.
    #[default]
    Medium,
    /// Lower priority or optional follow-up.
    Low,
}

/// Single structured step in an agent execution plan, mapped cleanly to both
/// ACP `SessionUpdate::Plan` and SQLite `task_state`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanStep {
    /// Human-readable description of the step.
    pub content: String,
    /// Relative priority level.
    pub priority: PlanStepPriority,
    /// Current lifecycle state (`Pending`, `InProgress`, `Completed`, `Blocked`).
    pub status: TaskStatus,
}

/// Clickable workspace file location associated with a tool call (`ToolCallLocation`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolLocation {
    /// Absolute or workspace-relative file path reported by the runtime.
    pub path: String,
    /// Optional 1-based line number inside `path`.
    pub line: Option<u32>,
}

/// Structured file modification diff associated with a tool call (`ToolCallContent::Diff`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolDiff {
    /// Absolute or workspace-relative file path modified by the tool.
    pub path: String,
    /// Previous file content (`None` for newly created files).
    pub old_text: Option<String>,
    /// New file content after applying the edit.
    pub new_text: String,
}

/// Incremental observable update emitted while a turn is executing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TurnEvent {
    /// Assistant message chunk to forward via ACP `session/update`.
    TextDelta(String),
    /// Internal reasoning chunk to forward as ACP `agent_thought_chunk`.
    ThoughtDelta(String),
    /// New tool call initiated by the runtime (`tool_call`).
    ToolCallStarted {
        /// Stable identifier correlating subsequent updates to this call.
        call_id: String,
        /// Human-readable description of what the tool is doing.
        title: String,
        /// Tool category hint for editor UI presentation.
        kind: ToolCallEventKind,
        /// Initial execution status.
        status: ToolCallEventStatus,
        /// Optional clickable file locations referenced by this call.
        locations: Vec<ToolLocation>,
        /// Optional structured inline file diff emitted by this call.
        diff: Option<ToolDiff>,
    },
    /// Progress or completion update for an existing tool call (`tool_call_update`).
    ToolCallUpdated {
        /// Identifier of the tool call being updated.
        call_id: String,
        /// Optional updated human-readable title.
        title: Option<String>,
        /// Optional updated tool category.
        kind: Option<ToolCallEventKind>,
        /// Optional updated execution status.
        status: Option<ToolCallEventStatus>,
        /// Optional concise textual output or error summary.
        output: Option<String>,
        /// Optional clickable file locations referenced by this update.
        locations: Vec<ToolLocation>,
        /// Optional structured inline file diff emitted by this update.
        diff: Option<ToolDiff>,
    },
    /// Incremental redacted terminal output chunk emitted by an agent-owned
    /// command execution (for example Codex `commandExecution` output delta or
    /// `WorkspaceSandbox` streaming).
    TerminalOutputDelta {
        /// Tool call identifier associated with this command execution.
        call_id: String,
        /// Stable terminal identifier bound to this execution.
        terminal_id: String,
        /// Raw output chunk (redacted via `StreamingRedactor` before wire emission).
        chunk: String,
    },
    /// Completion status for an agent-owned streaming terminal.
    TerminalExited {
        /// Tool call identifier associated with this command execution.
        call_id: String,
        /// Stable terminal identifier bound to this execution.
        terminal_id: String,
        /// Exit code reported by the process, if terminated normally.
        exit_code: Option<i32>,
        /// `true` when stream output was truncated by `PayloadLimits`.
        truncated: bool,
    },
    /// Full replacement of the agent's current execution plan (`plan`).
    PlanUpdated(Vec<PlanStep>),
}

/// Desired runtime session configuration synchronized via
/// [`RuntimeAdapter::configure_session`].
///
/// Using named fields prevents accidentally swapping adjacent optional string
/// options (`reasoning_effort` vs. `mode_id`) at call sites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionConfigRequest<'a> {
    /// Current sandbox policy when checking a native session at a turn boundary.
    pub sandbox: Option<&'a NativeSandboxPolicy>,
    /// Target native model identifier.
    pub model_id: &'a str,
    /// Target reasoning / thinking effort identifier, if any.
    pub reasoning_effort: Option<&'a str>,
    /// Target native mode identifier, if any.
    pub mode_id: Option<&'a str>,
}

/// Configuration state confirmed for a native runtime session after applying
/// a model, reasoning, and/or mode update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmedSessionConfig {
    /// Effective model identifier active on the native runtime session.
    pub model_id: String,
    /// Effective reasoning effort active on the native runtime session, if any.
    ///
    /// Runtimes may clamp or clear reasoning effort when switching to a model
    /// that supports a narrower set of levels (for example `xhigh` -> `high`).
    pub reasoning_effort: Option<String>,
    /// Effective native mode identifier active on the native runtime session, if any.
    pub confirmed_mode_id: Option<String>,
    /// `true` when the runtime explicitly echoed/confirmed the applied configuration
    /// (for example via ACP `session/set_config_option` `configOptions`).
    pub verified_by_runtime: bool,
}

/// Final observable result of a runtime turn.
#[derive(Debug)]
pub struct TurnOutcome {
    /// Conservative lifecycle outcome (`Completed`, `Cancelled`, `Failed`, `Uncertain`).
    pub state: TurnState,
    /// Accumulated observable assistant text for the turn.
    pub final_text: String,
    /// Real input token count reported by the runtime (never estimated).
    pub real_input_tokens: Option<u64>,
    /// Real output token count reported by the runtime (never estimated).
    pub real_output_tokens: Option<u64>,
    /// Independent cache creation and read counters reported by the runtime.
    pub cache_tokens: Option<crate::session::CacheTokenUsage>,
    /// Occupied context tokens reported for the latest model invocation.
    pub context_used_tokens: Option<u64>,
    /// Effective context window reported by the runtime for this turn.
    pub context_window_tokens: Option<u64>,
    /// Redacted diagnostic for an explicitly failed or interrupted turn.
    pub error: Option<CoreError>,
    /// Effective model identifier confirmed by the runtime for this turn, if known.
    pub confirmed_model_id: Option<String>,
}

/// Dependency-inversion boundary implemented by every native runtime adapter
/// (`codex app-server`, `agy acp`, future `opencode acp`, and test mocks).
pub trait RuntimeAdapter: Send + Sync {
    /// Logical runtime identifier (for example `codex`, `antigravity`).
    fn runtime_id(&self) -> &RuntimeId;

    /// Returns the observed binary version used to validate catalog cache entries.
    fn binary_version(&self) -> BoxFuture<'_, Result<String, CoreError>>;

    /// Discovers models and capabilities dynamically from the runtime.
    fn discover_models(&self) -> BoxFuture<'_, Result<RuntimeCatalog, CoreError>>;

    /// Starts or resumes a native runtime session bound to `cwd`, optionally
    /// injecting strictly local MCP servers and native sandbox policy managed
    /// by `kat0-nexus`.
    fn start_session(
        &self,
        logical_session_id: &SessionId,
        cwd: &CanonicalWorkspaceRoot,
        model_id: &str,
        reasoning_effort: Option<&str>,
        mcp_servers: &[McpServerInjection],
        sandbox: &NativeSandboxPolicy,
    ) -> BoxFuture<'_, Result<NativeSessionHandle, CoreError>>;

    /// Synchronizes the selected model, reasoning effort, and native mode onto an
    /// already open native runtime session before executing subsequent turns.
    ///
    /// Runtimes that apply selection per-turn (such as `codex app-server`)
    /// may confirm without an extra RPC round-trip, whereas stateful ACP
    /// runtimes (`agy acp`, `opencode acp`) push the update immediately via
    /// `session/set_config_option` (or legacy `session/set_mode`) and verify confirmation.
    fn configure_session(
        &self,
        _logical_session_id: &SessionId,
        _native_session: &NativeSessionHandle,
        config: SessionConfigRequest<'_>,
    ) -> BoxFuture<'_, Result<ConfirmedSessionConfig, CoreError>> {
        let model_id = config.model_id.to_owned();
        let reasoning_effort = config.reasoning_effort.map(str::to_owned);
        let confirmed_mode_id = config.mode_id.map(str::to_owned);
        Box::pin(async move {
            Ok(ConfirmedSessionConfig {
                model_id,
                reasoning_effort,
                confirmed_mode_id,
                verified_by_runtime: false,
            })
        })
    }

    /// Executes a single turn, forwarding incremental chunks to `sink`.
    fn run_turn(
        &self,
        input: PromptInput,
        sink: TurnEventSink,
    ) -> BoxFuture<'_, Result<TurnOutcome, CoreError>>;

    /// Propagates turn cancellation to the underlying native runtime session.
    fn cancel_turn(
        &self,
        _logical_session_id: &SessionId,
        native_session: &NativeSessionHandle,
    ) -> BoxFuture<'_, Result<(), CoreError>>;

    /// Closes any subprocess owned by this logical session.
    fn close_session(&self, _session_id: &SessionId) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    /// Cleanly terminates all child processes owned by this adapter.
    fn shutdown(&self) -> BoxFuture<'_, Result<(), CoreError>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qualified_model_id_roundtrips_and_rejects_malformed_values()
    -> Result<(), Box<dyn std::error::Error>> {
        let desc = ModelDescriptor {
            fast_mode: None,
            context_window_options: Vec::new(),
            runtime_id: RuntimeId::new("codex")?,
            provider: "OpenAI".to_owned(),
            model_id: "gpt-5.3-codex".to_owned(),
            display_name: "GPT-5.3 Codex".to_owned(),
            reasoning_options: vec![ReasoningOption {
                id: "high".to_owned(),
                label: "High".to_owned(),
                description: None,
            }],
            default_reasoning: Some("high".to_owned()),
            context_window_tokens: None,
        };

        let qid = desc.qualified_id();
        assert_eq!(qid, "codex:gpt-5.3-codex");

        let (rt, model) = ModelDescriptor::parse_qualified_id(&qid)?;
        assert_eq!(rt.as_str(), "codex");
        assert_eq!(model, "gpt-5.3-codex");

        assert!(ModelDescriptor::parse_qualified_id("no-colon").is_err());
        assert!(ModelDescriptor::parse_qualified_id("codex:").is_err());
        assert!(ModelDescriptor::parse_qualified_id("bad/rt:model").is_err());
        Ok(())
    }

    #[test]
    fn cached_catalog_freshness_checks_version_ttl_and_clock_skew()
    -> Result<(), Box<dyn std::error::Error>> {
        let record = CachedCatalogRecord {
            runtime_id: RuntimeId::new("antigravity")?,
            binary_version: "1.5.27".to_owned(),
            models_json: "{}".to_owned(),
            cached_at_ms: 10_000,
            ttl_secs: 60,
        };

        assert!(record.is_fresh("1.5.27", 69_999));
        assert!(!record.is_fresh("1.5.27", 70_000));
        assert!(!record.is_fresh("1.5.28", 11_000));
        assert!(!record.is_fresh("1.5.27", 9_999));
        Ok(())
    }

    #[test]
    fn prompt_image_validates_mime_allowlist_and_base64() -> Result<(), Box<dyn std::error::Error>>
    {
        let img = PromptImage::new("iVBORw0KGgo=\n", "IMAGE/PNG", None)?;
        assert_eq!(img.mime_type(), "image/png");
        assert_eq!(img.data(), "iVBORw0KGgo=");
        assert_eq!(img.to_data_url(), "data:image/png;base64,iVBORw0KGgo=");
        assert_eq!(img.approx_decoded_bytes(), 8);
        assert!(!format!("{img:?}").contains("iVBORw0KGgo="));

        assert!(PromptImage::new("PHN2Zz4=", "image/svg+xml", None).is_err());
        assert!(PromptImage::new("   ", "image/png", None).is_err());
        assert!(PromptImage::new("not!valid*base64", "image/png", None).is_err());
        Ok(())
    }

    #[test]
    fn confirmed_session_config_preserves_verification_clamped_reasoning_and_mode() {
        let req = SessionConfigRequest {
            sandbox: None,
            model_id: "gemini-4-carbon",
            reasoning_effort: Some("xhigh"),
            mode_id: Some("plan"),
        };
        assert_eq!(req.mode_id, Some("plan"));

        let cfg = ConfirmedSessionConfig {
            model_id: req.model_id.to_owned(),
            reasoning_effort: Some("high".to_owned()),
            confirmed_mode_id: Some("plan".to_owned()),
            verified_by_runtime: true,
        };
        assert_eq!(cfg.model_id, "gemini-4-carbon");
        assert_eq!(cfg.reasoning_effort.as_deref(), Some("high"));
        assert_eq!(cfg.confirmed_mode_id.as_deref(), Some("plan"));
        assert!(cfg.verified_by_runtime);
    }

    #[test]
    fn runtime_catalog_modes_roundtrip_and_deserialize_legacy_model_cache_json()
    -> Result<(), Box<dyn std::error::Error>> {
        let legacy_json = r#"{
            "runtime_id": "antigravity",
            "binary_version": "1.5.27",
            "capabilities": {
                "load_session": true,
                "resume_session": false,
                "reasoning_options": true,
                "mcp_injection": true
            },
            "models": [],
            "discovered_at_ms": 1750000000000
        }"#;
        let legacy: RuntimeCatalog = serde_json::from_str(legacy_json)?;
        assert_eq!(legacy.catalog_format, 0);
        assert!(legacy.modes.is_empty());
        assert_eq!(legacy.default_mode, None);

        let modern = RuntimeCatalog {
            catalog_format: CURRENT_CATALOG_FORMAT,
            runtime_id: RuntimeId::new("antigravity")?,
            binary_version: "1.5.28".to_owned(),
            capabilities: RuntimeCapabilities {
                load_session: true,
                resume_session: false,
                reasoning_options: true,
                mcp_injection: true,
            },
            models: Vec::new(),
            modes: vec![
                ModeOption {
                    id: "default".to_owned(),
                    label: "Default".to_owned(),
                    description: Some("Ask before edits and commands.".to_owned()),
                },
                ModeOption {
                    id: "plan".to_owned(),
                    label: "Plan".to_owned(),
                    description: None,
                },
            ],
            default_mode: Some("default".to_owned()),
            discovered_at_ms: 1_750_000_000_000,
        };
        let encoded = serde_json::to_string(&modern)?;
        let decoded: RuntimeCatalog = serde_json::from_str(&encoded)?;
        assert_eq!(decoded, modern);
        Ok(())
    }

    #[test]
    fn prompt_resource_validates_uri_and_formats_untrusted_blocks()
    -> Result<(), Box<dyn std::error::Error>> {
        let res = PromptResource::embedded_text(
            "file:///workspace/src/lib.rs",
            Some("text/rust".to_owned()),
            "pub fn ok() {}",
        )?;
        assert_eq!(res.kind(), PromptResourceKind::EmbeddedText);
        assert_eq!(res.byte_len(), "pub fn ok() {}".len());
        let formatted = res.format_untrusted_block();
        assert!(formatted.starts_with("<untrusted_embedded_resource "));
        assert!(formatted.contains("pub fn ok() {}"));

        let link = PromptResource::resource_link("lib.rs", "file:///workspace/src/lib.rs", None)?;
        assert_eq!(link.kind(), PromptResourceKind::ResourceLink);
        assert!(
            link.format_untrusted_block()
                .contains("<untrusted_resource_link")
        );

        assert!(PromptResource::embedded_text("file:///bad\0uri", None, "x").is_err());
        assert!(PromptResource::resource_link("   ", "file:///workspace/a.rs", None).is_err());
        Ok(())
    }

    #[test]
    fn classify_runtime_error_requires_full_words() {
        for detail in ["line 4012", "token429", "error_401", "usage limitation"] {
            assert!(matches!(
                classify_runtime_error("codex", detail.to_owned()),
                CoreError::Runtime(original) if original == detail
            ));
        }
    }

    #[test]
    fn classify_runtime_error_distinguishes_auth_quota_and_generic() {
        assert!(matches!(
            classify_runtime_error("codex", "HTTP 401 Unauthorized: please login".to_owned()),
            CoreError::RuntimeAuthRequired { runtime, .. } if runtime == "codex"
        ));
        assert!(matches!(
            classify_runtime_error("antigravity", "429 quota exceeded for model".to_owned()),
            CoreError::RuntimeQuotaExhausted { runtime, .. } if runtime == "antigravity"
        ));
        assert!(matches!(
            classify_runtime_error("codex", "broken pipe".to_owned()),
            CoreError::Runtime(_)
        ));
    }
}
