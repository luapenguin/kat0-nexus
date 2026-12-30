// SPDX-License-Identifier: AGPL-3.0-only

//! Dependency-inversion traits separating pure domain logic from I/O backends.

use secrecy::SecretString;

use crate::error::CoreError;
use crate::mcp::McpToolGrant;
use crate::permissions::{
    CanonicalWorkspaceRoot, PermissionAuditRecord, TrustScope, WorkspaceTrustRecord,
};
use crate::runtime::{BoxFuture, CachedCatalogRecord, NativeSessionHandle, PlanStep};
use crate::session::files::SessionFileTouch;
use crate::session::{
    Checkpoint, ContentHash, EventId, OpaqueListCursor, PayloadBlob, RuntimeId,
    RuntimeSessionStatus, SessionEvent, SessionId, SessionListPage, SessionSummary, SessionTitle,
    TaskItem, TokenBudget, TokenMetricRecord, WorkspaceSnapshot,
};

/// Session identity verified by the MCP transport before dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpSessionIdentity {
    /// Owning logical session.
    pub session_id: SessionId,
    /// Authorized primary workspace.
    pub workspace_root: CanonicalWorkspaceRoot,
}

/// Immutable attribution captured before mediating a tool invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpTurnContext {
    /// Whether the authenticated workspace was trusted when resolving this turn.
    pub workspace_trusted: bool,
    /// Session and workspace authenticated by the broker.
    pub session: McpSessionIdentity,
    /// Turn active at dispatch time.
    pub turn_id: crate::session::TurnId,
    /// Runtime executing this turn.
    pub runtime_id: RuntimeId,
    /// Selected model at dispatch time.
    pub model_id: String,
}

/// Input payload used to append a new event into a logical session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSessionEvent {
    /// Logical session identifier.
    pub session_id: SessionId,
    /// Turn identifier.
    pub turn_id: crate::session::TurnId,
    /// Runtime that produced or observed the event.
    pub runtime_id: RuntimeId,
    /// Effective model identifier active for this event, when known.
    pub model_id: Option<String>,
    /// Structural event kind.
    pub kind: crate::session::EventKind,
    /// Protection level against lossy compression.
    pub criticality: crate::session::Criticality,
    /// Redacted textual content.
    pub content: String,
    /// Event timestamp in Unix epoch milliseconds.
    pub created_at_ms: i64,
}

/// Persistence boundary for logical sessions, checkpoints, and workspace trust.
pub trait SessionStore {
    /// Atomically appends one session's batch. Reject oversized batches, mixed
    /// sessions and foreign events. An empty batch always succeeds.
    fn append_file_activity(
        &self,
        batch: &[SessionFileTouch],
        limit: usize,
    ) -> Result<(), CoreError>;

    /// Returns at most `limit` touches ordered by descending event and activity ID.
    /// A zero limit returns an empty list.
    fn recent_file_activity(
        &self,
        session_id: &SessionId,
        limit: usize,
    ) -> Result<Vec<SessionFileTouch>, CoreError>;

    /// Ensures a logical session exists in storage.
    fn ensure_session(
        &self,
        session_id: &SessionId,
        workspace_root: Option<&CanonicalWorkspaceRoot>,
        created_at_ms: i64,
    ) -> Result<(), CoreError>;

    /// Lists all logical session identifiers stored locally.
    fn list_sessions(&self) -> Result<Vec<SessionId>, CoreError>;

    /// Lists paginated logical session summaries ordered by
    /// `(updated_at_ms DESC, session_id DESC)`. Includes sessions without a
    /// workspace when no workspace filter is provided.
    fn list_session_summaries(
        &self,
        workspace_filter: Option<&CanonicalWorkspaceRoot>,
        cursor: Option<&OpaqueListCursor>,
        limit: usize,
    ) -> Result<SessionListPage, CoreError>;

    /// Fetches summary metadata (`workspace_root`, `title`, timestamps) for a
    /// single logical session, if present.
    fn get_session_summary(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<SessionSummary>, CoreError>;

    /// Updates the validated title and `updated_at_ms` of an existing logical
    /// session, returning `true` if a row was updated.
    fn update_session_title(
        &self,
        session_id: &SessionId,
        title: &SessionTitle,
        updated_at_ms: i64,
    ) -> Result<bool, CoreError>;

    /// Monotonically advances `sessions.updated_at_ms` to at least `updated_at_ms`.
    fn touch_session_updated_at(
        &self,
        session_id: &SessionId,
        updated_at_ms: i64,
    ) -> Result<(), CoreError>;

    /// Atomically forks `source_session_id` into `new_session_id`, copying
    /// `session_events` (up to `up_to_event_id` inclusive when provided), the plan
    /// and blocked tasks in force at that point, and the payload ownership links of
    /// the copied events. Immutable `payload_blobs` are reused, while
    /// `runtime_sessions` and `checkpoints` are intentionally omitted.
    fn fork_session(
        &self,
        source_session_id: &SessionId,
        new_session_id: &SessionId,
        up_to_event_id: Option<EventId>,
        new_workspace_root: Option<&CanonicalWorkspaceRoot>,
        created_at_ms: i64,
    ) -> Result<usize, CoreError>;

    /// Appends an event and returns the persisted event with its monotonic `EventId`.
    fn append_event(&self, event: &NewSessionEvent) -> Result<SessionEvent, CoreError>;

    /// Appends an event together with the payload blobs spilled from its content.
    ///
    /// The blobs, the event, and the links granting `event.session_id` access to
    /// each blob are persisted in a single transaction. These links are the only
    /// proof of ownership: citing a hash in the event text grants nothing.
    fn append_event_with_blobs(
        &self,
        event: &NewSessionEvent,
        blobs: &[PayloadBlob],
    ) -> Result<SessionEvent, CoreError>;

    /// Returns up to `limit` events (capped at
    /// [`MAX_EVENT_PAGE_SIZE`](crate::session::MAX_EVENT_PAGE_SIZE)) in ascending
    /// order, strictly after `after_event_id` and up to `max_event_id` inclusive.
    ///
    /// Keeping `max_event_id` fixed while advancing `after_event_id` iterates over a
    /// stable snapshot of the session even while new events are appended.
    fn list_events_page(
        &self,
        session_id: &SessionId,
        after_event_id: Option<EventId>,
        max_event_id: EventId,
        limit: usize,
    ) -> Result<Vec<SessionEvent>, CoreError>;

    /// Counts all events persisted in `session_id`.
    fn count_events(&self, session_id: &SessionId) -> Result<u64, CoreError>;

    /// Returns the identifier of the newest event in `session_id`, if any.
    fn latest_event_id(&self, session_id: &SessionId) -> Result<Option<EventId>, CoreError>;

    /// Returns the content size in bytes of the conversation events up to
    /// `max_event_id` inclusive, excluding handoffs and permission decisions.
    fn history_bytes_up_to(
        &self,
        session_id: &SessionId,
        max_event_id: EventId,
    ) -> Result<u64, CoreError>;

    /// Searches events within `session_id` using full-text matching.
    ///
    /// When `max_event_id` is `Some(max_id)`, only events with `event_id <= max_id`
    /// are considered (used to retrieve pre-checkpoint history without wasting top-K
    /// slots on delta events already being replayed).
    fn search_events(
        &self,
        session_id: &SessionId,
        query: &str,
        limit: usize,
        max_event_id: Option<EventId>,
    ) -> Result<Vec<SessionEvent>, CoreError>;

    /// Fetches the last confirmed checkpoint for `(session_id, runtime_id)`.
    fn get_checkpoint(
        &self,
        session_id: &SessionId,
        runtime_id: &RuntimeId,
    ) -> Result<Option<Checkpoint>, CoreError>;

    /// Advances the confirmed checkpoint for `(session_id, runtime_id)`.
    ///
    /// Checkpoints are monotonic: an older `last_confirmed_event_id` is ignored.
    /// Use [`SessionStore::reset_checkpoint`] to discard confirmed progress.
    fn set_checkpoint(&self, checkpoint: &Checkpoint) -> Result<(), CoreError>;

    /// Discards the checkpoint for `(session_id, runtime_id)`, returning `true` if
    /// one existed. Required when the native session that confirmed it is replaced.
    fn reset_checkpoint(
        &self,
        session_id: &SessionId,
        runtime_id: &RuntimeId,
    ) -> Result<bool, CoreError>;

    /// Persists or updates workspace trust (stored separately from LLM context).
    fn set_workspace_trust(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        scope: TrustScope,
        updated_at_ms: i64,
    ) -> Result<(), CoreError>;

    /// Returns the trust record for `workspace_root`, if present.
    fn get_workspace_trust(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
    ) -> Result<Option<WorkspaceTrustRecord>, CoreError>;

    /// Lists all persisted workspace trust records.
    fn list_workspace_trusts(&self) -> Result<Vec<WorkspaceTrustRecord>, CoreError>;

    /// Revokes persisted trust for `workspace_root`, returning `true` if a record existed.
    fn revoke_workspace_trust(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        revoked_at_ms: i64,
    ) -> Result<bool, CoreError>;

    /// Fetches a cached model catalog entry for `runtime_id`, if present.
    fn get_cached_catalog(
        &self,
        runtime_id: &RuntimeId,
    ) -> Result<Option<CachedCatalogRecord>, CoreError>;

    /// Upserts a cached model catalog entry for a runtime.
    fn put_cached_catalog(&self, record: &CachedCatalogRecord) -> Result<(), CoreError>;

    /// Persists or updates the mapping from a logical session to a native runtime session.
    fn upsert_runtime_session(
        &self,
        session_id: &SessionId,
        handle: &NativeSessionHandle,
        status: RuntimeSessionStatus,
        updated_at_ms: i64,
    ) -> Result<(), CoreError>;

    /// Fetches the mapped native session handle for `(session_id, runtime_id)`.
    fn get_runtime_session(
        &self,
        session_id: &SessionId,
        runtime_id: &RuntimeId,
    ) -> Result<Option<NativeSessionHandle>, CoreError>;

    /// Lists all native runtime session mappings and their status for `session_id`.
    fn list_runtime_sessions(
        &self,
        session_id: &SessionId,
    ) -> Result<Vec<(NativeSessionHandle, RuntimeSessionStatus)>, CoreError>;

    /// Lists all confirmed checkpoints for `session_id`.
    fn list_checkpoints(&self, session_id: &SessionId) -> Result<Vec<Checkpoint>, CoreError>;

    /// Returns the canonical workspace root associated with `session_id`, if any.
    fn get_session_workspace(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<CanonicalWorkspaceRoot>, CoreError>;

    /// Atomically replaces the plan of `session_id` with `steps`, recording it as
    /// the plan in force since `source_event_id`. An empty slice clears the plan.
    /// Blocked tasks are unaffected.
    fn replace_plan(
        &self,
        session_id: &SessionId,
        source_event_id: EventId,
        steps: &[PlanStep],
        updated_at_ms: i64,
    ) -> Result<(), CoreError>;

    /// Inserts or updates a blocked task, tracked independently from the plan.
    fn record_blocked_task(
        &self,
        task: &TaskItem,
        source_event_id: EventId,
    ) -> Result<(), CoreError>;

    /// Lists the plan of `session_id` in step order, followed by its blocked tasks.
    fn list_tasks(&self, session_id: &SessionId) -> Result<Vec<TaskItem>, CoreError>;

    /// Appends a workspace drift snapshot into `workspace_snapshots`.
    fn record_workspace_snapshot(
        &self,
        snapshot: &WorkspaceSnapshot,
    ) -> Result<WorkspaceSnapshot, CoreError>;

    /// Fetches the most recent workspace snapshot for `session_id`, if any.
    fn latest_workspace_snapshot(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<WorkspaceSnapshot>, CoreError>;

    /// Retrieves a previously stored payload blob by its BLAKE3 hash.
    fn get_payload_blob(&self, blob_hash: &ContentHash) -> Result<Option<PayloadBlob>, CoreError>;

    /// Returns `true` if `blob_hash` was spilled from an event owned by `session_id`.
    ///
    /// Used to enforce strict per-session isolation when resolving `payload_ref:<hash>`
    /// handles so one session cannot inspect spilled outputs from another session.
    fn session_references_blob(
        &self,
        session_id: &SessionId,
        blob_hash: &ContentHash,
    ) -> Result<bool, CoreError>;

    /// Persists or updates a workspace-scoped MCP tool authorization grant.
    fn set_mcp_tool_grant(&self, grant: &McpToolGrant) -> Result<(), CoreError>;

    /// Fetches a persisted MCP tool grant for `(workspace_root, tool_name)`, if any.
    fn get_mcp_tool_grant(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        tool_name: &str,
    ) -> Result<Option<McpToolGrant>, CoreError>;

    /// Lists all persisted MCP tool grants for `workspace_root`.
    fn list_mcp_tool_grants(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
    ) -> Result<Vec<McpToolGrant>, CoreError>;

    /// Revokes a single persisted MCP tool grant, returning `true` if a row existed.
    fn revoke_mcp_tool_grant(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        tool_name: &str,
        revoked_at_ms: i64,
    ) -> Result<bool, CoreError>;

    /// Revokes every persisted MCP tool grant for `workspace_root`, returning the count removed.
    fn revoke_all_mcp_tool_grants(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        revoked_at_ms: i64,
    ) -> Result<usize, CoreError>;

    /// Appends an immutable entry into `permission_audit` (isolated from LLM context).
    fn record_permission_audit(&self, record: &PermissionAuditRecord) -> Result<(), CoreError>;

    /// Lists recent entries from `permission_audit`, optionally filtered by `workspace_root`.
    fn list_permission_audit(
        &self,
        workspace_root: Option<&CanonicalWorkspaceRoot>,
        limit: usize,
    ) -> Result<Vec<PermissionAuditRecord>, CoreError>;

    /// Persists a disaggregated token telemetry record into `token_metrics`.
    fn record_token_metric(&self, metric: &TokenMetricRecord) -> Result<(), CoreError>;

    /// Lists recorded token metrics for `session_id` in chronological order.
    fn list_token_metrics(
        &self,
        session_id: &SessionId,
    ) -> Result<Vec<TokenMetricRecord>, CoreError>;

    /// Associates a child subagent session with its parent session in `sessions.parent_session_id`.
    fn set_session_parent(
        &self,
        child_session_id: &SessionId,
        parent_session_id: &SessionId,
    ) -> Result<(), CoreError>;

    /// Lists all child subagent sessions registered under `parent_session_id`.
    fn list_child_sessions(
        &self,
        parent_session_id: &SessionId,
    ) -> Result<Vec<SessionId>, CoreError>;
}

/// Local prompt compression boundary (lexical classifier or baseline no-op).
pub trait PromptCompressor: Send + Sync {
    /// Compresses non-critical narrative `text` toward `budget`.
    fn compress(&self, text: &str, budget: TokenBudget) -> Result<String, CoreError>;
}

/// Narrow asynchronous cache role trait consumed by `kat0-nexus-runtimes`
/// without depending on concrete storage implementations.
pub trait CatalogCache: Send + Sync {
    /// Fetches a cached model catalog entry for `runtime_id`, if present.
    fn get_cached_catalog(
        &self,
        runtime_id: RuntimeId,
    ) -> BoxFuture<'_, Result<Option<CachedCatalogRecord>, CoreError>>;

    /// Upserts a cached model catalog entry for a runtime.
    fn put_cached_catalog(
        &self,
        record: CachedCatalogRecord,
    ) -> BoxFuture<'_, Result<(), CoreError>>;
}

/// Narrow asynchronous grant persistence role trait consumed by `kat0-nexus-mcp`
/// without depending on concrete storage implementations.
pub trait McpGrantStore: Send + Sync {
    /// Reads the revocation sequence before evaluating or prompting for a tool.
    fn revocation_sequence(&self) -> BoxFuture<'_, Result<u64, CoreError>> {
        Box::pin(async {
            Err(CoreError::PermissionDenied(
                "conditional MCP admission unavailable".into(),
            ))
        })
    }

    /// Revalidates a tool approval and commits its audit and optional grant.
    /// If the transaction commits and the probe observes cancellation, the store
    /// retains the durable grant and records the cancellation separately.
    fn admit_mcp_permission(
        &self,
        _request: crate::permissions::AdmissionRequest,
        _cancelled: crate::permissions::AdmissionCancellation,
    ) -> BoxFuture<'_, Result<crate::permissions::AdmissionResult, CoreError>> {
        Box::pin(async {
            Err(CoreError::PermissionDenied(
                "conditional MCP admission unavailable".into(),
            ))
        })
    }

    /// Fetches a persisted MCP tool grant for `(workspace_root, tool_name)`, if any.
    fn get_mcp_tool_grant(
        &self,
        workspace_root: CanonicalWorkspaceRoot,
        tool_name: String,
    ) -> BoxFuture<'_, Result<Option<McpToolGrant>, CoreError>>;

    /// Revokes every persisted MCP tool grant for `workspace_root`, returning the count removed.
    fn revoke_all_mcp_tool_grants(
        &self,
        workspace_root: CanonicalWorkspaceRoot,
        revoked_at_ms: i64,
    ) -> BoxFuture<'_, Result<usize, CoreError>>;
}

/// Narrow asynchronous session-recall role trait consumed by `kat0-nexus-mcp`
/// for built-in read-only `session_recall` and `resolve_payload_ref` tools.
pub trait SessionRecallStore: Send + Sync {
    /// Searches events within `session_id` using full-text matching.
    fn search_events(
        &self,
        session_id: SessionId,
        query: String,
        limit: usize,
        max_event_id: Option<EventId>,
    ) -> BoxFuture<'_, Result<Vec<SessionEvent>, CoreError>>;

    /// Retrieves a previously stored payload blob by its BLAKE3 hash.
    fn get_payload_blob(
        &self,
        blob_hash: ContentHash,
    ) -> BoxFuture<'_, Result<Option<PayloadBlob>, CoreError>>;

    /// Returns `true` if `blob_hash` was spilled from an event owned by `session_id`.
    fn session_references_blob(
        &self,
        session_id: SessionId,
        blob_hash: ContentHash,
    ) -> BoxFuture<'_, Result<bool, CoreError>>;
}

/// Combined role trait for stores providing both MCP grant persistence and
/// session-scoped recall to the local MCP manager/broker.
pub trait McpBrokerStore: McpGrantStore + SessionRecallStore {}

impl<T> McpBrokerStore for T where T: McpGrantStore + SessionRecallStore + ?Sized {}

/// Credential resolution boundary for MCPHub tokens.
pub trait CredentialProvider {
    /// Resolves a secret token by logical key without exposing it in logs.
    fn resolve(&self, key: &str) -> Result<SecretString, CoreError>;

    /// Returns `true` if the credential is currently available without exposing its value.
    fn is_available(&self, key: &str) -> bool;
}

/// Optional opt-in client filesystem delegation boundary (`fs/read_text_file`
/// and `fs/write_text_file`).
///
/// Implementations are invoked strictly *after* workspace policy authorization
/// and `.git` metadata blocking. Returning `Ok(None)` signals that client
/// delegation is unavailable (for example, the client did not advertise `fs.*`)
/// so the caller may safely fall back to the local `cap-std` sandbox; returning
/// `Err(_)` indicates an explicit client rejection or containment error and
/// MUST NOT fall back silently.
pub trait ClientFsDelegate: Send + Sync {
    /// Attempts to read an authorized canonical workspace file from the
    /// connected ACP editor client's live buffer state.
    fn try_read_text_file(
        &self,
        session_id: SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        path: String,
    ) -> BoxFuture<'_, Result<Option<String>, CoreError>>;

    /// Attempts to write an authorized canonical workspace file through the
    /// connected ACP editor client so the change appears in the editor's live
    /// buffers and Action Log.
    fn try_write_text_file(
        &self,
        session_id: SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        path: String,
        content: String,
    ) -> BoxFuture<'_, Result<Option<()>, CoreError>>;
}
