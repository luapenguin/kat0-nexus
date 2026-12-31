// SPDX-License-Identifier: AGPL-3.0-only

//! Non-blocking async facade over [`SqliteStore`]. One writer thread serializes
//! writes and policy reads; file-backed WAL stores add up to four read-only
//! threads for FTS5 searches. Every worker has a bounded `tokio::sync::mpsc`
//! queue for backpressure.

use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use self::worker::{Source, SqliteWorker};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::mcp::McpToolGrant;
use kat0_nexus_core::permissions::{
    AdmissionCancellation, AdmissionRequest, AdmissionResult, CanonicalWorkspaceRoot,
    PermissionAuditRecord, TrustScope, WorkspaceTrustRecord,
};
use kat0_nexus_core::runtime::{BoxFuture, CachedCatalogRecord, NativeSessionHandle, PlanStep};
use kat0_nexus_core::session::files::SessionFileTouch;
use kat0_nexus_core::session::{
    Checkpoint, ContentHash, EventId, MAX_EVENT_PAGE_SIZE, OpaqueListCursor, PayloadBlob,
    RuntimeId, RuntimeSessionStatus, SessionEvent, SessionId, SessionListPage, SessionSummary,
    SessionTitle, TaskItem, TokenMetricRecord, WorkspaceSnapshot,
};
use kat0_nexus_core::traits::{
    CatalogCache, McpGrantStore, NewSessionEvent, SessionRecallStore, SessionStore,
};

use crate::sqlite::{SqliteStore, StoreHealth, WorkspaceScope};

mod worker;

/// Upper bound on queued SQLite writes and queries sharing the writer.
const WORKER_QUEUE_CAPACITY: usize = 256;
const FTS_READER_LIMIT: usize = 4;
const FTS_READER_QUEUE_CAPACITY: usize = 32;

struct FtsReader {
    worker: SqliteWorker,
    // Searches admitted to this reader and not yet finished or dropped.
    in_flight: Arc<AtomicUsize>,
}

struct FtsReadPool {
    readers: Vec<FtsReader>,
    next: AtomicUsize,
}

impl FtsReadPool {
    /// Picks the reader with the fewest searches in flight. The rotating start
    /// spreads ties, and `min_by_key` keeps the first minimum it sees.
    fn least_loaded(&self) -> Option<&FtsReader> {
        let len = self.readers.len();
        let start = self.next.fetch_add(1, Ordering::Relaxed) % len.max(1);
        self.readers
            .iter()
            .cycle()
            .skip(start)
            .take(len)
            .min_by_key(|reader| reader.in_flight.load(Ordering::Relaxed))
    }
}

/// Counts one search until its job finishes on the reader or is dropped.
struct InFlight(Arc<AtomicUsize>);

impl InFlight {
    fn new(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(counter))
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Cloneable async handle to SQLite workers with bounded request queues.
///
/// One worker serializes writes and policy reads. File-backed WAL stores can
/// serve FTS5 searches on separate read-only workers.
#[derive(Clone)]
pub struct AsyncSqliteStore {
    writer: SqliteWorker,
    fts_readers: Option<Arc<FtsReadPool>>,
}

impl fmt::Debug for AsyncSqliteStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncSqliteStore")
            .field("queue_capacity", &WORKER_QUEUE_CAPACITY)
            .finish()
    }
}

impl AsyncSqliteStore {
    /// Record a trusted completed turn in the optional workspace index.
    pub async fn remember_workspace(
        &self,
        root: CanonicalWorkspaceRoot,
        head: Option<String>,
        batch: Vec<SessionFileTouch>,
        redactor: Arc<kat0_nexus_core::redaction::SecretRedactor>,
        limit: usize,
    ) -> Result<(), CoreError> {
        self.run(move |s| s.remember(root.as_str(), head.as_deref(), &batch, &redactor, limit))
            .await
    }
    /// Read recent signals for one canonical workspace.
    pub async fn workspace_signals(
        &self,
        root: CanonicalWorkspaceRoot,
        limit: usize,
    ) -> Result<Vec<kat0_nexus_core::session::files::WorkspaceSignal>, CoreError> {
        self.run(move |s| s.signals(root.as_str(), limit)).await
    }

    /// Persists a bounded activity batch on the SQLite worker.
    pub async fn append_file_activity(
        &self,
        batch: Vec<SessionFileTouch>,
        limit: usize,
    ) -> Result<(), CoreError> {
        if batch.is_empty() {
            return Ok(());
        }
        if batch.len() > limit.min(MAX_EVENT_PAGE_SIZE) {
            return Err(CoreError::Storage(
                "file activity batch exceeds limit".into(),
            ));
        }
        self.run(move |s| s.append_file_activity(&batch, limit))
            .await
    }

    /// Reads a bounded page of the most recent file touches.
    pub async fn recent_file_activity(
        &self,
        session_id: SessionId,
        limit: usize,
    ) -> Result<Vec<SessionFileTouch>, CoreError> {
        self.run(move |s| s.recent_file_activity(&session_id, limit))
            .await
    }

    /// Opens a file-backed SQLite store on a dedicated writer thread.
    ///
    /// It also tries to open up to four read-only WAL connections for FTS5
    /// searches, limited by the available parallelism. Opening a reader can
    /// fail, for example when the path goes through a symlink, which
    /// `SQLITE_OPEN_NOFOLLOW` rejects. The store then keeps the readers that
    /// did open, and with none it runs searches on the writer.
    /// [`StoreHealth::fts_readers`] reports how many readers are active.
    pub async fn open(path: &Path) -> Result<Self, CoreError> {
        let writer =
            SqliteWorker::open(Source::Writer(path.to_path_buf()), WORKER_QUEUE_CAPACITY).await?;
        let limit = std::thread::available_parallelism()
            .map_or(1, |count| count.get())
            .min(FTS_READER_LIMIT);
        let mut readers = Vec::with_capacity(limit);
        for _ in 0..limit {
            // Readers are optional; `StoreHealth::fts_readers` exposes the count.
            let Ok(worker) = SqliteWorker::open(
                Source::Reader(path.to_path_buf()),
                FTS_READER_QUEUE_CAPACITY,
            )
            .await
            else {
                break;
            };
            readers.push(FtsReader {
                worker,
                in_flight: Arc::new(AtomicUsize::new(0)),
            });
        }
        let fts_readers = (!readers.is_empty()).then(|| {
            Arc::new(FtsReadPool {
                readers,
                next: AtomicUsize::new(0),
            })
        });
        Ok(Self {
            writer,
            fts_readers,
        })
    }

    /// Opens an in-memory SQLite store on a dedicated worker thread for tests.
    pub async fn open_in_memory() -> Result<Self, CoreError> {
        Ok(Self {
            writer: SqliteWorker::open(Source::Memory, WORKER_QUEUE_CAPACITY).await?,
            fts_readers: None,
        })
    }

    /// Drains accepted operations and waits up to `timeout` for SQLite to close.
    ///
    /// The first call rejects new work on all clones. If the deadline expires,
    /// draining continues on the workers and a later call can await the same
    /// outcome. A maintenance error is reported after closing the connections.
    pub async fn shutdown(&self, timeout: Duration) -> Result<(), CoreError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut result = self.writer.start_shutdown();
        if let Some(pool) = &self.fts_readers {
            for reader in &pool.readers {
                result = result.and(reader.worker.start_shutdown());
            }
        }
        result = result.and(self.writer.wait_closed(deadline).await);
        if let Some(pool) = &self.fts_readers {
            for reader in &pool.readers {
                result = result.and(reader.worker.wait_closed(deadline).await);
            }
        }
        result
    }

    async fn run<T: Send + 'static>(
        &self,
        op: impl FnOnce(&SqliteStore) -> Result<T, CoreError> + Send + 'static,
    ) -> Result<T, CoreError> {
        self.writer.run(op).await
    }

    /// Refreshes SQLite planner statistics at startup of a long-lived connection.
    pub async fn optimize_on_open(&self) -> Result<(), CoreError> {
        self.run(SqliteStore::optimize_on_open).await
    }

    /// Runs a non-blocking health check on the underlying SQLite database.
    pub async fn health_check(&self) -> Result<StoreHealth, CoreError> {
        let mut health = self.run(SqliteStore::health_check).await?;
        health.fts_readers = self
            .fts_readers
            .as_ref()
            .map_or(0, |pool| pool.readers.len());
        Ok(health)
    }

    /// Ensures a logical session exists in storage.
    pub async fn ensure_session(
        &self,
        session_id: SessionId,
        workspace_root: Option<CanonicalWorkspaceRoot>,
        created_at_ms: i64,
    ) -> Result<(), CoreError> {
        self.run(move |s| s.ensure_session(&session_id, workspace_root.as_ref(), created_at_ms))
            .await
    }

    /// Lists all logical sessions ordered newest-first.
    pub async fn list_sessions(&self) -> Result<Vec<SessionId>, CoreError> {
        self.run(SqliteStore::list_sessions).await
    }

    /// Appends an observable event into the append-only Event Store.
    pub async fn append_event(&self, event: NewSessionEvent) -> Result<SessionEvent, CoreError> {
        self.run(move |s| s.append_event(&event)).await
    }

    /// Appends an event and the payload blobs spilled from it in a single transaction,
    /// granting the event's session access to them.
    pub async fn append_event_with_blobs(
        &self,
        event: NewSessionEvent,
        blobs: Vec<PayloadBlob>,
    ) -> Result<SessionEvent, CoreError> {
        self.run(move |s| s.append_event_with_blobs(&event, &blobs))
            .await
    }

    /// Atomically appends a tool call and result with the result's session-owned blob.
    pub async fn append_tool_exchange(
        &self,
        call: NewSessionEvent,
        result: NewSessionEvent,
        blob: Option<PayloadBlob>,
    ) -> Result<(), CoreError> {
        self.run(move |s| s.append_tool_exchange(&call, &result, blob.as_slice()))
            .await
    }

    /// Returns one ascending page of events after `after_event_id` and up to
    /// `max_event_id` inclusive, capped at [`MAX_EVENT_PAGE_SIZE`].
    pub async fn list_events_page(
        &self,
        session_id: SessionId,
        after_event_id: Option<EventId>,
        max_event_id: EventId,
        limit: usize,
    ) -> Result<Vec<SessionEvent>, CoreError> {
        self.run(move |s| s.list_events_page(&session_id, after_event_id, max_event_id, limit))
            .await
    }

    /// Returns a pager over the events of `session_id` strictly after `after_event_id`
    /// that exist when the call starts.
    pub async fn event_pages(
        &self,
        session_id: SessionId,
        after_event_id: Option<EventId>,
    ) -> Result<EventPages, CoreError> {
        let max_event_id = self.latest_event_id(session_id.clone()).await?;
        Ok(EventPages {
            store: self.clone(),
            session_id,
            after_event_id,
            max_event_id,
        })
    }

    /// Collects every page of [`Self::event_pages`], for callers that need all the
    /// events at once.
    pub async fn list_events_after(
        &self,
        session_id: SessionId,
        after_event_id: Option<EventId>,
    ) -> Result<Vec<SessionEvent>, CoreError> {
        let mut pages = self.event_pages(session_id, after_event_id).await?;
        let mut events = Vec::new();
        while let Some(page) = pages.next_page().await? {
            events.extend(page);
        }
        Ok(events)
    }

    /// Counts all events persisted in `session_id`.
    pub async fn count_events(&self, session_id: SessionId) -> Result<u64, CoreError> {
        self.run(move |s| s.count_events(&session_id)).await
    }

    /// Returns the identifier of the newest event in `session_id`, if any.
    pub async fn latest_event_id(
        &self,
        session_id: SessionId,
    ) -> Result<Option<EventId>, CoreError> {
        self.run(move |s| s.latest_event_id(&session_id)).await
    }

    /// Returns the content size in bytes of the conversation events up to
    /// `max_event_id` inclusive, excluding handoffs and permission decisions.
    pub async fn history_bytes_up_to(
        &self,
        session_id: SessionId,
        max_event_id: EventId,
    ) -> Result<u64, CoreError> {
        self.run(move |s| s.history_bytes_up_to(&session_id, max_event_id))
            .await
    }

    /// Searches session events using SQLite FTS5 (`porter unicode61`) with
    /// high-signal query extraction and composite BM25 + recency + event-kind ranking.
    pub async fn search_events(
        &self,
        session_id: SessionId,
        query: impl Into<String>,
        limit: usize,
        max_event_id: Option<EventId>,
    ) -> Result<Vec<SessionEvent>, CoreError> {
        let query = query.into();
        if let Some(reader) = self
            .fts_readers
            .as_ref()
            .and_then(|pool| pool.least_loaded())
        {
            let busy = InFlight::new(&reader.in_flight);
            return reader
                .worker
                .run(move |store| {
                    let _busy = busy;
                    store.search_events_fts_snapshot(&session_id, &query, limit, max_event_id)
                })
                .await;
        }
        self.run(move |s| s.search_events(&session_id, &query, limit, max_event_id))
            .await
    }

    /// Returns `true` when `blob_hash` was spilled from an event owned by `session_id`.
    pub async fn session_references_blob(
        &self,
        session_id: SessionId,
        blob_hash: ContentHash,
    ) -> Result<bool, CoreError> {
        self.run(move |s| s.session_references_blob(&session_id, &blob_hash))
            .await
    }

    /// Fetches the last confirmed checkpoint for `(session_id, runtime_id)`.
    pub async fn get_checkpoint(
        &self,
        session_id: SessionId,
        runtime_id: RuntimeId,
    ) -> Result<Option<Checkpoint>, CoreError> {
        self.run(move |s| s.get_checkpoint(&session_id, &runtime_id))
            .await
    }

    /// Advances the confirmed checkpoint for `(session_id, runtime_id)`; older ones are ignored.
    pub async fn set_checkpoint(&self, checkpoint: Checkpoint) -> Result<(), CoreError> {
        self.run(move |s| s.set_checkpoint(&checkpoint)).await
    }

    /// Discards the checkpoint for `(session_id, runtime_id)`, returning `true` if one existed.
    pub async fn reset_checkpoint(
        &self,
        session_id: SessionId,
        runtime_id: RuntimeId,
    ) -> Result<bool, CoreError> {
        self.run(move |s| s.reset_checkpoint(&session_id, &runtime_id))
            .await
    }

    /// Reads the current persisted revocation sequence on the SQLite worker.
    pub async fn revocation_sequence(&self) -> Result<u64, CoreError> {
        self.run(SqliteStore::revocation_sequence).await
    }

    /// Reads the current revocation sequence and any workspace revocations
    /// newer than `since_seq` in a single worker round-trip.
    pub async fn revocation_delta(
        &self,
        since_seq: u64,
    ) -> Result<crate::sqlite::RevocationDelta, CoreError> {
        self.run(move |store| store.revocation_delta(since_seq))
            .await
    }

    /// Reads the persisted trust record for `workspace_root` together with any
    /// cross-process revocations newer than `since_seq` in one worker call.
    pub async fn get_workspace_trust_with_revocations(
        &self,
        workspace_root: CanonicalWorkspaceRoot,
        since_seq: u64,
    ) -> Result<(Option<WorkspaceTrustRecord>, crate::sqlite::RevocationDelta), CoreError> {
        self.run(move |store| {
            store.get_workspace_trust_with_revocations(&workspace_root, since_seq)
        })
        .await
    }

    /// Revalidates an approved permission and commits its audit and any durable
    /// grant in one worker transaction. An error means admission failed.
    ///
    /// Once queued, the transaction can finish even if the caller drops the
    /// future. The authority must recheck cancellation before execution.
    pub async fn admit_permission(
        &self,
        request: AdmissionRequest,
    ) -> Result<AdmissionResult, CoreError> {
        self.run(move |store| store.admit_permission(&request))
            .await
    }

    /// Runs conditional admission and observes cancellation on the worker after commit.
    /// A stale result takes precedence over cancellation. A committed grant is retained.
    pub async fn admit_permission_observing(
        &self,
        request: AdmissionRequest,
        evaluation: Option<PermissionAuditRecord>,
        cancelled: AdmissionCancellation,
    ) -> Result<AdmissionResult, CoreError> {
        self.run(move |store| {
            if cancelled() {
                return Ok(AdmissionResult::CancelledBeforeCommit);
            }
            let result = store.admit_permission_with_audit(&request, evaluation.as_ref())?;
            if result != AdmissionResult::Committed || !cancelled() {
                return Ok(result);
            }
            let audit = PermissionAuditRecord {
                action: format!("cancelled_after_commit:{}", request.audit.action),
                scope: "deny".to_owned(),
                recorded_at_ms: kat0_nexus_core::time::now_epoch_ms(),
                ..request.audit
            };
            // Best effort only. The original commit cannot be undone.
            let _ = store.record_permission_audit(&audit);
            Ok(AdmissionResult::CancelledAfterCommit)
        })
        .await
    }

    /// Persists or updates workspace trust isolated from LLM context tables.
    pub async fn set_workspace_trust(
        &self,
        workspace_root: CanonicalWorkspaceRoot,
        scope: TrustScope,
        updated_at_ms: i64,
    ) -> Result<(), CoreError> {
        self.run(move |s| s.set_workspace_trust(&workspace_root, scope, updated_at_ms))
            .await
    }

    /// Fetches the trust record for `workspace_root`, if present.
    pub async fn get_workspace_trust(
        &self,
        workspace_root: CanonicalWorkspaceRoot,
    ) -> Result<Option<WorkspaceTrustRecord>, CoreError> {
        self.run(move |s| s.get_workspace_trust(&workspace_root))
            .await
    }

    /// Lists all persisted workspace trust records.
    pub async fn list_workspace_trusts(&self) -> Result<Vec<WorkspaceTrustRecord>, CoreError> {
        self.run(SqliteStore::list_workspace_trusts).await
    }

    /// Revokes persisted workspace trust, returning `true` if a record existed.
    pub async fn revoke_workspace_trust(
        &self,
        workspace_root: CanonicalWorkspaceRoot,
        revoked_at_ms: i64,
    ) -> Result<bool, CoreError> {
        self.run(move |s| s.revoke_workspace_trust(&workspace_root, revoked_at_ms))
            .await
    }

    /// Fetches a cached model catalog record for `runtime_id`, if present.
    pub async fn get_cached_catalog(
        &self,
        runtime_id: RuntimeId,
    ) -> Result<Option<CachedCatalogRecord>, CoreError> {
        self.run(move |s| s.get_cached_catalog(&runtime_id)).await
    }

    /// Persists or updates a cached model catalog record.
    pub async fn put_cached_catalog(&self, record: CachedCatalogRecord) -> Result<(), CoreError> {
        self.run(move |s| s.put_cached_catalog(&record)).await
    }

    /// Persists or updates the mapping from a logical session to a native runtime session.
    pub async fn upsert_runtime_session(
        &self,
        session_id: SessionId,
        handle: NativeSessionHandle,
        status: RuntimeSessionStatus,
        updated_at_ms: i64,
    ) -> Result<(), CoreError> {
        self.run(move |s| s.upsert_runtime_session(&session_id, &handle, status, updated_at_ms))
            .await
    }

    /// Fetches the mapped native runtime session handle for `(session_id, runtime_id)`.
    pub async fn get_runtime_session(
        &self,
        session_id: SessionId,
        runtime_id: RuntimeId,
    ) -> Result<Option<NativeSessionHandle>, CoreError> {
        self.run(move |s| s.get_runtime_session(&session_id, &runtime_id))
            .await
    }

    /// Lists all native runtime session mappings and their statuses for `session_id`.
    pub async fn list_runtime_sessions(
        &self,
        session_id: SessionId,
    ) -> Result<Vec<(NativeSessionHandle, RuntimeSessionStatus)>, CoreError> {
        self.run(move |s| s.list_runtime_sessions(&session_id))
            .await
    }

    /// Lists all confirmed checkpoints for `session_id`.
    pub async fn list_checkpoints(
        &self,
        session_id: SessionId,
    ) -> Result<Vec<Checkpoint>, CoreError> {
        self.run(move |s| s.list_checkpoints(&session_id)).await
    }

    /// Fetches the canonical workspace root associated with `session_id`, if any.
    pub async fn get_session_workspace(
        &self,
        session_id: SessionId,
    ) -> Result<Option<CanonicalWorkspaceRoot>, CoreError> {
        self.run(move |s| s.get_session_workspace(&session_id))
            .await
    }

    /// Atomically replaces the plan of `session_id`, in force since `source_event_id`.
    /// An empty plan clears the previous one; blocked tasks are unaffected.
    pub async fn replace_plan(
        &self,
        session_id: SessionId,
        source_event_id: EventId,
        steps: Vec<PlanStep>,
        updated_at_ms: i64,
    ) -> Result<(), CoreError> {
        self.run(move |s| s.replace_plan(&session_id, source_event_id, &steps, updated_at_ms))
            .await
    }

    /// Persists or updates a blocked task, tracked independently from the plan.
    pub async fn record_blocked_task(
        &self,
        task: TaskItem,
        source_event_id: EventId,
    ) -> Result<(), CoreError> {
        self.run(move |s| s.record_blocked_task(&task, source_event_id))
            .await
    }

    /// Lists the plan of `session_id` in step order, followed by its blocked tasks.
    pub async fn list_tasks(&self, session_id: SessionId) -> Result<Vec<TaskItem>, CoreError> {
        self.run(move |s| s.list_tasks(&session_id)).await
    }

    /// Appends a workspace drift snapshot to `workspace_snapshots`.
    pub async fn record_workspace_snapshot(
        &self,
        snapshot: WorkspaceSnapshot,
    ) -> Result<WorkspaceSnapshot, CoreError> {
        self.run(move |s| s.record_workspace_snapshot(&snapshot))
            .await
    }

    /// Fetches the most recent workspace drift snapshot for `session_id`.
    pub async fn latest_workspace_snapshot(
        &self,
        session_id: SessionId,
    ) -> Result<Option<WorkspaceSnapshot>, CoreError> {
        self.run(move |s| s.latest_workspace_snapshot(&session_id))
            .await
    }

    /// Fetches a stored payload blob by its BLAKE3 hash.
    pub async fn get_payload_blob(
        &self,
        blob_hash: ContentHash,
    ) -> Result<Option<PayloadBlob>, CoreError> {
        self.run(move |s| s.get_payload_blob(&blob_hash)).await
    }

    /// Persists or updates a workspace-scoped MCP tool authorization grant.
    pub async fn set_mcp_tool_grant(&self, grant: McpToolGrant) -> Result<(), CoreError> {
        self.run(move |s| s.set_mcp_tool_grant(&grant)).await
    }

    /// Fetches a persisted MCP tool grant for `(workspace_root, tool_name)`.
    pub async fn get_mcp_tool_grant(
        &self,
        workspace_root: CanonicalWorkspaceRoot,
        tool_name: String,
    ) -> Result<Option<McpToolGrant>, CoreError> {
        self.run(move |s| s.get_mcp_tool_grant(&workspace_root, &tool_name))
            .await
    }

    /// Lists all persisted MCP tool grants for `workspace_root`.
    pub async fn list_mcp_tool_grants(
        &self,
        workspace_root: CanonicalWorkspaceRoot,
    ) -> Result<Vec<McpToolGrant>, CoreError> {
        self.run(move |s| s.list_mcp_tool_grants(&workspace_root))
            .await
    }

    /// Revokes a single persisted MCP tool grant for `(workspace_root, tool_name)`.
    pub async fn revoke_mcp_tool_grant(
        &self,
        workspace_root: CanonicalWorkspaceRoot,
        tool_name: String,
        revoked_at_ms: i64,
    ) -> Result<bool, CoreError> {
        self.run(move |s| s.revoke_mcp_tool_grant(&workspace_root, &tool_name, revoked_at_ms))
            .await
    }

    /// Revokes all persisted MCP tool grants for `workspace_root`.
    pub async fn revoke_all_mcp_tool_grants(
        &self,
        workspace_root: CanonicalWorkspaceRoot,
        revoked_at_ms: i64,
    ) -> Result<usize, CoreError> {
        self.run(move |s| s.revoke_all_mcp_tool_grants(&workspace_root, revoked_at_ms))
            .await
    }

    /// Appends an immutable audit entry into `permission_audit` (isolated from LLM context).
    pub async fn record_permission_audit(
        &self,
        record: PermissionAuditRecord,
    ) -> Result<(), CoreError> {
        self.run(move |s| s.record_permission_audit(&record)).await
    }

    /// Lists recent entries from `permission_audit`, optionally filtered by `workspace_root`.
    pub async fn list_permission_audit(
        &self,
        workspace_root: Option<CanonicalWorkspaceRoot>,
        limit: usize,
    ) -> Result<Vec<PermissionAuditRecord>, CoreError> {
        self.run(move |s| s.list_permission_audit(workspace_root.as_ref(), limit))
            .await
    }

    /// Persists a disaggregated token telemetry record into `token_metrics`.
    pub async fn record_token_metric(&self, metric: TokenMetricRecord) -> Result<(), CoreError> {
        self.run(move |s| s.record_token_metric(&metric)).await
    }

    /// Lists recorded token metrics for `session_id` in chronological order.
    pub async fn list_token_metrics(
        &self,
        session_id: SessionId,
    ) -> Result<Vec<TokenMetricRecord>, CoreError> {
        self.run(move |s| s.list_token_metrics(&session_id)).await
    }

    /// Returns the latest token metric in the session, including estimates.
    pub async fn latest_token_metric(
        &self,
        session_id: SessionId,
    ) -> Result<Option<TokenMetricRecord>, CoreError> {
        self.run(move |s| s.latest_token_metric(&session_id)).await
    }

    /// Returns the latest input token count reported by the requested runtime.
    pub async fn latest_reported_input_tokens(
        &self,
        session_id: SessionId,
        runtime_id: RuntimeId,
    ) -> Result<Option<u64>, CoreError> {
        self.run(move |s| s.latest_reported_input_tokens(&session_id, &runtime_id))
            .await
    }

    /// Lists paginated logical session summaries, including sessions without a workspace
    /// when no workspace filter is provided.
    pub async fn list_session_summaries(
        &self,
        workspace_filter: Option<CanonicalWorkspaceRoot>,
        cursor: Option<OpaqueListCursor>,
        limit: usize,
    ) -> Result<SessionListPage, CoreError> {
        self.run(move |s| {
            s.list_session_summaries(workspace_filter.as_ref(), cursor.as_ref(), limit)
        })
        .await
    }

    /// Lists paginated sessions that have a workspace, optionally filtered to a specific root.
    pub async fn list_session_summaries_with_workspace(
        &self,
        workspace_filter: Option<CanonicalWorkspaceRoot>,
        cursor: Option<OpaqueListCursor>,
        limit: usize,
    ) -> Result<SessionListPage, CoreError> {
        self.run(move |s| {
            s.list_summaries(
                workspace_filter.as_ref(),
                cursor.as_ref(),
                limit,
                WorkspaceScope::Required,
            )
        })
        .await
    }

    /// Fetches summary metadata for `session_id`, if present.
    pub async fn get_session_summary(
        &self,
        session_id: SessionId,
    ) -> Result<Option<SessionSummary>, CoreError> {
        self.run(move |s| s.get_session_summary(&session_id)).await
    }

    /// Persists a validated title and advances `updated_at_ms` for `session_id`.
    pub async fn update_session_title(
        &self,
        session_id: SessionId,
        title: SessionTitle,
        updated_at_ms: i64,
    ) -> Result<bool, CoreError> {
        self.run(move |s| s.update_session_title(&session_id, &title, updated_at_ms))
            .await
    }

    /// Monotonically advances `sessions.updated_at_ms` for `session_id`.
    pub async fn touch_session_updated_at(
        &self,
        session_id: SessionId,
        updated_at_ms: i64,
    ) -> Result<(), CoreError> {
        self.run(move |s| s.touch_session_updated_at(&session_id, updated_at_ms))
            .await
    }

    /// Atomically forks `source_session_id` into `new_session_id`, preserving
    /// immutable `payload_blobs` references and omitting `runtime_sessions`
    /// and `checkpoints`.
    pub async fn fork_session(
        &self,
        source_session_id: SessionId,
        new_session_id: SessionId,
        up_to_event_id: Option<EventId>,
        new_workspace_root: Option<CanonicalWorkspaceRoot>,
        created_at_ms: i64,
    ) -> Result<usize, CoreError> {
        self.run(move |s| {
            s.fork_session(
                &source_session_id,
                &new_session_id,
                up_to_event_id,
                new_workspace_root.as_ref(),
                created_at_ms,
            )
        })
        .await
    }

    /// Creates a subagent and its parent link in one SQLite statement.
    pub async fn create_subagent_session(
        &self,
        session_id: SessionId,
        parent_id: SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        created_at_ms: i64,
    ) -> Result<(), CoreError> {
        self.run(move |store| {
            store.create_subagent_session(&session_id, &parent_id, &workspace_root, created_at_ms)
        })
        .await
    }

    /// Links `child_session_id` to `parent_session_id` via `sessions.parent_session_id`.
    pub async fn set_session_parent(
        &self,
        child_session_id: SessionId,
        parent_session_id: SessionId,
    ) -> Result<(), CoreError> {
        self.run(move |s| s.set_session_parent(&child_session_id, &parent_session_id))
            .await
    }

    /// Lists all child subagent sessions registered under `parent_session_id`.
    pub async fn list_child_sessions(
        &self,
        parent_session_id: SessionId,
    ) -> Result<Vec<SessionId>, CoreError> {
        self.run(move |s| s.list_child_sessions(&parent_session_id))
            .await
    }
}

/// Pager over the events of a session up to a bound fixed when it was created.
///
/// The worker is free between pages, so other operations can interleave.
#[derive(Debug)]
pub struct EventPages {
    store: AsyncSqliteStore,
    session_id: SessionId,
    after_event_id: Option<EventId>,
    /// `None` once there is nothing left to read.
    max_event_id: Option<EventId>,
}

impl EventPages {
    /// Returns the next non-empty ascending page, or `None` after the last one.
    pub async fn next_page(&mut self) -> Result<Option<Vec<SessionEvent>>, CoreError> {
        let Some(max_event_id) = self.max_event_id else {
            return Ok(None);
        };
        let page = self
            .store
            .list_events_page(
                self.session_id.clone(),
                self.after_event_id,
                max_event_id,
                MAX_EVENT_PAGE_SIZE,
            )
            .await?;
        if page.len() < MAX_EVENT_PAGE_SIZE {
            self.max_event_id = None;
        }
        self.after_event_id = page.last().map(|event| event.event_id);
        Ok((!page.is_empty()).then_some(page))
    }
}

impl CatalogCache for AsyncSqliteStore {
    fn get_cached_catalog(
        &self,
        runtime_id: RuntimeId,
    ) -> BoxFuture<'_, Result<Option<CachedCatalogRecord>, CoreError>> {
        Box::pin(async move { AsyncSqliteStore::get_cached_catalog(self, runtime_id).await })
    }

    fn put_cached_catalog(
        &self,
        record: CachedCatalogRecord,
    ) -> BoxFuture<'_, Result<(), CoreError>> {
        Box::pin(async move { AsyncSqliteStore::put_cached_catalog(self, record).await })
    }
}

impl McpGrantStore for AsyncSqliteStore {
    fn revocation_sequence(&self) -> BoxFuture<'_, Result<u64, CoreError>> {
        Box::pin(Self::revocation_sequence(self))
    }

    fn admit_mcp_permission(
        &self,
        request: AdmissionRequest,
        cancelled: AdmissionCancellation,
    ) -> BoxFuture<'_, Result<AdmissionResult, CoreError>> {
        Box::pin(self.admit_permission_observing(request, None, cancelled))
    }

    fn get_mcp_tool_grant(
        &self,
        workspace_root: CanonicalWorkspaceRoot,
        tool_name: String,
    ) -> BoxFuture<'_, Result<Option<McpToolGrant>, CoreError>> {
        Box::pin(async move {
            AsyncSqliteStore::get_mcp_tool_grant(self, workspace_root, tool_name).await
        })
    }

    fn revoke_all_mcp_tool_grants(
        &self,
        workspace_root: CanonicalWorkspaceRoot,
        revoked_at_ms: i64,
    ) -> BoxFuture<'_, Result<usize, CoreError>> {
        Box::pin(async move {
            AsyncSqliteStore::revoke_all_mcp_tool_grants(self, workspace_root, revoked_at_ms).await
        })
    }
}

impl SessionRecallStore for AsyncSqliteStore {
    fn search_events(
        &self,
        session_id: SessionId,
        query: String,
        limit: usize,
        max_event_id: Option<EventId>,
    ) -> BoxFuture<'_, Result<Vec<SessionEvent>, CoreError>> {
        Box::pin(async move {
            AsyncSqliteStore::search_events(self, session_id, query, limit, max_event_id).await
        })
    }

    fn get_payload_blob(
        &self,
        blob_hash: ContentHash,
    ) -> BoxFuture<'_, Result<Option<PayloadBlob>, CoreError>> {
        Box::pin(async move { AsyncSqliteStore::get_payload_blob(self, blob_hash).await })
    }

    fn session_references_blob(
        &self,
        session_id: SessionId,
        blob_hash: ContentHash,
    ) -> BoxFuture<'_, Result<bool, CoreError>> {
        Box::pin(async move {
            AsyncSqliteStore::session_references_blob(self, session_id, blob_hash).await
        })
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::task::{Context, Waker};

    use tokio::sync::oneshot;

    use super::*;

    #[tokio::test]
    async fn wal_search_observes_committed_events_while_writer_is_busy()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().canonicalize()?.join("search.db");
        let store = AsyncSqliteStore::open(&path).await?;
        let id = SessionId::new("search-session")?;
        let event_id = seed_searchable_event(&store, &id).await?;
        let clone = store.clone();
        let (entered, busy) = oneshot::channel();
        let (release, resume) = oneshot::channel::<()>();
        let stalled = tokio::spawn(async move {
            clone
                .run(move |_| {
                    let _ = entered.send(());
                    let _ = resume.blocking_recv();
                    Ok(())
                })
                .await
        });
        busy.await?;

        let matches = tokio::time::timeout(
            Duration::from_secs(2),
            store.search_events(id.clone(), "searchable", 5, Some(event_id)),
        )
        .await;
        drop(release);
        stalled.await??;
        assert_eq!(
            matches??.first().map(|found| found.event_id),
            Some(event_id)
        );
        assert!(store.health_check().await?.permissions_restricted);
        store.shutdown(Duration::from_secs(2)).await?;
        assert!(
            store
                .clone()
                .search_events(id, "searchable", 5, None)
                .await
                .is_err()
        );
        Ok(())
    }

    async fn seed_searchable_event(
        store: &AsyncSqliteStore,
        id: &SessionId,
    ) -> Result<EventId, Box<dyn std::error::Error>> {
        use kat0_nexus_core::session::{Criticality, EventKind, TurnId};

        store.ensure_session(id.clone(), None, 1).await?;
        let event = store
            .append_event(NewSessionEvent {
                session_id: id.clone(),
                turn_id: TurnId::new("turn-search")?,
                runtime_id: RuntimeId::new("test")?,
                model_id: None,
                kind: EventKind::UserPrompt,
                criticality: Criticality::Compressible,
                content: "Searchable WAL event".into(),
                created_at_ms: 2,
            })
            .await?;
        Ok(event.event_id)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlinked_store_without_readers_searches_on_the_writer()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        let target = root.join("target.db");
        let link = root.join("link.db");
        AsyncSqliteStore::open(&target)
            .await?
            .shutdown(Duration::from_secs(2))
            .await?;
        std::os::unix::fs::symlink(&target, &link)?;

        let store = AsyncSqliteStore::open(&link).await?;
        assert!(store.fts_readers.is_none());
        assert_eq!(store.health_check().await?.fts_readers, 0);
        let id = SessionId::new("symlink-session")?;
        let event_id = seed_searchable_event(&store, &id).await?;
        let matches = store.search_events(id, "searchable", 5, None).await?;
        assert_eq!(matches.first().map(|found| found.event_id), Some(event_id));
        store.shutdown(Duration::from_secs(2)).await?;
        Ok(())
    }

    #[tokio::test]
    async fn searches_avoid_a_reader_that_is_still_busy() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = tempfile::tempdir()?;
        let path = dir.path().canonicalize()?.join("least-loaded.db");
        let store = AsyncSqliteStore::open(&path).await?;
        let Some(pool) = store.fts_readers.clone() else {
            return Err("file-backed WAL store opened without FTS readers".into());
        };
        assert_eq!(store.health_check().await?.fts_readers, pool.readers.len());
        if pool.readers.len() < 2 {
            // One reader cannot show the selection policy on this host.
            store.shutdown(Duration::from_secs(2)).await?;
            return Ok(());
        }
        let id = SessionId::new("least-loaded-session")?;
        let event_id = seed_searchable_event(&store, &id).await?;

        let Some(busy) = pool.least_loaded() else {
            return Err("reader pool is empty".into());
        };
        let counter = Arc::clone(&busy.in_flight);
        let guard = InFlight::new(&counter);
        let (entered, started) = oneshot::channel();
        let (release, resume) = oneshot::channel::<()>();
        let worker = busy.worker.clone();
        let stalled = tokio::spawn(async move {
            worker
                .run(move |_| {
                    let _guard = guard;
                    let _ = entered.send(());
                    let _ = resume.blocking_recv();
                    Ok(())
                })
                .await
        });
        started.await?;

        // Round-robin would send one of these searches to the stalled reader.
        for _ in 0..pool.readers.len() * 2 {
            let matches = tokio::time::timeout(
                Duration::from_secs(2),
                store.search_events(id.clone(), "searchable", 5, None),
            )
            .await??;
            assert_eq!(matches.first().map(|found| found.event_id), Some(event_id));
        }
        drop(release);
        stalled.await??;
        assert_eq!(counter.load(Ordering::Relaxed), 0);
        assert!(
            pool.readers
                .iter()
                .all(|reader| reader.in_flight.load(Ordering::Relaxed) == 0)
        );
        store.shutdown(Duration::from_secs(2)).await?;
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_drains_a_full_queue_and_can_be_awaited_again()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("shutdown.db");
        let store = AsyncSqliteStore::open(&db_path).await?;
        let reader = AsyncSqliteStore::open(&db_path).await?;
        store.optimize_on_open().await?;
        let clone = store.clone();
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let stalled = tokio::spawn(async move {
            clone
                .run(move |_| {
                    let _ = started_tx.send(());
                    let _ = release_rx.blocking_recv();
                    Ok(())
                })
                .await
        });
        started_rx.await?;

        let session_id = SessionId::new("accepted-before-shutdown")?;
        for _ in 1..WORKER_QUEUE_CAPACITY {
            assert!(store.writer.try_enqueue_noop());
        }
        let accepted = store.ensure_session(session_id.clone(), None, 1000);
        tokio::pin!(accepted);
        assert!(
            accepted
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(store.writer.free_slots(), 0);
        let waiting = store.list_sessions();
        tokio::pin!(waiting);
        assert!(
            waiting
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );

        let error = store.shutdown(Duration::ZERO).await;
        assert!(matches!(error, Err(CoreError::Storage(message)) if message.contains("deadline")));
        assert!(matches!(
            store.clone().list_sessions().await,
            Err(CoreError::Storage(_))
        ));
        drop(release_tx);
        store.shutdown(Duration::from_secs(3)).await?;
        store.shutdown(Duration::ZERO).await?;
        stalled.await??;
        accepted.await?;
        assert!(waiting.await.is_err());
        assert_eq!(reader.list_sessions().await?, vec![session_id]);
        reader
            .ensure_session(
                SessionId::new("other-connection-still-writable")?,
                None,
                2000,
            )
            .await?;
        reader.shutdown(Duration::from_secs(3)).await?;
        Ok(())
    }
}
