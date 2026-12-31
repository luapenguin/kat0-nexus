// SPDX-License-Identifier: AGPL-3.0-only

//! Non-blocking async facade over [`SqliteStore`] using a dedicated OS worker
//! thread and a bounded `tokio::sync::mpsc` channel for backpressure.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
use tokio::sync::{mpsc, oneshot, watch};

use crate::sqlite::{SqliteStore, StoreHealth, WorkspaceScope};

/// Upper bound on queued SQLite operations to provide explicit backpressure.
const WORKER_QUEUE_CAPACITY: usize = 256;

type StoreJob = Box<dyn FnOnce(&SqliteStore) + Send + 'static>;

enum WorkerMessage {
    Run(StoreJob),
    Shutdown,
}

struct WorkerShutdown {
    // Keep one slot free for shutdown, even when the operation queue is full.
    permit: Mutex<Option<mpsc::OwnedPermit<WorkerMessage>>>,
    completed: watch::Receiver<Option<Result<(), String>>>,
}

/// Cloneable async handle to a dedicated SQLite worker thread.
///
/// Dropping all clones closes the bounded channel and shuts down the worker
/// thread cleanly without blocking the Tokio reactor.
#[derive(Clone)]
pub struct AsyncSqliteStore {
    tx: mpsc::Sender<WorkerMessage>,
    shutdown: Arc<WorkerShutdown>,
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

    /// Opens a file-backed SQLite store on a dedicated worker thread.
    pub async fn open(path: &Path) -> Result<Self, CoreError> {
        Self::spawn_worker(Some(path.to_path_buf())).await
    }

    /// Opens an in-memory SQLite store on a dedicated worker thread for tests.
    pub async fn open_in_memory() -> Result<Self, CoreError> {
        Self::spawn_worker(None).await
    }

    async fn spawn_worker(path: Option<PathBuf>) -> Result<Self, CoreError> {
        let (tx, mut rx) = mpsc::channel(WORKER_QUEUE_CAPACITY + 1);
        let shutdown_permit = tx.clone().try_reserve_owned().map_err(|_| {
            CoreError::Storage("failed to reserve SQLite worker shutdown slot".to_owned())
        })?;
        let (init_tx, init_rx) = oneshot::channel::<Result<(), CoreError>>();
        let (completed_tx, completed) = watch::channel(None);

        std::thread::Builder::new()
            .name("nexus-sqlite-worker".to_owned())
            .spawn(move || {
                let store = match path {
                    Some(ref db_path) => SqliteStore::open(db_path),
                    None => SqliteStore::open_in_memory(),
                };
                let store = match store {
                    Ok(store) => {
                        let _ = init_tx.send(Ok(()));
                        store
                    }
                    Err(err) => {
                        let _ = init_tx.send(Err(err));
                        return;
                    }
                };

                while let Some(message) = rx.blocking_recv() {
                    match message {
                        WorkerMessage::Run(job) => job(&store),
                        WorkerMessage::Shutdown => {
                            rx.close();
                            let optimized = store.optimize_on_close();
                            let closed = store.close();
                            completed_tx.send_replace(Some(
                                closed.and(optimized).map_err(|err| err.to_string()),
                            ));
                            return;
                        }
                    }
                }
            })
            .map_err(|err| CoreError::storage("failed to spawn sqlite worker thread", err))?;

        init_rx.await.map_err(|_| {
            CoreError::Storage("sqlite worker exited during initialization".into())
        })??;

        Ok(Self {
            tx,
            shutdown: Arc::new(WorkerShutdown {
                permit: Mutex::new(Some(shutdown_permit)),
                completed,
            }),
        })
    }

    /// Drains accepted operations and waits up to `timeout` for SQLite to close.
    ///
    /// The first call rejects new work on all clones. If the deadline expires,
    /// draining continues on the worker and a later call can await the same
    /// outcome. A maintenance error is reported after closing the connection.
    pub async fn shutdown(&self, timeout: Duration) -> Result<(), CoreError> {
        if let Some(permit) = self
            .shutdown
            .permit
            .lock()
            .map_err(|_| CoreError::Storage("SQLite worker admission lock poisoned".to_owned()))?
            .take()
        {
            permit.send(WorkerMessage::Shutdown);
        }

        let mut completed = self.shutdown.completed.clone();
        let result = tokio::time::timeout(timeout, completed.wait_for(Option::is_some))
            .await
            .map_err(|_| CoreError::Storage("SQLite worker shutdown exceeded its deadline".into()))?
            .map_err(|_| {
                CoreError::Storage("SQLite worker exited before confirming shutdown".into())
            })?;
        match result.as_ref() {
            Some(Ok(())) => Ok(()),
            Some(Err(error)) => Err(CoreError::Storage(error.clone())),
            None => Err(CoreError::Storage("SQLite shutdown result missing".into())),
        }
    }

    /// Refreshes SQLite planner statistics at startup of a long-lived connection.
    pub async fn optimize_on_open(&self) -> Result<(), CoreError> {
        self.run(SqliteStore::optimize_on_open).await
    }

    async fn run<T: Send + 'static>(
        &self,
        op: impl FnOnce(&SqliteStore) -> Result<T, CoreError> + Send + 'static,
    ) -> Result<T, CoreError> {
        let closed = || CoreError::Storage("SQLite worker is closed to new operations".to_owned());
        let admission = || {
            self.shutdown
                .permit
                .lock()
                .map_err(|_| CoreError::Storage("SQLite worker admission lock poisoned".to_owned()))
        };
        if admission()?.is_none() {
            return Err(closed());
        }
        let permit = self.tx.reserve().await.map_err(|_| closed())?;
        let (reply_tx, reply_rx) = oneshot::channel();
        let job: StoreJob = Box::new(move |store| {
            let _ = reply_tx.send(op(store));
        });
        {
            // Serialize enqueueing with the shutdown marker. Reserving space
            // above does not count as accepting the operation.
            let admission = admission()?;
            if admission.is_none() {
                return Err(closed());
            }
            permit.send(WorkerMessage::Run(job));
        }
        reply_rx
            .await
            .map_err(|_| CoreError::Storage("sqlite worker dropped response".to_owned()))?
    }

    /// Runs a non-blocking health check on the underlying SQLite database.
    pub async fn health_check(&self) -> Result<StoreHealth, CoreError> {
        self.run(SqliteStore::health_check).await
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

    use super::*;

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
            assert!(
                store
                    .tx
                    .try_send(WorkerMessage::Run(Box::new(|_| {})))
                    .is_ok()
            );
        }
        let accepted = store.ensure_session(session_id.clone(), None, 1000);
        tokio::pin!(accepted);
        assert!(
            accepted
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(store.tx.capacity(), 0);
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
