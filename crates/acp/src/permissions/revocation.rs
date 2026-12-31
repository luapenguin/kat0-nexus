// SPDX-License-Identifier: AGPL-3.0-only

//! Cross-process revocation cache (`RevocationCache`) and bounded periodic
//! watcher for pending interactive permission tickets (ADR-0016, E3).
//!
//! All in-memory cache state uses a short [`std::sync::Mutex`] never held
//! across `.await`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
use kat0_nexus_store::RevocationDelta;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::authority::PermissionAuthority;

/// Maximum staleness allowed for `PermitidaPorPolitica` operations without
/// mandatory audit when no SQLite trust query ran (non-configurable, ADR-0016).
pub(super) const POLICY_ALLOW_FRESHNESS_CAP: Duration = Duration::from_secs(1);

/// Refresh cadence while at least one interactive permission dialog is pending
/// (non-configurable, ADR-0016).
pub(super) const PENDING_REVOCATION_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Maximum revoked roots retained in memory. Evicting the oldest entry raises
/// the floor below which tickets fail closed, like the 64-entry epoch ring.
const MAX_TRACKED_REVOKED_ROOTS: usize = 1024;

/// Minimum spacing between watcher refresh-failure warnings.
const WATCHER_WARN_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Default)]
struct RevocationCacheState {
    /// Whether the connection baseline sequence was read from SQLite.
    bootstrapped: bool,
    applied_seq: u64,
    /// Sequence at or below which per-root history is unknown (connection
    /// baseline or evicted entries); older tickets fail closed.
    floor_seq: u64,
    last_refresh_started: Option<Instant>,
    /// Highest observed `last_revocation_seq` for each revoked canonical root.
    revoked_roots: HashMap<String, u64>,
}

/// Revocations of a SQLite delta not yet applied in memory.
#[derive(Default)]
pub(super) struct RevocationChanges {
    /// Roots whose `last_revocation_seq` exceeds the applied watermark.
    pub(super) roots: Vec<(CanonicalWorkspaceRoot, u64)>,
    /// Whether some sequence step carries no root row (an MCP grant or policy
    /// change), so MCP session grants must be revalidated (ADR-0016).
    pub(super) mcp_changed: bool,
}

/// In-memory cache of cross-process revocations observed from SQLite.
#[derive(Default)]
pub(super) struct RevocationCache {
    state: Mutex<RevocationCacheState>,
}

impl RevocationCache {
    fn lock(&self) -> MutexGuard<'_, RevocationCacheState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns whether the connection baseline was already recorded.
    pub(super) fn is_bootstrapped(&self) -> bool {
        self.lock().bootstrapped
    }

    /// Records the connection baseline once: history at or below `seq` is not
    /// replayed, and tickets opened before it fail closed after any change.
    pub(super) fn bootstrap(&self, seq: u64, started_at: Instant) {
        let mut state = self.lock();
        if state.bootstrapped {
            return;
        }
        state.bootstrapped = true;
        state.applied_seq = state.applied_seq.max(seq);
        state.floor_seq = state.floor_seq.max(seq);
        state.last_refresh_started = Some(started_at);
    }

    /// Returns the highest `global_revocation_seq` already applied in memory.
    pub(super) fn applied_seq(&self) -> u64 {
        self.lock().applied_seq
    }

    /// Returns `true` if a refresh started within [`POLICY_ALLOW_FRESHNESS_CAP`].
    pub(super) fn is_fresh(&self, now: Instant) -> bool {
        self.lock().last_refresh_started.is_some_and(|started| {
            now.saturating_duration_since(started) <= POLICY_ALLOW_FRESHNESS_CAP
        })
    }

    /// Checks in memory whether `root`, the operation path, or any of their
    /// canonical ancestors was revoked after `opened_seq` (O-8, O-31).
    ///
    /// A relative `operation_path` is joined lexically to `root`; a path with
    /// `..` cannot be resolved lexically, so any newer revocation rejects it.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidPath`] if an ancestor chain cannot be
    /// computed; callers fail closed.
    pub(super) fn was_revoked_since(
        &self,
        root: &CanonicalWorkspaceRoot,
        operation_path: Option<&str>,
        opened_seq: u64,
    ) -> Result<bool, CoreError> {
        let state = self.lock();
        if state.applied_seq <= opened_seq {
            return Ok(false);
        }
        if opened_seq < state.floor_seq {
            return Ok(true);
        }
        let revoked_after = |key: &str| {
            state
                .revoked_roots
                .get(key)
                .is_some_and(|&rev_seq| rev_seq > opened_seq)
        };
        let max = CanonicalWorkspaceRoot::MAX_ANCESTOR_ENTRIES;
        if root.ancestors_bounded(max)?.into_iter().any(revoked_after) {
            return Ok(true);
        }
        let Some(path) = operation_path else {
            return Ok(false);
        };
        match lexical_target(root, path)? {
            Some(target) => Ok(target
                .ancestors_bounded(max)?
                .into_iter()
                .any(revoked_after)),
            None => Ok(state
                .revoked_roots
                .values()
                .any(|&rev_seq| rev_seq > opened_seq)),
        }
    }

    /// Records the newly observed sequence, roots, and refresh timestamp after
    /// the authority has processed every newly revoked root (ADR-0016).
    /// `started_at` is `None` for a partial page, which leaves freshness as is.
    pub(super) fn publish(
        &self,
        seq: u64,
        revoked_roots: &[(CanonicalWorkspaceRoot, u64)],
        started_at: Option<Instant>,
    ) {
        let mut state = self.lock();
        for (root, rev_seq) in revoked_roots {
            let entry = state
                .revoked_roots
                .entry(root.as_str().to_owned())
                .or_insert(*rev_seq);
            *entry = (*entry).max(*rev_seq);
        }
        while state.revoked_roots.len() > MAX_TRACKED_REVOKED_ROOTS {
            let Some((oldest, rev_seq)) = state
                .revoked_roots
                .iter()
                .min_by_key(|(_, rev_seq)| **rev_seq)
                .map(|(root, rev_seq)| (root.clone(), *rev_seq))
            else {
                break;
            };
            state.revoked_roots.remove(&oldest);
            state.floor_seq = state.floor_seq.max(rev_seq);
        }
        state.applied_seq = state.applied_seq.max(seq);
        if let Some(started_at) = started_at {
            state.last_refresh_started = Some(
                state
                    .last_refresh_started
                    .map_or(started_at, |previous| previous.max(started_at)),
            );
        }
    }

    /// Extracts the revocations in `delta` newer than the applied watermark.
    pub(super) fn pending_changes(&self, delta: &RevocationDelta) -> RevocationChanges {
        let applied = self.applied_seq();
        if delta.seq <= applied {
            return RevocationChanges::default();
        }
        let roots: Vec<_> = delta
            .revoked_roots
            .iter()
            .filter(|(_, rev_seq)| *rev_seq > applied && *rev_seq <= delta.seq)
            .cloned()
            .collect();
        // Each revocation advances the sequence once. A root revoked twice
        // keeps only its last value, so the comparison can only overreport.
        let root_steps = roots.iter().map(|(_, s)| *s).collect::<HashSet<_>>().len();
        let mcp_changed =
            u64::try_from(root_steps).map_or(true, |steps| delta.seq - applied > steps);
        RevocationChanges { roots, mcp_changed }
    }

    /// Marks the cache as expired so the next freshness check queries SQLite.
    #[cfg(test)]
    pub(super) fn expire_for_test(&self) {
        self.lock().last_refresh_started = None;
    }
}

/// Joins `path` lexically to `root`, dropping empty and `.` components.
/// Returns `None` for `..`, which only the filesystem can resolve.
fn lexical_target(
    root: &CanonicalWorkspaceRoot,
    path: &str,
) -> Result<Option<CanonicalWorkspaceRoot>, CoreError> {
    let mut joined = if path.starts_with('/') {
        String::new()
    } else {
        root.as_str().trim_end_matches('/').to_owned()
    };
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => return Ok(None),
            segment => {
                joined.push('/');
                joined.push_str(segment);
            }
        }
    }
    if joined.is_empty() {
        joined.push('/');
    }
    CanonicalWorkspaceRoot::new(joined).map(Some)
}

/// Lifecycle handle for the periodic pending-ticket revocation watcher.
///
/// Must be stopped and joined before `AsyncSqliteStore::shutdown` on EOF so no
/// background task retains a store handle or queries a closing worker (O-16).
/// Dropping the handle without [`Self::shutdown`] aborts the task.
pub(crate) struct RevocationWatcher {
    cancellation: CancellationToken,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl RevocationWatcher {
    /// Spawns the connection-scoped revocation watcher for `authority`.
    #[must_use]
    pub(crate) fn spawn(
        authority: Arc<PermissionAuthority>,
        connection: &CancellationToken,
    ) -> Self {
        let cancellation = connection.child_token();
        let stop = cancellation.clone();
        let notify = authority.pending_notify();
        let handle = tokio::spawn(async move {
            let poll = async {
                let mut last_warning: Option<Instant> = None;
                loop {
                    if authority.total_pending_count() == 0 {
                        notify.notified().await;
                        continue;
                    }
                    tokio::time::sleep(PENDING_REVOCATION_POLL_INTERVAL).await;
                    if let Err(error) = authority.refresh_revocations(None).await {
                        let now = Instant::now();
                        if last_warning.is_none_or(|at| {
                            now.saturating_duration_since(at) >= WATCHER_WARN_INTERVAL
                        }) {
                            last_warning = Some(now);
                            tracing::warn!(
                                error = %authority.redact(&error.to_string()),
                                "pending-ticket revocation refresh failed"
                            );
                        }
                    }
                }
            };
            tokio::select! {
                biased;
                () = stop.cancelled() => {}
                () = poll => {}
            }
        });
        Self {
            cancellation,
            handle: Mutex::new(Some(handle)),
        }
    }

    #[cfg(test)]
    pub(crate) fn is_finished(&self) -> bool {
        self.handle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_none_or(JoinHandle::is_finished)
    }

    fn take_handle(&self) -> Option<JoinHandle<()>> {
        self.handle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Signals the watcher to stop and waits up to `timeout` for clean exit,
    /// aborting it on timeout.
    pub(crate) async fn shutdown(&self, timeout: Duration) {
        self.cancellation.cancel();
        let Some(mut handle) = self.take_handle() else {
            return;
        };
        if tokio::time::timeout(timeout, &mut handle).await.is_err() {
            handle.abort();
            let _ = handle.await;
        }
    }
}

impl Drop for RevocationWatcher {
    fn drop(&mut self) {
        self.cancellation.cancel();
        if let Some(handle) = self.take_handle() {
            handle.abort();
        }
    }
}
