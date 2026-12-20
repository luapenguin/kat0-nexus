// SPDX-License-Identifier: AGPL-3.0-only

//! In-memory model catalog of the server: initial discovery, spaced retries of
//! failed runtimes, and invalidation of runtimes that lost their login.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::session::RuntimeId;
use kat0_nexus_runtimes::{
    AgentRegistry, DiscoveryFailure, DiscoveryFailureKind, RuntimeCatalogEntry, UnifiedCatalog,
};
use tokio::sync::Semaphore;

/// Minimum wait between two discovery attempts of a failed runtime.
const RETRY_INTERVAL: Duration = Duration::from_secs(30);

/// Last known discovery result of one runtime.
#[derive(Debug)]
enum RuntimeDiscovery {
    Ready(RuntimeCatalogEntry),
    Failed {
        failure: DiscoveryFailure,
        /// Catalog obtained before the failure, so its models stay selectable.
        last_good: Option<RuntimeCatalogEntry>,
        failed_at: Instant,
    },
}

type Discoveries = BTreeMap<RuntimeId, RuntimeDiscovery>;

/// Owns the discovered catalog. Its state lock is only held to read or merge
/// results; the runtimes are always queried without it.
#[derive(Debug)]
pub(crate) struct CatalogCoordinator {
    /// `None` until the first discovery finishes.
    discoveries: Mutex<Option<Discoveries>>,
    /// Single permit held by the only update allowed at a time.
    pub(super) update: Semaphore,
    retry_interval: Duration,
}

impl Default for CatalogCoordinator {
    fn default() -> Self {
        Self::with_retry_interval(RETRY_INTERVAL)
    }
}

impl CatalogCoordinator {
    fn with_retry_interval(retry_interval: Duration) -> Self {
        Self {
            discoveries: Mutex::new(None),
            update: Semaphore::new(1),
            retry_interval,
        }
    }

    /// Returns the known catalog, discovering every runtime only the first time.
    pub(crate) async fn current(&self, registry: &AgentRegistry) -> UnifiedCatalog {
        if let Some(catalog) = self.snapshot() {
            return catalog;
        }
        let _permit = self.update.acquire().await;
        if let Some(catalog) = self.snapshot() {
            return catalog;
        }
        let discovered = registry.discover_all(false).await;
        self.merge(discovered.clone());
        discovered
    }

    /// Like [`Self::current`], but first retries the failed runtimes that are due.
    pub(crate) async fn latest(&self, registry: &AgentRegistry) -> UnifiedCatalog {
        match self.retry_failed(registry).await {
            Some(catalog) => catalog,
            None => self.current(registry).await,
        }
    }

    /// Retries the failed runtimes that are due, unless another update is running,
    /// and returns the catalog, or `None` when nothing was discovered yet.
    pub(super) async fn retry_failed(&self, registry: &AgentRegistry) -> Option<UnifiedCatalog> {
        if let Ok(_permit) = self.update.try_acquire() {
            let due = self.due_for_retry();
            if !due.is_empty() {
                self.merge(registry.rediscover(&due).await);
            }
        }
        self.snapshot()
    }

    /// Marks the runtime as failed when a turn reports that its login is missing
    /// or expired. Any other error leaves the catalog untouched.
    pub(super) fn observe_turn_error(&self, runtime_id: &RuntimeId, err: &CoreError) {
        if !matches!(err, CoreError::RuntimeAuthRequired { .. }) {
            return;
        }
        let mut discoveries = self.lock();
        let Some(entry) = discoveries.as_mut().and_then(|all| all.get_mut(runtime_id)) else {
            return;
        };
        let failure = DiscoveryFailure {
            runtime_id: runtime_id.clone(),
            kind: DiscoveryFailureKind::AuthRequired,
            reason: err.to_string(),
        };
        match entry {
            RuntimeDiscovery::Ready(ready) => {
                *entry = RuntimeDiscovery::Failed {
                    failure,
                    last_good: Some(ready.clone()),
                    failed_at: Instant::now(),
                };
            }
            // Keeping `failed_at` stops repeated turns from postponing the retry.
            RuntimeDiscovery::Failed {
                failure: previous, ..
            } => *previous = failure,
        }
    }

    fn due_for_retry(&self) -> Vec<RuntimeId> {
        self.lock()
            .iter()
            .flatten()
            .filter_map(|(runtime_id, discovery)| match discovery {
                RuntimeDiscovery::Failed { failed_at, .. }
                    if failed_at.elapsed() >= self.retry_interval =>
                {
                    Some(runtime_id.clone())
                }
                _ => None,
            })
            .collect()
    }

    /// Stores the results of `update`, leaving the other runtimes as they were.
    fn merge(&self, update: UnifiedCatalog) {
        let mut guard = self.lock();
        let discoveries = guard.get_or_insert_default();
        for entry in update.runtimes {
            discoveries.insert(
                entry.catalog.runtime_id.clone(),
                RuntimeDiscovery::Ready(entry),
            );
        }
        for failure in update.failures {
            let last_good = match discoveries.remove(&failure.runtime_id) {
                Some(RuntimeDiscovery::Ready(entry)) => Some(entry),
                Some(RuntimeDiscovery::Failed { last_good, .. }) => last_good,
                None => None,
            };
            discoveries.insert(
                failure.runtime_id.clone(),
                RuntimeDiscovery::Failed {
                    failure,
                    last_good,
                    failed_at: Instant::now(),
                },
            );
        }
    }

    fn snapshot(&self) -> Option<UnifiedCatalog> {
        self.lock().as_ref().map(|discoveries| {
            let mut catalog = UnifiedCatalog::default();
            for discovery in discoveries.values() {
                match discovery {
                    RuntimeDiscovery::Ready(entry) => catalog.runtimes.push(entry.clone()),
                    RuntimeDiscovery::Failed {
                        failure, last_good, ..
                    } => {
                        catalog.runtimes.extend(last_good.clone());
                        catalog.failures.push(failure.clone());
                    }
                }
            }
            catalog
        })
    }

    fn lock(&self) -> MutexGuard<'_, Option<Discoveries>> {
        self.discoveries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests;
