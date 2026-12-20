// SPDX-License-Identifier: AGPL-3.0-only

//! Parallel per-runtime tasks that keep the identity of a task that never finished.

use std::collections::HashMap;
use std::future::Future;

use tokio::task::{JoinError, JoinSet};

/// Runs one task per key in parallel and returns every outcome in completion
/// order. A task that panicked or was cancelled is reported under its own key.
pub(crate) async fn join_keyed<K, T, F>(
    tasks: impl IntoIterator<Item = (K, F)>,
) -> Vec<(K, Result<T, JoinError>)>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let mut set = JoinSet::new();
    let mut keys: HashMap<_, _> = tasks
        .into_iter()
        .map(|(key, task)| (set.spawn(task).id(), key))
        .collect();
    let mut outcomes = Vec::with_capacity(keys.len());
    while let Some(joined) = set.join_next_with_id().await {
        let (id, outcome) = match joined {
            Ok((id, value)) => (id, Ok(value)),
            Err(err) => (err.id(), Err(err)),
        };
        if let Some(key) = keys.remove(&id) {
            outcomes.push((key, outcome));
        }
    }
    outcomes
}

/// Describes a failed task without its panic payload, which is untrusted text.
pub(crate) fn describe_join_error(err: &JoinError) -> &'static str {
    if err.is_panic() {
        "task panicked"
    } else {
        "task was cancelled"
    }
}
