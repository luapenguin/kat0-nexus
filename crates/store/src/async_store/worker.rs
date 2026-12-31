// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded operations and shutdown for one SQLite connection.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use kat0_nexus_core::error::CoreError;
use tokio::sync::{mpsc, oneshot, watch};

use crate::sqlite::SqliteStore;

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

/// Connection opened by a worker thread.
pub(super) enum Source {
    /// Read-write file connection that applies migrations.
    Writer(PathBuf),
    /// Read-write in-memory connection.
    Memory,
    /// Read-only WAL connection for FTS5 searches.
    Reader(PathBuf),
}

/// Handle to one SQLite connection owned by a dedicated OS thread.
#[derive(Clone)]
pub(super) struct SqliteWorker {
    tx: mpsc::Sender<WorkerMessage>,
    shutdown: Arc<WorkerShutdown>,
}

impl SqliteWorker {
    pub(super) async fn open(source: Source, queue_capacity: usize) -> Result<Self, CoreError> {
        let (tx, mut rx) = mpsc::channel(queue_capacity + 1);
        let shutdown_permit = tx.clone().try_reserve_owned().map_err(|_| {
            CoreError::Storage("failed to reserve SQLite worker shutdown slot".to_owned())
        })?;
        let (init_tx, init_rx) = oneshot::channel::<Result<(), CoreError>>();
        let (completed_tx, completed) = watch::channel(None);
        let read_only = matches!(source, Source::Reader(_));
        let name = if read_only {
            "nexus-sqlite-reader"
        } else {
            "nexus-sqlite-worker"
        };

        std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                let store = match source {
                    Source::Writer(path) => SqliteStore::open(&path),
                    Source::Memory => SqliteStore::open_in_memory(),
                    Source::Reader(path) => SqliteStore::open_read_only_wal(&path),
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
                            let optimized = if read_only {
                                Ok(())
                            } else {
                                store.optimize_on_close()
                            };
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

    pub(super) fn start_shutdown(&self) -> Result<(), CoreError> {
        if let Some(permit) = self
            .shutdown
            .permit
            .lock()
            .map_err(|_| CoreError::Storage("SQLite worker admission lock poisoned".to_owned()))?
            .take()
        {
            permit.send(WorkerMessage::Shutdown);
        }
        Ok(())
    }

    pub(super) async fn wait_closed(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<(), CoreError> {
        let mut completed = self.shutdown.completed.clone();
        let result = tokio::time::timeout_at(deadline, completed.wait_for(Option::is_some))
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

    pub(super) async fn run<T: Send + 'static>(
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
}

#[cfg(test)]
impl SqliteWorker {
    /// Enqueues a no-op without admission checks so tests can fill the queue.
    pub(super) fn try_enqueue_noop(&self) -> bool {
        self.tx
            .try_send(WorkerMessage::Run(Box::new(|_| {})))
            .is_ok()
    }

    /// Returns the free slots left in the bounded queue.
    pub(super) fn free_slots(&self) -> usize {
        self.tx.capacity()
    }
}
