// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded admission and routing for logical ACP sessions.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use kat0_nexus_core::jsonrpc::JsonRpcError;
use kat0_nexus_core::session::SessionId;
use tokio::sync::{OwnedMutexGuard, mpsc};
use tokio_util::sync::{CancellationToken, DropGuard};

use super::{Request, SESSION_QUEUE_CAPACITY, busy};

/// Maximum number of logical sessions and subagents open on one ACP connection.
pub(super) const MAX_LOGICAL_SESSIONS: usize = 512;

#[derive(Default)]
pub(crate) struct SessionRegistry {
    slots: Mutex<HashMap<SessionId, SessionSlot>>,
    /// Serializes changes to subagent parentage with cascading close.
    pub(crate) subagent_lifecycle: tokio::sync::Mutex<()>,
}

struct SessionSlot {
    lifecycle: Arc<tokio::sync::Mutex<()>>,
    queue: Option<SessionQueue>,
    draining: Option<CancellationToken>,
    closed: bool,
}

struct SessionQueue {
    sender: mpsc::Sender<Request>,
    receiver: Option<SessionReceiver>,
    drained: CancellationToken,
    cancellation: CancellationToken,
    pending_prompts: Vec<Weak<CancellationToken>>,
}

pub(super) struct SessionReceiver {
    pub(super) requests: mpsc::Receiver<Request>,
    pub(super) cancellation: CancellationToken,
    pub(super) drained: DropGuard,
}

/// Holds the slot's lifecycle lock while opening, reopening or closing it.
pub(crate) struct SessionReservation<'a> {
    registry: &'a SessionRegistry,
    id: SessionId,
    _lifecycle: OwnedMutexGuard<()>,
    remove_on_drop: bool,
}

impl SessionRegistry {
    fn lock(&self) -> MutexGuard<'_, HashMap<SessionId, SessionSlot>> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Claims capacity before a session can make changes to persistent state.
    pub(crate) async fn reserve(
        &self,
        id: &SessionId,
    ) -> Result<SessionReservation<'_>, JsonRpcError> {
        loop {
            let lifecycle = {
                let mut slots = self.lock();
                slots.retain(|_, slot| !slot.is_drained());
                if let Some(slot) = slots.get(id) {
                    Arc::clone(&slot.lifecycle)
                } else {
                    if slots.values().filter(|slot| !slot.closed).count() >= MAX_LOGICAL_SESSIONS {
                        return Err(busy("too many open sessions"));
                    }
                    let lifecycle = Arc::new(tokio::sync::Mutex::new(()));
                    let guard = Arc::clone(&lifecycle)
                        .try_lock_owned()
                        .map_err(|_| busy("session is being opened"))?;
                    slots.insert(
                        id.clone(),
                        SessionSlot {
                            lifecycle,
                            queue: None,
                            draining: None,
                            closed: false,
                        },
                    );
                    return Ok(SessionReservation {
                        registry: self,
                        id: id.clone(),
                        _lifecycle: guard,
                        remove_on_drop: true,
                    });
                }
            };
            if let Some(reservation) = self.lock_existing(id, lifecycle).await {
                let draining = self.lock().get(id).and_then(|slot| slot.draining.clone());
                if let Some(draining) = draining {
                    drop(reservation);
                    draining.cancelled().await;
                } else {
                    return Ok(reservation);
                }
            }
        }
    }

    async fn lock_existing(
        &self,
        id: &SessionId,
        lifecycle: Arc<tokio::sync::Mutex<()>>,
    ) -> Option<SessionReservation<'_>> {
        let guard = Arc::clone(&lifecycle).lock_owned().await;
        self.lock()
            .get(id)
            .filter(|slot| Arc::ptr_eq(&slot.lifecycle, &lifecycle))
            .map(|_| SessionReservation {
                registry: self,
                id: id.clone(),
                _lifecycle: guard,
                remove_on_drop: false,
            })
    }

    /// Unpublishes a queue and keeps its slot until close has completed.
    pub(crate) async fn begin_close(&self, id: &SessionId) -> Option<SessionReservation<'_>> {
        let lifecycle = Arc::clone(&self.lock().get(id)?.lifecycle);
        let mut reservation = self.lock_existing(id, lifecycle).await?;
        let queue = {
            let mut slots = self.lock();
            let slot = slots.get_mut(id)?;
            let queue = slot.queue.take()?;
            slot.draining = Some(queue.drained.clone());
            queue
        };
        queue.cancellation.cancel();
        reservation.remove_on_drop = true;
        Some(reservation)
    }

    pub(super) fn route(
        &self,
        id: &SessionId,
        is_prompt: bool,
    ) -> Option<(mpsc::Sender<Request>, Option<Arc<CancellationToken>>)> {
        let mut slots = self.lock();
        let queue = slots.get_mut(id)?.queue.as_mut()?;
        let cancellation = is_prompt.then(|| {
            let token = Arc::new(queue.cancellation.child_token());
            queue.pending_prompts.retain(|weak| weak.strong_count() > 0);
            queue.pending_prompts.push(Arc::downgrade(&token));
            token
        });
        Some((queue.sender.clone(), cancellation))
    }

    /// Cancels prompt tokens which the reader has already issued for these sessions.
    pub(crate) fn cancel_pending(&self, targets: &[SessionId]) {
        let mut slots = self.lock();
        for id in targets {
            if let Some(queue) = slots.get_mut(id).and_then(|slot| slot.queue.as_mut()) {
                for token in queue
                    .pending_prompts
                    .drain(..)
                    .filter_map(|token| token.upgrade())
                {
                    token.cancel();
                }
            }
        }
    }

    pub(super) fn take_receivers(&self) -> Vec<SessionReceiver> {
        self.lock()
            .values_mut()
            .filter_map(|slot| slot.queue.as_mut()?.receiver.take())
            .collect()
    }

    pub(super) fn reap_closed(&self) {
        self.lock().retain(|_, slot| !slot.is_drained());
    }

    #[cfg(test)]
    pub(super) fn slot_count(&self) -> usize {
        self.lock().len()
    }
}

impl SessionSlot {
    fn is_drained(&self) -> bool {
        self.closed
            && self
                .draining
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
    }
}

impl SessionReservation<'_> {
    /// Publishes the session once its state is ready for requests.
    pub(crate) fn publish(&mut self, cancellation: &CancellationToken) {
        let mut slots = self.registry.lock();
        if let Some(slot) = slots.get_mut(&self.id) {
            slot.queue.get_or_insert_with(|| {
                let (sender, receiver) = mpsc::channel(SESSION_QUEUE_CAPACITY);
                let drained = CancellationToken::new();
                SessionQueue {
                    sender,
                    receiver: Some(SessionReceiver {
                        requests: receiver,
                        cancellation: cancellation.clone(),
                        drained: drained.clone().drop_guard(),
                    }),
                    drained,
                    cancellation: cancellation.clone(),
                    pending_prompts: Vec::new(),
                }
            });
            self.remove_on_drop = false;
        }
    }
}

impl Drop for SessionReservation<'_> {
    fn drop(&mut self) {
        if self.remove_on_drop {
            let mut slots = self.registry.lock();
            if let Some(slot) = slots.get_mut(&self.id) {
                slot.closed = true;
                if slot.draining.is_none() || slot.is_drained() {
                    slots.remove(&self.id);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_one_concurrent_reservation_can_claim_the_last_slot()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = SessionRegistry::default();
        let mut reserved = Vec::new();
        for n in 1..MAX_LOGICAL_SESSIONS {
            let id = SessionId::new(format!("occupied-{n}"))?;
            reserved.push(registry.reserve(&id).await.map_err(|error| error.message)?);
        }
        let first = SessionId::new("concurrent-a")?;
        let second = SessionId::new("concurrent-b")?;
        let (a, b) = tokio::join!(registry.reserve(&first), registry.reserve(&second));
        assert_ne!(a.is_ok(), b.is_ok());
        assert!(registry.take_receivers().is_empty());
        drop((a, b));
        assert!(registry.reserve(&first).await.is_ok());
        Ok(())
    }
}
