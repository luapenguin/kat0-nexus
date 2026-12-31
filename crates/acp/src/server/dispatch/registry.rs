// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded admission and routing for logical ACP sessions.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use kat0_nexus_core::jsonrpc::JsonRpcError;
use kat0_nexus_core::session::SessionId;
use tokio::sync::{OwnedMutexGuard, mpsc};
use tokio_util::sync::{CancellationToken, DropGuard};

use super::super::state::{ActiveTurn, LogicalSessionState};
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
    state: Arc<Mutex<LogicalSessionState>>,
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
    pub(crate) async fn begin_close(
        &self,
        id: &SessionId,
    ) -> Option<(SessionReservation<'_>, Option<ActiveTurn>)> {
        let lifecycle = Arc::clone(&self.lock().get(id)?.lifecycle);
        let mut reservation = self.lock_existing(id, lifecycle).await?;
        let active = {
            let mut slots = self.lock();
            let slot = slots.get_mut(id)?;
            let queue = slot.queue.take()?;
            slot.draining = Some(queue.drained.clone());
            let mut state = queue.state.lock().unwrap_or_else(PoisonError::into_inner);
            queue.cancellation.cancel();
            state.lifecycle.mark_cancelling();
            state.queued_prompts.clear();
            let active = state.active_turn.take();
            if let Some(turn) = &active {
                turn.cancelled.cancel();
            }
            active
        };
        reservation.remove_on_drop = true;
        Some((reservation, active))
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

    /// Reads or updates one open session. The callback must perform only synchronous work.
    pub(crate) fn with_session<R>(
        &self,
        id: &SessionId,
        access: impl FnOnce(&mut LogicalSessionState) -> R,
    ) -> Option<R> {
        let state = Arc::clone(&self.lock().get(id)?.queue.as_ref()?.state);
        let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.cancellation.is_cancelled() {
            return None;
        }
        Some(access(&mut state))
    }

    /// Returns a snapshot of open session identifiers.
    pub(crate) fn ids(&self) -> Vec<SessionId> {
        self.lock()
            .iter()
            .filter(|(_, slot)| slot.queue.is_some())
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Cancels reader-issued prompts and mutates turn state as one transition.
    pub(crate) fn cancel_work<R>(
        &self,
        id: &SessionId,
        cancel: impl FnOnce(&mut LogicalSessionState) -> R,
    ) -> Option<R> {
        let mut slots = self.lock();
        let queue = slots.get_mut(id)?.queue.as_mut()?;
        let session = Arc::clone(&queue.state);
        let mut state = session.lock().unwrap_or_else(PoisonError::into_inner);
        for token in queue
            .pending_prompts
            .drain(..)
            .filter_map(|token| token.upgrade())
        {
            token.cancel();
        }
        drop(slots);
        Some(cancel(&mut state))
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

    pub(super) fn clear(&self) {
        self.lock().clear();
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
    /// Opens a reserved session or updates its existing state before routing requests to it.
    pub(crate) fn publish<R>(
        &mut self,
        initial: impl FnOnce() -> LogicalSessionState,
        update: impl FnOnce(&mut LogicalSessionState) -> R,
    ) -> Result<R, JsonRpcError> {
        let existing = self
            .registry
            .lock()
            .get(&self.id)
            .and_then(|slot| slot.queue.as_ref())
            .map(|queue| Arc::clone(&queue.state));
        if let Some(existing) = existing {
            return Ok(update(
                &mut existing.lock().unwrap_or_else(PoisonError::into_inner),
            ));
        }
        // Prepare the initial state before publishing its sender. The reservation
        // owns this slot until both are ready.
        let mut state = initial();
        let result = update(&mut state);
        let cancellation = state.cancellation.clone();
        let (sender, receiver) = mpsc::channel(SESSION_QUEUE_CAPACITY);
        let drained = CancellationToken::new();
        let queue = SessionQueue {
            state: Arc::new(Mutex::new(state)),
            sender,
            receiver: Some(SessionReceiver {
                requests: receiver,
                cancellation: cancellation.clone(),
                drained: drained.clone().drop_guard(),
            }),
            drained,
            cancellation,
            pending_prompts: Vec::new(),
        };
        let mut slots = self.registry.lock();
        let slot = slots
            .get_mut(&self.id)
            .ok_or_else(|| busy("session reservation expired"))?;
        slot.queue = Some(queue);
        self.remove_on_drop = false;
        Ok(result)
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
