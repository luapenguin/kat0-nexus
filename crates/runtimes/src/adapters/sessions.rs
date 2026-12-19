// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded ownership of native subprocesses by logical session.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::session::SessionId;
use tokio::sync::{Mutex, watch};

// Keep capacity for native sessions when the MCP credential pool is full.
const MAX_NATIVE_SESSIONS: usize = 512;

#[derive(Debug)]
pub(super) struct SessionSlot<T, C> {
    pub(super) state: Mutex<Option<T>>,
    pub(super) control: StdMutex<C>,
    stopped: watch::Sender<bool>,
}

impl<T, C: Default> Default for SessionSlot<T, C> {
    fn default() -> Self {
        Self {
            state: Mutex::new(None),
            control: StdMutex::new(C::default()),
            stopped: watch::channel(false).0,
        }
    }
}

impl<T, C> SessionSlot<T, C> {
    fn stop(&self) {
        self.stopped.send_replace(true);
    }

    pub(super) async fn run<R>(
        &self,
        operation: impl Future<Output = Result<R, CoreError>>,
    ) -> Result<R, CoreError> {
        let mut stopped = self.stopped.subscribe();
        tokio::select! {
            biased;
            _ = stopped.wait_for(|stopped| *stopped) => {
                Err(CoreError::NativeSessionLost("native session was closed".to_owned()))
            }
            result = operation => result,
        }
    }

    pub(super) async fn take(&self) -> Option<T> {
        self.state.lock().await.take()
    }
}

type SlotMap<T, C> = HashMap<SessionId, Arc<SessionSlot<T, C>>>;

#[derive(Debug)]
pub(super) struct SessionSlots<T, C> {
    slots: StdMutex<Option<SlotMap<T, C>>>,
}

impl<T, C> Default for SessionSlots<T, C> {
    fn default() -> Self {
        Self {
            slots: StdMutex::new(Some(HashMap::new())),
        }
    }
}

impl<T, C: Default> SessionSlots<T, C> {
    pub(super) fn open(&self, id: SessionId) -> Result<Arc<SessionSlot<T, C>>, CoreError> {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        let slots = slots
            .as_mut()
            .ok_or_else(|| CoreError::NativeSessionLost("runtime was shut down".to_owned()))?;
        if let Some(existing) = slots.get(&id) {
            return Ok(Arc::clone(existing));
        }
        if slots.len() >= MAX_NATIVE_SESSIONS {
            return Err(CoreError::BudgetExceeded {
                requested: slots.len() + 1,
                limit: MAX_NATIVE_SESSIONS,
            });
        }
        let slot = Arc::new(SessionSlot::default());
        slots.insert(id, Arc::clone(&slot));
        Ok(slot)
    }
}

impl<T, C> SessionSlots<T, C> {
    pub(super) fn get(&self, id: &SessionId) -> Result<Arc<SessionSlot<T, C>>, CoreError> {
        self.slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(|slots| slots.get(id))
            .cloned()
            .ok_or_else(|| {
                CoreError::NativeSessionLost("native session has no local subprocess".to_owned())
            })
    }

    pub(super) fn discard_empty(&self, id: &SessionId, slot: &Arc<SessionSlot<T, C>>) {
        let Ok(state) = slot.state.try_lock() else {
            return;
        };
        if state.is_some() {
            return;
        }
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slots) = slots.as_mut()
            && slots
                .get(id)
                .is_some_and(|current| Arc::ptr_eq(current, slot))
        {
            slot.stop();
            slots.remove(id);
        }
    }

    pub(super) fn remove(&self, id: &SessionId) -> Option<Arc<SessionSlot<T, C>>> {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = slots.as_mut()?.remove(id)?;
        slot.stop();
        Some(slot)
    }

    pub(super) fn shutdown(&self) -> impl Iterator<Item = Arc<SessionSlot<T, C>>> {
        let slots = self
            .slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .unwrap_or_default();
        for slot in slots.values() {
            slot.stop();
        }
        slots.into_values()
    }
}
