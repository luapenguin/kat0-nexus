// SPDX-License-Identifier: AGPL-3.0-only

//! Bind permission dialogs only to unambiguous, dispatched starts in this attempt.

#[cfg(test)]
mod tests;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use kat0_nexus_core::session::{RuntimeId, SessionId};

use super::TurnEventForwarder;
use crate::terminal_stream::activity_id_is_bounded;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ToolState {
    Started(u64),
    // An update without a start or two starts sharing a wire ID.
    Uncorrelated,
    Closed,
}

struct AttemptCards {
    session: SessionId,
    runtime: RuntimeId,
    sink: Arc<Mutex<TurnEventForwarder>>,
}

tokio::task_local! {
    static CARDS: AttemptCards;
}

pub(in crate::server::turn) async fn with_permission_cards<F: Future>(
    session: &SessionId,
    runtime: &RuntimeId,
    sink: Arc<Mutex<TurnEventForwarder>>,
    turn: F,
) -> F::Output {
    CARDS
        .scope(
            AttemptCards {
                session: session.clone(),
                runtime: runtime.clone(),
                sink,
            },
            turn,
        )
        .await
}

/// Returns the wire ID and whether the permission RPC owns its terminal update.
pub(crate) fn permission_card(
    session: &SessionId,
    runtime: &RuntimeId,
    candidate: Option<&str>,
    sequence: &AtomicU64,
) -> (String, bool) {
    let synthetic = || format!("ws-escalate-{}", sequence.fetch_add(1, Ordering::Relaxed));
    CARDS
        .try_with(|attempt| {
            let sink = attempt.sink.lock().unwrap_or_else(PoisonError::into_inner);
            if &attempt.session == session
                && &attempt.runtime == runtime
                && !sink.finished
                && let Some(id) = candidate
                && !id.trim().is_empty()
                && activity_id_is_bounded(id)
                && !id.chars().any(char::is_control)
                && !id.contains("[REDACTED]")
                && let Some(ToolState::Started(position)) = sink.tools.get(id)
                && sink.outbox.dispatched(*position)
            {
                return (id.to_owned(), false);
            }
            // A child can choose an ID resembling a generated one. Skip occupied
            // IDs even for closed or ambiguous cards. The map is bounded.
            let mut id = synthetic();
            while candidate == Some(id.as_str()) || sink.tools.contains_key(&id) {
                id = synthetic();
            }
            (id, true)
        })
        .unwrap_or_else(|_| (synthetic(), true))
}
