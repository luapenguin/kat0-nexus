// SPDX-License-Identifier: AGPL-3.0-only

//! FIFO consumers and the connection-wide prompt execution budget.

use tokio::sync::oneshot;

use super::super::ServerState;
use super::super::turn::handle_session_prompt;
use super::registry::SessionReceiver;
use super::{
    AcpServer, Arc, JoinSet, Request, Semaphore, Value, build_response_err, busy,
    closed_session_reply, mpsc, session_id,
};

#[derive(Clone)]
pub(super) struct SessionDispatcher {
    pub(super) state: Arc<ServerState>,
    pub(super) out_tx: mpsc::Sender<Value>,
    pub(super) prompt_slots: Arc<Semaphore>,
}

impl SessionDispatcher {
    pub(super) async fn start_queues(&self, queues: &mut JoinSet<()>) {
        for receiver in self.state.session_registry.take_receivers() {
            while let Some(result) = queues.try_join_next() {
                self.report_join(result);
            }
            // A retired consumer can still be finishing a response.
            if queues.len() >= super::MAX_LOGICAL_SESSIONS
                && let Some(result) = queues.join_next().await
            {
                self.report_join(result);
            }
            queues.spawn(self.clone().run(receiver));
        }
    }

    async fn run(self, receiver: SessionReceiver) {
        let SessionReceiver {
            mut requests,
            cancellation,
            drained: _drained,
        } = receiver;
        let mut prompts = JoinSet::new();
        let connection = &self.state.cancellation;
        loop {
            let request = tokio::select! {
                biased;
                () = cancellation.cancelled() => break,
                Some(result) = prompts.join_next(), if !prompts.is_empty() => {
                    self.report_join(result);
                    continue;
                }
                request = requests.recv() => request,
            };
            let Some(request) = request else {
                break;
            };

            // This is a barrier with work already in progress, not a lock on execution.
            tokio::select! {
                biased;
                () = cancellation.cancelled() => {
                    self.retired_request(request).await;
                    break;
                }
                guard = self.state.revocation.lock() => drop(guard),
            }
            let Request {
                id,
                method,
                params,
                prompt_cancelled,
            } = request;
            if let Some(cancelled) = prompt_cancelled {
                let Ok(permit) = Arc::clone(&self.prompt_slots).try_acquire_owned() else {
                    let frame = build_response_err(id, &busy("too many outstanding ACP prompts"));
                    if self.out_tx.send(frame).await.is_err() {
                        break;
                    }
                    continue;
                };
                #[cfg(test)]
                self.state.prompt_task_peak.fetch_max(
                    super::MAX_PROMPT_TASKS - self.prompt_slots.available_permits(),
                    super::Ordering::Relaxed,
                );
                let (registered, registration) = oneshot::channel();
                let state = Arc::clone(&self.state);
                let out_tx = self.out_tx.clone();
                prompts.spawn(async move {
                    let _permit = permit;
                    handle_session_prompt(state, out_tx, id, params, registered, cancelled).await;
                });
                // A subsequent config mutation or close must see the prompt's reservation.
                tokio::select! {
                    _ = registration => {}
                    () = cancellation.cancelled() => break,
                }
            } else {
                // Close retires its own queue while producing a response.
                let session = session_id(&params);
                let handle = AcpServer::handle_sync_request(
                    &self.state,
                    &self.out_tx,
                    id.clone(),
                    &method,
                    params,
                    Some(&cancellation),
                );
                let (response, notifications) = if method == "session/close" {
                    handle.await
                } else {
                    tokio::select! {
                        biased;
                        () = cancellation.cancelled() => {
                            if !connection.is_cancelled()
                                && let Some(session) = session
                            {
                                let _ = self.out_tx.send(closed_session_reply(id, &method, &session)).await;
                            }
                            break;
                        }
                        result = handle => result,
                    }
                };
                if !send_response(&self.out_tx, response, notifications).await {
                    break;
                }
            }
        }

        requests.close();
        if !connection.is_cancelled() {
            while let Some(request) = requests.recv().await {
                self.retired_request(request).await;
            }
        }
        while let Some(result) = prompts.join_next().await {
            self.report_join(result);
        }
    }

    async fn retired_request(&self, request: Request) {
        if !self.state.cancellation.is_cancelled()
            && let Some(session) = session_id(&request.params)
        {
            let frame = closed_session_reply(request.id, &request.method, &session);
            let _ = self.out_tx.send(frame).await;
        }
    }

    pub(super) fn report_join(&self, result: Result<(), tokio::task::JoinError>) {
        if let Err(err) = result
            && !err.is_cancelled()
        {
            tracing::warn!(error = %self.state.redactor.redact(&err.to_string()), "ACP dispatch task failed to join");
        }
    }
}

pub(super) async fn send_response(
    out_tx: &mpsc::Sender<Value>,
    response: Value,
    notifications: Vec<Value>,
) -> bool {
    if out_tx.send(response).await.is_err() {
        return false;
    }
    for notification in notifications {
        if out_tx.send(notification).await.is_err() {
            return false;
        }
    }
    true
}
