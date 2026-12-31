// SPDX-License-Identifier: AGPL-3.0-only

//! Connection-level FIFO dispatch and the ACP reader's out-of-band control path.

#[cfg(test)]
mod tests;

#[cfg(test)]
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::{
    ERR_INVALID_PARAMS, InboundFrame, JsonRpcError, build_response_err, parse_frame,
};
use kat0_nexus_core::mcp::scrub_inbound_acp_line_for_trace;
use kat0_nexus_core::redaction::WireDirection;
use kat0_nexus_core::session::SessionId;
use kat0_nexus_runtimes::jsonrpc::read_bounded_line;
use serde_json::Value;
use tokio::io::AsyncBufRead;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

use super::AcpServer;
use super::config_and_cancel::{cancel_session, handle_workspace_revoke_notification};
use super::turn::handle_session_prompt;
use crate::outbound_rpc::OutboundClientRpc;

const REQUEST_QUEUE_CAPACITY: usize = 32;
const MAX_PROMPT_TASKS: usize = 128;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(2);
const DISPATCH_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);
const ERR_SERVER_BUSY: i64 = -32000;

struct Request {
    id: Value,
    method: String,
    params: Value,
    prompt_cancelled: Option<Arc<CancellationToken>>,
}

impl AcpServer {
    pub(super) async fn dispatch_connection<R: AsyncBufRead + Unpin>(
        &self,
        reader: R,
        out_tx: &mpsc::Sender<Value>,
        outbound_rpc: &OutboundClientRpc,
    ) {
        let _cancel_on_drop = self.state.cancellation.clone().drop_guard();
        let (request_tx, request_rx) = mpsc::channel(REQUEST_QUEUE_CAPACITY);
        let mut prompts = JoinSet::new();
        {
            let execute = self.execute_requests(request_rx, out_tx, &mut prompts);
            tokio::pin!(execute);
            tokio::select! {
                () = &mut execute => {}
                eof = self.read_requests(reader, request_tx, out_tx, outbound_rpc) => {
                    outbound_rpc.disconnect();
                    self.state.cancellation.cancel();
                    if eof && tokio::time::timeout(DISPATCH_DRAIN_TIMEOUT, &mut execute).await.is_err() {
                        tracing::debug!("ACP dispatch drain exceeded its deadline");
                    }
                }
            }
        }
        outbound_rpc.disconnect();
        self.state.cancellation.cancel();
        prompts.abort_all();
        while let Some(result) = prompts.join_next().await {
            self.report_prompt_join(result);
        }
    }

    async fn read_requests<R: AsyncBufRead + Unpin>(
        &self,
        mut reader: R,
        requests: mpsc::Sender<Request>,
        out_tx: &mpsc::Sender<Value>,
        outbound_rpc: &OutboundClientRpc,
    ) -> bool {
        loop {
            let frame = tokio::select! {
                () = out_tx.closed() => return false,
                frame = self.read_frame(&mut reader) => frame,
            };
            let sent = match frame {
                Ok(Some(InboundFrame::Request { id, method, params })) => {
                    let prompt_cancelled = if method == "session/prompt" {
                        let session_id = session_id(&params);
                        // Register under the session lock so cancellation sees either
                        // the queued token or a prompt arriving after the control action.
                        let sessions = self.state.sessions.lock().await;
                        let parent = session_id
                            .as_ref()
                            .and_then(|id| sessions.get(id))
                            .map_or(&self.state.cancellation, |session| &session.cancellation);
                        let token = Arc::new(parent.child_token());
                        {
                            let mut pending = self
                                .state
                                .pending_prompts
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner);
                            pending.retain(|(_, token)| token.strong_count() > 0);
                            pending.extend(session_id.map(|id| (id, Arc::downgrade(&token))));
                        }
                        Some(token)
                    } else {
                        None
                    };
                    match requests.try_send(Request {
                        id,
                        method,
                        params,
                        prompt_cancelled,
                    }) {
                        Ok(()) => true,
                        Err(mpsc::error::TrySendError::Full(req)) => {
                            send_reader_error(out_tx, req.id, &busy("ACP request queue is full"))
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => false,
                    }
                }
                Ok(Some(InboundFrame::Notification { method, params })) => {
                    match method.as_str() {
                        "session/cancel" => {
                            if let Some(id) = session_id(&params) {
                                let mut targets = self.state.subagents.descendants_of(&id);
                                targets.push(id);
                                if tokio::time::timeout(
                                    CONTROL_TIMEOUT,
                                    cancel_session(&self.state, &targets),
                                )
                                .await
                                .is_err()
                                {
                                    tracing::warn!("ACP cancellation exceeded its deadline");
                                    return false;
                                }
                            }
                        }
                        "_nexus/workspace/revoke" | "nexus/workspace/revoke" => {
                            if method == "nexus/workspace/revoke" {
                                tracing::warn!(
                                    "deprecated ACP extension notification 'nexus/workspace/revoke' received; use '_nexus/workspace/revoke'"
                                );
                            }
                            let revoke = async {
                                let _revoking = self.revocation.lock().await;
                                handle_workspace_revoke_notification(&self.state, params).await
                            };
                            match tokio::time::timeout(CONTROL_TIMEOUT, revoke).await {
                                Ok(true) => {}
                                Ok(false) => return false,
                                Err(_) => {
                                    tracing::warn!(
                                        "ACP workspace revocation exceeded its deadline"
                                    );
                                    return false;
                                }
                            }
                        }
                        _ => {}
                    }
                    true
                }
                Ok(Some(InboundFrame::Response { id, result, error })) => {
                    outbound_rpc.resolve_response(id, result, error);
                    true
                }
                Ok(None) => return true,
                Err(error) => send_reader_error(out_tx, Value::Null, &error),
            };
            if !sent {
                return false;
            }
        }
    }

    async fn read_frame<R: AsyncBufRead + Unpin>(
        &self,
        reader: &mut R,
    ) -> Result<Option<InboundFrame>, JsonRpcError> {
        loop {
            let line = match read_bounded_line(reader, self.state.config.limits).await {
                Ok(Some(line)) if line.trim().is_empty() => continue,
                Ok(Some(line)) => line,
                Ok(None) => return Ok(None),
                Err(CoreError::BudgetExceeded { requested, limit }) => {
                    return Err(JsonRpcError::new(
                        ERR_INVALID_PARAMS,
                        format!("ACP frame size {requested} exceeds limit {limit}"),
                    ));
                }
                Err(err) => {
                    tracing::error!("ACP read error: {err}");
                    return Ok(None);
                }
            };
            if self.tracer.is_enabled() || self.tracer.has_sink() {
                let scrubbed = scrub_inbound_acp_line_for_trace(&line);
                if let Some(trace_line) =
                    self.tracer
                        .format_frame("acp", WireDirection::Inbound, &scrubbed)
                {
                    eprintln!("{trace_line}");
                }
            }
            return parse_frame(&line).map(Some);
        }
    }

    async fn execute_requests(
        &self,
        mut requests: mpsc::Receiver<Request>,
        out_tx: &mpsc::Sender<Value>,
        prompts: &mut JoinSet<()>,
    ) {
        loop {
            while let Some(result) = prompts.try_join_next() {
                self.report_prompt_join(result);
            }
            #[cfg(test)]
            self.prompt_task_peak
                .fetch_max(prompts.len(), Ordering::Relaxed);
            let request = tokio::select! {
                request = requests.recv() => request,
                Some(result) = prompts.join_next(), if !prompts.is_empty() => {
                    self.report_prompt_join(result);
                    continue;
                }
            };
            let Some(Request {
                id,
                method,
                params,
                prompt_cancelled,
            }) = request
            else {
                while let Some(result) = prompts.join_next().await {
                    self.report_prompt_join(result);
                }
                return;
            };

            // A revocation already underway must be visible before starting the next request.
            drop(self.revocation.lock().await);
            if let Some(cancelled) = prompt_cancelled {
                if prompts.len() >= MAX_PROMPT_TASKS {
                    let frame = build_response_err(id, &busy("too many outstanding ACP prompts"));
                    if out_tx.send(frame).await.is_err() {
                        return;
                    }
                    continue;
                }
                let state = Arc::clone(&self.state);
                let tx = out_tx.clone();
                let (registered, registration) = oneshot::channel();
                prompts.spawn(handle_session_prompt(
                    state, tx, id, params, registered, cancelled,
                ));
                // Order the reservation with other session requests while the turn
                // itself remains under the existing per-session supervisor.
                let _ = registration.await;
                continue;
            }
            let (response, notifications) =
                self.handle_sync_request(out_tx, id, &method, params).await;
            if out_tx.send(response).await.is_err() {
                return;
            }
            for notification in notifications {
                if out_tx.send(notification).await.is_err() {
                    return;
                }
            }
        }
    }

    fn report_prompt_join(&self, result: Result<(), tokio::task::JoinError>) {
        if let Err(err) = result
            && !err.is_cancelled()
        {
            tracing::warn!(error = %self.state.redactor.redact(&err.to_string()), "ACP prompt task failed to join");
        }
    }
}

fn session_id(params: &Value) -> Option<SessionId> {
    SessionId::new(params.get("sessionId")?.as_str()?).ok()
}

fn busy(message: &str) -> JsonRpcError {
    JsonRpcError::new(ERR_SERVER_BUSY, message)
}

fn send_reader_error(out_tx: &mpsc::Sender<Value>, id: Value, error: &JsonRpcError) -> bool {
    // A client that stopped consuming stdout must not stall the input path.
    out_tx.try_send(build_response_err(id, error)).is_ok()
}
