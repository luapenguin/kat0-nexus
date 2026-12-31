// SPDX-License-Identifier: AGPL-3.0-only

//! Global and per-session FIFO dispatch and the ACP reader's out-of-band control path.

mod registry;
mod session_queue;
#[cfg(test)]
mod tests;

use registry::MAX_LOGICAL_SESSIONS;
pub(super) use registry::SessionRegistry;

use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::{
    ERR_INVALID_PARAMS, InboundFrame, JsonRpcError, build_response_err, build_response_ok,
    parse_frame,
};
use kat0_nexus_core::mcp::scrub_inbound_acp_line_for_trace;
use kat0_nexus_core::redaction::WireDirection;
use kat0_nexus_core::session::SessionId;
use kat0_nexus_runtimes::jsonrpc::read_bounded_line;
use serde_json::Value;
use tokio::io::AsyncBufRead;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;

use super::AcpServer;
use super::config_and_cancel::{cancel_session, handle_workspace_revoke_notification};
use crate::outbound_rpc::OutboundClientRpc;
use session_queue::{SessionDispatcher, send_response};

const REQUEST_QUEUE_CAPACITY: usize = 32;
const SESSION_QUEUE_CAPACITY: usize = 8;
const MAX_PROMPT_PERMITS: u32 = 128;
const MAX_PROMPT_TASKS: usize = MAX_PROMPT_PERMITS as usize;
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
        let mut queues = JoinSet::new();
        let dispatcher = SessionDispatcher {
            state: Arc::clone(&self.state),
            out_tx: out_tx.clone(),
            prompt_slots: Arc::new(Semaphore::new(MAX_PROMPT_TASKS)),
        };
        let deadline = {
            let execute = self.execute_global(request_rx, &dispatcher, &mut queues);
            tokio::pin!(execute);
            let reader_finished = tokio::select! {
                () = &mut execute => false,
                eof = self.read_requests(reader, request_tx, out_tx, outbound_rpc) => eof,
            };
            outbound_rpc.disconnect();
            self.state.cancellation.cancel();
            let deadline = tokio::time::Instant::now() + DISPATCH_DRAIN_TIMEOUT;
            if reader_finished {
                let _ = tokio::time::timeout_at(deadline, &mut execute).await;
            }
            deadline
        };
        if tokio::time::timeout_at(deadline, async {
            while let Some(result) = queues.join_next().await {
                dispatcher.report_join(result);
            }
        })
        .await
        .is_err()
        {
            tracing::debug!("ACP dispatch drain exceeded its deadline");
        }
        queues.shutdown().await;
        // An aborted consumer drops its prompt JoinSet and requests abort of all
        // its turns. Wait, within a bound, for those futures to be dropped
        // before store shutdown.
        if tokio::time::timeout(
            DISPATCH_DRAIN_TIMEOUT,
            dispatcher.prompt_slots.acquire_many(MAX_PROMPT_PERMITS),
        )
        .await
        .is_err()
        {
            tracing::debug!("ACP prompt tasks exceeded their drain deadline");
        }
        self.state.session_registry.clear();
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
                    self.route_request(&requests, out_tx, id, method, params)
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
                                let _revoking = self.state.revocation.lock().await;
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

    fn route_request(
        &self,
        global: &mpsc::Sender<Request>,
        out_tx: &mpsc::Sender<Value>,
        id: Value,
        method: String,
        params: Value,
    ) -> bool {
        let is_prompt = method == "session/prompt";
        let (destination, prompt_cancelled) = if is_session_request(&method) {
            let Some(session_id) = session_id(&params) else {
                return send_reader_error(out_tx, id, &invalid_session_id(&params));
            };
            // Unknown sessions are answered by the global consumer, which can wait for stdout.
            self.state
                .session_registry
                .route(&session_id, is_prompt)
                .unwrap_or_else(|| (global.clone(), None))
        } else {
            (global.clone(), None)
        };
        match destination.try_send(Request {
            id,
            method,
            params,
            prompt_cancelled,
        }) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(req)) => {
                send_reader_error(out_tx, req.id, &busy("ACP request queue is full"))
            }
            Err(mpsc::error::TrySendError::Closed(req)) if is_session_request(&req.method) => {
                // The consumer retired between routing and sending.
                match global.try_send(Request {
                    prompt_cancelled: None,
                    ..req
                }) {
                    Ok(()) => true,
                    Err(mpsc::error::TrySendError::Full(req)) => {
                        send_reader_error(out_tx, req.id, &busy("ACP request queue is full"))
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => false,
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    async fn execute_global(
        &self,
        mut requests: mpsc::Receiver<Request>,
        dispatcher: &SessionDispatcher,
        queues: &mut JoinSet<()>,
    ) {
        dispatcher.start_queues(queues).await;
        loop {
            let request = tokio::select! {
                biased;
                () = self.state.cancellation.cancelled() => return,
                Some(result) = queues.join_next(), if !queues.is_empty() => {
                    dispatcher.report_join(result);
                    self.state.session_registry.reap_closed();
                    continue;
                }
                request = requests.recv() => request,
            };
            let Some(request) = request else {
                return;
            };
            drop(self.state.revocation.lock().await);
            if self.state.cancellation.is_cancelled() {
                return;
            }
            if is_session_request(&request.method)
                && let Some(session) = session_id(&request.params)
            {
                // The reader only sends session requests here once their queue is gone.
                let reply = closed_session_reply(request.id, &request.method, &session);
                if dispatcher.out_tx.send(reply).await.is_err() {
                    return;
                }
                continue;
            }
            let (response, notifications) = Self::handle_sync_request(
                &self.state,
                &dispatcher.out_tx,
                request.id,
                &request.method,
                request.params,
                None,
            )
            .await;
            if matches!(
                request.method.as_str(),
                "session/new"
                    | "session/load"
                    | "session/resume"
                    | "session/fork"
                    | "_nexus/subagent/spawn"
            ) {
                dispatcher.start_queues(queues).await;
            }
            if !send_response(&dispatcher.out_tx, response, notifications).await {
                return;
            }
        }
    }
}

fn is_session_request(method: &str) -> bool {
    matches!(
        method,
        "session/prompt"
            | "session/set_title"
            | "session/set_config_option"
            | "session/set_mode"
            | "session/close"
    )
}

fn invalid_session_id(params: &Value) -> JsonRpcError {
    match params.get("sessionId").and_then(Value::as_str) {
        Some(id) => match SessionId::new(id) {
            Ok(_) => JsonRpcError::new(ERR_INVALID_PARAMS, "invalid sessionId"),
            Err(err) => JsonRpcError::new(ERR_INVALID_PARAMS, err.to_string()),
        },
        None => JsonRpcError::new(ERR_INVALID_PARAMS, "missing string 'sessionId'"),
    }
}

fn closed_session_reply(id: Value, method: &str, session: &SessionId) -> Value {
    if method == "session/close" {
        build_response_ok(id, serde_json::json!({}))
    } else {
        build_response_err(
            id,
            &JsonRpcError::new(ERR_INVALID_PARAMS, format!("unknown sessionId '{session}'")),
        )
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
