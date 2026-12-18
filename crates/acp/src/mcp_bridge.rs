// SPDX-License-Identifier: AGPL-3.0-only

//! Correlated ACP bridge connecting `kat0-nexus-mcp`'s local broker to the
//! frontend ACP stream (`session/request_permission` for `Ask` escalations and
//! redacted `Event Store` recording for authorized MCP tool calls/results).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError, RwLock as StdRwLock};
use std::time::Duration;

use agent_client_protocol::v1::schema::{
    PermissionOption, PermissionOptionId, PermissionOptionKind, RequestPermissionOutcome,
    RequestPermissionRequest, RequestPermissionResponse, SessionId as AcpSessionId, ToolCallId,
    ToolCallStatus, ToolCallUpdate, ToolCallUpdateFields, ToolKind,
};
use kat0_nexus_core::config::PayloadLimits;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::{JsonRpcError, build_request};
use kat0_nexus_core::redaction::SharedRedactor;
use kat0_nexus_core::runtime::BoxFuture;
use kat0_nexus_core::session::{Criticality, EventKind, PayloadBlob, RuntimeId, SessionId, TurnId};
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_core::traits::NewSessionEvent;
use kat0_nexus_mcp::{
    McpApprovalOutcome, McpApprovalRequest, McpPermissionPrompter, ToolEventRecorder,
};
use kat0_nexus_store::AsyncSqliteStore;
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};

const PERMISSION_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// Active session/turn attribution used when correlating MCP broker callbacks
/// back to the currently executing ACP session and Event Store.
#[derive(Debug, Clone)]
pub(crate) struct ActiveTurnAttribution {
    pub(crate) session_id: SessionId,
    pub(crate) turn_id: TurnId,
    pub(crate) runtime_id: RuntimeId,
    pub(crate) model_id: Option<String>,
}

/// Shared outbound-request registry for server -> client ACP RPCs such as
/// `session/request_permission`.
#[derive(Debug)]
pub(crate) struct OutboundClientRpc {
    out_tx: mpsc::Sender<Value>,
    next_id: AtomicU64,
    pending: StdMutex<HashMap<u64, oneshot::Sender<Result<Value, JsonRpcError>>>>,
}

struct PendingRequestGuard<'a> {
    pending: &'a StdMutex<HashMap<u64, oneshot::Sender<Result<Value, JsonRpcError>>>>,
    id: u64,
}

impl Drop for PendingRequestGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        guard.remove(&self.id);
    }
}

impl OutboundClientRpc {
    pub(crate) fn new(out_tx: mpsc::Sender<Value>) -> Self {
        Self {
            out_tx,
            next_id: AtomicU64::new(1),
            pending: StdMutex::new(HashMap::new()),
        }
    }

    pub(crate) async fn send_request(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, CoreError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            guard.insert(id, tx);
        }
        // RAII guard ensures `id` is evicted even if this future is cancelled via `tokio::select!`.
        let _cleanup = PendingRequestGuard {
            pending: &self.pending,
            id,
        };

        let frame = build_request(id, method, params);
        if self.out_tx.send(frame).await.is_err() {
            return Err(CoreError::Runtime(
                "ACP outbound channel closed before sending permission request".to_owned(),
            ));
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(Ok(val))) => Ok(val),
            Ok(Ok(Err(rpc_err))) => Err(CoreError::PermissionDenied(format!(
                "ACP client rejected {method}: {}",
                rpc_err.message
            ))),
            Ok(Err(_)) => Err(CoreError::PermissionDenied(
                "ACP client disconnected while awaiting permission response".to_owned(),
            )),
            Err(_) => Err(CoreError::PermissionDenied(format!(
                "ACP {method} timed out after {}s",
                timeout.as_secs()
            ))),
        }
    }

    #[cfg(test)]
    pub(crate) fn pending_len(&self) -> usize {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    pub(crate) async fn resolve_response(
        &self,
        id: Value,
        result: Option<Value>,
        error: Option<JsonRpcError>,
    ) {
        let Some(num_id) = id.as_u64() else {
            return;
        };
        let waiter = {
            let mut guard = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            guard.remove(&num_id)
        };
        if let Some(tx) = waiter {
            let outcome = match error {
                Some(err) => Err(err),
                None => Ok(result.unwrap_or(Value::Null)),
            };
            let _ = tx.send(outcome);
        }
    }
}

/// Bridges MCP broker `Ask` decisions to ACP `session/request_permission`
/// correlated with the currently active logical session.
pub(crate) struct AcpMcpPrompter {
    rpc: Arc<OutboundClientRpc>,
    active: Arc<StdRwLock<Option<ActiveTurnAttribution>>>,
    call_seq: AtomicU64,
}

impl AcpMcpPrompter {
    pub(crate) fn new(
        rpc: Arc<OutboundClientRpc>,
        active: Arc<StdRwLock<Option<ActiveTurnAttribution>>>,
    ) -> Self {
        Self {
            rpc,
            active,
            call_seq: AtomicU64::new(1),
        }
    }
}

impl McpPermissionPrompter for AcpMcpPrompter {
    fn request_approval(
        &self,
        request: McpApprovalRequest,
    ) -> BoxFuture<'_, Result<McpApprovalOutcome, CoreError>> {
        Box::pin(async move {
            let Some(attr) = self
                .active
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
            else {
                return Ok(McpApprovalOutcome::Deny);
            };

            let seq = self.call_seq.fetch_add(1, Ordering::Relaxed);
            let title = format!(
                "MCP tool '{}' (local server '{}')",
                request.tool_name, request.server_name
            );
            let fields = ToolCallUpdateFields::new()
                .title(title)
                .kind(ToolKind::Other)
                .status(ToolCallStatus::Pending)
                .raw_input(Value::String(request.redacted_arguments));
            let tool_call = ToolCallUpdate::new(ToolCallId::new(format!("mcp-call-{seq}")), fields);

            let options = vec![
                PermissionOption::new(
                    PermissionOptionId::new("allow_once"),
                    "Allow once",
                    PermissionOptionKind::AllowOnce,
                ),
                PermissionOption::new(
                    PermissionOptionId::new("allow_always"),
                    "Allow for this workspace",
                    PermissionOptionKind::AllowAlways,
                ),
                PermissionOption::new(
                    PermissionOptionId::new("reject_once"),
                    "Deny",
                    PermissionOptionKind::RejectOnce,
                ),
            ];

            let acp_req = RequestPermissionRequest::new(
                AcpSessionId::new(attr.session_id.as_str()),
                tool_call,
                options,
            );
            let params = serde_json::to_value(&acp_req).map_err(|err| {
                CoreError::Runtime(format!(
                    "failed to serialize session/request_permission: {err}"
                ))
            })?;

            let raw_resp = match self
                .rpc
                .send_request(
                    "session/request_permission",
                    params,
                    PERMISSION_REQUEST_TIMEOUT,
                )
                .await
            {
                Ok(val) => val,
                Err(_) => return Ok(McpApprovalOutcome::Deny),
            };

            let Ok(parsed) = serde_json::from_value::<RequestPermissionResponse>(raw_resp) else {
                return Ok(McpApprovalOutcome::Deny);
            };

            let outcome = match parsed.outcome {
                RequestPermissionOutcome::Selected(sel) => match sel.option_id.0.as_ref() {
                    "allow_always" => McpApprovalOutcome::AllowPersistent,
                    "allow_once" => McpApprovalOutcome::AllowOnce,
                    _ => McpApprovalOutcome::Deny,
                },
                RequestPermissionOutcome::Cancelled | _ => McpApprovalOutcome::Deny,
            };
            Ok(outcome)
        })
    }
}

/// Records authorized MCP tool calls and redacted untrusted results into the
/// shared SQLite `Event Store`, spilling oversized outputs to `payload_blobs`.
pub(crate) struct AcpMcpEventRecorder {
    store: AsyncSqliteStore,
    redactor: SharedRedactor,
    limits: PayloadLimits,
    active: Arc<StdRwLock<Option<ActiveTurnAttribution>>>,
}

impl AcpMcpEventRecorder {
    pub(crate) fn new(
        store: AsyncSqliteStore,
        redactor: SharedRedactor,
        limits: PayloadLimits,
        active: Arc<StdRwLock<Option<ActiveTurnAttribution>>>,
    ) -> Self {
        Self {
            store,
            redactor,
            limits,
            active,
        }
    }
}

impl ToolEventRecorder for AcpMcpEventRecorder {
    fn record_tool_exchange(
        &self,
        server_name: String,
        tool_name: String,
        redacted_args: String,
        framed_output: String,
        is_error: bool,
    ) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let Some(attr) = self
                .active
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
            else {
                return;
            };

            let call_text = self.redactor.redact(&format!(
                "mcp_call server={server_name} tool={tool_name} args={redacted_args}"
            ));
            if let Err(err) = self
                .store
                .append_event(NewSessionEvent {
                    session_id: attr.session_id.clone(),
                    turn_id: attr.turn_id.clone(),
                    runtime_id: attr.runtime_id.clone(),
                    model_id: attr.model_id.clone(),
                    kind: EventKind::ToolCall,
                    criticality: Criticality::Compressible,
                    content: call_text,
                    created_at_ms: now_epoch_ms(),
                })
                .await
            {
                tracing::warn!(
                    "failed to record MCP ToolCall event for '{server_name}/{tool_name}': {}",
                    self.redactor.redact(&err.to_string())
                );
            }

            let safe_output = self.redactor.redact(&framed_output);
            let stored_output = if safe_output.len() > self.limits.max_tool_output_bytes {
                let blob = PayloadBlob::from_bytes(safe_output.as_bytes().to_vec(), now_epoch_ms());
                let hash = blob.blob_hash.clone();
                if self.store.put_payload_blob(blob).await.is_ok() {
                    let preview =
                        truncate_utf8(&safe_output, self.limits.max_tool_output_bytes.min(256));
                    format!("{preview}...\n[payload_ref:{}]", hash.as_str())
                } else {
                    truncate_utf8(&safe_output, self.limits.max_tool_output_bytes).to_owned()
                }
            } else {
                safe_output
            };

            if let Err(err) = self
                .store
                .append_event(NewSessionEvent {
                    session_id: attr.session_id,
                    turn_id: attr.turn_id,
                    runtime_id: attr.runtime_id,
                    model_id: attr.model_id,
                    kind: EventKind::ToolResult,
                    criticality: if is_error {
                        Criticality::Critical
                    } else {
                        Criticality::Compressible
                    },
                    content: stored_output,
                    created_at_ms: now_epoch_ms(),
                })
                .await
            {
                tracing::warn!(
                    "failed to record MCP ToolResult event for '{server_name}/{tool_name}': {}",
                    self.redactor.redact(&err.to_string())
                );
            }
        })
    }
}

fn truncate_utf8(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn outbound_client_rpc_cleans_up_pending_entry_on_select_cancellation()
    -> Result<(), Box<dyn std::error::Error>> {
        let (tx, mut rx) = mpsc::channel::<Value>(8);
        let rpc = Arc::new(OutboundClientRpc::new(tx));

        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        let rpc_clone = Arc::clone(&rpc);
        let task = tokio::spawn(async move {
            tokio::select! {
                res = rpc_clone.send_request("elicitation/create", serde_json::json!({}), Duration::from_secs(30)) => res,
                _ = cancel_rx => Err(CoreError::PermissionDenied("cancelled".to_owned())),
            }
        });

        // Wait until the outbound request frame is actually enqueued so `pending` holds the entry.
        let frame = rx.recv().await.ok_or("expected outbound request frame")?;
        assert_eq!(frame["method"], "elicitation/create");
        assert_eq!(rpc.pending_len(), 1);

        let _ = cancel_tx.send(());
        let outcome = task.await?;
        assert!(outcome.is_err());
        assert_eq!(rpc.pending_len(), 0);
        Ok(())
    }
}
