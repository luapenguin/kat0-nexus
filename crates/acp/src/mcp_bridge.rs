// SPDX-License-Identifier: AGPL-3.0-only

//! Correlated ACP bridge connecting `kat0-nexus-mcp`'s local broker to the
//! frontend ACP stream (`session/request_permission` for `Ask` escalations and
//! redacted `Event Store` recording for authorized MCP tool calls/results).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError, Weak};
use std::time::Duration;

use agent_client_protocol::v1::schema::{
    PermissionOption, PermissionOptionId, PermissionOptionKind, RequestPermissionOutcome,
    RequestPermissionRequest, RequestPermissionResponse, SessionId as AcpSessionId, ToolCallId,
    ToolCallStatus, ToolCallUpdate, ToolCallUpdateFields, ToolKind,
};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::{JsonRpcError, build_notification, build_request};
use kat0_nexus_core::mcp::format_untrusted_mcp_output;
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, PermissionAuditRecord, SessionPermissionMode,
};
use kat0_nexus_core::redaction::{REDACT_BLOCKING_THRESHOLD_BYTES, SharedRedactor};
use kat0_nexus_core::runtime::BoxFuture;
use kat0_nexus_core::session::{ContentHash, Criticality, EventKind};
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_core::traits::{McpSessionIdentity, McpTurnContext, NewSessionEvent};
use kat0_nexus_mcp::{
    MAX_MCP_INLINE_BYTES, MAX_MCP_PREVIEW_BYTES, McpApprovalOutcome, McpApprovalRequest,
    McpPermissionPrompter, ToolEventRecorder,
};
use kat0_nexus_store::AsyncSqliteStore;
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};

use tokio::time::{Instant, timeout_at};

use crate::payload_spill::spill_output;
use crate::server::{ServerState, TurnLifecycle};

type PendingRequests = HashMap<u64, oneshot::Sender<Result<Value, JsonRpcError>>>;

/// Shared outbound-request registry for server -> client ACP RPCs such as
/// `session/request_permission`.
#[derive(Debug)]
pub(crate) struct OutboundClientRpc {
    out_tx: mpsc::Sender<Value>,
    next_id: AtomicU64,
    pending: StdMutex<Option<PendingRequests>>,
}

struct PendingRequestGuard<'a> {
    pending: &'a StdMutex<Option<PendingRequests>>,
    id: u64,
}

impl Drop for PendingRequestGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(pending) = guard.as_mut() {
            pending.remove(&self.id);
        }
    }
}

impl OutboundClientRpc {
    pub(crate) fn new(out_tx: mpsc::Sender<Value>) -> Self {
        Self {
            out_tx,
            next_id: AtomicU64::new(1),
            pending: StdMutex::new(Some(HashMap::new())),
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
            let pending = guard
                .as_mut()
                .ok_or_else(|| CoreError::PermissionDenied("ACP client disconnected".to_owned()))?;
            pending.insert(id, tx);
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

    /// Sends a notification, waiting at most `timeout` for room in the bounded
    /// outbound queue. Returns `false` when it could not be queued.
    pub(crate) async fn send_notification(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> bool {
        self.out_tx
            .send_timeout(build_notification(method, params), timeout)
            .await
            .is_ok()
    }

    #[cfg(test)]
    pub(crate) fn pending_len(&self) -> usize {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map_or(0, HashMap::len)
    }

    /// Closes correlation and wakes permission, filesystem and elicitation waiters at EOF.
    pub(crate) fn disconnect(&self) {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }

    pub(crate) fn resolve_response(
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
            guard.as_mut().and_then(|pending| pending.remove(&num_id))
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
    call_seq: AtomicU64,
    permission_prompt_cap: Duration,
    state: Weak<ServerState>,
}

impl AcpMcpPrompter {
    pub(crate) fn new(
        rpc: Arc<OutboundClientRpc>,
        permission_prompt_cap: Duration,
        state: Weak<ServerState>,
    ) -> Self {
        Self {
            rpc,
            call_seq: AtomicU64::new(1),
            permission_prompt_cap,
            state,
        }
    }
}

impl McpPermissionPrompter for AcpMcpPrompter {
    fn request_approval(
        &self,
        request: McpApprovalRequest,
    ) -> BoxFuture<'_, Result<McpApprovalOutcome, CoreError>> {
        Box::pin(async move {
            let Some(turn) = request.turn else {
                return Ok(McpApprovalOutcome::Deny);
            };

            let Some(state) = self.state.upgrade() else {
                return Ok(McpApprovalOutcome::Deny);
            };
            let can_grant_session = {
                let sessions = state.sessions.lock().await;
                let Some(session) = sessions.get(&turn.session.session_id) else {
                    return Ok(McpApprovalOutcome::Deny);
                };
                if session.selection.permission_mode == SessionPermissionMode::DontAsk {
                    return Ok(McpApprovalOutcome::Deny);
                }
                session.parent_session_id.is_none()
                    && turn.workspace_trusted
                    && request.workspace_root.as_ref() == Some(&turn.session.workspace_root)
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

            let mut options = vec![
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

            if can_grant_session {
                options.extend([
                    PermissionOption::new(
                        PermissionOptionId::new("allow_session"),
                        "Allow for this session",
                        PermissionOptionKind::AllowAlways,
                    ),
                    PermissionOption::new(
                        PermissionOptionId::new("deny_session"),
                        "Deny for this session",
                        PermissionOptionKind::RejectAlways,
                    ),
                ]);
            }

            let acp_req = RequestPermissionRequest::new(
                AcpSessionId::new(turn.session.session_id.as_str()),
                tool_call,
                options,
            );
            let params = serde_json::to_value(&acp_req).map_err(|err| {
                CoreError::Runtime(format!(
                    "failed to serialize session/request_permission: {err}"
                ))
            })?;

            let now = Instant::now();
            let deadline = request
                .deadline
                .map_or(now + self.permission_prompt_cap, |deadline| {
                    deadline.min(now + self.permission_prompt_cap)
                });
            if now >= deadline {
                return Ok(McpApprovalOutcome::Deny);
            }
            let Ok(Ok(raw_resp)) = timeout_at(
                deadline,
                self.rpc
                    .send_request("session/request_permission", params, deadline - now),
            )
            .await
            else {
                return Ok(McpApprovalOutcome::Deny);
            };

            let Ok(parsed) = serde_json::from_value::<RequestPermissionResponse>(raw_resp) else {
                return Ok(McpApprovalOutcome::Deny);
            };

            let outcome = match parsed.outcome {
                RequestPermissionOutcome::Selected(sel) => match sel.option_id.0.as_ref() {
                    "allow_always" => McpApprovalOutcome::AllowPersistent,
                    "allow_once" => McpApprovalOutcome::AllowOnce,
                    "allow_session" if can_grant_session => McpApprovalOutcome::AllowSession,
                    "deny_session" if can_grant_session => McpApprovalOutcome::DenySession,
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
    state: Weak<ServerState>,
}

impl AcpMcpEventRecorder {
    pub(crate) fn new(
        store: AsyncSqliteStore,
        redactor: SharedRedactor,
        state: Weak<ServerState>,
    ) -> Self {
        Self {
            store,
            redactor,
            state,
        }
    }

    async fn audit_denied_call(&self, workspace_root: CanonicalWorkspaceRoot, action: &str) {
        if let Err(err) = self
            .store
            .record_permission_audit(PermissionAuditRecord {
                audit_id: None,
                workspace_root,
                action: action.to_owned(),
                scope: "deny".to_owned(),
                recorded_at_ms: now_epoch_ms(),
            })
            .await
        {
            tracing::warn!(
                "failed recording denied MCP call: {}",
                self.redactor.redact(&err.to_string())
            );
        }
    }
}

impl ToolEventRecorder for AcpMcpEventRecorder {
    fn resolve_turn(
        &self,
        identity: Option<&McpSessionIdentity>,
    ) -> BoxFuture<'_, Result<Option<McpTurnContext>, CoreError>> {
        let identity = identity.cloned();
        Box::pin(async move {
            let Some(identity) = identity else {
                tracing::warn!("denied MCP call without an authenticated session identity");
                // The audit schema requires a root. Use the broker-wide scope
                // and a distinct action for calls that carry no project identity.
                self.audit_denied_call(
                    CanonicalWorkspaceRoot::new("/")?,
                    "mcp_call_without_session_identity",
                )
                .await;
                return Err(CoreError::PermissionDenied(
                    "MCP call has no authenticated session".to_owned(),
                ));
            };
            if let Some(state) = self.state.upgrade() {
                let active = {
                    let sessions = state.sessions.lock().await;
                    sessions.get(&identity.session_id).and_then(|session| {
                        if session.cwd == identity.workspace_root
                            && let TurnLifecycle::Running { turn_id } = &session.lifecycle
                            && let Some(active) = &session.active_turn
                        {
                            return Some((
                                turn_id.clone(),
                                active.runtime_id.clone(),
                                active.model_id.clone(),
                            ));
                        }
                        None
                    })
                };
                if let Some((turn_id, runtime_id, model_id)) = active {
                    let workspace_trusted = if let Some(manager) = state.permission_manager() {
                        manager
                            .native_sandbox_policy(&identity.session_id, &identity.workspace_root)
                            .await
                            .workspace_trusted
                    } else {
                        false
                    };
                    return Ok(Some(McpTurnContext {
                        session: identity,
                        turn_id,
                        runtime_id,
                        model_id,
                        workspace_trusted,
                    }));
                }
            }
            tracing::warn!(session_id = %identity.session_id, "denied MCP call without an active turn in the authenticated workspace");
            self.audit_denied_call(identity.workspace_root, "mcp_call_without_active_turn")
                .await;
            Err(CoreError::PermissionDenied(
                "MCP call has no active turn in the authenticated workspace".to_owned(),
            ))
        })
    }

    fn record_tool_exchange<'a>(
        &'a self,
        turn: Option<McpTurnContext>,
        server_name: String,
        tool_name: String,
        redacted_args: String,
        redacted_output: &'a str,
        is_error: bool,
    ) -> BoxFuture<'a, Option<ContentHash>> {
        Box::pin(async move {
            let attr = turn?;
            let event = |kind, criticality, content| NewSessionEvent {
                session_id: attr.session.session_id.clone(),
                turn_id: attr.turn_id.clone(),
                runtime_id: attr.runtime_id.clone(),
                model_id: Some(attr.model_id.clone()),
                kind,
                criticality,
                content,
                created_at_ms: now_epoch_ms(),
            };
            let call = event(
                EventKind::ToolCall,
                Criticality::Compressible,
                self.redactor.redact(&format!(
                    "mcp_call server={server_name} tool={tool_name} args={redacted_args}"
                )),
            );

            let (output, blob) = if !is_error && redacted_output.len() > MAX_MCP_INLINE_BYTES {
                let text = redacted_output.to_owned();
                let (preview, blob) = if text.len() > REDACT_BLOCKING_THRESHOLD_BYTES {
                    match tokio::task::spawn_blocking(move || {
                        spill_output(text, MAX_MCP_PREVIEW_BYTES)
                    })
                    .await
                    {
                        Ok(spilled) => spilled,
                        Err(err) => {
                            tracing::warn!(
                                "failed to spill MCP payload: {}",
                                self.redactor.redact(&err.to_string())
                            );
                            return None;
                        }
                    }
                } else {
                    spill_output(text, MAX_MCP_PREVIEW_BYTES)
                };
                (
                    format_untrusted_mcp_output(&server_name, &tool_name, &preview),
                    Some(blob),
                )
            } else {
                (
                    format_untrusted_mcp_output(&server_name, &tool_name, redacted_output),
                    None,
                )
            };

            let hash = blob.as_ref().map(|blob| blob.blob_hash.clone());
            let result = event(
                EventKind::ToolResult,
                if is_error {
                    Criticality::Critical
                } else {
                    Criticality::Compressible
                },
                output,
            );
            if let Err(err) = self.store.append_tool_exchange(call, result, blob).await {
                tracing::warn!(
                    "failed to record MCP exchange: {}",
                    self.redactor.redact(&err.to_string())
                );
                return None;
            }
            hash
        })
    }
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
