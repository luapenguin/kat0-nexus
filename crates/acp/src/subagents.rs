// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded subagent session coordinator (`SubagentUpdate` + `ToolCallContent::Session`).
//!
//! Subagent sessions are enabled strictly when BOTH:
//! - the connected ACP client negotiated `clientCapabilities.subagents`, AND
//! - `orchestrator.max_parallel_agents > 1`.
//!
//! Security & resource invariants (see ADR-0008):
//! - Concurrency is strictly bounded by a `tokio::sync::Semaphore` sized to
//!   `max_parallel_agents`.
//! - Every child session's [`WorkspaceRootSet`] must be a subset of its parent's
//!   roots (`child_roots ⊆ parent_roots`), and every child permission check is
//!   intersected with the parent's policy (`child_policy ⊆ parent_policy`).
//! - Parent `session/cancel` and `session/close` cascade safely to all active
//!   child sessions, releasing semaphore permits cleanly.

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use kat0_nexus_core::capabilities::NegotiatedClientCapabilities;
use kat0_nexus_core::jsonrpc::{ERR_INVALID_PARAMS, JsonRpcError, build_notification};
use kat0_nexus_core::permissions::WorkspaceRootSet;
use kat0_nexus_core::session::SessionId;
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_runtimes::UnifiedCatalog;
use serde_json::{Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

use crate::commands::build_available_commands_notification;
use crate::config_options::{SessionSelection, build_config_options_json};
use crate::errors::core_to_rpc;
use crate::server::{LogicalSessionState, ServerState, canonicalize_cwd, random_id_nonce};
use crate::session_lifecycle::parse_additional_directories;

#[derive(Debug, Default)]
struct SubagentRegistry {
    active_permits: HashMap<SessionId, OwnedSemaphorePermit>,
    children_by_parent: HashMap<SessionId, Vec<SessionId>>,
    parent_by_child: HashMap<SessionId, SessionId>,
}

/// Bounded concurrency & parent-child ownership tracker for active subagents.
#[derive(Debug)]
pub(crate) struct SubagentManager {
    max_parallel_agents: usize,
    semaphore: Arc<Semaphore>,
    registry: StdMutex<SubagentRegistry>,
}

impl SubagentManager {
    /// Creates a new [`SubagentManager`] bounded by `max_parallel_agents`.
    #[must_use]
    pub(crate) fn new(max_parallel_agents: usize) -> Self {
        let cap = max_parallel_agents.max(1);
        Self {
            max_parallel_agents,
            semaphore: Arc::new(Semaphore::new(cap)),
            registry: StdMutex::new(SubagentRegistry::default()),
        }
    }

    /// Returns `true` strictly when the client negotiated `subagents` AND the
    /// configured `max_parallel_agents` permits parallel subagents (`> 1`).
    #[must_use]
    pub(crate) fn can_spawn(&self, caps: NegotiatedClientCapabilities) -> bool {
        caps.subagents && self.max_parallel_agents > 1
    }

    /// Acquires a bounded concurrency permit for `child_id` under `parent_id`,
    /// failing fast if `max_parallel_agents` slots are already occupied.
    pub(crate) fn try_acquire_slot(
        &self,
        child_id: SessionId,
        parent_id: SessionId,
    ) -> Result<(), JsonRpcError> {
        let permit = Arc::clone(&self.semaphore).try_acquire_owned().map_err(|_| {
            JsonRpcError::new(
                ERR_INVALID_PARAMS,
                format!(
                    "subagent concurrency limit reached (orchestrator.max_parallel_agents = {})",
                    self.max_parallel_agents
                ),
            )
        })?;
        let mut reg = self.registry.lock().unwrap_or_else(PoisonError::into_inner);
        reg.active_permits.insert(child_id.clone(), permit);
        reg.children_by_parent
            .entry(parent_id.clone())
            .or_default()
            .push(child_id.clone());
        reg.parent_by_child.insert(child_id, parent_id);
        Ok(())
    }

    /// Releases the semaphore permit and parent linkage for a closed child session.
    pub(crate) fn release_slot(&self, child_id: &SessionId) {
        let mut reg = self.registry.lock().unwrap_or_else(PoisonError::into_inner);
        reg.active_permits.remove(child_id);
        if let Some(parent_id) = reg.parent_by_child.remove(child_id)
            && let Some(list) = reg.children_by_parent.get_mut(&parent_id)
        {
            list.retain(|cid| cid != child_id);
            if list.is_empty() {
                reg.children_by_parent.remove(&parent_id);
            }
        }
    }

    /// Returns a snapshot of all active child sessions (including nested
    /// descendants in breadth-first order) owned by `parent_id`.
    pub(crate) fn descendants_of(&self, parent_id: &SessionId) -> Vec<SessionId> {
        let reg = self.registry.lock().unwrap_or_else(PoisonError::into_inner);
        let mut queue = VecDeque::new();
        let mut out = Vec::new();
        if let Some(direct) = reg.children_by_parent.get(parent_id) {
            for cid in direct {
                queue.push_back(cid.clone());
            }
        }
        while let Some(cid) = queue.pop_front() {
            if out.contains(&cid) {
                continue;
            }
            if let Some(nested) = reg.children_by_parent.get(&cid) {
                for ncid in nested {
                    queue.push_back(ncid.clone());
                }
            }
            out.push(cid);
        }
        out
    }
}

struct PendingSubagentSlot<'a> {
    manager: &'a SubagentManager,
    id: &'a SessionId,
    published: bool,
}

impl Drop for PendingSubagentSlot<'_> {
    fn drop(&mut self) {
        if !self.published {
            self.manager.release_slot(self.id);
        }
    }
}

/// Emits an ACP `subagent_update` notification on `parent_id` announcing or
/// updating ownership, metadata, roots, and work state of `child_id`.
pub(crate) fn build_subagent_update_notification(
    parent_id: &SessionId,
    child_id: &SessionId,
    title: Option<&str>,
    description: Option<&str>,
    roots: &WorkspaceRootSet,
    status: &str,
) -> Value {
    let additional: Vec<Value> = roots
        .additional()
        .iter()
        .map(|r| Value::String(r.as_str().to_owned()))
        .collect();
    let mut update = json!({
        "sessionUpdate": "subagent_update",
        "sessionId": child_id.as_str(),
        "capabilities": {
            "cancel": {}
        },
        "state": {
            "status": status
        },
        "cwd": roots.primary().as_str(),
        "additionalDirectories": additional,
    });
    if let Some(t) = title
        && let Some(obj) = update.as_object_mut()
    {
        obj.insert("title".to_owned(), Value::String(t.to_owned()));
    }
    if let Some(d) = description
        && let Some(obj) = update.as_object_mut()
    {
        obj.insert("description".to_owned(), Value::String(d.to_owned()));
    }
    build_notification(
        "session/update",
        json!({
            "sessionId": parent_id.as_str(),
            "update": update,
        }),
    )
}

/// Emits a `tool_call` update on `parent_id` linking to the child subagent via
/// ACP `ToolCallContent::Session` (`{ "type": "session", "sessionId": ... }`).
pub(crate) fn build_subagent_tool_call_notification(
    parent_id: &SessionId,
    call_id: &str,
    title: &str,
    child_id: &SessionId,
) -> Value {
    build_notification(
        "session/update",
        json!({
            "sessionId": parent_id.as_str(),
            "update": {
                "sessionUpdate": "tool_call",
                "toolCallId": call_id,
                "title": title,
                "kind": "other",
                "status": "in_progress",
                "content": [
                    {
                        "type": "session",
                        "sessionId": child_id.as_str(),
                    }
                ]
            }
        }),
    )
}

/// Handles `_nexus/subagent/spawn`: validates capability + `max_parallel_agents`,
/// enforces `child_roots ⊆ parent_roots` and `child_policy ⊆ parent_policy`,
/// persists `sessions.parent_session_id`, acquires a bounded concurrency slot,
/// and announces the child via `subagent_update` + `ToolCallContent::Session`.
pub(crate) async fn handle_subagent_spawn(
    state: &Arc<ServerState>,
    out_tx: &mpsc::Sender<Value>,
    params: Value,
    catalog: UnifiedCatalog,
) -> Result<(Value, Vec<Value>), JsonRpcError> {
    let negotiated_caps = *state.client_capabilities.read().await;
    if !state.subagents.can_spawn(negotiated_caps) {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            "subagents require clientCapabilities.subagents and orchestrator.max_parallel_agents > 1",
        ));
    }

    let Some(raw_parent_id) = params.get("parentSessionId").and_then(Value::as_str) else {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            "missing string 'parentSessionId'",
        ));
    };
    let parent_id = SessionId::new(raw_parent_id)
        .map_err(|err| JsonRpcError::new(ERR_INVALID_PARAMS, err.to_string()))?;

    let tree = state.session_registry.subagent_lifecycle.lock().await;
    let (parent_roots, parent_selection, parent_cancellation) = {
        let sessions = state.sessions.lock().await;
        let Some(parent) = sessions.get(&parent_id) else {
            return Err(JsonRpcError::new(
                ERR_INVALID_PARAMS,
                format!("unknown active parentSessionId '{parent_id}'"),
            ));
        };
        (
            parent.root_set(),
            parent.selection.clone(),
            parent.cancellation.clone(),
        )
    };

    let child_primary = match params.get("cwd") {
        None | Some(Value::Null) => parent_roots.primary().clone(),
        Some(Value::String(raw_cwd)) => canonicalize_cwd(Path::new(raw_cwd)).await?,
        Some(_) => {
            return Err(JsonRpcError::new(
                ERR_INVALID_PARAMS,
                "subagent 'cwd' must be a string path",
            ));
        }
    };

    let child_roots = if params.get("additionalDirectories").is_some() {
        parse_additional_directories(&params, &child_primary).await?
    } else if child_primary == *parent_roots.primary() {
        parent_roots.clone()
    } else {
        WorkspaceRootSet::single(child_primary.clone())
    };

    if !parent_roots.contains_subset(&child_roots) {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            "subagent workspace roots must be a subset of parentSessionId's workspace roots",
        ));
    }

    for root in child_roots.all_roots() {
        if let Some(owner) = parent_roots.resolve_owning_root(root.as_str())
            && state.credential_roots.protects_path(owner, root.as_str())
        {
            return Err(JsonRpcError::new(
                ERR_INVALID_PARAMS,
                "subagent workspace cannot target a protected credential directory",
            ));
        }
    }

    let redactor = state.redactor.snapshot();
    let title = params
        .get("title")
        .and_then(Value::as_str)
        .map(|s| redactor.redact(s));
    let description = params
        .get("description")
        .and_then(Value::as_str)
        .map(|s| redactor.redact(s));

    let seq = state.next_session_seq.fetch_add(1, Ordering::Relaxed);
    let nonce = random_id_nonce().map_err(|err| core_to_rpc(&err, &state.redactor))?;
    let child_id = SessionId::new(format!("nexus-sub{seq}-{}-{nonce}", now_epoch_ms()))
        .map_err(|err| core_to_rpc(&err, &state.redactor))?;

    let mut reservation = state.session_registry.reserve(&child_id).await?;
    // Acquire bounded semaphore slot BEFORE mutating SQLite or memory.
    state
        .subagents
        .try_acquire_slot(child_id.clone(), parent_id.clone())?;

    let mut slot = PendingSubagentSlot {
        manager: &state.subagents,
        id: &child_id,
        published: false,
    };
    state
        .store
        .create_subagent_session(
            child_id.clone(),
            parent_id.clone(),
            child_roots.primary().clone(),
            now_epoch_ms(),
        )
        .await
        .map_err(|err| core_to_rpc(&err, &state.redactor))?;

    if let Some(perm_mgr) = state.permission_manager() {
        perm_mgr
            .register_session_roots(child_id.clone(), child_roots.clone())
            .await;
        perm_mgr
            .register_subagent_parent(child_id.clone(), parent_id.clone())
            .await;
    }

    let mut child_selection: SessionSelection = parent_selection;
    child_selection.force_fresh_handoff = false;
    child_selection.fast_mode = false;
    child_selection.context_window = None;
    let config_options = build_config_options_json(&catalog, &child_selection, negotiated_caps);

    {
        let mut sessions = state.sessions.lock().await;
        let mut child_state = LogicalSessionState::new(
            child_roots.primary().clone(),
            child_selection,
            title.is_some(),
            &parent_cancellation,
        );
        child_state.additional_roots = child_roots.additional().to_vec();
        child_state.parent_session_id = Some(parent_id.clone());
        reservation.publish(&child_state.cancellation);
        sessions.insert(child_id.clone(), child_state);
    }

    slot.published = true;
    drop(tree);

    // Per ACP Subagents RFD: emit `subagent_update` on the parent BEFORE any
    // notification referencing the child session ID.
    let subagent_notif = build_subagent_update_notification(
        &parent_id,
        &child_id,
        title.as_deref(),
        description.as_deref(),
        &child_roots,
        "idle",
    );
    let _ = out_tx.send(subagent_notif).await;

    let tool_title = title
        .clone()
        .unwrap_or_else(|| format!("Subagent {}", child_id.as_str()));
    let tool_link_notif = build_subagent_tool_call_notification(
        &parent_id,
        &format!("subagent-call-{seq}"),
        &tool_title,
        &child_id,
    );
    let _ = out_tx.send(tool_link_notif).await;

    let post_notifications = vec![build_available_commands_notification(&child_id)];

    let mut body = json!({
        "sessionId": child_id.as_str(),
        "parentSessionId": parent_id.as_str(),
    });
    if !config_options.is_empty()
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert("configOptions".to_owned(), Value::Array(config_options));
    }
    Ok((body, post_notifications))
}
