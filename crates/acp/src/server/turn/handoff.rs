// SPDX-License-Identifier: AGPL-3.0-only

//! Incremental handoff building, CPU-offloaded token counting/compression,
//! and oversized payload spilling (`payload_blobs`).

use std::sync::Arc;
use std::sync::atomic::Ordering;

use kat0_nexus_context::{HandoffBuilder, HandoffInput, NoopCompressor, count_tokens};
use kat0_nexus_core::config::{NexusConfig, ToolDiscoveryMode};
use kat0_nexus_core::jsonrpc::{ERR_INTERNAL, JsonRpcError};
use kat0_nexus_core::session::{
    ContentHash, Criticality, EventId, EventKind, HandoffPackage, PayloadBlob, RuntimeId,
    SessionEvent, SessionId, TokenBudget, ToolOutputRef, TurnId, WorkspaceSnapshot,
};
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_core::traits::NewSessionEvent;
use kat0_nexus_store::AsyncSqliteStore;
use serde_json::Value;
use tokio::sync::mpsc;

use crate::errors::core_to_rpc;
use crate::updates::{
    emit_compaction_completed, emit_compaction_failed, emit_compaction_in_progress,
    emit_notice_if_supported,
};

use super::super::prompt_content::truncate_utf8;
use super::super::state::ServerState;

/// Number of intermediary meta-tools advertised in progressive MCP discovery mode.
const PROGRESSIVE_DISCOVERY_META_TOOL_COUNT: usize = 3;
/// Conservative average schema token footprint saved per hidden upstream MCP tool.
const ESTIMATED_TOKENS_PER_MCP_SCHEMA: usize = 120;
/// Maximum UTF-8 byte length for spilled payload previews included in handoffs.
const MAX_PAYLOAD_REF_PREVIEW_BYTES: usize = 120;

pub(super) struct HandoffBuildRequest<'a> {
    pub(super) session_id: &'a SessionId,
    pub(super) runtime_id: &'a RuntimeId,
    pub(super) prompt_text: &'a str,
    pub(super) active_workspace: Option<&'a WorkspaceSnapshot>,
    pub(super) force_reconstruct: bool,
    pub(super) ignore_checkpoint: bool,
    pub(super) compression_enabled: bool,
    pub(super) exclude_event_id: Option<EventId>,
}

pub(super) fn selected_compressor_label(config: &NexusConfig) -> &'static str {
    let comp = &config.context.compression;
    if !comp.enabled || comp.backend.eq_ignore_ascii_case("noop") {
        "noop"
    } else {
        "llmlingua-2-local"
    }
}

pub(super) async fn persist_handoff_event(
    state: &Arc<ServerState>,
    session_id: &SessionId,
    turn_id: &TurnId,
    runtime_id: &RuntimeId,
    model_id: &str,
    pkg: &HandoffPackage,
) -> Result<(), JsonRpcError> {
    let redacted_handoff = state.redactor.redact(&pkg.rendered);
    state
        .store
        .append_event(NewSessionEvent {
            session_id: session_id.clone(),
            turn_id: turn_id.clone(),
            runtime_id: runtime_id.clone(),
            model_id: Some(model_id.to_owned()),
            kind: EventKind::Handoff,
            criticality: Criticality::Critical,
            content: redacted_handoff,
            created_at_ms: now_epoch_ms(),
        })
        .await
        .map_err(|err| core_to_rpc(&err, &state.redactor))?;
    Ok(())
}

pub(super) async fn build_handoff_if_needed(
    state: &Arc<ServerState>,
    out_tx: &mpsc::Sender<Value>,
    req: HandoffBuildRequest<'_>,
) -> Result<Option<(HandoffPackage, String)>, JsonRpcError> {
    let HandoffBuildRequest {
        session_id,
        runtime_id,
        prompt_text,
        active_workspace,
        force_reconstruct,
        ignore_checkpoint,
        compression_enabled,
        exclude_event_id,
    } = req;
    if !state.config.session.context_handoff && !force_reconstruct {
        return Ok(None);
    }

    let checkpoint = if force_reconstruct || ignore_checkpoint {
        None
    } else {
        state
            .store
            .get_checkpoint(session_id.clone(), runtime_id.clone())
            .await
            .map_err(|err| core_to_rpc(&err, &state.redactor))?
    };

    let min_confirmed = checkpoint
        .as_ref()
        .map(|c| c.last_confirmed_event_id.0)
        .unwrap_or(0);

    let mut all_events = state
        .store
        .list_events_after(session_id.clone(), None)
        .await
        .map_err(|err| core_to_rpc(&err, &state.redactor))?;

    if let Some(excluded) = exclude_event_id {
        all_events.retain(|ev| ev.event_id != excluded);
    }

    let has_meaningful_delta = all_events.iter().any(|ev| {
        ev.event_id.0 > min_confirmed
            && !matches!(ev.kind, EventKind::Handoff | EventKind::PermissionDecision)
    });
    if !has_meaningful_delta {
        return Ok(None);
    }

    let negotiated_caps = *state.client_capabilities.read().await;
    let cmp_seq = state.next_compaction_seq.fetch_add(1, Ordering::Relaxed);
    let compaction_id = format!("cmp-{cmp_seq}");
    emit_compaction_in_progress(negotiated_caps, out_tx, session_id, &compaction_id).await;

    let tasks = state
        .store
        .list_tasks(session_id.clone())
        .await
        .map_err(|err| core_to_rpc(&err, &state.redactor))?;

    let retrieved_events = fetch_retrieved_events(
        state,
        session_id,
        prompt_text,
        min_confirmed,
        exclude_event_id,
    )
    .await;

    let delta_slice: Vec<SessionEvent> = all_events
        .iter()
        .filter(|ev| ev.event_id.0 > min_confirmed)
        .cloned()
        .collect();
    let protected_critical_count = delta_slice
        .iter()
        .filter(|ev| ev.criticality == Criticality::Critical)
        .count();
    let (tool_output_refs, spilled_payload_saved_tokens) =
        collect_payload_refs_from_events(&state.store, &delta_slice).await;
    let payload_ref_count = tool_output_refs.len();
    let delta_has_workspace_diff = delta_slice
        .iter()
        .any(|ev| ev.kind == EventKind::WorkspaceDiff);

    let mcp_progressive_saved_tokens = compute_mcp_progressive_savings(state);

    let budget = TokenBudget::new(state.config.context.max_handoff_tokens)
        .map_err(|err| core_to_rpc(&err, &state.redactor))?;
    let deduplicate = state.config.context.deduplicate;
    let use_local_llmlingua = compression_enabled
        && !state
            .config
            .context
            .compression
            .backend
            .eq_ignore_ascii_case("noop");
    let backend_label = if use_local_llmlingua {
        "llmlingua-2-local".to_owned()
    } else {
        "noop".to_owned()
    };
    let injected_compressor = Arc::clone(&state.compressor);
    let session_id_owned = session_id.clone();
    let runtime_id_owned = runtime_id.clone();
    let workspace_owned = if delta_has_workspace_diff {
        None
    } else {
        active_workspace.cloned()
    };

    // Offload CPU-bound BPE token counting & local compression to Tokio's blocking pool.
    let pkg = tokio::task::spawn_blocking(move || {
        let builder = HandoffBuilder::new(budget, deduplicate);
        let input = HandoffInput {
            session_id: session_id_owned,
            target_runtime: runtime_id_owned,
            checkpoint: checkpoint.as_ref(),
            events: &all_events,
            tasks: &tasks,
            latest_workspace: workspace_owned.as_ref(),
            retrieved_events: &retrieved_events,
            tool_output_refs: &tool_output_refs,
            baseline_full_history_tokens: None,
            spilled_payload_saved_tokens,
            mcp_progressive_saved_tokens,
        };
        if use_local_llmlingua {
            builder.build(input, injected_compressor.as_ref())
        } else {
            builder.build(input, &NoopCompressor)
        }
    })
    .await
    .map_err(|err| JsonRpcError::new(ERR_INTERNAL, format!("handoff worker join error: {err}")))?;

    emit_handoff_compaction_outcome(CompactionOutcomeParams {
        state,
        out_tx,
        caps: negotiated_caps,
        session_id,
        runtime_id,
        compaction_id: &compaction_id,
        pkg: &pkg,
        protected_critical_count,
        payload_ref_count,
    })
    .await;

    Ok(Some((pkg, backend_label)))
}

async fn fetch_retrieved_events(
    state: &ServerState,
    session_id: &SessionId,
    prompt_text: &str,
    min_confirmed: u64,
    exclude_event_id: Option<EventId>,
) -> Vec<SessionEvent> {
    if !state.config.context.retrieval.enabled || min_confirmed == 0 {
        return Vec::new();
    }
    state
        .store
        .search_events(
            session_id.clone(),
            prompt_text.to_owned(),
            5,
            Some(EventId(min_confirmed)),
        )
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|ev| {
            ev.event_id.0 <= min_confirmed
                && Some(ev.event_id) != exclude_event_id
                && !matches!(ev.kind, EventKind::Handoff | EventKind::PermissionDecision)
        })
        .collect()
}

fn compute_mcp_progressive_savings(state: &ServerState) -> usize {
    if !state.config.mcp.enabled
        || state.config.mcp.tool_discovery != ToolDiscoveryMode::Progressive
    {
        return 0;
    }
    match state.mcp_manager() {
        Some(mgr) => mgr
            .discovered_tool_count()
            .saturating_sub(PROGRESSIVE_DISCOVERY_META_TOOL_COUNT)
            .saturating_mul(ESTIMATED_TOKENS_PER_MCP_SCHEMA),
        None => 0,
    }
}

struct CompactionOutcomeParams<'a> {
    state: &'a ServerState,
    out_tx: &'a mpsc::Sender<Value>,
    caps: kat0_nexus_core::capabilities::NegotiatedClientCapabilities,
    session_id: &'a SessionId,
    runtime_id: &'a RuntimeId,
    compaction_id: &'a str,
    pkg: &'a HandoffPackage,
    protected_critical_count: usize,
    payload_ref_count: usize,
}

async fn emit_handoff_compaction_outcome(params: CompactionOutcomeParams<'_>) {
    let CompactionOutcomeParams {
        state,
        out_tx,
        caps,
        session_id,
        runtime_id,
        compaction_id,
        pkg,
        protected_critical_count,
        payload_ref_count,
    } = params;
    let redactor = state.redactor.snapshot();
    if pkg.used_fallback {
        emit_compaction_failed(
            caps,
            out_tx,
            session_id,
            compaction_id,
            "Local LLMLingua-2 compression degraded safely (fallback = uncompressed)",
            &redactor,
        )
        .await;
        emit_notice_if_supported(
            caps,
            out_tx,
            session_id,
            "warning",
            "Context compression fallback",
            "Local LLMLingua-2 compression fell back to uncompressed handoff within token budget.",
            &redactor,
        )
        .await;
    } else {
        let summary = format!(
            "Handoff for '{}' ({}): estimated {} → {} tokens (protected critical events: {}, payload_ref: {})",
            runtime_id,
            if pkg.reconstructed {
                "reconstructed"
            } else {
                "incremental"
            },
            pkg.estimated_original_tokens,
            pkg.estimated_final_tokens,
            protected_critical_count,
            payload_ref_count,
        );
        emit_compaction_completed(caps, out_tx, session_id, compaction_id, &summary, &redactor)
            .await;
    }
}

pub(super) async fn maybe_spill_large_output(
    store: &AsyncSqliteStore,
    redacted_text: String,
    max_bytes: usize,
) -> Result<String, JsonRpcError> {
    if redacted_text.len() <= max_bytes {
        return Ok(redacted_text);
    }
    let blob = PayloadBlob::from_bytes(redacted_text.as_bytes().to_vec(), now_epoch_ms());
    let hash = blob.blob_hash.clone();
    store
        .put_payload_blob(blob)
        .await
        .map_err(|err| JsonRpcError::new(ERR_INTERNAL, err.to_string()))?;
    let preview_cap = max_bytes.min(256);
    let preview = truncate_utf8(&redacted_text, preview_cap);
    Ok(format!("{preview}...\n[payload_ref:{}]", hash.as_str()))
}

async fn collect_payload_refs_from_events(
    store: &AsyncSqliteStore,
    events: &[SessionEvent],
) -> (Vec<ToolOutputRef>, usize) {
    const PREFIX: &str = "[payload_ref:";
    let mut fetched_blobs: Vec<(ContentHash, Vec<u8>)> = Vec::new();
    for event in events {
        let mut rest = event.content.as_str();
        while let Some(pos) = rest.find(PREFIX) {
            let after = &rest[pos + PREFIX.len()..];
            let Some(end) = after.find(']') else {
                break;
            };
            let hex = &after[..end];
            if let Ok(hash) = ContentHash::from_hex(hex.to_owned())
                && let Ok(Some(blob)) = store.get_payload_blob(hash.clone()).await
            {
                fetched_blobs.push((hash, blob.content_bytes));
            }
            rest = &after[end + 1..];
        }
    }
    if fetched_blobs.is_empty() {
        return (Vec::new(), 0);
    }

    // Offload CPU-bound BPE token counting over potentially large blobs to blocking pool.
    tokio::task::spawn_blocking(move || {
        let mut refs = Vec::with_capacity(fetched_blobs.len());
        let mut saved_tokens = 0usize;
        for (hash, bytes) in fetched_blobs {
            let full_text = String::from_utf8_lossy(&bytes);
            let preview = truncate_utf8(&full_text, MAX_PAYLOAD_REF_PREVIEW_BYTES).to_owned();
            let full_tokens = count_tokens(&full_text);
            let preview_tokens = count_tokens(&preview);
            saved_tokens = saved_tokens.saturating_add(full_tokens.saturating_sub(preview_tokens));
            refs.push(ToolOutputRef {
                blob_hash: hash,
                byte_len: bytes.len(),
                preview,
            });
        }
        (refs, saved_tokens)
    })
    .await
    .unwrap_or_default()
}
