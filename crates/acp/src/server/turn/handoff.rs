// SPDX-License-Identifier: AGPL-3.0-only

//! Incremental handoff building, CPU-offloaded token counting/compression,
//! and collection of the payloads owned by the session.

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use kat0_nexus_context::{HandoffBuilder, HandoffInput, NoopCompressor, count_tokens};
use kat0_nexus_core::config::{CompressionBackend, ToolDiscoveryMode};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::JsonRpcError;
use kat0_nexus_core::redaction::SharedRedactor;
use kat0_nexus_core::session::{
    Checkpoint, ContentHash, Criticality, EventId, EventKind, HandoffPackage, PayloadBlob,
    RuntimeId, SessionEvent, SessionId, TaskItem, TokenBudget, ToolOutputRef, TurnId,
    WorkspaceSnapshot,
};
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_core::traits::{NewSessionEvent, PromptCompressor};
use serde_json::Value;
use tokio::sync::mpsc;

use crate::errors::core_to_rpc;
use crate::updates::{
    emit_compaction_completed, emit_compaction_failed, emit_compaction_in_progress,
    emit_notice_if_supported,
};

use super::super::state::ServerState;
use kat0_nexus_core::text::truncate_utf8;

/// Number of intermediary meta-tools advertised in progressive MCP discovery mode.
const PROGRESSIVE_DISCOVERY_META_TOOL_COUNT: usize = 3;
/// Conservative average schema token footprint saved per hidden upstream MCP tool.
const ESTIMATED_TOKENS_PER_MCP_SCHEMA: usize = 120;
/// Maximum UTF-8 byte length for spilled payload previews included in handoffs.
const MAX_PAYLOAD_REF_PREVIEW_BYTES: usize = 120;
/// Maximum distinct citations whose ownership is checked by a single handoff, so
/// forged ones can neither displace the owned payloads nor cost unbounded queries.
const MAX_PAYLOAD_REF_CANDIDATES: usize = 1_024;
/// Average UTF-8 bytes per token used to estimate history that is not loaded.
const ESTIMATED_BYTES_PER_TOKEN: u64 = 4;
/// Maximum distinct payloads loaded and referenced by a single handoff.
const MAX_PAYLOAD_REFS_PER_HANDOFF: usize = 32;
/// Maximum payload bytes loaded and tokenized by a single handoff.
const MAX_PAYLOAD_REF_BYTES_PER_HANDOFF: usize = 8 * 1024 * 1024;

pub(super) struct HandoffBuildRequest<'a> {
    pub(super) roots: Option<&'a kat0_nexus_core::permissions::WorkspaceRootSet>,
    pub(super) session_id: &'a SessionId,
    pub(super) runtime_id: &'a RuntimeId,
    pub(super) prompt_text: &'a str,
    pub(super) active_workspace: Option<&'a WorkspaceSnapshot>,
    pub(super) force_reconstruct: bool,
    pub(super) ignore_checkpoint: bool,
    pub(super) compression_enabled: bool,
    pub(super) exclude_event_id: Option<EventId>,
}

/// Records `pkg` with the critical content it replaced by a `payload_ref`, so a
/// handoff whose references cannot be resolved is never delivered.
pub(super) async fn persist_handoff_event(
    state: &Arc<ServerState>,
    session_id: &SessionId,
    turn_id: &TurnId,
    runtime_id: &RuntimeId,
    model_id: &str,
    pkg: &HandoffPackage,
) -> Result<(), JsonRpcError> {
    let now_ms = now_epoch_ms();
    let degraded_blobs = pkg
        .degraded_payloads
        .iter()
        .map(|payload| PayloadBlob::from_bytes(payload.as_bytes().to_vec(), now_ms))
        .collect();
    state
        .store
        .append_event_with_blobs(
            NewSessionEvent {
                session_id: session_id.clone(),
                turn_id: turn_id.clone(),
                runtime_id: runtime_id.clone(),
                model_id: Some(model_id.to_owned()),
                kind: EventKind::Handoff,
                criticality: Criticality::Critical,
                content: crate::redaction::redact_async(
                    state.redactor.snapshot(),
                    pkg.rendered.clone(),
                )
                .await,
                created_at_ms: now_ms,
            },
            degraded_blobs,
        )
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
        roots,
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

    let confirmed_through = checkpoint.as_ref().map(|cp| cp.last_confirmed_event_id);

    let mut delta = state
        .store
        .list_events_after(session_id.clone(), confirmed_through)
        .await
        .map_err(|err| core_to_rpc(&err, &state.redactor))?;
    if let Some(excluded) = exclude_event_id {
        delta.retain(|ev| ev.event_id != excluded);
    }

    let has_meaningful_delta = delta
        .iter()
        .any(|ev| !matches!(ev.kind, EventKind::Handoff | EventKind::PermissionDecision));
    let budget = TokenBudget::new(state.config.context.max_handoff_tokens)
        .map_err(|err| core_to_rpc(&err, &state.redactor))?;
    let active_files = match roots {
        Some(roots) if has_meaningful_delta && budget.max_tokens() >= 640 => {
            super::file_verify::verified_activity(state, session_id, roots, active_workspace).await
        }
        _ => Vec::new(),
    };
    let workspace_hints = match roots {
        Some(roots)
            if checkpoint.is_none()
                && state.config.context.workspace_memory.enabled
                && budget.max_tokens() >= 640 =>
        {
            let exclude: BTreeSet<_> = active_files
                .iter()
                .filter(|(_, disk)| {
                    *disk != kat0_nexus_core::session::files::FileDiskState::Missing
                })
                .map(|(touch, _)| touch.rel_path.clone())
                .collect();
            super::file_verify::hints(state, session_id, roots, active_workspace, &exclude).await
        }
        _ => Vec::new(),
    };
    if !has_meaningful_delta && workspace_hints.is_empty() {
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

    let (retrieved_events, confirmed_history_tokens) = match confirmed_through {
        Some(history_bound) => {
            let confirmed_bytes = state
                .store
                .history_bytes_up_to(session_id.clone(), history_bound)
                .await
                .map_err(|err| core_to_rpc(&err, &state.redactor))?;
            let retrieved = fetch_retrieved_events(
                state,
                session_id,
                prompt_text,
                history_bound,
                exclude_event_id,
            )
            .await;
            (retrieved, estimate_tokens(confirmed_bytes))
        }
        None => (Vec::new(), 0),
    };

    let protected_critical_count = delta
        .iter()
        .filter(|ev| ev.criticality == Criticality::Critical)
        .count();
    let (tool_output_refs, spilled_payload_saved_tokens) =
        collect_payload_refs_from_events(state, session_id, &delta).await;
    let payload_ref_count = tool_output_refs.len();
    let delta_has_workspace_diff = delta.iter().any(|ev| ev.kind == EventKind::WorkspaceDiff);

    let backend = state
        .config
        .context
        .compression
        .backend_for(compression_enabled);
    let sources = Arc::new(HandoffSources {
        active_files,
        workspace_hints,
        builder: HandoffBuilder::new(budget, state.config.context.deduplicate),
        compressor: if backend == CompressionBackend::Noop {
            Arc::new(NoopCompressor)
        } else {
            Arc::clone(&state.compressor)
        },
        session_id: session_id.clone(),
        target_runtime: runtime_id.clone(),
        checkpoint,
        events: delta,
        tasks,
        // Already redacted: a degraded snapshot is persisted exactly as rendered.
        workspace: active_workspace
            .filter(|_| !delta_has_workspace_diff)
            .map(|snapshot| redact_snapshot(snapshot, &state.redactor)),
        tool_output_refs,
        confirmed_history_tokens,
        spilled_payload_saved_tokens,
        mcp_progressive_saved_tokens: compute_mcp_progressive_savings(state),
    });

    let mut pkg = build_offloaded(&sources, retrieved_events, &state.redactor).await?;
    // Without a checkpoint there is no history outside the delta, so what the
    // budget trimmed from its start is only reachable through full-text recovery.
    if confirmed_through.is_none()
        && let Some(trimmed_through) = pkg.trimmed_through_event_id
    {
        let recovered = fetch_retrieved_events(
            state,
            session_id,
            prompt_text,
            trimmed_through,
            exclude_event_id,
        )
        .await;
        if !recovered.is_empty() {
            pkg = build_offloaded(&sources, recovered, &state.redactor).await?;
        }
    }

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

    Ok(Some((pkg, backend.as_str().to_owned())))
}

/// Owned inputs shared by the successive builds of a single handoff.
struct HandoffSources {
    workspace_hints: Vec<kat0_nexus_core::session::files::WorkspaceRelPath>,
    active_files: Vec<super::file_verify::VerifiedTouch>,
    builder: HandoffBuilder,
    compressor: Arc<dyn PromptCompressor>,
    session_id: SessionId,
    target_runtime: RuntimeId,
    checkpoint: Option<Checkpoint>,
    /// Events after `checkpoint`; earlier ones are only estimated.
    events: Vec<SessionEvent>,
    tasks: Vec<TaskItem>,
    workspace: Option<WorkspaceSnapshot>,
    tool_output_refs: Vec<ToolOutputRef>,
    confirmed_history_tokens: usize,
    spilled_payload_saved_tokens: usize,
    mcp_progressive_saved_tokens: usize,
}

impl HandoffSources {
    fn build(&self, retrieved_events: &[SessionEvent]) -> HandoffPackage {
        self.builder.build(
            HandoffInput {
                active_files: &self.active_files,
                workspace_hints: &self.workspace_hints,
                session_id: self.session_id.clone(),
                target_runtime: self.target_runtime.clone(),
                checkpoint: self.checkpoint.as_ref(),
                events: &self.events,
                tasks: &self.tasks,
                latest_workspace: self.workspace.as_ref(),
                retrieved_events,
                tool_output_refs: &self.tool_output_refs,
                confirmed_history_tokens: self.confirmed_history_tokens,
                spilled_payload_saved_tokens: self.spilled_payload_saved_tokens,
                mcp_progressive_saved_tokens: self.mcp_progressive_saved_tokens,
            },
            self.compressor.as_ref(),
        )
    }
}

/// Offloads CPU-bound BPE token counting and compression to the blocking pool.
async fn build_offloaded(
    sources: &Arc<HandoffSources>,
    retrieved_events: Vec<SessionEvent>,
    redactor: &SharedRedactor,
) -> Result<HandoffPackage, JsonRpcError> {
    let sources = Arc::clone(sources);
    tokio::task::spawn_blocking(move || sources.build(&retrieved_events))
        .await
        .map_err(|err| {
            core_to_rpc(
                &CoreError::Runtime(format!("handoff worker join error: {err}")),
                redactor,
            )
        })
}

fn redact_snapshot(snapshot: &WorkspaceSnapshot, redactor: &SharedRedactor) -> WorkspaceSnapshot {
    WorkspaceSnapshot {
        git_head: snapshot
            .git_head
            .as_deref()
            .map(|head| redactor.redact(head)),
        git_status_summary: redactor.redact(&snapshot.git_status_summary),
        diff_stat: redactor.redact(&snapshot.diff_stat),
        ..snapshot.clone()
    }
}

/// Approximates the tokens of confirmed history from its size, without loading it.
fn estimate_tokens(content_bytes: u64) -> usize {
    usize::try_from(content_bytes.div_ceil(ESTIMATED_BYTES_PER_TOKEN)).unwrap_or(usize::MAX)
}

/// Searches up to five events no newer than `through_event_id` matching the prompt.
async fn fetch_retrieved_events(
    state: &ServerState,
    session_id: &SessionId,
    prompt_text: &str,
    through_event_id: EventId,
    exclude_event_id: Option<EventId>,
) -> Vec<SessionEvent> {
    if !state.config.context.retrieval.enabled {
        return Vec::new();
    }
    let events = match state
        .store
        .search_events(
            session_id.clone(),
            prompt_text.to_owned(),
            5,
            Some(through_event_id),
        )
        .await
    {
        Ok(events) => events,
        Err(err) => {
            tracing::warn!(error = %state.redactor.redact(&err.to_string()), "handoff event search degraded");
            return Vec::new();
        }
    };
    events
        .into_iter()
        .filter(|ev| {
            ev.event_id <= through_event_id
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
            "Lexical compression degraded safely (fallback = uncompressed)",
            &redactor,
        )
        .await;
        emit_notice_if_supported(
            caps,
            out_tx,
            session_id,
            "warning",
            "Context compression fallback",
            "Lexical compression fell back to uncompressed handoff within token budget.",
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

    let overflow_detail = if pkg.critical_overflow {
        " User directives and tasks alone exceed the handoff budget and were kept verbatim."
    } else {
        ""
    };
    if pkg.critical_overflow || !pkg.degraded_payloads.is_empty() {
        emit_notice_if_supported(
            caps,
            out_tx,
            session_id,
            "warning",
            "Handoff budget exceeded by critical content",
            &format!(
                "{} critical payload(s) moved to a recoverable payload_ref (resolve_payload_ref).{overflow_detail}",
                pkg.degraded_payloads.len()
            ),
            &redactor,
        )
        .await;
    }
}

/// Collects the distinct payloads referenced by `events`, newest first, within
/// [`MAX_PAYLOAD_REFS_PER_HANDOFF`] and [`MAX_PAYLOAD_REF_BYTES_PER_HANDOFF`].
///
/// A citation is untrusted text: only payloads owned by `session_id` are loaded.
async fn collect_payload_refs_from_events(
    state: &ServerState,
    session_id: &SessionId,
    events: &[SessionEvent],
) -> (Vec<ToolOutputRef>, usize) {
    let mut seen: HashSet<ContentHash> = HashSet::new();
    let hashes: Vec<ContentHash> = events
        .iter()
        .rev()
        // Prior handoffs only repeat references owned by the events themselves.
        .filter(|event| event.kind != EventKind::Handoff)
        .flat_map(|event| payload_ref_hashes(&event.content))
        .filter(|hash| seen.insert(hash.clone()))
        .take(MAX_PAYLOAD_REF_CANDIDATES)
        .collect();

    let mut remaining_bytes = MAX_PAYLOAD_REF_BYTES_PER_HANDOFF;
    let mut fetched_blobs: Vec<(ContentHash, Vec<u8>)> = Vec::new();
    for hash in hashes {
        if fetched_blobs.len() == MAX_PAYLOAD_REFS_PER_HANDOFF {
            break;
        }
        match state
            .store
            .session_references_blob(session_id.clone(), hash.clone())
            .await
        {
            Ok(true) => {}
            Ok(false) => continue,
            Err(err) => {
                tracing::warn!(error = %state.redactor.redact(&err.to_string()), "handoff payload ownership lookup degraded");
                continue;
            }
        }
        match state.store.get_payload_blob(hash.clone()).await {
            Ok(Some(blob)) if blob.content_bytes.len() <= remaining_bytes => {
                remaining_bytes -= blob.content_bytes.len();
                fetched_blobs.push((hash, blob.content_bytes));
            }
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(error = %state.redactor.redact(&err.to_string()), "handoff payload retrieval degraded");
            }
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
    .unwrap_or_else(|err| {
        tracing::warn!(error = %state.redactor.redact(&err.to_string()), "handoff payload processing degraded");
        (Vec::new(), 0)
    })
}

/// Yields every well-formed `[payload_ref:<hash>]` found in `content`.
fn payload_ref_hashes(content: &str) -> impl Iterator<Item = ContentHash> + '_ {
    content
        .split("[payload_ref:")
        .skip(1)
        .filter_map(|rest| rest.split_once(']'))
        .filter_map(|(hex, _)| ContentHash::from_hex(hex.to_owned()).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AcpServer;
    use kat0_nexus_core::config::NexusConfig;
    use kat0_nexus_core::jsonrpc::ERR_INTERNAL;
    use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
    use kat0_nexus_runtimes::AgentRegistry;
    use kat0_nexus_store::AsyncSqliteStore;

    #[tokio::test]
    async fn handoff_redacts_store_errors_in_rpc_response() -> Result<(), Box<dyn std::error::Error>>
    {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("handoff.sqlite");
        let store = AsyncSqliteStore::open(&path).await?;
        let connection = rusqlite::Connection::open(path)?;
        connection.execute_batch("DROP TABLE checkpoints")?;

        let mut redactor = SecretRedactor::default();
        redactor.register("checkpoints".into());
        let server = AcpServer::new(
            NexusConfig::default(),
            store,
            AgentRegistry::with_adapters(Vec::new(), 0, None),
            redactor.clone(),
            WireTracer::new(false, 512, redactor)?,
        );
        let (out_tx, _out_rx) = mpsc::channel(1);
        let result = build_handoff_if_needed(
            &server.state,
            &out_tx,
            HandoffBuildRequest {
                roots: None,
                session_id: &SessionId::new("handoff-test")?,
                runtime_id: &RuntimeId::new("handoff-test")?,
                prompt_text: "resume",
                active_workspace: None,
                force_reconstruct: false,
                ignore_checkpoint: false,
                compression_enabled: false,
                exclude_event_id: None,
            },
        )
        .await;
        assert!(matches!(
            result,
            Err(err) if err.code == ERR_INTERNAL && err.message.contains("[REDACTED]")
                && !err.message.contains("checkpoints")
        ));
        Ok(())
    }
}
