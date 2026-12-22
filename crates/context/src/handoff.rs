// SPDX-License-Identifier: AGPL-3.0-only

//! Assembly of bounded, delimited cross-runtime handoff packages.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Instant;

use kat0_nexus_core::framing::{generate_framing_nonce, neutralize_closing_tags};
use kat0_nexus_core::session::{
    Checkpoint, ContentHash, Criticality, EventId, EventKind, HandoffPackage, RuntimeId,
    SessionEvent, SessionId, TaskItem, TokenBudget, TokenSavingsBreakdown, ToolOutputRef,
    WorkspaceSnapshot,
};
use kat0_nexus_core::traits::PromptCompressor;

mod critical;
mod envelope;
mod files;
mod narrative;
mod refs;

use critical::CriticalBlocks;
use envelope::{Root, Section};
use narrative::FittedNarrative;
use refs::collect_tool_and_fts_refs;

use crate::count_tokens;

/// Structured inputs used by [`HandoffBuilder::build`] to assemble a delimited
/// cross-runtime handoff package.
#[derive(Debug)]
pub struct HandoffInput<'a> {
    /// Verified paths from a trusted workspace, only used without a checkpoint.
    pub workspace_hints: &'a [kat0_nexus_core::session::files::WorkspaceRelPath],
    /// Recent session activity, newest first, paired with trusted disk observations.
    pub active_files: &'a [(
        kat0_nexus_core::session::files::SessionFileTouch,
        kat0_nexus_core::session::files::FileDiskState,
    )],
    /// Logical session being transferred.
    pub session_id: SessionId,
    /// Target runtime receiving the handoff.
    pub target_runtime: RuntimeId,
    /// Last confirmed checkpoint for `target_runtime` (`None` triggers
    /// conservative full reconstruction).
    pub checkpoint: Option<&'a Checkpoint>,
    /// Chronologically ordered events from the logical session. Events at or before
    /// `checkpoint` may be omitted when `confirmed_history_tokens` accounts for them.
    pub events: &'a [SessionEvent],
    /// Structured task items rendered verbatim inside `<task_state>`.
    pub tasks: &'a [TaskItem],
    /// Most recent workspace drift snapshot rendered verbatim in `<workspace_diff>`.
    pub latest_workspace: Option<&'a WorkspaceSnapshot>,
    /// Optional historical events retrieved via SQLite FTS5 outside the visible delta.
    pub retrieved_events: &'a [SessionEvent],
    /// References to spilled large outputs stored in `payload_blobs`.
    pub tool_output_refs: &'a [ToolOutputRef],
    /// Estimated tokens of confirmed history omitted from `events`, counted as saved
    /// by the checkpoint (`0` when `events` holds the whole history).
    pub confirmed_history_tokens: usize,
    /// Tokens avoided by spilling oversized tool payloads to `payload_blobs`.
    pub spilled_payload_saved_tokens: usize,
    /// Tokens avoided by progressive MCP tool discovery vs full schema injection.
    pub mcp_progressive_saved_tokens: usize,
}

/// Builds bounded, delimited handoff packages for switching between runtimes.
#[derive(Debug, Clone, Copy)]
pub struct HandoffBuilder {
    budget: TokenBudget,
    deduplicate: bool,
}

/// Chronological delta split by protection level.
#[derive(Default)]
struct Delta {
    directives: Vec<String>,
    workspace: CriticalBlocks,
    failures: CriticalBlocks,
    narrative: Vec<NarrativeBlock>,
    critical_event_ids: HashSet<EventId>,
    through_event_id: Option<EventId>,
    original_tokens: usize,
    original_bytes: usize,
    full_history_tokens: usize,
    checkpoint_saved_tokens: usize,
    dedup_saved_tokens: usize,
    deduplicated_events: usize,
}

struct NarrativeBlock {
    event_id: EventId,
    header: String,
    text: String,
}

/// Compressed, already neutralized narrative plus its compression telemetry.
#[derive(Default)]
struct CompressedNarrative {
    text: String,
    saved_tokens: usize,
    elapsed_ms: u64,
    used_fallback: bool,
}

impl HandoffBuilder {
    /// Creates a new builder with a validated token budget.
    #[must_use]
    pub const fn new(budget: TokenBudget, deduplicate: bool) -> Self {
        Self {
            budget,
            deduplicate,
        }
    }

    /// Assembles an incremental (or conservatively reconstructed) handoff package.
    ///
    /// Invariants enforced:
    /// 1. Only events strictly after `checkpoint` enter the delta (`None` reconstructs all).
    /// 2. Prior `EventKind::Handoff` and `EventKind::PermissionDecision` events are excluded.
    /// 3. `<user_directives>` holds user prompts only; it and `<task_state>` are
    ///    **never** compressed, truncated, or degraded.
    /// 4. `<workspace_diff>` and `<tool_failures>` are never compressed; when they do
    ///    not fit, their oldest blocks move to a `payload_ref` reported in
    ///    [`HandoffPackage::degraded_payloads`].
    /// 5. Compressible narrative is deduplicated keeping the last occurrence,
    ///    compressed toward the remaining budget, and trimmed from its oldest end.
    /// 6. Every section is neutralized, framed with a per-handoff nonce, and
    ///    charged with its envelope; optional content never exceeds the budget.
    pub fn build(
        &self,
        input: HandoffInput<'_>,
        compressor: &dyn PromptCompressor,
    ) -> HandoffPackage {
        self.build_with_nonce(input, compressor, &generate_framing_nonce())
    }

    /// [`Self::build`] with a caller-chosen nonce, so benchmarks and snapshots
    /// are reproducible to the token.
    pub(crate) fn build_with_nonce(
        &self,
        input: HandoffInput<'_>,
        compressor: &dyn PromptCompressor,
        nonce: &str,
    ) -> HandoffPackage {
        let max_tokens = self.budget.max_tokens();
        let reconstructed = input.checkpoint.is_none();
        let mut delta = self.collect_delta(&input);

        let root = Root {
            mode: if reconstructed {
                "reconstructed"
            } else {
                "incremental"
            },
            nonce,
        };

        let task_lines: Vec<String> = input
            .tasks
            .iter()
            .map(|t| format!("- [{}] {}: {}", t.status.as_str(), t.task_id, t.title))
            .collect();
        let directives = Section::UserDirectives.render(nonce, &delta.directives);
        let tasks = Section::TaskState.render(nonce, &task_lines);
        let directives_and_tasks = count_tokens(&directives) + count_tokens(&tasks);
        let omitted_root_tokens = root.envelope_tokens(true);
        let verbatim_tokens = omitted_root_tokens + directives_and_tasks;

        // Critical ceiling: diffs degrade first, failure summaries last.
        let mut degraded_payloads = Vec::new();
        let mut workspace = Section::WorkspaceDiff.render(nonce, delta.workspace.lines());
        let mut failures = Section::ToolFailures.render(nonce, delta.failures.lines());
        let mut workspace_tokens = count_tokens(&workspace);
        let mut failure_tokens = count_tokens(&failures);
        let excess =
            (verbatim_tokens + workspace_tokens + failure_tokens).saturating_sub(max_tokens);
        if excess > 0
            && let Some(payload) = delta.workspace.degrade_oldest(excess)
        {
            degraded_payloads.push(payload);
            workspace = Section::WorkspaceDiff.render(nonce, delta.workspace.lines());
            workspace_tokens = count_tokens(&workspace);
        }
        let excess =
            (verbatim_tokens + workspace_tokens + failure_tokens).saturating_sub(max_tokens);
        if excess > 0
            && let Some(payload) = delta.failures.degrade_oldest(excess)
        {
            degraded_payloads.push(payload);
            failures = Section::ToolFailures.render(nonce, delta.failures.lines());
            failure_tokens = count_tokens(&failures);
        }
        let critical_tokens = verbatim_tokens + workspace_tokens + failure_tokens;
        let (mut active_files, emitted_active_paths) = files::render(
            &input,
            nonce,
            (max_tokens / 10)
                .min(320)
                .min(max_tokens.saturating_sub(critical_tokens)),
        );
        let used = critical_tokens + count_tokens(&active_files);
        let mut hints = String::new();
        if reconstructed {
            let budget = max_tokens.saturating_sub(used).min(160);
            let mut remaining =
                budget.saturating_sub(Section::WorkspaceHints.reference_delimiter_tokens(nonce));
            let mut lines = Vec::new();
            let mut seen_hints = BTreeSet::new();
            for path in input.workspace_hints {
                if emitted_active_paths.contains(path) || !seen_hints.insert(path) {
                    continue;
                }
                if lines.len() == 16 || remaining == 0 {
                    break;
                }
                let line = serde_json::json!({"rel_path":path})
                    .to_string()
                    .replace('<', "\\u003c")
                    .replace('>', "\\u003e");
                let cost = count_tokens(&format!("{line}\n"));
                if cost <= remaining {
                    lines.push(line);
                    remaining -= cost;
                }
            }
            if !lines.is_empty() {
                hints = Section::WorkspaceHints.render(nonce, &lines);
            }
        }
        let fixed_tokens = used + count_tokens(&hints);
        let remaining = max_tokens.saturating_sub(fixed_tokens);

        // Reserve a retrieval quota (~20%, at least 128 tokens) so the narrative
        // never starves `<tool_output_refs>`.
        let has_retrieval_items =
            !input.retrieved_events.is_empty() || !input.tool_output_refs.is_empty();
        let retrieval_reserve = if has_retrieval_items {
            (remaining / 5).max(128).min(remaining)
        } else {
            0
        };
        let mut narrative_budget = remaining
            .saturating_sub(retrieval_reserve)
            .saturating_sub(Section::RecentEvents.envelope_tokens(nonce));
        let compressed = compress_narrative(&delta.narrative, compressor, narrative_budget);
        let mut fitted = FittedNarrative::fit(&compressed.text, narrative_budget);
        let mut narrative = render_narrative(&compressed.text, &fitted, nonce);

        let trimmed_count = trimmed_blocks(
            &delta.narrative,
            &compressed.text,
            fitted.kept_start(&compressed.text),
        );
        let visible_event_ids: HashSet<EventId> = delta
            .critical_event_ids
            .iter()
            .copied()
            .chain(
                delta.narrative[trimmed_count..]
                    .iter()
                    .map(|block| block.event_id),
            )
            .collect();
        let mut narrative_tokens = count_tokens(&narrative);
        let refs_budget = remaining
            .saturating_sub(narrative_tokens)
            .saturating_sub(Section::ToolOutputRefs.envelope_tokens(nonce));
        let mut ref_lines = collect_tool_and_fts_refs(
            input.tool_output_refs,
            input.retrieved_events,
            &visible_event_ids,
            refs_budget,
        );

        // Every section starts with '<' after a newline, an o200k_base
        // pre-tokenization boundary. Sum component costs before rendering, drop
        // references from the end before reducing the narrative, and verify the
        // rendered document once against `max_tokens`.
        let normal_root_tokens = root.envelope_tokens(false);
        let mut fixed_body_tokens = fixed_tokens.saturating_sub(omitted_root_tokens);
        let ref_delimiter_tokens = Section::ToolOutputRefs.reference_delimiter_tokens(nonce);
        let (rendered, estimated_final_tokens) = loop {
            let omitted = !delta.narrative.is_empty() && narrative.is_empty();
            let root_tokens = if omitted {
                omitted_root_tokens
            } else {
                normal_root_tokens
            };
            let without_refs = root_tokens + fixed_body_tokens + narrative_tokens;
            ref_lines.fit(
                max_tokens.saturating_sub(without_refs),
                ref_delimiter_tokens,
            );
            let tokens = without_refs + ref_lines.tokens(ref_delimiter_tokens);
            let excess = tokens.saturating_sub(max_tokens);
            if excess > 0 && !narrative.is_empty() {
                narrative_budget = narrative_budget.saturating_sub(excess);
                fitted = FittedNarrative::fit(&compressed.text, narrative_budget);
                narrative = render_narrative(&compressed.text, &fitted, nonce);
                narrative_tokens = count_tokens(&narrative);
                continue;
            }

            let refs = ref_lines.render(nonce);
            let rendered = root.render(
                &[
                    &directives,
                    &tasks,
                    &workspace,
                    &failures,
                    &active_files,
                    &hints,
                    &narrative,
                    &refs,
                ],
                omitted,
            );
            let actual_tokens = count_tokens(&rendered);
            let actual_excess = actual_tokens.saturating_sub(max_tokens);
            if actual_excess == 0 {
                break (rendered, actual_tokens);
            }
            if !hints.is_empty() {
                fixed_body_tokens = fixed_body_tokens.saturating_sub(count_tokens(&hints));
                hints.clear();
                continue;
            }
            if ref_lines.pop() {
                continue;
            }
            if !active_files.is_empty() {
                fixed_body_tokens = fixed_body_tokens.saturating_sub(count_tokens(&active_files));
                active_files.clear();
                continue;
            }
            if narrative.is_empty() {
                break (rendered, actual_tokens);
            }
            narrative_budget = narrative_budget.saturating_sub(actual_excess);
            fitted = FittedNarrative::fit(&compressed.text, narrative_budget);
            narrative = render_narrative(&compressed.text, &fitted, nonce);
            narrative_tokens = count_tokens(&narrative);
        };
        let trimmed_count = trimmed_blocks(
            &delta.narrative,
            &compressed.text,
            fitted.kept_start(&compressed.text),
        );
        let trimmed_through_event_id = delta.narrative[..trimmed_count]
            .last()
            .map(|block| block.event_id);

        let baseline_full_history_tokens = delta
            .full_history_tokens
            .saturating_add(input.spilled_payload_saved_tokens)
            .saturating_add(input.mcp_progressive_saved_tokens);

        HandoffPackage {
            session_id: input.session_id,
            target_runtime: input.target_runtime,
            through_event_id: delta.through_event_id,
            estimated_original_bytes: delta.original_bytes,
            estimated_final_bytes: rendered.len(),
            estimated_original_tokens: delta.original_tokens,
            estimated_final_tokens,
            rendered,
            savings: TokenSavingsBreakdown {
                baseline_full_history_tokens,
                checkpoint_saved_tokens: delta.checkpoint_saved_tokens,
                dedup_saved_tokens: delta.dedup_saved_tokens,
                fts5_and_ref_saved_tokens: input.spilled_payload_saved_tokens,
                mcp_progressive_saved_tokens: input.mcp_progressive_saved_tokens,
                compression_saved_tokens: compressed.saved_tokens,
            },
            deduplicated_events: delta.deduplicated_events,
            compression_ms: compressed.elapsed_ms,
            used_fallback: compressed.used_fallback,
            reconstructed,
            trimmed_through_event_id,
            degraded_payloads,
            critical_overflow: estimated_final_tokens > max_tokens,
        }
    }

    fn collect_delta(&self, input: &HandoffInput<'_>) -> Delta {
        let min_event_id = input
            .checkpoint
            .map_or(0, |checkpoint| checkpoint.last_confirmed_event_id.0);
        let last_occurrences = if self.deduplicate {
            last_occurrences(input.events, min_event_id)
        } else {
            HashMap::new()
        };

        let mut delta = Delta {
            full_history_tokens: input.confirmed_history_tokens,
            checkpoint_saved_tokens: input.confirmed_history_tokens,
            ..Delta::default()
        };
        for event in input.events.iter().filter(|event| is_transferable(event)) {
            let event_tokens = count_tokens(&event.content);
            delta.full_history_tokens = delta.full_history_tokens.saturating_add(event_tokens);
            if event.event_id.0 <= min_event_id {
                delta.checkpoint_saved_tokens =
                    delta.checkpoint_saved_tokens.saturating_add(event_tokens);
                continue;
            }

            delta.through_event_id = Some(event.event_id);
            delta.original_tokens = delta.original_tokens.saturating_add(event_tokens);
            delta.original_bytes = delta.original_bytes.saturating_add(event.content.len());

            let header = format!(
                "[#{} {} @ {}]",
                event.event_id.0,
                event.kind.as_str(),
                event.runtime_id
            );
            match (event.kind, event.criticality) {
                (EventKind::WorkspaceDiff, _) => {
                    delta.critical_event_ids.insert(event.event_id);
                    delta.workspace.push(format!("{header}\n{}", event.content));
                }
                (EventKind::UserPrompt, Criticality::Critical) => {
                    delta.critical_event_ids.insert(event.event_id);
                    delta.directives.push(format!("{header} {}", event.content));
                }
                (_, Criticality::Critical) => {
                    delta.critical_event_ids.insert(event.event_id);
                    delta.failures.push(format!("{header} {}", event.content));
                }
                (_, Criticality::Compressible) => {
                    let superseded = dedup_key(event)
                        .and_then(|key| last_occurrences.get(&key))
                        .is_some_and(|last| *last != event.event_id);
                    if superseded {
                        delta.deduplicated_events = delta.deduplicated_events.saturating_add(1);
                        delta.dedup_saved_tokens =
                            delta.dedup_saved_tokens.saturating_add(event_tokens);
                        continue;
                    }
                    delta.narrative.push(NarrativeBlock {
                        event_id: event.event_id,
                        text: format!("{header}\n{}", event.content),
                        header,
                    });
                }
            }
        }
        // The live snapshot is newer than any recorded drift event.
        if let Some(snapshot) = input.latest_workspace {
            delta.workspace.push(snapshot.render_summary());
        }
        delta
    }
}

type DedupKey<'a> = (EventKind, &'a RuntimeId, &'a ContentHash);

/// Identity of a deduplicable event. Tool results are excluded because repeated
/// outcomes (`pass`, `fail`, `pass`) are meaningful on their own.
fn dedup_key(event: &SessionEvent) -> Option<DedupKey<'_>> {
    (event.kind != EventKind::ToolResult).then_some((
        event.kind,
        &event.runtime_id,
        &event.content_hash,
    ))
}

fn last_occurrences(events: &[SessionEvent], min_event_id: u64) -> HashMap<DedupKey<'_>, EventId> {
    events
        .iter()
        .filter(|event| {
            event.event_id.0 > min_event_id
                && event.criticality == Criticality::Compressible
                && is_transferable(event)
        })
        .filter_map(|event| dedup_key(event).map(|key| (key, event.event_id)))
        .collect()
}

const fn is_transferable(event: &SessionEvent) -> bool {
    !matches!(
        event.kind,
        EventKind::Handoff | EventKind::PermissionDecision
    )
}

fn compress_narrative(
    blocks: &[NarrativeBlock],
    compressor: &dyn PromptCompressor,
    budget_tokens: usize,
) -> CompressedNarrative {
    if blocks.is_empty() {
        return CompressedNarrative::default();
    }
    let raw = blocks
        .iter()
        .map(|block| block.text.as_str())
        .collect::<Vec<_>>()
        .join("\n\n");
    let Ok(budget) = TokenBudget::new(budget_tokens) else {
        return CompressedNarrative {
            text: neutralize_closing_tags(&raw).into_owned(),
            ..CompressedNarrative::default()
        };
    };

    let started = Instant::now();
    let result = compressor.compress(&raw, budget);
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    match result {
        Ok(text) => CompressedNarrative {
            saved_tokens: count_tokens(&raw).saturating_sub(count_tokens(&text)),
            text: neutralize_closing_tags(&text).into_owned(),
            elapsed_ms,
            used_fallback: false,
        },
        Err(_) => CompressedNarrative {
            text: neutralize_closing_tags(&raw).into_owned(),
            saved_tokens: 0,
            elapsed_ms,
            used_fallback: true,
        },
    }
}

fn render_narrative(text: &str, fitted: &FittedNarrative, nonce: &str) -> String {
    match fitted.render(text) {
        Some(body) if !body.is_empty() => Section::RecentEvents.render(nonce, &[body]),
        _ => String::new(),
    }
}

/// Counts the oldest narrative blocks whose beginning was cut before
/// `kept_start`, locating each event header in order inside `text`.
///
/// Blocks whose header is missing were rewritten by the compressor; they count as
/// trimmed only when a newer block is.
fn trimmed_blocks(blocks: &[NarrativeBlock], text: &str, kept_start: usize) -> usize {
    if kept_start == 0 {
        return 0;
    }
    if kept_start >= text.len() {
        return blocks.len();
    }
    let mut cursor = 0_usize;
    let mut trimmed = 0_usize;
    for (index, block) in blocks.iter().enumerate() {
        let Some(offset) = text[cursor..].find(&block.header) else {
            continue;
        };
        let position = cursor + offset;
        if position >= kept_start {
            break;
        }
        trimmed = index + 1;
        cursor = position + block.header.len();
    }
    trimmed
}

#[cfg(test)]
mod tests;
