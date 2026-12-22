// SPDX-License-Identifier: AGPL-3.0-only

//! Reproducible Context Retrieval evaluation suite (Phase 2 — Step 7).
//!
//! Evaluates **Context Retrieval** independently from **Context Optimization**
//! against any [`SessionStore`] implementation (pure Layer 1 — no `rusqlite`
//! or `tokio` dependency here).
//!
//! Measures:
//! - Information-retrieval quality on pre-checkpoint history (`Recall@5`,
//!   `Precision@5`, `MRR` — Mean Reciprocal Rank) across multilingual
//!   Spanish/English/Rust scenarios with diacritics, stemming, error codes,
//!   file paths, architecture decisions, and spilled `payload_ref` logs.
//! - End-to-end handoff comparison across three strategies:
//!   1. **Full history replay** (no optimization — baseline tokens & fact coverage).
//!   2. **Optimized WITHOUT retrieval** (checkpoints + dedup + lexical compression, no FTS5).
//!   3. **Optimized WITH retrieval** (checkpoints + dedup + lexical compression + FTS5 v4 + 20% reserve).

mod calibration;

use std::collections::HashSet;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::session::{
    Checkpoint, Criticality, EventId, EventKind, MAX_EVENT_PAGE_SIZE, PayloadBlob, RuntimeId,
    SessionId, TokenBudget, ToolOutputRef, TurnId,
};
use kat0_nexus_core::traits::{NewSessionEvent, SessionStore};
use serde::{Deserialize, Serialize};

use crate::llmlingua::Llmlingua2Compressor;
use crate::{HandoffBuilder, HandoffInput, NoopCompressor};

/// Top-K cutoff used for retrieval evaluation (`Recall@5`, `Precision@5`).
const EVAL_TOP_K: usize = 5;

/// Per-scenario retrieval evaluation result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct RetrievalCaseResult {
    /// Short stable identifier for the scenario.
    pub(crate) case_id: String,
    /// Human-readable description of what retrieval capability is tested.
    pub(crate) description: String,
    /// Query submitted to the session store's FTS5 retriever.
    pub(crate) query: String,
    /// Number of ground-truth relevant pre-checkpoint events in the scenario.
    pub(crate) relevant_count: usize,
    /// Number of candidate events returned in top-K (`k = 5`).
    pub(crate) retrieved_count: usize,
    /// Number of ground-truth relevant events found within top-K.
    pub(crate) hits_in_top_k: usize,
    /// `Recall@5` (`hits_in_top_k / relevant_count`, `0.0..=1.0`).
    pub(crate) recall_at_k: f64,
    /// Legacy precision among returned rows (`hits_in_top_k / retrieved_count`).
    pub(crate) precision_at_k: f64,
    /// Strict Precision@K, treating unfilled positions as misses (`hits_in_top_k / K`).
    #[serde(default)]
    pub(crate) precision_at_fixed_k: f64,
    /// Reciprocal rank (`1.0 / rank_of_first_relevant_hit`, `0.0` if missed).
    pub(crate) reciprocal_rank: f64,
    /// Golden fact coverage (`0.0..=100.0`) in the handoff WITHOUT retrieval.
    pub(crate) fact_coverage_without_retrieval_pct: f64,
    /// Golden fact coverage (`0.0..=100.0`) in the handoff WITH retrieval.
    pub(crate) fact_coverage_with_retrieval_pct: f64,
}

/// End-to-end comparison entry across all scenarios for one handoff strategy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct EndToEndRetrievalStrategy {
    /// Strategy display name.
    pub(crate) strategy_name: String,
    /// Total delivered tokens summed across all scenarios.
    pub(crate) total_delivered_tokens: usize,
    /// Token savings percentage relative to naive full-history replay (`0.0..=100.0`).
    pub(crate) net_savings_pct: f64,
    /// Mean percentage of golden pre-checkpoint facts preserved in the handoff (`0.0..=100.0`).
    pub(crate) mean_fact_coverage_pct: f64,
}

/// Complete reproducible Context Retrieval benchmark report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RetrievalBenchmarkReport {
    /// Top-K parameter evaluated (currently `5`).
    pub top_k: usize,
    /// Number of multi-turn scenarios evaluated.
    pub scenario_count: usize,
    /// Mean `Recall@K` across all scenarios (`0.0..=1.0`).
    pub mean_recall_at_k: f64,
    /// Mean legacy precision among returned rows, treating empty results as zero.
    pub mean_precision_at_k: f64,
    /// Mean strict Precision@K using a fixed denominator of K.
    #[serde(default)]
    pub mean_precision_at_fixed_k: f64,
    /// Mean Reciprocal Rank (`MRR`) across all scenarios (`0.0..=1.0`).
    pub mean_mrr: f64,
    /// Detailed metrics per scenario.
    pub(crate) cases: Vec<RetrievalCaseResult>,
    /// Three-way end-to-end comparison (Full History vs Optimized w/o Retrieval vs Optimized w/ Retrieval).
    pub(crate) end_to_end: Vec<EndToEndRetrievalStrategy>,
    /// Evaluation of the same scenarios with reranking bonuses disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bm25_only: Option<Box<RetrievalBenchmarkReport>>,
    /// Store-backed E4–E6 file-context comparison and constant calibration sweeps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    workspace_calibration: Option<calibration::WorkspaceCalibrationReport>,
}

impl RetrievalBenchmarkReport {
    /// Adds a second report produced from the same corpus using BM25 alone.
    #[must_use]
    pub fn with_bm25_comparison(mut self, mut bm25_report: Self) -> Self {
        bm25_report.bm25_only = None;
        self.bm25_only = Some(Box::new(bm25_report));
        self
    }

    /// Formats a human-readable summary table for `kat0-nexus context bench-retrieval`.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "kat0-nexus context bench-retrieval ({} scenarios, top-k={})\n",
            self.scenario_count, self.top_k
        ));
        out.push_str(&format!(
            "FTS5 with bonuses: Recall@{}={:.1}% | Precision@{}={:.1}% | Returned-row precision={:.1}% | MRR={:.3}\n",
            self.top_k,
            self.mean_recall_at_k * 100.0,
            self.top_k,
            self.mean_precision_at_fixed_k * 100.0,
            self.mean_precision_at_k * 100.0,
            self.mean_mrr,
        ));
        if let Some(bm25) = &self.bm25_only {
            out.push_str(&format!(
                "BM25 without bonuses: Recall@{}={:.1}% | Precision@{}={:.1}% | Returned-row precision={:.1}% | MRR={:.3}\n",
                self.top_k, bm25.mean_recall_at_k * 100.0, self.top_k,
                bm25.mean_precision_at_fixed_k * 100.0, bm25.mean_precision_at_k * 100.0, bm25.mean_mrr,
            ));
        }
        out.push_str(
            "--------------------------------------------------------------------------------\n",
        );
        out.push_str("Per-scenario retrieval breakdown:\n");
        for case in &self.cases {
            out.push_str(&format!(
                "- {} ({})\n  hits={}/{} (returned={}) | Recall@{}={:.1}% | Precision@{}={:.1}% | Returned-row precision={:.1}% | RR={:.3}\n  fact_coverage: without_retrieval={:.1}% -> with_retrieval={:.1}%\n",
                case.case_id,
                case.description,
                case.hits_in_top_k,
                case.relevant_count,
                case.retrieved_count,
                self.top_k,
                case.recall_at_k * 100.0,
                self.top_k,
                case.precision_at_fixed_k * 100.0,
                case.precision_at_k * 100.0,
                case.reciprocal_rank,
                case.fact_coverage_without_retrieval_pct,
                case.fact_coverage_with_retrieval_pct,
            ));
        }
        out.push_str(
            "--------------------------------------------------------------------------------\n",
        );
        out.push_str("End-to-end comparison (Context Optimization vs Context Retrieval):\n");
        for strat in &self.end_to_end {
            out.push_str(&format!(
                "- {}\n  delivered_tokens={} (savings={:.1}%) | mean_fact_coverage={:.1}%\n",
                strat.strategy_name,
                strat.total_delivered_tokens,
                strat.net_savings_pct,
                strat.mean_fact_coverage_pct,
            ));
        }
        if let Some(cal) = &self.workspace_calibration {
            cal.render_text(&mut out);
        }
        out
    }
}

struct SeededEvent {
    kind: EventKind,
    criticality: Criticality,
    content: String,
    is_relevant: bool,
}

struct ScenarioSpec {
    case_id: &'static str,
    description: &'static str,
    session_id: &'static str,
    query: &'static str,
    pre_checkpoint: Vec<SeededEvent>,
    post_checkpoint: Vec<SeededEvent>,
    golden_facts: Vec<&'static str>,
    spilled_blob: Option<Vec<u8>>,
}

/// Executes the reproducible Context Retrieval benchmark against `store`.
///
/// Populates realistic multi-turn sessions with pre-checkpoint golden facts,
/// post-checkpoint delta noise, Spanish diacritics, English stemming, technical
/// identifiers (`E0382`, file paths, `snake_case`), and spilled `payload_ref`
/// blobs, then measures `Recall@5`, `Precision@5`, `MRR`, and end-to-end
/// fact coverage vs token reduction.
pub fn run_retrieval_benchmark(
    store: &dyn SessionStore,
) -> Result<RetrievalBenchmarkReport, CoreError> {
    let specs = build_scenarios();
    let runtime_src = RuntimeId::new("codex")?;
    let runtime_dst = RuntimeId::new("antigravity")?;
    let handoff_budget = TokenBudget::new(1_200)?;
    let full_budget = TokenBudget::new(32_000)?;
    let builder_opt = HandoffBuilder::new(handoff_budget, true);
    let builder_full = HandoffBuilder::new(full_budget, false);
    let compressor = Llmlingua2Compressor::local_default();

    let mut cases = Vec::with_capacity(specs.len());
    let mut full_tokens_total = 0usize;
    let mut full_cov_sum = 0.0f64;
    let mut no_ret_tokens_total = 0usize;
    let mut no_ret_cov_sum = 0.0f64;
    let mut with_ret_tokens_total = 0usize;
    let mut with_ret_cov_sum = 0.0f64;

    let mut ts: i64 = 1_750_000_000_000;

    for (idx, spec) in specs.iter().enumerate() {
        let sid = SessionId::new(spec.session_id)?;
        store.ensure_session(&sid, None, ts)?;
        ts += 100;

        let mut spilled_ref_opt: Option<ToolOutputRef> = None;
        let mut spilled_blob_opt: Option<PayloadBlob> = None;
        let mut blob_hash_str = String::new();
        if let Some(blob_bytes) = &spec.spilled_blob {
            let blob = PayloadBlob::from_bytes(blob_bytes.clone(), ts);
            blob_hash_str = blob.blob_hash.as_str().to_owned();
            let preview_raw = String::from_utf8_lossy(blob_bytes);
            let preview = preview_raw.chars().take(120).collect::<String>();
            spilled_ref_opt = Some(ToolOutputRef {
                blob_hash: blob.blob_hash.clone(),
                byte_len: blob.content_bytes.len(),
                preview,
            });
            spilled_blob_opt = Some(blob);
            ts += 50;
        }

        let mut relevant_ids: HashSet<EventId> = HashSet::new();
        let mut last_pre_id = EventId(0);

        for (ev_idx, item) in spec.pre_checkpoint.iter().enumerate() {
            let turn = TurnId::new(format!("turn-pre-{idx}-{ev_idx}"))?;
            let content = if blob_hash_str.is_empty() {
                item.content.clone()
            } else {
                item.content.replace("{BLOB_HASH}", &blob_hash_str)
            };
            let cited_blobs = spilled_blob_opt
                .as_slice()
                .iter()
                .filter(|blob| content.contains(blob.blob_hash.as_str()))
                .cloned()
                .collect::<Vec<_>>();
            let event = NewSessionEvent {
                session_id: sid.clone(),
                turn_id: turn,
                runtime_id: runtime_src.clone(),
                model_id: None,
                kind: item.kind,
                criticality: item.criticality,
                content,
                created_at_ms: ts,
            };
            let persisted = store.append_event_with_blobs(&event, &cited_blobs)?;
            ts += 100;
            last_pre_id = persisted.event_id;
            if item.is_relevant {
                relevant_ids.insert(persisted.event_id);
            }
        }

        let checkpoint = Checkpoint {
            session_id: sid.clone(),
            runtime_id: runtime_dst.clone(),
            last_confirmed_event_id: last_pre_id,
            updated_at_ms: ts,
        };
        store.set_checkpoint(&checkpoint)?;
        ts += 100;

        for (ev_idx, item) in spec.post_checkpoint.iter().enumerate() {
            let turn = TurnId::new(format!("turn-post-{idx}-{ev_idx}"))?;
            store.append_event(&NewSessionEvent {
                session_id: sid.clone(),
                turn_id: turn,
                runtime_id: runtime_src.clone(),
                model_id: None,
                kind: item.kind,
                criticality: item.criticality,
                content: item.content.clone(),
                created_at_ms: ts,
            })?;
            ts += 100;
        }

        // Retrieve pre-checkpoint candidates via FTS5 v4 (strictly <= checkpoint).
        let retrieved = store.search_events(&sid, spec.query, EVAL_TOP_K, Some(last_pre_id))?;

        let mut hits_in_top_k = 0usize;
        let mut first_relevant_rank: Option<usize> = None;
        for (rank_zero, ev) in retrieved.iter().enumerate() {
            if relevant_ids.contains(&ev.event_id) {
                hits_in_top_k += 1;
                if first_relevant_rank.is_none() {
                    first_relevant_rank = Some(rank_zero + 1);
                }
            }
        }

        let relevant_count = relevant_ids.len();
        let retrieved_count = retrieved.len();
        let recall_at_k = if relevant_count == 0 {
            1.0
        } else {
            (hits_in_top_k as f64) / (relevant_count as f64)
        };
        let precision_at_k = if retrieved_count == 0 {
            0.0
        } else {
            (hits_in_top_k as f64) / (retrieved_count as f64)
        };
        let reciprocal_rank = first_relevant_rank.map_or(0.0, |r| 1.0 / (r as f64));

        // End-to-end handoff comparison across the 3 strategies.
        let last_event_id = store.latest_event_id(&sid)?.unwrap_or(last_pre_id);
        let all_events = store.list_events_page(&sid, None, last_event_id, MAX_EVENT_PAGE_SIZE)?;
        let tool_refs_slice: Vec<ToolOutputRef> = spilled_ref_opt.into_iter().collect();

        // 1) Full history replay (baseline).
        let full_pkg = builder_full.build(
            HandoffInput {
                active_files: &[],
                workspace_hints: &[],
                session_id: sid.clone(),
                target_runtime: runtime_dst.clone(),
                checkpoint: None,
                events: &all_events,
                tasks: &[],
                latest_workspace: None,
                retrieved_events: &[],
                tool_output_refs: &tool_refs_slice,
                confirmed_history_tokens: 0,
                spilled_payload_saved_tokens: 0,
                mcp_progressive_saved_tokens: 0,
            },
            &NoopCompressor,
        );
        let full_cov = fact_coverage_pct(&full_pkg.rendered, &spec.golden_facts);
        full_tokens_total = full_tokens_total.saturating_add(full_pkg.estimated_final_tokens);
        full_cov_sum += full_cov;

        // 2) Optimized WITHOUT retrieval.
        let no_ret_pkg = builder_opt.build(
            HandoffInput {
                active_files: &[],
                workspace_hints: &[],
                session_id: sid.clone(),
                target_runtime: runtime_dst.clone(),
                checkpoint: Some(&checkpoint),
                events: &all_events,
                tasks: &[],
                latest_workspace: None,
                retrieved_events: &[],
                tool_output_refs: &[],
                confirmed_history_tokens: 0,
                spilled_payload_saved_tokens: 0,
                mcp_progressive_saved_tokens: 0,
            },
            &compressor,
        );
        let no_ret_cov = fact_coverage_pct(&no_ret_pkg.rendered, &spec.golden_facts);
        no_ret_tokens_total = no_ret_tokens_total.saturating_add(no_ret_pkg.estimated_final_tokens);
        no_ret_cov_sum += no_ret_cov;

        // 3) Optimized WITH FTS5 v4 retrieval + 20% budget reserve.
        let with_ret_pkg = builder_opt.build(
            HandoffInput {
                active_files: &[],
                workspace_hints: &[],
                session_id: sid,
                target_runtime: runtime_dst.clone(),
                checkpoint: Some(&checkpoint),
                events: &all_events,
                tasks: &[],
                latest_workspace: None,
                retrieved_events: &retrieved,
                tool_output_refs: &tool_refs_slice,
                confirmed_history_tokens: 0,
                spilled_payload_saved_tokens: 0,
                mcp_progressive_saved_tokens: 0,
            },
            &compressor,
        );
        let with_ret_cov = fact_coverage_pct(&with_ret_pkg.rendered, &spec.golden_facts);
        with_ret_tokens_total =
            with_ret_tokens_total.saturating_add(with_ret_pkg.estimated_final_tokens);
        with_ret_cov_sum += with_ret_cov;

        cases.push(RetrievalCaseResult {
            case_id: spec.case_id.to_owned(),
            description: spec.description.to_owned(),
            query: spec.query.to_owned(),
            relevant_count,
            retrieved_count,
            hits_in_top_k,
            recall_at_k,
            precision_at_k,
            precision_at_fixed_k: hits_in_top_k as f64 / EVAL_TOP_K as f64,
            reciprocal_rank,
            fact_coverage_without_retrieval_pct: no_ret_cov,
            fact_coverage_with_retrieval_pct: with_ret_cov,
        });
    }

    let n = cases.len().max(1) as f64;
    let mean_recall_at_k = cases.iter().map(|c| c.recall_at_k).sum::<f64>() / n;
    let mean_precision_at_k = cases.iter().map(|c| c.precision_at_k).sum::<f64>() / n;
    let mean_precision_at_fixed_k = cases.iter().map(|c| c.precision_at_fixed_k).sum::<f64>() / n;
    let mean_mrr = cases.iter().map(|c| c.reciprocal_rank).sum::<f64>() / n;

    let savings_vs_full = |delivered: usize| -> f64 {
        if full_tokens_total == 0 {
            0.0
        } else {
            let saved = full_tokens_total.saturating_sub(delivered);
            (saved as f64) * 100.0 / (full_tokens_total as f64)
        }
    };

    let end_to_end = vec![
        EndToEndRetrievalStrategy {
            strategy_name: "Full history replay (baseline)".to_owned(),
            total_delivered_tokens: full_tokens_total,
            net_savings_pct: 0.0,
            mean_fact_coverage_pct: full_cov_sum / n,
        },
        EndToEndRetrievalStrategy {
            strategy_name: "Optimized WITHOUT retrieval (checkpoint + lexical compression)"
                .to_owned(),
            total_delivered_tokens: no_ret_tokens_total,
            net_savings_pct: savings_vs_full(no_ret_tokens_total),
            mean_fact_coverage_pct: no_ret_cov_sum / n,
        },
        EndToEndRetrievalStrategy {
            strategy_name: "Optimized WITH retrieval (FTS5 v4 + 20% budget reserve)".to_owned(),
            total_delivered_tokens: with_ret_tokens_total,
            net_savings_pct: savings_vs_full(with_ret_tokens_total),
            mean_fact_coverage_pct: with_ret_cov_sum / n,
        },
    ];

    let workspace_calibration = calibration::evaluate_workspace_calibration(store)?;

    Ok(RetrievalBenchmarkReport {
        top_k: EVAL_TOP_K,
        scenario_count: cases.len(),
        mean_recall_at_k,
        mean_precision_at_k,
        mean_precision_at_fixed_k,
        mean_mrr,
        cases,
        end_to_end,
        bm25_only: None,
        workspace_calibration: Some(workspace_calibration),
    })
}

fn fact_coverage_pct(rendered: &str, golden_facts: &[&str]) -> f64 {
    if golden_facts.is_empty() {
        return 100.0;
    }
    let matched = golden_facts
        .iter()
        .filter(|needle| rendered.contains(**needle))
        .count();
    (matched as f64) * 100.0 / (golden_facts.len() as f64)
}

fn filler_event(idx: usize, topic: &str) -> SeededEvent {
    SeededEvent {
        kind: EventKind::AssistantMessage,
        criticality: Criticality::Compressible,
        content: format!(
            "Turn note #{idx} covering general {topic}: reviewed terminal spacing, markdown headings, \
             table column alignment, and helper documentation comments without changing runtime state."
        ),
        is_relevant: false,
    }
}

fn build_scenarios() -> Vec<ScenarioSpec> {
    let mut scenarios = vec![
        // Scenario 1: Spanish diacritics + Rust compiler error + exact path.
        ScenarioSpec {
            case_id: "spanish-diacritics-error-path",
            description: "Spanish diacritic folding + Rust E0382 error code + file path anchor",
            session_id: "bench-ret-s1",
            query: "Necesito revisar por que fallo la autenticacion con el error E0382 en crates/acp/src/server.rs",
            pre_checkpoint: vec![
                filler_event(1, "CLI help text"),
                SeededEvent {
                    kind: EventKind::AssistantMessage,
                    criticality: Criticality::Compressible,
                    content: "Diagnóstico de autenticación: el error E0382 ocurrió en crates/acp/src/server.rs al mover active_turn_attribution durante el cambio de proveedor.".to_owned(),
                    is_relevant: true,
                },
                filler_event(2, "README badges"),
                SeededEvent {
                    kind: EventKind::ToolResult,
                    criticality: Criticality::Critical,
                    content: "cargo test --workspace failed: error[E0382]: borrow of moved value `active_turn_attribution` at crates/acp/src/server.rs:894".to_owned(),
                    is_relevant: true,
                },
                filler_event(3, "changelog bullets"),
                filler_event(4, "doctor table width"),
                filler_event(5, "emoji cleanup"),
                filler_event(6, "terminal colors"),
                filler_event(7, "release checklist"),
                filler_event(8, "version bump notes"),
            ],
            post_checkpoint: vec![
                SeededEvent {
                    kind: EventKind::UserPrompt,
                    criticality: Criticality::Critical,
                    content: "Ahora revisa el formato del comando doctor y prepara la siguiente prueba.".to_owned(),
                    is_relevant: false,
                },
                filler_event(9, "doctor output"),
                filler_event(10, "table borders"),
                filler_event(11, "CLI exit codes"),
                filler_event(12, "help flags"),
            ],
            golden_facts: vec![
                "E0382",
                "crates/acp/src/server.rs",
                "active_turn_attribution",
            ],
            spilled_blob: None,
        },
        // Scenario 2: English Porter stemming + security invariants.
        ScenarioSpec {
            case_id: "english-stemming-security",
            description: "Porter stemming (compiling/compiled, validating/validated) + security invariants",
            session_id: "bench-ret-s2",
            query: "Before release verify validated cap_std path handling and how compiled child runtimes handle process isolation",
            pre_checkpoint: vec![
                filler_event(1, "license header check"),
                SeededEvent {
                    kind: EventKind::UserPrompt,
                    criticality: Criticality::Critical,
                    content: "Security invariant: keep validating workspace paths with cap_std::fs::Dir and bind the local MCP broker strictly to 127.0.0.1 loopback.".to_owned(),
                    is_relevant: true,
                },
                filler_event(2, "crate layout"),
                filler_event(3, "clippy lints"),
                SeededEvent {
                    kind: EventKind::AssistantMessage,
                    criticality: Criticality::Compressible,
                    content: "Confirmed that compiling with rustix::process::kill_process_group preserves process isolation for child runtimes without any unsafe blocks.".to_owned(),
                    is_relevant: true,
                },
                filler_event(4, "doc warnings"),
                filler_event(5, "toml formatting"),
                filler_event(6, "snapshot review"),
                filler_event(7, "cargo metadata"),
                filler_event(8, "deny.toml check"),
            ],
            post_checkpoint: vec![
                SeededEvent {
                    kind: EventKind::UserPrompt,
                    criticality: Criticality::Critical,
                    content: "Update the release summary with the new benchmark metrics.".to_owned(),
                    is_relevant: false,
                },
                filler_event(9, "release summary"),
                filler_event(10, "markdown tables"),
                filler_event(11, "benchmark output"),
                filler_event(12, "json serialization"),
            ],
            golden_facts: vec![
                "cap_std::fs::Dir",
                "127.0.0.1",
                "rustix::process::kill_process_group",
            ],
            spilled_blob: None,
        },
        // Scenario 3: Architecture decision buried 15 turns earlier + heavy delta narrative stress.
        ScenarioSpec {
            case_id: "deep-adr-under-budget-pressure",
            description: "Pre-checkpoint ADR buried behind heavy post-checkpoint narrative (tests 20% retrieval reserve)",
            session_id: "bench-ret-s3",
            query: "Cual fue la decision de ADR-04 sobre session_events_fts y ContextBudgetReserve en migrations.rs?",
            pre_checkpoint: vec![
                SeededEvent {
                    kind: EventKind::AssistantMessage,
                    criticality: Criticality::Compressible,
                    content: "ADR-04 decision: migrate session_events_fts to tokenize='porter unicode61 remove_diacritics 2' and enforce ContextBudgetReserve at 20 percent so narrative never starves retrieval.".to_owned(),
                    is_relevant: true,
                },
                SeededEvent {
                    kind: EventKind::WorkspaceDiff,
                    criticality: Criticality::Critical,
                    content: "HEAD: 9f41a2b\nstatus:\n M crates/store/src/migrations.rs\n M crates/context/src/lib.rs\ndiff_stat: 2 files changed (ADR-04 FTS5 migration)".to_owned(),
                    is_relevant: true,
                },
                filler_event(1, "ui polish"),
                filler_event(2, "error wording"),
                filler_event(3, "logging levels"),
                filler_event(4, "tracing spans"),
                filler_event(5, "config defaults"),
                filler_event(6, "cli arguments"),
                filler_event(7, "stdout flushing"),
                filler_event(8, "stderr redaction"),
            ],
            post_checkpoint: vec![
                SeededEvent {
                    kind: EventKind::UserPrompt,
                    criticality: Criticality::Critical,
                    content: "Continua con el refactor de formato del CLI.".to_owned(),
                    is_relevant: false,
                },
                SeededEvent {
                    kind: EventKind::AssistantMessage,
                    criticality: Criticality::Compressible,
                    content: "Detailed narrative commentary about CLI column widths and alignment across narrow terminal viewports. ".repeat(35),
                    is_relevant: false,
                },
                SeededEvent {
                    kind: EventKind::AssistantMessage,
                    criticality: Criticality::Compressible,
                    content: "Secondary lengthy narrative about JSON pretty printing and optional flags in standalone CLI diagnostics. ".repeat(35),
                    is_relevant: false,
                },
                filler_event(9, "status output"),
                filler_event(10, "table padding"),
            ],
            golden_facts: vec![
                "ADR-04",
                "porter unicode61",
                "ContextBudgetReserve",
                "crates/store/src/migrations.rs",
            ],
            spilled_blob: None,
        },
        // Scenario 4: Spilled build log payload_ref + bilingual query.
        ScenarioSpec {
            case_id: "spilled-payload-ref-bilingual",
            description: "Recovering pre-checkpoint spilled payload_ref failure via bilingual technical query",
            session_id: "bench-ret-s4",
            query: "Resuelve el fallo de codex_app_server_handshake y revisa el payload_ref en crates/runtime/src/codex.rs",
            pre_checkpoint: vec![
                filler_event(1, "initial setup"),
                filler_event(2, "binary discovery"),
                SeededEvent {
                    kind: EventKind::ToolResult,
                    criticality: Criticality::Critical,
                    content: "cargo test -p kat0-nexus-runtime failed on codex_app_server_handshake; full trace stored in [payload_ref:{BLOB_HASH}] (deadlock_detector_timeout_ms=45000 at crates/runtime/src/codex.rs:412)".to_owned(),
                    is_relevant: true,
                },
                filler_event(3, "model catalog cache"),
                filler_event(4, "sandbox defaults"),
                filler_event(5, "config schema"),
                filler_event(6, "permission matrix"),
                filler_event(7, "status notifications"),
                filler_event(8, "telemetry counters"),
                filler_event(9, "sqlite wal mode"),
            ],
            post_checkpoint: vec![
                SeededEvent {
                    kind: EventKind::UserPrompt,
                    criticality: Criticality::Critical,
                    content: "Verifica los logs de redaccion antes de cerrar la sesion.".to_owned(),
                    is_relevant: false,
                },
                filler_event(10, "wire tracer"),
                filler_event(11, "secret patterns"),
                filler_event(12, "unit tests"),
                filler_event(13, "doc links"),
            ],
            golden_facts: vec![
                "codex_app_server_handshake",
                "payload_ref:",
                "deadlock_detector_timeout_ms=45000",
                "crates/runtime/src/codex.rs:412",
            ],
            spilled_blob: Some(
                b"FAILURE codex_app_server_handshake: deadlock_detector_timeout_ms=45000 at crates/runtime/src/codex.rs:412\nstack frame 0: initialize_handshake\nstack frame 1: wait_for_response\n".to_vec(),
            ),
        },
    ];
    scenarios.extend(challenge_scenarios());
    scenarios
}

fn challenge_scenarios() -> [ScenarioSpec; 4] {
    [
        challenge(
            "paraphrase-no-overlap",
            "English paraphrase without shared vocabulary",
            "How do I recover a deleted document?",
            "Restore vanished files from yesterday’s Glacier archive.",
            "Glacier archive",
            "The deleted document feature is covered in the onboarding slides.",
        ),
        challenge(
            "cross-language-es-en",
            "Spanish query against English history",
            "¿Dónde guardamos las copias de seguridad nocturnas?",
            "Nightly backups are retained in the Northstar vault.",
            "Northstar vault",
            "El borrador de la guía enumera copias de seguridad nocturnas.",
        ),
        challenge(
            "cross-language-en-es",
            "English query against Spanish history",
            "How long do we retain emergency backups?",
            "Conservar los respaldos de emergencia durante cuarenta y dos días.",
            "cuarenta y dos días",
            "A mock product screen asks about emergency backups but has placeholder data.",
        ),
        challenge(
            "overlapping-distractors",
            "Shared technical keywords in an extended history with irrelevant entries",
            "sqlite checkpoint threshold wal",
            "SQLite checkpoint threshold WAL: 4096 pages.",
            "4096 pages",
            "sqlite checkpoint threshold wal",
        ),
    ]
}

fn challenge(
    id: &'static str,
    description: &'static str,
    query: &'static str,
    answer: &'static str,
    fact: &'static str,
    distractor: &'static str,
) -> ScenarioSpec {
    let mut history = vec![SeededEvent {
        kind: EventKind::UserPrompt,
        criticality: Criticality::Critical,
        content: answer.to_owned(),
        is_relevant: true,
    }];
    history.extend((1..=24).map(|index| filler_event(index, "editor layout")));
    history.extend((1..=8).map(|index| SeededEvent {
        kind: EventKind::AssistantMessage,
        criticality: Criticality::Compressible,
        content: format!("Draft {index}: {distractor}"),
        is_relevant: false,
    }));
    ScenarioSpec {
        case_id: id,
        description,
        session_id: id,
        query,
        pre_checkpoint: history,
        post_checkpoint: vec![filler_event(25, "current editor layout")],
        golden_facts: vec![fact],
        spilled_blob: None,
    }
}
