// SPDX-License-Identifier: AGPL-3.0-only

//! Reproducible Context Optimization benchmark suite (Stage 5 Go/No-Go #5).
//!
//! Compares three strategies on a representative multilingual corpus (Spanish,
//! English, Rust code blocks, unified Git diffs, compiler errors, repeated
//! narrative, spilled large logs, and progressive MCP tool schemas):
//! 1. **Baseline (no optimization):** naive full-history replay + full MCP schemas + inline logs.
//! 2. **Structural optimization:** checkpoints + `blake3` dedup + FTS5/`payload_ref` + progressive MCP.
//! 3. **Structural + Lexical compression:** adds the 512-token chunked heuristic lexical classifier.
//!
//! Measures verbatim preservation of critical directives, code, diffs,
//! compiler errors, and exact CLI commands, and reports net token savings,
//! disaggregated savings, p95 latency, and process peak RSS.

mod fixtures;
mod handoff_eval;

use std::fmt::Write as _;
use std::time::Instant;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::session::{
    Checkpoint, ContentHash, EventId, EventKind, RuntimeId, SessionEvent, SessionId, TaskItem,
    TaskStatus, TokenBudget, TokenSavingsBreakdown, ToolOutputRef, TurnId, WorkspaceSnapshot,
};
use serde::{Deserialize, Serialize};

use crate::llmlingua::{LLMLINGUA2_MULTILINGUAL_SPEC, Llmlingua2Compressor};
use crate::{HandoffBuilder, HandoffInput, NoopCompressor, count_tokens};

/// Handoff budget shared by every optimized strategy, tight enough for the
/// narrative not to fit: compression only runs on narrative over budget.
const BENCHMARK_BUDGET_TOKENS: usize = 408;

/// Fixed framing nonce keeping token counts identical across runs.
const BENCHMARK_NONCE: &str = "5f1c9a7e3b2d8046";

/// Aggregate benchmark result for one optimization strategy across the corpus.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct StrategyBenchmarkResult {
    /// Human-readable strategy name.
    pub(crate) strategy_name: String,
    /// Total baseline tokens across all benchmark cases (naive replay).
    pub(crate) baseline_tokens: usize,
    /// Total final delivered tokens across all benchmark cases.
    pub(crate) final_tokens: usize,
    /// Net token reduction percentage relative to naive baseline (`0.0..=100.0`).
    pub(crate) net_savings_pct: f64,
    /// Disaggregated, non-double-counted savings breakdown across the corpus.
    pub(crate) savings: TokenSavingsBreakdown,
    /// 95th-percentile latency in milliseconds per handoff across iterations.
    pub(crate) p95_latency_ms: f64,
    /// Mean latency in milliseconds per handoff across iterations.
    pub(crate) avg_latency_ms: f64,
    /// Observed process peak resident memory (RSS) in KiB, when available.
    pub(crate) peak_rss_kb: Option<u64>,
    /// Percentage of critical invariants preserved verbatim (`100.0` required).
    pub(crate) critical_preservation_pct: f64,
    /// Number of compression fallbacks triggered during the benchmark.
    pub(crate) fallback_count: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct McpSchemaTokens {
    direct: usize,
    progressive: usize,
    saved: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct BenchmarkMethodology {
    measured: Vec<String>,
    simulated: Vec<String>,
    mcp_schema_tokens: McpSchemaTokens,
}

/// Complete reproducible benchmark report comparing all three strategies.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContextBenchmarkReport {
    /// Number of corpus scenarios evaluated per iteration.
    pub corpus_cases: usize,
    /// Number of timed iterations executed per strategy.
    pub iterations: usize,
    /// Ordered strategy comparison results (Baseline, Structural, Local Lexical).
    pub(crate) strategies: Vec<StrategyBenchmarkResult>,
    #[serde(default)]
    methodology: BenchmarkMethodology,
    #[serde(default)]
    workloads: Vec<fixtures::WorkloadMeasurement>,
    #[serde(default)]
    handoff_comparison: Vec<handoff_eval::HandoffComparisonEntry>,
}

impl ContextBenchmarkReport {
    /// Formats a human-readable summary table for `kat0-nexus context bench`.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "kat0-nexus context bench ({} corpus cases x {} iterations)\n",
            self.corpus_cases, self.iterations
        ));
        out.push_str(&format!(
            "Reference model metadata (model not executed): {} (license={}, window={} tok, est_disk={} MiB, est_ram={} MiB)\n",
            LLMLINGUA2_MULTILINGUAL_SPEC.model_id,
            LLMLINGUA2_MULTILINGUAL_SPEC.spdx_license,
            LLMLINGUA2_MULTILINGUAL_SPEC.max_sequence_tokens,
            LLMLINGUA2_MULTILINGUAL_SPEC.disk_footprint_mb,
            LLMLINGUA2_MULTILINGUAL_SPEC.peak_ram_mb,
        ));
        let schema = &self.methodology.mcp_schema_tokens;
        let _ = writeln!(
            out,
            "Measured: {}\nSimulated: {}\nEstimated MCP schema tokens per scenario: direct={} progressive={} saved={}",
            self.methodology.measured.join("; "),
            self.methodology.simulated.join("; "),
            schema.direct,
            schema.progressive,
            schema.saved,
        );
        out.push_str(
            "--------------------------------------------------------------------------------\n",
        );
        for s in &self.strategies {
            let rss = s.peak_rss_kb.map_or_else(
                || "n/a".to_owned(),
                |kb| format!("{:.1} MiB", kb as f64 / 1024.0),
            );
            out.push_str(&format!(
                "- {}\n  estimated tokens: {} -> {} (net savings: {:.1}%)\n  breakdown (disjoint): checkpoint={}, dedup={}, fts5/ref={}, mcp_prog={}, compression={}\n  latency: avg={:.2}ms, p95={:.2}ms | peak_rss={} | critical_preserved={:.1}% | fallbacks={}\n",
                s.strategy_name,
                s.baseline_tokens,
                s.final_tokens,
                s.net_savings_pct,
                s.savings.checkpoint_saved_tokens,
                s.savings.dedup_saved_tokens,
                s.savings.fts5_and_ref_saved_tokens,
                s.savings.mcp_progressive_saved_tokens,
                s.savings.compression_saved_tokens,
                s.avg_latency_ms,
                s.p95_latency_ms,
                rss,
                s.critical_preservation_pct,
                s.fallback_count,
            ));
        }
        if !self.workloads.is_empty() {
            out.push_str(
                "\nPerformance workloads (local inline MCP and terminal simulations, measured handoff)\n",
            );
            out.push_str("CPU is benchmark-thread time. Peak RSS is cumulative for the process.\n");
            for workload in &self.workloads {
                workload.render_text(&mut out);
            }
        }
        if !self.handoff_comparison.is_empty() {
            out.push_str(
                "\nE4-E6 Handoff comparison (inline file-activity baseline vs <active_files> and <workspace_hints>)\n",
            );
            for entry in &self.handoff_comparison {
                entry.render_text(&mut out);
            }
        }
        out
    }
}

struct CorpusScenario {
    session_id: SessionId,
    target_runtime: RuntimeId,
    checkpoint: Option<Checkpoint>,
    events: Vec<SessionEvent>,
    tasks: Vec<TaskItem>,
    workspace: Option<WorkspaceSnapshot>,
    retrieved: Vec<SessionEvent>,
    tool_refs: Vec<ToolOutputRef>,
    spilled_payload_saved_tokens: usize,
    inline_payload_tokens: usize,
    critical_assertions: Vec<&'static str>,
}

/// Reads the current process peak resident set size (`VmHWM`) in KiB on Linux
/// without `unsafe` code; returns `None` on unsupported platforms.
#[must_use]
pub fn read_peak_rss_kb() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:") {
                let first = rest.split_whitespace().next()?;
                return first.parse::<u64>().ok();
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Runs the reproducible multilingual Context Optimization benchmark across
/// `iterations` passes (clamped to `1..=50`).
pub fn run_context_benchmark(iterations: usize) -> Result<ContextBenchmarkReport, CoreError> {
    let iters = iterations.clamp(1, 50);
    let scenarios = build_corpus()?;
    let budget = TokenBudget::new(BENCHMARK_BUDGET_TOKENS)?;
    let schemas = count_mcp_schema_tokens()?;

    // 1. Baseline (naive full history + inline spilled logs + full MCP tool schemas).
    let baseline = evaluate_baseline(&scenarios, iters, &schemas);

    // 2. Structural optimization (checkpoints + blake3 dedup + FTS5/payload_ref + progressive MCP).
    let structural = evaluate_builder(
        "Structural (checkpoints + blake3 + FTS5/refs + progressive MCP)",
        &scenarios,
        iters,
        budget,
        &NoopCompressor,
        &schemas,
        baseline.baseline_tokens,
    );

    // 3. Structural + heuristic lexical 512-token classification pipeline.
    let lexical = Llmlingua2Compressor::local_default();
    let combined = evaluate_builder(
        "Structural + Lexical compression (512-token pipeline)",
        &scenarios,
        iters,
        budget,
        &lexical,
        &schemas,
        baseline.baseline_tokens,
    );

    Ok(ContextBenchmarkReport {
        corpus_cases: scenarios.len(),
        iterations: iters,
        strategies: vec![baseline, structural, combined],
        workloads: fixtures::measure_workloads(iters)?,
        handoff_comparison: handoff_eval::measure_handoff_comparison(iters)?,
        methodology: BenchmarkMethodology {
            measured: [
                "local BPE token counts for rendered content and serialized MCP descriptors",
                "local rendering and token-counting latency",
                "workload wall time and thread CPU time when available",
                "process-wide peak RSS when available",
                "verbatim preservation on the fixture",
            ]
            .map(str::to_owned)
            .into(),
            simulated: [
                "checkpoint, retrieved events and spilled build log supplied as fixtures",
                "direct MCP catalog versus progressive discovery plus one described tool",
                "local inline MCP and terminal payloads, without transport or process I/O",
            ]
            .map(str::to_owned)
            .into(),
            mcp_schema_tokens: schemas,
        },
    })
}

fn evaluate_baseline(
    scenarios: &[CorpusScenario],
    iterations: usize,
    schemas: &McpSchemaTokens,
) -> StrategyBenchmarkResult {
    let mut latencies_ms = Vec::with_capacity(scenarios.len() * iterations);
    let mut total_baseline_tokens = 0usize;
    let mut checks_total = 0usize;
    let mut checks_passed = 0usize;

    for iter in 0..iterations {
        for sc in scenarios {
            let start = Instant::now();
            let mut raw = String::new();
            for ev in &sc.events {
                raw.push_str(&ev.content);
                raw.push('\n');
            }
            let raw_tokens = count_tokens(&raw)
                .saturating_add(sc.inline_payload_tokens)
                .saturating_add(schemas.direct);
            latencies_ms.push(start.elapsed().as_secs_f64() * 1_000.0);

            if iter == 0 {
                total_baseline_tokens = total_baseline_tokens.saturating_add(raw_tokens);
                for needle in &sc.critical_assertions {
                    checks_total = checks_total.saturating_add(1);
                    if raw.contains(needle) {
                        checks_passed = checks_passed.saturating_add(1);
                    }
                }
            }
        }
    }

    let (avg_ms, p95_ms) = summarize_latencies(&mut latencies_ms);
    StrategyBenchmarkResult {
        strategy_name: "Baseline (no optimization)".to_owned(),
        baseline_tokens: total_baseline_tokens,
        final_tokens: total_baseline_tokens,
        net_savings_pct: 0.0,
        savings: TokenSavingsBreakdown {
            baseline_full_history_tokens: total_baseline_tokens,
            ..TokenSavingsBreakdown::default()
        },
        p95_latency_ms: p95_ms,
        avg_latency_ms: avg_ms,
        peak_rss_kb: read_peak_rss_kb(),
        critical_preservation_pct: ratio_pct(checks_passed, checks_total),
        fallback_count: 0,
    }
}

fn evaluate_builder(
    name: &str,
    scenarios: &[CorpusScenario],
    iterations: usize,
    budget: TokenBudget,
    compressor: &dyn kat0_nexus_core::traits::PromptCompressor,
    schemas: &McpSchemaTokens,
    total_baseline: usize,
) -> StrategyBenchmarkResult {
    let builder = HandoffBuilder::new(budget, true);
    let mut latencies_ms = Vec::with_capacity(scenarios.len() * iterations);
    let mut total_final = 0usize;
    let mut agg_savings = TokenSavingsBreakdown {
        baseline_full_history_tokens: total_baseline,
        ..TokenSavingsBreakdown::default()
    };
    let mut checks_total = 0usize;
    let mut checks_passed = 0usize;
    let mut fallback_count = 0usize;

    for iter in 0..iterations {
        for sc in scenarios {
            let start = Instant::now();
            let pkg = builder.build_with_nonce(
                HandoffInput {
                    active_files: &[],
                    workspace_hints: &[],
                    session_id: sc.session_id.clone(),
                    target_runtime: sc.target_runtime.clone(),
                    checkpoint: sc.checkpoint.as_ref(),
                    events: &sc.events,
                    tasks: &sc.tasks,
                    latest_workspace: sc.workspace.as_ref(),
                    retrieved_events: &sc.retrieved,
                    tool_output_refs: &sc.tool_refs,
                    confirmed_history_tokens: 0,
                    spilled_payload_saved_tokens: sc.spilled_payload_saved_tokens,
                    mcp_progressive_saved_tokens: schemas.saved,
                },
                compressor,
                BENCHMARK_NONCE,
            );
            latencies_ms.push(start.elapsed().as_secs_f64() * 1_000.0);

            if iter == 0 {
                total_final = total_final
                    .saturating_add(pkg.estimated_final_tokens)
                    .saturating_add(schemas.progressive);
                agg_savings.checkpoint_saved_tokens = agg_savings
                    .checkpoint_saved_tokens
                    .saturating_add(pkg.savings.checkpoint_saved_tokens);
                agg_savings.dedup_saved_tokens = agg_savings
                    .dedup_saved_tokens
                    .saturating_add(pkg.savings.dedup_saved_tokens);
                agg_savings.fts5_and_ref_saved_tokens = agg_savings
                    .fts5_and_ref_saved_tokens
                    .saturating_add(pkg.savings.fts5_and_ref_saved_tokens);
                agg_savings.mcp_progressive_saved_tokens = agg_savings
                    .mcp_progressive_saved_tokens
                    .saturating_add(pkg.savings.mcp_progressive_saved_tokens);
                agg_savings.compression_saved_tokens = agg_savings
                    .compression_saved_tokens
                    .saturating_add(pkg.savings.compression_saved_tokens);
                if pkg.used_fallback {
                    fallback_count = fallback_count.saturating_add(1);
                }

                for needle in &sc.critical_assertions {
                    checks_total = checks_total.saturating_add(1);
                    if pkg.rendered.contains(needle) {
                        checks_passed = checks_passed.saturating_add(1);
                    }
                }
            }
        }
    }

    let (avg_ms, p95_ms) = summarize_latencies(&mut latencies_ms);
    let saved = total_baseline.saturating_sub(total_final);
    StrategyBenchmarkResult {
        strategy_name: name.to_owned(),
        baseline_tokens: total_baseline,
        final_tokens: total_final,
        net_savings_pct: ratio_pct(saved, total_baseline),
        savings: agg_savings,
        p95_latency_ms: p95_ms,
        avg_latency_ms: avg_ms,
        peak_rss_kb: read_peak_rss_kb(),
        critical_preservation_pct: ratio_pct(checks_passed, checks_total),
        fallback_count,
    }
}

#[derive(Deserialize)]
struct McpSchemaFixture {
    direct: Vec<serde_json::Value>,
    progressive: Vec<serde_json::Value>,
}

fn count_mcp_schema_tokens() -> Result<McpSchemaTokens, CoreError> {
    // Captured rust-code-mcp tools/list descriptors and the local broker's
    // three discovery descriptors. Fixed inputs keep the benchmark offline.
    let McpSchemaFixture {
        direct,
        progressive,
    } = serde_json::from_str(include_str!("benchmark/mcp_schemas.json"))
        .map_err(|err| CoreError::InvalidConfig(format!("benchmark MCP fixture: {err}")))?;
    let described = direct
        .iter()
        .find(|tool| tool["name"] == "analyze_complexity")
        .ok_or_else(|| {
            CoreError::InvalidConfig("benchmark MCP fixture lacks the described tool".into())
        })?;
    let count = |message: serde_json::Value| -> Result<usize, CoreError> {
        serde_json::to_string(&message)
            .map(|json| count_tokens(&json))
            .map_err(|err| {
                CoreError::InvalidConfig(format!("serialize benchmark MCP schemas: {err}"))
            })
    };
    let progressive = count(serde_json::json!({ "tools": progressive }))?
        + count(serde_json::json!({ "tool": described }))?;
    let direct = count(serde_json::json!({ "tools": direct }))?;
    Ok(McpSchemaTokens {
        direct,
        progressive,
        saved: direct.saturating_sub(progressive),
    })
}

fn summarize_latencies(samples: &mut [f64]) -> (f64, f64) {
    if samples.is_empty() {
        return (0.0, 0.0);
    }
    samples.sort_by(f64::total_cmp);
    let sum: f64 = samples.iter().sum();
    let avg = sum / (samples.len() as f64);
    let p95_idx = ((samples.len() as f64) * 0.95).ceil() as usize;
    let idx = p95_idx.saturating_sub(1).min(samples.len() - 1);
    (avg, samples[idx])
}

fn ratio_pct(numerator: usize, denominator: usize) -> f64 {
    if denominator == 0 {
        100.0
    } else {
        (numerator as f64) * 100.0 / (denominator as f64)
    }
}

fn make_event(
    id: u64,
    session: &SessionId,
    runtime: &RuntimeId,
    kind: EventKind,
    content: &str,
) -> Result<SessionEvent, CoreError> {
    Ok(SessionEvent {
        event_id: EventId(id),
        session_id: session.clone(),
        turn_id: TurnId::new(format!("turn-{id}"))?,
        runtime_id: runtime.clone(),
        model_id: None,
        kind,
        criticality: kind.default_criticality(),
        content_hash: ContentHash::from_bytes(content.as_bytes()),
        content: content.to_owned(),
        created_at_ms: 1_700_000_000_000 + i64::try_from(id).unwrap_or(0),
    })
}

fn build_corpus() -> Result<Vec<CorpusScenario>, CoreError> {
    let codex = RuntimeId::new("codex")?;
    let agy = RuntimeId::new("antigravity")?;

    // Scenario 1: Spanish engineering session + Rust code + compiler error + checkpoint delta.
    let s1 = SessionId::new("bench-es-rust")?;
    let repeated_es = "Básicamente en esta iteración realmente estuvimos revisando todos los detalles generales de la arquitectura del motor de sesiones y además verificamos los logs de compilación para confirmar que la estructura del workspace sigue siendo limpia y modular en todos los crates.";
    let s1_events = vec![
        make_event(
            1,
            &s1,
            &codex,
            EventKind::UserPrompt,
            "Inicializa el proyecto en Rust Edition 2024 con SQLite WAL y FTS5.",
        )?,
        make_event(
            2,
            &s1,
            &codex,
            EventKind::AssistantMessage,
            &format!("{repeated_es} {repeated_es} {repeated_es}"),
        )?,
        make_event(
            3,
            &s1,
            &codex,
            EventKind::UserPrompt,
            "REGLA CRÍTICA: nunca usar unsafe ni unwrap() en producción y preservar #![forbid(unsafe_code)].",
        )?,
        make_event(
            4,
            &s1,
            &codex,
            EventKind::AssistantMessage,
            &format!(
                "{repeated_es}\n```rust\npub fn check_budget(max: usize) -> Result<usize, &'static str> {{\n    if max == 0 {{ Err(\"zero\") }} else {{ Ok(max) }}\n}}\n```\nerror[E0382]: borrow of moved value: `session_id`\nEjecuta `cargo test --workspace --offline` antes de cerrar."
            ),
        )?,
        make_event(5, &s1, &codex, EventKind::AssistantMessage, repeated_es)?,
        make_event(6, &s1, &codex, EventKind::AssistantMessage, repeated_es)?,
    ];
    let sc1 = CorpusScenario {
        session_id: s1.clone(),
        target_runtime: agy.clone(),
        checkpoint: Some(Checkpoint {
            session_id: s1.clone(),
            runtime_id: agy.clone(),
            last_confirmed_event_id: EventId(2),
            updated_at_ms: 1_700_000_000_100,
        }),
        events: s1_events,
        tasks: vec![TaskItem {
            task_id: "t-es-1".to_owned(),
            session_id: s1.clone(),
            title: "Corregir error[E0382] sin introducir unsafe".to_owned(),
            status: TaskStatus::InProgress,
            updated_at_ms: 1_700_000_000_200,
        }],
        workspace: Some(WorkspaceSnapshot::new(
            s1,
            TurnId::new("turn-6")?,
            Some("a1b2c3d".to_owned()),
            " M crates/context/src/llmlingua.rs".to_owned(),
            " 1 file changed, 42 insertions(+)".to_owned(),
            1_700_000_000_300,
        )),
        retrieved: Vec::new(),
        tool_refs: Vec::new(),
        spilled_payload_saved_tokens: 0,
        inline_payload_tokens: 0,
        critical_assertions: vec![
            "REGLA CRÍTICA: nunca usar unsafe ni unwrap() en producción",
            "pub fn check_budget(max: usize)",
            "error[E0382]: borrow of moved value: `session_id`",
            "`cargo test --workspace --offline`",
        ],
    };

    // Scenario 2: English refactoring + unified Git diff + blake3 duplicate + conservative reconstruction.
    let s2 = SessionId::new("bench-en-diff")?;
    let verbose_en = "Actually in this step we basically went through the entire handler flow and generally verified that all of the incoming notifications are properly routed and also that the session state stays very consistent across every single runtime switch without introducing unnecessary allocations.";
    let s2_events = vec![
        make_event(
            1,
            &s2,
            &agy,
            EventKind::UserPrompt,
            "CRITICAL: enforce effective permission intersection (kat0-nexus ∩ runtime ∩ OS ∩ MCP).",
        )?,
        make_event(
            2,
            &s2,
            &agy,
            EventKind::WorkspaceDiff,
            "diff --git a/crates/acp/src/permissions.rs b/crates/acp/src/permissions.rs\n--- a/crates/acp/src/permissions.rs\n+++ b/crates/acp/src/permissions.rs\n@@ -12,4 +12,5 @@\n+    let effective = policy.intersect(runtime_cap);",
        )?,
        make_event(3, &s2, &agy, EventKind::AssistantMessage, verbose_en)?,
        make_event(4, &s2, &agy, EventKind::AssistantMessage, verbose_en)?,
        make_event(
            5,
            &s2,
            &agy,
            EventKind::AssistantMessage,
            &format!(
                "{verbose_en} Furthermore please note that we must never weaken PermissionDecision::Deny when validating `CanonicalWorkspaceRoot`."
            ),
        )?,
    ];
    let sc2 = CorpusScenario {
        session_id: s2.clone(),
        target_runtime: codex.clone(),
        checkpoint: None,
        events: s2_events,
        tasks: vec![TaskItem {
            task_id: "t-en-1".to_owned(),
            session_id: s2,
            title: "Verify cap-std confinement against symlink escapes".to_owned(),
            status: TaskStatus::Pending,
            updated_at_ms: 1_700_000_000_400,
        }],
        workspace: None,
        retrieved: Vec::new(),
        tool_refs: Vec::new(),
        spilled_payload_saved_tokens: 0,
        inline_payload_tokens: 0,
        critical_assertions: vec![
            "CRITICAL: enforce effective permission intersection",
            "diff --git a/crates/acp/src/permissions.rs b/crates/acp/src/permissions.rs",
            "+    let effective = policy.intersect(runtime_cap);",
            "never",
            "`CanonicalWorkspaceRoot`",
        ],
    };

    // Scenario 3: Bilingual long session + spilled build log (`payload_ref`) + FTS5 recall + progressive MCP.
    let s3 = SessionId::new("bench-mixed-spilled")?;
    let old_narrative = "Durante las fases anteriores estuvimos analizando múltiples alternativas para el diseño del broker local MCP y también comparamos los tiempos de arranque y la latencia de inicialización de los procesos hijos en Linux con el objetivo de asegurar un apagado limpio sin procesos huérfanos.";
    let s3_events = vec![
        make_event(
            1,
            &s3,
            &codex,
            EventKind::UserPrompt,
            "Implementa broker MCP local opcional sin modificar ~/.codex/config.toml.",
        )?,
        make_event(
            2,
            &s3,
            &codex,
            EventKind::AssistantMessage,
            &format!("{old_narrative} {old_narrative} {old_narrative} {old_narrative}"),
        )?,
        make_event(
            3,
            &s3,
            &agy,
            EventKind::AssistantMessage,
            &format!("{old_narrative} {old_narrative}"),
        )?,
        make_event(
            4,
            &s3,
            &agy,
            EventKind::UserPrompt,
            "Ejecuta kat0-pipeline check --strict-portable kat0-pipeline.toml y mantén CHANGELOG.md en inglés.",
        )?,
        make_event(
            5,
            &s3,
            &agy,
            EventKind::AssistantMessage,
            &format!(
                "{old_narrative} Finally, remember we must run `kat0-pipeline exec --history-db .kat0/history.db kat0-pipeline.toml` and never create `.github/workflows/`."
            ),
        )?,
    ];
    let retrieved_hit = make_event(
        1,
        &s3,
        &codex,
        EventKind::AssistantMessage,
        "Earlier note: loopback broker binds 127.0.0.1:0 with per-session bearer token.",
    )?;
    let log = (0..1_500).fold(String::new(), |mut log, step| {
        let _ = writeln!(log, "    Checking workspace-package-{step} v0.1.0 (build profile: dev, target: x86_64-unknown-linux-gnu)");
        log
    });
    let inline_payload_tokens = count_tokens(&log);
    let preview = "cargo clippy --all-targets finished with 0 warnings (build log spilled)";
    let sc3 = CorpusScenario {
        session_id: s3.clone(),
        target_runtime: codex,
        checkpoint: Some(Checkpoint {
            session_id: s3,
            runtime_id: RuntimeId::new("codex")?,
            last_confirmed_event_id: EventId(3),
            updated_at_ms: 1_700_000_000_500,
        }),
        events: s3_events,
        tasks: Vec::new(),
        workspace: None,
        retrieved: vec![retrieved_hit],
        tool_refs: vec![ToolOutputRef {
            blob_hash: ContentHash::from_bytes(log.as_bytes()),
            byte_len: log.len(),
            preview: preview.to_owned(),
        }],
        spilled_payload_saved_tokens: inline_payload_tokens.saturating_sub(count_tokens(preview)),
        inline_payload_tokens,
        critical_assertions: vec![
            "Ejecuta kat0-pipeline check --strict-portable kat0-pipeline.toml",
            "`kat0-pipeline exec --history-db .kat0/history.db kat0-pipeline.toml`",
            "never",
            "`.github/workflows/`",
        ],
    };

    Ok(vec![sc1, sc2, sc3])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn benchmark_achieves_net_savings_and_100_pct_critical_preservation()
    -> Result<(), Box<dyn std::error::Error>> {
        let report = run_context_benchmark(3)?;
        assert_eq!(report.corpus_cases, 3);
        assert_eq!(report.strategies.len(), 3);

        let baseline = &report.strategies[0];
        let structural = &report.strategies[1];
        let lexical = &report.strategies[2];

        let schema = &report.methodology.mcp_schema_tokens;
        assert!(schema.direct > schema.progressive);
        assert_eq!(schema.saved, schema.direct - schema.progressive);
        assert_eq!(
            lexical.savings.mcp_progressive_saved_tokens,
            report.corpus_cases * schema.saved
        );
        assert_eq!(baseline.baseline_tokens, lexical.baseline_tokens);
        assert_eq!(baseline.net_savings_pct, 0.0);
        assert_eq!(baseline.critical_preservation_pct, 100.0);
        assert_eq!(lexical.critical_preservation_pct, 100.0);
        assert_eq!(lexical.fallback_count, 0);

        // Structural optimization must beat baseline, and lexical compression must
        // retain at least as much narrative as plain trimming at the same budget.
        assert!(structural.final_tokens < baseline.final_tokens);
        assert!(lexical.final_tokens < baseline.final_tokens);
        assert!(structural.critical_preservation_pct < lexical.critical_preservation_pct);
        assert!(lexical.savings.compression_saved_tokens > 0);
        assert!(
            lexical.savings.total_attributed_saved_tokens()
                <= lexical.savings.baseline_full_history_tokens
        );
        assert_eq!(report.handoff_comparison.len(), 4);
        let file_base = &report.handoff_comparison[0];
        let no_e4_e6 = &report.handoff_comparison[1];
        let with_active = &report.handoff_comparison[2];
        let with_both = &report.handoff_comparison[3];
        assert_eq!(no_e4_e6.relevant_file_coverage_pct, 0.0);
        assert_eq!(with_active.relevant_file_coverage_pct, 100.0);
        assert_eq!(with_both.relevant_file_coverage_pct, 100.0);
        assert!(with_active.estimated_tokens < file_base.estimated_tokens);
        assert!(with_both.estimated_tokens < file_base.estimated_tokens);
        assert!(with_active.net_savings_vs_baseline_pct > 80.0);
        assert!(with_both.net_savings_vs_baseline_pct > 80.0);
        Ok(())
    }
}
