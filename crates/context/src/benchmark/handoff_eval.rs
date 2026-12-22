// SPDX-License-Identifier: AGPL-3.0-only

//! Comparative E4–E6 handoff evaluation (baseline inline file-activity replay
//! vs. empty E4–E6 vs. `<active_files>` vs. `<active_files>` + `<workspace_hints>`
//! ranked via [`crate::workspace_memory::rank`]).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::num::NonZeroU32;
use std::time::Instant;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::session::files::{
    FileDiskState, FileTouchKind, FileTouchOutcome, SessionFileTouch, WorkspaceRelPath,
    WorkspaceSignal,
};
use kat0_nexus_core::session::{EventId, EventKind, RuntimeId, SessionId, TokenBudget, TurnId};
use serde::{Deserialize, Serialize};

use super::fixtures::thread_cpu_ns;
use super::{BENCHMARK_NONCE, read_peak_rss_kb};
use crate::{HandoffBuilder, HandoffInput, NoopCompressor, count_tokens, workspace_memory};

const EVAL_NOW_MS: i64 = 1_760_000_000_000;
const DAY_MS: i64 = 86_400_000;

/// Single strategy row in the E4–E6 comparative handoff benchmark.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct HandoffComparisonEntry {
    pub(super) strategy: String,
    pub(super) input_bytes: usize,
    pub(super) model_bytes: usize,
    pub(super) estimated_tokens: usize,
    pub(super) net_savings_vs_baseline_pct: f64,
    pub(super) relevant_file_coverage_pct: f64,
    pub(super) elapsed_ms_per_iteration: f64,
    pub(super) cpu_ms_per_iteration: Option<f64>,
    pub(super) process_peak_rss_kb: Option<u64>,
}

impl HandoffComparisonEntry {
    pub(super) fn render_text(&self, out: &mut String) {
        let cpu = self
            .cpu_ms_per_iteration
            .map_or_else(|| "n/a".to_owned(), |ms| format!("{ms:.2} ms"));
        let rss = self
            .process_peak_rss_kb
            .map_or_else(|| "n/a".to_owned(), |kb| format!("{kb} KiB"));
        let _ = writeln!(
            out,
            "- {} | model={} B | estimated_tokens={} (vs baseline: {:+.1}%) | relevant_files={:.1}% | wall={:.2} ms/iter | CPU={}/iter | process peak RSS={}",
            self.strategy,
            self.model_bytes,
            self.estimated_tokens,
            -self.net_savings_vs_baseline_pct,
            self.relevant_file_coverage_pct,
            self.elapsed_ms_per_iteration,
            cpu,
            rss,
        );
    }
}

pub(super) fn measure_handoff_comparison(
    iterations: usize,
) -> Result<Vec<HandoffComparisonEntry>, CoreError> {
    let session = SessionId::new("bench-e4-e6-compare")?;
    let runtime = RuntimeId::new("codex")?;
    let builder = HandoffBuilder::new(TokenBudget::new(4_096)?, true);

    let ActiveFileScenario {
        touches,
        targets: active_targets,
    } = build_active_file_scenario(&session, &runtime)?;
    let (signals, cold_targets) = build_workspace_signal_scenario()?;
    let all_targets: Vec<String> = active_targets
        .iter()
        .chain(cold_targets.iter())
        .cloned()
        .collect();
    let base_events = vec![super::make_event(
        1,
        &session,
        &runtime,
        EventKind::UserPrompt,
        "Continue refactoring the ACP permission mediation and session handoff modules.",
    )?];

    let raw_baseline_events =
        build_inline_file_activity_baseline(&session, &runtime, &touches, &signals)?;
    let raw_input_bytes: usize = raw_baseline_events.iter().map(|e| e.content.len()).sum();

    // 1. Baseline: naive inline replay of all 128 file-activity entries + workspace history.
    let baseline = measure_entry(
        "Baseline (inline file-activity replay, no <active_files>/<workspace_hints>)",
        raw_input_bytes,
        iterations,
        None,
        &all_targets,
        || {
            let mut rendered = String::with_capacity(raw_input_bytes + 256);
            for ev in &base_events {
                rendered.push_str(&ev.content);
                rendered.push('\n');
            }
            for ev in &raw_baseline_events {
                rendered.push_str(&ev.content);
                rendered.push('\n');
            }
            rendered
        },
    );
    let baseline_tokens = baseline.estimated_tokens;

    // 2. Without E4–E6: reconstructed handoff with empty active_files and workspace_hints.
    let without_e4_e6 = measure_entry(
        "Without E4-E6 (handoff with empty active_files and workspace_hints)",
        raw_input_bytes,
        iterations,
        Some(baseline_tokens),
        &all_targets,
        || {
            builder
                .build_with_nonce(
                    HandoffInput {
                        active_files: &[],
                        workspace_hints: &[],
                        session_id: session.clone(),
                        target_runtime: runtime.clone(),
                        checkpoint: None,
                        events: &base_events,
                        tasks: &[],
                        latest_workspace: None,
                        retrieved_events: &[],
                        tool_output_refs: &[],
                        confirmed_history_tokens: 0,
                        spilled_payload_saved_tokens: 0,
                        mcp_progressive_saved_tokens: 0,
                    },
                    &NoopCompressor,
                    BENCHMARK_NONCE,
                )
                .rendered
        },
    );

    // 3. With <active_files> only (E4–E5).
    let with_active_files = measure_entry(
        "With <active_files> (E4-E5: 128 verified touches -> bounded map)",
        raw_input_bytes,
        iterations,
        Some(baseline_tokens),
        &active_targets,
        || {
            builder
                .build_with_nonce(
                    HandoffInput {
                        active_files: &touches,
                        workspace_hints: &[],
                        session_id: session.clone(),
                        target_runtime: runtime.clone(),
                        checkpoint: None,
                        events: &base_events,
                        tasks: &[],
                        latest_workspace: None,
                        retrieved_events: &[],
                        tool_output_refs: &[],
                        confirmed_history_tokens: 0,
                        spilled_payload_saved_tokens: 0,
                        mcp_progressive_saved_tokens: 0,
                    },
                    &NoopCompressor,
                    BENCHMARK_NONCE,
                )
                .rendered
        },
    );

    // 4. Cold handoff with <active_files> + <workspace_hints> ranked live via workspace_memory::rank() (E6).
    let with_active_and_hints = measure_entry(
        "With <active_files> + <workspace_hints> (E6: live rank() + cold handoff)",
        raw_input_bytes,
        iterations,
        Some(baseline_tokens),
        &all_targets,
        || {
            let ranked =
                workspace_memory::rank(signals.clone(), Some("head-current"), EVAL_NOW_MS, 14);
            let active_set: BTreeSet<&str> =
                touches.iter().map(|(t, _)| t.rel_path.as_str()).collect();
            let hints: Vec<WorkspaceRelPath> = ranked
                .into_iter()
                .filter(|path| !active_set.contains(path.as_str()))
                .take(6)
                .collect();
            builder
                .build_with_nonce(
                    HandoffInput {
                        active_files: &touches,
                        workspace_hints: &hints,
                        session_id: session.clone(),
                        target_runtime: runtime.clone(),
                        checkpoint: None,
                        events: &base_events,
                        tasks: &[],
                        latest_workspace: None,
                        retrieved_events: &[],
                        tool_output_refs: &[],
                        confirmed_history_tokens: 0,
                        spilled_payload_saved_tokens: 0,
                        mcp_progressive_saved_tokens: 0,
                    },
                    &NoopCompressor,
                    BENCHMARK_NONCE,
                )
                .rendered
        },
    );

    Ok(vec![
        baseline,
        without_e4_e6,
        with_active_files,
        with_active_and_hints,
    ])
}

fn measure_entry(
    strategy: &str,
    input_bytes: usize,
    iterations: usize,
    baseline_tokens: Option<usize>,
    targets: &[String],
    mut render: impl FnMut() -> String,
) -> HandoffComparisonEntry {
    let sample = render();
    let model_bytes = sample.len();
    let estimated_tokens = count_tokens(&sample);
    let net_savings_vs_baseline_pct = match baseline_tokens {
        Some(base) if base > 0 => {
            ((base as f64) - (estimated_tokens as f64)) * 100.0 / (base as f64)
        }
        _ => 0.0,
    };
    let hits = targets
        .iter()
        .filter(|path| sample.contains(path.as_str()))
        .count();
    let relevant_file_coverage_pct = if targets.is_empty() {
        100.0
    } else {
        (hits as f64) * 100.0 / (targets.len() as f64)
    };

    let cpu_start = thread_cpu_ns();
    let start = Instant::now();
    for _ in 0..iterations {
        std::hint::black_box(render());
    }
    let elapsed_ms_per_iteration = start.elapsed().as_secs_f64() * 1000.0 / iterations as f64;
    let cpu_ms_per_iteration = cpu_start
        .zip(thread_cpu_ns())
        .and_then(|(start, end)| end.checked_sub(start))
        .map(|ns| ns as f64 / 1_000_000.0 / iterations as f64);

    HandoffComparisonEntry {
        strategy: strategy.to_owned(),
        input_bytes,
        model_bytes,
        estimated_tokens,
        net_savings_vs_baseline_pct,
        relevant_file_coverage_pct,
        elapsed_ms_per_iteration,
        cpu_ms_per_iteration,
        process_peak_rss_kb: read_peak_rss_kb(),
    }
}

struct ActiveFileScenario {
    touches: Vec<(SessionFileTouch, FileDiskState)>,
    targets: Vec<String>,
}

fn build_active_file_scenario(
    session: &SessionId,
    runtime: &RuntimeId,
) -> Result<ActiveFileScenario, CoreError> {
    let mut touches = Vec::with_capacity(128);
    let mut targets = Vec::new();
    let mut event_seq = 128u64;

    // 4 edited/modified target files + 2 recent failed reads (high-priority active set).
    for idx in 0..4usize {
        let rel = format!("crates/acp/src/permissions/rule_{idx}.rs");
        targets.push(rel.clone());
        touches.push((
            SessionFileTouch {
                session_id: session.clone(),
                event_id: Some(EventId(event_seq)),
                turn_id: TurnId::new("turn-latest")?,
                runtime_id: runtime.clone(),
                rel_path: WorkspaceRelPath::new(rel)?,
                line: NonZeroU32::new(42 + idx as u32),
                touch_kind: FileTouchKind::Edit,
                status: FileTouchOutcome::Completed,
                created_at_ms: EVAL_NOW_MS,
            },
            FileDiskState::ModifiedInGit,
        ));
        event_seq = event_seq.saturating_sub(1);
    }
    for idx in 0..2usize {
        let rel = format!("crates/acp/src/server/turn/failure_{idx}.rs");
        targets.push(rel.clone());
        touches.push((
            SessionFileTouch {
                session_id: session.clone(),
                event_id: Some(EventId(event_seq)),
                turn_id: TurnId::new("turn-prev")?,
                runtime_id: runtime.clone(),
                rel_path: WorkspaceRelPath::new(rel)?,
                line: NonZeroU32::new(108),
                touch_kind: FileTouchKind::Read,
                status: FileTouchOutcome::Failed,
                created_at_ms: EVAL_NOW_MS - 1_000,
            },
            FileDiskState::Exists,
        ));
        event_seq = event_seq.saturating_sub(1);
    }

    // Fill the remaining 122 touches with exploratory reads across 58 older files.
    for idx in 0..122usize {
        let rel = format!("crates/explore/src/module_{:02}.rs", idx % 58);
        touches.push((
            SessionFileTouch {
                session_id: session.clone(),
                event_id: Some(EventId(event_seq)),
                turn_id: TurnId::new(format!("turn-old-{}", idx / 8))?,
                runtime_id: runtime.clone(),
                rel_path: WorkspaceRelPath::new(rel)?,
                line: None,
                touch_kind: FileTouchKind::Read,
                status: FileTouchOutcome::Completed,
                created_at_ms: EVAL_NOW_MS - (idx as i64 + 1) * 10_000,
            },
            FileDiskState::Exists,
        ));
        event_seq = event_seq.saturating_sub(1);
    }
    Ok(ActiveFileScenario { touches, targets })
}

fn build_workspace_signal_scenario() -> Result<(Vec<WorkspaceSignal>, Vec<String>), CoreError> {
    let mut signals = Vec::with_capacity(64);
    let mut cold_targets = Vec::new();

    // 6 high-value co-accessed files on the current HEAD (expected top hints).
    for idx in 0..6usize {
        let rel = format!("crates/context/src/handoff/coaccess_{idx}.rs");
        cold_targets.push(rel.clone());
        signals.push(WorkspaceSignal {
            path: WorkspaceRelPath::new(rel)?,
            head: Some("head-current".to_owned()),
            weight: 8.0 + (6 - idx) as f64,
            seen: EVAL_NOW_MS - (idx as i64) * DAY_MS,
            affinity: 3.5,
        });
    }

    // 20 stale-HEAD files that used to be edited on another branch.
    for idx in 0..20usize {
        signals.push(WorkspaceSignal {
            path: WorkspaceRelPath::new(format!("crates/legacy/src/old_branch_{idx:02}.rs"))?,
            head: Some("head-previous".to_owned()),
            weight: 6.0,
            seen: EVAL_NOW_MS - 3 * DAY_MS,
            affinity: 2.0,
        });
    }

    // 38 low-weight exploratory reads from older turns on current HEAD.
    for idx in 0..38usize {
        signals.push(WorkspaceSignal {
            path: WorkspaceRelPath::new(format!("crates/noise/src/read_only_{idx:02}.rs"))?,
            head: Some("head-current".to_owned()),
            weight: 1.0,
            seen: EVAL_NOW_MS - (10 + idx as i64) * DAY_MS,
            affinity: 0.0,
        });
    }

    Ok((signals, cold_targets))
}

fn build_inline_file_activity_baseline(
    session: &SessionId,
    runtime: &RuntimeId,
    touches: &[(SessionFileTouch, FileDiskState)],
    signals: &[WorkspaceSignal],
) -> Result<Vec<kat0_nexus_core::session::SessionEvent>, CoreError> {
    let mut out = Vec::with_capacity(touches.len() + 1);
    for (idx, (touch, state)) in touches.iter().enumerate() {
        let content = format!(
            "Tool file activity [{turn}]: {kind:?} {path} (line={line:?}, status={status:?}, disk={state:?})",
            turn = touch.turn_id.as_str(),
            kind = touch.touch_kind,
            path = touch.rel_path.as_str(),
            line = touch.line,
            status = touch.status,
        );
        out.push(super::make_event(
            (idx + 2) as u64,
            session,
            runtime,
            EventKind::ToolResult,
            &content,
        )?);
    }
    let mut history_summary = String::from("Prior workspace files touched on this root:\n");
    for sig in signals {
        let _ = writeln!(
            history_summary,
            "- {} (head={}, weight={:.1}, affinity={:.1})",
            sig.path.as_str(),
            sig.head.as_deref().unwrap_or("none"),
            sig.weight,
            sig.affinity,
        );
    }
    out.push(super::make_event(
        (touches.len() + 3) as u64,
        session,
        runtime,
        EventKind::AssistantMessage,
        &history_summary,
    )?);
    Ok(out)
}
