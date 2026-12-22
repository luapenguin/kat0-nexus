// SPDX-License-Identifier: AGPL-3.0-only

//! Empirical E4–E6 file-context evaluation and constant calibration suite.
//!
//! Measures:
//! 1. End-to-end file-context handoff comparison backed by [`SessionStore`]
//!    (`append_file_activity` -> `recent_file_activity` -> `HandoffBuilder` +
//!    `workspace_memory::rank`), comparing inline baseline vs. empty E4–E6 vs.
//!    `<active_files>` vs. `<active_files>` + `<workspace_hints>`.
//! 2. Controlled parameter sweeps over `MAX_ACTIVE_FILES_PER_HANDOFF`,
//!    `edit/read` weights, `half_life_days`, `HEAD`-change penalty, `max_hints`,
//!    and an ablation comparing `workspace_memory::rank()` with and without a
//!    `terms_redacted` lexical overlap bonus.

use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;
use std::num::NonZeroU32;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::session::files::{
    ActiveFileHint, FileDiskState, FileTouchKind, FileTouchOutcome, SessionFileTouch,
    WorkspaceRelPath, WorkspaceSignal,
};
use kat0_nexus_core::session::{
    Criticality, EventKind, MAX_EVENT_PAGE_SIZE, RuntimeId, SessionId, TokenBudget, TurnId,
};
use kat0_nexus_core::traits::{NewSessionEvent, SessionStore};
use serde::{Deserialize, Serialize};

use crate::{HandoffBuilder, HandoffInput, NoopCompressor, count_tokens, workspace_memory};

const CAL_NOW_MS: i64 = 1_760_000_000_000;
const DAY_MS: i64 = 86_400_000;

/// Single strategy row for the store-backed E4–E6 handoff comparison.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct FileContextStrategyResult {
    /// Human-readable strategy name.
    pub(crate) strategy_name: String,
    /// Delivered estimated tokens.
    pub(crate) delivered_tokens: usize,
    /// Net token reduction relative to inline file-activity baseline (`%`).
    pub(crate) net_savings_pct: f64,
    /// Percentage of ground-truth target files present in the rendered handoff.
    pub(crate) target_file_coverage_pct: f64,
}

/// Single quantitative measurement row from the constant/ablation sweep.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct CalibrationRow {
    /// Parameter group being varied (e.g. `half_life_days`, `terms_redacted`).
    pub(crate) parameter: String,
    /// Tested value or configuration label.
    pub(crate) value: String,
    /// Mean `Recall@K` (`0.0..=1.0`) on the calibration suite.
    pub(crate) recall_at_k: f64,
    /// Mean `Precision@K` (`0.0..=1.0`) on the calibration suite.
    pub(crate) precision_at_k: f64,
    /// Mean Reciprocal Rank (`0.0..=1.0`) on the calibration suite.
    pub(crate) mrr: f64,
    /// Estimated tokens consumed by the rendered section (when applicable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) estimated_tokens: Option<usize>,
}

/// Combined E4–E6 file-context comparison and constant calibration report.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct WorkspaceCalibrationReport {
    /// Store-backed comparison of baseline vs. `<active_files>` and `<workspace_hints>`.
    pub(crate) file_context_comparison: Vec<FileContextStrategyResult>,
    /// Parameter sweeps and `terms_redacted` ablation rows.
    pub(crate) calibration_rows: Vec<CalibrationRow>,
}

impl WorkspaceCalibrationReport {
    pub(crate) fn render_text(&self, out: &mut String) {
        if !self.file_context_comparison.is_empty() {
            out.push_str(
                "--------------------------------------------------------------------------------\n",
            );
            out.push_str("E4-E6 File-context handoff comparison (store-backed):\n");
            for row in &self.file_context_comparison {
                let _ = writeln!(
                    out,
                    "- {}\n  delivered_tokens={} (savings={:.1}%) | target_file_coverage={:.1}%",
                    row.strategy_name,
                    row.delivered_tokens,
                    row.net_savings_pct,
                    row.target_file_coverage_pct,
                );
            }
        }
        if !self.calibration_rows.is_empty() {
            out.push_str(
                "--------------------------------------------------------------------------------\n",
            );
            out.push_str("Empirical calibration sweeps & terms_redacted ablation:\n");
            for row in &self.calibration_rows {
                let tok = row
                    .estimated_tokens
                    .map_or_else(String::new, |t| format!(" | tokens={t}"));
                let _ = writeln!(
                    out,
                    "- [{}] {} -> Recall={:.1}% | Precision={:.1}% | MRR={:.3}{}",
                    row.parameter,
                    row.value,
                    row.recall_at_k * 100.0,
                    row.precision_at_k * 100.0,
                    row.mrr,
                    tok,
                );
            }
        }
    }
}

pub(crate) fn evaluate_workspace_calibration(
    store: &dyn SessionStore,
) -> Result<WorkspaceCalibrationReport, CoreError> {
    let file_context_comparison = run_store_backed_file_comparison(store)?;
    let mut calibration_rows = Vec::new();
    calibration_rows.extend(sweep_max_active_files()?);
    calibration_rows.extend(sweep_edit_read_weights()?);
    calibration_rows.extend(sweep_half_life_days()?);
    calibration_rows.extend(sweep_head_penalty()?);
    calibration_rows.extend(sweep_max_hints()?);
    calibration_rows.extend(ablate_terms_redacted()?);
    Ok(WorkspaceCalibrationReport {
        file_context_comparison,
        calibration_rows,
    })
}

fn run_store_backed_file_comparison(
    store: &dyn SessionStore,
) -> Result<Vec<FileContextStrategyResult>, CoreError> {
    let sid = SessionId::new("bench-ret-e4-e6-files")?;
    let src = RuntimeId::new("codex")?;
    let dst = RuntimeId::new("antigravity")?;
    store.ensure_session(&sid, None, CAL_NOW_MS)?;

    let prompt_ev = store.append_event(&NewSessionEvent {
        session_id: sid.clone(),
        turn_id: TurnId::new("turn-e4-e6-1")?,
        runtime_id: src.clone(),
        model_id: None,
        kind: EventKind::UserPrompt,
        criticality: Criticality::Critical,
        content: "Continue fixing the workspace permission check and session handoff.".to_owned(),
        created_at_ms: CAL_NOW_MS,
    })?;

    let mut batch = Vec::with_capacity(80);
    let mut active_targets = Vec::new();
    let mut inline_baseline =
        String::from("Continue fixing the workspace permission check and session handoff.\n");

    // 8 high-priority active files (5 edits + 3 recent failed reads).
    for idx in 0..5usize {
        let rel = format!("crates/acp/src/permissions/check_{idx}.rs");
        active_targets.push(rel.clone());
        let _ = writeln!(
            inline_baseline,
            "Tool file log [turn-latest]: Edit {rel} line={} status=Completed disk=ModifiedInGit",
            30 + idx
        );
        batch.push(SessionFileTouch {
            session_id: sid.clone(),
            event_id: Some(prompt_ev.event_id),
            turn_id: TurnId::new("turn-latest")?,
            runtime_id: src.clone(),
            rel_path: WorkspaceRelPath::new(rel)?,
            line: NonZeroU32::new(30 + idx as u32),
            touch_kind: FileTouchKind::Edit,
            status: FileTouchOutcome::Completed,
            created_at_ms: CAL_NOW_MS,
        });
    }
    for idx in 0..3usize {
        let rel = format!("crates/acp/src/server/handoff_err_{idx}.rs");
        active_targets.push(rel.clone());
        let _ = writeln!(
            inline_baseline,
            "Tool file log [turn-prev]: Read {rel} line=88 status=Failed disk=Exists"
        );
        batch.push(SessionFileTouch {
            session_id: sid.clone(),
            event_id: Some(prompt_ev.event_id),
            turn_id: TurnId::new("turn-prev")?,
            runtime_id: src.clone(),
            rel_path: WorkspaceRelPath::new(rel)?,
            line: NonZeroU32::new(88),
            touch_kind: FileTouchKind::Read,
            status: FileTouchOutcome::Failed,
            created_at_ms: CAL_NOW_MS - 1_000,
        });
    }
    // 72 exploratory read touches across 48 files.
    for idx in 0..72usize {
        let rel = format!("crates/explore/src/probe_{:02}.rs", idx % 48);
        let _ = writeln!(
            inline_baseline,
            "Tool file log [turn-explore-{}]: Read {rel} line=None status=Completed disk=Exists",
            idx / 6
        );
        batch.push(SessionFileTouch {
            session_id: sid.clone(),
            event_id: Some(prompt_ev.event_id),
            turn_id: TurnId::new(format!("turn-explore-{}", idx / 6))?,
            runtime_id: src.clone(),
            rel_path: WorkspaceRelPath::new(rel)?,
            line: None,
            touch_kind: FileTouchKind::Read,
            status: FileTouchOutcome::Completed,
            created_at_ms: CAL_NOW_MS - (idx as i64 + 2) * 1_000,
        });
    }
    store.append_file_activity(&batch, 128)?;

    let persisted_touches = store.recent_file_activity(&sid, 128)?;
    let verified_active: Vec<(SessionFileTouch, FileDiskState)> = persisted_touches
        .into_iter()
        .map(|touch| {
            let state = if touch.touch_kind == FileTouchKind::Edit {
                FileDiskState::ModifiedInGit
            } else {
                FileDiskState::Exists
            };
            (touch, state)
        })
        .collect();

    // Workspace co-access signals for cold handoff hints.
    let mut signals = Vec::with_capacity(40);
    let mut cold_targets = Vec::new();
    for idx in 0..6usize {
        let rel = format!("crates/context/src/handoff/related_{idx}.rs");
        cold_targets.push(rel.clone());
        let _ = writeln!(
            inline_baseline,
            "Prior workspace co-access signal: {rel} head=head-a weight=9.0 affinity=3.5"
        );
        signals.push(WorkspaceSignal {
            path: WorkspaceRelPath::new(rel)?,
            head: Some("head-a".to_owned()),
            weight: 9.0 + (6 - idx) as f64,
            seen: CAL_NOW_MS - (idx as i64) * DAY_MS,
            affinity: 3.5,
        });
    }
    for idx in 0..34usize {
        let rel = format!("crates/noise/src/stale_{idx:02}.rs");
        let _ = writeln!(
            inline_baseline,
            "Prior workspace co-access signal: {rel} head=head-old weight=1.0 affinity=0.0"
        );
        signals.push(WorkspaceSignal {
            path: WorkspaceRelPath::new(rel)?,
            head: Some("head-old".to_owned()),
            weight: 1.0,
            seen: CAL_NOW_MS - 20 * DAY_MS,
            affinity: 0.0,
        });
    }

    let all_targets: Vec<String> = active_targets
        .iter()
        .chain(cold_targets.iter())
        .cloned()
        .collect();
    let all_events = store.list_events_page(&sid, None, prompt_ev.event_id, MAX_EVENT_PAGE_SIZE)?;
    let builder = HandoffBuilder::new(TokenBudget::new(4_096)?, true);

    let baseline_tokens = count_tokens(&inline_baseline);
    let savings_pct = |tokens: usize| -> f64 {
        if baseline_tokens == 0 {
            0.0
        } else {
            ((baseline_tokens as f64) - (tokens as f64)) * 100.0 / (baseline_tokens as f64)
        }
    };

    // Strategy 2: Handoff WITHOUT E4–E6.
    let without_pkg = builder.build(
        HandoffInput {
            active_files: &[],
            workspace_hints: &[],
            session_id: sid.clone(),
            target_runtime: dst.clone(),
            checkpoint: None,
            events: &all_events,
            tasks: &[],
            latest_workspace: None,
            retrieved_events: &[],
            tool_output_refs: &[],
            confirmed_history_tokens: 0,
            spilled_payload_saved_tokens: 0,
            mcp_progressive_saved_tokens: 0,
        },
        &NoopCompressor,
    );

    // Strategy 3: Handoff WITH <active_files> (E4–E5).
    let active_pkg = builder.build(
        HandoffInput {
            active_files: &verified_active,
            workspace_hints: &[],
            session_id: sid.clone(),
            target_runtime: dst.clone(),
            checkpoint: None,
            events: &all_events,
            tasks: &[],
            latest_workspace: None,
            retrieved_events: &[],
            tool_output_refs: &[],
            confirmed_history_tokens: 0,
            spilled_payload_saved_tokens: 0,
            mcp_progressive_saved_tokens: 0,
        },
        &NoopCompressor,
    );

    // Strategy 4: Cold handoff WITH <active_files> + <workspace_hints> (E6).
    let ranked = workspace_memory::rank(signals, Some("head-a"), CAL_NOW_MS, 14);
    let active_paths: BTreeSet<&str> = verified_active
        .iter()
        .map(|(t, _)| t.rel_path.as_str())
        .collect();
    let hints: Vec<WorkspaceRelPath> = ranked
        .into_iter()
        .filter(|path| !active_paths.contains(path.as_str()))
        .take(6)
        .collect();
    let combined_pkg = builder.build(
        HandoffInput {
            active_files: &verified_active,
            workspace_hints: &hints,
            session_id: sid,
            target_runtime: dst,
            checkpoint: None,
            events: &all_events,
            tasks: &[],
            latest_workspace: None,
            retrieved_events: &[],
            tool_output_refs: &[],
            confirmed_history_tokens: 0,
            spilled_payload_saved_tokens: 0,
            mcp_progressive_saved_tokens: 0,
        },
        &NoopCompressor,
    );

    Ok(vec![
        FileContextStrategyResult {
            strategy_name: "Baseline (inline file-activity + workspace history)".to_owned(),
            delivered_tokens: baseline_tokens,
            net_savings_pct: 0.0,
            target_file_coverage_pct: coverage_pct(&inline_baseline, &all_targets),
        },
        FileContextStrategyResult {
            strategy_name: "Handoff WITHOUT <active_files>/<workspace_hints>".to_owned(),
            delivered_tokens: without_pkg.estimated_final_tokens,
            net_savings_pct: savings_pct(without_pkg.estimated_final_tokens),
            target_file_coverage_pct: coverage_pct(&without_pkg.rendered, &all_targets),
        },
        FileContextStrategyResult {
            strategy_name: "Handoff WITH <active_files> (E4-E5)".to_owned(),
            delivered_tokens: active_pkg.estimated_final_tokens,
            net_savings_pct: savings_pct(active_pkg.estimated_final_tokens),
            target_file_coverage_pct: coverage_pct(&active_pkg.rendered, &active_targets),
        },
        FileContextStrategyResult {
            strategy_name: "Cold handoff WITH <active_files> + <workspace_hints> (E6)".to_owned(),
            delivered_tokens: combined_pkg.estimated_final_tokens,
            net_savings_pct: savings_pct(combined_pkg.estimated_final_tokens),
            target_file_coverage_pct: coverage_pct(&combined_pkg.rendered, &all_targets),
        },
    ])
}

/// Evaluates `MAX_ACTIVE_FILES_PER_HANDOFF` under the 320-token `<active_files>` cap.
fn sweep_max_active_files() -> Result<Vec<CalibrationRow>, CoreError> {
    let mut ranked = Vec::with_capacity(32);
    let mut targets = HashSet::new();
    for idx in 0..8usize {
        let rel = format!("src/t{idx}.rs");
        targets.insert(rel.clone());
        ranked.push((
            WorkspaceRelPath::new(rel)?,
            FileTouchKind::Edit,
            FileTouchOutcome::Completed,
            FileDiskState::ModifiedInGit,
        ));
    }
    for idx in 0..24usize {
        ranked.push((
            WorkspaceRelPath::new(format!("src/r{idx:02}.rs"))?,
            FileTouchKind::Read,
            FileTouchOutcome::Completed,
            FileDiskState::Exists,
        ));
    }

    let mut rows = Vec::new();
    for max_files in [4usize, 10, 20, 32] {
        let mut remaining = 320usize.saturating_sub(32); // ADR-0014 budget minus framing
        let mut emitted = Vec::new();
        let mut tokens_used = 32usize;
        for (rel_path, touch_kind, status, disk_state) in &ranked {
            if emitted.len() == max_files || remaining < 16 {
                break;
            }
            let hint = ActiveFileHint {
                rel_path: rel_path.clone(),
                line: None,
                touch_kind: *touch_kind,
                status: *status,
                disk_state: *disk_state,
            };
            let line = serde_json::to_string(&hint)
                .map_err(|err| CoreError::Compression(err.to_string()))?;
            let cost = count_tokens(&format!("{line}\n"));
            if cost <= remaining {
                emitted.push(rel_path.as_str().to_owned());
                remaining -= cost;
                tokens_used += cost;
            }
        }
        let (recall, precision, mrr) = rank_metrics(&emitted, &targets, emitted.len().max(1));
        rows.push(CalibrationRow {
            parameter: "MAX_ACTIVE_FILES_PER_HANDOFF".to_owned(),
            value: format!("{max_files} (emitted={})", emitted.len()),
            recall_at_k: recall,
            precision_at_k: precision,
            mrr,
            estimated_tokens: Some(tokens_used),
        });
    }
    Ok(rows)
}

/// Evaluates `edit_weight / read_weight` ratios when exploratory reads outnumber edits.
fn sweep_edit_read_weights() -> Result<Vec<CalibrationRow>, CoreError> {
    let mut rows = Vec::new();
    let targets: HashSet<String> = (0..4)
        .map(|i| format!("crates/acp/src/edited_{i}.rs"))
        .collect();

    for (edit_w, read_w) in [(1.0f64, 1.0f64), (2.0, 1.0), (4.0, 1.0), (8.0, 1.0)] {
        let mut signals = Vec::new();
        // 4 files edited once each (yesterday).
        for idx in 0..4usize {
            signals.push(WorkspaceSignal {
                path: WorkspaceRelPath::new(format!("crates/acp/src/edited_{idx}.rs"))?,
                head: Some("head-1".to_owned()),
                weight: edit_w,
                seen: CAL_NOW_MS - DAY_MS,
                affinity: 1.0,
            });
        }
        // 12 exploratory files read 3 times today (high read count, no edits).
        for idx in 0..12usize {
            signals.push(WorkspaceSignal {
                path: WorkspaceRelPath::new(format!("crates/docs/src/read_{idx:02}.rs"))?,
                head: Some("head-1".to_owned()),
                weight: 3.0 * read_w,
                seen: CAL_NOW_MS,
                affinity: 0.0,
            });
        }
        let ranked = workspace_memory::rank(signals, Some("head-1"), CAL_NOW_MS, 14);
        let top6: Vec<String> = ranked
            .into_iter()
            .take(6)
            .map(|p| p.as_str().to_owned())
            .collect();
        let (recall, precision, mrr) = rank_metrics(&top6, &targets, 6);
        rows.push(CalibrationRow {
            parameter: "edit/read weight".to_owned(),
            value: format!("{edit_w:.1}/{read_w:.1}"),
            recall_at_k: recall,
            precision_at_k: precision,
            mrr,
            estimated_tokens: None,
        });
    }
    Ok(rows)
}

/// Evaluates `half_life_days` across active sprint files vs. older archival edits.
fn sweep_half_life_days() -> Result<Vec<CalibrationRow>, CoreError> {
    let mut rows = Vec::new();
    let targets: HashSet<String> = [
        "crates/acp/src/sprint_recent_0.rs",
        "crates/acp/src/sprint_recent_1.rs",
        "crates/acp/src/sprint_week_0.rs",
        "crates/acp/src/sprint_week_1.rs",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();

    for half_life in [7u32, 14, 30] {
        let mut signals = vec![
            // Active sprint edits (1 day and 8 days old, moderate weight).
            WorkspaceSignal {
                path: WorkspaceRelPath::new("crates/acp/src/sprint_recent_0.rs")?,
                head: Some("head-1".to_owned()),
                weight: 6.0,
                seen: CAL_NOW_MS - DAY_MS,
                affinity: 1.5,
            },
            WorkspaceSignal {
                path: WorkspaceRelPath::new("crates/acp/src/sprint_recent_1.rs")?,
                head: Some("head-1".to_owned()),
                weight: 6.0,
                seen: CAL_NOW_MS - 2 * DAY_MS,
                affinity: 1.5,
            },
            WorkspaceSignal {
                path: WorkspaceRelPath::new("crates/acp/src/sprint_week_0.rs")?,
                head: Some("head-1".to_owned()),
                weight: 8.0,
                seen: CAL_NOW_MS - 8 * DAY_MS,
                affinity: 1.5,
            },
            WorkspaceSignal {
                path: WorkspaceRelPath::new("crates/acp/src/sprint_week_1.rs")?,
                head: Some("head-1".to_owned()),
                weight: 8.0,
                seen: CAL_NOW_MS - 10 * DAY_MS,
                affinity: 1.5,
            },
        ];
        // 4 noisy fresh reads today (low weight = 3.0) + 4 stale heavy edits from 45 days ago (weight = 20.0).
        for idx in 0..4usize {
            signals.push(WorkspaceSignal {
                path: WorkspaceRelPath::new(format!("crates/noise/today_read_{idx}.rs"))?,
                head: Some("head-1".to_owned()),
                weight: 3.5,
                seen: CAL_NOW_MS,
                affinity: 0.0,
            });
            signals.push(WorkspaceSignal {
                path: WorkspaceRelPath::new(format!("crates/archive/old_heavy_{idx}.rs"))?,
                head: Some("head-1".to_owned()),
                weight: 20.0,
                seen: CAL_NOW_MS - 45 * DAY_MS,
                affinity: 2.0,
            });
        }
        let ranked = workspace_memory::rank(signals, Some("head-1"), CAL_NOW_MS, half_life);
        let top6: Vec<String> = ranked
            .into_iter()
            .take(6)
            .map(|p| p.as_str().to_owned())
            .collect();
        let (recall, precision, mrr) = rank_metrics(&top6, &targets, 6);
        rows.push(CalibrationRow {
            parameter: "half_life_days".to_owned(),
            value: format!("{half_life}d"),
            recall_at_k: recall,
            precision_at_k: precision,
            mrr,
            estimated_tokens: None,
        });
    }
    Ok(rows)
}

/// Evaluates the `HEAD`-change penalty factor across branch switches.
fn sweep_head_penalty() -> Result<Vec<CalibrationRow>, CoreError> {
    let mut rows = Vec::new();
    let targets: HashSet<String> = [
        "crates/acp/src/current_branch_0.rs",
        "crates/acp/src/current_branch_1.rs",
        "crates/acp/src/current_branch_2.rs",
        "crates/core/src/shared_anchor.rs",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();

    let base_signals = vec![
        // 3 active files on the current HEAD.
        WorkspaceSignal {
            path: WorkspaceRelPath::new("crates/acp/src/current_branch_0.rs")?,
            head: Some("head-current".to_owned()),
            weight: 5.0,
            seen: CAL_NOW_MS - DAY_MS,
            affinity: 1.0,
        },
        WorkspaceSignal {
            path: WorkspaceRelPath::new("crates/acp/src/current_branch_1.rs")?,
            head: Some("head-current".to_owned()),
            weight: 5.0,
            seen: CAL_NOW_MS - DAY_MS,
            affinity: 1.0,
        },
        WorkspaceSignal {
            path: WorkspaceRelPath::new("crates/acp/src/current_branch_2.rs")?,
            head: Some("head-current".to_owned()),
            weight: 4.5,
            seen: CAL_NOW_MS - DAY_MS,
            affinity: 1.0,
        },
        // 1 core shared file heavily edited just before switching HEAD (still relevant).
        WorkspaceSignal {
            path: WorkspaceRelPath::new("crates/core/src/shared_anchor.rs")?,
            head: Some("head-prev".to_owned()),
            weight: 24.0,
            seen: CAL_NOW_MS - DAY_MS,
            affinity: 4.0,
        },
        // 4 files edited on a previous branch that should be demoted.
        WorkspaceSignal {
            path: WorkspaceRelPath::new("crates/old/src/feature_0.rs")?,
            head: Some("head-prev".to_owned()),
            weight: 10.0,
            seen: CAL_NOW_MS,
            affinity: 2.0,
        },
        WorkspaceSignal {
            path: WorkspaceRelPath::new("crates/old/src/feature_1.rs")?,
            head: Some("head-prev".to_owned()),
            weight: 10.0,
            seen: CAL_NOW_MS,
            affinity: 2.0,
        },
        WorkspaceSignal {
            path: WorkspaceRelPath::new("crates/old/src/feature_2.rs")?,
            head: Some("head-prev".to_owned()),
            weight: 9.0,
            seen: CAL_NOW_MS,
            affinity: 2.0,
        },
        WorkspaceSignal {
            path: WorkspaceRelPath::new("crates/old/src/feature_3.rs")?,
            head: Some("head-prev".to_owned()),
            weight: 8.0,
            seen: CAL_NOW_MS,
            affinity: 1.0,
        },
        // 2 low-weight reads on current HEAD.
        WorkspaceSignal {
            path: WorkspaceRelPath::new("crates/noise/src/readme_0.rs")?,
            head: Some("head-current".to_owned()),
            weight: 3.0,
            seen: CAL_NOW_MS,
            affinity: 0.0,
        },
        WorkspaceSignal {
            path: WorkspaceRelPath::new("crates/noise/src/readme_1.rs")?,
            head: Some("head-current".to_owned()),
            weight: 3.0,
            seen: CAL_NOW_MS,
            affinity: 0.0,
        },
    ];

    for penalty in [1.0f64, 0.50, 0.25, 0.10] {
        let ranked =
            rank_with_penalty(&base_signals, Some("head-current"), CAL_NOW_MS, 14, penalty);
        let top4: Vec<String> = ranked.into_iter().take(4).collect();
        let (recall, precision, mrr) = rank_metrics(&top4, &targets, 4);
        rows.push(CalibrationRow {
            parameter: "HEAD penalty".to_owned(),
            value: format!("{penalty:.2}"),
            recall_at_k: recall,
            precision_at_k: precision,
            mrr,
            estimated_tokens: None,
        });
    }
    Ok(rows)
}

/// Evaluates `max_hints` (`3`, `6`, `12`) under the 160-token `<workspace_hints>` cap.
fn sweep_max_hints() -> Result<Vec<CalibrationRow>, CoreError> {
    let session = SessionId::new("bench-cal-hints")?;
    let runtime = RuntimeId::new("codex")?;
    let builder = HandoffBuilder::new(TokenBudget::new(4_096)?, true);
    let targets: HashSet<String> = (0..6)
        .map(|i| format!("crates/context/src/hint_target_{i}.rs"))
        .collect();
    let mut all_hints = Vec::with_capacity(12);
    for idx in 0..6usize {
        all_hints.push(WorkspaceRelPath::new(format!(
            "crates/context/src/hint_target_{idx}.rs"
        ))?);
    }
    for idx in 0..6usize {
        all_hints.push(WorkspaceRelPath::new(format!(
            "crates/noise/src/extra_hint_{idx}.rs"
        ))?);
    }

    let mut rows = Vec::new();
    for max_hints in [3usize, 6, 12] {
        let slice = &all_hints[..max_hints];
        let pkg = builder.build(
            HandoffInput {
                active_files: &[],
                workspace_hints: slice,
                session_id: session.clone(),
                target_runtime: runtime.clone(),
                checkpoint: None,
                events: &[],
                tasks: &[],
                latest_workspace: None,
                retrieved_events: &[],
                tool_output_refs: &[],
                confirmed_history_tokens: 0,
                spilled_payload_saved_tokens: 0,
                mcp_progressive_saved_tokens: 0,
            },
            &NoopCompressor,
        );
        let emitted: Vec<String> = slice
            .iter()
            .filter(|p| pkg.rendered.contains(p.as_str()))
            .map(|p| p.as_str().to_owned())
            .collect();
        let (recall, precision, mrr) = rank_metrics(&emitted, &targets, emitted.len().max(1));
        rows.push(CalibrationRow {
            parameter: "max_hints".to_owned(),
            value: format!("{max_hints} (emitted={})", emitted.len()),
            recall_at_k: recall,
            precision_at_k: precision,
            mrr,
            estimated_tokens: Some(pkg.estimated_final_tokens),
        });
    }
    Ok(rows)
}

/// Ablation comparing current `workspace_memory::rank()` (without `terms_redacted`
/// query matching) against a candidate `terms_redacted` lexical boost across
/// 3 cold-start query profiles (path-matching, Spanish cross-language, and
/// generic/distractor test-fixture stems).
fn ablate_terms_redacted() -> Result<Vec<CalibrationRow>, CoreError> {
    struct QueryCase<'a> {
        query_terms: &'a [&'a str],
        targets: &'a [&'a str],
    }

    let signals = vec![
        // Real core implementation files with high activity & co-access.
        WorkspaceSignal {
            path: WorkspaceRelPath::new("crates/acp/src/permissions/mediation.rs")?,
            head: Some("head-1".to_owned()),
            weight: 12.0,
            seen: CAL_NOW_MS - DAY_MS,
            affinity: 3.0,
        },
        WorkspaceSignal {
            path: WorkspaceRelPath::new("crates/context/src/handoff/files.rs")?,
            head: Some("head-1".to_owned()),
            weight: 10.0,
            seen: CAL_NOW_MS - DAY_MS,
            affinity: 3.0,
        },
        WorkspaceSignal {
            path: WorkspaceRelPath::new("crates/store/src/sqlite/workspace_memory.rs")?,
            head: Some("head-1".to_owned()),
            weight: 9.0,
            seen: CAL_NOW_MS - 2 * DAY_MS,
            affinity: 2.5,
        },
        WorkspaceSignal {
            path: WorkspaceRelPath::new("crates/mcp/src/broker/http_auth.rs")?,
            head: Some("head-1".to_owned()),
            weight: 8.0,
            seen: CAL_NOW_MS - 2 * DAY_MS,
            affinity: 2.0,
        },
        // Low-activity distractors whose path stems match generic/test keywords.
        WorkspaceSignal {
            path: WorkspaceRelPath::new("crates/acp/tests/fixtures/auth_token_mock.rs")?,
            head: Some("head-1".to_owned()),
            weight: 2.0,
            seen: CAL_NOW_MS - 5 * DAY_MS,
            affinity: 0.0,
        },
        WorkspaceSignal {
            path: WorkspaceRelPath::new("crates/acp/tests/fixtures/auth_policy_stub.rs")?,
            head: Some("head-1".to_owned()),
            weight: 2.0,
            seen: CAL_NOW_MS - 5 * DAY_MS,
            affinity: 0.0,
        },
        WorkspaceSignal {
            path: WorkspaceRelPath::new("crates/cli/tests/fixtures/handoff_dummy.rs")?,
            head: Some("head-1".to_owned()),
            weight: 2.0,
            seen: CAL_NOW_MS - 5 * DAY_MS,
            affinity: 0.0,
        },
        WorkspaceSignal {
            path: WorkspaceRelPath::new("docs/examples/sqlite_memory_notes.md")?,
            head: Some("head-1".to_owned()),
            weight: 1.5,
            seen: CAL_NOW_MS - 4 * DAY_MS,
            affinity: 0.0,
        },
    ];

    let cases = [
        // 1. Direct English keyword overlap (benefits real target, but also boosts distractors).
        QueryCase {
            query_terms: &["auth", "token", "broker"],
            targets: &[
                "crates/mcp/src/broker/http_auth.rs",
                "crates/acp/src/permissions/mediation.rs",
            ],
        },
        // 2. Spanish prompt with zero ASCII path-stem overlap (cross-language).
        QueryCase {
            query_terms: &["revisar", "permisos", "sesion", "memoria"],
            targets: &[
                "crates/acp/src/permissions/mediation.rs",
                "crates/store/src/sqlite/workspace_memory.rs",
            ],
        },
        // 3. Generic bugfix prompt whose stems hit test fixtures/docs harder than core modules.
        QueryCase {
            query_terms: &["auth", "policy", "handoff", "memory"],
            targets: &[
                "crates/acp/src/permissions/mediation.rs",
                "crates/context/src/handoff/files.rs",
            ],
        },
    ];

    let baseline_order: Vec<String> =
        workspace_memory::rank(signals.clone(), Some("head-1"), CAL_NOW_MS, 14)
            .into_iter()
            .take(3)
            .map(|p| p.as_str().to_owned())
            .collect();

    let mut base_rec = 0.0;
    let mut base_prec = 0.0;
    let mut base_mrr = 0.0;
    let mut term_rec = 0.0;
    let mut term_prec = 0.0;
    let mut term_mrr = 0.0;

    for case in &cases {
        let targets: HashSet<String> = case.targets.iter().map(|s| (*s).to_owned()).collect();
        let (r, p, m) = rank_metrics(&baseline_order, &targets, 3);
        base_rec += r;
        base_prec += p;
        base_mrr += m;

        let boosted =
            rank_with_terms_boost(&signals, case.query_terms, Some("head-1"), CAL_NOW_MS, 14)
                .into_iter()
                .take(3)
                .collect::<Vec<_>>();
        let (tr, tp, tm) = rank_metrics(&boosted, &targets, 3);
        term_rec += tr;
        term_prec += tp;
        term_mrr += tm;
    }

    let n = cases.len() as f64;
    Ok(vec![
        CalibrationRow {
            parameter: "terms_redacted".to_owned(),
            value: "disabled (current rank() — activity+affinity+decay)".to_owned(),
            recall_at_k: base_rec / n,
            precision_at_k: base_prec / n,
            mrr: base_mrr / n,
            estimated_tokens: None,
        },
        CalibrationRow {
            parameter: "terms_redacted".to_owned(),
            value: "enabled (candidate +6.0 per matching path stem)".to_owned(),
            recall_at_k: term_rec / n,
            precision_at_k: term_prec / n,
            mrr: term_mrr / n,
            estimated_tokens: None,
        },
    ])
}

fn rank_with_penalty(
    signals: &[WorkspaceSignal],
    head: Option<&str>,
    now: i64,
    half_life_days: u32,
    head_penalty: f64,
) -> Vec<String> {
    let half_life = f64::from(half_life_days.max(1)) * 86_400_000.0;
    let mut scores: Vec<_> = signals
        .iter()
        .map(|s| {
            let age = now.saturating_sub(s.seen).max(0) as f64;
            let penalty = if head.is_some() && head != s.head.as_deref() {
                head_penalty
            } else {
                1.0
            };
            let score =
                (s.weight + s.affinity.min(4.0) * 0.5) * penalty * (-age / half_life).exp2();
            (score, s.path.as_str().to_owned())
        })
        .collect();
    scores.sort_unstable_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scores.into_iter().map(|(_, path)| path).collect()
}

fn rank_with_terms_boost(
    signals: &[WorkspaceSignal],
    query_terms: &[&str],
    head: Option<&str>,
    now: i64,
    half_life_days: u32,
) -> Vec<String> {
    let half_life = f64::from(half_life_days.max(1)) * 86_400_000.0;
    let mut scores: Vec<_> = signals
        .iter()
        .map(|s| {
            let age = now.saturating_sub(s.seen).max(0) as f64;
            let penalty = if head.is_some() && head != s.head.as_deref() {
                0.25
            } else {
                1.0
            };
            let stems = extract_path_stems(s.path.as_str());
            let overlap = query_terms
                .iter()
                .filter(|term| stems.iter().any(|stem| stem == **term))
                .count() as f64;
            let base = (s.weight + s.affinity.min(4.0) * 0.5) * penalty * (-age / half_life).exp2();
            (base + overlap * 6.0, s.path.as_str().to_owned())
        })
        .collect();
    scores.sort_unstable_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scores.into_iter().map(|(_, path)| path).collect()
}

fn extract_path_stems(rel_path: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in rel_path.split(|c: char| !c.is_ascii_alphanumeric()) {
        if raw.is_empty() {
            continue;
        }
        let lower = raw.to_ascii_lowercase();
        if !out.contains(&lower) {
            out.push(lower);
        }
    }
    out
}

fn coverage_pct(rendered: &str, targets: &[String]) -> f64 {
    if targets.is_empty() {
        return 100.0;
    }
    let hits = targets
        .iter()
        .filter(|path| rendered.contains(path.as_str()))
        .count();
    (hits as f64) * 100.0 / (targets.len() as f64)
}

fn rank_metrics(ranked: &[String], targets: &HashSet<String>, k: usize) -> (f64, f64, f64) {
    let mut hits = 0usize;
    let mut rr = 0.0;
    for (idx, item) in ranked.iter().take(k).enumerate() {
        if targets.contains(item) {
            hits += 1;
            if rr == 0.0 {
                rr = 1.0 / ((idx + 1) as f64);
            }
        }
    }
    let recall = if targets.is_empty() {
        1.0
    } else {
        (hits as f64) / (targets.len() as f64)
    };
    let precision = if k == 0 {
        0.0
    } else {
        (hits as f64) / (k as f64)
    };
    (recall, precision, rr)
}
