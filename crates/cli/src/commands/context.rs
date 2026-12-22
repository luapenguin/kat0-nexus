// SPDX-License-Identifier: AGPL-3.0-only

//! `kat0-nexus context` subcommand handler (`bench`, `bench-retrieval`).

use std::process::ExitCode;

use clap::Subcommand;
use kat0_nexus_context::{run_context_benchmark, run_retrieval_benchmark};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_store::{with_bm25_benchmark_store, with_in_memory_store};

#[derive(Debug, Subcommand)]
pub(crate) enum ContextAction {
    /// Run the reproducible multilingual Context Optimization benchmark (Baseline vs Structural vs Lexical compression).
    Bench {
        /// Number of timed iterations per strategy (1..=50).
        #[arg(long, default_value_t = 5)]
        iterations: usize,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Run the reproducible Context Retrieval benchmark (Recall@5, Precision@5, MRR, and end-to-end fact coverage).
    BenchRetrieval {
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

pub(crate) async fn run_context(action: ContextAction) -> Result<ExitCode, CoreError> {
    match action {
        ContextAction::Bench { iterations, json } => {
            let report = tokio::task::spawn_blocking(move || run_context_benchmark(iterations))
                .await
                .map_err(|err| {
                    CoreError::Compression(format!("benchmark worker failed: {err}"))
                })??;
            if json {
                let rendered = serde_json::to_string_pretty(&report).map_err(|err| {
                    CoreError::Compression(format!("failed to serialize benchmark: {err}"))
                })?;
                println!("{rendered}");
            } else {
                print!("{}", report.render_text());
            }
        }
        ContextAction::BenchRetrieval { json } => {
            let report = tokio::task::spawn_blocking(run_retrieval_comparison)
                .await
                .map_err(|err| {
                    CoreError::Storage(format!("retrieval benchmark worker failed: {err}"))
                })??;
            if json {
                let rendered = serde_json::to_string_pretty(&report).map_err(|err| {
                    CoreError::Storage(format!("failed to serialize retrieval benchmark: {err}"))
                })?;
                println!("{rendered}");
            } else {
                print!("{}", report.render_text());
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_retrieval_comparison() -> Result<kat0_nexus_context::RetrievalBenchmarkReport, CoreError> {
    let boosted = with_in_memory_store(run_retrieval_benchmark)?;
    let bm25_only = with_bm25_benchmark_store(run_retrieval_benchmark)?;
    Ok(boosted.with_bm25_comparison(bm25_only))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_benchmark_table_renders_strategies() -> Result<(), Box<dyn std::error::Error>> {
        let bench = run_context_benchmark(2)?;
        let table = bench.render_text();
        assert!(table.contains("Baseline (no optimization)"));
        assert!(table.contains("Structural + Lexical compression"));
        assert!(table.contains("critical_preserved=100.0%"));
        Ok(())
    }

    #[test]
    fn retrieval_benchmark_measures_high_recall_mrr_and_end_to_end_coverage()
    -> Result<(), Box<dyn std::error::Error>> {
        let report = run_retrieval_comparison()?;
        assert_eq!(report.top_k, 5);
        assert_eq!(report.scenario_count, 8);
        let serialized = serde_json::to_value(&report)?;
        let cases = serialized["cases"]
            .as_array()
            .ok_or("missing retrieval cases")?;
        let legacy = &cases[..4];
        for (metric, threshold) in [("recall_at_k", 0.90), ("reciprocal_rank", 0.80)] {
            let mean = legacy
                .iter()
                .filter_map(|case| case[metric].as_f64())
                .sum::<f64>()
                / 4.0;
            assert!(
                mean >= threshold,
                "expected legacy {metric} >= {threshold}, got {mean}"
            );
        }
        for case in &cases[4..7] {
            assert_eq!(case["hits_in_top_k"], 0, "{case}");
        }
        let bm25 = serialized["bm25_only"]["cases"]
            .as_array()
            .ok_or("missing BM25 cases")?;
        assert_eq!(bm25.len(), cases.len());
        for (boosted, unboosted) in cases.iter().zip(bm25) {
            assert_eq!(boosted["case_id"], unboosted["case_id"]);
            if boosted["case_id"] == "overlapping-distractors" {
                assert_eq!(boosted["reciprocal_rank"], 1.0);
                assert_eq!(unboosted["hits_in_top_k"], 0);
            }
        }
        for case in cases.iter().chain(bm25) {
            let hits = case["hits_in_top_k"].as_f64().ok_or("missing hits")?;
            let returned = case["retrieved_count"]
                .as_f64()
                .ok_or("missing retrieved count")?;
            assert_eq!(case["precision_at_fixed_k"], hits / 5.0);
            assert_eq!(
                case["precision_at_k"],
                if returned == 0.0 {
                    0.0
                } else {
                    hits / returned
                }
            );
        }
        let end_to_end = serialized["end_to_end"]
            .as_array()
            .ok_or("end_to_end missing from JSON report")?;
        assert_eq!(end_to_end.len(), 3);
        let without_ret = end_to_end[1]["mean_fact_coverage_pct"]
            .as_f64()
            .ok_or("missing without_ret mean_fact_coverage_pct")?;
        let with_ret = end_to_end[2]["mean_fact_coverage_pct"]
            .as_f64()
            .ok_or("missing with_ret mean_fact_coverage_pct")?;
        assert!(
            with_ret > without_ret,
            "retrieval must strictly improve pre-checkpoint golden fact coverage ({with_ret:.1}% vs {without_ret:.1}%)",
        );
        assert!(
            with_ret < 100.0,
            "benchmark must expose lexical retrieval misses"
        );
        let rendered = report.render_text();
        assert!(rendered.contains("Recall@5="));
        assert!(rendered.contains("MRR="));
        assert!(rendered.contains("Optimized WITH retrieval"));
        assert!(rendered.contains("E4-E6 File-context handoff comparison"));
        assert!(rendered.contains("Empirical calibration sweeps & terms_redacted ablation"));
        let cal = &serialized["workspace_calibration"];
        let file_cmp = cal["file_context_comparison"]
            .as_array()
            .ok_or("missing file_context_comparison")?;
        assert_eq!(file_cmp.len(), 4);
        let cal_rows = cal["calibration_rows"]
            .as_array()
            .ok_or("missing calibration_rows")?;
        assert!(cal_rows.len() >= 18);
        Ok(())
    }
}
