// SPDX-License-Identifier: AGPL-3.0-only

//! `kat0-nexus context` subcommand handler (`bench`, `bench-retrieval`).

use std::process::ExitCode;

use clap::Subcommand;
use kat0_nexus_context::{run_context_benchmark, run_retrieval_benchmark};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_store::with_in_memory_store;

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
            let report =
                tokio::task::spawn_blocking(|| with_in_memory_store(run_retrieval_benchmark))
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
        let report = with_in_memory_store(run_retrieval_benchmark)?;
        assert_eq!(report.top_k, 5);
        assert_eq!(report.scenario_count, 4);
        assert!(
            report.mean_recall_at_k >= 0.90,
            "expected mean Recall@5 >= 0.90, got {:.3}",
            report.mean_recall_at_k
        );
        assert!(
            report.mean_mrr >= 0.80,
            "expected mean MRR >= 0.80, got {:.3}",
            report.mean_mrr
        );
        let serialized = serde_json::to_value(&report)?;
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
            with_ret >= 90.0,
            "expected >= 90% fact coverage with retrieval, got {with_ret:.1}%",
        );
        let rendered = report.render_text();
        assert!(rendered.contains("Recall@5="));
        assert!(rendered.contains("MRR="));
        assert!(rendered.contains("Optimized WITH retrieval"));
        Ok(())
    }
}
