// SPDX-License-Identifier: AGPL-3.0-only

//! `kat0-nexus models` subcommand handler.

use std::process::ExitCode;
use std::sync::Arc;

use clap::Subcommand;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_mcp::EnvCredentialProvider;
use kat0_nexus_runtimes::{AgentRegistry, DiscoveryFailure, RuntimeCatalogEntry};
use kat0_nexus_store::AsyncSqliteStore;

use crate::paths::{AppPaths, ExternalAgentPaths, build_redactor_and_tracer, load_config};

#[derive(Debug, Subcommand)]
pub(crate) enum ModelsAction {
    /// List dynamically discovered models across all enabled runtimes.
    List {
        /// Bypass SQLite model_cache and force live parallel discovery.
        #[arg(long)]
        refresh: bool,
    },
}

pub(crate) async fn run_models(
    paths: &AppPaths,
    trace_wire: bool,
    action: ModelsAction,
) -> Result<ExitCode, CoreError> {
    let ModelsAction::List { refresh } = action;
    let (config, _) = load_config(&paths.config_path)?;
    let creds = EnvCredentialProvider;
    let (_redactor, tracer) = build_redactor_and_tracer(&config, trace_wire, &creds)?;
    let store = AsyncSqliteStore::open(&paths.db_path).await?;
    let external = ExternalAgentPaths::resolve().await?;
    let registry = AgentRegistry::from_config_with_claude_override(
        &config,
        tracer,
        Some(Arc::new(store)),
        external.claude_override,
    )?;
    let catalog = registry.discover_all(refresh).await;
    print_unified_catalog(&catalog.runtimes, &catalog.failures);
    registry.shutdown_all().await;
    Ok(ExitCode::SUCCESS)
}

fn print_unified_catalog(entries: &[RuntimeCatalogEntry], failures: &[DiscoveryFailure]) {
    let mut printed_any = false;
    for entry in entries {
        let source = if entry.from_cache { "cache" } else { "live" };
        for model in &entry.catalog.models {
            printed_any = true;
            let reasoning = if model.reasoning_options.is_empty() {
                "-".to_owned()
            } else {
                model
                    .reasoning_options
                    .iter()
                    .map(|opt| opt.id.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            };
            println!(
                "{}\t{}\t{}\treasoning={reasoning}\tsource={source}",
                model.qualified_id(),
                model.provider,
                model.display_name,
            );
        }
    }
    if !printed_any {
        println!("No models discovered from enabled runtimes.");
    }
    for failure in failures {
        eprintln!("[warn] {}: {}", failure.runtime_id, failure.reason);
    }
}
