// SPDX-License-Identifier: AGPL-3.0-only

//! `kat0-nexus agents` subcommand handler.

use std::process::ExitCode;

use clap::Subcommand;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_runtimes::probe_configured_runtimes;

use crate::paths::{AppPaths, load_config};

#[derive(Debug, Subcommand)]
pub(crate) enum AgentsAction {
    /// List configured runtimes from kat0-nexus.toml.
    List,
    /// Probe enabled runtimes in parallel for binary availability and versions.
    Discover,
    /// Show detailed status of configured runtimes.
    Status,
}

pub(crate) async fn run_agents(
    paths: &AppPaths,
    action: AgentsAction,
) -> Result<ExitCode, CoreError> {
    let (config, _) = load_config(&paths.config_path)?;
    match action {
        AgentsAction::List => {
            for (name, cfg) in &config.agents {
                println!(
                    "{name}\t{:?}\tenabled={}\t{} {}",
                    cfg.runtime_type,
                    cfg.enabled,
                    cfg.command,
                    cfg.args.join(" ")
                );
            }
        }
        AgentsAction::Discover | AgentsAction::Status => {
            let reports = probe_configured_runtimes(&config).await;
            for report in reports {
                let state = if !report.enabled {
                    "disabled"
                } else if report.available {
                    "available"
                } else {
                    "unavailable"
                };
                println!(
                    "{}\t{}\t{}\t{}",
                    report.name,
                    state,
                    report.command,
                    report
                        .version
                        .or(report.detail)
                        .unwrap_or_else(|| "-".to_owned())
                );
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}
