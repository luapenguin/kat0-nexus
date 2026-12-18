// SPDX-License-Identifier: AGPL-3.0-only

//! `kat0-nexus` CLI binary and ACP entry point (Layer 3 adapter).

#![forbid(unsafe_code)]

mod commands;
mod paths;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use kat0_nexus_core::error::CoreError;
use tracing_subscriber::EnvFilter;

use crate::commands::agents::AgentsAction;
use crate::commands::context::ContextAction;
use crate::commands::mcp::McpAction;
use crate::commands::models::ModelsAction;
use crate::commands::session::SessionAction;
use crate::commands::workspace::WorkspaceAction;
use crate::paths::resolve_paths;

#[derive(Debug, Parser)]
#[command(
    name = "kat0-nexus",
    version,
    about = "Session-centric multi-agent orchestrator for Zed and ACP clients"
)]
struct Cli {
    /// Optional explicit path to kat0-nexus.toml (defaults to ~/.config/kat0-nexus/kat0-nexus.toml).
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Optional explicit path to the local SQLite database (defaults to ~/.local/share/kat0-nexus/kat0-nexus.db).
    #[arg(long, global = true)]
    db: Option<PathBuf>,

    /// Emit secret-redacted protocol wire traces to stderr for ACP/App Server/MCP debugging.
    #[arg(long, global = true)]
    trace_wire: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Validate configuration, local SQLite WAL/FTS5 store, local MCP readiness, and native runtimes.
    Doctor,
    /// Start the Agent Client Protocol (ACP) stdio server for Zed and compatible clients.
    Acp {
        /// Opt-in two-hop debug traffic inspector (disabled by default; writes 0600 rotating JSONL in ~/.local/share/kat0-nexus/traces/).
        #[arg(long)]
        debug_log: bool,
        /// Optional explicit directory for --debug-log rotating JSONL traces.
        #[arg(long)]
        debug_log_dir: Option<PathBuf>,
    },
    /// Inspect configured external runtimes.
    Agents {
        #[command(subcommand)]
        action: AgentsAction,
    },
    /// Inspect discovered models across runtimes.
    Models {
        #[command(subcommand)]
        action: ModelsAction,
    },
    /// Inspect local MCP server configuration and manage persisted MCP tool grants.
    Mcp {
        #[command(subcommand)]
        action: McpAction,
    },
    /// Internal isolated STDIO bridge exposing kat0-nexus's local MCP broker.
    #[command(hide = true)]
    McpBridge,
    /// Inspect persisted logical sessions.
    Session {
        #[command(subcommand)]
        action: SessionAction,
    },
    /// Run Context Optimization Engine diagnostics and reproducible benchmarks.
    Context {
        #[command(subcommand)]
        action: ContextAction,
    },
    /// Manage explicit workspace trust authorizations.
    Workspace {
        #[command(subcommand)]
        action: WorkspaceAction,
    },
}

async fn run(cli: Cli) -> Result<ExitCode, CoreError> {
    let paths = resolve_paths(cli.config, cli.db)?;
    match cli.command {
        Commands::Doctor => commands::doctor::run_doctor_cmd(&paths, cli.trace_wire).await,
        Commands::Acp {
            debug_log,
            debug_log_dir,
        } => commands::acp::run_acp(paths, cli.trace_wire, debug_log, debug_log_dir).await,
        Commands::Mcp { action } => commands::mcp::run_mcp(&paths, action).await,
        Commands::McpBridge => commands::mcp::run_mcp_bridge(&paths).await,
        Commands::Agents { action } => commands::agents::run_agents(&paths, action).await,
        Commands::Models { action } => {
            commands::models::run_models(&paths, cli.trace_wire, action).await
        }
        Commands::Session { action } => commands::session::run_session(&paths, action).await,
        Commands::Context { action } => commands::context::run_context(action).await,
        Commands::Workspace { action } => commands::workspace::run_workspace(&paths, action).await,
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();

    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
