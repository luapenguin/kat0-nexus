// SPDX-License-Identifier: AGPL-3.0-only

//! `kat0-nexus acp` command handler launching the frontend ACP STDIO server.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use kat0_nexus_acp::{AcpServer, TwoHopDebugLog};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_mcp::EnvCredentialProvider;
use kat0_nexus_runtimes::AgentRegistry;
use kat0_nexus_store::AsyncSqliteStore;

use crate::paths::{AppPaths, ExternalAgentPaths, build_redactor_and_tracer, load_config};

pub(crate) async fn run_acp(
    paths: AppPaths,
    trace_wire: bool,
    debug_log: bool,
    debug_log_dir: Option<PathBuf>,
) -> Result<ExitCode, CoreError> {
    let (config, _) = load_config(&paths.config_path)?;
    let external = ExternalAgentPaths::resolve().await?;
    let creds = EnvCredentialProvider;
    let (redactor, mut tracer) = build_redactor_and_tracer(&config, trace_wire, &creds)?;
    if debug_log {
        let target_dir = debug_log_dir.unwrap_or_else(|| paths.traces_dir.clone());
        let sink = TwoHopDebugLog::open(target_dir, redactor.clone())?;
        tracer = tracer.with_sink(Arc::new(sink));
    }
    let store = AsyncSqliteStore::open(&paths.db_path).await?;
    let registry = AgentRegistry::from_config_with_claude_override(
        &config,
        tracer.clone(),
        Some(Arc::new(store.clone())),
        external.claude_override,
    )?;
    let server = AcpServer::with_mcp_paths(
        config,
        store,
        registry,
        redactor,
        tracer,
        Some(paths.config_path),
        Some(paths.db_path),
    )
    .with_external_agent_paths(
        external.credential_roots,
        kat0_nexus_acp::ExternalAgentConfigPaths {
            codex_config: Some(external.codex_config),
            claude_config: Some(external.claude_config),
            claude_settings: Some(external.claude_settings),
        },
    )?;
    server.serve_stdio().await?;
    Ok(ExitCode::SUCCESS)
}
