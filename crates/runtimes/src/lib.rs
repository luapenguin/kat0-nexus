// SPDX-License-Identifier: AGPL-3.0-only

//! Native Runtime Manager (Layer 2).
//!
//! Invokes official installed runtime binaries (`codex`, `agy`, future `opencode`)
//! directly via `tokio::process::Command` with separated arguments (never a shell)
//! and Unix process-group isolation with graceful `SIGTERM -> grace -> SIGKILL`
//! cleanup without `unsafe`.

#![forbid(unsafe_code)]

mod adapters;
pub mod jsonrpc;
mod registry;
mod sandbox;
mod supervisor;
mod workspace;

pub use registry::{AgentRegistry, DiscoveryFailure, RuntimeCatalogEntry, UnifiedCatalog};
pub use sandbox::{DEFAULT_COMMAND_TIMEOUT, WorkspaceSandbox};
pub use workspace::{capture_workspace_snapshot, resolve_linked_git_worktree};

use std::process::Stdio;
use std::time::Duration;

use kat0_nexus_core::config::{AgentConfig, NexusConfig, RuntimeType};
use tokio::task::JoinSet;

use crate::supervisor::{
    ChildEnvPolicy, DEFAULT_SHUTDOWN_GRACE, ManagedProcess, ProcessRunError, ProcessSpawnSpec,
};

pub(crate) const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_MAX_OUTPUT_BYTES: usize = 16 * 1024;

/// Result of probing a configured native runtime executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeProbeReport {
    /// Configured logical agent name (for example `codex`, `antigravity`).
    pub name: String,
    /// Protocol adapter type.
    pub runtime_type: RuntimeType,
    /// Configured command or path.
    pub command: String,
    /// Configured startup arguments.
    pub args: Vec<String>,
    /// Whether this runtime is enabled in `kat0-nexus.toml`.
    pub enabled: bool,
    /// Whether the binary executed `--version` cleanly within timeout.
    pub available: bool,
    /// First line of reported version output, when available.
    pub version: Option<String>,
    /// Diagnostic detail when unavailable.
    pub detail: Option<String>,
}

/// Probes a single configured runtime binary using `--version` without a shell.
pub(crate) async fn probe_runtime_with_timeout(
    name: String,
    cfg: AgentConfig,
    blocked_env_vars: Vec<String>,
    timeout: Duration,
    grace: Duration,
) -> RuntimeProbeReport {
    if !cfg.enabled {
        return RuntimeProbeReport {
            name,
            runtime_type: cfg.runtime_type,
            command: cfg.command,
            args: cfg.args,
            enabled: false,
            available: false,
            version: None,
            detail: Some("disabled in configuration".to_owned()),
        };
    }

    let version_arg = vec!["--version".to_owned()];
    let process = match ManagedProcess::spawn_with_policy(ProcessSpawnSpec {
        program: &cfg.command,
        args: &version_arg,
        current_dir: None,
        env_policy: ChildEnvPolicy::InheritExcluding(&blocked_env_vars),
        extra_env: &[],
        stdin: Stdio::null(),
        stdout: Stdio::piped(),
        stderr: Stdio::piped(),
    })
    .await
    {
        Ok(proc_handle) => proc_handle,
        Err(err) => {
            return RuntimeProbeReport {
                name,
                runtime_type: cfg.runtime_type,
                command: cfg.command,
                args: cfg.args,
                enabled: true,
                available: false,
                version: None,
                detail: Some(format!("failed to spawn '{}': {err}", err.kind())),
            };
        }
    };

    match process
        .wait_with_output_timeout(timeout, grace, PROBE_MAX_OUTPUT_BYTES)
        .await
    {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let first_line = stdout
                .lines()
                .chain(stderr.lines())
                .map(str::trim)
                .find(|line| !line.is_empty())
                .map(str::to_owned);

            if output.status.success() {
                RuntimeProbeReport {
                    name,
                    runtime_type: cfg.runtime_type,
                    command: cfg.command,
                    args: cfg.args,
                    enabled: true,
                    available: true,
                    version: first_line,
                    detail: None,
                }
            } else {
                RuntimeProbeReport {
                    name,
                    runtime_type: cfg.runtime_type,
                    command: cfg.command,
                    args: cfg.args,
                    enabled: true,
                    available: false,
                    version: first_line,
                    detail: Some(format!("exited with status {}", output.status)),
                }
            }
        }
        Err(ProcessRunError::Io(err)) => RuntimeProbeReport {
            name,
            runtime_type: cfg.runtime_type,
            command: cfg.command,
            args: cfg.args,
            enabled: true,
            available: false,
            version: None,
            detail: Some(format!("I/O error waiting for binary: {err}")),
        },
        Err(ProcessRunError::Cancelled) => RuntimeProbeReport {
            name,
            runtime_type: cfg.runtime_type,
            command: cfg.command,
            args: cfg.args,
            enabled: true,
            available: false,
            version: None,
            detail: Some("runtime probe cancelled".to_owned()),
        },
        Err(ProcessRunError::TimedOut { shutdown }) => RuntimeProbeReport {
            name,
            runtime_type: cfg.runtime_type,
            command: cfg.command,
            args: cfg.args,
            enabled: true,
            available: false,
            version: None,
            detail: Some(format!(
                "timed out after {}ms (cleanup: {shutdown:?})",
                timeout.as_millis()
            )),
        },
    }
}

/// Probes all configured runtimes in parallel and returns reports sorted by name.
pub async fn probe_configured_runtimes(config: &NexusConfig) -> Vec<RuntimeProbeReport> {
    let blocked_env_vars = config.configured_secret_env_vars();
    let mut set = JoinSet::new();
    for (name, cfg) in &config.agents {
        set.spawn(probe_runtime_with_timeout(
            name.clone(),
            cfg.clone(),
            blocked_env_vars.clone(),
            PROBE_TIMEOUT,
            DEFAULT_SHUTDOWN_GRACE,
        ));
    }

    let mut reports = Vec::with_capacity(config.agents.len());
    while let Some(joined) = set.join_next().await {
        if let Ok(report) = joined {
            reports.push(report);
        }
    }
    reports.sort_by(|a, b| a.name.cmp(&b.name));
    reports
}
