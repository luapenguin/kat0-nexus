// SPDX-License-Identifier: AGPL-3.0-only

//! Native Runtime Manager (Layer 2).
//!
//! Invokes official installed runtime binaries (`codex`, `agy`, `claude`)
//! directly via `tokio::process::Command` with separated arguments (never a shell)
//! and Unix process-group isolation with graceful `SIGTERM -> grace -> SIGKILL`
//! cleanup without `unsafe`.

#![forbid(unsafe_code)]

mod adapters;
mod command_capture;
pub mod jsonrpc;
mod registry;
mod sandbox;
mod supervisor;
mod tasks;
#[cfg(test)]
#[path = "../tests/support/permission_gate.rs"]
mod test_permission_gate;
mod workspace;

pub use adapters::claude::settings_audit::{ClaudeSettingsAudit, audit_claude_settings};
pub use registry::{
    AgentRegistry, DiscoveryFailure, DiscoveryFailureKind, RuntimeCatalogEntry, UnifiedCatalog,
};
pub use sandbox::{CommandCaptureOptions, DEFAULT_COMMAND_TIMEOUT, WorkspaceSandbox};
pub use workspace::{capture_workspace_snapshot, resolve_linked_git_worktree};

use std::io::ErrorKind;
use std::process::Stdio;
use std::time::Duration;

use kat0_nexus_core::config::{AgentConfig, NexusConfig, RuntimeType};

use crate::supervisor::{
    ChildEnvPolicy, DEFAULT_SHUTDOWN_GRACE, ManagedProcess, ProcessRunError, ProcessSpawnSpec,
};
use crate::tasks::{describe_join_error, join_keyed};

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
    /// Typed cause when an enabled runtime is unavailable.
    pub failure: Option<DiscoveryFailureKind>,
}

impl RuntimeProbeReport {
    fn new(name: String, cfg: AgentConfig) -> Self {
        Self {
            name,
            runtime_type: cfg.runtime_type,
            command: cfg.command,
            args: cfg.args,
            enabled: cfg.enabled,
            available: false,
            version: None,
            detail: None,
            failure: None,
        }
    }

    fn unavailable(mut self, kind: DiscoveryFailureKind, detail: String) -> Self {
        self.failure = Some(kind);
        self.detail = Some(detail);
        self
    }
}

/// Probes a single configured runtime binary using `--version` without a shell.
pub(crate) async fn probe_runtime_with_timeout(
    name: String,
    cfg: AgentConfig,
    blocked_env_vars: Vec<String>,
    timeout: Duration,
    grace: Duration,
) -> RuntimeProbeReport {
    let mut report = RuntimeProbeReport::new(name, cfg);
    if !report.enabled {
        report.detail = Some("disabled in configuration".to_owned());
        return report;
    }

    let version_arg = vec!["--version".to_owned()];
    let process = match ManagedProcess::spawn_with_policy(ProcessSpawnSpec {
        program: &report.command,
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
            let kind = if err.kind() == ErrorKind::NotFound {
                DiscoveryFailureKind::NotInstalled
            } else {
                DiscoveryFailureKind::Other
            };
            return report.unavailable(kind, format!("failed to spawn '{}': {err}", err.kind()));
        }
    };

    match process
        .wait_with_output_timeout(timeout, grace, PROBE_MAX_OUTPUT_BYTES)
        .await
    {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            report.version = stdout
                .lines()
                .chain(stderr.lines())
                .map(str::trim)
                .find(|line| !line.is_empty())
                .map(str::to_owned);
            if output.status.success() {
                if report.runtime_type == RuntimeType::ClaudeCode
                    && !report
                        .version
                        .as_deref()
                        .is_some_and(adapters::claude::catalog::supported_version)
                {
                    return report.unavailable(
                        DiscoveryFailureKind::UnsupportedVersion,
                        "Claude Code 2.1.353 or newer is required".to_owned(),
                    );
                }
                report.available = true;
                report
            } else {
                report.unavailable(
                    DiscoveryFailureKind::Other,
                    format!("exited with status {}", output.status),
                )
            }
        }
        Err(ProcessRunError::Io(err)) => report.unavailable(
            DiscoveryFailureKind::Other,
            format!("I/O error waiting for binary: {err}"),
        ),
        Err(ProcessRunError::Cancelled) => report.unavailable(
            DiscoveryFailureKind::Other,
            "runtime probe cancelled".to_owned(),
        ),
        Err(ProcessRunError::TimedOut { shutdown }) => report.unavailable(
            DiscoveryFailureKind::TimedOut,
            format!(
                "timed out after {}ms (cleanup: {shutdown:?})",
                timeout.as_millis()
            ),
        ),
    }
}

/// Probes all configured runtimes in parallel and returns reports sorted by name.
pub async fn probe_configured_runtimes(config: &NexusConfig) -> Vec<RuntimeProbeReport> {
    let blocked_env_vars = config.configured_secret_env_vars();
    let outcomes = join_keyed(config.agents.iter().map(|agent| {
        let (name, cfg) = agent;
        let probe = probe_runtime_with_timeout(
            name.clone(),
            cfg.clone(),
            blocked_env_vars.clone(),
            PROBE_TIMEOUT,
            DEFAULT_SHUTDOWN_GRACE,
        );
        (agent, probe)
    }))
    .await;
    let mut reports: Vec<_> = outcomes
        .into_iter()
        .map(|((name, cfg), outcome)| {
            outcome.unwrap_or_else(|err| {
                RuntimeProbeReport::new(name.clone(), cfg.clone()).unavailable(
                    DiscoveryFailureKind::Other,
                    format!("runtime probe {}", describe_join_error(&err)),
                )
            })
        })
        .collect();
    reports.sort_by(|a, b| a.name.cmp(&b.name));
    reports
}
