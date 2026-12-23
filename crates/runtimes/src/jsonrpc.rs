// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded, secret-redacting NDJSON JSON-RPC 2.0 transport for child runtimes.

mod correlation;
mod reader;
#[cfg(all(test, unix))]
mod tests;
mod writer;

pub(crate) use correlation::{PauseAwareBudget, TurnTimeouts};
pub(crate) use reader::ChildReader;
pub use reader::read_bounded_line;
pub(crate) use writer::ChildStdinHandle;
pub use writer::write_bounded_frame;

use std::process::Stdio;
use std::time::Duration;

use kat0_nexus_core::config::PayloadLimits;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::redaction::WireTracer;
use serde_json::Value;

use crate::supervisor::{ChildEnvPolicy, ManagedProcess, ProcessSpawnSpec, ShutdownStage};

/// Supervised child-process JSON-RPC 2.0 client over STDIO pipes.
#[derive(Debug)]
pub(crate) struct ChildJsonRpcClient {
    channel: &'static str,
    reader: ChildReader,
    process: ManagedProcess,
    stdin: ChildStdinHandle,
    next_id: u64,
}

/// Spawn configuration for [`ChildJsonRpcClient::spawn_with_env`].
pub(crate) struct ChildJsonRpcSpawn<'a> {
    pub(crate) channel: &'static str,
    pub(crate) program: &'a str,
    pub(crate) args: &'a [String],
    pub(crate) extra_env: &'a [(String, String)],
    pub(crate) blocked_env_vars: &'a [String],
    pub(crate) limits: PayloadLimits,
    pub(crate) tracer: WireTracer,
}

impl ChildJsonRpcClient {
    /// Spawns a child process with explicit extra environment variables inside
    /// its own Unix process group, removing any configured secret `blocked_env_vars`,
    /// and attaches bounded NDJSON JSON-RPC pipes.
    pub(crate) async fn spawn_with_env(spec: ChildJsonRpcSpawn<'_>) -> Result<Self, CoreError> {
        let ChildJsonRpcSpawn {
            channel,
            program,
            args,
            extra_env,
            blocked_env_vars,
            limits,
            tracer,
        } = spec;
        let mut process = ManagedProcess::spawn_with_policy(ProcessSpawnSpec {
            program,
            args,
            current_dir: None,
            env_policy: ChildEnvPolicy::InheritExcluding(blocked_env_vars),
            extra_env,
            stdin: Stdio::piped(),
            stdout: Stdio::piped(),
            stderr: Stdio::piped(),
        })
        .await
        .map_err(|err| {
            let detail = format!("failed to spawn runtime '{program}': {err}");
            if err.kind() == std::io::ErrorKind::NotFound {
                CoreError::RuntimeNotInstalled(detail)
            } else {
                CoreError::Runtime(detail)
            }
        })?;

        let stdin_pipe = process
            .take_stdin()
            .ok_or_else(|| CoreError::Runtime("child process missing piped stdin".to_owned()))?;
        let stdout = process
            .take_stdout()
            .ok_or_else(|| CoreError::Runtime("child process missing piped stdout".to_owned()))?;
        let reader = ChildReader::new(
            stdout,
            process.take_stderr(),
            channel,
            limits,
            tracer.clone(),
        );
        let stdin = ChildStdinHandle::new(stdin_pipe, channel, limits, tracer);

        Ok(Self {
            channel,
            reader,
            process,
            stdin,
            next_id: 1,
        })
    }

    /// Returns a cloneable writer handle safe to use concurrently during active turns.
    pub(crate) fn stdin_handle(&self) -> ChildStdinHandle {
        self.stdin.clone()
    }

    /// Sends a JSON-RPC notification without awaiting a response.
    pub(crate) async fn send_notification(
        &mut self,
        method: &str,
        params: Value,
    ) -> Result<(), CoreError> {
        self.stdin.send_notification(method, params).await
    }

    /// Terminates the supervised child process group cleanly (`SIGTERM -> grace -> SIGKILL`)
    /// and closes the shared child `stdin` writer handle.
    pub(crate) async fn shutdown(&mut self, grace: Duration) -> ShutdownStage {
        let stage = self.process.shutdown_gracefully(grace).await;
        self.stdin.close().await;
        self.reader.abort_stderr_capture();
        stage
    }
}
