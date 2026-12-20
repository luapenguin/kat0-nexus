// SPDX-License-Identifier: AGPL-3.0-only

//! Unix process-group supervisor with graceful `SIGTERM -> grace -> SIGKILL`
//! shutdown and bounded stdout/stderr capture without `unsafe`.

use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use kat0_nexus_core::permissions::filter_allowlisted_env;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;

/// Explicit spawn specification for [`ManagedProcess::spawn_with_policy`].
pub(crate) struct ProcessSpawnSpec<'a> {
    pub(crate) program: &'a str,
    pub(crate) args: &'a [String],
    pub(crate) current_dir: Option<&'a Path>,
    pub(crate) env_policy: ChildEnvPolicy<'a>,
    pub(crate) extra_env: &'a [(String, String)],
    pub(crate) stdin: Stdio,
    pub(crate) stdout: Stdio,
    pub(crate) stderr: Stdio,
}

/// Controls which parent environment variables a supervised child process may inherit.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ChildEnvPolicy<'a> {
    /// Inherit desktop/auth environment needed by official native runtimes (`codex`, `agy`)
    /// while unconditionally removing every configured `token_env` and inherited session token.
    InheritExcluding(&'a [String]),
    /// Clear the inherited environment (`env_clear`) and forward only the minimal safe
    /// allowlist (minus any configured secret variable names) plus explicit `extra_env`.
    AllowlistOnly { blocked: &'a [String] },
}

/// Default grace period between `SIGTERM` and `SIGKILL` escalation.
pub(crate) const DEFAULT_SHUTDOWN_GRACE: Duration = Duration::from_millis(500);

/// How a supervised child process group terminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShutdownStage {
    /// Process had already exited before shutdown was requested.
    ExitedCleanly,
    /// Process exited within the grace period after `SIGTERM`.
    TerminatedGracefully,
    /// Process ignored or outlived `SIGTERM` and required `SIGKILL`.
    ForceKilled,
}

/// Bounded output captured from a supervised subprocess.
#[derive(Debug, Clone)]
pub(crate) struct CapturedOutput {
    pub(crate) status: ExitStatus,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

/// Error returned while running a supervised subprocess with timeout.
#[derive(Debug)]
pub(crate) enum ProcessRunError {
    /// Execution exceeded the configured timeout and was terminated.
    TimedOut { shutdown: ShutdownStage },
    /// The caller cancelled execution and the child was reaped.
    Cancelled,
    /// Underlying OS I/O error while waiting or reading pipes.
    Io(std::io::Error),
}

/// Child process isolated in its own Unix process group (`process_group(0)`).
///
/// Guarantees that neither timeouts nor dropped futures leave orphaned
/// descendant processes behind.
#[derive(Debug)]
pub(crate) struct ManagedProcess {
    child: Child,
    #[cfg(unix)]
    pgid: Option<u32>,
    reaped: bool,
}

impl ManagedProcess {
    /// Spawns `program` with separated `args` (never via a shell) inside its
    /// own Unix process group using `AllowlistOnly` env policy (test helper).
    #[cfg(test)]
    pub(crate) async fn spawn(
        program: &str,
        args: &[String],
        stdin: Stdio,
        stdout: Stdio,
        stderr: Stdio,
    ) -> Result<Self, std::io::Error> {
        Self::spawn_with_policy(ProcessSpawnSpec {
            program,
            args,
            current_dir: None,
            env_policy: ChildEnvPolicy::AllowlistOnly { blocked: &[] },
            extra_env: &[],
            stdin,
            stdout,
            stderr,
        })
        .await
    }

    /// Spawns a child process according to `spec` inside its own Unix process group.
    pub(crate) async fn spawn_with_policy(
        spec: ProcessSpawnSpec<'_>,
    ) -> Result<Self, std::io::Error> {
        let mut cmd = Command::new(spec.program);
        cmd.args(spec.args)
            .stdin(spec.stdin)
            .stdout(spec.stdout)
            .stderr(spec.stderr)
            .kill_on_drop(true);

        match spec.env_policy {
            ChildEnvPolicy::InheritExcluding(blocked) => {
                for key in blocked {
                    cmd.env_remove(key);
                }
                for (key, _) in std::env::vars() {
                    if key.starts_with("KAT0_NEXUS_MCP_SESSION_TOKEN") {
                        cmd.env_remove(key);
                    }
                }
            }
            ChildEnvPolicy::AllowlistOnly { blocked } => {
                cmd.env_clear();
                cmd.envs(filter_allowlisted_env(std::env::vars(), blocked));
            }
        }

        for (key, value) in spec.extra_env {
            cmd.env(key, value);
        }

        if let Some(dir) = spec.current_dir {
            cmd.current_dir(dir);
        }

        #[cfg(unix)]
        {
            cmd.process_group(0);
        }

        // On Linux, concurrent `fork` + executable writes (such as runtime
        // auto-updates or parallel test script creation) can transiently return
        // `ETXTBSY` (`ExecutableFileBusy`). Retry briefly before failing.
        let child = {
            let mut attempts = 0_u8;
            loop {
                match cmd.spawn() {
                    Ok(child) => break child,
                    Err(err)
                        if err.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 5 =>
                    {
                        attempts += 1;
                        tokio::time::sleep(Duration::from_millis(5 * u64::from(attempts))).await;
                    }
                    Err(err) => return Err(err),
                }
            }
        };
        Ok(Self {
            #[cfg(unix)]
            pgid: child.id(),
            child,
            reaped: false,
        })
    }

    /// Returns the Unix process group identifier captured at spawn time.
    #[cfg(all(test, unix))]
    #[must_use]
    pub(crate) const fn pgid(&self) -> Option<u32> {
        self.pgid
    }

    /// Takes ownership of the child's piped stdin handle for streaming adapters.
    pub(crate) fn take_stdin(&mut self) -> Option<tokio::process::ChildStdin> {
        self.child.stdin.take()
    }

    /// Takes ownership of the child's piped stdout handle for streaming adapters and tests.
    pub(crate) fn take_stdout(&mut self) -> Option<tokio::process::ChildStdout> {
        self.child.stdout.take()
    }

    /// Takes ownership of the child's piped stderr handle for bounded diagnostic capture.
    pub(crate) fn take_stderr(&mut self) -> Option<tokio::process::ChildStderr> {
        self.child.stderr.take()
    }

    /// Awaits process completion with bounded stdout/stderr reads and a hard
    /// timeout. On timeout, executes `SIGTERM -> grace -> SIGKILL` on the whole
    /// process group.
    pub(crate) async fn wait_with_output_timeout(
        self,
        timeout: Duration,
        grace: Duration,
        max_output_bytes: usize,
    ) -> Result<CapturedOutput, ProcessRunError> {
        self.wait_with_streaming_output_timeout(
            timeout,
            grace,
            max_output_bytes,
            None,
            std::future::pending(),
        )
        .await
    }

    /// Awaits process completion while streaming incremental stdout/stderr UTF-8
    /// chunks to an optional bounded channel `chunk_tx`, enforcing
    /// `max_output_bytes` and a hard timeout with `SIGTERM -> grace -> SIGKILL`.
    pub(crate) async fn wait_with_streaming_output_timeout(
        mut self,
        timeout: Duration,
        grace: Duration,
        max_output_bytes: usize,
        chunk_tx: Option<mpsc::Sender<String>>,
        cancelled: impl Future<Output = ()>,
    ) -> Result<CapturedOutput, ProcessRunError> {
        let stdout_pipe = self.child.stdout.take();
        let stderr_pipe = self.child.stderr.take();
        let stdout_tx = chunk_tx.clone();
        let stderr_tx = chunk_tx;

        let run_future = async {
            let (status, stdout, stderr) = tokio::try_join!(
                self.child.wait(),
                read_bounded_streaming(stdout_pipe, max_output_bytes, stdout_tx),
                read_bounded_streaming(stderr_pipe, max_output_bytes, stderr_tx),
            )?;
            Ok::<CapturedOutput, std::io::Error>(CapturedOutput {
                status,
                stdout,
                stderr,
            })
        };

        let result = tokio::select! {
            biased;
            () = cancelled => None,
            result = tokio::time::timeout(timeout, run_future) => Some(result),
        };
        match result {
            Some(Ok(Ok(output))) => {
                self.reaped = true;
                #[cfg(unix)]
                if let Some(pgid) = self.pgid {
                    ensure_group_cleaned(pgid);
                }
                Ok(output)
            }
            Some(Ok(Err(err))) => {
                let _ = self.shutdown_gracefully(grace).await;
                Err(ProcessRunError::Io(err))
            }
            None => {
                self.shutdown_gracefully(grace).await;
                Err(ProcessRunError::Cancelled)
            }
            Some(Err(_)) => {
                let shutdown = self.shutdown_gracefully(grace).await;
                Err(ProcessRunError::TimedOut { shutdown })
            }
        }
    }

    /// Terminates the process group cleanly (`SIGTERM -> grace -> SIGKILL`) and
    /// reaps the direct child to prevent zombie or orphan processes.
    pub(crate) async fn shutdown_gracefully(&mut self, grace: Duration) -> ShutdownStage {
        if self.reaped {
            return ShutdownStage::ExitedCleanly;
        }
        if let Ok(Some(_)) = self.child.try_wait() {
            self.reaped = true;
            #[cfg(unix)]
            if let Some(pgid) = self.pgid {
                ensure_group_cleaned(pgid);
            }
            return ShutdownStage::ExitedCleanly;
        }

        #[cfg(unix)]
        if let Some(pgid) = self.pgid {
            signal_process_group(pgid, rustix::process::Signal::TERM);
        }

        #[cfg(not(unix))]
        {
            let _ = self.child.start_kill();
        }

        match tokio::time::timeout(grace, self.child.wait()).await {
            Ok(_) => {
                self.reaped = true;
                #[cfg(unix)]
                if let Some(pgid) = self.pgid {
                    ensure_group_cleaned(pgid);
                }
                ShutdownStage::TerminatedGracefully
            }
            Err(_) => {
                #[cfg(unix)]
                if let Some(pgid) = self.pgid {
                    signal_process_group(pgid, rustix::process::Signal::KILL);
                }
                let _ = self.child.start_kill();
                let _ = self.child.wait().await;
                self.reaped = true;
                ShutdownStage::ForceKilled
            }
        }
    }
}

impl Drop for ManagedProcess {
    fn drop(&mut self) {
        if !self.reaped {
            #[cfg(unix)]
            if let Some(pgid) = self.pgid {
                signal_process_group(pgid, rustix::process::Signal::KILL);
            }
            let _ = self.child.start_kill();
        }
    }
}

async fn read_bounded_streaming<R>(
    reader: Option<R>,
    max_bytes: usize,
    chunk_tx: Option<mpsc::Sender<String>>,
) -> Result<Vec<u8>, std::io::Error>
where
    R: AsyncRead + Unpin,
{
    let Some(mut reader) = reader else {
        return Ok(Vec::new());
    };
    let mut collected = Vec::new();
    let mut scratch = [0_u8; 4096];
    let mut total_seen = 0_usize;

    loop {
        let n = reader.read(&mut scratch).await?;
        if n == 0 {
            break;
        }
        let remaining = max_bytes.saturating_sub(total_seen);
        if remaining > 0 {
            let take = n.min(remaining);
            let slice = &scratch[..take];
            collected.extend_from_slice(slice);
            total_seen = total_seen.saturating_add(take);
            if let Some(tx) = &chunk_tx {
                let text = String::from_utf8_lossy(slice).into_owned();
                if !text.is_empty() {
                    let _ = tx.send(text).await;
                }
            }
        }
        // Keep draining pipe after cap so the child process does not block on
        // a full OS pipe buffer before exiting cleanly.
    }
    Ok(collected)
}

#[cfg(unix)]
fn valid_group_pid(raw_pid: u32) -> Option<rustix::process::Pid> {
    // Guard against signaling Pid 0 or Pid::INIT (1), which would target
    // unintended processes under POSIX kill(-pid, sig).
    if raw_pid <= 1 {
        return None;
    }
    let pid_i32 = i32::try_from(raw_pid).ok()?;
    rustix::process::Pid::from_raw(pid_i32)
}

#[cfg(unix)]
fn signal_process_group(raw_pid: u32, signal: rustix::process::Signal) {
    if let Some(pid) = valid_group_pid(raw_pid) {
        let _ = rustix::process::kill_process_group(pid, signal);
    }
}

#[cfg(unix)]
fn process_group_alive(raw_pid: u32) -> bool {
    let Some(pid) = valid_group_pid(raw_pid) else {
        return false;
    };
    match rustix::process::test_kill_process_group(pid) {
        Ok(()) => true,
        Err(err) => err != rustix::io::Errno::SRCH,
    }
}

#[cfg(unix)]
fn ensure_group_cleaned(raw_pid: u32) {
    if process_group_alive(raw_pid) {
        signal_process_group(raw_pid, rustix::process::Signal::KILL);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn graceful_shutdown_terminates_process_on_sigterm()
    -> Result<(), Box<dyn std::error::Error>> {
        // Use a single process: a shell can leave a descendant awaiting reaping.
        let args = vec!["30".to_owned()];
        let mut proc_handle =
            ManagedProcess::spawn("sleep", &args, Stdio::null(), Stdio::null(), Stdio::null())
                .await?;
        let pgid = proc_handle.pgid().ok_or("expected child pgid")?;

        let stage = proc_handle
            .shutdown_gracefully(Duration::from_secs(2))
            .await;
        assert_eq!(stage, ShutdownStage::TerminatedGracefully);
        assert!(!process_group_alive(pgid));
        Ok(())
    }

    #[tokio::test]
    async fn graceful_shutdown_escalates_to_sigkill_and_leaves_no_orphans()
    -> Result<(), Box<dyn std::error::Error>> {
        let args = vec![
            "-c".to_owned(),
            "trap '' TERM; sleep 30 & echo ready; wait".to_owned(),
        ];
        let mut proc_handle =
            ManagedProcess::spawn("sh", &args, Stdio::null(), Stdio::piped(), Stdio::null())
                .await?;
        let mut stdout = proc_handle.take_stdout().ok_or("expected piped stdout")?;

        let mut ready_buf = [0_u8; 6];
        stdout.read_exact(&mut ready_buf).await?;
        assert_eq!(&ready_buf, b"ready\n");

        let stage = proc_handle
            .shutdown_gracefully(Duration::from_millis(120))
            .await;
        assert_eq!(stage, ShutdownStage::ForceKilled);

        let mut tail = Vec::new();
        let eof_read =
            tokio::time::timeout(Duration::from_secs(1), stdout.read_to_end(&mut tail)).await?;
        assert_eq!(eof_read?, 0);
        Ok(())
    }

    #[tokio::test]
    async fn timed_out_managed_process_terminates_cleanly() -> Result<(), Box<dyn std::error::Error>>
    {
        let args = vec!["10".to_owned()];
        let handle = ManagedProcess::spawn(
            "sleep",
            &args,
            Stdio::null(),
            Stdio::piped(),
            Stdio::piped(),
        )
        .await?;
        let res = handle
            .wait_with_output_timeout(
                Duration::from_millis(60),
                Duration::from_millis(200),
                16_384,
            )
            .await;
        assert!(matches!(res, Err(ProcessRunError::TimedOut { .. })));
        Ok(())
    }
}
