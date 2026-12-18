// SPDX-License-Identifier: AGPL-3.0-only

//! Optional local auxiliary-process LLMLingua-2 reference backend
//! (`feature = "llmlingua-reference"`).
//!
//! Security & architectural invariants:
//! 1. **Strictly local:** executes a configured local helper binary via
//!    `std::process::Command` with separated arguments (zero shell
//!    interpolation, zero remote generative APIs).
//! 2. **Never receives critical blocks or secrets:** `HandoffBuilder` passes
//!    only non-critical narrative, [`VerbatimShield`] shields embedded code,
//!    diffs, errors, and commands before IPC, and [`SecretRedactor`] scrubs any
//!    registered secrets prior to transmission.
//! 3. **Bounded 512-token windows & timeout:** splits input via [`Chunker512`]
//!    and kills the child process if `timeout` elapses, returning
//!    [`CoreError::Compression`] so `HandoffBuilder` falls back automatically
//!    to uncompressed context.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::filter_allowlisted_env;
use kat0_nexus_core::redaction::SecretRedactor;
use kat0_nexus_core::session::TokenBudget;
use kat0_nexus_core::traits::PromptCompressor;
use serde::{Deserialize, Serialize};

use crate::chunker::{Chunker512, VerbatimShield};

const MAX_REF_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_REF_STDERR_BYTES: usize = 16 * 1024;

/// Configuration for the local auxiliary LLMLingua-2 reference process.
#[derive(Debug, Clone)]
pub struct ReferenceProcessConfig {
    /// Absolute or PATH-resolved executable (invoked directly, never via shell).
    pub executable: PathBuf,
    /// Separated CLI arguments passed directly to `executable`.
    pub args: Vec<String>,
    /// Hard wall-clock timeout before terminating the helper and falling back.
    pub timeout: Duration,
    /// Desired retention ratio (`0.25..=0.95`) forwarded to the local helper.
    pub target_ratio: f32,
}

#[derive(Debug, Serialize)]
struct ReferenceRequest<'a> {
    chunks: &'a [String],
    target_ratio: f32,
    max_tokens: usize,
}

#[derive(Debug, Deserialize)]
struct ReferenceResponse {
    compressed_chunks: Vec<String>,
}

/// Local auxiliary-process [`PromptCompressor`] for evaluating the reference
/// `microsoft/llmlingua-2-bert-base-multilingual-cased-meetingbank` model
/// during PoC without coupling Python into the core Rust binary.
#[derive(Debug)]
pub struct ReferenceProcessCompressor {
    config: ReferenceProcessConfig,
    chunker: Chunker512,
    redactor: SecretRedactor,
}

impl ReferenceProcessCompressor {
    /// Creates a new reference-process compressor with an optional secret redactor.
    #[must_use]
    pub fn new(config: ReferenceProcessConfig, redactor: SecretRedactor) -> Self {
        Self {
            config,
            chunker: Chunker512::default(),
            redactor,
        }
    }

    /// Returns the telemetry backend identifier for `token_metrics`.
    #[must_use]
    pub const fn backend_name(&self) -> &'static str {
        "llmlingua-reference"
    }
}

impl PromptCompressor for ReferenceProcessCompressor {
    fn compress(&self, text: &str, budget: TokenBudget) -> Result<String, CoreError> {
        if text.trim().is_empty() {
            return Ok(String::new());
        }

        // Scrub any registered secrets before sending text to an auxiliary process.
        let redacted = self.redactor.redact(text);
        let shield = VerbatimShield::shield(&redacted);
        let chunks = self.chunker.chunk(shield.shielded_text());

        let payload = serde_json::to_vec(&ReferenceRequest {
            chunks: &chunks,
            target_ratio: self.config.target_ratio.clamp(0.25, 0.95),
            max_tokens: budget.max_tokens(),
        })
        .map_err(|err| {
            CoreError::Compression(format!("failed to serialize reference request: {err}"))
        })?;

        let mut cmd = Command::new(&self.config.executable);
        cmd.args(&self.config.args)
            .env_clear()
            .envs(filter_allowlisted_env(std::env::vars(), &[]))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = cmd.spawn().map_err(|err| {
            CoreError::Compression(format!(
                "failed to spawn local llmlingua-reference helper '{}': {err}",
                self.config.executable.display()
            ))
        })?;

        // Spawn concurrent bounded stdout/stderr drain threads and stdin writer
        // so payloads exceeding the OS pipe buffer (~64 KiB on Linux) never deadlock
        // and runaway helpers cannot exhaust memory.
        let stdout_pipe = child.stdout.take().ok_or_else(|| {
            terminate_reference_process(&mut child);
            CoreError::Compression("llmlingua-reference helper missing stdout pipe".to_owned())
        })?;
        let stderr_pipe = child.stderr.take().ok_or_else(|| {
            terminate_reference_process(&mut child);
            CoreError::Compression("llmlingua-reference helper missing stderr pipe".to_owned())
        })?;
        let stdin_pipe = child.stdin.take();

        let stdout_handle = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
            let mut buf = Vec::new();
            stdout_pipe
                .take((MAX_REF_OUTPUT_BYTES + 1) as u64)
                .read_to_end(&mut buf)?;
            Ok(buf)
        });
        let stderr_handle = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
            let mut buf = Vec::new();
            stderr_pipe
                .take((MAX_REF_STDERR_BYTES + 1) as u64)
                .read_to_end(&mut buf)?;
            Ok(buf)
        });
        let stdin_handle = stdin_pipe.map(|mut stdin| {
            std::thread::spawn(move || -> std::io::Result<()> {
                stdin.write_all(&payload)?;
                stdin.flush()?;
                Ok(())
            })
        });

        let deadline = Instant::now() + self.config.timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        terminate_reference_process(&mut child);
                        let _ = stdout_handle.join();
                        let _ = stderr_handle.join();
                        if let Some(h) = stdin_handle {
                            let _ = h.join();
                        }
                        return Err(CoreError::Compression(format!(
                            "llmlingua-reference helper timed out after {}ms",
                            self.config.timeout.as_millis()
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(err) => {
                    terminate_reference_process(&mut child);
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    if let Some(h) = stdin_handle {
                        let _ = h.join();
                    }
                    return Err(CoreError::Compression(format!(
                        "failed polling llmlingua-reference helper: {err}"
                    )));
                }
            }
        };

        if let Some(h) = stdin_handle
            && let Ok(Err(err)) = h.join()
        {
            let _ = stdout_handle.join();
            let _ = stderr_handle.join();
            return Err(CoreError::Compression(format!(
                "failed to write to llmlingua-reference stdin: {err}"
            )));
        }

        let stdout_bytes = stdout_handle
            .join()
            .map_err(|_| CoreError::Compression("stdout reader thread panicked".to_owned()))?
            .map_err(|err| {
                CoreError::Compression(format!("failed reading llmlingua-reference stdout: {err}"))
            })?;
        let _stderr_bytes = stderr_handle.join();

        if stdout_bytes.len() > MAX_REF_OUTPUT_BYTES {
            return Err(CoreError::Compression(format!(
                "llmlingua-reference output exceeds maximum limit ({MAX_REF_OUTPUT_BYTES} bytes)"
            )));
        }

        if !status.success() {
            return Err(CoreError::Compression(format!(
                "llmlingua-reference helper exited with status {status}"
            )));
        }

        let parsed: ReferenceResponse = serde_json::from_slice(&stdout_bytes).map_err(|err| {
            CoreError::Compression(format!(
                "invalid JSON from llmlingua-reference helper: {err}"
            ))
        })?;

        if parsed.compressed_chunks.len() != chunks.len() {
            return Err(CoreError::Compression(format!(
                "llmlingua-reference returned {} chunks for {} inputs",
                parsed.compressed_chunks.len(),
                chunks.len()
            )));
        }

        let joined = parsed.compressed_chunks.join("\n");
        shield.restore(&joined)
    }
}

fn terminate_reference_process(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        if let Ok(raw_pid) = i32::try_from(child.id())
            && let Some(pid) = rustix::process::Pid::from_raw(raw_pid)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_executable_triggers_error_for_safe_fallback()
    -> Result<(), Box<dyn std::error::Error>> {
        let compressor = ReferenceProcessCompressor::new(
            ReferenceProcessConfig {
                executable: PathBuf::from("/nonexistent/kat0-nexus-llmlingua2-helper"),
                args: Vec::new(),
                timeout: Duration::from_millis(500),
                target_ratio: 0.5,
            },
            SecretRedactor::new(),
        );
        assert_eq!(compressor.backend_name(), "llmlingua-reference");
        assert!(
            compressor
                .compress("Some narrative text.", TokenBudget::new(100)?)
                .is_err()
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn local_helper_redacts_secrets_preserves_code_and_enforces_timeout()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::TempDir::new()?;
        let script = dir.path().join("mock-llmlingua.sh");
        // Echoes input chunks back as compressed_chunks while verifying stdin has no secret
        // and non-allowlisted parent env vars (like CARGO_PKG_NAME) are stripped (S-H1).
        std::fs::write(
            &script,
            "#!/bin/sh\nif [ -n \"${CARGO_PKG_NAME:-}\" ]; then exit 43; fi\nINPUT=$(cat)\nif echo \"$INPUT\" | grep -q \"SUPER_SECRET_TOKEN\"; then exit 42; fi\nprintf '{\"compressed_chunks\":[\"%s\"]}\n' \"__NEXUS_VERBATIM_0__ ok\"\n",
        )?;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))?;

        let mut redactor = SecretRedactor::new();
        redactor.register("SUPER_SECRET_TOKEN".into());
        let compressor = ReferenceProcessCompressor::new(
            ReferenceProcessConfig {
                executable: script,
                args: Vec::new(),
                timeout: Duration::from_secs(2),
                target_ratio: 0.5,
            },
            redactor,
        );

        let out = compressor.compress(
            "Leaked SUPER_SECRET_TOKEN with `cargo test --offline`.",
            TokenBudget::new(200)?,
        )?;
        assert!(out.contains("`cargo test --offline`"));
        assert!(!out.contains("SUPER_SECRET_TOKEN"));

        // Timeout script must be terminated cleanly and return Err.
        let slow_script = dir.path().join("slow-llmlingua.sh");
        std::fs::write(&slow_script, "#!/bin/sh\nsleep 5\n")?;
        std::fs::set_permissions(&slow_script, std::fs::Permissions::from_mode(0o700))?;
        let slow = ReferenceProcessCompressor::new(
            ReferenceProcessConfig {
                executable: slow_script,
                args: Vec::new(),
                timeout: Duration::from_millis(80),
                target_ratio: 0.5,
            },
            SecretRedactor::new(),
        );
        assert!(
            slow.compress("Narrative needing compression.", TokenBudget::new(100)?)
                .is_err()
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn local_helper_streams_large_output_without_pipe_deadlock_and_rejects_oversize()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::TempDir::new()?;

        // 1. Emit > 128 KiB JSON (> Linux 64 KiB pipe buffer) to verify concurrent stdout draining
        // never deadlocks while stdin/child exit is awaited.
        let large_script = dir.path().join("large-llmlingua.sh");
        std::fs::write(
            &large_script,
            "#!/bin/sh\ncat >/dev/null\nprintf '{\"compressed_chunks\":[\"__NEXUS_VERBATIM_0__ '\nawk 'BEGIN { for (i = 0; i < 4096; i++) printf \"abcdefghijklmnopqrstuvwxyz0123456789 \" }'\nprintf '\"]}\\n'\n",
        )?;
        std::fs::set_permissions(&large_script, std::fs::Permissions::from_mode(0o700))?;

        let large = ReferenceProcessCompressor::new(
            ReferenceProcessConfig {
                executable: large_script,
                args: Vec::new(),
                timeout: Duration::from_secs(5),
                target_ratio: 0.5,
            },
            SecretRedactor::new(),
        );
        let out = large.compress(
            "Narrative context with `cargo check --locked` inside.",
            TokenBudget::new(50_000)?,
        )?;
        assert!(out.len() > 128 * 1024);
        assert!(out.contains("`cargo check --locked`"));

        // 2. Emit > MAX_REF_OUTPUT_BYTES (> 2 MiB) to verify bounded memory enforcement.
        let oversize_script = dir.path().join("oversize-llmlingua.sh");
        std::fs::write(
            &oversize_script,
            "#!/bin/sh\ncat >/dev/null\nhead -c 2200000 /dev/zero | tr '\\0' 'a'\n",
        )?;
        std::fs::set_permissions(&oversize_script, std::fs::Permissions::from_mode(0o700))?;

        let oversize = ReferenceProcessCompressor::new(
            ReferenceProcessConfig {
                executable: oversize_script,
                args: Vec::new(),
                timeout: Duration::from_secs(5),
                target_ratio: 0.5,
            },
            SecretRedactor::new(),
        );
        let err = oversize.compress("Narrative needing compression.", TokenBudget::new(100)?);
        assert!(err.is_err());
        Ok(())
    }
}
