// SPDX-License-Identifier: AGPL-3.0-only

//! Supervised Claude launch with fixed arguments and isolated MCP configuration.

use std::io::ErrorKind;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Stdio;

use kat0_nexus_core::{error::CoreError, permissions::NativeSandboxPolicy};
use serde_json::Value;
use tokio::process::ChildStdin;
use tokio::time::{Instant, timeout_at};

use super::{ClaudeCodeAdapter, tools, wire};
use crate::jsonrpc::{ChildReader, write_bounded_frame};
use crate::supervisor::{ChildEnvPolicy, DEFAULT_SHUTDOWN_GRACE, ManagedProcess, ProcessSpawnSpec};

pub(super) const CHANNEL: &str = "claude";
const EMPTY_MCP: &str = r#"{"mcpServers":{}}"#;

pub(super) struct Selection<'a> {
    pub(super) model: &'a str,
    pub(super) effort: Option<&'a str>,
    pub(super) native_id: &'a str,
    pub(super) resume: bool,
    pub(super) sandbox: &'a NativeSandboxPolicy,
}

pub(super) fn effort_supported(value: &str) -> bool {
    matches!(value, "low" | "medium" | "high" | "xhigh" | "max")
}

pub(super) fn validate_model_id(model: &str) -> Result<(), CoreError> {
    if !model.is_empty() && (model.starts_with('-') || model.len() > 256) {
        return Err(CoreError::InvalidConfig(
            "invalid Claude model identifier".to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn validate_effort(effort: Option<&str>) -> Result<(), CoreError> {
    if effort.is_some_and(|value| !effort_supported(value)) {
        return Err(CoreError::InvalidConfig(
            "unsupported Claude effort".to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn args(
    selection: Option<Selection<'_>>,
    mcp_path: &str,
) -> Result<Vec<String>, CoreError> {
    let read_only = selection
        .as_ref()
        .is_none_or(|s| !s.sandbox.workspace_trusted || s.sandbox.profile != "workspace-write");
    let mut args = [
        "-p",
        "--input-format",
        "stream-json",
        "--output-format",
        "stream-json",
        "--verbose",
        "--include-partial-messages",
        "--no-chrome",
        "--permission-prompts",
        "host",
        "--permission-mode",
        "manual",
        "--setting-sources",
        "",
        "--disable-slash-commands",
        "--settings",
        r#"{"disableAllHooks":true,"autoMemoryEnabled":false}"#,
        "--disallowed-tools",
        "*",
        "--tools",
    ]
    .map(str::to_owned)
    .to_vec();
    args.push(tools::cli_list(read_only));
    args.extend([
        "--strict-mcp-config".to_owned(),
        "--mcp-config".to_owned(),
        mcp_path.to_owned(),
    ]);
    if let Some(selection) = selection {
        validate_model_id(selection.model)?;
        if !selection.model.is_empty() {
            args.extend(["--model".to_owned(), selection.model.to_owned()]);
        }
        validate_effort(selection.effort)?;
        if let Some(effort) = selection.effort {
            args.extend(["--effort".to_owned(), effort.to_owned()]);
        }
        let option = if selection.resume {
            "--resume"
        } else {
            "--session-id"
        };
        args.extend([option.to_owned(), selection.native_id.to_owned()]);
    }
    Ok(args)
}

pub(super) struct Child<'a> {
    adapter: &'a ClaudeCodeAdapter,
    process: ManagedProcess,
    input: ChildStdin,
    output: ChildReader,
    _launch_dir: tempfile::TempDir,
}

impl<'a> Child<'a> {
    pub(super) async fn spawn(
        adapter: &'a ClaudeCodeAdapter,
        cwd: Option<&Path>,
        selection: Option<Selection<'_>>,
    ) -> Result<Self, CoreError> {
        // Separate launch metadata from the workspace, with no broker credentials in 7A.
        let launch_dir = tokio::task::spawn_blocking(|| {
            let dir = tempfile::Builder::new()
                .prefix("kat0-nexus-claude-")
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()?;
            let path = dir.path().join("mcp.json");
            use std::io::Write;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?
                .write_all(EMPTY_MCP.as_bytes())?;
            Ok::<_, std::io::Error>(dir)
        })
        .await
        .map_err(|_| CoreError::Runtime("Claude launch setup task failed".to_owned()))?
        .map_err(|e| CoreError::Runtime(format!("Claude launch setup failed: {e}")))?;
        let mcp_path = launch_dir.path().join("mcp.json");
        let mcp_path = mcp_path
            .to_str()
            .ok_or_else(|| CoreError::InvalidPath("Claude MCP path is not UTF-8".to_owned()))?;
        let args = args(selection, mcp_path)?;
        let mut process = ManagedProcess::spawn_with_policy(ProcessSpawnSpec {
            program: &adapter.config.command,
            args: &args,
            current_dir: Some(cwd.unwrap_or_else(|| launch_dir.path())),
            env_policy: ChildEnvPolicy::InheritExcluding(&adapter.blocked_env_vars),
            extra_env: &[],
            stdin: Stdio::piped(),
            stdout: Stdio::piped(),
            stderr: Stdio::piped(),
        })
        .await
        .map_err(|e| {
            if e.kind() == ErrorKind::NotFound {
                CoreError::RuntimeNotInstalled("Claude executable not found".to_owned())
            } else {
                CoreError::Runtime(format!("Claude spawn failed: {e}"))
            }
        })?;
        let missing_pipe = || CoreError::Runtime("Claude process pipe missing".to_owned());
        let input = process.take_stdin().ok_or_else(missing_pipe)?;
        let output = ChildReader::new(
            process.take_stdout().ok_or_else(missing_pipe)?,
            process.take_stderr(),
            CHANNEL,
            adapter.limits,
            adapter.tracer.clone(),
        );
        Ok(Self {
            adapter,
            process,
            input,
            output,
            _launch_dir: launch_dir,
        })
    }

    pub(super) async fn send(
        &mut self,
        payload: &Value,
        deadline: Instant,
    ) -> Result<(), CoreError> {
        timeout_at(
            deadline,
            write_bounded_frame(
                &mut self.input,
                payload,
                CHANNEL,
                self.adapter.limits,
                &self.adapter.tracer,
            ),
        )
        .await
        .map_err(|_| Self::timed_out())?
    }

    pub(super) async fn receive(&mut self, deadline: Instant) -> Result<wire::Frame, CoreError> {
        let line = timeout_at(deadline, self.output.read_line())
            .await
            .map_err(|_| Self::timed_out())??;
        let Some(line) = line else {
            return Err(CoreError::Runtime(
                self.output.redacted_stderr_summary().await.map_or_else(
                    || "Claude closed stdout".to_owned(),
                    |s| format!("Claude closed stdout: {s}"),
                ),
            ));
        };
        self.output.trace_frame(CHANNEL, &line);
        let frame = serde_json::from_str(&line).map_err(|e| {
            CoreError::Runtime(format!(
                "invalid Claude stream frame at column {}",
                e.column()
            ))
        })?;
        Ok(frame)
    }

    pub(super) async fn control(
        &mut self,
        id: &str,
        request: wire::Request<'_>,
        deadline: Instant,
    ) -> Result<Option<Value>, CoreError> {
        self.send(&wire::request(id, request), deadline).await?;
        loop {
            match self.receive(deadline).await? {
                wire::Frame::ControlResponse { response } if response.request_id == id => {
                    return if response.subtype == "success" {
                        Ok(response.response)
                    } else {
                        Err(CoreError::Runtime(
                            self.adapter.tracer.redact(
                                response
                                    .error
                                    .as_deref()
                                    .unwrap_or("Claude rejected control request"),
                            ),
                        ))
                    };
                }
                wire::Frame::ControlRequest {
                    request_id,
                    request,
                } => {
                    self.send(&wire::deny(&request_id, &request), deadline)
                        .await?;
                }
                wire::Frame::Result {
                    is_error: true,
                    subtype,
                    errors,
                    result,
                    ..
                } => {
                    return Err(super::events::classify_error(
                        self.adapter,
                        &subtype,
                        errors,
                        result,
                    ));
                }
                _ => {}
            }
        }
    }

    pub(super) async fn finish(self) {
        // Closing stdin lets Claude flush its native session before process-group cleanup.
        drop(self.input);
        let _ = self
            .process
            .wait_with_output_timeout(DEFAULT_SHUTDOWN_GRACE, DEFAULT_SHUTDOWN_GRACE, 0)
            .await;
    }

    pub(super) async fn shutdown(&mut self) {
        self.process
            .shutdown_gracefully(DEFAULT_SHUTDOWN_GRACE)
            .await;
    }

    fn timed_out() -> CoreError {
        CoreError::RuntimeTimedOut("Claude stream timed out".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kat0_nexus_core::config::PermissionsConfig;

    #[test]
    fn argument_shape_keeps_lists_separated_and_disables_tools() -> Result<(), CoreError> {
        let rw_policy = NativeSandboxPolicy::from_config(&PermissionsConfig::default(), true);
        let ro_policy = NativeSandboxPolicy::from_config(&PermissionsConfig::default(), false);
        let cases = [
            (None, "Bash,Read,Glob,Grep", false, false, false),
            (
                Some(Selection {
                    model: "sonnet",
                    effort: None,
                    native_id: "session-new",
                    resume: false,
                    sandbox: &ro_policy,
                }),
                "Bash,Read,Glob,Grep",
                true,
                false,
                false,
            ),
            (
                Some(Selection {
                    model: "sonnet",
                    effort: Some("xhigh"),
                    native_id: "test-id",
                    resume: true,
                    sandbox: &rw_policy,
                }),
                "Bash,Read,Glob,Grep,Edit,Write,NotebookEdit,WebFetch,WebSearch",
                true,
                true,
                true,
            ),
        ];
        for (selection, expected_tools, has_selection, has_effort, is_resume) in cases {
            let is_read_only = expected_tools == "Bash,Read,Glob,Grep";
            let args = args(selection, "/tmp/mcp with spaces.json")?;
            let mut remaining = args.iter().map(String::as_str);
            while let Some(flag) = remaining.next() {
                match flag {
                    "-p"
                    | "--verbose"
                    | "--include-partial-messages"
                    | "--no-chrome"
                    | "--strict-mcp-config"
                    | "--disable-slash-commands" => {}
                    "--input-format" | "--output-format" => {
                        assert_eq!(remaining.next(), Some("stream-json"))
                    }
                    "--permission-prompts" => assert_eq!(remaining.next(), Some("host")),
                    "--permission-mode" => assert_eq!(remaining.next(), Some("manual")),
                    "--setting-sources" => {
                        let sources = remaining.next();
                        assert_eq!(sources, Some(""));
                        assert!(
                            sources.is_some_and(|s| !s.contains("project") && !s.contains("local"))
                        );
                    }
                    "--settings" => assert!(
                        remaining
                            .next()
                            .is_some_and(|settings| settings.contains("disableAllHooks"))
                    ),
                    "--disallowed-tools" => assert_eq!(remaining.next(), Some("*")),
                    "--tools" => {
                        let tools_arg = remaining.next();
                        assert_eq!(tools_arg, Some(expected_tools));
                        if is_read_only {
                            for forbidden in
                                ["Edit", "Write", "NotebookEdit", "WebFetch", "WebSearch"]
                            {
                                assert!(
                                    tools_arg.is_some_and(|list| !list.contains(forbidden)),
                                    "read-only --tools must omit {forbidden}"
                                );
                            }
                        }
                    }
                    "--mcp-config" => {
                        assert_eq!(remaining.next(), Some("/tmp/mcp with spaces.json"))
                    }
                    "--model" if has_selection => assert_eq!(remaining.next(), Some("sonnet")),
                    "--effort" if has_effort => assert_eq!(remaining.next(), Some("xhigh")),
                    "--resume" if is_resume => assert_eq!(remaining.next(), Some("test-id")),
                    "--session-id" if has_selection && !is_resume => {
                        assert_eq!(remaining.next(), Some("session-new"))
                    }
                    _ => {
                        return Err(CoreError::InvalidConfig(format!(
                            "unexpected argument {flag}"
                        )));
                    }
                }
            }
            for required in [
                "--no-chrome",
                "--tools",
                "--mcp-config",
                "--strict-mcp-config",
                "--setting-sources",
                "--disallowed-tools",
            ] {
                assert!(args.iter().any(|arg| arg == required));
            }
            for forbidden in [
                "default",
                "bypassPermissions",
                "dontAsk",
                "auto",
                "acceptEdits",
                "--dangerously-skip-permissions",
                "--allow-dangerously-skip-permissions",
                "--bare",
            ] {
                assert!(
                    !args.iter().any(|arg| arg == forbidden),
                    "forbidden argument/value '{forbidden}' appeared in {args:?}"
                );
            }
            // Variadic flags must take a single value followed only by another `--flag` or end of argv.
            for variadic in ["--tools", "--disallowed-tools", "--mcp-config"] {
                let idx = args
                    .iter()
                    .position(|arg| arg == variadic)
                    .ok_or_else(|| CoreError::InvalidConfig(format!("missing {variadic}")))?;
                assert!(args.get(idx + 1).is_some());
                if let Some(after) = args.get(idx + 2) {
                    assert!(
                        after.starts_with("--"),
                        "variadic {variadic} value followed by non-flag '{after}'"
                    );
                }
            }
            if !has_selection {
                assert_eq!(
                    args.last().map(String::as_str),
                    Some("/tmp/mcp with spaces.json")
                );
            }
            if !has_effort {
                assert!(!args.iter().any(|arg| arg == "--effort"));
            }
        }
        Ok(())
    }
}
