// SPDX-License-Identifier: AGPL-3.0-only

//! Supervised Claude launch with fixed arguments and isolated MCP configuration.

use std::io::ErrorKind;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Stdio;

use kat0_nexus_core::{error::CoreError, permissions::NativeSandboxPolicy};
use serde_json::{Value, json};
use tokio::process::ChildStdin;
use tokio::time::{Instant, timeout_at};

use super::{ClaudeCodeAdapter, mcp::SessionMcp, tools, wire};
use crate::jsonrpc::{ChildReader, write_bounded_frame};
use crate::supervisor::{ChildEnvPolicy, DEFAULT_SHUTDOWN_GRACE, ManagedProcess, ProcessSpawnSpec};

pub(super) const CHANNEL: &str = "claude";

pub(super) struct Selection<'a> {
    pub(super) model: &'a str,
    pub(super) fast_mode: bool,
    pub(super) context_window: Option<&'a str>,
    pub(super) effort: Option<&'a str>,
    pub(super) native_id: &'a str,
    pub(super) resume: bool,
    pub(super) host_mediation: bool,
    pub(super) sandbox: &'a NativeSandboxPolicy,
}

pub(super) fn effort_supported(value: &str) -> bool {
    matches!(value, "low" | "medium" | "high" | "xhigh" | "max")
}

pub(super) fn validate_model_id(model: &str) -> Result<(), CoreError> {
    let base = model.strip_suffix("[1m]").unwrap_or(model);
    if !model.is_empty()
        && (base.is_empty()
            || base.starts_with('-')
            || model.len() > 256
            || base.chars().any(|c| c == '[' || c == ']' || c.is_control()))
    {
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

pub(super) fn fast_mode_disabled_in_env(value: Option<&std::ffi::OsStr>) -> bool {
    let Some(raw) = value.and_then(|v| v.to_str()) else {
        return false;
    };
    let trimmed = raw.trim();
    !trimmed.is_empty() && !matches!(trimmed.to_ascii_lowercase().as_str(), "0" | "false" | "off")
}

fn build_child_env(
    blocked_env_vars: &[String],
    config_override: Option<&str>,
    narrow_context: bool,
    extra_env: &mut Vec<(String, String)>,
) -> Vec<String> {
    let mut blocked_env = blocked_env_vars.to_vec();
    blocked_env.push("CLAUDE_CODE_DISABLE_1M_CONTEXT".to_owned());
    if narrow_context {
        extra_env.push(("CLAUDE_CODE_DISABLE_1M_CONTEXT".to_owned(), "1".to_owned()));
    }
    if let Some(path) = config_override {
        extra_env.push(("CLAUDE_CONFIG_DIR".to_owned(), path.to_owned()));
    }
    blocked_env
}

pub(super) fn args(
    selection: Option<Selection<'_>>,
    mcp_path: &str,
    mcp: &SessionMcp,
) -> Result<Vec<String>, CoreError> {
    let read_only = selection
        .as_ref()
        .is_none_or(|s| !s.sandbox.workspace_trusted || s.sandbox.profile != "workspace-write");
    let tools = tools::names(read_only);
    let mediated = selection
        .as_ref()
        .is_some_and(|selection| selection.host_mediation);
    let mut settings = json!({
        "disableAllHooks": true,
        "autoMemoryEnabled": false,
        "permissions": {"ask": tools.iter().map(|name| (*name).to_owned())
            .chain(mcp.ask_rules()).collect::<Vec<_>>()},
        "sandbox": {"enabled": mediated && !mcp.has_token(),
            "autoAllowBashIfSandboxed": false, "allowUnsandboxedCommands": false}
    });
    if selection
        .as_ref()
        .is_some_and(|selection| selection.fast_mode)
    {
        settings["fastMode"] = json!(true);
    }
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
        "--permission-prompt-tool",
        "stdio",
        "--permission-mode",
        "manual",
        "--setting-sources",
        "",
        "--disable-slash-commands",
        "--settings",
    ]
    .map(str::to_owned)
    .to_vec();
    args.push(settings.to_string());
    if !mediated || mcp.has_token() {
        args.extend([
            "--disallowed-tools".to_owned(),
            if mediated { "Bash" } else { "*" }.to_owned(),
        ]);
    }
    args.extend(["--tools".to_owned(), tools.join(",")]);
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
    redactions: Vec<kat0_nexus_core::redaction::EphemeralRedaction>,
}

impl<'a> Child<'a> {
    pub(super) async fn spawn(
        adapter: &'a ClaudeCodeAdapter,
        cwd: Option<&Path>,
        selection: Option<Selection<'_>>,
        mcp: &SessionMcp,
    ) -> Result<Self, CoreError> {
        let config = mcp.config().to_string();
        let launch_dir = tokio::task::spawn_blocking(move || {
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
                .write_all(config.as_bytes())?;
            Ok::<_, std::io::Error>(dir)
        })
        .await
        .map_err(|_| CoreError::Runtime("Claude launch setup task failed".to_owned()))?
        .map_err(|e| CoreError::Runtime(format!("Claude launch setup failed: {e}")))?;
        let mcp_path = launch_dir.path().join("mcp.json");
        let mcp_path = mcp_path
            .to_str()
            .ok_or_else(|| CoreError::InvalidPath("Claude MCP path is not UTF-8".to_owned()))?;
        let narrow_context = selection
            .as_ref()
            .is_some_and(|selection| selection.context_window == Some("200k"));
        let fast_mode_disabled =
            fast_mode_disabled_in_env(std::env::var_os("CLAUDE_CODE_DISABLE_FAST_MODE").as_deref());
        let selection = selection.map(|mut s| {
            if fast_mode_disabled {
                s.fast_mode = false;
            }
            s
        });
        let args = args(selection, mcp_path, mcp)?;
        let (mut extra_env, redactions) = mcp.credentials(&adapter.tracer.shared_redactor())?;
        let blocked_env = build_child_env(
            &adapter.launch.blocked_env_vars,
            adapter.launch.config_override.as_deref(),
            narrow_context,
            &mut extra_env,
        );
        let mut process = ManagedProcess::spawn_with_policy(ProcessSpawnSpec {
            program: &adapter.config.command,
            args: &args,
            current_dir: Some(cwd.unwrap_or_else(|| launch_dir.path())),
            env_policy: ChildEnvPolicy::InheritExcluding(&blocked_env),
            extra_env: &extra_env,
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
        // Never log raw stderr from a process carrying a broker bearer.
        let diagnostics = if mcp.has_token() {
            kat0_nexus_core::redaction::WireTracer::new(
                false,
                adapter.limits.max_trace_line_bytes,
                adapter.tracer.shared_redactor().snapshot().as_ref().clone(),
            )?
        } else {
            adapter.tracer.clone()
        };
        let output = ChildReader::new(
            process.take_stdout().ok_or_else(missing_pipe)?,
            process.take_stderr(),
            CHANNEL,
            adapter.limits,
            diagnostics,
        );
        Ok(Self {
            adapter,
            process,
            input,
            output,
            _launch_dir: launch_dir,
            redactions,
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
        self.decode_line(line).await
    }

    pub(super) async fn receive_with_pause(
        &mut self,
        idle: std::time::Duration,
        max_budget: &crate::jsonrpc::PauseAwareBudget,
        pause_observer: Option<&std::sync::Arc<dyn kat0_nexus_core::runtime::HumanWaitObserver>>,
    ) -> Result<wire::Frame, CoreError> {
        if max_budget.is_expired() {
            return Err(Self::timed_out());
        }
        let idle_budget = crate::jsonrpc::PauseAwareBudget::new(idle, pause_observer.cloned());
        let line = tokio::select! {
            biased;
            result = self.output.read_line() => result?,
            () = max_budget.expired() => return Err(Self::timed_out()),
            () = idle_budget.expired() => return Err(Self::timed_out()),
        };
        self.decode_line(line).await
    }

    async fn decode_line(&mut self, line: Option<String>) -> Result<wire::Frame, CoreError> {
        let Some(line) = line else {
            if !self.redactions.is_empty() {
                return Err(CoreError::RuntimeExited("Claude closed stdout".into()));
            }
            return Err(CoreError::RuntimeExited(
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
        self.control_with_sdk(id, request, deadline, None).await
    }

    pub(super) async fn control_with_sdk(
        &mut self,
        id: &str,
        request: wire::Request<'_>,
        deadline: Instant,
        sdk: Option<(&SessionMcp, &kat0_nexus_core::runtime::PromptInput)>,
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
                    let response = if let Some((mcp, input)) = sdk {
                        self.host_callback(
                            deadline,
                            mcp.sdk_response(input, &request_id, &request, false),
                        )
                        .await?
                    } else {
                        wire::deny(&request_id, &request)
                    };
                    self.send(&response, deadline).await?;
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

    pub(super) async fn host_callback_with_pause<T>(
        &mut self,
        max_budget: &crate::jsonrpc::PauseAwareBudget,
        callback: impl Future<Output = T>,
    ) -> Result<T, CoreError> {
        if max_budget.is_expired() {
            return Err(Self::timed_out());
        }
        tokio::select! {
            biased;
            _ = self.process.wait_for_exit() => Err(CoreError::RuntimeExited(
                "Claude runtime exited during a host callback".to_owned(),
            )),
            result = callback => Ok(result),
            () = max_budget.expired() => Err(Self::timed_out()),
        }
    }

    pub(super) async fn host_callback<T>(
        &mut self,
        deadline: Instant,
        callback: impl Future<Output = T>,
    ) -> Result<T, CoreError> {
        tokio::select! {
            biased;
            _ = self.process.wait_for_exit() => Err(CoreError::RuntimeExited(
                "Claude runtime exited during a host callback".to_owned(),
            )),
            result = timeout_at(deadline, callback) => result.map_err(|_| Self::timed_out()),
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
                    fast_mode: false,
                    context_window: None,
                    model: "sonnet",
                    effort: None,
                    native_id: "session-new",
                    resume: false,
                    host_mediation: false,
                    sandbox: &ro_policy,
                }),
                "Bash,Read,Glob,Grep",
                true,
                false,
                false,
            ),
            (
                Some(Selection {
                    fast_mode: false,
                    context_window: None,
                    model: "sonnet",
                    effort: Some("xhigh"),
                    native_id: "test-id",
                    resume: true,
                    host_mediation: false,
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
            let args = args(
                selection,
                "/tmp/mcp with spaces.json",
                &SessionMcp::default(),
            )?;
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
                    "--permission-prompt-tool" => assert_eq!(remaining.next(), Some("stdio")),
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

    #[test]
    fn mediated_arguments_configure_sandbox_and_isolate_bash_when_mcp_has_token()
    -> Result<(), CoreError> {
        use kat0_nexus_core::config::McpAccessMode;
        use kat0_nexus_core::mcp::McpServerInjection;

        let rw_policy = NativeSandboxPolicy::from_config(&PermissionsConfig::default(), true);
        let empty_mcp = SessionMcp::default();
        let broker_mcp = SessionMcp::new(
            &[McpServerInjection::LoopbackHttp {
                name: "scoped".into(),
                url: "http://127.0.0.1:32101/mcp".into(),
                ephemeral_session_token: Some("synthetic-bearer".into()),
            }],
            McpAccessMode::LocalBroker,
            false,
        )?;

        for (mcp, expect_disallowed_bash, expect_sandbox) in
            [(&empty_mcp, false, true), (&broker_mcp, true, false)]
        {
            let selection = Selection {
                fast_mode: false,
                context_window: None,
                model: "sonnet",
                effort: Some("high"),
                native_id: "mediated-session",
                resume: false,
                host_mediation: true,
                sandbox: &rw_policy,
            };
            let args = args(Some(selection), "/tmp/mcp.json", mcp)?;
            let settings_idx = args
                .iter()
                .position(|arg| arg == "--settings")
                .ok_or_else(|| CoreError::InvalidConfig("missing --settings".into()))?;
            let settings: Value = serde_json::from_str(&args[settings_idx + 1])
                .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
            assert_eq!(settings["sandbox"]["enabled"], expect_sandbox);
            assert_eq!(settings["sandbox"]["autoAllowBashIfSandboxed"], false);
            assert_eq!(settings["sandbox"]["allowUnsandboxedCommands"], false);
            let ask = settings["permissions"]["ask"]
                .as_array()
                .ok_or_else(|| CoreError::InvalidConfig("missing permissions.ask".into()))?;
            assert!(ask.iter().any(|v| v == "Read"));
            if expect_disallowed_bash {
                assert!(ask.iter().any(|v| v == "mcp__scoped"));
                let idx = args
                    .iter()
                    .position(|arg| arg == "--disallowed-tools")
                    .ok_or_else(|| CoreError::InvalidConfig("missing --disallowed-tools".into()))?;
                assert_eq!(args.get(idx + 1).map(String::as_str), Some("Bash"));
                assert!(args.get(idx + 2).is_none_or(|next| next.starts_with("--")));
            } else {
                assert!(!args.iter().any(|arg| arg == "--disallowed-tools"));
            }
            for variadic in ["--tools", "--mcp-config"] {
                let idx = args
                    .iter()
                    .position(|arg| arg == variadic)
                    .ok_or_else(|| CoreError::InvalidConfig(format!("missing {variadic}")))?;
                assert!(args.get(idx + 1).is_some());
                assert!(args.get(idx + 2).is_none_or(|next| next.starts_with("--")));
            }
        }
        Ok(())
    }

    #[test]
    fn fast_mode_settings_env_isolation_and_1m_model_validation() -> Result<(), CoreError> {
        let rw_policy = NativeSandboxPolicy::from_config(&PermissionsConfig::default(), true);
        let empty_mcp = SessionMcp::default();

        let fast_args = args(
            Some(Selection {
                fast_mode: true,
                context_window: None,
                model: "claude-opus-4-6[1m]",
                effort: None,
                native_id: "fast-sess",
                resume: false,
                host_mediation: true,
                sandbox: &rw_policy,
            }),
            "/tmp/mcp.json",
            &empty_mcp,
        )?;
        let idx = fast_args
            .iter()
            .position(|a| a == "--settings")
            .ok_or_else(|| CoreError::InvalidConfig("missing --settings".into()))?;
        let settings: Value = serde_json::from_str(&fast_args[idx + 1])
            .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
        assert_eq!(settings["fastMode"], true);

        let std_args = args(
            Some(Selection {
                fast_mode: false,
                context_window: Some("200k"),
                model: "opus",
                effort: None,
                native_id: "std-sess",
                resume: false,
                host_mediation: true,
                sandbox: &rw_policy,
            }),
            "/tmp/mcp.json",
            &empty_mcp,
        )?;
        let std_idx = std_args
            .iter()
            .position(|a| a == "--settings")
            .ok_or_else(|| CoreError::InvalidConfig("missing --settings".into()))?;
        let std_settings: Value = serde_json::from_str(&std_args[std_idx + 1])
            .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
        assert!(std_settings.get("fastMode").is_none());

        assert!(fast_mode_disabled_in_env(Some(std::ffi::OsStr::new("1"))));
        assert!(fast_mode_disabled_in_env(Some(std::ffi::OsStr::new(
            "true"
        ))));
        assert!(!fast_mode_disabled_in_env(None));
        assert!(!fast_mode_disabled_in_env(Some(std::ffi::OsStr::new(""))));
        assert!(!fast_mode_disabled_in_env(Some(std::ffi::OsStr::new("0"))));
        assert!(!fast_mode_disabled_in_env(Some(std::ffi::OsStr::new(
            "false"
        ))));

        // Validate 1M suffix strictness.
        assert!(validate_model_id("claude-opus-4-6[1m]").is_ok());
        for bad in [
            "[1m]",
            "-opus[1m]",
            "claude-opus-4-6[2m]",
            "claude-opus-4-6[1m][1m]",
            "opus\n[1m]",
        ] {
            assert!(validate_model_id(bad).is_err(), "should reject '{bad}'");
        }

        // Launch env always blocks inherited CLAUDE_CODE_DISABLE_1M_CONTEXT without mutating
        // the caller's secret blocklist, and injects =1 only for 200k.
        let secrets = vec!["CUSTOM_SECRET".to_owned()];
        let mut extra_default = Vec::new();
        let blocked_default = build_child_env(&secrets, None, false, &mut extra_default);
        assert_eq!(secrets, vec!["CUSTOM_SECRET"]);
        assert!(blocked_default.contains(&"CLAUDE_CODE_DISABLE_1M_CONTEXT".to_owned()));
        assert!(extra_default.is_empty());

        let mut extra_200k = Vec::new();
        let blocked_200k = build_child_env(&secrets, None, true, &mut extra_200k);
        assert!(blocked_200k.contains(&"CLAUDE_CODE_DISABLE_1M_CONTEXT".to_owned()));
        assert_eq!(
            extra_200k,
            vec![("CLAUDE_CODE_DISABLE_1M_CONTEXT".to_owned(), "1".to_owned())]
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn host_callback_aborts_immediately_when_claude_child_exits() -> Result<(), CoreError> {
        use kat0_nexus_core::config::{AgentConfig, PayloadLimits, RuntimeType};
        use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
        use kat0_nexus_core::session::RuntimeId;
        use std::time::Duration;

        let dir = tempfile::tempdir().map_err(|e| CoreError::Runtime(e.to_string()))?;
        let script = dir.path().join("fake-claude.sh");
        std::fs::write(&script, "#!/bin/sh\nsleep 0.05\nexit 1\n")
            .map_err(|e| CoreError::Runtime(e.to_string()))?;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| CoreError::Runtime(e.to_string()))?;

        let adapter = ClaudeCodeAdapter::new(
            RuntimeId::new("claude")?,
            AgentConfig {
                enabled: true,
                runtime_type: RuntimeType::ClaudeCode,
                command: script.to_string_lossy().into_owned(),
                args: Vec::new(),
                discover_models: false,
            },
            PayloadLimits::default(),
            WireTracer::new(false, 512, SecretRedactor::default())?,
            crate::jsonrpc::TurnTimeouts::new(Duration::from_secs(5), Duration::from_secs(10)),
            super::super::ClaudeLaunchOptions {
                blocked_env_vars: Vec::new(),
                config_override: None,
                mcp_mode: kat0_nexus_core::config::McpAccessMode::LocalBroker,
                use_sdk_broker: false,
            },
        );
        let mut child = Child::spawn(
            &adapter,
            None,
            None,
            &super::super::mcp::SessionMcp::default(),
        )
        .await?;
        let outcome = child
            .host_callback(
                Instant::now() + Duration::from_secs(10),
                std::future::pending::<()>(),
            )
            .await;
        assert!(matches!(outcome, Err(CoreError::RuntimeExited(_))));
        child.shutdown().await;
        Ok(())
    }
}
