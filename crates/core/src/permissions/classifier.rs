// SPDX-License-Identifier: AGPL-3.0-only

//! Deterministic classification of filesystem and terminal operations.

use super::paths::looks_like_outside_path;
use super::{
    CanonicalWorkspaceRoot, OperationCategory, PermissionDecision, WorkspacePolicyEvaluator,
    targets_git_metadata, targets_personal_credentials,
};

/// Returns `true` when `command` and `args` attempt to open, bind, or connect
/// to an arbitrary Unix domain socket (`AF_UNIX`), such as `curl --unix-socket`,
/// `nc -U`, or `socat UNIX-CONNECT:...`.
#[must_use]
fn targets_arbitrary_unix_socket(base_cmd: &str, args: &[String]) -> bool {
    let cmd = base_cmd.to_ascii_lowercase();
    if matches!(cmd.as_str(), "curl") {
        return args.iter().any(|arg| {
            let lower = arg.to_ascii_lowercase();
            lower == "--unix-socket"
                || lower.starts_with("--unix-socket=")
                || lower == "--abstract-unix-socket"
                || lower.starts_with("--abstract-unix-socket=")
        });
    }
    if matches!(cmd.as_str(), "nc" | "ncat" | "netcat" | "openbsd-nc") {
        return args.iter().any(|arg| arg == "-U" || arg == "--unixsock");
    }
    if cmd == "socat" {
        return args.iter().any(|arg| {
            let upper = arg.to_ascii_uppercase();
            upper.contains("UNIX-CONNECT:")
                || upper.contains("UNIX-LISTEN:")
                || upper.contains("UNIX-CLIENT:")
                || upper.contains("UNIX-SENDTO:")
                || upper.contains("UNIX-RECV")
                || upper.contains("ABSTRACT-CONNECT:")
                || upper.contains("ABSTRACT-LISTEN:")
        });
    }
    false
}

impl WorkspacePolicyEvaluator {
    pub(super) fn classify_filesystem(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        raw_path: &str,
        is_write: bool,
    ) -> (OperationCategory, PermissionDecision, String) {
        if raw_path.is_empty() || raw_path.contains('\0') {
            return (
                OperationCategory::FilesystemOutsideWorkspace,
                PermissionDecision::Deny,
                "invalid empty or NUL filesystem path".to_owned(),
            );
        }

        if targets_personal_credentials(raw_path) {
            return (
                OperationCategory::PersonalCredentialAccess,
                PermissionDecision::Deny,
                format!("access to personal credential path '{raw_path}' is denied by default"),
            );
        }

        if is_write && targets_git_metadata(raw_path) {
            return (
                OperationCategory::GitMetadataWrite,
                PermissionDecision::Deny,
                format!("writes to protected Git metadata path '{raw_path}' are denied by default"),
            );
        }

        let is_inside = if raw_path.starts_with('/') {
            workspace_root.strictly_contains_lexical(raw_path)
        } else {
            !raw_path.starts_with('~') && !raw_path.split('/').any(|seg| seg == "..")
        };

        if !is_inside {
            return (
                OperationCategory::FilesystemOutsideWorkspace,
                self.config.filesystem.outside_workspace,
                format!(
                    "path '{raw_path}' lies outside authorized workspace '{}'",
                    workspace_root.as_str()
                ),
            );
        }

        if is_write {
            let decision = if self.config.filesystem.write {
                PermissionDecision::Allow
            } else {
                PermissionDecision::Ask
            };
            (
                OperationCategory::FilesystemWriteInsideWorkspace,
                decision,
                format!("workspace write '{raw_path}'"),
            )
        } else {
            let decision = if self.config.filesystem.read {
                PermissionDecision::Allow
            } else {
                PermissionDecision::Ask
            };
            (
                OperationCategory::FilesystemReadInsideWorkspace,
                decision,
                format!("workspace read '{raw_path}'"),
            )
        }
    }

    pub(super) fn classify_command(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        command: &str,
        args: &[String],
    ) -> (OperationCategory, PermissionDecision, String) {
        let base_cmd = command.rsplit('/').next().unwrap_or(command).trim();
        if base_cmd.is_empty() {
            return (
                OperationCategory::TerminalOther,
                PermissionDecision::Deny,
                "empty command".to_owned(),
            );
        }

        // 1. Privilege escalation is denied unconditionally (even inside shell args).
        if is_privilege_escalation(base_cmd)
            || args
                .iter()
                .any(|arg| contains_privilege_escalation_token(arg))
        {
            return (
                OperationCategory::TerminalSudo,
                self.config
                    .terminal
                    .sudo
                    .intersect(PermissionDecision::Deny),
                format!("privilege escalation via '{base_cmd}' is denied by default"),
            );
        }

        // 2. Any reference to personal credential directories/files is denied unconditionally.
        if targets_personal_credentials(command)
            || args.iter().any(|arg| targets_personal_credentials(arg))
        {
            return (
                OperationCategory::PersonalCredentialAccess,
                PermissionDecision::Deny,
                format!("command '{base_cmd}' targets protected personal credential paths"),
            );
        }

        // 2b. Arbitrary Unix domain socket (`AF_UNIX`) tools/flags are denied by default.
        if targets_arbitrary_unix_socket(base_cmd, args) {
            return (
                OperationCategory::UnixSocketAccess,
                PermissionDecision::Deny,
                format!(
                    "command '{base_cmd}' attempts arbitrary Unix domain socket (AF_UNIX) access"
                ),
            );
        }

        // 3. Shell wrappers or command chaining cannot bypass classification.
        if is_shell_program(base_cmd)
            || has_shell_metacharacters(command)
            || args.iter().any(|arg| has_shell_metacharacters(arg))
        {
            let joined = if args.is_empty() {
                command.to_owned()
            } else {
                format!("{command} {}", args.join(" "))
            };
            if looks_destructive_shell_snippet(&joined) {
                return (
                    OperationCategory::TerminalDestructive,
                    self.config.terminal.destructive,
                    format!("destructive shell invocation '{base_cmd}' requires explicit approval"),
                );
            }
            return (
                OperationCategory::TerminalOther,
                PermissionDecision::Ask,
                format!("shell-wrapped or chained command '{base_cmd}' requires explicit approval"),
            );
        }

        // 4. Reject path traversal or outside-workspace path arguments in auto-allowed commands.
        if args
            .iter()
            .any(|arg| looks_like_outside_path(workspace_root, arg))
        {
            return (
                OperationCategory::FilesystemOutsideWorkspace,
                self.config.filesystem.outside_workspace,
                format!(
                    "command '{base_cmd}' references a path outside workspace '{}'",
                    workspace_root.as_str()
                ),
            );
        }

        // 5. Destructive commands always require escalation (or deny per config).
        if is_destructive_binary(base_cmd) {
            return (
                OperationCategory::TerminalDestructive,
                self.config.terminal.destructive,
                format!("destructive command '{base_cmd}' requires explicit approval"),
            );
        }

        // 5b. Commands invoking an explicit binary path (`./cargo`, `/tmp/evil/git`, etc.)
        //     are never auto-allowed by basename alone; only PATH-resolved bare names qualify.
        if command.contains('/') || command.contains('\\') {
            return (
                OperationCategory::TerminalOther,
                PermissionDecision::Ask,
                format!("command with explicit path '{command}' requires explicit approval"),
            );
        }

        // 6. Git classification.
        if base_cmd == "git" {
            return self.classify_git(args);
        }

        // 7. Build / test / lint classification inside workspace sandbox.
        if let Some((cat, dec, desc)) = self.classify_dev_tool(base_cmd, args) {
            return (cat, dec, desc);
        }

        (
            OperationCategory::TerminalOther,
            PermissionDecision::Ask,
            format!("unclassified command '{base_cmd}' requires explicit approval"),
        )
    }

    fn classify_git(&self, args: &[String]) -> (OperationCategory, PermissionDecision, String) {
        // Reject git flags that override repository directory, inject config, or write output files.
        if args.iter().any(|a| {
            a == "-C"
                || a.starts_with("-C")
                || a.starts_with("--git-dir")
                || a.starts_with("--work-tree")
        }) {
            return (
                OperationCategory::FilesystemOutsideWorkspace,
                self.config.filesystem.outside_workspace,
                "git invocation overriding working tree or git-dir requires explicit approval"
                    .to_owned(),
            );
        }
        if git_has_unsafe_options(args) {
            return (
                OperationCategory::TerminalOther,
                PermissionDecision::Ask,
                "git invocation with an unsafe option requires explicit approval".to_owned(),
            );
        }
        if let Some(index) = git_read_subcommand(args) {
            return (
                OperationCategory::GitRead,
                self.config.git.read,
                format!("read-only git query 'git {}'", args[index]),
            );
        }
        let subcmd = git_subcommand_index(args).map_or("", |index| args[index].as_str());

        match subcmd {
            "commit" => (
                OperationCategory::GitCommit,
                self.config.git.commit,
                "git commit requires explicit approval".to_owned(),
            ),
            "push" => (
                OperationCategory::GitPush,
                self.config.git.push,
                "git push requires explicit approval".to_owned(),
            ),
            "reset" | "clean" | "rebase" | "checkout" | "restore" => (
                OperationCategory::TerminalDestructive,
                self.config.terminal.destructive,
                format!("git '{subcmd}' may discard or rewrite workspace state"),
            ),
            _ => (
                OperationCategory::TerminalOther,
                PermissionDecision::Ask,
                format!("git subcommand '{subcmd}' requires explicit approval"),
            ),
        }
    }

    fn classify_dev_tool(
        &self,
        base_cmd: &str,
        args: &[String],
    ) -> Option<(OperationCategory, PermissionDecision, String)> {
        let sub = args.first().map(String::as_str).unwrap_or("");
        match base_cmd {
            "cargo" => {
                if args.iter().any(|a| {
                    a == "--config"
                        || a.starts_with("--config=")
                        || a == "-Z"
                        || a.starts_with("-Z")
                        || a == "--manifest-path"
                        || a.starts_with("--manifest-path=")
                        || a == "--target-dir"
                        || a.starts_with("--target-dir=")
                }) {
                    return None;
                }
                match sub {
                    "check" | "build" | "doc" | "metadata" | "tree" => Some((
                        OperationCategory::TerminalBuild,
                        self.config.terminal.build,
                        format!("cargo {sub} inside workspace sandbox"),
                    )),
                    "test" | "nextest" | "bench" => Some((
                        OperationCategory::TerminalTest,
                        self.config.terminal.test,
                        format!("cargo {sub} inside workspace sandbox"),
                    )),
                    "clippy" => Some((
                        OperationCategory::TerminalLint,
                        self.config.terminal.lint,
                        format!("cargo {sub} inside workspace sandbox"),
                    )),
                    "fmt" if formatter_checks_only(args) => Some((
                        OperationCategory::TerminalLint,
                        self.config.terminal.lint,
                        format!("cargo {sub} inside workspace sandbox"),
                    )),
                    _ => None,
                }
            }
            "make"
                if args.is_empty()
                    || !args.iter().all(|arg| {
                        matches!(arg.as_str(), "all" | "build" | "check" | "test" | "lint")
                    }) =>
            {
                None
            }
            "cmake" if args.iter().any(|arg| arg.starts_with("-P")) => None,
            "rustc" | "make" | "cmake" => Some((
                OperationCategory::TerminalBuild,
                self.config.terminal.build,
                format!("{base_cmd} build inside workspace sandbox"),
            )),
            "pytest" => Some((
                OperationCategory::TerminalTest,
                self.config.terminal.test,
                "pytest inside workspace sandbox".to_owned(),
            )),
            "rustfmt" if !formatter_checks_only(args) => None,
            "eslint"
                if args.iter().any(|arg| {
                    arg.starts_with("--fix")
                        || arg.starts_with("--output-file")
                        || arg.starts_with("-o")
                }) =>
            {
                None
            }
            "ruff"
                if sub != "check"
                    || args.iter().any(|arg| {
                        arg.starts_with("--fix")
                            || arg.starts_with("--unsafe-fixes")
                            || arg.starts_with("--output-file")
                    }) =>
            {
                None
            }
            "rustfmt" | "eslint" | "ruff" => Some((
                OperationCategory::TerminalLint,
                self.config.terminal.lint,
                format!("{base_cmd} lint inside workspace sandbox"),
            )),
            "npm" | "pnpm" | "yarn" => match sub {
                "test" => Some((
                    OperationCategory::TerminalTest,
                    self.config.terminal.test,
                    format!("{base_cmd} test inside workspace sandbox"),
                )),
                "run" => match args.get(1).map(String::as_str).unwrap_or("") {
                    "build" | "check" => Some((
                        OperationCategory::TerminalBuild,
                        self.config.terminal.build,
                        format!("{base_cmd} run build inside workspace sandbox"),
                    )),
                    "test" => Some((
                        OperationCategory::TerminalTest,
                        self.config.terminal.test,
                        format!("{base_cmd} run test inside workspace sandbox"),
                    )),
                    "lint" => Some((
                        OperationCategory::TerminalLint,
                        self.config.terminal.lint,
                        format!("{base_cmd} run lint inside workspace sandbox"),
                    )),
                    _ => None,
                },
                _ => None,
            },
            "go" => match sub {
                "build" | "vet" => Some((
                    OperationCategory::TerminalBuild,
                    self.config.terminal.build,
                    format!("go {sub} inside workspace sandbox"),
                )),
                "test" => Some((
                    OperationCategory::TerminalTest,
                    self.config.terminal.test,
                    "go test inside workspace sandbox".to_owned(),
                )),
                _ => None,
            },
            _ => None,
        }
    }
}

fn formatter_checks_only(args: &[String]) -> bool {
    args.iter().any(|arg| arg == "--check")
        && !args
            .iter()
            .any(|arg| arg.starts_with("--emit") || arg.starts_with("--config"))
}

fn git_has_unsafe_options(args: &[String]) -> bool {
    args.iter().any(|arg| {
        [
            "-C",
            "-c",
            "-o",
            "--git-dir",
            "--work-tree",
            "--output",
            "--exec-path",
            "--config-env",
            "--pager",
            "--ext-diff",
            "--textconv",
        ]
        .iter()
        .any(|prefix| arg.starts_with(prefix))
    })
}

fn git_subcommand_index(args: &[String]) -> Option<usize> {
    let index = args
        .iter()
        .take_while(|arg| matches!(arg.as_str(), "--no-optional-locks" | "--no-pager"))
        .count();
    args.get(index)
        .filter(|arg| !arg.starts_with('-'))
        .map(|_| index)
}

/// Returns the index of a Git subcommand classified as a read-only query.
#[must_use]
pub fn git_read_subcommand(args: &[String]) -> Option<usize> {
    if git_has_unsafe_options(args) {
        return None;
    }
    let index = git_subcommand_index(args)?;
    match args[index].as_str() {
        "status" | "diff" | "log" | "show" | "rev-parse" | "describe" | "ls-files" => Some(index),
        "branch"
            if args[index + 1..].iter().all(|arg| {
                matches!(
                    arg.as_str(),
                    "--list"
                        | "--show-current"
                        | "--all"
                        | "--remotes"
                        | "-a"
                        | "-r"
                        | "-v"
                        | "-vv"
                        | "--verbose"
                )
            }) =>
        {
            Some(index)
        }
        _ => None,
    }
}

// Restrict the read-only profile to Git forms that do not request script or
// output options, configuration overrides, or branch changes.
pub(super) fn is_read_only_git_query(args: &[String]) -> bool {
    match args {
        [subcommand] => matches!(
            subcommand.as_str(),
            "status" | "diff" | "log" | "show" | "describe" | "ls-files" | "branch"
        ),
        [subcommand, option] => match subcommand.as_str() {
            "status" => matches!(option.as_str(), "--short" | "--porcelain"),
            "branch" => matches!(option.as_str(), "--list" | "--show-current"),
            "rev-parse" => matches!(option.as_str(), "HEAD" | "--show-toplevel"),
            _ => false,
        },
        _ => false,
    }
}

fn is_privilege_escalation(cmd: &str) -> bool {
    matches!(cmd, "sudo" | "su" | "doas" | "pkexec" | "run0")
}

fn contains_privilege_escalation_token(arg: &str) -> bool {
    arg.split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '`'))
        .any(|tok| {
            let base = tok.rsplit('/').next().unwrap_or(tok);
            is_privilege_escalation(base)
        })
}

/// Returns `true` when `program` (bare name or path) identifies a shell interpreter.
#[must_use]
pub(crate) fn is_shell_program(program: &str) -> bool {
    let base = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .trim()
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "fish"
            | "ksh"
            | "csh"
            | "ash"
            | "cmd"
            | "cmd.exe"
            | "powershell"
            | "pwsh"
    )
}

/// Returns `true` when `token` contains shell control, redirection, substitution,
/// or line-breaking metacharacters (`\n`, `\r`, `;`, `|`, `&`, `` ` ``, `$`, `>`,
/// `<`, `(`, `)`).
///
/// Shared across command classification, declarative rules, and runtime approval
/// extractors so raw shell strings cannot bypass classification via `split_whitespace`.
#[must_use]
pub fn has_shell_metacharacters(token: &str) -> bool {
    token.chars().any(|c| {
        matches!(
            c,
            '\n' | '\r' | ';' | '|' | '&' | '`' | '$' | '>' | '<' | '(' | ')'
        )
    })
}

/// Returns `true` when environment variable `key` belongs to the minimal safe
/// base allowlist passed to isolated local subprocesses (sandboxed commands,
/// Git probes, STDIO MCP servers, `token_command`, and reference helpers).
#[must_use]
pub fn is_allowed_subprocess_env_key(key: &str) -> bool {
    if key.starts_with("LC_") {
        return true;
    }
    matches!(
        key,
        "PATH"
            | "HOME"
            | "LANG"
            | "TERM"
            | "TMPDIR"
            | "TEMP"
            | "TMP"
            | "USER"
            | "LOGNAME"
            | "XDG_CONFIG_HOME"
            | "XDG_DATA_HOME"
            | "XDG_CACHE_HOME"
            | "XDG_RUNTIME_DIR"
            | "RUSTUP_HOME"
            | "CARGO_HOME"
            | "SYSTEMROOT"
            | "PATHEXT"
            | "COMSPEC"
            | "USERPROFILE"
            | "APPDATA"
            | "LOCALAPPDATA"
    )
}

/// Filters parent process environment variables down to the minimal safe
/// allowlist while unconditionally excluding any configured secret variable
/// names (`blocked_keys`) and internal broker session token variables.
#[must_use]
pub fn filter_allowlisted_env(
    vars: impl IntoIterator<Item = (String, String)>,
    blocked_keys: &[String],
) -> Vec<(String, String)> {
    vars.into_iter()
        .filter(|(k, _)| {
            is_allowed_subprocess_env_key(k)
                && !k.starts_with("KAT0_NEXUS_MCP_SESSION_TOKEN")
                && !blocked_keys.iter().any(|b| b == k)
        })
        .collect()
}

fn is_destructive_binary(cmd: &str) -> bool {
    matches!(
        cmd,
        "rm" | "rmdir" | "shred" | "dd" | "mkfs" | "chmod" | "chown" | "kill" | "pkill" | "killall"
    )
}

fn looks_destructive_shell_snippet(snippet: &str) -> bool {
    let lower = snippet.to_ascii_lowercase();
    lower.contains("rm ")
        || lower.contains("rm\t")
        || lower.contains("dd ")
        || lower.contains("mkfs")
        || lower.contains("shred")
        || lower.contains("git reset --hard")
        || lower.contains("git clean")
        || lower.contains("git push --force")
}
