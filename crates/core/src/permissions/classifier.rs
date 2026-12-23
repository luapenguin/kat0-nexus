// SPDX-License-Identifier: AGPL-3.0-only

//! Deterministic classification of filesystem and terminal operations.

use super::paths::{looks_like_outside_path, path_token_separator, targets_agent_control_files};
use super::{
    CanonicalWorkspaceRoot, OperationCategory, PermissionDecision, StepOutputScope,
    WorkspacePolicyEvaluator, targets_git_metadata,
};

type Classification = (OperationCategory, PermissionDecision, String);

const CURL_UNIX_SOCKET_PREFIXES: &[&str] = &["--unix-socket=", "--abstract-unix-socket="];
const CURL_UNIX_SOCKET_FLAGS: &[&str] = &["--unix-socket", "--abstract-unix-socket"];
const NETCAT_BINARIES: &[&str] = &["nc", "ncat", "netcat", "openbsd-nc"];
const SOCAT_UNIX_PATTERNS: &[&str] = &[
    "UNIX-CONNECT:",
    "UNIX-LISTEN:",
    "UNIX-CLIENT:",
    "UNIX-SENDTO:",
    "UNIX-RECV",
    "ABSTRACT-CONNECT:",
    "ABSTRACT-LISTEN:",
];
const GIT_DIR_OVERRIDE_PREFIXES: &[&str] = &["-C", "--git-dir", "--work-tree"];
const GIT_UNSAFE_OPTION_PREFIXES: &[&str] = &[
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
];
const GIT_READ_SUBCOMMANDS: &[&str] = &[
    "status",
    "diff",
    "log",
    "show",
    "rev-parse",
    "describe",
    "ls-files",
];
const GIT_READ_BRANCH_FLAGS: &[&str] = &[
    "--list",
    "--show-current",
    "--all",
    "--remotes",
    "-a",
    "-r",
    "-v",
    "-vv",
    "--verbose",
];
const CARGO_UNSAFE_FLAG_PREFIXES: &[&str] =
    &["--config=", "-Z", "--manifest-path=", "--target-dir="];
const CARGO_UNSAFE_EXACT_FLAGS: &[&str] = &["--config", "--manifest-path", "--target-dir"];
const SAFE_MAKE_TARGETS: &[&str] = &["all", "build", "check", "test", "lint"];
const ESLINT_MUTATING_PREFIXES: &[&str] = &["--fix", "--output-file", "-o"];
const RUFF_MUTATING_PREFIXES: &[&str] = &["--fix", "--unsafe-fixes", "--output-file"];
const SHELL_PROGRAMS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "ksh",
    "csh",
    "ash",
    "cmd",
    "cmd.exe",
    "powershell",
    "pwsh",
];
const PRIVILEGE_ESCALATION_BINARIES: &[&str] = &["sudo", "su", "doas", "pkexec", "run0"];
const DESTRUCTIVE_BINARIES: &[&str] = &[
    "rm", "rmdir", "shred", "dd", "mkfs", "chmod", "chown", "kill", "pkill", "killall",
];
const DESTRUCTIVE_SHELL_PATTERNS: &[&str] = &[
    "rm ",
    "rm\t",
    "dd ",
    "mkfs",
    "shred",
    "git reset --hard",
    "git clean",
    "git push --force",
];
const ALLOWED_SUBPROCESS_ENV_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "LANG",
    "TERM",
    "TMPDIR",
    "TEMP",
    "TMP",
    "USER",
    "LOGNAME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
    "RUSTUP_HOME",
    "CARGO_HOME",
    "SYSTEMROOT",
    "PATHEXT",
    "COMSPEC",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
];

fn any_arg_matches_prefix(args: &[String], prefixes: &[&str]) -> bool {
    args.iter()
        .any(|arg| prefixes.iter().any(|prefix| arg.starts_with(prefix)))
}

fn is_curl_unix_socket_option(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    CURL_UNIX_SOCKET_FLAGS.contains(&lower.as_str())
        || CURL_UNIX_SOCKET_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
}

fn is_socat_unix_address(token: &str) -> bool {
    let upper = token.to_ascii_uppercase();
    SOCAT_UNIX_PATTERNS
        .iter()
        .any(|pattern| upper.contains(pattern))
}

/// Returns `true` when `command` and `args` attempt to open, bind, or connect
/// to an arbitrary Unix domain socket (`AF_UNIX`), such as `curl --unix-socket`,
/// `nc -U`, or `socat UNIX-CONNECT:...`.
///
/// `command` may be an unsplit shell string, so each of its tokens is considered
/// both as a program and as an option.
#[must_use]
fn targets_arbitrary_unix_socket(command: &str, args: &[String]) -> bool {
    let (mut curl, mut netcat, mut socat) = (false, false, false);
    for token in command.split(path_token_separator) {
        let program = token
            .rsplit('/')
            .next()
            .unwrap_or(token)
            .to_ascii_lowercase();
        curl |= program == "curl";
        netcat |= NETCAT_BINARIES.contains(&program.as_str());
        socat |= program == "socat";
    }
    (curl || netcat || socat)
        && command
            .split(path_token_separator)
            .chain(args.iter().map(String::as_str))
            .any(|token| {
                (curl && is_curl_unix_socket_option(token))
                    || (netcat && matches!(token, "-U" | "--unixsock"))
                    || (socat && is_socat_unix_address(token))
            })
}

fn is_path_inside_workspace(workspace_root: &CanonicalWorkspaceRoot, raw_path: &str) -> bool {
    if raw_path.starts_with('/') {
        workspace_root.strictly_contains_lexical(raw_path)
    } else {
        !raw_path.starts_with('~') && !raw_path.split('/').any(|seg| seg == "..")
    }
}

fn bool_to_decision(allowed: bool) -> PermissionDecision {
    if allowed {
        PermissionDecision::Allow
    } else {
        PermissionDecision::Ask
    }
}

impl WorkspacePolicyEvaluator {
    pub(super) fn classify_filesystem(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        raw_path: &str,
        is_write: bool,
        step_outputs: Option<&StepOutputScope>,
    ) -> Classification {
        if let Some(blocked) =
            self.classify_blocked_filesystem(workspace_root, raw_path, is_write, step_outputs)
        {
            return blocked;
        }
        let writes_control_file = is_write && targets_agent_control_files(raw_path);
        if !is_path_inside_workspace(workspace_root, raw_path) {
            return (
                OperationCategory::FilesystemOutsideWorkspace,
                if writes_control_file {
                    self.config
                        .filesystem
                        .outside_workspace
                        .intersect(PermissionDecision::Ask)
                } else {
                    self.config.filesystem.outside_workspace
                },
                format!(
                    "path '{raw_path}' lies outside authorized workspace '{}'",
                    workspace_root.as_str()
                ),
            );
        }
        if is_write {
            (
                OperationCategory::FilesystemWriteInsideWorkspace,
                if writes_control_file {
                    PermissionDecision::Ask
                } else {
                    bool_to_decision(self.config.filesystem.write)
                },
                format!("workspace write '{raw_path}'"),
            )
        } else {
            (
                OperationCategory::FilesystemReadInsideWorkspace,
                bool_to_decision(self.config.filesystem.read),
                format!("workspace read '{raw_path}'"),
            )
        }
    }

    fn classify_blocked_filesystem(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        raw_path: &str,
        is_write: bool,
        step_outputs: Option<&StepOutputScope>,
    ) -> Option<Classification> {
        if raw_path.is_empty() || raw_path.contains('\0') {
            return Some((
                OperationCategory::FilesystemOutsideWorkspace,
                PermissionDecision::Deny,
                "invalid empty or NUL filesystem path".to_owned(),
            ));
        }
        let reads_step_output =
            !is_write && step_outputs.is_some_and(|scope| scope.read_target(raw_path).is_some());
        if !reads_step_output
            && self
                .credential_roots
                .protects_path(workspace_root, raw_path)
        {
            return Some((
                OperationCategory::PersonalCredentialAccess,
                PermissionDecision::Deny,
                format!("access to personal credential path '{raw_path}' is denied by default"),
            ));
        }
        if is_write && targets_git_metadata(raw_path) {
            return Some((
                OperationCategory::GitMetadataWrite,
                PermissionDecision::Deny,
                format!("writes to protected Git metadata path '{raw_path}' are denied by default"),
            ));
        }
        None
    }

    pub(super) fn classify_command(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        command: &str,
        args: &[String],
        step_outputs: Option<&StepOutputScope>,
    ) -> Classification {
        let Some(base_cmd) = executable_base_name(command, args) else {
            return (
                OperationCategory::TerminalOther,
                PermissionDecision::Deny,
                "empty command".to_owned(),
            );
        };
        if let Some(blocked) =
            self.classify_command_hard_blocks(workspace_root, base_cmd, command, args, step_outputs)
        {
            return blocked;
        }
        if let Some(escalated) =
            self.classify_restricted_command(workspace_root, base_cmd, command, args)
        {
            return escalated;
        }
        if base_cmd == "git" {
            return self.classify_git(args);
        }
        if let Some(dev_tool) = self.classify_dev_tool(base_cmd, args) {
            return dev_tool;
        }
        (
            OperationCategory::TerminalOther,
            PermissionDecision::Ask,
            format!("unclassified command '{base_cmd}' requires explicit approval"),
        )
    }

    fn classify_command_hard_blocks(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        base_cmd: &str,
        command: &str,
        args: &[String],
        step_outputs: Option<&StepOutputScope>,
    ) -> Option<Classification> {
        // 1. Privilege escalation is denied unconditionally (even inside shell strings or args).
        if command
            .split(path_token_separator)
            .any(contains_privilege_escalation_token)
            || args
                .iter()
                .any(|arg| contains_privilege_escalation_token(arg))
        {
            return Some((
                OperationCategory::TerminalSudo,
                self.config
                    .terminal
                    .sudo
                    .intersect(PermissionDecision::Deny),
                format!("privilege escalation via '{base_cmd}' is denied by default"),
            ));
        }
        // 2. Any reference to personal credential directories/files is denied unconditionally,
        //    except for reads of the caller's own step outputs.
        if self.command_targets_credentials(workspace_root, command, args, step_outputs) {
            return Some((
                OperationCategory::PersonalCredentialAccess,
                PermissionDecision::Deny,
                format!("command '{base_cmd}' targets protected personal credential paths"),
            ));
        }
        // 2b. Arbitrary Unix domain socket (`AF_UNIX`) tools/flags are denied by default.
        if targets_arbitrary_unix_socket(command, args) {
            return Some((
                OperationCategory::UnixSocketAccess,
                PermissionDecision::Deny,
                format!(
                    "command '{base_cmd}' attempts arbitrary Unix domain socket (AF_UNIX) access"
                ),
            ));
        }
        None
    }

    fn command_targets_credentials(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        command: &str,
        args: &[String],
        step_outputs: Option<&StepOutputScope>,
    ) -> bool {
        let is_protected = |arg: &str| self.credential_roots.protects_argument(workspace_root, arg);
        if !is_protected(command) && !args.iter().any(|arg| is_protected(arg)) {
            return false;
        }
        step_outputs
            .and_then(|scope| scope.read_only_query(command, args))
            .is_none_or(|query| query.other_words.iter().any(|word| is_protected(word)))
    }

    fn classify_restricted_command(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        base_cmd: &str,
        command: &str,
        args: &[String],
    ) -> Option<Classification> {
        // 3. Shell wrappers or command chaining cannot bypass classification.
        if is_shell_invocation(base_cmd, command, args) {
            return Some(self.classify_shell_invocation(base_cmd, command, args));
        }
        // 4. Reject path traversal or outside-workspace path arguments in auto-allowed commands.
        if args
            .iter()
            .any(|arg| looks_like_outside_path(workspace_root, arg))
        {
            return Some((
                OperationCategory::FilesystemOutsideWorkspace,
                self.config.filesystem.outside_workspace,
                format!(
                    "command '{base_cmd}' references a path outside workspace '{}'",
                    workspace_root.as_str()
                ),
            ));
        }
        // 5. Destructive commands always require escalation (or deny per config).
        if is_destructive_binary(base_cmd) {
            return Some((
                OperationCategory::TerminalDestructive,
                self.config.terminal.destructive,
                format!("destructive command '{base_cmd}' requires explicit approval"),
            ));
        }
        // 5b. Commands invoking an explicit binary path (`./cargo`, `/tmp/evil/git`, etc.)
        //     are never auto-allowed by basename alone; only PATH-resolved bare names qualify.
        if command.contains('/') || command.contains('\\') {
            return Some((
                OperationCategory::TerminalOther,
                PermissionDecision::Ask,
                format!("command with explicit path '{command}' requires explicit approval"),
            ));
        }
        // 5c. An unsplit command line has no argv to inspect, so its program name alone
        //     never qualifies for auto-approval.
        if command.split_whitespace().nth(1).is_some() {
            return Some((
                OperationCategory::TerminalOther,
                PermissionDecision::Ask,
                format!("unsplit command line '{command}' requires explicit approval"),
            ));
        }
        None
    }

    fn classify_shell_invocation(
        &self,
        base_cmd: &str,
        command: &str,
        args: &[String],
    ) -> Classification {
        let joined = if args.is_empty() {
            command.to_owned()
        } else {
            format!("{command} {}", args.join(" "))
        };
        if looks_destructive_shell_snippet(&joined) {
            (
                OperationCategory::TerminalDestructive,
                self.config.terminal.destructive,
                format!("destructive shell invocation '{base_cmd}' requires explicit approval"),
            )
        } else {
            (
                OperationCategory::TerminalOther,
                PermissionDecision::Ask,
                format!("shell-wrapped or chained command '{base_cmd}' requires explicit approval"),
            )
        }
    }

    fn classify_git(&self, args: &[String]) -> Classification {
        if any_arg_matches_prefix(args, GIT_DIR_OVERRIDE_PREFIXES) {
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
        self.classify_git_write_subcommand(subcmd)
    }

    fn classify_git_write_subcommand(&self, subcmd: &str) -> Classification {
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

    fn classify_dev_tool(&self, base_cmd: &str, args: &[String]) -> Option<Classification> {
        let sub = args.first().map(String::as_str).unwrap_or("");
        match base_cmd {
            "cargo" => self.classify_cargo(sub, args),
            "rustc" | "make" | "cmake" => self.classify_build_tool(base_cmd, args),
            "pytest" => Some((
                OperationCategory::TerminalTest,
                self.config.terminal.test,
                "pytest inside workspace sandbox".to_owned(),
            )),
            "rustfmt" | "eslint" | "ruff" => self.classify_linter(base_cmd, sub, args),
            "npm" | "pnpm" | "yarn" => self.classify_js_runner(base_cmd, sub, args),
            "go" => self.classify_go(sub),
            _ => None,
        }
    }

    fn classify_cargo(&self, sub: &str, args: &[String]) -> Option<Classification> {
        if has_unsafe_cargo_flag(args) {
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

    fn classify_build_tool(&self, base_cmd: &str, args: &[String]) -> Option<Classification> {
        if base_cmd == "make" && !is_safe_make_invocation(args) {
            return None;
        }
        if base_cmd == "cmake" && args.iter().any(|arg| arg.starts_with("-P")) {
            return None;
        }
        Some((
            OperationCategory::TerminalBuild,
            self.config.terminal.build,
            format!("{base_cmd} build inside workspace sandbox"),
        ))
    }

    fn classify_linter(
        &self,
        base_cmd: &str,
        sub: &str,
        args: &[String],
    ) -> Option<Classification> {
        let allowed = match base_cmd {
            "rustfmt" => formatter_checks_only(args),
            "eslint" => !any_arg_matches_prefix(args, ESLINT_MUTATING_PREFIXES),
            "ruff" => sub == "check" && !any_arg_matches_prefix(args, RUFF_MUTATING_PREFIXES),
            _ => false,
        };
        allowed.then(|| {
            (
                OperationCategory::TerminalLint,
                self.config.terminal.lint,
                format!("{base_cmd} lint inside workspace sandbox"),
            )
        })
    }

    fn classify_js_runner(
        &self,
        base_cmd: &str,
        sub: &str,
        args: &[String],
    ) -> Option<Classification> {
        if sub == "test" {
            return Some((
                OperationCategory::TerminalTest,
                self.config.terminal.test,
                format!("{base_cmd} test inside workspace sandbox"),
            ));
        }
        if sub != "run" {
            return None;
        }
        let script = args.get(1).map(String::as_str).unwrap_or("");
        self.classify_js_script(base_cmd, script)
    }

    fn classify_js_script(&self, base_cmd: &str, script: &str) -> Option<Classification> {
        match script {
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
        }
    }

    fn classify_go(&self, sub: &str) -> Option<Classification> {
        match sub {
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
        }
    }
}

/// Returns the program name that `command` runs, or `None` when there is no valid one.
///
/// Runtimes send command lines with shell metacharacters unsplit. Only their first token
/// names the program: a `/` in a later argument must not be read as part of its path.
fn executable_base_name<'a>(command: &'a str, args: &[String]) -> Option<&'a str> {
    let command = command.trim();
    let program = if args.is_empty() || has_shell_metacharacters(command) {
        command
            .split(|c: char| c.is_whitespace() || is_shell_metacharacter(c))
            .find(|token| !token.is_empty())
            .unwrap_or(command)
    } else {
        command
    };
    match program.rsplit('/').next() {
        Some(name) if !name.is_empty() => Some(name),
        // A directory such as `/usr/bin/` is not a program, but a longer command line
        // starting with one still goes through the remaining checks.
        _ => (program != command).then_some(program),
    }
}

fn is_shell_invocation(base_cmd: &str, command: &str, args: &[String]) -> bool {
    is_shell_program(base_cmd)
        || has_shell_metacharacters(command)
        || args.iter().any(|arg| has_shell_metacharacters(arg))
}

fn has_unsafe_cargo_flag(args: &[String]) -> bool {
    args.iter().any(|arg| {
        CARGO_UNSAFE_EXACT_FLAGS.contains(&arg.as_str())
            || CARGO_UNSAFE_FLAG_PREFIXES
                .iter()
                .any(|prefix| arg.starts_with(prefix))
    })
}

fn is_safe_make_invocation(args: &[String]) -> bool {
    !args.is_empty()
        && args
            .iter()
            .all(|arg| SAFE_MAKE_TARGETS.contains(&arg.as_str()))
}

fn formatter_checks_only(args: &[String]) -> bool {
    args.iter().any(|arg| arg == "--check")
        && !any_arg_matches_prefix(args, &["--emit", "--config"])
}

fn git_has_unsafe_options(args: &[String]) -> bool {
    any_arg_matches_prefix(args, GIT_UNSAFE_OPTION_PREFIXES)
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
    let subcommand = args[index].as_str();
    if GIT_READ_SUBCOMMANDS.contains(&subcommand) {
        return Some(index);
    }
    (subcommand == "branch"
        && args[index + 1..]
            .iter()
            .all(|arg| GIT_READ_BRANCH_FLAGS.contains(&arg.as_str())))
    .then_some(index)
}

// Restrict the read-only profile to Git forms that do not request script or
// output options, configuration overrides, or branch changes.
pub(super) fn is_read_only_git_query(args: &[String]) -> bool {
    match args {
        [subcommand] => {
            subcommand == "branch"
                || (subcommand != "rev-parse"
                    && GIT_READ_SUBCOMMANDS.contains(&subcommand.as_str()))
        }
        [subcommand, option] => is_read_only_git_option(subcommand, option),
        _ => false,
    }
}

fn is_read_only_git_option(subcommand: &str, option: &str) -> bool {
    match subcommand {
        "status" => matches!(option, "--short" | "--porcelain"),
        "branch" => matches!(option, "--list" | "--show-current"),
        "rev-parse" => matches!(option, "HEAD" | "--show-toplevel"),
        _ => false,
    }
}

fn is_privilege_escalation(cmd: &str) -> bool {
    PRIVILEGE_ESCALATION_BINARIES.contains(&cmd)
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
    SHELL_PROGRAMS.contains(&base.as_str())
}

/// Returns `true` when `token` contains shell control, redirection, substitution,
/// or line-breaking metacharacters (`\n`, `\r`, `;`, `|`, `&`, `` ` ``, `$`, `>`,
/// `<`, `(`, `)`).
///
/// Shared across command classification, declarative rules, and
/// [`OperationKind::from_command_line`](crate::permissions::OperationKind::from_command_line)
/// so raw shell strings cannot bypass classification via `split_whitespace`.
#[must_use]
pub fn has_shell_metacharacters(token: &str) -> bool {
    token.chars().any(is_shell_metacharacter)
}

const fn is_shell_metacharacter(c: char) -> bool {
    matches!(
        c,
        '\n' | '\r' | ';' | '|' | '&' | '`' | '$' | '>' | '<' | '(' | ')'
    )
}

/// Returns `true` when environment variable `key` belongs to the minimal safe
/// base allowlist passed to isolated local subprocesses (sandboxed commands,
/// Git probes, STDIO MCP servers, `token_command`, and reference helpers).
#[must_use]
pub fn is_allowed_subprocess_env_key(key: &str) -> bool {
    key.starts_with("LC_") || ALLOWED_SUBPROCESS_ENV_KEYS.contains(&key)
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
    DESTRUCTIVE_BINARIES.contains(&cmd)
}

fn looks_destructive_shell_snippet(snippet: &str) -> bool {
    let lower = snippet.to_ascii_lowercase();
    DESTRUCTIVE_SHELL_PATTERNS
        .iter()
        .any(|pattern| lower.contains(pattern))
}

#[cfg(test)]
mod generated_tests {
    use crate::config::PermissionsConfig;
    use crate::error::CoreError;

    use super::*;

    #[test]
    fn protected_fixture_paths_are_denied_in_generated_command_forms() -> Result<(), CoreError> {
        const SEED: u32 = 0x3482_fd13;
        let workspace = CanonicalWorkspaceRoot::new("/workspace")?;
        let evaluator = WorkspacePolicyEvaluator::new(PermissionsConfig::default());
        let mut sample = SEED;
        for case in 0..32 {
            sample = sample.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let path = format!("/home/example/.ssh/fixture-{sample:08x}.txt");
            for (command, args) in [
                ("rg".to_owned(), vec!["fixture".to_owned(), path.clone()]),
                (format!("rg 'fixture|example' \"{path}\""), Vec::new()),
            ] {
                let (category, decision, _) =
                    evaluator.classify_command(&workspace, &command, &args, None);
                assert_eq!(
                    (category, decision),
                    (
                        OperationCategory::PersonalCredentialAccess,
                        PermissionDecision::Deny
                    ),
                    "seed={SEED:#x} case={case} command={command:?} args={args:?}"
                );
            }
        }
        Ok(())
    }
}
