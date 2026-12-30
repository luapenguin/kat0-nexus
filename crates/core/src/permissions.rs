// SPDX-License-Identifier: AGPL-3.0-only

//! Workspace Permission Manager domain types, intersection algebra, and
//! deterministic operation classifier (Layer 0/1, zero I/O).
//!
//! Policies are strictly immutable with respect to untrusted agent outputs,
//! MCP tool payloads, or compressed context text. `cwd` alone never implies
//! workspace trust, and authorizations never inherit across parent or sibling
//! directories.

mod admission;
mod classifier;
mod evaluator;
mod gate;
mod paths;
mod permit;
mod policy_core;
mod session_mode;
pub use session_mode::SessionPermissionMode;
mod step_outputs;
#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};

use crate::config::PermissionsConfig;
use crate::error::CoreError;

pub(crate) use classifier::is_shell_program;
pub use classifier::{
    filter_allowlisted_env, git_read_subcommand, has_shell_metacharacters,
    is_allowed_subprocess_env_key,
};
/// Identifies files that control agent execution or workspace permissions.
pub fn targets_agent_control_files(path: &str) -> bool {
    paths::targets_agent_control_files(path)
}

pub use admission::{AdmissionCancellation, AdmissionRequest, AdmissionResult, AdmissionTarget};
pub use evaluator::{PolicyEvaluation, WorkspacePolicyEvaluator};
pub use gate::{GateRequest, PermissionGate};
use paths::targets_personal_credentials;
pub use paths::{
    CanonicalWorkspaceRoot, LinkedGitWorktree, MAX_ADDITIONAL_ROOTS, ProtectedCredentialRoots,
    WorkspaceRootSet, targets_git_metadata,
};
pub use permit::{Command, ExecutionPermit, FsWrite, McpCall, OperationFingerprint, PermitClass};
pub use policy_core::{
    AdmissionOutcome, ApprovalScope, MAX_PENDING_PERMISSIONS_PER_SESSION, PolicyCore,
    RevocationHistory, TicketState, TransitionError,
};
pub use step_outputs::StepOutputScope;

/// Scope of explicit user trust granted to a canonical workspace root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustScope {
    /// Valid only for the active session; expires automatically on close.
    Session,
    /// Persisted locally per canonical project root; revocable at any time.
    Persistent,
    /// Explicitly denied by the user.
    Denied,
}

impl TrustScope {
    /// Stable database string tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Persistent => "persistent",
            Self::Denied => "denied",
        }
    }

    /// Parses a stored trust scope tag.
    pub fn parse(value: &str) -> Result<Self, CoreError> {
        match value {
            "session" => Ok(Self::Session),
            "persistent" => Ok(Self::Persistent),
            "denied" => Ok(Self::Denied),
            _ => Err(CoreError::InvalidIdentifier {
                kind: "TrustScope",
                reason: "unknown trust scope",
            }),
        }
    }
}

/// Effective authorization outcome for an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionDecision {
    /// Permitted within the active sandbox and scope.
    Allow,
    /// Requires explicit user confirmation or escalation.
    Ask,
    /// Blocked unconditionally.
    Deny,
}

impl PermissionDecision {
    /// Stable database string tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Ask => "ask",
            Self::Deny => "deny",
        }
    }

    /// Parses a stored permission decision tag.
    pub fn parse(value: &str) -> Result<Self, CoreError> {
        match value {
            "allow" => Ok(Self::Allow),
            "ask" => Ok(Self::Ask),
            "deny" => Ok(Self::Deny),
            _ => Err(CoreError::InvalidIdentifier {
                kind: "PermissionDecision",
                reason: "unknown permission decision",
            }),
        }
    }

    /// Computes the security-preserving intersection of two layers:
    /// `kat0-nexus ∩ runtime ∩ OS ∩ MCP`.
    ///
    /// A `Deny` from any layer can never be turned into `Ask` or `Allow`,
    /// and an `Ask` can never be weakened into `Allow`.
    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        match (self, other) {
            (Self::Deny, _) | (_, Self::Deny) => Self::Deny,
            (Self::Ask, _) | (_, Self::Ask) => Self::Ask,
            (Self::Allow, Self::Allow) => Self::Allow,
        }
    }
}

/// Stored workspace authorization record (isolated from LLM context).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceTrustRecord {
    /// Canonical project root.
    pub workspace_root: CanonicalWorkspaceRoot,
    /// Granted scope.
    pub scope: TrustScope,
    /// Creation/update timestamp in Unix epoch milliseconds.
    pub updated_at_ms: i64,
}

/// Immutable audit entry persisted in `permission_audit` (isolated from LLM context).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionAuditRecord {
    /// Monotonic SQLite row identifier, populated on read.
    pub audit_id: Option<u64>,
    /// Canonical workspace root associated with the audited event.
    pub workspace_root: CanonicalWorkspaceRoot,
    /// Concise audited action descriptor (never contains secrets).
    pub action: String,
    /// Decision or trust scope recorded (`allow`, `ask`, `deny`, `session`, `persistent`, `revoked`).
    pub scope: String,
    /// Event timestamp in Unix epoch milliseconds.
    pub recorded_at_ms: i64,
}

/// Native sandbox configuration translated to external runtime adapters
/// (`codex app-server`, `agy acp`) without modifying global user config files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeSandboxPolicy {
    /// Sandbox profile name (`workspace-write` by default).
    pub profile: String,
    /// Approval policy (`on-escalation` by default).
    pub approval_policy: String,
    /// Whether the canonical workspace root currently has explicit trust.
    pub workspace_trusted: bool,
}

impl NativeSandboxPolicy {
    /// Builds a [`NativeSandboxPolicy`] from validated `kat0-nexus.toml` permission defaults.
    #[must_use]
    pub fn from_config(config: &PermissionsConfig, workspace_trusted: bool) -> Self {
        Self {
            profile: config.profile.clone(),
            approval_policy: config.approval.clone(),
            workspace_trusted,
        }
    }
}

/// Concrete mediated operation submitted by a runtime adapter for policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationKind {
    /// Reading a file at `path` (absolute or workspace-relative).
    FilesystemRead {
        /// Target file path requested by the runtime.
        path: String,
    },
    /// Creating or modifying a file at `path` (absolute or workspace-relative).
    FilesystemWrite {
        /// Target file path requested by the runtime.
        path: String,
    },
    /// Executing a terminal command with separated `args`.
    TerminalCommand {
        /// Executable name or path.
        command: String,
        /// Separated command arguments.
        args: Vec<String>,
    },
    /// Accessing a public HTTP(S) target or submitting a web search.
    NetworkAccess {
        /// Target URL or search query. Keep it out of diagnostics.
        target: String,
    },
    /// Invoking a local MCP tool.
    McpTool {
        /// Logical local MCP server name.
        server_name: String,
        /// Exposed MCP tool name.
        tool_name: String,
        /// Whether the tool performs sensitive/mutating actions.
        sensitive: bool,
        /// Whether the tool touches external resources.
        external_resource: bool,
    },
}

impl OperationKind {
    /// Identifies a recognized read-only Git query for native read-only profiles.
    #[must_use]
    pub fn is_read_only_git_query(&self) -> bool {
        matches!(self, Self::TerminalCommand { command, args }
            if command == "git" && classifier::is_read_only_git_query(args))
    }

    /// Builds a terminal command from an already tokenized `argv`.
    ///
    /// Returns `None` when `argv` is empty.
    #[must_use]
    pub fn from_argv(argv: impl IntoIterator<Item = String>) -> Option<Self> {
        let mut argv = argv.into_iter();
        argv.next().map(|command| Self::TerminalCommand {
            command,
            args: argv.collect(),
        })
    }

    /// Builds a terminal command from the command string reported by a runtime.
    ///
    /// Non-empty `args` mean that the runtime already separated the arguments,
    /// so both values are kept as received. Otherwise `line` is split on
    /// whitespace, except when it contains shell metacharacters: such a line
    /// stays whole, because synthetic `argv` tokens could pass for an
    /// auto-allowed command.
    ///
    /// Returns `None` when both `line` and `args` are empty or blank.
    #[must_use]
    pub fn from_command_line(line: &str, args: Vec<String>) -> Option<Self> {
        if !args.is_empty() || (has_shell_metacharacters(line) && !line.trim().is_empty()) {
            return Some(Self::TerminalCommand {
                command: line.to_owned(),
                args,
            });
        }
        Self::from_argv(line.split_whitespace().map(str::to_owned))
    }
}

/// Deterministic security classification of an [`OperationKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationCategory {
    /// Read inside the authorized canonical workspace root.
    FilesystemReadInsideWorkspace,
    /// Write inside the authorized canonical workspace root.
    FilesystemWriteInsideWorkspace,
    /// Filesystem read/write targeting a path outside the authorized root or using `..`.
    FilesystemOutsideWorkspace,
    /// Write targeting protected `.git` metadata (`hooks`, `config`, `refs`, worktree `.git`).
    GitMetadataWrite,
    /// Attempt to open, bind, or connect to an arbitrary Unix domain socket (`AF_UNIX`).
    UnixSocketAccess,
    /// Access to personal credentials (`~/.ssh`, `~/.codex`, `~/.gemini`, `~/.aws`, etc.).
    PersonalCredentialAccess,
    /// Build command inside the authorized workspace sandbox.
    TerminalBuild,
    /// Test command inside the authorized workspace sandbox.
    TerminalTest,
    /// Lint/format check inside the authorized workspace sandbox.
    TerminalLint,
    /// Destructive or mass-modification command (`rm`, `shred`, `dd`, `git reset --hard`, etc.).
    TerminalDestructive,
    /// Privilege escalation (`sudo`, `su`, `doas`, `pkexec`).
    TerminalSudo,
    /// Unclassified or shell-wrapped command requiring explicit approval.
    TerminalOther,
    /// Read-only local Git query (`status`, `diff`, `log`, `show`, `branch`).
    GitRead,
    /// Creating a Git commit.
    GitCommit,
    /// Pushing to a Git remote.
    GitPush,
    /// Public network access.
    NetworkAccess,
    /// Local MCP tool invocation (evaluated independently of workspace trust).
    McpToolCall,
}

impl OperationCategory {
    /// Stable audit label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FilesystemReadInsideWorkspace => "fs_read_workspace",
            Self::FilesystemWriteInsideWorkspace => "fs_write_workspace",
            Self::FilesystemOutsideWorkspace => "fs_outside_workspace",
            Self::GitMetadataWrite => "git_metadata_write",
            Self::UnixSocketAccess => "unix_socket_access",
            Self::PersonalCredentialAccess => "personal_credential_access",
            Self::TerminalBuild => "terminal_build",
            Self::TerminalTest => "terminal_test",
            Self::TerminalLint => "terminal_lint",
            Self::TerminalDestructive => "terminal_destructive",
            Self::TerminalSudo => "terminal_sudo",
            Self::TerminalOther => "terminal_other",
            Self::GitRead => "git_read",
            Self::GitCommit => "git_commit",
            Self::GitPush => "git_push",
            Self::NetworkAccess => "network_access",
            Self::McpToolCall => "mcp_tool_call",
        }
    }
}

fn is_public_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_documentation()
        || a == 0
        || a >= 240
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (18..=19).contains(&b)))
}

/// Checks the initial HTTP(S) URL lexically, without DNS or redirect resolution.
///
/// Private, local, reserved, or ambiguous IP literals and URL credentials are denied.
#[must_use]
pub fn is_public_network_url(target: &str) -> bool {
    use std::net::IpAddr;
    use url::{Host, Url};

    if target.trim() != target || target.chars().any(char::is_control) {
        return false;
    }
    let Ok(url) = Url::parse(target) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || !target.contains("://")
    {
        return false;
    }
    match url.host() {
        Some(Host::Domain(domain)) => {
            let domain = domain.trim_end_matches('.');
            domain.contains('.')
                && ![
                    "localhost",
                    "local",
                    "internal",
                    "localdomain",
                    "lan",
                    "home.arpa",
                ]
                .iter()
                .any(|suffix| {
                    domain == *suffix
                        || domain
                            .strip_suffix(suffix)
                            .is_some_and(|s| s.ends_with('.'))
                })
        }
        Some(Host::Ipv4(ip)) => is_public_ipv4(ip),
        Some(Host::Ipv6(ip)) => {
            if let IpAddr::V4(v4) = IpAddr::V6(ip).to_canonical() {
                return is_public_ipv4(v4);
            }
            let [first, second, ..] = ip.segments();
            // Global unicast (2000::/3), excluding IETF protocol assignments (2001:0000::/23),
            // documentation (2001:0db8::/32), and 6to4 relay (2002::/16).
            (first & 0xe000 == 0x2000)
                && !(first == 0x2001 && (second <= 0x001f || second == 0x0db8) || first == 0x2002)
        }
        None => false,
    }
}

/// Returns `scheme://host[:port]` for a validated public HTTP(S) URL, omitting
/// credentials, path, query string, and fragment. Returns `None` for non-URL
/// targets (such as search queries) or rejected URLs.
#[must_use]
pub fn redact_network_target(target: &str) -> Option<String> {
    if !is_public_network_url(target) {
        return None;
    }
    let url = url::Url::parse(target).ok()?;
    let host = url.host_str()?;
    Some(match url.port() {
        Some(port) => format!("{}://{host}:{port}", url.scheme()),
        None => format!("{}://{host}", url.scheme()),
    })
}
