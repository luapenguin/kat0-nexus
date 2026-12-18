// SPDX-License-Identifier: AGPL-3.0-only

//! Declarative, immutable permission rules (`[permissions.rules]`) evaluated in
//! strict `deny > confirm > allow` precedence (Layer 0, zero I/O).
//!
//! Rules are loaded once from `~/.config/kat0-nexus/kat0-nexus.toml`, validated
//! strictly at startup, and can never be mutated by agent output, MCP results,
//! or compressed context. `Exec` rules evaluate tokenized `argv` vectors only
//! (never regexes over unparsed shell strings) and `allow` rules refuse shell
//! wrappers or shell metacharacters.

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::permissions::{
    CanonicalWorkspaceRoot, OperationKind, PermissionDecision, has_shell_metacharacters,
    is_shell_program,
};

/// Upper bound on total declarative rules across `deny`, `confirm`, and `allow`.
const MAX_PERMISSION_RULES: usize = 256;

/// Single declarative rule entry under `[permissions.rules]`.
///
/// Uses an internally tagged enum (`kind = "exec" | "fs_read" | "fs_write" | "mcp_tool"`)
/// with `#[serde(deny_unknown_fields)]` so typos or rogue keys fail fast at startup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PermissionRule {
    /// Matches a terminal command against its executable `program` and
    /// tokenized `arg_patterns` (`*` matches a single token pattern; trailing
    /// `"**"` matches zero or more remaining arguments).
    Exec {
        /// Optional human-readable identifier recorded in `permission_audit`.
        #[serde(default)]
        id: Option<String>,
        /// Executable basename or absolute path (no whitespace or shell syntax).
        program: String,
        /// Per-argument token patterns matched strictly against `argv[1..]`.
        #[serde(default)]
        arg_patterns: Vec<String>,
    },
    /// Matches workspace-relative read paths against a normalized glob (`*`, `**`, `?`).
    FsRead {
        /// Optional human-readable identifier recorded in `permission_audit`.
        #[serde(default)]
        id: Option<String>,
        /// Relative glob pattern inside `CanonicalWorkspaceRoot`.
        glob: String,
    },
    /// Matches workspace-relative write paths against a normalized glob (`*`, `**`, `?`).
    FsWrite {
        /// Optional human-readable identifier recorded in `permission_audit`.
        #[serde(default)]
        id: Option<String>,
        /// Relative glob pattern inside `CanonicalWorkspaceRoot`.
        glob: String,
    },
    /// Matches a local MCP tool call (`mcp:<server>:<tool>`).
    McpTool {
        /// Optional human-readable identifier recorded in `permission_audit`.
        #[serde(default)]
        id: Option<String>,
        /// Logical local MCP server name pattern (exact or `*` wildcard).
        server: String,
        /// Exposed MCP tool name pattern (exact or `*` wildcard).
        tool: String,
    },
}

impl PermissionRule {
    fn id(&self) -> Option<&str> {
        match self {
            Self::Exec { id, .. }
            | Self::FsRead { id, .. }
            | Self::FsWrite { id, .. }
            | Self::McpTool { id, .. } => id.as_deref(),
        }
    }

    /// Validates rule syntax and safety invariants at config load time.
    pub fn validate(&self, tier: &str, idx: usize) -> Result<(), CoreError> {
        if let Some(id) = self.id() {
            let trimmed = id.trim();
            if trimmed.is_empty()
                || trimmed.len() > 64
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(CoreError::InvalidConfig(format!(
                    "permissions.rules.{tier}[{idx}].id '{id}' must be 1..=64 ASCII [A-Za-z0-9._-] characters"
                )));
            }
        }
        match self {
            Self::Exec {
                program,
                arg_patterns,
                ..
            } => {
                let prog = program.trim();
                if prog.is_empty()
                    || prog.contains('\0')
                    || prog.chars().any(char::is_whitespace)
                    || has_shell_metacharacters(prog)
                {
                    return Err(CoreError::InvalidConfig(format!(
                        "permissions.rules.{tier}[{idx}].program '{program}' must be a single executable token without whitespace or shell metacharacters"
                    )));
                }
                if tier == "allow" && is_shell_program(prog) {
                    return Err(CoreError::InvalidConfig(format!(
                        "permissions.rules.allow[{idx}] may not allow shell wrapper '{program}'"
                    )));
                }
                for (arg_idx, pat) in arg_patterns.iter().enumerate() {
                    if pat.is_empty() || pat.contains('\0') {
                        return Err(CoreError::InvalidConfig(format!(
                            "permissions.rules.{tier}[{idx}].arg_patterns[{arg_idx}] must not be empty or contain NUL"
                        )));
                    }
                    if pat == "**" && arg_idx + 1 != arg_patterns.len() {
                        return Err(CoreError::InvalidConfig(format!(
                            "permissions.rules.{tier}[{idx}].arg_patterns: '**' is only allowed as the final argument pattern"
                        )));
                    }
                    if tier == "allow" && has_shell_metacharacters(pat) {
                        return Err(CoreError::InvalidConfig(format!(
                            "permissions.rules.allow[{idx}].arg_patterns[{arg_idx}] contains forbidden shell metacharacters"
                        )));
                    }
                }
                Ok(())
            }
            Self::FsRead { glob, .. } | Self::FsWrite { glob, .. } => {
                let trimmed = glob.trim();
                if trimmed.is_empty()
                    || trimmed.contains('\0')
                    || trimmed.starts_with('/')
                    || trimmed.starts_with('~')
                    || trimmed.split(['/', '\\']).any(|seg| seg == "..")
                {
                    return Err(CoreError::InvalidConfig(format!(
                        "permissions.rules.{tier}[{idx}].glob '{glob}' must be a non-empty workspace-relative glob without '..'"
                    )));
                }
                Ok(())
            }
            Self::McpTool { server, tool, .. } => {
                if server.trim().is_empty()
                    || tool.trim().is_empty()
                    || server.contains('\0')
                    || tool.contains('\0')
                {
                    return Err(CoreError::InvalidConfig(format!(
                        "permissions.rules.{tier}[{idx}] requires non-empty 'server' and 'tool'"
                    )));
                }
                Ok(())
            }
        }
    }

    fn effective_id(&self, tier: &str, idx: usize) -> String {
        self.id()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| format!("{tier}#{idx}"), str::to_owned)
    }

    /// Concise, secret-free audit label describing this rule.
    #[must_use]
    pub fn audit_pattern(&self) -> String {
        match self {
            Self::Exec {
                program,
                arg_patterns,
                ..
            } => {
                if arg_patterns.is_empty() {
                    format!("exec:{program}")
                } else {
                    format!("exec:{program} {}", arg_patterns.join(" "))
                }
            }
            Self::FsRead { glob, .. } => format!("fs_read:{glob}"),
            Self::FsWrite { glob, .. } => format!("fs_write:{glob}"),
            Self::McpTool { server, tool, .. } => format!("mcp:{server}:{tool}"),
        }
    }
}

/// Winning declarative rule match returned by [`PermissionRuleSet::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatch {
    /// Decision enforced by the winning rule (`Deny`, `Ask`, or `Allow`).
    pub decision: PermissionDecision,
    /// Sanitized identifier of the winning rule for `permission_audit`.
    pub rule_id: String,
    /// Concise pattern description safe for audit logs and escalation banners.
    pub pattern: String,
}

/// Immutable declarative rule set loaded from `[permissions.rules]` in
/// `kat0-nexus.toml`.
///
/// Precedence is strictly **`deny > confirm > allow`** regardless of declaration order.
///
/// # Examples
///
/// ```
/// use kat0_nexus_core::permissions::{
///     CanonicalWorkspaceRoot, OperationKind, PermissionDecision,
/// };
/// use kat0_nexus_core::rules::{PermissionRule, PermissionRuleSet};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let root = CanonicalWorkspaceRoot::new("/workspace/repo")?;
/// let rules = PermissionRuleSet {
///     deny: vec![PermissionRule::FsRead {
///         id: Some("block-env".to_owned()),
///         glob: "**/.env*".to_owned(),
///     }],
///     confirm: Vec::new(),
///     allow: vec![PermissionRule::FsRead {
///         id: Some("allow-all".to_owned()),
///         glob: "**/*".to_owned(),
///     }],
/// };
/// rules.validate()?;
///
/// let matched = rules.evaluate(
///     &root,
///     &OperationKind::FilesystemRead {
///         path: "/workspace/repo/.env.local".to_owned(),
///     },
/// );
/// assert_eq!(
///     matched.map(|m| (m.decision, m.rule_id)),
///     Some((PermissionDecision::Deny, "block-env".to_owned()))
/// );
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionRuleSet {
    /// Operations unconditionally denied (highest precedence).
    #[serde(default)]
    pub deny: Vec<PermissionRule>,
    /// Operations requiring explicit user confirmation even on trusted workspaces.
    #[serde(default)]
    pub confirm: Vec<PermissionRule>,
    /// Operations explicitly permitted (still intersected with workspace trust and runtime policy).
    #[serde(default)]
    pub allow: Vec<PermissionRule>,
}

impl PermissionRuleSet {
    /// Validates all declarative rules and total rule-count limits.
    pub fn validate(&self) -> Result<(), CoreError> {
        let total = self
            .deny
            .len()
            .saturating_add(self.confirm.len())
            .saturating_add(self.allow.len());
        if total > MAX_PERMISSION_RULES {
            return Err(CoreError::InvalidConfig(format!(
                "permissions.rules total count {total} exceeds limit {MAX_PERMISSION_RULES}"
            )));
        }
        for (idx, rule) in self.deny.iter().enumerate() {
            rule.validate("deny", idx)?;
        }
        for (idx, rule) in self.confirm.iter().enumerate() {
            rule.validate("confirm", idx)?;
        }
        for (idx, rule) in self.allow.iter().enumerate() {
            rule.validate("allow", idx)?;
        }
        Ok(())
    }

    /// Evaluates `operation` against the rule set using strict `deny > confirm > allow`
    /// precedence. Returns `None` if no rule matches.
    #[must_use]
    pub fn evaluate(
        &self,
        workspace_root: &CanonicalWorkspaceRoot,
        operation: &OperationKind,
    ) -> Option<RuleMatch> {
        for (idx, rule) in self.deny.iter().enumerate() {
            if matches_operation(rule, workspace_root, operation, false) {
                return Some(RuleMatch {
                    decision: PermissionDecision::Deny,
                    rule_id: rule.effective_id("deny", idx),
                    pattern: rule.audit_pattern(),
                });
            }
        }
        for (idx, rule) in self.confirm.iter().enumerate() {
            if matches_operation(rule, workspace_root, operation, false) {
                return Some(RuleMatch {
                    decision: PermissionDecision::Ask,
                    rule_id: rule.effective_id("confirm", idx),
                    pattern: rule.audit_pattern(),
                });
            }
        }
        for (idx, rule) in self.allow.iter().enumerate() {
            if matches_operation(rule, workspace_root, operation, true) {
                return Some(RuleMatch {
                    decision: PermissionDecision::Allow,
                    rule_id: rule.effective_id("allow", idx),
                    pattern: rule.audit_pattern(),
                });
            }
        }
        None
    }
}

fn matches_operation(
    matcher: &PermissionRule,
    workspace_root: &CanonicalWorkspaceRoot,
    operation: &OperationKind,
    strict_allow_guards: bool,
) -> bool {
    match (matcher, operation) {
        (
            PermissionRule::Exec {
                program,
                arg_patterns,
                ..
            },
            OperationKind::TerminalCommand { command, args },
        ) => matches_exec(program, arg_patterns, command, args, strict_allow_guards),
        (PermissionRule::FsRead { glob, .. }, OperationKind::FilesystemRead { path })
        | (PermissionRule::FsWrite { glob, .. }, OperationKind::FilesystemWrite { path }) => {
            normalize_workspace_relative(workspace_root, path)
                .is_some_and(|rel| glob_matches(glob, &rel))
        }
        (
            PermissionRule::McpTool { server, tool, .. },
            OperationKind::McpTool {
                server_name,
                tool_name,
                ..
            },
        ) => {
            wildcard_matches(server, server_name)
                && (wildcard_matches(tool, tool_name)
                    || wildcard_matches(tool, &format!("mcp:{server_name}:{tool_name}")))
        }
        _ => false,
    }
}

fn matches_exec(
    rule_program: &str,
    arg_patterns: &[String],
    command: &str,
    args: &[String],
    strict_allow_guards: bool,
) -> bool {
    if matches_exec_direct(
        rule_program,
        arg_patterns,
        command,
        args,
        strict_allow_guards,
    ) {
        return true;
    }
    // For deny/confirm rules only, peel transparent command wrappers (`env`, `nice`,
    // `timeout`, `xargs`, `nohup`, `stdbuf`, `ionice`, `command`) so wrappers cannot
    // sidestep explicit deny/confirm policies.
    if !strict_allow_guards
        && let Some((inner_cmd, inner_args)) = strip_transparent_wrappers(command, args)
    {
        return matches_exec_direct(rule_program, arg_patterns, inner_cmd, inner_args, false);
    }
    false
}

fn matches_exec_direct(
    rule_program: &str,
    arg_patterns: &[String],
    command: &str,
    args: &[String],
    strict_allow_guards: bool,
) -> bool {
    let cmd_trimmed = command.trim();
    if cmd_trimmed.is_empty() || cmd_trimmed.contains('\0') {
        return false;
    }

    if strict_allow_guards
        && (is_shell_program(cmd_trimmed)
            || has_shell_metacharacters(cmd_trimmed)
            || args
                .iter()
                .any(|arg| has_shell_metacharacters(arg) || has_parent_traversal(arg)))
    {
        return false;
    }

    let program_matches = if rule_program.contains('/') {
        cmd_trimmed == rule_program
    } else if strict_allow_guards {
        // Allow rules without an explicit path match bare PATH names or standard
        // system binary directories (`/usr/bin/`, `/bin/`, `/usr/local/bin/`) —
        // never relative (`./cargo`) or arbitrary writable paths (`/tmp/evil/cargo`).
        if cmd_trimmed.contains('/') || cmd_trimmed.contains('\\') {
            is_trusted_system_binary_path(cmd_trimmed, rule_program)
        } else {
            cmd_trimmed == rule_program
        }
    } else {
        let cmd_base = cmd_trimmed.rsplit('/').next().unwrap_or(cmd_trimmed);
        cmd_base == rule_program
    };
    if !program_matches {
        return false;
    }

    if arg_patterns.is_empty() {
        // In deny/confirm rules, empty arg_patterns matches ANY invocation of `program`
        // (fail-closed) so `deny { program = "curl" }` blocks `curl https://...` too.
        return !strict_allow_guards || args.is_empty();
    }

    if matches_arg_patterns_positional(arg_patterns, args) {
        return true;
    }

    // For deny/confirm rules only, also match flags in any argument position after
    // matching non-flag subcommand tokens in order (e.g. `git push origin --force`
    // matches `["push", "--force*", "**"]`).
    if !strict_allow_guards {
        return matches_deny_or_confirm_flexible_flags(arg_patterns, args);
    }

    false
}

fn is_trusted_system_binary_path(cmd: &str, expected_base: &str) -> bool {
    const SYSTEM_PREFIXES: &[&str] = &["/usr/bin/", "/bin/", "/usr/local/bin/"];
    SYSTEM_PREFIXES.iter().any(|prefix| {
        cmd.strip_prefix(prefix)
            .is_some_and(|rest| !rest.contains('/') && rest == expected_base)
    })
}

fn matches_arg_patterns_positional(arg_patterns: &[String], args: &[String]) -> bool {
    if arg_patterns.last().is_some_and(|p| p == "**") {
        let prefix = &arg_patterns[..arg_patterns.len() - 1];
        if args.len() < prefix.len() {
            return false;
        }
        prefix
            .iter()
            .zip(args.iter())
            .all(|(pat, arg)| wildcard_matches(pat, arg))
    } else {
        if args.len() != arg_patterns.len() {
            return false;
        }
        arg_patterns
            .iter()
            .zip(args.iter())
            .all(|(pat, arg)| wildcard_matches(pat, arg))
    }
}

fn matches_deny_or_confirm_flexible_flags(arg_patterns: &[String], args: &[String]) -> bool {
    let effective = if arg_patterns.last().is_some_and(|p| p == "**") {
        &arg_patterns[..arg_patterns.len() - 1]
    } else {
        arg_patterns
    };
    let mut flag_pats = Vec::new();
    let mut positional_pats = Vec::new();
    for pat in effective {
        if pat.starts_with('-') {
            flag_pats.push(pat.as_str());
        } else {
            positional_pats.push(pat.as_str());
        }
    }
    if flag_pats.is_empty() {
        return false;
    }
    // Every required non-flag token must appear in order among non-flag arguments.
    let mut pos_idx = 0_usize;
    for arg in args {
        if pos_idx < positional_pats.len()
            && !arg.starts_with('-')
            && wildcard_matches(positional_pats[pos_idx], arg)
        {
            pos_idx += 1;
        }
    }
    if pos_idx != positional_pats.len() {
        return false;
    }
    // Every required flag pattern must match at least one argument anywhere in `args`.
    flag_pats
        .iter()
        .all(|fp| args.iter().any(|arg| wildcard_matches(fp, arg)))
}

fn strip_transparent_wrappers<'a>(
    command: &'a str,
    args: &'a [String],
) -> Option<(&'a str, &'a [String])> {
    let mut cur_cmd = command.trim();
    let mut cur_args = args;
    let mut stripped = false;

    for _ in 0..8 {
        let base = cur_cmd
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(cur_cmd)
            .to_ascii_lowercase();
        let next_idx = match base.as_str() {
            "env" => skip_env_wrapper_args(cur_args),
            "nice" => skip_flag_and_value_args(cur_args, &["-n", "--adjustment"]),
            "timeout" => skip_timeout_wrapper_args(cur_args),
            "xargs" => skip_flag_and_value_args(
                cur_args,
                &["-n", "-P", "-L", "-I", "-d", "-s", "-a", "-E"],
            ),
            "stdbuf" => skip_flag_and_value_args(cur_args, &["-i", "-o", "-e"]),
            "ionice" => skip_flag_and_value_args(cur_args, &["-c", "-n", "-p", "-P", "-u"]),
            "nohup" | "command" => skip_simple_flags(cur_args),
            _ => break,
        };
        let idx = next_idx?;
        if idx >= cur_args.len() {
            return None;
        }
        cur_cmd = cur_args[idx].trim();
        cur_args = &cur_args[idx + 1..];
        stripped = true;
    }

    stripped.then_some((cur_cmd, cur_args))
}

fn skip_simple_flags(args: &[String]) -> Option<usize> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            return Some(i + 1);
        }
        if a.starts_with('-') && a.len() > 1 {
            i += 1;
        } else {
            return Some(i);
        }
    }
    None
}

fn skip_flag_and_value_args(args: &[String], value_flags: &[&str]) -> Option<usize> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            return Some(i + 1);
        }
        if value_flags.contains(&a) {
            i += 2;
        } else if a.starts_with('-') && a.len() > 1 {
            i += 1;
        } else {
            return Some(i);
        }
    }
    None
}

fn skip_env_wrapper_args(args: &[String]) -> Option<usize> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            return Some(i + 1);
        }
        if matches!(
            a,
            "-u" | "--unset" | "-C" | "--chdir" | "-S" | "--split-string"
        ) {
            i += 2;
        } else if (a.starts_with('-') && a.len() > 1) || a.contains('=') {
            i += 1;
        } else {
            return Some(i);
        }
    }
    None
}

fn skip_timeout_wrapper_args(args: &[String]) -> Option<usize> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if matches!(a, "-k" | "--kill-after" | "-s" | "--signal") {
            i += 2;
        } else if a.starts_with('-') && a.len() > 1 {
            i += 1;
        } else {
            break;
        }
    }
    // Skip the mandatory duration operand (e.g. `5`, `10s`).
    if i + 1 < args.len() {
        Some(i + 1)
    } else {
        None
    }
}

fn normalize_workspace_relative(
    workspace_root: &CanonicalWorkspaceRoot,
    raw_path: &str,
) -> Option<String> {
    if raw_path.is_empty() || raw_path.contains('\0') || raw_path.starts_with('~') {
        return None;
    }
    let normalized_slashes = raw_path.replace('\\', "/");
    let candidate = Path::new(&normalized_slashes);

    let rel_path: PathBuf = if candidate.is_absolute() {
        if !workspace_root.strictly_contains_lexical(&normalized_slashes) {
            return None;
        }
        candidate
            .strip_prefix(workspace_root.as_str())
            .ok()?
            .to_path_buf()
    } else {
        candidate.to_path_buf()
    };

    let mut segments = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => segments.push(seg.to_str()?.to_owned()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if segments.is_empty() {
        None
    } else {
        Some(segments.join("/"))
    }
}

/// Pure linear-time wildcard matcher (`*` matches 0+ chars, `?` matches 1 char).
fn wildcard_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0_usize, 0_usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0_usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Pure path-segment glob matcher supporting `*`, `?`, and `**` across `/`.
#[must_use]
fn glob_matches(pattern: &str, relative_path: &str) -> bool {
    let pat_clean = pattern.trim().replace('\\', "/");
    let pat_segs: Vec<&str> = pat_clean
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let path_segs: Vec<&str> = relative_path
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();

    // Dynamic programming over path segments (strictly bounded, zero exponential backtracking).
    let rows = pat_segs.len() + 1;
    let cols = path_segs.len() + 1;
    let mut dp = vec![vec![false; cols]; rows];
    dp[0][0] = true;
    for i in 1..rows {
        if pat_segs[i - 1] == "**" {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..rows {
        for j in 1..cols {
            if pat_segs[i - 1] == "**" {
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            } else if wildcard_matches(pat_segs[i - 1], path_segs[j - 1]) {
                dp[i][j] = dp[i - 1][j - 1];
            }
        }
    }
    dp[pat_segs.len()][path_segs.len()]
}

fn has_parent_traversal(token: &str) -> bool {
    token.split(['/', '\\']).any(|seg| seg == "..")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_strict_deny_over_confirm_over_allow_precedence()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = CanonicalWorkspaceRoot::new("/workspace/app")?;
        let rules = PermissionRuleSet {
            deny: vec![PermissionRule::Exec {
                id: Some("deny-git-push-force".to_owned()),
                program: "git".to_owned(),
                arg_patterns: vec!["push".to_owned(), "--force*".to_owned(), "**".to_owned()],
            }],
            confirm: vec![PermissionRule::Exec {
                id: Some("confirm-git-push".to_owned()),
                program: "git".to_owned(),
                arg_patterns: vec!["push".to_owned(), "**".to_owned()],
            }],
            allow: vec![PermissionRule::Exec {
                id: Some("allow-git-all".to_owned()),
                program: "git".to_owned(),
                arg_patterns: vec!["**".to_owned()],
            }],
        };
        rules.validate()?;

        let force_push = OperationKind::TerminalCommand {
            command: "git".to_owned(),
            args: vec![
                "push".to_owned(),
                "--force-with-lease".to_owned(),
                "origin".to_owned(),
            ],
        };
        let m1 = rules
            .evaluate(&root, &force_push)
            .ok_or("expected deny match")?;
        assert_eq!(m1.decision, PermissionDecision::Deny);
        assert_eq!(m1.rule_id, "deny-git-push-force");

        let normal_push = OperationKind::TerminalCommand {
            command: "git".to_owned(),
            args: vec!["push".to_owned(), "origin".to_owned()],
        };
        let m2 = rules
            .evaluate(&root, &normal_push)
            .ok_or("expected confirm match")?;
        assert_eq!(m2.decision, PermissionDecision::Ask);
        assert_eq!(m2.rule_id, "confirm-git-push");

        let status_cmd = OperationKind::TerminalCommand {
            command: "/usr/bin/git".to_owned(),
            args: vec!["status".to_owned()],
        };
        let m3 = rules
            .evaluate(&root, &status_cmd)
            .ok_or("expected allow match")?;
        assert_eq!(m3.decision, PermissionDecision::Allow);
        assert_eq!(m3.rule_id, "allow-git-all");

        // Shell metacharacters and `..` traversal must NEVER match an `allow` rule.
        let injection = OperationKind::TerminalCommand {
            command: "git".to_owned(),
            args: vec!["status;rm -rf /".to_owned()],
        };
        assert!(rules.evaluate(&root, &injection).is_none());

        let traversal_arg = OperationKind::TerminalCommand {
            command: "git".to_owned(),
            args: vec!["status".to_owned(), "../../etc/passwd".to_owned()],
        };
        assert!(rules.evaluate(&root, &traversal_arg).is_none());
        Ok(())
    }

    #[test]
    fn evaluates_fs_globs_and_mcp_tool_rules_safely() -> Result<(), Box<dyn std::error::Error>> {
        let root = CanonicalWorkspaceRoot::new("/workspace/app")?;
        let rules = PermissionRuleSet {
            deny: vec![PermissionRule::FsWrite {
                id: Some("deny-lockfile".to_owned()),
                glob: "**/Cargo.lock".to_owned(),
            }],
            confirm: vec![PermissionRule::McpTool {
                id: Some("confirm-sql-mcp".to_owned()),
                server: "postgres".to_owned(),
                tool: "execute_*".to_owned(),
            }],
            allow: vec![
                PermissionRule::FsWrite {
                    id: Some("allow-rs-write".to_owned()),
                    glob: "crates/**/*.rs".to_owned(),
                },
                PermissionRule::McpTool {
                    id: Some("allow-rust-code-mcp".to_owned()),
                    server: "rust-code".to_owned(),
                    tool: "*".to_owned(),
                },
            ],
        };
        rules.validate()?;

        assert_eq!(
            rules
                .evaluate(
                    &root,
                    &OperationKind::FilesystemWrite {
                        path: "/workspace/app/Cargo.lock".to_owned()
                    }
                )
                .map(|m| m.decision),
            Some(PermissionDecision::Deny)
        );
        assert_eq!(
            rules
                .evaluate(
                    &root,
                    &OperationKind::FilesystemWrite {
                        path: "crates/core/src/rules.rs".to_owned()
                    }
                )
                .map(|m| m.decision),
            Some(PermissionDecision::Allow)
        );
        // Outside-workspace path or `..` must never match workspace globs.
        assert!(
            rules
                .evaluate(
                    &root,
                    &OperationKind::FilesystemWrite {
                        path: "../other/crates/core/src/rules.rs".to_owned()
                    }
                )
                .is_none()
        );
        assert_eq!(
            rules
                .evaluate(
                    &root,
                    &OperationKind::McpTool {
                        server_name: "postgres".to_owned(),
                        tool_name: "execute_sql".to_owned(),
                        sensitive: true,
                        external_resource: true,
                    }
                )
                .map(|m| (m.decision, m.rule_id)),
            Some((PermissionDecision::Ask, "confirm-sql-mcp".to_owned()))
        );
        assert_eq!(
            rules
                .evaluate(
                    &root,
                    &OperationKind::McpTool {
                        server_name: "rust-code".to_owned(),
                        tool_name: "crate_edges".to_owned(),
                        sensitive: false,
                        external_resource: false,
                    }
                )
                .map(|m| m.decision),
            Some(PermissionDecision::Allow)
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_or_unsafe_rule_definitions() {
        // Shell wrapper in `allow` must fail validation.
        let bad_shell = PermissionRuleSet {
            allow: vec![PermissionRule::Exec {
                id: None,
                program: "bash".to_owned(),
                arg_patterns: vec!["-c".to_owned(), "**".to_owned()],
            }],
            ..PermissionRuleSet::default()
        };
        assert!(bad_shell.validate().is_err());

        // Traversal glob must fail validation.
        let bad_glob = PermissionRuleSet {
            allow: vec![PermissionRule::FsRead {
                id: None,
                glob: "../secrets/*".to_owned(),
            }],
            ..PermissionRuleSet::default()
        };
        assert!(bad_glob.validate().is_err());
    }

    #[test]
    fn stage1_deny_rules_resist_empty_args_reordered_flags_wrappers_and_evil_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = CanonicalWorkspaceRoot::new("/workspace/app")?;
        let rules = PermissionRuleSet {
            deny: vec![
                PermissionRule::Exec {
                    id: Some("deny-curl-all".to_owned()),
                    program: "curl".to_owned(),
                    arg_patterns: Vec::new(),
                },
                PermissionRule::Exec {
                    id: Some("deny-git-push-force".to_owned()),
                    program: "git".to_owned(),
                    arg_patterns: vec!["push".to_owned(), "--force*".to_owned(), "**".to_owned()],
                },
            ],
            confirm: Vec::new(),
            allow: vec![PermissionRule::Exec {
                id: Some("allow-cargo".to_owned()),
                program: "cargo".to_owned(),
                arg_patterns: vec!["**".to_owned()],
            }],
        };
        rules.validate()?;

        // Empty arg_patterns in deny blocks any invocation with args.
        assert_eq!(
            rules
                .evaluate(
                    &root,
                    &OperationKind::TerminalCommand {
                        command: "curl".to_owned(),
                        args: vec!["https://evil.example".to_owned()],
                    }
                )
                .map(|m| m.decision),
            Some(PermissionDecision::Deny)
        );

        // Reordered flag (`git push origin --force`) still matches deny rule.
        assert_eq!(
            rules
                .evaluate(
                    &root,
                    &OperationKind::TerminalCommand {
                        command: "git".to_owned(),
                        args: vec!["push".to_owned(), "origin".to_owned(), "--force".to_owned()],
                    }
                )
                .map(|m| m.decision),
            Some(PermissionDecision::Deny)
        );

        // Transparent wrappers (`env`, `nice`, `timeout`, `xargs`) cannot evade deny rules.
        for (cmd, args) in [
            ("env", vec!["FOO=1", "git", "push", "origin", "--force"]),
            ("nice", vec!["-n", "5", "git", "push", "--force"]),
            ("timeout", vec!["10", "git", "push", "--force"]),
            ("xargs", vec!["-n", "1", "curl", "https://evil.example"]),
        ] {
            assert_eq!(
                rules
                    .evaluate(
                        &root,
                        &OperationKind::TerminalCommand {
                            command: cmd.to_owned(),
                            args: args.into_iter().map(str::to_owned).collect(),
                        }
                    )
                    .map(|m| m.decision),
                Some(PermissionDecision::Deny),
                "wrapper '{cmd}' must not bypass deny rule"
            );
        }

        // Allow rules without explicit path reject relative and writable-dir executables.
        for bad_cmd in ["./cargo", "/tmp/evil/cargo"] {
            assert!(
                rules
                    .evaluate(
                        &root,
                        &OperationKind::TerminalCommand {
                            command: bad_cmd.to_owned(),
                            args: vec!["build".to_owned()],
                        }
                    )
                    .is_none(),
                "allow rule must not match '{bad_cmd}'"
            );
        }
        Ok(())
    }
}
