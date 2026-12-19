// SPDX-License-Identifier: AGPL-3.0-only

//! Canonical workspace roots and protected path checks.

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// Validated canonical workspace root string (normalized by the caller).
///
/// # Examples
///
/// ```
/// use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let root = CanonicalWorkspaceRoot::new("/workspace/project/")?;
/// assert_eq!(root.as_str(), "/workspace/project");
/// assert!(root.strictly_contains_lexical("/workspace/project/src/lib.rs"));
/// assert!(!root.strictly_contains_lexical("/workspace/project2/src/lib.rs"));
/// assert!(!root.strictly_contains_lexical("/workspace/project/../secret"));
/// assert!(CanonicalWorkspaceRoot::new("relative/path").is_err());
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CanonicalWorkspaceRoot(String);

impl CanonicalWorkspaceRoot {
    /// Wraps an already-canonicalized absolute path string, rejecting empty
    /// values, null bytes, or relative traversal components.
    pub fn new(canonical_path: impl Into<String>) -> Result<Self, CoreError> {
        let mut path = canonical_path.into();
        if path.is_empty() || path.contains('\0') {
            return Err(CoreError::InvalidPath(
                "workspace root must be non-empty and contain no NUL bytes".to_owned(),
            ));
        }
        if !path.starts_with('/') {
            return Err(CoreError::InvalidPath(
                "workspace root must be a canonical absolute path".to_owned(),
            ));
        }
        if path.split('/').any(|segment| segment == "..") {
            return Err(CoreError::InvalidPath(
                "workspace root must not contain '..' segments".to_owned(),
            ));
        }
        while path.len() > 1 && path.ends_with('/') {
            path.pop();
        }
        Ok(Self(path))
    }

    /// Returns the canonical path string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` strictly when `candidate_path` equals this root or lies
    /// within a subdirectory of this root (rejecting sibling prefixes like
    /// `/workspace/app2` for `/workspace/app` and rejecting `..` traversal).
    #[must_use]
    pub fn strictly_contains_lexical(&self, candidate_path: &str) -> bool {
        if candidate_path.is_empty() || candidate_path.contains('\0') {
            return false;
        }
        if candidate_path.split('/').any(|seg| seg == "..") {
            return false;
        }
        let normalized = if candidate_path.len() > 1 {
            candidate_path.trim_end_matches('/')
        } else {
            candidate_path
        };
        if self.0 == "/" {
            return normalized.starts_with('/');
        }
        if normalized == self.0 {
            return true;
        }
        normalized
            .strip_prefix(&self.0)
            .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// Hard upper bound on additional workspace roots attached to a single ACP
/// session alongside its primary `cwd` (see ADR-0008).
pub const MAX_ADDITIONAL_ROOTS: usize = 8;

/// Multi-root workspace scope bound to an ACP session: one primary canonical
/// root (`cwd`) plus up to [`MAX_ADDITIONAL_ROOTS`] explicitly validated
/// additional canonical roots.
///
/// Security invariant: trust is **never** inherited from `primary` to any entry
/// in `additional`. Each root requires its own independent explicit trust in
/// `WorkspacePermissionManager`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceRootSet {
    primary: CanonicalWorkspaceRoot,
    additional: Vec<CanonicalWorkspaceRoot>,
}

impl WorkspaceRootSet {
    /// Constructs a validated [`WorkspaceRootSet`], deduplicating `additional`
    /// while preserving order, omitting entries identical to `primary`, and
    /// rejecting more than [`MAX_ADDITIONAL_ROOTS`] unique additional roots.
    pub fn new(
        primary: CanonicalWorkspaceRoot,
        additional: Vec<CanonicalWorkspaceRoot>,
    ) -> Result<Self, CoreError> {
        let mut deduped = Vec::new();
        for root in additional {
            if root == primary || deduped.contains(&root) {
                continue;
            }
            if deduped.len() >= MAX_ADDITIONAL_ROOTS {
                return Err(CoreError::InvalidPath(format!(
                    "additionalDirectories exceeds maximum of {MAX_ADDITIONAL_ROOTS} unique roots"
                )));
            }
            deduped.push(root);
        }
        Ok(Self {
            primary,
            additional: deduped,
        })
    }

    /// Constructs a single-root [`WorkspaceRootSet`] containing only `primary`.
    #[must_use]
    pub fn single(primary: CanonicalWorkspaceRoot) -> Self {
        Self {
            primary,
            additional: Vec::new(),
        }
    }

    /// Returns the primary canonical root (`cwd`).
    #[must_use]
    pub fn primary(&self) -> &CanonicalWorkspaceRoot {
        &self.primary
    }

    /// Returns the deduplicated additional canonical roots.
    #[must_use]
    pub fn additional(&self) -> &[CanonicalWorkspaceRoot] {
        &self.additional
    }

    /// Iterates over the primary root followed by every additional root.
    pub fn all_roots(&self) -> impl Iterator<Item = &CanonicalWorkspaceRoot> {
        std::iter::once(&self.primary).chain(self.additional.iter())
    }

    /// Returns `true` when `root` equals either the primary root or one of the
    /// additional roots.
    #[must_use]
    pub fn contains_root(&self, root: &CanonicalWorkspaceRoot) -> bool {
        self.all_roots().any(|r| r == root)
    }

    /// Resolves the most specific (longest-prefix) canonical root in this set
    /// that lexically contains `candidate_path`.
    ///
    /// Returns `None` if `candidate_path` lies outside every root in the set or
    /// contains `..` / NUL bytes.
    #[must_use]
    pub fn resolve_owning_root(&self, candidate_path: &str) -> Option<&CanonicalWorkspaceRoot> {
        self.all_roots()
            .filter(|root| root.strictly_contains_lexical(candidate_path))
            .max_by_key(|root| root.as_str().len())
    }

    /// Returns `true` strictly when every root in `child` is lexically
    /// contained within at least one root of `self` (`child ⊆ self`).
    ///
    /// Used to guarantee that a subagent can never widen its parent's workspace
    /// boundaries.
    #[must_use]
    pub fn contains_subset(&self, child: &Self) -> bool {
        child
            .all_roots()
            .all(|child_root| self.resolve_owning_root(child_root.as_str()).is_some())
    }
}

/// Validated linked Git worktree metadata pairing a canonical worktree root
/// with its strictly read-only resolved `gitdir` (`.../.git/worktrees/<name>`).
///
/// Never grants access to the parent repository's working tree and never allows
/// writes into `.git` metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkedGitWorktree {
    /// Canonical root directory of the linked worktree (`cwd`).
    pub worktree_root: CanonicalWorkspaceRoot,
    /// Canonical read-only Git admin directory (`.../.git/worktrees/<name>`).
    pub gitdir_readonly: CanonicalWorkspaceRoot,
}

/// Returns `true` when `path` targets a `.git` metadata directory or any file
/// inside it (such as `.git/hooks/pre-commit`, `.git/config`, or `.git` worktree
/// pointer files).
///
/// Used to unconditionally block delegated or mediated writes to Git metadata.
#[must_use]
pub fn targets_git_metadata(path: &str) -> bool {
    path.split(['/', '\\'])
        .any(|segment| segment.eq_ignore_ascii_case(".git"))
}

/// Returns `true` when `raw` references well-known personal credential paths
/// (`~/.ssh`, `~/.gnupg`, `~/.codex`, `~/.gemini`, `~/.aws`, `~/.kube`,
/// `~/.netrc`, `/etc/shadow`, `~/.config/kat0-nexus`, etc.).
#[must_use]
pub fn targets_personal_credentials(raw: &str) -> bool {
    let normalized = raw.to_ascii_lowercase();
    credential_path_components(&normalized)
        || normalized
            .split(|c: char| {
                c.is_whitespace()
                    || matches!(c, '=' | '\'' | '"' | ';' | '|' | '&' | '(' | ')' | '`')
            })
            .any(credential_path_components)
}

fn credential_path_components(path: &str) -> bool {
    let mut previous = "";
    let mut before_previous = "";
    for component in path
        .split(['/', '\\'])
        .filter(|part| !part.is_empty() && *part != ".")
    {
        if matches!(
            component,
            ".ssh"
                | ".gnupg"
                | ".aws"
                | ".kube"
                | ".codex"
                | ".gemini"
                | ".netrc"
                | ".npmrc"
                | "id_rsa"
                | "id_ed25519"
                | "credentials.json"
                | ".env"
                | "kat0-nexus.toml"
                | "kat0-nexus.db"
                | "kat0-nexus.db-wal"
                | "kat0-nexus.db-shm"
        ) || (component.starts_with(".env.")
            && !matches!(component, ".env.example" | ".env.sample" | ".env.template"))
            || component.ends_with(".pem")
            || component.ends_with(".key")
            || (previous == "etc" && matches!(component, "shadow" | "sudoers"))
            || (component == "kat0-nexus"
                && (previous == ".config"
                    || (before_previous == ".local" && previous == "share")
                    || (before_previous == "library" && previous == "application support")))
        {
            return true;
        }
        before_previous = previous;
        previous = component;
    }
    false
}

pub(super) fn looks_like_outside_path(workspace_root: &CanonicalWorkspaceRoot, arg: &str) -> bool {
    if path_token_is_outside(workspace_root, arg) {
        return true;
    }
    // Check flag=value forms (e.g. `--output=/home/u/.bashrc`, `--manifest-path=/other/Cargo.toml`).
    if let Some((_, val)) = arg.split_once('=') {
        let stripped = val.trim_matches(|c| c == '"' || c == '\'');
        if path_token_is_outside(workspace_root, stripped) {
            return true;
        }
    }
    // Check attached short-flag paths (e.g. `-C/other`, `-o/tmp/x`, `-f../etc`).
    if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 2 {
        let rest = &arg[2..];
        if path_token_is_outside(workspace_root, rest) {
            return true;
        }
    }
    false
}

fn path_token_is_outside(workspace_root: &CanonicalWorkspaceRoot, token: &str) -> bool {
    if token.starts_with('~') {
        return true;
    }
    if token.split(['/', '\\']).any(|seg| seg == "..") {
        return true;
    }
    if token.starts_with('/') && !workspace_root.strictly_contains_lexical(token) {
        return true;
    }
    false
}
