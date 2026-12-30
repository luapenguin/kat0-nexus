// SPDX-License-Identifier: AGPL-3.0-only

//! Canonical workspace roots and protected path checks.

use std::borrow::Cow;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

use super::StepOutputScope;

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
    /// Maximum number of entries in an ancestor chain, including the path and `/`.
    pub const MAX_ANCESTOR_ENTRIES: usize = 256;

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

    /// Returns the path itself followed by its parents, ending with `/` once.
    ///
    /// The limit counts entries, including both endpoints when distinct, and
    /// is capped at [`Self::MAX_ANCESTOR_ENTRIES`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidPath`] if the complete chain exceeds the
    /// limit or the path is not canonical for ancestor lookup. In particular,
    /// empty and `.` components are rejected so path iteration cannot skip
    /// revocation keys.
    pub fn ancestors_bounded(&self, max_depth: usize) -> Result<Vec<&str>, CoreError> {
        let path = self.as_str();
        let invalid_path = || {
            CoreError::InvalidPath("ancestor lookup requires a canonical absolute path".to_owned())
        };
        let components = path.strip_prefix('/').ok_or_else(invalid_path)?;
        if path.contains('\0')
            || (!components.is_empty()
                && components
                    .split('/')
                    .any(|component| matches!(component, "" | "." | "..")))
        {
            return Err(invalid_path());
        }

        let limit = max_depth.min(Self::MAX_ANCESTOR_ENTRIES);
        let mut ancestors = Vec::new();
        for ancestor in Path::new(path).ancestors() {
            if ancestors.len() == limit {
                return Err(CoreError::InvalidPath(format!(
                    "workspace ancestor chain exceeds {limit} entries"
                )));
            }
            ancestors.push(ancestor.to_str().ok_or_else(invalid_path)?);
        }
        Ok(ancestors)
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

/// Resolved runtime configuration roots and the user's home directory.
#[derive(Debug, Clone, Default)]
pub struct ProtectedCredentialRoots {
    home: Option<PathBuf>,
    roots: Vec<PathBuf>,
}

impl ProtectedCredentialRoots {
    /// Stores absolute configuration paths already resolved by the caller.
    #[must_use]
    pub fn new(home: Option<PathBuf>, roots: Vec<PathBuf>) -> Self {
        Self {
            home: home.map(|path| normalize_lexical_path(&path)),
            roots: roots
                .into_iter()
                .map(|path| normalize_lexical_path(&path))
                .collect(),
        }
    }

    /// Reports whether a dedicated configuration root is the workspace or contains it, so
    /// paths inside the workspace must use file-level protection.
    #[must_use]
    pub fn overlaps_workspace(&self, workspace: &CanonicalWorkspaceRoot) -> bool {
        self.roots.iter().any(|root| {
            !self.is_system_or_home_root(root)
                && path_starts_with(Path::new(workspace.as_str()), root)
        })
    }

    /// Builds the read-only scope of the step outputs written by the native `agy`
    /// session `native_session_id`, or `None` when it cannot be named safely.
    #[must_use]
    pub fn step_output_scope(&self, native_session_id: &str) -> Option<StepOutputScope> {
        StepOutputScope::new(self.home.as_deref()?, native_session_id)
    }

    /// Tests a literal absolute, home-relative (`~/`), or workspace-relative filesystem path.
    #[must_use]
    pub fn protects_path(&self, workspace: &CanonicalWorkspaceRoot, raw: &str) -> bool {
        let raw = self.relative_to_nested_workspace(workspace, raw);
        if targets_personal_credentials(&raw) {
            return true;
        }
        if self.roots.is_empty() {
            return false;
        }
        let base = Path::new(workspace.as_str());
        let absolute = normalize_lexical_path(&base.join(self.expand_home(&raw)));
        let inside_workspace = path_starts_with(&absolute, base);
        self.roots.iter().any(|root| {
            let file_level = self.is_system_or_home_root(root)
                || (inside_workspace && path_starts_with(base, root));
            path_starts_with(&absolute, root)
                && (!file_level
                    || absolute.file_name().is_some_and(|name| {
                        let name = name.to_string_lossy().to_ascii_lowercase();
                        is_agent_credential_name(&name)
                    }))
        })
    }

    /// Tests a command or argument, including quoted and flag-value path references.
    #[must_use]
    pub fn protects_argument(&self, workspace: &CanonicalWorkspaceRoot, raw: &str) -> bool {
        let raw = self.relative_to_nested_workspace(workspace, raw);
        self.protects_path(workspace, &raw)
            || raw
                .split(path_token_separator)
                .filter(|token| !token.is_empty())
                .any(|token| self.protects_path(workspace, token))
    }

    /// Rewrites absolute references to a workspace nested in a dedicated configuration root
    /// as relative ones, so the root's own name (such as `.codex`) does not block every file.
    ///
    /// References containing `..` are left untouched and keep the stricter checks.
    fn relative_to_nested_workspace<'a>(
        &self,
        workspace: &CanonicalWorkspaceRoot,
        raw: &'a str,
    ) -> Cow<'a, str> {
        let prefix = workspace.as_str();
        let base = Path::new(prefix);
        let nested = self.roots.iter().any(|root| {
            !self.is_system_or_home_root(root)
                && path_starts_with(base, root)
                && !same_path(base, root)
        });
        let is_boundary = |c: char| matches!(c, '/' | '\\') || path_token_separator(c);
        if !nested || raw.split(is_boundary).any(|segment| segment == "..") {
            return Cow::Borrowed(raw);
        }
        let mut rewritten = String::with_capacity(raw.len());
        let mut copied = 0;
        for (start, _) in raw.match_indices(prefix) {
            let end = start + prefix.len();
            let starts_token = raw[..start]
                .chars()
                .next_back()
                .is_none_or(path_token_separator);
            let ends_component = raw[end..].chars().next().is_none_or(is_boundary);
            if starts_token && ends_component {
                rewritten.push_str(&raw[copied..start]);
                rewritten.push('.');
                copied = end;
            }
        }
        if copied == 0 {
            return Cow::Borrowed(raw);
        }
        rewritten.push_str(&raw[copied..]);
        Cow::Owned(rewritten)
    }

    fn expand_home<'a>(&self, raw: &'a str) -> Cow<'a, Path> {
        match (&self.home, raw.strip_prefix('~')) {
            (Some(home), Some(rest)) if rest.is_empty() || rest.starts_with('/') => {
                Cow::Owned(home.join(rest.trim_start_matches('/')))
            }
            _ => Cow::Borrowed(Path::new(raw)),
        }
    }

    fn is_system_or_home_root(&self, root: &Path) -> bool {
        root.parent().is_none()
            || self
                .home
                .as_deref()
                .is_some_and(|home| path_starts_with(home, root))
    }
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                normalized.pop();
            }
            Component::CurDir => {}
            part => normalized.push(part.as_os_str()),
        }
    }
    normalized
}

fn same_path(path: &Path, root: &Path) -> bool {
    path_starts_with(path, root) && path.components().count() == root.components().count()
}

fn path_starts_with(path: &Path, root: &Path) -> bool {
    let mut components = path.components();
    root.components().all(|part| {
        components
            .next()
            .is_some_and(|candidate| candidate.as_os_str().eq_ignore_ascii_case(part.as_os_str()))
    })
}

pub(super) fn path_token_separator(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '=' | '\'' | '"' | ';' | '|' | '&' | '(' | ')' | '`' | '<' | '>'
        )
}

fn is_agent_credential_name(name: &str) -> bool {
    is_named_file_or_backup(name, "auth.json") || is_common_credential_name(name)
}

fn is_common_credential_name(name: &str) -> bool {
    ["credentials.json", ".credentials.json", ".claude.json"]
        .iter()
        .any(|base| is_named_file_or_backup(name, base))
}

fn is_named_file_or_backup(name: &str, base: &str) -> bool {
    name == base
        || name.strip_prefix(base).is_some_and(|suffix| {
            suffix.starts_with(['.', '~'])
                && !matches!(suffix, ".example" | ".sample" | ".template")
        })
}

pub(super) fn targets_agent_control_files(path: &str) -> bool {
    let normalized = path.to_ascii_lowercase();
    let mut components = normalized
        .split(['/', '\\'])
        .filter(|part| !matches!(*part, "" | "."));
    while let Some(part) = components.next() {
        if part == ".mcp.json" {
            return true;
        }
        if part == ".claude"
            && components.clone().next().is_none_or(|child| {
                matches!(child, "hooks" | "commands" | "agents" | "skills")
                    || (child.starts_with("settings") && child.ends_with(".json"))
            })
        {
            return true;
        }
    }
    false
}

/// Returns `true` when `raw` references well-known personal credential paths
/// (`~/.ssh`, `~/.gnupg`, `~/.codex`, `~/.gemini`, `~/.aws`, `~/.kube`,
/// `~/.netrc`, `/etc/shadow`, `~/.config/kat0-nexus`, etc.).
#[must_use]
pub(super) fn targets_personal_credentials(raw: &str) -> bool {
    let normalized = raw.to_ascii_lowercase();
    credential_path_components(&normalized)
        || normalized
            .split(path_token_separator)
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
                | ".env"
                | "kat0-nexus.toml"
                | "kat0-nexus.db"
                | "kat0-nexus.db-wal"
                | "kat0-nexus.db-shm"
        ) || is_common_credential_name(component)
            || (previous == ".claude" && is_agent_credential_name(component))
            || (component.starts_with(".env.")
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

#[cfg(test)]
mod ancestor_tests {
    use super::*;

    #[test]
    fn ancestors_include_self_and_root_in_order() -> Result<(), CoreError> {
        let root = CanonicalWorkspaceRoot::new("/")?;
        assert_eq!(root.ancestors_bounded(1)?, ["/"]);
        assert!(matches!(
            root.ancestors_bounded(0),
            Err(CoreError::InvalidPath(_))
        ));

        let root = CanonicalWorkspaceRoot::new("/work/project/src/")?;
        assert_eq!(
            root.ancestors_bounded(4)?,
            ["/work/project/src", "/work/project", "/work", "/"]
        );
        assert!(matches!(
            root.ancestors_bounded(3),
            Err(CoreError::InvalidPath(_))
        ));
        Ok(())
    }

    #[test]
    fn deep_ancestor_chains_are_rejected_instead_of_truncated() -> Result<(), CoreError> {
        let limit = CanonicalWorkspaceRoot::MAX_ANCESTOR_ENTRIES;
        assert_eq!(limit, 256);
        let path = "/component".repeat(limit - 1);
        let root = CanonicalWorkspaceRoot::new(path.clone())?;
        let ancestors = root.ancestors_bounded(limit)?;
        assert_eq!(ancestors.len(), limit);
        assert_eq!(ancestors.last(), Some(&"/"));

        let too_deep = CanonicalWorkspaceRoot::new(format!("{path}/child"))?;
        assert!(matches!(
            too_deep.ancestors_bounded(usize::MAX),
            Err(CoreError::InvalidPath(_))
        ));
        Ok(())
    }

    #[test]
    fn ancestor_lookup_rejects_ambiguous_paths_without_changing_construction()
    -> Result<(), CoreError> {
        for path in ["//workspace", "/a//b", "/a/./b", "/a/b/.", "/."] {
            let root = CanonicalWorkspaceRoot::new(path)?;
            assert_eq!(root.as_str(), path);
            assert!(matches!(
                root.ancestors_bounded(16),
                Err(CoreError::InvalidPath(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn ancestor_lookup_rejects_invalid_deserialized_paths() -> Result<(), serde_json::Error> {
        for path in ["", "workspace", "/a/../b", "/a\0b", "/a/"] {
            let root: CanonicalWorkspaceRoot = serde_json::from_value(serde_json::json!(path))?;
            assert!(matches!(
                root.ancestors_bounded(16),
                Err(CoreError::InvalidPath(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn ancestor_membership_matches_lexical_containment() -> Result<(), CoreError> {
        // Generate canonical paths with varying depth, sibling prefix
        // collisions, UTF-8, and dots that are part of a component name.
        let segments = ["app", "app2", "árbol", ".config", "name.."];
        let mut paths = vec![CanonicalWorkspaceRoot::new("/")?];
        let mut start = 0;
        for _ in 0..3 {
            let end = paths.len();
            for index in start..end {
                let prefix = paths[index].as_str().trim_end_matches('/').to_owned();
                for segment in segments {
                    paths.push(CanonicalWorkspaceRoot::new(format!("{prefix}/{segment}"))?);
                }
            }
            start = end;
        }

        for path in &paths {
            let ancestors = path.ancestors_bounded(4)?;
            for root in &paths {
                assert_eq!(
                    ancestors.contains(&root.as_str()),
                    root.strictly_contains_lexical(path.as_str()),
                    "root={root:?}, path={path:?}"
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod generated_tests {
    use super::*;

    #[test]
    fn relocated_credentials_stay_protected_under_generated_path_variants() -> Result<(), CoreError>
    {
        const SEED: u32 = 0x52a7_3401;
        let workspace = CanonicalWorkspaceRoot::new("/home/example/workspace")?;
        let roots = ProtectedCredentialRoots::new(
            Some("/home/example".into()),
            vec!["/home/example/runtime-data".into()],
        );
        let mut sample = SEED;
        for case in 0..32 {
            sample = sample.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let leaf = format!("group-{sample:08x}/fixture.json");
            for path in [
                format!("/home/example/runtime-data/{leaf}"),
                format!("~/runtime-data/{leaf}"),
                format!("../runtime-data/sibling-{sample}/../{leaf}"),
                format!(".././runtime-data/{leaf}"),
            ] {
                assert!(
                    roots.protects_path(&workspace, &path),
                    "seed={SEED:#x} case={case} path={path}"
                );
            }
            let adjacent = format!("../runtime-data-{sample}/{leaf}");
            assert!(
                !roots.protects_path(&workspace, &adjacent),
                "seed={SEED:#x} case={case} path={adjacent}"
            );
        }
        Ok(())
    }
}
