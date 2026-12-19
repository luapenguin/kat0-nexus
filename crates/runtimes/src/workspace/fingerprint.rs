// SPDX-License-Identifier: AGPL-3.0-only

//! Content fingerprint of the uncommitted changes of a Git workspace.
//!
//! Detects edits that leave `git status` and `git diff --stat` unchanged. Diffs
//! and file contents are only digested: they may hold secrets and never leave
//! this module.

use std::io::{self, Read};
use std::path::Path;

use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
use kat0_nexus_core::session::{ContentHash, ContentHasher};

use super::{GitOutput, run_git_bounded};
use crate::sandbox::WorkspaceSandbox;

/// Maximum bytes digested from each diff and from the untracked file listing.
const MAX_PROBE_BYTES: usize = 1024 * 1024;
/// Maximum untracked files inspected per snapshot.
const MAX_UNTRACKED_FILES: usize = 2_000;
/// Maximum untracked content digested per snapshot.
const MAX_UNTRACKED_BYTES: u64 = 8 * 1024 * 1024;

/// Digest of the uncommitted changes of a workspace.
pub(super) struct Fingerprint {
    pub(super) digest: ContentHash,
    /// Some content was left out, so edits limited to it go undetected.
    pub(super) truncated: bool,
}

/// Digests the unstaged and staged diffs plus the non-ignored untracked files of `root`.
pub(super) async fn fingerprint_changes(root: &CanonicalWorkspaceRoot) -> Fingerprint {
    const DIFF: [&str; 5] = [
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        "--full-index",
    ];
    let dir = Path::new(root.as_str());
    let staged_args = [DIFF.as_slice(), &["--cached"]].concat();
    let (unstaged, staged, untracked) = tokio::join!(
        run_git_bounded(dir, &DIFF, MAX_PROBE_BYTES),
        run_git_bounded(dir, &staged_args, MAX_PROBE_BYTES),
        run_git_bounded(
            dir,
            &["ls-files", "--others", "--exclude-standard", "-z"],
            MAX_PROBE_BYTES,
        ),
    );

    let mut hasher = ContentHasher::default();
    let mut truncated = false;
    for probe in [&unstaged, &staged, &untracked] {
        match probe {
            Some(output) => {
                hasher.update_framed(&output.bytes);
                truncated |= output.truncated;
            }
            None => truncated = true,
        }
    }

    if let Some(GitOutput { bytes: listing, .. }) = untracked
        && !listing.is_empty()
    {
        let root = root.clone();
        match tokio::task::spawn_blocking(move || digest_untracked(root, &listing)).await {
            Ok(Some(files)) => {
                hasher.update_framed(files.digest.as_str().as_bytes());
                truncated |= files.truncated;
            }
            Ok(None) | Err(_) => truncated = true,
        }
    }
    Fingerprint {
        digest: hasher.finish(),
        truncated,
    }
}

/// Digests the files of a NUL-separated `listing` within the module budgets.
fn digest_untracked(root: CanonicalWorkspaceRoot, listing: &[u8]) -> Option<Fingerprint> {
    let sandbox = WorkspaceSandbox::open(root).ok()?;
    let mut hasher = ContentHasher::default();
    let mut truncated = false;
    let mut budget = MAX_UNTRACKED_BYTES;
    let mut paths = listing.split(|byte| *byte == 0).filter(|p| !p.is_empty());
    for raw_path in paths.by_ref().take(MAX_UNTRACKED_FILES) {
        hasher.update_framed(raw_path);
        let digested = std::str::from_utf8(raw_path)
            .map_err(io::Error::other)
            .and_then(|path| digest_entry(&sandbox, Path::new(path), &mut budget, &mut hasher));
        truncated |= !matches!(digested, Ok(true));
    }
    Some(Fingerprint {
        digest: hasher.finish(),
        truncated: truncated || paths.next().is_some(),
    })
}

/// Digests one untracked entry, returning whether all its content was covered.
fn digest_entry(
    sandbox: &WorkspaceSandbox,
    path: &Path,
    budget: &mut u64,
    hasher: &mut ContentHasher,
) -> io::Result<bool> {
    let absolute = Path::new(sandbox.root().as_str()).join(path);
    let metadata = std::fs::symlink_metadata(&absolute)?;
    if metadata.is_symlink() {
        // Never followed: its target may live outside the workspace.
        let target = std::fs::read_link(&absolute)?;
        hasher.update_framed(target.as_os_str().as_encoded_bytes());
        return Ok(true);
    }
    if !metadata.is_file() {
        // Nested repositories and special nodes are identified by path alone.
        return Ok(false);
    }

    let file = sandbox.open_without_following(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() {
        return Ok(false);
    }
    hasher.update_framed(&opened.len().to_le_bytes());
    let mut content = ContentHasher::default();
    let mut limited = file.take(*budget);
    let mut chunk = [0_u8; 16 * 1024];
    loop {
        let read = limited.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        content.update(&chunk[..read]);
        *budget = budget.saturating_sub(read as u64);
    }
    hasher.update_framed(content.finish().as_str().as_bytes());
    let at_eof = *budget > 0 || limited.into_inner().read(&mut [0_u8; 1])? == 0;
    Ok(at_eof)
}

#[cfg(all(test, unix))]
mod tests {
    use std::error::Error;
    use std::os::unix::fs::symlink;

    use super::*;

    fn open_root(dir: &Path) -> Result<CanonicalWorkspaceRoot, Box<dyn Error>> {
        let canonical = std::fs::canonicalize(dir)?;
        Ok(CanonicalWorkspaceRoot::new(
            canonical.to_str().ok_or("non-utf8 path")?,
        )?)
    }

    #[test]
    fn untracked_symlinks_are_digested_by_target_without_being_followed()
    -> Result<(), Box<dyn Error>> {
        let outside = tempfile::TempDir::new()?;
        let secret = outside.path().join("secret");
        std::fs::write(&secret, "one")?;
        let workspace = tempfile::TempDir::new()?;
        symlink(&secret, workspace.path().join("link"))?;
        let root = open_root(workspace.path())?;

        let before = digest_untracked(root.clone(), b"link\0").ok_or("digest")?;
        std::fs::write(&secret, "two")?;
        let after = digest_untracked(root, b"link\0").ok_or("digest")?;
        assert_eq!(before.digest, after.digest);
        assert!(!before.truncated);
        Ok(())
    }

    #[test]
    fn content_beyond_the_budget_is_reported_as_truncated() -> Result<(), Box<dyn Error>> {
        let workspace = tempfile::TempDir::new()?;
        let exact = std::fs::File::create(workspace.path().join("exact.bin"))?;
        exact.set_len(MAX_UNTRACKED_BYTES)?;
        let big = std::fs::File::create(workspace.path().join("big.bin"))?;
        big.set_len(MAX_UNTRACKED_BYTES + 1)?;
        std::fs::write(workspace.path().join("small.txt"), "x")?;
        let root = open_root(workspace.path())?;

        let exact_fit = digest_untracked(root.clone(), b"exact.bin\0").ok_or("digest")?;
        assert!(!exact_fit.truncated);
        let over = digest_untracked(root.clone(), b"big.bin\0small.txt\0").ok_or("digest")?;
        assert!(over.truncated);
        let within = digest_untracked(root, b"small.txt\0").ok_or("digest")?;
        assert!(!within.truncated);
        Ok(())
    }
}
