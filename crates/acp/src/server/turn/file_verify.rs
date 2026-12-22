// SPDX-License-Identifier: AGPL-3.0-only

//! Metadata-only file verification for trusted handoffs.

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};
use std::time::Duration;

use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, ProtectedCredentialRoots, TrustScope, WorkspaceRootSet,
};
use kat0_nexus_core::session::files::{FileDiskState, SessionFileTouch, WorkspaceRelPath};
use kat0_nexus_core::session::{SessionId, WorkspaceSnapshot};
use rustix::fd::OwnedFd;
use rustix::fs::{AtFlags, FileType, Mode, OFlags, fstat, open, openat, statat};
use rustix::io::Errno;
use tokio::sync::Semaphore;

use super::super::state::ServerState;

pub(super) type VerifiedTouch = (SessionFileTouch, FileDiskState);
static VERIFIERS: Semaphore = Semaphore::const_new(4);
const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);

pub(super) async fn verified_activity(
    state: &ServerState,
    session: &SessionId,
    roots: &WorkspaceRootSet,
    snapshot: Option<&WorkspaceSnapshot>,
) -> Vec<VerifiedTouch> {
    let Some(manager) = state.permission_manager() else {
        return Vec::new();
    };
    let Ok(batch) = state.store.recent_file_activity(session.clone(), 128).await else {
        return Vec::new();
    };
    if batch.is_empty() {
        return Vec::new();
    }
    // v12 stores only primary-root activity. Never search other roots for a missing file.
    if !matches!(
        manager.effective_trust(session, roots.primary()).await,
        Ok(Some(TrustScope::Session | TrustScope::Persistent))
    ) {
        return Vec::new();
    }
    let Ok(permit) = VERIFIERS.try_acquire() else {
        return Vec::new();
    };
    let roots = roots.clone();
    let credentials = state.credential_roots.clone();
    let redactor = state.redactor.snapshot();
    let status = snapshot
        .map(|s| s.git_status_summary.clone())
        .unwrap_or_default();
    let worker = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let Some(dir) = pin_root(roots.primary()) else {
            return Vec::new();
        };
        let mut cache = BTreeMap::new();
        let verified = batch
            .into_iter()
            .filter_map(|touch| {
                let path = &touch.rel_path;
                if redactor.contains_secret(path.as_str()) {
                    return None;
                }
                let observed = *cache
                    .entry(path.clone())
                    .or_insert_with(|| verify(&roots, &dir, &credentials, path, &status));
                observed.map(|disk| (touch, disk))
            })
            .collect();
        if !same_root(roots.primary(), &dir) {
            return Vec::new();
        }
        verified
    });
    tokio::time::timeout(Duration::from_millis(250), worker)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default()
}

// Pin every directory from / downwards. Replacing an ancestor cannot redirect
// later metadata operations to a symlink target.
fn pin_root(root: &CanonicalWorkspaceRoot) -> Option<OwnedFd> {
    let path = Path::new(root.as_str());
    let mut dir = open("/", DIR_FLAGS, Mode::empty()).ok()?;
    for component in path.strip_prefix("/").ok()?.components() {
        let Component::Normal(name) = component else {
            return None;
        };
        dir = openat(&dir, name, DIR_FLAGS, Mode::empty()).ok()?;
    }
    same_root(root, &dir).then_some(dir)
}

fn same_root(root: &CanonicalWorkspaceRoot, dir: &OwnedFd) -> bool {
    let (Ok(meta), Ok(pinned)) = (std::fs::symlink_metadata(root.as_str()), fstat(dir)) else {
        return false;
    };
    meta.is_dir()
        && i128::from(meta.dev()) == i128::from(pinned.st_dev)
        && i128::from(meta.ino()) == i128::from(pinned.st_ino)
}

fn verify(
    roots: &WorkspaceRootSet,
    dir: &OwnedFd,
    credentials: &ProtectedCredentialRoots,
    path: &WorkspaceRelPath,
    status: &str,
) -> Option<FileDiskState> {
    let root = roots.primary();
    let candidate = Path::new(root.as_str()).join(path.as_str());
    let raw = candidate.to_str()?;
    if credentials.protects_path(root, raw) || roots.resolve_owning_root(raw) != Some(root) {
        return None;
    }
    let first = identity(dir, path);
    if first != identity(dir, path) {
        return None;
    }
    match first {
        Err(Errno::NOENT) => Some(FileDiskState::Missing),
        Err(_) => None,
        Ok(_) if status_mentions_path(status, path.as_str()) => Some(FileDiskState::ModifiedInGit),
        Ok(_) => Some(FileDiskState::Exists),
    }
}

fn status_mentions_path(status: &str, target: &str) -> bool {
    status.lines().any(|line| {
        if line.len() < 4 || line.as_bytes()[2] != b' ' {
            return false;
        }
        let Some(raw) = line.get(3..) else {
            return false;
        };
        let candidate = raw.rsplit_once(" -> ").map_or(raw, |(_, to)| to);
        let unquoted = candidate
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(candidate);
        unquoted == target
    })
}

// Descriptor-relative equivalent of symlink_metadata. Never open the leaf.
fn identity(root: &OwnedFd, path: &WorkspaceRelPath) -> rustix::io::Result<(i128, i128)> {
    let mut parent = None;
    let mut parts = path.as_str().split('/').peekable();
    while let Some(name) = parts.next() {
        let dir = parent.as_ref().unwrap_or(root);
        if parts.peek().is_none() {
            let meta = statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
            if FileType::from_raw_mode(meta.st_mode) != FileType::RegularFile {
                return Err(Errno::INVAL);
            }
            return Ok((i128::from(meta.st_dev), i128::from(meta.st_ino)));
        }
        parent = Some(openat(dir, name, DIR_FLAGS, Mode::empty())?);
    }
    Err(Errno::INVAL)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_files_refuse_replaced_components_credentials_and_nested_roots()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let base = tmp.path().canonicalize()?;
        let root = base.join("root");
        let nested = root.join("nested");
        std::fs::create_dir_all(&nested)?;
        std::fs::create_dir(root.join("src"))?;
        let roots = WorkspaceRootSet::new(
            CanonicalWorkspaceRoot::new(root.to_string_lossy())?,
            vec![CanonicalWorkspaceRoot::new(nested.to_string_lossy())?],
        )?;
        let dir = pin_root(roots.primary()).ok_or("pin")?;
        let inspect = |name: &str| -> Result<_, kat0_nexus_core::error::CoreError> {
            Ok(verify(
                &roots,
                &dir,
                &ProtectedCredentialRoots::default(),
                &WorkspaceRelPath::new(name)?,
                " M src/a",
            ))
        };
        assert_eq!(inspect("src/a")?, Some(FileDiskState::Missing));
        std::fs::write(root.join("src/a"), "private")?;
        assert_eq!(inspect("src/a")?, Some(FileDiskState::ModifiedInGit));
        assert!(status_mentions_path(
            " M \"src/my file.rs\"",
            "src/my file.rs"
        ));
        assert!(status_mentions_path(
            "R  old.rs -> \"src/new name.rs\"",
            "src/new name.rs"
        ));
        assert!(!status_mentions_path(
            "(non-git workspace)",
            "n-git workspace"
        ));
        assert_eq!(inspect(".env")?, None);
        assert_eq!(inspect("nested/file")?, None);
        assert!(inspect("../escape").is_err());
        std::fs::rename(root.join("src"), base.join("outside"))?;
        std::os::unix::fs::symlink(base.join("outside"), root.join("src"))?;
        assert_eq!(inspect("src/a")?, None);
        std::fs::rename(&root, base.join("replaced"))?;
        std::fs::create_dir(&root)?;
        assert!(!same_root(roots.primary(), &dir));
        Ok(())
    }
}
