// SPDX-License-Identifier: AGPL-3.0-only

//! Metadata-only file verification for trusted handoffs.

use std::collections::{BTreeMap, BTreeSet};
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
    let Ok(batch) = state.store.recent_file_activity(session.clone(), 128).await else {
        return Vec::new();
    };
    if batch.is_empty() {
        return Vec::new();
    }
    // v12 stores only primary-root activity. Never search other roots for a missing file.
    if !trusted(state, session, roots.primary()).await {
        return Vec::new();
    }
    verified(state, roots, snapshot, batch, |touch| &touch.rel_path, None).await
}

pub(super) async fn trusted(
    state: &ServerState,
    session: &SessionId,
    root: &CanonicalWorkspaceRoot,
) -> bool {
    let Some(manager) = state.permission_manager() else {
        return false;
    };
    matches!(
        manager.effective_trust(session, root).await,
        Ok(Some(TrustScope::Session | TrustScope::Persistent))
    )
}

pub(super) async fn revision(
    state: &ServerState,
    session: &SessionId,
    root: &CanonicalWorkspaceRoot,
    snapshot: Option<&WorkspaceSnapshot>,
) -> Option<String> {
    if let Some(head) = snapshot.and_then(|s| s.git_head.clone()) {
        return Some(head);
    }
    if state
        .store
        .get_session_workspace(session.clone())
        .await
        .ok()
        .flatten()
        .as_ref()
        != Some(root)
    {
        return None;
    }
    state
        .store
        .latest_workspace_snapshot(session.clone())
        .await
        .ok()
        .flatten()?
        .git_head
}

pub(super) async fn hints(
    state: &ServerState,
    session: &SessionId,
    roots: &WorkspaceRootSet,
    snapshot: Option<&WorkspaceSnapshot>,
    exclude: &BTreeSet<WorkspaceRelPath>,
) -> Vec<WorkspaceRelPath> {
    let config = state.config.context.workspace_memory;
    let root = roots.primary();
    if !config.enabled || !trusted(state, session, root).await {
        return Vec::new();
    }
    let Ok(signals) = state
        .store
        .workspace_signals(root.clone(), config.max_tracked_files)
        .await
    else {
        return Vec::new();
    };
    if signals.is_empty() {
        return Vec::new();
    }
    let head = revision(state, session, root, snapshot).await;
    let mut paths = kat0_nexus_context::workspace_memory::rank(
        signals,
        head.as_deref(),
        super::now_epoch_ms(),
        config.half_life_days,
    );
    if !exclude.is_empty() {
        paths.retain(|path| !exclude.contains(path));
    }
    if paths.is_empty() {
        return Vec::new();
    }
    verified(
        state,
        roots,
        None,
        paths,
        |path| path,
        Some(config.max_hints),
    )
    .await
    .into_iter()
    .map(|(path, _)| path)
    .collect()
}

async fn verified<T: Send + 'static>(
    state: &ServerState,
    roots: &WorkspaceRootSet,
    snapshot: Option<&WorkspaceSnapshot>,
    batch: Vec<T>,
    path_of: fn(&T) -> &WorkspaceRelPath,
    max_present: Option<usize>,
) -> Vec<(T, FileDiskState)> {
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
        let mut verified = Vec::new();
        let mut present_count = 0_usize;
        for touch in batch {
            let path = path_of(&touch);
            if redactor.contains_secret(path.as_str()) {
                continue;
            }
            let observed = *cache
                .entry(path.clone())
                .or_insert_with(|| verify(&roots, &dir, &credentials, path, &status));
            let Some(disk) = observed else {
                continue;
            };
            if max_present.is_some() && disk == FileDiskState::Missing {
                continue;
            }
            verified.push((touch, disk));
            if disk != FileDiskState::Missing {
                present_count += 1;
                if max_present.is_some_and(|cap| present_count >= cap) {
                    break;
                }
            }
        }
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

    #[tokio::test]
    async fn revision_falls_back_only_for_matching_session_workspace()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::AcpServer;
        use kat0_nexus_core::config::NexusConfig;
        use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
        use kat0_nexus_core::session::TurnId;
        use kat0_nexus_runtimes::AgentRegistry;
        use kat0_nexus_store::AsyncSqliteStore;

        let dir = tempfile::tempdir()?;
        let root_a = CanonicalWorkspaceRoot::new(dir.path().canonicalize()?.to_string_lossy())?;
        let other = tempfile::tempdir()?;
        let root_b = CanonicalWorkspaceRoot::new(other.path().canonicalize()?.to_string_lossy())?;
        let store = AsyncSqliteStore::open_in_memory().await?;
        let sid = SessionId::new("rev-test")?;
        store
            .ensure_session(sid.clone(), Some(root_a.clone()), 1)
            .await?;
        let persisted = WorkspaceSnapshot::new(
            sid.clone(),
            TurnId::new("t-1")?,
            Some("persisted-head".into()),
            String::new(),
            String::new(),
            1,
        );
        store.record_workspace_snapshot(persisted).await?;
        let redactor = SecretRedactor::new();
        let server = AcpServer::new(
            NexusConfig::default(),
            store,
            AgentRegistry::with_adapters(Vec::new(), 0, None),
            redactor.clone(),
            WireTracer::new(false, 512, redactor)?,
        );
        let live = WorkspaceSnapshot::new(
            sid.clone(),
            TurnId::new("t-2")?,
            Some("live-head".into()),
            String::new(),
            String::new(),
            2,
        );
        assert_eq!(
            revision(&server.state, &sid, &root_a, Some(&live))
                .await
                .as_deref(),
            Some("live-head")
        );
        assert_eq!(
            revision(&server.state, &sid, &root_a, None)
                .await
                .as_deref(),
            Some("persisted-head")
        );
        assert_eq!(revision(&server.state, &sid, &root_b, None).await, None);
        Ok(())
    }
}
