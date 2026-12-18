// SPDX-License-Identifier: AGPL-3.0-only

//! Workspace snapshot and Git drift integration tests.

use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
use kat0_nexus_core::session::{SessionId, TurnId};
use kat0_nexus_runtimes::capture_workspace_snapshot;
use tempfile::TempDir;

#[tokio::test]
async fn capture_workspace_snapshot_detects_external_git_edits()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let cwd = CanonicalWorkspaceRoot::new(
        dir.path()
            .canonicalize()?
            .to_str()
            .ok_or("non-utf8 tempdir")?,
    )?;

    let non_git =
        capture_workspace_snapshot(SessionId::new("s-drift")?, TurnId::new("t0")?, &cwd, 1000)
            .await;
    assert!(non_git.git_head.is_none());
    assert!(non_git.git_status_summary.contains("non-git"));

    let git_init = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(dir.path())
        .status()?;
    assert!(git_init.success());

    let snap1 =
        capture_workspace_snapshot(SessionId::new("s-drift")?, TurnId::new("t1")?, &cwd, 1001)
            .await;
    std::fs::write(dir.path().join("edited.rs"), b"fn main() {}\n")?;
    let snap2 =
        capture_workspace_snapshot(SessionId::new("s-drift")?, TurnId::new("t2")?, &cwd, 1002)
            .await;
    assert_ne!(snap1.content_hash, snap2.content_hash);
    assert!(snap2.git_status_summary.contains("edited.rs"));
    Ok(())
}
