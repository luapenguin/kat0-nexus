// SPDX-License-Identifier: AGPL-3.0-only

//! Lightweight workspace drift detector invoked at turn boundaries.
//!
//! Captures Git `HEAD`, `git status --porcelain=v1`, `git diff --stat`, and a
//! content fingerprint using bounded, shell-free subprocesses so manual user edits in Zed between
//! turns of different agents are automatically surfaced in handoffs.

use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, LinkedGitWorktree};
use kat0_nexus_core::session::{SessionId, TurnId, WorkspaceSnapshot};

mod fingerprint;

use crate::supervisor::{ChildEnvPolicy, DEFAULT_SHUTDOWN_GRACE, ManagedProcess, ProcessSpawnSpec};

const GIT_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const GIT_MAX_OUTPUT_BYTES: usize = 32 * 1024;
const MAX_GITDIR_POINTER_BYTES: usize = 4 * 1024;

/// Detects and safely resolves a linked Git worktree when `<cwd>/.git` is a
/// regular file containing `gitdir: <path>`.
///
/// Validates that:
/// 1. `<cwd>/.git` is a regular file (never a symlink).
/// 2. The resolved canonical `gitdir` matches `.../.git/worktrees/<name>` and
///    contains Git worktree admin metadata (`HEAD` or `commondir`).
/// 3. Only the resolved `gitdir` is returned as strictly **read-only** — the
///    parent repository working tree is NEVER exposed or inherited.
#[must_use]
pub fn resolve_linked_git_worktree(cwd: &CanonicalWorkspaceRoot) -> Option<LinkedGitWorktree> {
    let cwd_path = Path::new(cwd.as_str());
    let dot_git = cwd_path.join(".git");

    // Refuse symlinks on `.git` itself to avoid arbitrary symlink chains.
    let meta = std::fs::symlink_metadata(&dot_git).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }

    let file = std::fs::File::open(&dot_git).ok()?;
    let mut raw = String::new();
    let mut limited = file.take(MAX_GITDIR_POINTER_BYTES as u64);
    limited.read_to_string(&mut raw).ok()?;

    let raw_target = raw
        .lines()
        .find_map(|line| line.trim().strip_prefix("gitdir:"))?
        .trim();
    if raw_target.is_empty() || raw_target.contains('\0') {
        return None;
    }

    let target_path = Path::new(raw_target);
    let candidate: PathBuf = if target_path.is_absolute() {
        target_path.to_path_buf()
    } else {
        cwd_path.join(target_path)
    };

    let canonical_gitdir = std::fs::canonicalize(&candidate).ok()?;
    if !canonical_gitdir.is_dir() {
        return None;
    }

    // Validate canonical structure `.../.git/worktrees/<name>` so arbitrary
    // external directories cannot masquerade as a linked Git worktree admin dir.
    let mut rev = canonical_gitdir.components().rev();
    let name_comp = rev.next()?;
    let worktrees_comp = rev.next()?;
    let dot_git_comp = rev.next()?;
    if !matches!(name_comp, Component::Normal(_))
        || worktrees_comp.as_os_str() != "worktrees"
        || dot_git_comp.as_os_str() != ".git"
    {
        return None;
    }

    if !canonical_gitdir.join("HEAD").is_file() && !canonical_gitdir.join("commondir").is_file() {
        return None;
    }

    let gitdir_str = canonical_gitdir.to_str()?;
    let gitdir_readonly = CanonicalWorkspaceRoot::new(gitdir_str).ok()?;
    Some(LinkedGitWorktree {
        worktree_root: cwd.clone(),
        gitdir_readonly,
    })
}

/// Captures a lightweight [`WorkspaceSnapshot`] at `cwd`.
///
/// Degrades cleanly when `git` is unavailable or `cwd` is not a Git repository.
pub async fn capture_workspace_snapshot(
    session_id: SessionId,
    turn_id: TurnId,
    cwd: &CanonicalWorkspaceRoot,
    recorded_at_ms: i64,
) -> WorkspaceSnapshot {
    let dir = Path::new(cwd.as_str());

    let inside_git = run_git(dir, &["rev-parse", "--is-inside-work-tree"])
        .await
        .is_some_and(|out| out.trim() == "true");

    if !inside_git {
        return WorkspaceSnapshot::new(
            session_id,
            turn_id,
            None,
            "(non-git workspace)".to_owned(),
            String::new(),
            recorded_at_ms,
        );
    }

    let (head, status, diff_stat, fingerprint) = tokio::join!(
        run_git(dir, &["rev-parse", "--short", "HEAD"]),
        run_git(dir, &["status", "--porcelain=v1"]),
        run_git(dir, &["diff", "--no-ext-diff", "--no-textconv", "--stat"]),
        fingerprint::fingerprint_changes(cwd),
    );

    let git_head = head.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
    let git_status_summary = status.unwrap_or_default().trim_end().to_owned();
    let diff_stat = diff_stat.unwrap_or_default().trim_end().to_owned();

    WorkspaceSnapshot::new(
        session_id,
        turn_id,
        git_head,
        git_status_summary,
        diff_stat,
        recorded_at_ms,
    )
    .with_content_fingerprint(&fingerprint.digest, fingerprint.truncated)
}

/// Standard output of a successful Git probe, cut at the requested size.
struct GitOutput {
    bytes: Vec<u8>,
    truncated: bool,
}

async fn run_git(dir: &Path, args: &[&str]) -> Option<String> {
    let output = run_git_bounded(dir, args, GIT_MAX_OUTPUT_BYTES).await?;
    Some(String::from_utf8_lossy(&output.bytes).into_owned())
}

async fn run_git_bounded(dir: &Path, args: &[&str], max_bytes: usize) -> Option<GitOutput> {
    // Harden Git probes against malicious repository `.git/config` directives
    // (`core.fsmonitor`, `core.hooksPath`, `diff.external`, `core.sshCommand`)
    // and avoid creating `.git/index.lock` writes on read-only status queries.
    let mut hardened_args: Vec<String> = vec![
        "-c".to_owned(),
        "core.fsmonitor=false".to_owned(),
        "-c".to_owned(),
        "core.hooksPath=/dev/null".to_owned(),
        "-c".to_owned(),
        "core.sshCommand=false".to_owned(),
        "-c".to_owned(),
        "diff.external=".to_owned(),
        "-c".to_owned(),
        "core.pager=cat".to_owned(),
        "--no-optional-locks".to_owned(),
    ];
    hardened_args.extend(args.iter().map(|s| (*s).to_owned()));

    let git_env = [
        ("GIT_CONFIG_NOSYSTEM".to_owned(), "1".to_owned()),
        ("GIT_OPTIONAL_LOCKS".to_owned(), "0".to_owned()),
        ("GIT_TERMINAL_PROMPT".to_owned(), "0".to_owned()),
    ];
    let proc_handle = ManagedProcess::spawn_with_policy(ProcessSpawnSpec {
        program: "git",
        args: &hardened_args,
        current_dir: Some(dir),
        env_policy: ChildEnvPolicy::AllowlistOnly { blocked: &[] },
        extra_env: &git_env,
        stdin: Stdio::null(),
        stdout: Stdio::piped(),
        stderr: Stdio::null(),
    })
    .await
    .ok()?;

    let output = proc_handle
        .wait_with_output_timeout(
            GIT_PROBE_TIMEOUT,
            DEFAULT_SHUTDOWN_GRACE,
            // One byte over the cap tells a cut output from one that just fits.
            max_bytes.saturating_add(1),
        )
        .await
        .ok()?;

    if !output.status.success() {
        return None;
    }

    let mut bytes = output.stdout;
    let truncated = bytes.len() > max_bytes;
    bytes.truncate(max_bytes);
    Some(GitOutput { bytes, truncated })
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use kat0_nexus_core::session::{SessionId, TurnId};
    use tempfile::TempDir;

    use super::*;
    use crate::WorkspaceSandbox;

    #[tokio::test]
    async fn linked_git_worktree_resolves_readonly_gitdir_and_blocks_git_and_parent_writes()
    -> Result<(), Box<dyn std::error::Error>> {
        // Verify `git` binary is available in test environment.
        let git_ok = Command::new("git")
            .arg("--version")
            .output()
            .is_ok_and(|out| out.status.success());
        if !git_ok {
            return Ok(());
        }

        let tmp = TempDir::new()?;
        let main_repo = tmp.path().join("main-repo");
        let worktree_dir = tmp.path().join("linked-wt");
        std::fs::create_dir_all(&main_repo)?;

        let run_sync_git = |cwd: &Path, args: &[&str]| -> Result<(), Box<dyn std::error::Error>> {
            let status = Command::new("git")
                .args(args)
                .current_dir(cwd)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .status()?;
            if !status.success() {
                return Err(format!("git {:?} failed with {status}", args).into());
            }
            Ok(())
        };

        run_sync_git(&main_repo, &["init"])?;
        std::fs::write(main_repo.join("README.md"), "main repo\n")?;
        run_sync_git(&main_repo, &["add", "README.md"])?;
        run_sync_git(&main_repo, &["commit", "-m", "init"])?;

        let wt_arg = worktree_dir.to_str().ok_or("non-utf8 worktree path")?;
        run_sync_git(&main_repo, &["worktree", "add", "-b", "wt-branch", wt_arg])?;

        let wt_canon = CanonicalWorkspaceRoot::new(
            std::fs::canonicalize(&worktree_dir)?
                .to_str()
                .ok_or("non-utf8 canon wt")?,
        )?;
        let linked = resolve_linked_git_worktree(&wt_canon)
            .ok_or("expected resolve_linked_git_worktree to detect real linked worktree")?;
        assert_eq!(linked.worktree_root, wt_canon);
        assert!(
            linked.gitdir_readonly.as_str().contains("/.git/worktrees/"),
            "unexpected gitdir: {}",
            linked.gitdir_readonly.as_str()
        );

        // Modify a file inside the linked worktree and verify read-only Git snapshot succeeds.
        std::fs::write(worktree_dir.join("README.md"), "modified in worktree\n")?;
        let snap = capture_workspace_snapshot(
            SessionId::new("wt-sess")?,
            TurnId::new("wt-turn")?,
            &wt_canon,
            1_000,
        )
        .await;
        assert!(snap.git_head.is_some());
        assert!(
            snap.git_status_summary.contains("README.md"),
            "expected modified README.md in worktree snapshot: {}",
            snap.git_status_summary
        );

        // Sandbox bound to worktree must block writes to `.git`, linked `gitdir`, and parent repo!
        let sandbox = WorkspaceSandbox::open(wt_canon)?;
        assert!(
            sandbox
                .write_text_file(".git/hooks/pre-commit", "#!/bin/sh\n", 1024)
                .is_err()
        );
        assert!(
            sandbox
                .write_text_file(
                    &format!("{}/config", linked.gitdir_readonly.as_str()),
                    "[core]\n",
                    1024
                )
                .is_err()
        );
        let parent_file = std::fs::canonicalize(&main_repo)?.join("README.md");
        assert!(
            sandbox
                .write_text_file(parent_file.to_str().ok_or("utf8")?, "tampered", 1024)
                .is_err()
        );
        assert_eq!(
            std::fs::read_to_string(main_repo.join("README.md"))?,
            "main repo\n"
        );

        // Spoofed `.git` file pointing outside `.../.git/worktrees/<name>` must return None.
        let fake_dir = TempDir::new()?;
        let outside = TempDir::new()?;
        std::fs::write(
            fake_dir.path().join(".git"),
            format!("gitdir: {}\n", outside.path().display()),
        )?;
        let fake_canon = CanonicalWorkspaceRoot::new(
            std::fs::canonicalize(fake_dir.path())?
                .to_str()
                .ok_or("utf8")?,
        )?;
        assert!(resolve_linked_git_worktree(&fake_canon).is_none());

        Ok(())
    }

    #[tokio::test]
    async fn same_length_edits_produce_distinct_fingerprints()
    -> Result<(), Box<dyn std::error::Error>> {
        let git = |cwd: &Path, args: &[&str]| -> std::io::Result<bool> {
            Command::new("git")
                .args(["-c", "user.name=Test", "-c", "user.email=test@example.com"])
                .args(args)
                .current_dir(cwd)
                .output()
                .map(|out| out.status.success())
        };
        let tmp = TempDir::new()?;
        let repo = std::fs::canonicalize(tmp.path())?;
        if !git(&repo, &["init", "-q"]).unwrap_or(false) {
            return Ok(());
        }
        std::fs::write(repo.join("tracked.txt"), "aaaa\n")?;
        assert!(git(&repo, &["add", "tracked.txt"])?);
        assert!(git(&repo, &["commit", "-q", "-m", "init"])?);

        let root = CanonicalWorkspaceRoot::new(repo.to_str().ok_or("utf8")?)?;
        let capture = async || -> Result<WorkspaceSnapshot, Box<dyn std::error::Error>> {
            let (session, turn) = (SessionId::new("fp-sess")?, TurnId::new("fp-turn")?);
            Ok(capture_workspace_snapshot(session, turn, &root, 1_000).await)
        };

        // Unstaged, staged, and untracked edits that keep status and line counts.
        std::fs::write(repo.join("tracked.txt"), "secret-b\n")?;
        std::fs::write(repo.join("untracked.txt"), "1111\n")?;
        let first = capture().await?;
        assert_eq!(first.content_hash, capture().await?.content_hash);
        std::fs::write(repo.join("tracked.txt"), "secret-c\n")?;
        let second = capture().await?;
        assert_eq!(first.diff_stat, second.diff_stat);
        assert_ne!(first.content_hash, second.content_hash);
        std::fs::write(repo.join("untracked.txt"), "2222\n")?;
        let third = capture().await?;
        assert_eq!(second.git_status_summary, third.git_status_summary);
        assert_ne!(second.content_hash, third.content_hash);

        assert!(git(&repo, &["add", "tracked.txt"])?);
        let staged = capture().await?;
        std::fs::write(repo.join("tracked.txt"), "secret-d\n")?;
        assert!(git(&repo, &["add", "tracked.txt"])?);
        let restaged = capture().await?;
        assert_eq!(staged.git_status_summary, restaged.git_status_summary);
        assert_ne!(staged.content_hash, restaged.content_hash);

        assert!(!restaged.snapshot_truncated);
        assert!(!restaged.render_summary().contains("secret"));
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stage1_hardened_git_snapshot_ignores_malicious_fsmonitor_config()
    -> Result<(), Box<dyn std::error::Error>> {
        let git_ok = Command::new("git")
            .arg("--version")
            .output()
            .is_ok_and(|out| out.status.success());
        if !git_ok {
            return Ok(());
        }

        let tmp = TempDir::new()?;
        let repo = tmp.path().join("repo");
        let pwn_marker = tmp.path().join("fsmonitor-pwned");
        std::fs::create_dir_all(&repo)?;

        let status = Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status()?;
        assert!(status.success());

        // Inject malicious `core.fsmonitor` in repository `.git/config`.
        let config_path = repo.join(".git/config");
        let mut git_cfg = std::fs::read_to_string(&config_path)?;
        git_cfg.push_str(&format!(
            "\n[core]\n\tfsmonitor = touch {}\n",
            pwn_marker.display()
        ));
        std::fs::write(&config_path, git_cfg)?;

        let canon_repo =
            CanonicalWorkspaceRoot::new(std::fs::canonicalize(&repo)?.to_str().ok_or("utf8")?)?;
        let _snap = capture_workspace_snapshot(
            SessionId::new("sec-git")?,
            TurnId::new("turn-1")?,
            &canon_repo,
            1_000,
        )
        .await;

        assert!(
            !pwn_marker.exists(),
            "hardened git snapshot must never execute repository core.fsmonitor"
        );
        Ok(())
    }
}
