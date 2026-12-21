// SPDX-License-Identifier: AGPL-3.0-only

//! Descriptor-confined workspace filesystem & command sandbox (`cap-std`).
//!
//! Opens the authorized canonical workspace root via [`cap_std::fs::Dir`] so
//! every mediated read/write operation is resolved relative to the root file
//! descriptor, blocking `..` traversal, symlink escapes, and TOCTOU races
//! without `unsafe` code.

use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use cap_std::fs::Dir;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, ProtectedCredentialRoots, git_read_subcommand, targets_git_metadata,
};
use kat0_nexus_core::redaction::SecretRedactor;
use kat0_nexus_core::runtime::MediatedCommandOutput;
use tokio::sync::mpsc;

use crate::supervisor::{
    ChildEnvPolicy, DEFAULT_SHUTDOWN_GRACE, ManagedProcess, ProcessRunError, ProcessSpawnSpec,
};

/// Default timeout for sandboxed workspace terminal commands.
pub const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(120);

/// Output retention and live forwarding for a mediated command.
pub struct CommandCaptureOptions<'a> {
    /// Shared byte budget for stdout and stderr.
    pub max_bytes: usize,
    /// Keep the latest output without an omission marker for ACP terminals.
    pub suffix_only: bool,
    /// Secrets to redact before retaining or forwarding output.
    pub redactor: &'a SecretRedactor,
    /// Optional bounded channel for redacted output chunks.
    pub chunk_tx: Option<mpsc::Sender<String>>,
}

/// Capability-confined workspace handle backed by `cap-std::fs::Dir`.
///
/// Guarantees zero inheritance to parent directories or sibling workspaces and
/// enforces kernel/descriptor-level containment against symlinks and TOCTOU.
pub struct WorkspaceSandbox {
    root: CanonicalWorkspaceRoot,
    dir: Dir,
    credential_roots: ProtectedCredentialRoots,
}

impl std::fmt::Debug for WorkspaceSandbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkspaceSandbox")
            .field("root", &self.root)
            .finish()
    }
}

impl WorkspaceSandbox {
    /// Opens an already-canonicalized workspace directory as a capability root.
    pub fn open(root: CanonicalWorkspaceRoot) -> Result<Self, CoreError> {
        Self::open_with_credential_roots(root, ProtectedCredentialRoots::default())
    }

    /// Opens a workspace with the resolved personal credential roots blocked.
    pub fn open_with_credential_roots(
        root: CanonicalWorkspaceRoot,
        credential_roots: ProtectedCredentialRoots,
    ) -> Result<Self, CoreError> {
        let dir =
            Dir::open_ambient_dir(root.as_str(), cap_std::ambient_authority()).map_err(|err| {
                CoreError::PermissionDenied(format!(
                    "failed to open capability root '{}': {err}",
                    root.as_str()
                ))
            })?;
        Ok(Self {
            root,
            dir,
            credential_roots,
        })
    }

    /// Returns the canonical workspace root bound to this sandbox.
    #[must_use]
    pub fn root(&self) -> &CanonicalWorkspaceRoot {
        &self.root
    }

    fn reject_special_node(&self, rel: &Path) -> Result<(), CoreError> {
        #[cfg(unix)]
        {
            use cap_std::fs::FileTypeExt;
            if let Ok(meta) = self.dir.symlink_metadata(rel) {
                let ft = meta.file_type();
                if ft.is_socket() || ft.is_fifo() || ft.is_char_device() || ft.is_block_device() {
                    return Err(CoreError::PermissionDenied(format!(
                        "sandbox refused access to special filesystem node '{}'",
                        rel.display()
                    )));
                }
            }
            // `fstatat` (via `dir.metadata`) inspects the symlink target without opening
            // a FIFO, preventing blocking hangs on symlinks-to-FIFOs or sockets.
            if let Ok(target_meta) = self.dir.metadata(rel) {
                let ft = target_meta.file_type();
                if ft.is_socket() || ft.is_fifo() || ft.is_char_device() || ft.is_block_device() {
                    return Err(CoreError::PermissionDenied(format!(
                        "sandbox refused access to special filesystem node '{}'",
                        rel.display()
                    )));
                }
            }
        }
        #[cfg(not(unix))]
        let _ = rel;
        Ok(())
    }

    /// Resolves `raw_path` (absolute or workspace-relative) into a strictly
    /// relative path inside `self.root`, rejecting traversal (`..`), sibling
    /// prefixes, home expansion (`~`), NUL bytes, and personal credential paths.
    pub fn normalize_relative_path(&self, raw_path: &str) -> Result<PathBuf, CoreError> {
        if raw_path.is_empty() || raw_path.contains('\0') {
            return Err(CoreError::PermissionDenied(
                "filesystem path must be non-empty and contain no NUL bytes".to_owned(),
            ));
        }
        if self.credential_roots.protects_path(&self.root, raw_path) {
            return Err(CoreError::PermissionDenied(format!(
                "refusing access to protected credential path '{raw_path}'"
            )));
        }
        if raw_path.starts_with('~') {
            return Err(CoreError::PermissionDenied(format!(
                "path '{raw_path}' escapes workspace '{}'",
                self.root.as_str()
            )));
        }

        let candidate = Path::new(raw_path);
        let rel_path = if candidate.is_absolute() {
            if !self.root.strictly_contains_lexical(raw_path) {
                return Err(CoreError::PermissionDenied(format!(
                    "path '{raw_path}' is outside authorized workspace '{}'",
                    self.root.as_str()
                )));
            }
            candidate
                .strip_prefix(self.root.as_str())
                .map_err(|_| {
                    CoreError::PermissionDenied(format!(
                        "path '{raw_path}' is outside authorized workspace '{}'",
                        self.root.as_str()
                    ))
                })?
                .to_path_buf()
        } else {
            candidate.to_path_buf()
        };

        let mut clean = PathBuf::new();
        for comp in rel_path.components() {
            match comp {
                Component::Normal(seg) => clean.push(seg),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(CoreError::PermissionDenied(format!(
                        "path '{raw_path}' contains forbidden traversal component"
                    )));
                }
            }
        }

        if clean.as_os_str().is_empty() {
            return Err(CoreError::PermissionDenied(
                "file operation must target a file inside workspace, not the root directory"
                    .to_owned(),
            ));
        }
        Ok(clean)
    }

    /// Reads a UTF-8 text file strictly inside the capability root via `cap-std`,
    /// blocking symlink escapes, traversal, TOCTOU, and files larger than `max_bytes`.
    pub fn read_text_file(&self, raw_path: &str, max_bytes: usize) -> Result<String, CoreError> {
        let rel = self.normalize_relative_path(raw_path)?;
        let file = self.open_read_target(&rel).map_err(|err| {
            CoreError::PermissionDenied(format!(
                "sandbox refused reading '{}': {err}",
                rel.display()
            ))
        })?;
        // Only read regular files, as verified on the opened descriptor.
        let opened_meta = file.metadata().map_err(|err| {
            CoreError::PermissionDenied(format!(
                "sandbox failed inspecting opened file '{}': {err}",
                rel.display()
            ))
        })?;
        if !opened_meta.is_file() {
            return Err(CoreError::PermissionDenied(format!(
                "sandbox refused reading non-regular file '{}'",
                rel.display()
            )));
        }

        let mut buf = Vec::new();
        let mut limited = file.take((max_bytes.saturating_add(1)) as u64);
        limited.read_to_end(&mut buf).map_err(|err| {
            CoreError::Runtime(format!("failed reading '{}': {err}", rel.display()))
        })?;
        if buf.len() > max_bytes {
            return Err(CoreError::BudgetExceeded {
                requested: buf.len(),
                limit: max_bytes,
            });
        }
        String::from_utf8(buf).map_err(|err| {
            CoreError::Runtime(format!(
                "file '{}' is not valid UTF-8: {err}",
                rel.display()
            ))
        })
    }

    fn open_read_target(&self, rel: &Path) -> std::io::Result<std::fs::File> {
        self.reject_special_node(rel)
            .map_err(std::io::Error::other)?;
        let resolved = self.dir.canonicalize(rel)?;
        let absolute = Path::new(self.root.as_str()).join(&resolved);
        if self
            .credential_roots
            .protects_path(&self.root, &absolute.to_string_lossy())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "resolved path targets protected credentials",
            ));
        }
        self.reject_special_node(&resolved)
            .map_err(std::io::Error::other)?;
        self.open_without_following(&resolved)
    }

    /// Opens `resolved` for reading, refusing symlinks in every component.
    #[cfg(unix)]
    pub(crate) fn open_without_following(&self, resolved: &Path) -> std::io::Result<std::fs::File> {
        use rustix::fs::{Mode, OFlags, openat};

        // Open each verified component relative to its pinned parent. Refuse any
        // symlink substituted after canonicalization and never block on a FIFO.
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let mut components = resolved.components().peekable();
        let mut parent = None;
        while let Some(Component::Normal(name)) = components.next() {
            let flags = if components.peek().is_some() {
                flags | OFlags::DIRECTORY
            } else {
                flags
            };
            let fd = match &parent {
                Some(dir) => openat(dir, name, flags, Mode::empty())?,
                None => openat(&self.dir, name, flags, Mode::empty())?,
            };
            parent = Some(fd);
        }
        parent
            .map(std::fs::File::from)
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    }

    /// Opens `resolved` for reading, confined to the workspace root.
    #[cfg(not(unix))]
    pub(crate) fn open_without_following(&self, resolved: &Path) -> std::io::Result<std::fs::File> {
        self.dir.open(resolved).map(cap_std::fs::File::into_std)
    }

    /// Writes a UTF-8 text file strictly inside the capability root via `cap-std`,
    /// creating missing parent directories inside the root while blocking
    /// symlink escapes, traversal, and TOCTOU.
    pub fn write_text_file(
        &self,
        raw_path: &str,
        content: &str,
        max_bytes: usize,
    ) -> Result<(), CoreError> {
        if targets_git_metadata(raw_path) {
            return Err(CoreError::PermissionDenied(format!(
                "sandbox refused writing protected Git metadata path '{raw_path}'"
            )));
        }
        if content.len() > max_bytes {
            return Err(CoreError::BudgetExceeded {
                requested: content.len(),
                limit: max_bytes,
            });
        }
        let rel = self.normalize_relative_path(raw_path)?;
        self.reject_special_node(&rel)?;
        self.write_without_following(&rel, content.as_bytes())
            .map_err(|err| {
                CoreError::PermissionDenied(format!(
                    "sandbox refused writing '{}': {err}",
                    rel.display()
                ))
            })
    }

    #[cfg(unix)]
    fn write_without_following(&self, rel: &Path, content: &[u8]) -> std::io::Result<()> {
        use std::io::Write;
        use std::os::fd::AsFd;

        use rustix::fs::{Mode, OFlags, mkdirat, openat};
        use rustix::io::Errno;

        let flags = OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let mut components = rel.components().peekable();
        let mut parent = None;
        while let Some(Component::Normal(name)) = components.next() {
            let dir = parent
                .as_ref()
                .map_or_else(|| self.dir.as_fd(), AsFd::as_fd);
            if components.peek().is_none() {
                let fd = openat(
                    dir,
                    name,
                    flags | OFlags::WRONLY | OFlags::CREATE,
                    Mode::from_bits_truncate(0o666),
                )?;
                let mut file = std::fs::File::from(fd);
                if !file.metadata()?.is_file() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "expected a regular file",
                    ));
                }
                file.set_len(0)?;
                return file.write_all(content);
            }

            // Pin each directory before opening the next component. A concurrent
            // substitution with a symlink cannot redirect the write.
            let dir_flags = flags | OFlags::RDONLY | OFlags::DIRECTORY;
            let child = match openat(dir, name, dir_flags, Mode::empty()) {
                Err(Errno::NOENT) => {
                    match mkdirat(dir, name, Mode::from_bits_truncate(0o777)) {
                        Ok(()) | Err(Errno::EXIST) => {}
                        Err(error) => return Err(error.into()),
                    }
                    openat(dir, name, dir_flags, Mode::empty())?
                }
                result => result?,
            };
            parent = Some(child);
        }
        Err(std::io::Error::from(std::io::ErrorKind::InvalidInput))
    }

    #[cfg(not(unix))]
    fn write_without_following(&self, rel: &Path, content: &[u8]) -> std::io::Result<()> {
        let mut prefix = PathBuf::new();
        for component in rel.components() {
            prefix.push(component);
            if self
                .dir
                .symlink_metadata(&prefix)
                .is_ok_and(|meta| meta.file_type().is_symlink())
            {
                return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
            }
        }
        if let Some(parent) = rel.parent()
            && !parent.as_os_str().is_empty()
        {
            self.dir.create_dir_all(parent)?;
        }
        self.dir.write(rel, content)
    }

    /// Executes `command` with separated `args` (never through a shell), pinned
    /// to `self.root` inside an isolated Unix process group with bounded output
    /// and graceful timeout termination (`SIGTERM -> grace -> SIGKILL`).
    pub async fn run_command(
        root: &CanonicalWorkspaceRoot,
        command: &str,
        args: &[String],
        timeout: Duration,
        max_output_bytes: usize,
    ) -> Result<MediatedCommandOutput, CoreError> {
        Self::run_command_streaming(root, command, args, timeout, max_output_bytes, None).await
    }

    /// Executes `command` with separated `args` inside `root` while streaming
    /// bounded stdout/stderr chunks to an optional bounded channel `chunk_tx`.
    ///
    /// Execution always remains strictly inside `WorkspaceSandbox` (never
    /// delegated to client `terminal/create`) with an allowlist-only child
    /// environment so parent credential variables never leak to commands.
    pub async fn run_command_streaming(
        root: &CanonicalWorkspaceRoot,
        command: &str,
        args: &[String],
        timeout: Duration,
        max_output_bytes: usize,
        chunk_tx: Option<mpsc::Sender<String>>,
    ) -> Result<MediatedCommandOutput, CoreError> {
        Self::run_command_until(
            root,
            command,
            args,
            timeout,
            CommandCaptureOptions {
                max_bytes: max_output_bytes,
                suffix_only: false,
                redactor: &SecretRedactor::new(),
                chunk_tx,
            },
            std::future::pending(),
        )
        .await
    }

    /// Executes a sandboxed command, terminating its process group and reaping
    /// the child before returning when `cancelled` resolves or a timeout expires.
    pub async fn run_command_until(
        root: &CanonicalWorkspaceRoot,
        command: &str,
        args: &[String],
        timeout: Duration,
        capture: CommandCaptureOptions<'_>,
        cancelled: impl Future<Output = ()>,
    ) -> Result<MediatedCommandOutput, CoreError> {
        tokio::pin!(cancelled);
        tokio::select! {
            biased;
            () = &mut cancelled => return Err(CoreError::Runtime("mediated command cancelled".to_owned())),
            () = std::future::ready(()) => {}
        }
        let mut hardened_args;
        let args = if command
            .rsplit('/')
            .next()
            .is_some_and(|name| name.trim() == "git")
            && let Some(index) = git_read_subcommand(args)
        {
            hardened_args = crate::workspace::hardened_git_prefix();
            hardened_args.extend_from_slice(&args[..=index]);
            if matches!(args[index].as_str(), "diff" | "log" | "show") {
                hardened_args.extend(["--no-ext-diff", "--no-textconv"].map(str::to_owned));
            }
            hardened_args.extend_from_slice(&args[index + 1..]);
            &hardened_args
        } else {
            args
        };
        let mut proc = ManagedProcess::spawn_with_policy(ProcessSpawnSpec {
            program: command,
            args,
            current_dir: Some(Path::new(root.as_str())),
            env_policy: ChildEnvPolicy::AllowlistOnly { blocked: &[] },
            extra_env: &[],
            stdin: Stdio::null(),
            stdout: Stdio::piped(),
            stderr: Stdio::piped(),
        })
        .await
        .map_err(|err| {
            CoreError::Runtime(format!(
                "failed to spawn sandboxed command '{command}': {err}"
            ))
        })?;

        let stdout = proc
            .take_stdout()
            .ok_or_else(|| CoreError::Runtime("missing command stdout pipe".to_owned()))?;
        let stderr = proc
            .take_stderr()
            .ok_or_else(|| CoreError::Runtime("missing command stderr pipe".to_owned()))?;
        let capture = crate::command_capture::capture_command(
            stdout,
            stderr,
            capture.max_bytes,
            capture.suffix_only,
            capture.redactor,
            capture.chunk_tx,
        );
        match proc
            .wait_with_capture(timeout, DEFAULT_SHUTDOWN_GRACE, capture, cancelled)
            .await
        {
            Ok((status, (output, truncated))) => Ok(MediatedCommandOutput {
                exit_code: status.code(),
                output,
                truncated,
            }),
            Err(ProcessRunError::TimedOut { .. }) => Err(CoreError::Runtime(format!(
                "command '{command}' timed out after {}s and was terminated",
                timeout.as_secs()
            ))),
            Err(ProcessRunError::Cancelled) => {
                Err(CoreError::Runtime("mediated command cancelled".to_owned()))
            }
            Err(ProcessRunError::Io(err)) => Err(CoreError::Runtime(format!(
                "I/O error while executing '{command}': {err}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn canonical_root(dir: &TempDir) -> Result<CanonicalWorkspaceRoot, Box<dyn std::error::Error>> {
        let canon = dir.path().canonicalize()?;
        let text = canon.to_str().ok_or("non-utf8 tempdir")?;
        Ok(CanonicalWorkspaceRoot::new(text)?)
    }

    #[cfg(unix)]
    #[test]
    fn relocated_credentials_are_blocked_by_absolute_relative_and_symlink_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let root = canonical_root(&dir)?;
        let relocated = Path::new(root.as_str()).join("agent-data");
        std::fs::create_dir(&relocated)?;
        std::fs::write(relocated.join("state"), "fixture")?;
        std::os::unix::fs::symlink("agent-data/state", dir.path().join("alias"))?;
        let sandbox = WorkspaceSandbox::open_with_credential_roots(
            root,
            ProtectedCredentialRoots::new(None, vec![relocated.clone()]),
        )?;

        for path in [
            relocated
                .join("state")
                .to_str()
                .ok_or("invalid path")?
                .to_owned(),
            "agent-data/state".to_owned(),
            "nested/../agent-data/state".to_owned(),
            "alias".to_owned(),
        ] {
            assert!(sandbox.read_text_file(&path, 64).is_err(), "{path}");
            assert!(
                sandbox.write_text_file(&path, "changed", 64).is_err(),
                "{path}"
            );
        }
        assert_eq!(std::fs::read_to_string(relocated.join("state"))?, "fixture");
        sandbox.write_text_file(".claude/CLAUDE.md", "allowed", 64)?;
        assert_eq!(sandbox.read_text_file(".claude/CLAUDE.md", 64)?, "allowed");
        Ok(())
    }

    #[test]
    fn cap_std_sandbox_allows_in_root_and_blocks_traversal_and_malicious_symlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        let workspace_dir = TempDir::new()?;
        let outside_dir = TempDir::new()?;

        let outside_secret = outside_dir.path().join("outside-secret.txt");
        std::fs::write(&outside_secret, "TOP_SECRET_OUTSIDE")?;

        let root = canonical_root(&workspace_dir)?;
        let sandbox = WorkspaceSandbox::open(root.clone())?;

        // Normal in-workspace read/write works.
        sandbox.write_text_file("src/demo.rs", "fn demo() {}\n", 65_536)?;
        assert_eq!(
            sandbox.read_text_file("src/demo.rs", 65_536)?,
            "fn demo() {}\n"
        );
        let abs_inside = format!("{}/src/demo.rs", root.as_str());
        assert_eq!(
            sandbox.read_text_file(&abs_inside, 65_536)?,
            "fn demo() {}\n"
        );

        // Traversal and outside paths are blocked.
        assert!(
            sandbox
                .read_text_file("../outside-secret.txt", 65_536)
                .is_err()
        );
        assert!(
            sandbox
                .read_text_file(outside_secret.to_str().ok_or("utf8")?, 65_536)
                .is_err()
        );
        assert!(
            sandbox
                .write_text_file("../escape.txt", "pwn", 65_536)
                .is_err()
        );
        assert!(sandbox.read_text_file("~/.ssh/id_rsa", 65_536).is_err());

        // Malicious symlinks inside workspace pointing outside MUST be blocked by cap-std!
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let file_link = workspace_dir.path().join("evil-file-link");
            symlink(&outside_secret, &file_link)?;
            assert!(
                sandbox.read_text_file("evil-file-link", 65_536).is_err(),
                "cap-std must block reading through a symlink escaping workspace"
            );
            assert!(
                sandbox
                    .write_text_file("evil-file-link", "OVERWRITTEN", 65_536)
                    .is_err(),
                "cap-std must block writing through a symlink escaping workspace"
            );
            assert_eq!(
                std::fs::read_to_string(&outside_secret)?,
                "TOP_SECRET_OUTSIDE"
            );

            let dir_link = workspace_dir.path().join("evil-dir-link");
            symlink(outside_dir.path(), &dir_link)?;
            assert!(
                sandbox
                    .read_text_file("evil-dir-link/outside-secret.txt", 65_536)
                    .is_err(),
                "cap-std must block reading through a directory symlink escaping workspace"
            );
            assert!(
                sandbox
                    .write_text_file("evil-dir-link/pwn.txt", "pwn", 65_536)
                    .is_err(),
                "cap-std must block writing through a directory symlink escaping workspace"
            );
            assert!(!outside_dir.path().join("pwn.txt").exists());
        }

        // Writes to `.git` metadata inside the workspace are unconditionally blocked.
        assert!(
            sandbox
                .write_text_file(".git/hooks/pre-commit", "#!/bin/sh\necho pwn\n", 65_536)
                .is_err(),
            "cap-std sandbox must refuse writing to .git metadata"
        );
        Ok(())
    }

    #[tokio::test]
    async fn sandbox_run_command_streaming_forwards_bounded_chunks()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let root = canonical_root(&dir)?;
        let (tx, mut rx) = mpsc::channel::<String>(16);

        let args = vec!["hello-stream-chunk".to_owned()];
        let out = WorkspaceSandbox::run_command_streaming(
            &root,
            "echo",
            &args,
            Duration::from_secs(5),
            1024,
            Some(tx),
        )
        .await?;
        assert_eq!(out.exit_code, Some(0));
        assert!(out.output.contains("hello-stream-chunk"));

        let mut streamed = String::new();
        while let Some(chunk) = rx.recv().await {
            streamed.push_str(&chunk);
        }
        assert!(streamed.contains("hello-stream-chunk"));
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn command_redacts_before_retaining_head_and_tail()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let root = canonical_root(&dir)?;
        let long = "long-secret-".repeat(50);
        let head_secret = "head-secret-0123456789";
        let tail_secret = "tail-secret-0123456789";
        let mut redactor = SecretRedactor::new();
        for secret in [&*long, head_secret, tail_secret] {
            redactor.register(secret.to_owned().into());
        }
        let payload = format!(
            "begin{long}{}{head_secret}{}{tail_secret}{}end",
            "x".repeat(42),
            "y".repeat(4000),
            "z".repeat(40)
        );
        for suffix_only in [false, true] {
            let (tx, mut rx) = mpsc::channel(16);
            let result = WorkspaceSandbox::run_command_until(
                &root,
                "echo",
                std::slice::from_ref(&payload),
                Duration::from_secs(5),
                CommandCaptureOptions {
                    max_bytes: 128,
                    suffix_only,
                    redactor: &redactor,
                    chunk_tx: Some(tx),
                },
                std::future::pending(),
            )
            .await?;
            assert!(result.truncated);
            assert!(result.output.len() <= 128);
            assert!(result.output.ends_with("end\n"));
            assert!(!result.output.contains("secret"));
            assert!(!result.output.contains("0123456789"));
            if !suffix_only {
                assert!(result.output.starts_with("begin[REDACTED]"));
                assert!(result.output.contains("bytes omitted"));
            }
            while let Some(chunk) = rx.recv().await {
                assert!(!chunk.contains("secret"));
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn command_preserves_stderr_when_stdout_exceeds_three_budgets()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let root = canonical_root(&dir)?;
        let args = [
            "-c".to_owned(),
            format!(
                "printf '%s' '{}'; printf 'diagnostic' >&2; exit 1",
                format_args!("head{}tail", "x".repeat(384))
            ),
        ];
        let result =
            WorkspaceSandbox::run_command(&root, "sh", &args, Duration::from_secs(5), 128).await?;
        assert_eq!(result.exit_code, Some(1));
        assert!(result.truncated);
        assert!(result.output.len() <= 128);
        assert!(result.output.starts_with("head"));
        assert!(result.output.ends_with("tail\ndiagnostic"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn sandbox_checks_credential_names_and_resolved_read_targets()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        for name in [".env", ".env.example"] {
            std::fs::write(dir.path().join(name), "test fixture")?;
        }
        std::os::unix::fs::symlink(".env", dir.path().join("config"))?;
        std::os::unix::fs::symlink(".env.example", dir.path().join("template"))?;
        let sandbox = WorkspaceSandbox::open(canonical_root(&dir)?)?;
        for name in [".env", "config"] {
            assert!(matches!(
                sandbox.read_text_file(name, 1024),
                Err(CoreError::PermissionDenied(_))
            ));
        }
        assert_eq!(sandbox.read_text_file("template", 1024)?, "test fixture");
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stage1_sandbox_blocks_internal_git_symlink_fifo_and_strips_child_env()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new()?;
        std::fs::create_dir_all(dir.path().join(".git/hooks"))?;
        std::fs::write(dir.path().join(".git/hooks/post-checkout"), "clean\n")?;

        // S-H5: Intra-workspace symlink targeting `.git/hooks/post-checkout` must be blocked.
        symlink(".git/hooks/post-checkout", dir.path().join("hook-alias"))?;
        symlink(".git/hooks", dir.path().join("hooks-dir-alias"))?;

        let root = canonical_root(&dir)?;
        let sandbox = WorkspaceSandbox::open(root.clone())?;
        assert!(
            sandbox
                .write_text_file("hook-alias", "#!/bin/sh\npwn\n", 1024)
                .is_err(),
            "sandbox must refuse writing through file symlink to .git"
        );
        assert!(
            sandbox
                .write_text_file("hooks-dir-alias/post-checkout", "#!/bin/sh\npwn\n", 1024)
                .is_err(),
            "sandbox must refuse writing through directory symlink to .git"
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join(".git/hooks/post-checkout"))?,
            "clean\n"
        );

        // L2: FIFO inside workspace must be rejected immediately without blocking.
        let fifo_path = dir.path().join("hang.fifo");
        let mkfifo_ok = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::process::Command::new("mkfifo")
                .arg(&fifo_path)
                .status(),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .is_some_and(|s| s.success());
        if mkfifo_ok {
            assert!(
                sandbox.read_text_file("hang.fifo", 1024).is_err(),
                "sandbox must refuse reading FIFO nodes without blocking"
            );
        }

        // S-H1: Sandboxed commands run with allowlist-only env (no secret env leakage).
        let env_out =
            WorkspaceSandbox::run_command(&root, "env", &[], Duration::from_secs(5), 65_536)
                .await?;
        assert_eq!(env_out.exit_code, Some(0));
        for line in env_out.output.lines() {
            if let Some((key, _)) = line.split_once('=') {
                assert!(
                    kat0_nexus_core::permissions::is_allowed_subprocess_env_key(key)
                        || key == "PWD"
                        || key == "SHLVL"
                        || key == "_",
                    "unexpected non-allowlisted env var '{key}' leaked into sandbox child"
                );
            }
        }
        Ok(())
    }
}
