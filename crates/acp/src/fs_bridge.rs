// SPDX-License-Identifier: AGPL-3.0-only

//! Opt-in ACP client filesystem delegation (`fs/read_text_file` and
//! `fs/write_text_file`) exposing unsaved editor buffers and populating the
//! editor's Action Log when `permissions.fs_backend = "client"`.
//!
//! Security invariants:
//! 1. Invoked strictly *after* [`crate::permissions::WorkspacePermissionManager`]
//!    authorizes the operation (`kat0-nexus ∩ runtime ∩ OS ∩ MCP`).
//! 2. Unconditionally blocks writes targeting `.git` metadata.
//! 3. Canonicalizes target paths and verifies strict containment inside
//!    `CanonicalWorkspaceRoot` (rejecting `..` traversal and symlink escapes).
//! 4. Enforces [`PayloadLimits`] byte quotas and redacts reads through
//!    [`SecretRedactor`].
//! 5. Falls back to `cap-std` (`Ok(None)`) ONLY when the connected client did
//!    not negotiate `fs.*`; client rejections return `Err(...)` with zero silent
//!    bypass.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use kat0_nexus_core::capabilities::NegotiatedClientCapabilities;
use kat0_nexus_core::config::PayloadLimits;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, targets_git_metadata};
use kat0_nexus_core::redaction::SharedRedactor;
use kat0_nexus_core::runtime::BoxFuture;
use kat0_nexus_core::session::SessionId;
use kat0_nexus_core::traits::ClientFsDelegate;
use serde_json::{Value, json};
use tokio::sync::RwLock;

use crate::outbound_rpc::OutboundClientRpc;
use crate::redaction::redact_async;

const CLIENT_FS_TIMEOUT: Duration = Duration::from_secs(30);

/// Bidirectional ACP `fs/*` bridge implementing [`ClientFsDelegate`].
pub(crate) struct ClientFsBridge {
    rpc: Arc<OutboundClientRpc>,
    client_capabilities: Arc<RwLock<NegotiatedClientCapabilities>>,
    limits: PayloadLimits,
    redactor: SharedRedactor,
}

impl std::fmt::Debug for ClientFsBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientFsBridge")
            .field("max_message_bytes", &self.limits.max_message_bytes)
            .field("max_tool_output_bytes", &self.limits.max_tool_output_bytes)
            .finish()
    }
}

impl ClientFsBridge {
    /// Creates a new [`ClientFsBridge`] bound to the live ACP client RPC channel
    /// and negotiated client capabilities.
    #[must_use]
    pub(crate) fn new(
        rpc: Arc<OutboundClientRpc>,
        client_capabilities: Arc<RwLock<NegotiatedClientCapabilities>>,
        limits: PayloadLimits,
        redactor: SharedRedactor,
    ) -> Self {
        Self {
            rpc,
            client_capabilities,
            limits,
            redactor,
        }
    }
}

impl ClientFsDelegate for ClientFsBridge {
    fn try_read_text_file(
        &self,
        session_id: SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        path: String,
    ) -> BoxFuture<'_, Result<Option<String>, CoreError>> {
        Box::pin(async move {
            let caps = *self.client_capabilities.read().await;
            if !caps.fs_read_text_file {
                return Ok(None);
            }

            let resolved = resolve_contained_workspace_path(&workspace_root, &path)?;
            let params = json!({
                "sessionId": session_id.as_str(),
                "path": resolved,
            });
            let mut resp = self
                .rpc
                .send_request("fs/read_text_file", params, CLIENT_FS_TIMEOUT)
                .await
                .map_err(|err| {
                    CoreError::PermissionDenied(format!(
                        "client rejected delegated fs/read_text_file: {err}"
                    ))
                })?;

            let content = resp
                .get_mut("content")
                .map(Value::take)
                .and_then(|value| match value {
                    Value::String(content) => Some(content),
                    _ => None,
                })
                .ok_or_else(|| {
                    CoreError::Runtime(
                        "client fs/read_text_file response missing string 'content'".to_owned(),
                    )
                })?;

            if content.len() > self.limits.max_tool_output_bytes {
                return Err(CoreError::BudgetExceeded {
                    requested: content.len(),
                    limit: self.limits.max_tool_output_bytes,
                });
            }

            Ok(Some(redact_async(self.redactor.snapshot(), content).await))
        })
    }

    fn try_write_text_file(
        &self,
        session_id: SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        path: String,
        content: String,
    ) -> BoxFuture<'_, Result<Option<()>, CoreError>> {
        Box::pin(async move {
            if targets_git_metadata(&path) {
                return Err(CoreError::PermissionDenied(format!(
                    "writes to Git metadata path '{path}' are blocked"
                )));
            }

            self.limits.check_message_bytes(content.len())?;

            let caps = *self.client_capabilities.read().await;
            if !caps.fs_write_text_file {
                return Ok(None);
            }

            let resolved = resolve_contained_workspace_path(&workspace_root, &path)?;
            if targets_git_metadata(&resolved) {
                return Err(CoreError::PermissionDenied(format!(
                    "resolved write path '{resolved}' targets protected Git metadata"
                )));
            }

            let params = json!({
                "sessionId": session_id.as_str(),
                "path": resolved,
                "content": content,
            });
            self.rpc
                .send_request("fs/write_text_file", params, CLIENT_FS_TIMEOUT)
                .await
                .map_err(|err| {
                    CoreError::PermissionDenied(format!(
                        "client rejected delegated fs/write_text_file: {err}"
                    ))
                })?;

            Ok(Some(()))
        })
    }
}

/// Validates and resolves `raw_path` (absolute or workspace-relative) strictly
/// inside `workspace_root`, rejecting NUL bytes, `..` traversal, and symlinks
/// pointing outside `workspace_root`.
pub(crate) fn resolve_contained_workspace_path(
    workspace_root: &CanonicalWorkspaceRoot,
    raw_path: &str,
) -> Result<String, CoreError> {
    if raw_path.trim().is_empty() || raw_path.contains('\0') {
        return Err(CoreError::InvalidPath(
            "filesystem path must be non-empty and contain no NUL bytes".to_owned(),
        ));
    }

    let input = Path::new(raw_path);
    if input
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(CoreError::PermissionDenied(format!(
            "path '{raw_path}' contains forbidden '..' traversal"
        )));
    }

    let joined: PathBuf = if input.is_absolute() {
        input.to_path_buf()
    } else {
        Path::new(workspace_root.as_str()).join(input)
    };

    // Walk every component inside `workspace_root` using `symlink_metadata` so
    // existing and dangling symlinks are unconditionally rejected before client delegation.
    let resolved = resolve_no_symlinks_under_root(workspace_root, &joined)?;
    let resolved_str = resolved
        .to_str()
        .ok_or_else(|| CoreError::InvalidPath("resolved path is not valid UTF-8".to_owned()))?;

    if !workspace_root.strictly_contains_lexical(resolved_str) {
        return Err(CoreError::PermissionDenied(format!(
            "path '{raw_path}' resolves outside authorized workspace '{}'",
            workspace_root.as_str()
        )));
    }

    Ok(resolved_str.to_owned())
}

fn resolve_no_symlinks_under_root(
    workspace_root: &CanonicalWorkspaceRoot,
    candidate: &Path,
) -> Result<PathBuf, CoreError> {
    let root_path = Path::new(workspace_root.as_str());
    let rel = candidate.strip_prefix(root_path).map_err(|_| {
        CoreError::PermissionDenied(format!(
            "path '{}' is outside authorized workspace '{}'",
            candidate.display(),
            workspace_root.as_str()
        ))
    })?;

    let mut cur = root_path.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                cur.push(seg);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(CoreError::PermissionDenied(format!(
                                "refusing delegated filesystem access through symlink '{}'",
                                cur.display()
                            )));
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(CoreError::InvalidPath(format!(
                            "failed to inspect '{}': {err}",
                            cur.display()
                        )));
                    }
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CoreError::PermissionDenied(format!(
                    "path '{}' contains forbidden component",
                    candidate.display()
                )));
            }
        }
    }

    Ok(cur)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kat0_nexus_core::redaction::SecretRedactor;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn abandoned_client_fs_requests_emit_cancel_request()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let root = CanonicalWorkspaceRoot::new(temp.path().canonicalize()?.to_string_lossy())?;
        let (out_tx, mut out_rx) = mpsc::channel(8);
        let rpc = Arc::new(OutboundClientRpc::new(out_tx));
        let caps = Arc::new(RwLock::new(NegotiatedClientCapabilities {
            fs_read_text_file: true,
            fs_write_text_file: true,
            ..NegotiatedClientCapabilities::default()
        }));
        let bridge = ClientFsBridge::new(
            Arc::clone(&rpc),
            caps,
            PayloadLimits::default(),
            SharedRedactor::new(SecretRedactor::new()),
        );
        let session_id = SessionId::new("fs-cancel-test")?;

        // 1. Abandoned `fs/read_text_file` emits `$/cancel_request` on drop.
        let read_req_id = {
            let read = bridge.try_read_text_file(
                session_id.clone(),
                root.clone(),
                "sample.txt".to_owned(),
            );
            tokio::pin!(read);
            let frame = tokio::select! {
                frame = out_rx.recv() => frame.ok_or("missing fs/read_text_file request")?,
                res = &mut read => return Err(format!("unexpected early read return: {res:?}").into()),
            };
            assert_eq!(frame["method"], "fs/read_text_file");
            frame["id"].clone()
        };
        let cancel = out_rx.recv().await.ok_or("missing $/cancel_request")?;
        assert_eq!(cancel["method"], "$/cancel_request");
        assert_eq!(cancel["params"]["requestId"], read_req_id);
        assert_eq!(rpc.pending_len(), 0);

        // 2. Abandoned `fs/write_text_file` emits `$/cancel_request` on drop.
        let write_req_id = {
            let write = bridge.try_write_text_file(
                session_id,
                root,
                "sample.txt".to_owned(),
                "hello".to_owned(),
            );
            tokio::pin!(write);
            let frame = tokio::select! {
                frame = out_rx.recv() => frame.ok_or("missing fs/write_text_file request")?,
                res = &mut write => return Err(format!("unexpected early write return: {res:?}").into()),
            };
            assert_eq!(frame["method"], "fs/write_text_file");
            frame["id"].clone()
        };
        let cancel = out_rx.recv().await.ok_or("missing $/cancel_request")?;
        assert_eq!(cancel["method"], "$/cancel_request");
        assert_eq!(cancel["params"]["requestId"], write_req_id);
        assert_eq!(rpc.pending_len(), 0);
        Ok(())
    }
}
