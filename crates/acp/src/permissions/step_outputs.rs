// SPDX-License-Identifier: AGPL-3.0-only

//! Lifecycle and on-disk verification of the `agy` read-only exceptions.

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, StepOutputScope};
use kat0_nexus_core::runtime::NativeSessionHandle;
use kat0_nexus_core::session::{RuntimeId, SessionId};
use kat0_nexus_runtimes::WorkspaceSandbox;

use super::WorkspacePermissionManager;
use crate::redaction::redact_async;

/// The only runtime that stores truncated outputs under a protected root.
const STEP_OUTPUT_RUNTIME: &str = "antigravity";

impl WorkspacePermissionManager {
    /// Binds the step output exception of `session_id` to its active native
    /// session, replacing the previous one. Other runtimes end up without any.
    pub(crate) async fn bind_step_outputs(
        &self,
        session_id: &SessionId,
        native_session: &NativeSessionHandle,
    ) {
        let scope = (native_session.runtime_id.as_str() == STEP_OUTPUT_RUNTIME)
            .then(|| {
                self.credential_roots
                    .step_output_scope(&native_session.native_session_id)
            })
            .flatten();
        let mut scopes = self.step_outputs.write().await;
        match scope {
            Some(scope) => scopes.insert(session_id.clone(), scope),
            None => scopes.remove(session_id),
        };
    }

    /// Revokes the step output exception of `session_id`.
    pub(crate) async fn revoke_step_outputs(&self, session_id: &SessionId) {
        self.step_outputs.write().await.remove(session_id);
    }

    pub(crate) async fn step_output_scope(
        &self,
        session_id: &SessionId,
        runtime_id: &RuntimeId,
    ) -> Option<StepOutputScope> {
        if runtime_id.as_str() != STEP_OUTPUT_RUNTIME {
            return None;
        }
        self.step_outputs.read().await.get(session_id).cloned()
    }

    /// Reads a scoped file through a sandbox rooted at the authorized directory.
    pub(super) async fn read_scoped_output(
        &self,
        scope: &StepOutputScope,
        directory: &str,
        output: &str,
    ) -> Result<String, CoreError> {
        let root = CanonicalWorkspaceRoot::new(directory)?;
        let credential_roots = scope.credential_roots();
        let output = output.to_owned();
        let max_bytes = self.limits.max_tool_output_bytes;
        let raw = tokio::task::spawn_blocking(move || {
            // The sandbox follows symlinks in its own root, so the root must be the real one.
            let is_canonical = std::fs::canonicalize(root.as_str())
                .is_ok_and(|real| real.as_os_str() == root.as_str());
            if !is_canonical {
                return Err(CoreError::PermissionDenied(
                    "the read-only directory is not canonical".to_owned(),
                ));
            }
            WorkspaceSandbox::open_with_credential_roots(root, credential_roots)?
                .read_text_file(&output, max_bytes)
        })
        .await
        .map_err(|err| CoreError::Runtime(format!("sandbox read task failed: {err}")))??;
        Ok(redact_async(self.redactor.snapshot(), raw).await)
    }
}

/// Returns whether every path exists and still resolves inside `scope`.
pub(super) async fn resolve_inside(scope: &StepOutputScope, paths: &[String]) -> bool {
    for path in paths {
        let Some((directory, _)) = scope.scope_target(path) else {
            return false;
        };
        let is_contained = tokio::fs::canonicalize(path).await.is_ok_and(|resolved| {
            resolved
                .to_str()
                .and_then(|resolved| scope.scope_target(resolved))
                .is_some_and(|(resolved_directory, _)| resolved_directory == directory)
        });
        if !is_contained {
            return false;
        }
    }
    true
}
