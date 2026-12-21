// SPDX-License-Identifier: AGPL-3.0-only

//! Async workspace path canonicalization, prompt block validation, and
//! cryptographic session nonce, and oversized text spilling helpers.

use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};

use agent_client_protocol::v1::schema::{ContentBlock, EmbeddedResourceResource};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::{ERR_INVALID_PARAMS, JsonRpcError};
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, ProtectedCredentialRoots, WorkspaceRootSet,
};
use kat0_nexus_core::redaction::SecretRedactor;
use kat0_nexus_core::runtime::{
    MAX_PROMPT_IMAGES, MAX_PROMPT_RESOURCES, PromptImage, PromptResource, extract_file_uri_path,
};
use kat0_nexus_core::session::PayloadBlob;
use kat0_nexus_core::text::truncate_utf8;
use kat0_nexus_core::time::now_epoch_ms;

/// Maximum UTF-8 byte length of the preview left in place of a spilled text.
const MAX_SPILL_PREVIEW_BYTES: usize = 256;

pub(super) async fn extract_prompt_content(
    blocks: &[ContentBlock],
    roots: &WorkspaceRootSet,
    credential_roots: &ProtectedCredentialRoots,
    redactor: &SecretRedactor,
) -> Result<(String, Vec<PromptImage>, Vec<PromptResource>), JsonRpcError> {
    let mut text_parts = Vec::new();
    let mut images = Vec::new();
    let mut resources = Vec::new();
    for block in blocks {
        match block {
            ContentBlock::Text(text) => text_parts.push(text.text.as_str()),
            ContentBlock::Image(image) => {
                if images.len() >= MAX_PROMPT_IMAGES {
                    return Err(JsonRpcError::new(
                        ERR_INVALID_PARAMS,
                        format!("prompt exceeds maximum of {MAX_PROMPT_IMAGES} image blocks"),
                    ));
                }
                let validated = PromptImage::new(&image.data, &image.mime_type, image.uri.clone())
                    .map_err(|err| JsonRpcError::new(ERR_INVALID_PARAMS, err.to_string()))?;
                images.push(validated);
            }
            ContentBlock::Resource(embedded) => {
                ensure_resource_capacity(&resources)?;
                match &embedded.resource {
                    EmbeddedResourceResource::TextResourceContents(text_res) => {
                        validate_resource_uri_inside_workspace(
                            &text_res.uri,
                            roots,
                            credential_roots,
                        )
                        .await?;
                        let redacted_body = redactor.redact(&text_res.text);
                        let validated = PromptResource::embedded_text(
                            &text_res.uri,
                            text_res.mime_type.clone(),
                            redacted_body,
                        )
                        .map_err(|err| JsonRpcError::new(ERR_INVALID_PARAMS, err.to_string()))?;
                        resources.push(validated);
                    }
                    _ => {
                        return Err(JsonRpcError::new(
                            ERR_INVALID_PARAMS,
                            "binary blob embedded resources are not supported; attach text resources or validated raster images",
                        ));
                    }
                }
            }
            ContentBlock::ResourceLink(link) => {
                ensure_resource_capacity(&resources)?;
                validate_resource_uri_inside_workspace(&link.uri, roots, credential_roots).await?;
                let validated =
                    PromptResource::resource_link(&link.name, &link.uri, link.mime_type.clone())
                        .map_err(|err| JsonRpcError::new(ERR_INVALID_PARAMS, err.to_string()))?;
                resources.push(validated);
            }
            _ => {}
        }
    }
    Ok((text_parts.join("\n"), images, resources))
}

fn ensure_resource_capacity(resources: &[PromptResource]) -> Result<(), JsonRpcError> {
    if resources.len() >= MAX_PROMPT_RESOURCES {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            format!("prompt exceeds maximum of {MAX_PROMPT_RESOURCES} embedded resource blocks"),
        ));
    }
    Ok(())
}

async fn validate_resource_uri_inside_workspace(
    uri: &str,
    roots: &WorkspaceRootSet,
    credential_roots: &ProtectedCredentialRoots,
) -> Result<(), JsonRpcError> {
    let Some(path) = extract_file_uri_path(uri)
        .map_err(|err| JsonRpcError::new(ERR_INVALID_PARAMS, err.to_string()))?
    else {
        return Ok(());
    };

    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            format!("embedded resource URI '{uri}' contains forbidden '..' traversal"),
        ));
    }

    let resolved = resolve_resource_path(&path).await.map_err(|err| {
        JsonRpcError::new(
            ERR_INVALID_PARAMS,
            format!("failed to resolve embedded resource: {err}"),
        )
    })?;
    let path_str = path.to_str().ok_or_else(|| {
        JsonRpcError::new(
            ERR_INVALID_PARAMS,
            "embedded resource path is not valid UTF-8",
        )
    })?;
    let resolved_str = resolved.to_str().ok_or_else(|| {
        JsonRpcError::new(
            ERR_INVALID_PARAMS,
            "embedded resource path is not valid UTF-8",
        )
    })?;
    let workspace = roots
        .resolve_owning_root(resolved_str)
        .unwrap_or_else(|| roots.primary());
    if credential_roots.protects_path(workspace, path_str)
        || credential_roots.protects_path(workspace, resolved_str)
    {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            "embedded resource targets a protected credential path",
        ));
    }
    if roots.resolve_owning_root(resolved_str).is_none() {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            format!("embedded resource '{uri}' resolves outside authorized workspace"),
        ));
    }
    Ok(())
}

pub(crate) async fn resolve_resource_path(path: &Path) -> io::Result<PathBuf> {
    for ancestor in path.ancestors() {
        match tokio::fs::symlink_metadata(ancestor).await {
            Ok(metadata) => {
                let resolved = tokio::fs::canonicalize(ancestor).await?;
                if ancestor == path {
                    return Ok(resolved);
                }
                if !metadata.is_dir() && !tokio::fs::metadata(&resolved).await?.is_dir() {
                    return Err(io::Error::from(io::ErrorKind::NotADirectory));
                }
                let suffix = path.strip_prefix(ancestor).map_err(io::Error::other)?;
                return Ok(resolved.join(suffix));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::from(io::ErrorKind::NotFound))
}

/// Replaces `text` longer than `max_bytes` by a preview citing a `payload_ref`,
/// returning the payload that must be persisted along with the citing event.
pub(crate) fn spill_large_output(text: String, max_bytes: usize) -> (String, Option<PayloadBlob>) {
    if text.len() <= max_bytes {
        return (text, None);
    }
    let preview = truncate_utf8(&text, max_bytes.min(MAX_SPILL_PREVIEW_BYTES));
    let blob = PayloadBlob::from_bytes(text.as_bytes().to_vec(), now_epoch_ms());
    let content = format!("{preview}...\n[payload_ref:{}]", blob.blob_hash.as_str());
    (content, Some(blob))
}

/// Validates and canonicalizes an ACP `cwd` without blocking Tokio worker threads.
pub(crate) async fn canonicalize_cwd(path: &Path) -> Result<CanonicalWorkspaceRoot, JsonRpcError> {
    if !path.is_absolute() {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            "ACP cwd must be an absolute path",
        ));
    }
    if path
        .components()
        .any(|part| part == std::path::Component::ParentDir)
    {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            "ACP cwd contains forbidden '..' traversal",
        ));
    }
    let invalid_cwd = |err| {
        JsonRpcError::new(
            ERR_INVALID_PARAMS,
            format!("failed to canonicalize cwd '{}': {err}", path.display()),
        )
    };
    let resolved = if tokio::fs::try_exists(path).await.map_err(invalid_cwd)? {
        tokio::fs::canonicalize(path).await
    } else {
        resolve_resource_path(path).await
    }
    .map_err(invalid_cwd)?;
    let as_str = resolved
        .to_str()
        .ok_or_else(|| JsonRpcError::new(ERR_INVALID_PARAMS, "ACP cwd is not valid UTF-8"))?;
    CanonicalWorkspaceRoot::new(as_str)
        .map_err(|err| JsonRpcError::new(ERR_INVALID_PARAMS, err.to_string()))
}

/// Returns 64 random bits in hexadecimal, making session and turn identifiers unique.
pub(crate) fn random_id_nonce() -> Result<String, CoreError> {
    let mut bytes = [0_u8; 8];
    getrandom::fill(&mut bytes)
        .map_err(|err| CoreError::Runtime(format!("CSPRNG failed for identifier nonce: {err}")))?;
    let mut out = String::with_capacity(16);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resources_require_authorized_roots_and_non_credential_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        let primary_dir = tempfile::tempdir()?;
        let primary = primary_dir.path().canonicalize()?;
        let extra_dir = tempfile::tempdir()?;
        let extra = extra_dir.path().canonicalize()?;
        let outside_dir = tempfile::tempdir()?;
        let outside = outside_dir.path().canonicalize()?;
        std::os::unix::fs::symlink(&outside, primary.join("outside"))?;
        std::fs::write(primary.join(".env"), "test fixture")?;
        std::os::unix::fs::symlink(".env", primary.join("config"))?;
        let roots = WorkspaceRootSet::new(
            CanonicalWorkspaceRoot::new(primary.to_str().ok_or("invalid UTF-8")?)?,
            vec![CanonicalWorkspaceRoot::new(
                extra.to_str().ok_or("invalid UTF-8")?,
            )?],
        )?;

        let relocated = primary.join("agent-data");
        std::fs::create_dir(&relocated)?;
        std::fs::write(relocated.join("state.txt"), "test fixture")?;
        std::os::unix::fs::symlink("agent-data/state.txt", primary.join("alias.txt"))?;
        let protected = ProtectedCredentialRoots::new(None, vec![relocated.clone()]);

        let alias_parent = tempfile::tempdir()?;
        let alias_primary = alias_parent.path().join("primary-link");
        std::os::unix::fs::symlink(&primary, &alias_primary)?;

        for candidate in [
            primary.join(".env"),
            primary.join("config"),
            relocated.join("state.txt"),
            primary.join("alias.txt"),
            primary.join("missing/../agent-data/state.txt"),
            primary.join("outside/missing/file.txt"),
            alias_primary.join(".env"),
            alias_primary.join("outside/missing/file.txt"),
        ] {
            assert!(
                validate_resource_uri_inside_workspace(
                    candidate.to_str().ok_or("invalid UTF-8")?,
                    &roots,
                    &protected,
                )
                .await
                .is_err()
            );
        }
        for candidate in [
            primary.join(".env.example"),
            primary.join(".claude/CLAUDE.md"),
            extra.join("src/missing.txt"),
            alias_primary.join("src/missing.txt"),
        ] {
            assert!(
                validate_resource_uri_inside_workspace(
                    candidate.to_str().ok_or("invalid UTF-8")?,
                    &roots,
                    &protected,
                )
                .await
                .is_ok()
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn cwd_resolves_existing_ancestors_and_rejects_inaccessible_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt as _;

        struct RestoreMode<'a>(&'a Path);
        impl Drop for RestoreMode<'_> {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o700));
            }
        }

        let real_dir = tempfile::tempdir()?;
        let real = real_dir.path().canonicalize()?;
        let alias_parent = tempfile::tempdir()?;
        let alias = alias_parent.path().join("alias");
        std::os::unix::fs::symlink(&real, &alias)?;
        let missing_via_alias = alias.join("missing-workspace");
        let resolved_missing = canonicalize_cwd(&missing_via_alias)
            .await
            .map_err(|err| err.message)?;
        assert_eq!(
            Path::new(resolved_missing.as_str()),
            real.join("missing-workspace")
        );
        let broken = alias_parent.path().join("broken");
        std::os::unix::fs::symlink(real.join("absent"), &broken)?;
        for invalid in [
            broken.clone(),
            broken.join("child"),
            real.join("../outside"),
        ] {
            assert!(
                matches!(canonicalize_cwd(&invalid).await, Err(err) if err.code == ERR_INVALID_PARAMS)
            );
        }

        let locked_parent = tempfile::tempdir()?;
        let locked = locked_parent.path().join("locked");
        std::fs::create_dir(&locked)?;
        let unreachable_child = locked.join("workspace");
        std::fs::create_dir(&unreachable_child)?;
        let _restore = RestoreMode(&locked);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))?;
        if tokio::fs::try_exists(&unreachable_child).await.is_err() {
            assert!(
                matches!(canonicalize_cwd(&unreachable_child).await, Err(err) if err.code == ERR_INVALID_PARAMS)
            );
        }
        Ok(())
    }
}
