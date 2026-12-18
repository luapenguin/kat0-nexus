// SPDX-License-Identifier: AGPL-3.0-only

//! Async workspace path canonicalization, prompt block validation, and
//! cryptographic session nonce helpers.

use std::fmt::Write as _;
use std::path::Path;

use agent_client_protocol::v1::schema::{ContentBlock, EmbeddedResourceResource};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::{ERR_INVALID_PARAMS, JsonRpcError};
use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
use kat0_nexus_core::redaction::SecretRedactor;
use kat0_nexus_core::runtime::{
    MAX_PROMPT_IMAGES, MAX_PROMPT_RESOURCES, PromptImage, PromptResource, extract_file_uri_path,
};

pub(super) async fn extract_prompt_content(
    blocks: &[ContentBlock],
    cwd: &CanonicalWorkspaceRoot,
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
                        validate_resource_uri_inside_workspace(&text_res.uri, cwd).await?;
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
                validate_resource_uri_inside_workspace(&link.uri, cwd).await?;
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
    cwd: &CanonicalWorkspaceRoot,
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

    let resolved = if tokio::fs::try_exists(&path).await.unwrap_or(false) {
        tokio::fs::canonicalize(&path).await.map_err(|err| {
            JsonRpcError::new(
                ERR_INVALID_PARAMS,
                format!("failed to canonicalize embedded resource '{uri}': {err}"),
            )
        })?
    } else if let (Some(parent), Some(file_name)) = (path.parent(), path.file_name()) {
        if tokio::fs::try_exists(parent).await.unwrap_or(false) {
            tokio::fs::canonicalize(parent)
                .await
                .map_err(|err| {
                    JsonRpcError::new(
                        ERR_INVALID_PARAMS,
                        format!("failed to canonicalize parent for '{uri}': {err}"),
                    )
                })?
                .join(file_name)
        } else {
            path
        }
    } else {
        path
    };

    let resolved_str = resolved.to_str().ok_or_else(|| {
        JsonRpcError::new(
            ERR_INVALID_PARAMS,
            "embedded resource path is not valid UTF-8",
        )
    })?;
    if !cwd.strictly_contains_lexical(resolved_str) {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            format!(
                "embedded resource '{uri}' resolves outside authorized workspace '{}'",
                cwd.as_str()
            ),
        ));
    }
    Ok(())
}

pub(super) fn truncate_utf8(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

/// Validates and canonicalizes an ACP `cwd` without blocking Tokio worker threads.
pub(crate) async fn canonicalize_cwd(path: &Path) -> Result<CanonicalWorkspaceRoot, JsonRpcError> {
    if !path.is_absolute() {
        return Err(JsonRpcError::new(
            ERR_INVALID_PARAMS,
            "ACP cwd must be an absolute path",
        ));
    }
    let resolved = if tokio::fs::try_exists(path).await.unwrap_or(false) {
        tokio::fs::canonicalize(path).await.map_err(|err| {
            JsonRpcError::new(
                ERR_INVALID_PARAMS,
                format!("failed to canonicalize cwd '{}': {err}", path.display()),
            )
        })?
    } else {
        path.to_path_buf()
    };
    let as_str = resolved
        .to_str()
        .ok_or_else(|| JsonRpcError::new(ERR_INVALID_PARAMS, "ACP cwd is not valid UTF-8"))?;
    CanonicalWorkspaceRoot::new(as_str)
        .map_err(|err| JsonRpcError::new(ERR_INVALID_PARAMS, err.to_string()))
}

pub(crate) fn random_session_nonce() -> Result<String, CoreError> {
    let mut bytes = [0_u8; 8];
    getrandom::fill(&mut bytes)
        .map_err(|err| CoreError::Runtime(format!("CSPRNG failed for session id: {err}")))?;
    let mut out = String::with_capacity(16);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}
