// SPDX-License-Identifier: AGPL-3.0-only

//! Rehydrates session-owned image attachments within a per-load budget.

use agent_client_protocol::v1::schema::{ContentBlock, ImageContent, TextContent};
use kat0_nexus_core::runtime::PromptImage;
use kat0_nexus_core::session::{ContentHash, SessionId};
use kat0_nexus_store::AsyncSqliteStore;

use super::ServerState;

const MAX_REPLAY_IMAGES: usize = 24;
// Count encoded bytes, which are what ACP actually sends over STDIO.
const MAX_REPLAY_IMAGE_BYTES: usize = 16 * 1024 * 1024;

pub(super) struct ImageReplayBudget {
    images: usize,
    bytes: usize,
    lookups: usize,
}

impl Default for ImageReplayBudget {
    fn default() -> Self {
        Self {
            images: MAX_REPLAY_IMAGES,
            bytes: MAX_REPLAY_IMAGE_BYTES,
            lookups: MAX_REPLAY_IMAGES * 2,
        }
    }
}

impl ImageReplayBudget {
    pub(super) async fn blocks(
        &mut self,
        state: &ServerState,
        session_id: &SessionId,
        content: String,
    ) -> Vec<ContentBlock> {
        self.blocks_with_store(
            &state.store,
            state.config.limits.max_message_bytes,
            session_id,
            content,
        )
        .await
    }

    async fn blocks_with_store(
        &mut self,
        store: &AsyncSqliteStore,
        max_message_bytes: usize,
        session_id: &SessionId,
        content: String,
    ) -> Vec<ContentBlock> {
        let mut blocks = Vec::new();
        let mut text_start = 0;
        let mut line_start = 0;
        for line in content.split_inclusive('\n') {
            let marker = line.strip_suffix('\n').unwrap_or(line);
            if let Some(image) = self
                .load_image(store, max_message_bytes, session_id, marker)
                .await
            {
                let preceding = &content[text_start..line_start];
                let preceding = preceding.strip_suffix('\n').unwrap_or(preceding);
                if !preceding.is_empty() {
                    blocks.push(ContentBlock::Text(TextContent::new(preceding)));
                }
                blocks.push(ContentBlock::Image(image));
                text_start = line_start + line.len();
            }
            line_start += line.len();
        }
        if text_start < content.len() {
            blocks.push(ContentBlock::Text(TextContent::new(&content[text_start..])));
        }
        blocks
    }

    async fn load_image(
        &mut self,
        store: &AsyncSqliteStore,
        max_message_bytes: usize,
        session_id: &SessionId,
        line: &str,
    ) -> Option<ImageContent> {
        if self.images == 0 || self.lookups == 0 {
            return None;
        }
        let (mime, size) = line.strip_prefix("[image: ")?.split_once(", ~")?;
        let mime = match mime {
            "image/png" => "image/png",
            "image/jpeg" => "image/jpeg",
            "image/jpg" => "image/jpg",
            "image/webp" => "image/webp",
            "image/gif" => "image/gif",
            _ => return None,
        };
        let (size, hash) = size.strip_suffix(']')?.split_once(" bytes, payload_ref:")?;
        let decoded_bytes: usize = size.parse().ok()?;
        if decoded_bytes == 0
            || size != decoded_bytes.to_string()
            || decoded_bytes > self.bytes
            || hash.len() != 64
            || !hash
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            return None;
        }
        let hash = ContentHash::from_hex(hash).ok()?;
        self.lookups -= 1;
        if !store
            .session_references_blob(session_id.clone(), hash.clone())
            .await
            .ok()?
        {
            return None;
        }
        let blob = store.get_payload_blob(hash.clone()).await.ok()??;
        // Leave space in the configured frame limit for the notification envelope.
        let max_encoded = self.bytes.min(max_message_bytes.saturating_sub(512));
        if blob.content_bytes.len() > max_encoded {
            return None;
        }
        let encoded_len = blob.content_bytes.len();
        let validate = move || {
            let data = std::str::from_utf8(&blob.content_bytes).ok()?;
            if !valid_base64_shape(data) || ContentHash::from_bytes(data.as_bytes()) != hash {
                return None;
            }
            let image = PromptImage::new(data, mime, None).ok()?;
            (image.approx_decoded_bytes() == decoded_bytes).then_some(image)
        };
        let image = if encoded_len > kat0_nexus_core::redaction::REDACT_BLOCKING_THRESHOLD_BYTES {
            tokio::task::spawn_blocking(validate).await.ok()??
        } else {
            validate()?
        };
        self.bytes -= image.base64_len();
        self.images -= 1;
        Some(ImageContent::new(image.data(), image.mime_type()))
    }
}

fn valid_base64_shape(data: &str) -> bool {
    let unpadded = data.trim_end_matches('=');
    let padding = data.len() - unpadded.len();
    !unpadded.is_empty()
        && unpadded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_'))
        && unpadded.len() % 4 != 1
        && (padding == 0 || (padding <= 2 && data.len().is_multiple_of(4)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
    use kat0_nexus_core::session::{Criticality, EventKind, PayloadBlob, RuntimeId, TurnId};
    use kat0_nexus_core::traits::NewSessionEvent;

    #[tokio::test]
    async fn cumulative_image_byte_and_lookup_budgets_degrade_to_text()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = AsyncSqliteStore::open_in_memory().await?;
        let dir = tempfile::tempdir()?;
        let root = CanonicalWorkspaceRoot::new(dir.path().canonicalize()?.to_string_lossy())?;
        let session_id = SessionId::new("budget-replay")?;
        store
            .ensure_session(session_id.clone(), Some(root), 1)
            .await?;

        // 12-byte base64 payload (~8 decoded bytes).
        let data = "iVBORw0KGgo=";
        let blob = PayloadBlob::from_bytes(data.as_bytes().to_vec(), 1);
        let marker = format!(
            "[image: image/png, ~8 bytes, payload_ref:{}]",
            blob.blob_hash.as_str()
        );
        let missing = format!(
            "[image: image/png, ~8 bytes, payload_ref:{}]",
            ContentHash::from_bytes(b"missing-blob").as_str()
        );
        store
            .append_event_with_blobs(
                NewSessionEvent {
                    session_id: session_id.clone(),
                    turn_id: TurnId::new("t-1")?,
                    runtime_id: RuntimeId::new("codex")?,
                    model_id: None,
                    kind: EventKind::UserPrompt,
                    criticality: Criticality::Critical,
                    content: marker.clone(),
                    created_at_ms: 1,
                },
                vec![blob],
            )
            .await?;

        // 1. Image count cap across turns: 2 images restored, 3rd degrades to text.
        let mut count_budget = ImageReplayBudget {
            images: 2,
            bytes: 1024,
            lookups: 10,
        };
        let first = count_budget
            .blocks_with_store(&store, 4096, &session_id, format!("{marker}\n{marker}"))
            .await;
        assert_eq!(first.len(), 2);
        assert!(
            first
                .iter()
                .all(|block| matches!(block, ContentBlock::Image(_)))
        );
        let third = count_budget
            .blocks_with_store(&store, 4096, &session_id, marker.clone())
            .await;
        assert_eq!(third, vec![ContentBlock::Text(TextContent::new(&marker))]);

        // 2. Cumulative encoded-byte cap: 20 bytes allows 1 x 12-byte image, 2nd degrades.
        let mut byte_budget = ImageReplayBudget {
            images: 10,
            bytes: 20,
            lookups: 10,
        };
        let by_bytes = byte_budget
            .blocks_with_store(&store, 4096, &session_id, format!("{marker}\n{marker}"))
            .await;
        assert_eq!(by_bytes.len(), 2);
        assert!(matches!(by_bytes[0], ContentBlock::Image(_)));
        assert_eq!(by_bytes[1], ContentBlock::Text(TextContent::new(&marker)));

        // 3. Lookup cap: 2 missing markers exhaust lookups=2, 3rd valid marker degrades.
        let mut lookup_budget = ImageReplayBudget {
            images: 10,
            bytes: 1024,
            lookups: 2,
        };
        let by_lookups = lookup_budget
            .blocks_with_store(
                &store,
                4096,
                &session_id,
                format!("{missing}\n{missing}\n{marker}"),
            )
            .await;
        assert_eq!(
            by_lookups,
            vec![ContentBlock::Text(TextContent::new(format!(
                "{missing}\n{missing}\n{marker}"
            )))]
        );
        Ok(())
    }
}
