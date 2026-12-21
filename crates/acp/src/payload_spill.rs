// SPDX-License-Identifier: AGPL-3.0-only

//! Previews and blobs for oversized Event Store payloads.

use kat0_nexus_core::session::PayloadBlob;
use kat0_nexus_core::text::truncate_utf8;
use kat0_nexus_core::time::now_epoch_ms;

/// Maximum UTF-8 byte length of an assistant message preview.
pub(crate) const MAX_SPILL_PREVIEW_BYTES: usize = 256;

/// Replaces `text` longer than `max_bytes` by a preview citing a `payload_ref`,
/// returning the payload that must be persisted along with the citing event.
pub(crate) fn spill_large_output(text: String, max_bytes: usize) -> (String, Option<PayloadBlob>) {
    if text.len() <= max_bytes {
        return (text, None);
    }
    let (content, blob) = spill_output(text, max_bytes.min(MAX_SPILL_PREVIEW_BYTES));
    (content, Some(blob))
}

/// Builds a preview and its corresponding blob for an oversized payload.
pub(crate) fn spill_output(text: String, preview_bytes: usize) -> (String, PayloadBlob) {
    let preview = truncate_utf8(&text, preview_bytes).to_owned();
    let blob = PayloadBlob::from_bytes(text.into_bytes(), now_epoch_ms());
    let content = format!("{preview}...\n[payload_ref:{}]", blob.blob_hash.as_str());
    (content, blob)
}
