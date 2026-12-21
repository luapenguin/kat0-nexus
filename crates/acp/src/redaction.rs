// SPDX-License-Identifier: AGPL-3.0-only

//! CPU-offloaded redaction for bounded ACP payloads.

use std::sync::Arc;

use kat0_nexus_core::redaction::{REDACT_BLOCKING_THRESHOLD_BYTES, SecretRedactor};

/// Redacts an owned payload, offloading large inputs to the blocking pool.
pub(crate) async fn redact_async(redactor: Arc<SecretRedactor>, input: String) -> String {
    if input.len() <= REDACT_BLOCKING_THRESHOLD_BYTES {
        return redactor.redact(&input);
    }
    tokio::task::spawn_blocking(move || redactor.redact(&input))
        .await
        .unwrap_or_else(|_| "[output omitted: redaction failed]".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn redaction_matches_the_sync_path_across_the_shared_threshold() {
        let mut redactor = SecretRedactor::new();
        redactor.register("synthetic-acp-secret".to_owned().into());
        let redactor = Arc::new(redactor);
        let tail = "synthetic-acp-secret🚀";
        for len in [
            REDACT_BLOCKING_THRESHOLD_BYTES - 1,
            REDACT_BLOCKING_THRESHOLD_BYTES,
            REDACT_BLOCKING_THRESHOLD_BYTES + 1,
        ] {
            let input = format!("{}{tail}", "x".repeat(len - tail.len()));
            let expected = redactor.redact(&input);
            assert!(expected.ends_with("[REDACTED]🚀"));
            assert_eq!(redact_async(Arc::clone(&redactor), input).await, expected);
        }
    }
}
