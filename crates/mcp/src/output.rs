// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded redaction and previews for untrusted MCP payloads.

use std::borrow::Cow;
use std::sync::Arc;

use kat0_nexus_core::jsonrpc::MAX_JSON_TRAVERSAL_DEPTH;
use kat0_nexus_core::redaction::{REDACT_BLOCKING_THRESHOLD_BYTES, SecretRedactor};
use kat0_nexus_core::session::ContentHash;
use kat0_nexus_core::text::truncate_utf8;
use serde::de::IgnoredAny;

/// Successful payloads above this size are eligible for confirmed spill.
pub const MAX_MCP_INLINE_BYTES: usize = 16 * 1024;
/// Maximum payload bytes shown before a confirmed reference.
pub const MAX_MCP_PREVIEW_BYTES: usize = 4 * 1024;

const TRUNCATED: &str = "\n[truncated by kat0-nexus payload limits]";

pub(crate) async fn redact_async(redactor: Arc<SecretRedactor>, input: String) -> String {
    if input.len() <= REDACT_BLOCKING_THRESHOLD_BYTES {
        return redactor.redact(&input);
    }
    tokio::task::spawn_blocking(move || redactor.redact(&input))
        .await
        .unwrap_or_else(|_| "[output omitted: redaction failed]".to_owned())
}

pub(crate) async fn bounded_output(
    redactor: Arc<SecretRedactor>,
    mut raw: String,
    max_bytes: usize,
    is_error: bool,
) -> String {
    // Use the same snapshot for the margin and the redaction.
    let margin = redactor.max_secret_len();
    let precut = max_bytes.saturating_add(margin);
    let was_precut = raw.len() > precut;
    if was_precut {
        raw.truncate(truncate_utf8(&raw, precut).len());
    }
    let mut output = redact_async(Arc::clone(&redactor), raw).await;
    if was_precut {
        // A secret at the outer edge can move left after an earlier replacement.
        let safe_bytes = output.len().saturating_sub(margin).min(max_bytes);
        output.truncate(truncate_utf8(&output, safe_bytes).len());
    } else if !is_error {
        output = if output.len() <= REDACT_BLOCKING_THRESHOLD_BYTES {
            compact_json(output, &redactor)
        } else {
            tokio::task::spawn_blocking(move || compact_json(output, &redactor))
                .await
                .unwrap_or_else(|_| "[output omitted: JSON processing failed]".to_owned())
        };
    }
    if was_precut || output.len() > max_bytes {
        return truncated(&output, max_bytes).into_owned();
    }
    output
}

pub(crate) fn inline_output(
    output: &str,
    is_error: bool,
    confirmed_ref: Option<ContentHash>,
) -> Cow<'_, str> {
    if is_error || output.len() <= MAX_MCP_INLINE_BYTES {
        Cow::Borrowed(output)
    } else if let Some(hash) = confirmed_ref {
        let preview = truncate_utf8(output, MAX_MCP_PREVIEW_BYTES);
        Cow::Owned(format!("{preview}...\n[payload_ref:{}]", hash.as_str()))
    } else {
        truncated(output, MAX_MCP_INLINE_BYTES)
    }
}

fn truncated(output: &str, max_bytes: usize) -> Cow<'_, str> {
    if max_bytes < TRUNCATED.len() {
        return Cow::Borrowed(truncate_utf8("[truncated]", max_bytes));
    }
    let prefix = truncate_utf8(output, max_bytes - TRUNCATED.len());
    Cow::Owned(format!("{prefix}{TRUNCATED}"))
}

fn compact_json(input: String, redactor: &SecretRedactor) -> String {
    if !matches!(
        input.trim_ascii_start().as_bytes().first(),
        Some(b'{' | b'[')
    ) || serde_json::from_str::<IgnoredAny>(&input).is_err()
    {
        return input;
    }
    // Strip only JSON whitespace outside strings. A Value round trip can drop
    // duplicate keys, change number lexemes, and decode escaped characters.
    let mut compact = Vec::with_capacity(input.len());
    let mut depth = 0;
    let mut in_string = false;
    let mut escaped = false;
    for byte in input.bytes() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
        } else {
            match byte {
                b'"' => in_string = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > MAX_JSON_TRAVERSAL_DEPTH {
                        return input;
                    }
                }
                b'}' | b']' => depth -= 1,
                b' ' | b'\n' | b'\r' | b'\t' => {
                    continue;
                }
                _ => {}
            }
        }
        compact.push(byte);
    }
    match String::from_utf8(compact) {
        // Removing whitespace can join bytes into a registered literal.
        Ok(compact) if compact.len() < input.len() && !redactor.contains_secret(&compact) => {
            compact
        }
        _ => input,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn compacts_complete_json_at_both_blob_limits() -> Result<(), serde_json::Error> {
        for (size, limit) in [(256 * 1024, 512 * 1024), (1024 * 1024, 2 * 1024 * 1024)] {
            let value = json!({
                "label": "préview SYNTHETIC-SENTINEL",
                "rows": (["café \" \\ 🚀"].repeat(size / 24))
            });
            let input = serde_json::to_string_pretty(&value)?;
            assert!(input.len() <= limit);
            let mut redactor = SecretRedactor::new();
            redactor.register("SYNTHETIC-SENTINEL".to_owned().into());
            let actual = bounded_output(Arc::new(redactor), input, limit, false).await;
            let expected =
                serde_json::to_string(&value)?.replace("SYNTHETIC-SENTINEL", "[REDACTED]");
            assert_eq!(actual, expected);
            let preview = inline_output(
                &actual,
                false,
                Some(ContentHash::from_bytes(actual.as_bytes())),
            );
            assert!(preview.contains("préview [REDACTED]"));
            assert!(preview.contains("payload_ref:"));
            assert!(preview.len() < MAX_MCP_PREVIEW_BYTES + 100);
        }
        Ok(())
    }

    #[tokio::test]
    async fn precut_discards_the_outer_margin_after_redaction_shrinks_the_payload()
    -> Result<(), Box<dyn std::error::Error>> {
        let max_bytes = 512 * 1024;
        let long = "SYNTHETIC-FIRST-SECRET-".repeat(12);
        let at_limit = "SYNTHETIC-AT-INLINE-EDGE";
        let at_outer_edge = "SYNTHETIC-AT-OUTER-EDGE";
        let mut redactor = SecretRedactor::new();
        for secret in [&long[..], at_limit, at_outer_edge] {
            redactor.register(secret.to_owned().into());
        }
        let mut raw = format!("{{\n  \"value\": \"{long}");
        raw.push_str(&"x".repeat(max_bytes - raw.len() - 4));
        raw.push_str(at_limit);
        raw.push_str(&"x".repeat(max_bytes + redactor.max_secret_len() - raw.len() - 8));
        raw.push_str(at_outer_edge);
        raw.push_str("🚀\"\n}");
        let output = bounded_output(Arc::new(redactor), raw, max_bytes, false).await;
        assert!(output.starts_with("{\n  \"value\": \"[REDACTED]"));
        assert!(output.ends_with(TRUNCATED));
        assert!(output.len() <= max_bytes);
        assert!(!output.contains("SYNTHETIC"));
        assert!(!output.contains(at_outer_edge.get(..8).ok_or("invalid fixture boundary")?));
        Ok(())
    }

    #[tokio::test]
    async fn preserves_errors_and_noncompactable_payloads() {
        let redactor = Arc::new(SecretRedactor::new());
        let error = format!(
            "{{ \"message\": \"{}🚀\" }}",
            "x".repeat(MAX_MCP_INLINE_BYTES)
        );
        assert_eq!(
            bounded_output(Arc::clone(&redactor), error.clone(), 32 * 1024, true).await,
            error
        );
        assert_eq!(
            inline_output(
                &error,
                true,
                Some(ContentHash::from_bytes(error.as_bytes()))
            ),
            error
        );
        let deep = format!(
            "{}42{}",
            "[ ".repeat(MAX_JSON_TRAVERSAL_DEPTH + 1),
            "]".repeat(MAX_JSON_TRAVERSAL_DEPTH + 1)
        );
        for input in [&deep, "  let v = [ 1 ];\n", "{ \"x\": 1 2 }"] {
            assert_eq!(
                bounded_output(Arc::clone(&redactor), input.to_owned(), 8192, false).await,
                input
            );
        }
        let exact = bounded_output(
            Arc::clone(&redactor),
            "  { \"x\": 1e+000 , \"x\": -0 }  ".into(),
            8192,
            false,
        )
        .await;
        assert_eq!(exact, r#"{"x":1e+000,"x":-0}"#);
        let mut redactor = SecretRedactor::new();
        redactor.register("[1,2]".to_owned().into());
        let safe = bounded_output(Arc::new(redactor), "[1, 2]".into(), 8192, false).await;
        assert_eq!(safe, "[1, 2]");
    }
}
