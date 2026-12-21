// SPDX-License-Identifier: AGPL-3.0-only

//! Normalization of captured, already redacted command output for runtimes.

use std::sync::Arc;

use kat0_nexus_core::redaction::{REDACT_BLOCKING_THRESHOLD_BYTES, SecretRedactor};
use kat0_nexus_core::runtime::MediatedCommandOutput;
use kat0_nexus_core::text::truncate_utf8;

/// Cleans model-bound output after the live terminal has received its chunks.
pub(crate) async fn normalize_for_model(
    output: MediatedCommandOutput,
    redactor: Arc<SecretRedactor>,
    max_bytes: usize,
    suffix_only: bool,
) -> MediatedCommandOutput {
    if output.output.len() <= REDACT_BLOCKING_THRESHOLD_BYTES {
        return normalize(output, &redactor, max_bytes, suffix_only);
    }
    let exit_code = output.exit_code;
    tokio::task::spawn_blocking(move || normalize(output, &redactor, max_bytes, suffix_only))
        .await
        .unwrap_or_else(|_| MediatedCommandOutput {
            exit_code,
            output: String::new(),
            truncated: true,
        })
}

fn normalize(
    mut result: MediatedCommandOutput,
    redactor: &SecretRedactor,
    max_bytes: usize,
    suffix_only: bool,
) -> MediatedCommandOutput {
    if !result.output.contains(['\r', '\x1b', '\u{9b}', '\u{9d}']) {
        return result;
    }
    let mut clean = strip_controls(&result.output);
    // Removing escapes can join fragments into a registered secret.
    if redactor.contains_secret(&clean) {
        clean = redactor.redact(&clean);
    }
    if clean.len() > max_bytes {
        result.truncated = true;
        if suffix_only {
            let mut start = clean.len() - max_bytes;
            while !clean.is_char_boundary(start) {
                start += 1;
            }
            clean.drain(..start);
        } else {
            clean.truncate(truncate_utf8(&clean, max_bytes).len());
        }
    }
    result.output = clean;
    result
}

fn strip_controls(input: &str) -> String {
    let mut out = String::new();
    let mut chars = input.chars().peekable();
    let mut line_start = 0;
    let mut replace_line = false;
    while let Some(ch) = chars.next() {
        let control = match ch {
            '\x1b' if matches!(chars.peek(), Some('[' | ']')) => chars.next(),
            '\u{9b}' => Some('['),
            '\u{9d}' => Some(']'),
            _ => None,
        };
        match control {
            Some('[') => {
                while chars.next_if(|ch| (' '..='?').contains(ch)).is_some() {}
                chars.next_if(|ch| ('@'..='~').contains(ch));
            }
            Some(']') => {
                // Stop at a new line if capture cut an unterminated OSC.
                while let Some(ch) = chars.next_if(|ch| !matches!(ch, '\r' | '\n')) {
                    if matches!(ch, '\x07' | '\u{9c}')
                        || (ch == '\x1b' && chars.next_if_eq(&'\\').is_some())
                    {
                        break;
                    }
                }
            }
            _ => match ch {
                '\r' => replace_line = true,
                '\n' => {
                    out.push('\n');
                    line_start = out.len();
                    replace_line = false;
                }
                _ => {
                    if replace_line {
                        out.truncate(line_start);
                        replace_line = false;
                    }
                    out.push(ch);
                }
            },
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cleans_captured_output_and_masks_secrets_joined_by_normalization() {
        let mut redactor = SecretRedactor::new();
        redactor.register("synthetic-secret".to_owned().into());
        let redactor = Arc::new(redactor);
        for repeat in [1, REDACT_BLOCKING_THRESHOLD_BYTES] {
            let raw = format!(
                "header\r\n{}\x1b]0;title\x07\r\x1b[2K\x1b[32msynthetic-\x1b[0msecret🚀\r\n\x1b]8;;link\x1b\\error: late stderr\r",
                "x".repeat(repeat)
            );
            let limit = raw.len();
            let result = normalize_for_model(
                MediatedCommandOutput {
                    output: raw,
                    exit_code: Some(1),
                    truncated: true,
                },
                Arc::clone(&redactor),
                limit,
                false,
            )
            .await;
            assert_eq!(result.output, "header\n[REDACTED]🚀\nerror: late stderr");
            assert_eq!(result.exit_code, Some(1));
            assert!(result.truncated);
        }
        assert_eq!(strip_controls("a\u{9b}31mb\u{9d}title\u{9c}c"), "abc");
        assert_eq!(strip_controls("a\x1b]unfinished\nerror"), "a\nerror");
        assert_eq!(strip_controls("é\x1b[32"), "é");
    }
}
