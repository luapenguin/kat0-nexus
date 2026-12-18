// SPDX-License-Identifier: AGPL-3.0-only

//! Safe 512-token chunking and verbatim span shielding for local LLMLingua-2
//! token classification.
//!
//! BERT and XLM-RoBERTa token-classification models (including
//! `microsoft/llmlingua-2-bert-base-multilingual-cased-meetingbank`) enforce a
//! strict 512-token context window including `[CLS]` and `[SEP]`. This module
//! guarantees:
//! 1. Verbatim spans inside compressible narrative (fenced code blocks,
//!    unified Git diffs, Rust compiler error lines, inline code, and exact CLI
//!    commands) are shielded behind unique sentinels before classification and
//!    verified 100% intact on restoration.
//! 2. Input text is split into bounded chunks of at most
//!    [`MAX_CONTENT_TOKENS`] (`510`) tokens without splitting inside sentinels
//!    or UTF-8 characters.

use kat0_nexus_core::error::CoreError;

use crate::count_tokens;

/// Hard sequence length limit of BERT/XLM-RoBERTa LLMLingua-2 classifiers.
pub(crate) const MAX_MODEL_WINDOW_TOKENS: usize = 512;

/// Maximum content tokens per chunk, reserving 2 slots for `[CLS]` and `[SEP]`.
pub(crate) const MAX_CONTENT_TOKENS: usize = MAX_MODEL_WINDOW_TOKENS - 2;

const SENTINEL_PREFIX: &str = "__NEXUS_VERBATIM_";
const SENTINEL_SUFFIX: &str = "__";

/// Extracted verbatim spans replaced by unbreakable sentinel tokens during
/// local token classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerbatimShield {
    sentinel_prefix: String,
    shielded_text: String,
    spans: Vec<String>,
}

impl VerbatimShield {
    /// Extracts fenced code blocks, unified diff hunks, compiler error lines,
    /// exact command lines, and inline code spans from `input`, replacing each
    /// with a unique collision-free sentinel token.
    #[must_use]
    pub fn shield(input: &str) -> Self {
        let sentinel_prefix = choose_collision_free_prefix(input);
        let mut spans: Vec<String> = Vec::new();
        let after_fences = shield_fenced_blocks(input, &sentinel_prefix, &mut spans);
        let after_lines = shield_protected_lines(&after_fences, &sentinel_prefix, &mut spans);
        let shielded_text = shield_inline_code(&after_lines, &sentinel_prefix, &mut spans);
        Self {
            sentinel_prefix,
            shielded_text,
            spans,
        }
    }

    /// Returns the text with protected spans replaced by sentinels.
    #[must_use]
    pub fn shielded_text(&self) -> &str {
        &self.shielded_text
    }

    /// Number of verbatim spans protected in this text.
    #[cfg(test)]
    #[must_use]
    pub fn span_count(&self) -> usize {
        self.spans.len()
    }

    /// Restores every protected span verbatim into `compressed`.
    ///
    /// Returns [`CoreError::Compression`] if any sentinel was dropped or
    /// corrupted so callers automatically fall back to uncompressed text.
    pub fn restore(&self, compressed: &str) -> Result<String, CoreError> {
        let mut out = compressed.to_owned();
        // Restore in reverse order so nested/earlier sentinels expand cleanly.
        for (idx, original) in self.spans.iter().enumerate().rev() {
            let sentinel = format!("{}{idx}{SENTINEL_SUFFIX}", self.sentinel_prefix);
            if !out.contains(&sentinel) {
                return Err(CoreError::Compression(format!(
                    "protected verbatim span {idx} was dropped during compression; triggering fallback"
                )));
            }
            out = out.replacen(&sentinel, original, 1);
        }
        Ok(out)
    }
}

/// Returns `true` when `token` is a verbatim shield sentinel that must never be dropped.
#[must_use]
pub(crate) fn is_verbatim_sentinel(token: &str) -> bool {
    let trimmed = token.trim_matches(|c: char| !c.is_alphanumeric() && c != '_');
    trimmed.starts_with(SENTINEL_PREFIX) && trimmed.ends_with(SENTINEL_SUFFIX)
}

fn choose_collision_free_prefix(input: &str) -> String {
    if !input.contains(SENTINEL_PREFIX) {
        return SENTINEL_PREFIX.to_owned();
    }
    let mut nonce = 1_u64;
    loop {
        let candidate = format!("{SENTINEL_PREFIX}N{nonce}_");
        if !input.contains(&candidate) {
            return candidate;
        }
        nonce = nonce.saturating_add(1);
    }
}

fn push_span(spans: &mut Vec<String>, prefix: &str, raw: String) -> String {
    let idx = spans.len();
    spans.push(raw);
    format!("{prefix}{idx}{SENTINEL_SUFFIX}")
}

fn shield_fenced_blocks(input: &str, prefix: &str, spans: &mut Vec<String>) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_fence = false;
    let mut fence_buf = String::new();

    for segment in input.split_inclusive('\n') {
        let trimmed = segment.trim_start();
        if trimmed.starts_with("```") {
            if !in_fence {
                in_fence = true;
                fence_buf.clear();
                fence_buf.push_str(segment);
            } else {
                let has_nl = segment.ends_with('\n');
                let line = segment.strip_suffix('\n').unwrap_or(segment);
                fence_buf.push_str(line);
                let sentinel = push_span(spans, prefix, std::mem::take(&mut fence_buf));
                out.push_str(&sentinel);
                if has_nl {
                    out.push('\n');
                }
                in_fence = false;
            }
        } else if in_fence {
            fence_buf.push_str(segment);
        } else {
            out.push_str(segment);
        }
    }

    // Unclosed fence: still protect everything from the opening fence onward.
    if in_fence && !fence_buf.is_empty() {
        let sentinel = push_span(spans, prefix, fence_buf);
        out.push_str(&sentinel);
    }

    out
}

fn shield_protected_lines(input: &str, prefix: &str, spans: &mut Vec<String>) -> String {
    let mut out = String::with_capacity(input.len());
    for segment in input.split_inclusive('\n') {
        let has_nl = segment.ends_with('\n');
        let line = segment.strip_suffix('\n').unwrap_or(segment);
        let trimmed = line.trim_start();

        if is_protected_technical_line(trimmed) && !is_verbatim_sentinel(trimmed) {
            let sentinel = push_span(spans, prefix, line.to_owned());
            out.push_str(&sentinel);
            if has_nl {
                out.push('\n');
            }
        } else {
            out.push_str(segment);
        }
    }
    out
}

fn is_protected_technical_line(trimmed: &str) -> bool {
    trimmed.starts_with("diff --git ")
        || trimmed.starts_with("--- a/")
        || trimmed.starts_with("+++ b/")
        || trimmed.starts_with("@@ ")
        || trimmed.starts_with("error[E")
        || trimmed.starts_with("error:")
        || trimmed.starts_with("warning[")
        || trimmed.starts_with("panicked at ")
        || trimmed.starts_with("$ ")
        || trimmed.starts_with("cargo ")
        || trimmed.starts_with("git ")
        || trimmed.starts_with("kat0-nexus ")
        || trimmed.starts_with("kat0-pipeline ")
        || (trimmed.starts_with('+') && !trimmed.starts_with("+++") && trimmed.len() > 2)
        || (trimmed.starts_with('-') && !trimmed.starts_with("---") && trimmed.starts_with("- "))
            && trimmed.contains("::")
}

fn shield_inline_code(input: &str, prefix: &str, spans: &mut Vec<String>) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(start) = rest.find('`') {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 1..];
        if let Some(end) = after_open.find('`') {
            let full_span = &rest[start..=start + 1 + end];
            // Only shield non-empty single-line inline code spans.
            if !full_span.contains('\n') && end > 0 {
                let sentinel = push_span(spans, prefix, full_span.to_owned());
                out.push_str(&sentinel);
            } else {
                out.push_str(full_span);
            }
            rest = &after_open[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            return out;
        }
    }
    out.push_str(rest);
    out
}

/// Deterministic chunker guaranteeing every emitted chunk fits within the
/// 512-token BERT/XLM-RoBERTa window (`max_content_tokens <= 510`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Chunker512 {
    max_content_tokens: usize,
}

impl Default for Chunker512 {
    fn default() -> Self {
        Self {
            max_content_tokens: MAX_CONTENT_TOKENS,
        }
    }
}

impl Chunker512 {
    /// Splits `text` into ordered chunks, each strictly bounded by
    /// `self.max_content_tokens` BPE tokens (unless a single unbreakable token
    /// exceeds the limit, in which case it is emitted alone so sentinels are
    /// never corrupted).
    #[must_use]
    pub fn chunk(&self, text: &str) -> Vec<String> {
        if text.is_empty() {
            return Vec::new();
        }
        if count_tokens(text) <= self.max_content_tokens {
            return vec![text.to_owned()];
        }

        let mut chunks: Vec<String> = Vec::new();
        let mut current = String::new();
        let mut current_tokens: usize = 0;

        for line in text.split('\n') {
            let line_tokens = count_tokens(line);
            if current.is_empty() {
                if line_tokens <= self.max_content_tokens {
                    current.push_str(line);
                    current_tokens = line_tokens;
                    continue;
                }
            } else if current_tokens.saturating_add(1).saturating_add(line_tokens)
                <= self.max_content_tokens
            {
                // BPE concatenation across `\n` is sub-additive (`count(a + "\n" + b) <= count(a) + 1 + count(b)`),
                // so accumulating per-line token counts keeps chunking O(N) while strictly honoring the ceiling.
                current.push('\n');
                current.push_str(line);
                current_tokens = current_tokens.saturating_add(1).saturating_add(line_tokens);
                continue;
            } else {
                chunks.push(std::mem::take(&mut current));
                current_tokens = 0;
                if line_tokens <= self.max_content_tokens {
                    current.push_str(line);
                    current_tokens = line_tokens;
                    continue;
                }
            }

            // Line itself exceeds max_content_tokens: split by whitespace words in O(W).
            let mut line_buf = String::new();
            let mut line_buf_tokens: usize = 0;
            for word in line.split_whitespace() {
                let word_tokens = count_tokens(word);
                if line_buf.is_empty() {
                    line_buf.push_str(word);
                    line_buf_tokens = word_tokens;
                } else if line_buf_tokens
                    .saturating_add(1)
                    .saturating_add(word_tokens)
                    <= self.max_content_tokens
                {
                    line_buf.push(' ');
                    line_buf.push_str(word);
                    line_buf_tokens = line_buf_tokens
                        .saturating_add(1)
                        .saturating_add(word_tokens);
                } else {
                    chunks.push(std::mem::take(&mut line_buf));
                    line_buf.push_str(word);
                    line_buf_tokens = word_tokens;
                }
            }
            if !line_buf.is_empty() {
                current = line_buf;
                current_tokens = line_buf_tokens;
            }
        }

        if !current.is_empty() {
            chunks.push(current);
        }

        chunks
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunker_respects_510_token_window_across_long_multilingual_text() {
        let long_text = "Esta es una explicación detallada de arquitectura en español con context switching entre Codex y Antigravity. ".repeat(120);
        assert!(count_tokens(&long_text) > MAX_CONTENT_TOKENS * 2);

        let chunker = Chunker512::default();
        let chunks = chunker.chunk(&long_text);
        assert!(chunks.len() >= 3);
        for chunk in &chunks {
            assert!(
                count_tokens(chunk) <= MAX_CONTENT_TOKENS,
                "chunk exceeded 510 tokens: {}",
                count_tokens(chunk)
            );
        }
    }

    #[test]
    fn verbatim_shield_protects_code_diffs_errors_and_detects_corruption()
    -> Result<(), Box<dyn std::error::Error>> {
        let sample = "Explicación extensa.\n```rust\nfn main() { println!(\"ok\"); }\n```\nerror[E0382]: borrow of moved value\ndiff --git a/src/lib.rs b/src/lib.rs\nUsa `cargo test --offline` siempre.";
        let shield = VerbatimShield::shield(sample);
        assert!(shield.span_count() >= 4);
        assert!(!shield.shielded_text().contains("fn main()"));
        assert!(!shield.shielded_text().contains("error[E0382]"));

        let restored = shield.restore(shield.shielded_text())?;
        assert_eq!(restored, sample);

        // Dropping a sentinel must return Err to trigger safe fallback.
        let corrupted = shield
            .shielded_text()
            .replace("__NEXUS_VERBATIM_0__", "dropped");
        assert!(shield.restore(&corrupted).is_err());
        Ok(())
    }

    #[test]
    fn verbatim_shield_avoids_sentinel_collision_with_literal_sentinel_in_user_text()
    -> Result<(), Box<dyn std::error::Error>> {
        let sample = "El usuario escribió literalmente __NEXUS_VERBATIM_0__ en su mensaje.\n```rust\nfn keep_me() {}\n```\nY ejecutó `cargo test --locked`.";
        let shield = VerbatimShield::shield(sample);
        assert_eq!(shield.span_count(), 2);
        // Literal text from the user must remain untouched while real spans use a nonced prefix.
        assert!(shield.shielded_text().contains("__NEXUS_VERBATIM_0__"));
        assert!(shield.shielded_text().contains("__NEXUS_VERBATIM_N1_0__"));
        assert!(!shield.shielded_text().contains("fn keep_me()"));

        let restored = shield.restore(shield.shielded_text())?;
        assert_eq!(restored, sample);
        Ok(())
    }

    #[test]
    fn chunker_splits_large_multiline_input_linearly_within_token_limit() {
        let mut text = String::new();
        for idx in 0..1_200 {
            text.push_str("Line ");
            text.push_str(&idx.to_string());
            text.push_str(": verifying linear chunking under the 510 token window.\n");
        }
        let chunker = Chunker512::default();
        let chunks = chunker.chunk(&text);
        assert!(chunks.len() >= 20);
        for chunk in &chunks {
            assert!(
                count_tokens(chunk) <= MAX_CONTENT_TOKENS,
                "chunk exceeded {MAX_CONTENT_TOKENS} tokens: {}",
                count_tokens(chunk)
            );
        }
    }
}
