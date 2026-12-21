// SPDX-License-Identifier: AGPL-3.0-only

//! LLMLingua-2 style token-classification prompt compression pipeline.
//!
//! The pipeline shipped in the native binary scores tokens with the heuristic
//! `lexical` classifier; it does not run the LLMLingua-2 model.
//!
//! Architecture:
//! - [`ModelArtifactSpec`] records the exact model metadata, license, footprint,
//!   and SHA-256 verification routine (`sha2`) for
//!   `microsoft/llmlingua-2-bert-base-multilingual-cased-meetingbank`.
//! - [`TokenClassifier`] abstracts the per-token keep-probability scorer over
//!   chunks bounded to [`crate::chunker::MAX_CONTENT_TOKENS`] (`510` tokens).
//! - [`LexicalTokenClassifier`] provides a deterministic, zero-network,
//!   multilingual (Spanish + English + Rust/technical) token classifier usable
//!   in the pure-Rust native binary without Python or external model downloads.
//! - [`Llmlingua2Compressor`] runs verbatim span shielding → 512-token chunking
//!   → token-classification scoring → budget selection → verified restoration,
//!   triggering automatic fallback to uncompressed text on any invariant failure.

use kat0_nexus_core::config::CompressionBackend;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::session::TokenBudget;
use kat0_nexus_core::traits::PromptCompressor;

use crate::chunker::{Chunker512, MAX_MODEL_WINDOW_TOKENS, VerbatimShield, is_verbatim_sentinel};
use crate::count_tokens;

/// Artifact metadata and integrity specification for a local LLMLingua-2 model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ModelArtifactSpec {
    /// Upstream Hugging Face / model identifier.
    pub(crate) model_id: &'static str,
    /// SPDX license identifier verified against `deny.toml` / project policy.
    pub(crate) spdx_license: &'static str,
    /// Maximum sequence window supported by the backbone encoder.
    pub(crate) max_sequence_tokens: usize,
    /// Approximate on-disk size in MiB (FP32 / INT8 ONNX weights + tokenizer).
    pub(crate) disk_footprint_mb: u32,
    /// Approximate peak resident memory in MiB during local inference.
    pub(crate) peak_ram_mb: u32,
}

/// Official multilingual LLMLingua-2 BERT model evaluated in Stage 5.
pub(crate) const LLMLINGUA2_MULTILINGUAL_SPEC: ModelArtifactSpec = ModelArtifactSpec {
    model_id: "microsoft/llmlingua-2-bert-base-multilingual-cased-meetingbank",
    spdx_license: "MIT",
    max_sequence_tokens: MAX_MODEL_WINDOW_TOKENS,
    disk_footprint_mb: 710,
    peak_ram_mb: 950,
};

#[cfg(test)]
impl ModelArtifactSpec {
    /// Computes the lowercase hexadecimal SHA-256 digest of model artifact bytes.
    #[must_use]
    fn compute_sha256_hex(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        use std::fmt::Write as _;

        let digest = Sha256::digest(bytes);
        let mut out = String::with_capacity(64);
        for byte in digest {
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }

    /// Verifies `bytes` against an expected lowercase hexadecimal SHA-256 digest.
    fn verify_sha256_bytes(bytes: &[u8], expected_hex: &str) -> Result<String, CoreError> {
        let actual = Self::compute_sha256_hex(bytes);
        let normalized = expected_hex.trim().to_ascii_lowercase();
        if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CoreError::Compression(
                "invalid expected SHA-256 digest format for model artifact".to_owned(),
            ));
        }
        if actual != normalized {
            return Err(CoreError::Compression(format!(
                "model artifact SHA-256 mismatch: expected {normalized}, got {actual}"
            )));
        }
        Ok(actual)
    }
}

/// Token-classification boundary modeled directly on LLMLingua-2's per-token
/// keep-probability head (`P(keep | token_i, chunk)`).
///
/// Future native ONNX (`ort`), `candle`, or `tract` backends implement this
/// single trait without touching chunking, verbatim shielding, or handoff logic.
pub trait TokenClassifier: Send + Sync {
    /// Human-readable backend identifier recorded in `token_metrics`.
    fn backend_name(&self) -> &'static str;

    /// Scores each token in a chunk (guaranteed `<= 510` BPE tokens) with a
    /// keep probability in `[0.0, 1.0]`. Scores `>= 0.99` are pinned verbatim.
    fn score_chunk(&self, tokens: &[&str]) -> Result<Vec<f32>, CoreError>;
}

/// Deterministic, zero-dependency, multilingual (Spanish + English + Rust)
/// lexical token classifier implementing [`TokenClassifier`].
///
/// Designed for sub-millisecond latency and zero extra RAM overhead while
/// strictly preserving negations, constraints, technical identifiers, file
/// paths, numbers, and verbatim sentinels.
#[derive(Debug, Clone, Copy, Default)]
pub struct LexicalTokenClassifier;

impl TokenClassifier for LexicalTokenClassifier {
    fn backend_name(&self) -> &'static str {
        CompressionBackend::Lexical.as_str()
    }

    fn score_chunk(&self, tokens: &[&str]) -> Result<Vec<f32>, CoreError> {
        let mut scores = Vec::with_capacity(tokens.len());
        for (idx, token) in tokens.iter().enumerate() {
            scores.push(score_token(token, idx == 0));
        }
        Ok(scores)
    }
}

/// LLMLingua-2 style prompt compressor combining verbatim span shielding,
/// 512-token chunking, pluggable [`TokenClassifier`] scoring, and strict
/// restoration verification.
#[derive(Debug, Clone)]
pub struct Llmlingua2Compressor<C: TokenClassifier> {
    classifier: C,
    chunker: Chunker512,
    target_ratio: f32,
}

impl Llmlingua2Compressor<LexicalTokenClassifier> {
    /// Creates the default pure-Rust lexical pipeline targeting 50%
    /// narrative retention (`target_ratio = 0.50`) with 512-token chunking.
    #[must_use]
    pub fn local_default() -> Self {
        Self::new(LexicalTokenClassifier, 0.50)
    }
}

impl<C: TokenClassifier> Llmlingua2Compressor<C> {
    /// Creates a compressor with a custom [`TokenClassifier`] and retention
    /// ratio clamped safely to `[0.25, 0.95]`.
    #[must_use]
    pub fn new(classifier: C, target_ratio: f32) -> Self {
        let clamped = if target_ratio.is_finite() {
            target_ratio.clamp(0.25, 0.95)
        } else {
            0.50
        };
        Self {
            classifier,
            chunker: Chunker512::default(),
            target_ratio: clamped,
        }
    }

    /// Returns the telemetry backend label for this compressor.
    #[must_use]
    pub fn backend_name(&self) -> &'static str {
        self.classifier.backend_name()
    }
}

impl<C: TokenClassifier> PromptCompressor for Llmlingua2Compressor<C> {
    fn compress(&self, text: &str, budget: TokenBudget) -> Result<String, CoreError> {
        if text.trim().is_empty() {
            return Ok(String::new());
        }
        // Lossy compression is never applied to text that already fits.
        if count_tokens(text) <= budget.max_tokens() {
            return Ok(text.to_owned());
        }

        // 1. Shield code blocks, unified diffs, compiler errors, and commands.
        let shield = VerbatimShield::shield(text);
        let shielded = shield.shielded_text();

        // 2. Chunk into <= 510-token windows for BERT/XLM-RoBERTa compatibility.
        let chunks = self.chunker.chunk(shielded);
        let mut compressed_chunks = Vec::with_capacity(chunks.len());

        let original_tokens = count_tokens(shielded).max(1);
        let desired_total_tokens = ((original_tokens as f32) * self.target_ratio).ceil() as usize;
        let effective_budget = budget.max_tokens().min(desired_total_tokens).max(1);

        for chunk in &chunks {
            let chunk_tokens = count_tokens(chunk).max(1);
            // Allocate budget proportionally to chunk token share.
            let chunk_target = (effective_budget.saturating_mul(chunk_tokens) / original_tokens)
                .max(1)
                .min(chunk_tokens);
            compressed_chunks.push(compress_chunk(&self.classifier, chunk, chunk_target)?);
        }

        let joined = compressed_chunks.join("\n");

        // 3. Restore every verbatim span and abort (triggering fallback) if any span was lost.
        shield.restore(&joined)
    }
}

fn compress_chunk<C: TokenClassifier>(
    classifier: &C,
    chunk: &str,
    target_tokens: usize,
) -> Result<String, CoreError> {
    let mut out_lines = Vec::new();
    let lines: Vec<&str> = chunk.split('\n').collect();
    let total_words: usize = lines
        .iter()
        .map(|l| l.split_whitespace().count())
        .sum::<usize>()
        .max(1);

    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            out_lines.push(String::new());
            continue;
        }
        // Always keep structural handoff event headers intact.
        if trimmed.starts_with("[#") && trimmed.ends_with(']') {
            out_lines.push(line.to_owned());
            continue;
        }

        let words: Vec<&str> = line.split_whitespace().collect();
        if words.len() <= 4 {
            out_lines.push(line.to_owned());
            continue;
        }

        let scores = classifier.score_chunk(&words)?;
        if scores.len() != words.len() {
            return Err(CoreError::Compression(format!(
                "token classifier returned {} scores for {} tokens",
                scores.len(),
                words.len()
            )));
        }

        // Convert target BPE tokens into an approximate word budget for this line.
        let line_share = (target_tokens.saturating_mul(words.len()) / total_words).max(1);
        let mut keep = vec![false; words.len()];
        let mut kept_count = 0usize;

        // First pass: pin all high-priority / mandatory tokens (score >= 0.99).
        for (idx, &score) in scores.iter().enumerate() {
            if score >= 0.99 || is_verbatim_sentinel(words[idx]) {
                keep[idx] = true;
                kept_count = kept_count.saturating_add(1);
            }
        }

        // Second pass: select remaining highest-scoring tokens up to line_share.
        if kept_count < line_share {
            let mut ranked: Vec<(usize, f32)> = scores
                .iter()
                .enumerate()
                .filter(|(idx, _)| !keep[*idx])
                .map(|(idx, &score)| (idx, score))
                .collect();
            ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

            for (idx, _score) in ranked.into_iter().take(line_share - kept_count) {
                keep[idx] = true;
            }
        }

        let kept_words: Vec<&str> = words
            .into_iter()
            .enumerate()
            .filter(|(idx, _)| keep[*idx])
            .map(|(_, w)| w)
            .collect();
        out_lines.push(kept_words.join(" "));
    }

    Ok(out_lines.join("\n"))
}

fn score_token(token: &str, is_line_start: bool) -> f32 {
    if is_verbatim_sentinel(token) {
        return 1.0;
    }

    let cleaned = token.trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '-');
    if cleaned.is_empty() {
        return 0.15;
    }

    let lower = cleaned.to_ascii_lowercase();

    // Critical negations, obligations, and safety anchors (Spanish & English).
    if matches!(
        lower.as_str(),
        "no" | "nunca"
            | "jamás"
            | "jamas"
            | "sin"
            | "prohibido"
            | "prohibida"
            | "evitar"
            | "obligatorio"
            | "debe"
            | "deben"
            | "siempre"
            | "crítico"
            | "critico"
            | "solo"
            | "sólo"
            | "not"
            | "never"
            | "without"
            | "must"
            | "forbidden"
            | "avoid"
            | "always"
            | "critical"
            | "only"
            | "require"
            | "required"
            | "disallow"
            | "deny"
            | "allow"
            | "error"
            | "failed"
            | "panic"
            | "timeout"
            | "revoke"
            | "fallback"
    ) {
        return 1.0;
    }

    // Technical symbols, paths, versions, numbers, identifiers, flags.
    if token.contains("::")
        || token.contains('/')
        || token.contains('_')
        || token.starts_with("--")
        || token.contains(".rs")
        || token.contains(".toml")
        || token.contains(".db")
        || token.contains(".md")
        || cleaned.chars().any(|c| c.is_ascii_digit())
    {
        return 1.0;
    }

    // Uppercase acronyms & CamelCase symbols (e.g. SQLite, FTS5, ACP, MCPHub, TokenBudget).
    let has_upper_inside = cleaned.chars().skip(1).any(|c| c.is_ascii_uppercase());
    let all_upper_acronym =
        cleaned.len() >= 2 && cleaned.chars().all(|c| c.is_ascii_uppercase() || c == '-');
    if has_upper_inside || all_upper_acronym {
        return 0.99;
    }

    // Spanish and English low-information discourse / function stop-words.
    if matches!(
        lower.as_str(),
        "el" | "la"
            | "los"
            | "las"
            | "un"
            | "una"
            | "unos"
            | "unas"
            | "de"
            | "del"
            | "al"
            | "en"
            | "por"
            | "para"
            | "con"
            | "que"
            | "como"
            | "pero"
            | "muy"
            | "mas"
            | "más"
            | "este"
            | "esta"
            | "estos"
            | "estas"
            | "ese"
            | "esa"
            | "esos"
            | "esas"
            | "su"
            | "sus"
            | "se"
            | "lo"
            | "le"
            | "les"
            | "ya"
            | "y"
            | "o"
            | "u"
            | "e"
            | "además"
            | "ademas"
            | "entonces"
            | "básicamente"
            | "basicamente"
            | "realmente"
            | "simplemente"
            | "generalmente"
            | "actualmente"
            | "the"
            | "a"
            | "an"
            | "of"
            | "in"
            | "on"
            | "at"
            | "to"
            | "for"
            | "with"
            | "by"
            | "from"
            | "as"
            | "is"
            | "are"
            | "was"
            | "were"
            | "be"
            | "been"
            | "being"
            | "that"
            | "this"
            | "these"
            | "those"
            | "it"
            | "its"
            | "and"
            | "or"
            | "but"
            | "so"
            | "very"
            | "quite"
            | "just"
            | "really"
            | "actually"
            | "basically"
            | "simply"
            | "generally"
            | "currently"
            | "also"
            | "furthermore"
            | "however"
            | "therefore"
            | "please"
    ) {
        return 0.15;
    }

    let base: f32 = if cleaned.len() >= 7 {
        0.78
    } else if cleaned.len() >= 4 {
        0.60
    } else {
        0.35
    };
    if is_line_start {
        (base + 0.08).min(0.95)
    } else {
        base
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_artifact_sha256_verification_accepts_match_and_rejects_tampering()
    -> Result<(), Box<dyn std::error::Error>> {
        let bytes = b"llmlingua-2-multilingual-weights-placeholder";
        let expected = ModelArtifactSpec::compute_sha256_hex(bytes);
        assert_eq!(expected.len(), 64);
        assert_eq!(
            ModelArtifactSpec::verify_sha256_bytes(bytes, &expected)?,
            expected
        );
        assert!(ModelArtifactSpec::verify_sha256_bytes(b"tampered", &expected).is_err());
        assert!(ModelArtifactSpec::verify_sha256_bytes(bytes, "not-a-sha256").is_err());
        assert_eq!(LLMLINGUA2_MULTILINGUAL_SPEC.spdx_license, "MIT");
        assert_eq!(LLMLINGUA2_MULTILINGUAL_SPEC.max_sequence_tokens, 512);
        Ok(())
    }

    #[test]
    fn local_llmlingua2_compresses_narrative_while_preserving_negations_and_code()
    -> Result<(), Box<dyn std::error::Error>> {
        let input = concat!(
            "[#5 assistant_message @ codex]\n",
            "Básicamente en este paso realmente revisamos la configuración general del servidor y además comprobamos que el adaptador nunca debe exponer credenciales en logs ni modificar `~/.codex/config.toml`.\n",
            "```rust\n",
            "pub fn verify_root(path: &str) -> bool { !path.contains(\"..\") }\n",
            "```\n",
            "Also note that basically this explanation is very verbose and generally repetitive so that the local classifier can actually drop filler words without losing error[E0597] or `cargo test --offline`."
        );

        let compressor = Llmlingua2Compressor::local_default();
        let compressed = compressor.compress(input, TokenBudget::new(60)?)?;

        // Text within budget is returned untouched.
        assert_eq!(compressor.compress(input, TokenBudget::new(500)?)?, input);
        assert!(count_tokens(&compressed) < count_tokens(input));
        assert!(compressed.contains("nunca"));
        assert!(compressed.contains("debe"));
        assert!(compressed.contains("`~/.codex/config.toml`"));
        assert!(
            compressed
                .contains("pub fn verify_root(path: &str) -> bool { !path.contains(\"..\") }")
        );
        assert!(compressed.contains("`cargo test --offline`"));
        assert!(compressed.contains("[#5 assistant_message @ codex]"));
        Ok(())
    }

    struct DroppingClassifier;

    impl TokenClassifier for DroppingClassifier {
        fn backend_name(&self) -> &'static str {
            "broken-test"
        }

        fn score_chunk(&self, _tokens: &[&str]) -> Result<Vec<f32>, CoreError> {
            // Wrong length triggers error -> fallback.
            Ok(Vec::new())
        }
    }

    #[test]
    fn mismatched_classifier_output_returns_error_for_safe_fallback()
    -> Result<(), Box<dyn std::error::Error>> {
        let compressor = Llmlingua2Compressor::new(DroppingClassifier, 0.5);
        let res = compressor.compress(
            "This is a longer sentence with several words for scoring.",
            TokenBudget::new(5)?,
        );
        assert!(res.is_err());
        Ok(())
    }
}
