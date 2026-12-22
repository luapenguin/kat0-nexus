// SPDX-License-Identifier: AGPL-3.0-only

//! Context Optimization Engine (Layer 1 — pure domain logic).
//!
//! Builds incremental or conservatively reconstructed, deduplicated, delimited
//! handoff packages (`<user_directives>`, `<task_state>`, `<workspace_diff>`,
//! `<tool_failures>`, `<active_files>`, `<workspace_hints>`, `<recent_events_delta>`,
//! `<tool_output_refs>`) using
//! offline BPE token counting (`tiktoken-rs`), strictly protecting critical
//! content from lossy compression or truncation and preventing recursive
//! handoff-inside-handoff bloat.

#![forbid(unsafe_code)]

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::session::TokenBudget;
use kat0_nexus_core::traits::PromptCompressor;

mod benchmark;
mod chunker;
mod handoff;
mod llmlingua;
#[cfg(feature = "llmlingua-reference")]
mod reference;
mod retrieval_bench;
pub mod workspace_memory;

pub use benchmark::{ContextBenchmarkReport, read_peak_rss_kb, run_context_benchmark};
pub use handoff::{HandoffBuilder, HandoffInput};
pub use llmlingua::{LexicalTokenClassifier, Llmlingua2Compressor, TokenClassifier};
#[cfg(feature = "llmlingua-reference")]
pub use reference::{ReferenceProcessCompressor, ReferenceProcessConfig};
pub use retrieval_bench::{RetrievalBenchmarkReport, run_retrieval_benchmark};

/// Baseline no-op compressor that returns text unchanged.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopCompressor;

impl PromptCompressor for NoopCompressor {
    fn compress(&self, text: &str, _budget: TokenBudget) -> Result<String, CoreError> {
        Ok(text.to_owned())
    }
}

/// Counts tokens offline using `tiktoken-rs` (`o200k_base` BPE singleton).
#[must_use]
pub fn count_tokens(text: &str) -> usize {
    if text.is_empty() {
        0
    } else {
        tiktoken_rs::o200k_base_singleton().count_ordinary(text)
    }
}
