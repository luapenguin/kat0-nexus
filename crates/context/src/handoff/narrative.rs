// SPDX-License-Identifier: AGPL-3.0-only

//! Budget fitting of the compressible narrative, always keeping its newest end.

use crate::count_tokens;

const OMISSION_MARKER: &str = "[earlier narrative omitted due to token budget; recoverable via session_recall / resolve_payload_ref]\n\n";

/// Bytes per token explored when only a character-level cut is possible.
const MAX_BYTES_PER_TOKEN: usize = 8;

/// Outcome of fitting a narrative into a token budget.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum FittedNarrative {
    /// The whole narrative fits.
    Full,
    /// Only the suffix starting at this byte offset fits.
    Suffix(usize),
    /// Not even the omission marker fits.
    Omitted,
}

impl FittedNarrative {
    /// Fits `text` into `budget_tokens`, cutting at the coarsest boundary that
    /// keeps content: blank lines, lines, sentences, and finally characters.
    pub(super) fn fit(text: &str, budget_tokens: usize) -> Self {
        if budget_tokens > 0 && count_tokens(text) <= budget_tokens {
            return Self::Full;
        }
        let available = budget_tokens.saturating_sub(count_tokens(OMISSION_MARKER));
        if available == 0 {
            return Self::Omitted;
        }

        let mut start = text.len();
        let mut used = 0_usize;
        for last_piece_start in [last_paragraph_start, last_line_start, last_sentence_start] {
            while start > 0 {
                let piece_start = last_piece_start(&text[..start]);
                let cost = count_tokens(&text[piece_start..start]);
                if used.saturating_add(cost) > available {
                    break;
                }
                used = used.saturating_add(cost);
                start = piece_start;
            }
        }
        if text[start..].trim().is_empty() {
            let trimmed = text.trim_end();
            start = char_level_start(trimmed, available);
            if start >= trimmed.len() {
                return Self::Omitted;
            }
        }
        Self::Suffix(start)
    }

    /// Byte offset of the first kept character of `text`.
    pub(super) fn kept_start(&self, text: &str) -> usize {
        match self {
            Self::Full => 0,
            Self::Suffix(start) => *start,
            Self::Omitted => text.len(),
        }
    }

    /// Renders the kept part of `text`, or `None` when nothing is kept.
    pub(super) fn render(&self, text: &str) -> Option<String> {
        match self {
            Self::Full => Some(text.to_owned()),
            Self::Suffix(start) => Some(format!(
                "{OMISSION_MARKER}{}",
                text[*start..].trim_start_matches('\n').trim_end()
            )),
            Self::Omitted => None,
        }
    }
}

fn last_paragraph_start(head: &str) -> usize {
    last_separated_start(head, "\n\n")
}

fn last_line_start(head: &str) -> usize {
    last_separated_start(head, "\n")
}

fn last_separated_start(head: &str, separator: &str) -> usize {
    let body = head.strip_suffix(separator).unwrap_or(head);
    body.rfind(separator)
        .map_or(0, |index| index + separator.len())
}

fn last_sentence_start(head: &str) -> usize {
    let body = head.trim_end();
    body.rmatch_indices(['.', '!', '?', '…', '。'])
        .map(|(index, terminator)| index + terminator.len())
        .find(|end| body[*end..].starts_with(char::is_whitespace))
        .unwrap_or(0)
}

/// Finds the longest bounded suffix of `text` costing at most `available` tokens.
fn char_level_start(text: &str, available: usize) -> usize {
    // A token encodes at least one byte, so `available` bytes always fit.
    let mut fitting = available.min(text.len());
    let mut limit = available
        .saturating_mul(MAX_BYTES_PER_TOKEN)
        .min(text.len());
    let mut start = suffix_start(text, fitting);
    while fitting < limit {
        let candidate = fitting + (limit - fitting).div_ceil(2);
        let candidate_start = suffix_start(text, candidate);
        if count_tokens(&text[candidate_start..]) <= available {
            fitting = candidate;
            start = candidate_start;
        } else {
            limit = candidate - 1;
        }
    }
    start
}

/// First UTF-8 boundary leaving at most `max_bytes` trailing bytes.
fn suffix_start(text: &str, max_bytes: usize) -> usize {
    let mut start = text.len().saturating_sub(max_bytes);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    start
}

#[cfg(test)]
mod tests {
    use super::{FittedNarrative, count_tokens};

    #[test]
    fn keeps_newest_steps_without_blank_lines_within_budget() {
        let text = (1..=400)
            .map(|step| format!("step {step}: checked module {step}"))
            .collect::<Vec<_>>()
            .join("\n");
        for budget in [40, 100, 400, 1_000] {
            let fitted = FittedNarrative::fit(&text, budget);
            let rendered = fitted.render(&text).unwrap_or_default();
            assert!(rendered.ends_with("step 400: checked module 400"));
            assert!(rendered.contains("earlier narrative omitted"));
            assert!(count_tokens(&rendered) <= budget, "budget={budget}");
        }
    }

    #[test]
    fn subdivides_single_sentences_and_unbroken_unicode_text() {
        let sentences = format!(
            "{}Luego otra distinta! ¿Y el final?",
            "Primero una frase larga. ".repeat(20)
        );
        let budget = count_tokens(super::OMISSION_MARKER) + 8;
        let rendered = FittedNarrative::fit(&sentences, budget)
            .render(&sentences)
            .unwrap_or_default();
        assert!(rendered.ends_with("¿Y el final?"));
        assert!(rendered.contains("omitted"));

        let unbroken = format!("{}🚀fin", "漢字é".repeat(2_000));
        let rendered = FittedNarrative::fit(&unbroken, 60)
            .render(&unbroken)
            .unwrap_or_default();
        assert!(rendered.ends_with("🚀fin"));
        assert!(count_tokens(&rendered) <= 60);
    }

    #[test]
    fn marker_is_only_dropped_when_it_does_not_fit() {
        let text = "one two three four five six seven eight nine ten ".repeat(20);
        let marker = count_tokens(super::OMISSION_MARKER);
        assert_eq!(
            FittedNarrative::fit(&text, marker),
            FittedNarrative::Omitted
        );
        assert_eq!(FittedNarrative::fit(&text, 0), FittedNarrative::Omitted);
        assert!(FittedNarrative::fit(&text, marker + 1).kept_start(&text) < text.len());
        // If even the trailing character exceeds the remaining 1-token budget,
        // omit the section instead of emitting a bare omission marker.
        assert_eq!(
            FittedNarrative::fit(&format!("{}🚀", "a ".repeat(40)), marker + 1),
            FittedNarrative::Omitted
        );
    }
}
