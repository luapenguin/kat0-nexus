// SPDX-License-Identifier: AGPL-3.0-only

//! Optional payload references and full-text hits, strictly bounded by budget.

use std::collections::HashSet;

use kat0_nexus_core::framing::neutralize_closing_tags;
use kat0_nexus_core::session::{EventId, EventKind, SessionEvent, ToolOutputRef};

use super::envelope::Section;
use crate::count_tokens;

/// Admitted reference rows with their exact costs after framing.
#[derive(Default)]
pub(super) struct ReferenceLines {
    lines: Vec<(String, usize)>,
    body_tokens: usize,
}

impl ReferenceLines {
    pub(super) fn fit(&mut self, budget: usize, delimiter_tokens: usize) {
        while self.tokens(delimiter_tokens) > budget && self.pop() {}
    }

    pub(super) fn pop(&mut self) -> bool {
        let Some((_, tokens)) = self.lines.pop() else {
            return false;
        };
        self.body_tokens = self.body_tokens.saturating_sub(tokens);
        true
    }

    pub(super) fn tokens(&self, delimiter_tokens: usize) -> usize {
        if self.lines.is_empty() {
            0
        } else {
            self.body_tokens + delimiter_tokens
        }
    }

    pub(super) fn render(&self, nonce: &str) -> String {
        if self.lines.is_empty() {
            return String::new();
        }
        Section::ToolOutputRefs.render_body(nonce, |out| {
            for (line, _) in &self.lines {
                out.push_str(line);
            }
        })
    }
}

/// Collects the reference lines that fit in `budget_tokens`, skipping those that
/// do not. Nothing optional is ever admitted without budget.
pub(super) fn collect_tool_and_fts_refs(
    tool_refs: &[ToolOutputRef],
    retrieved: &[SessionEvent],
    visible_event_ids: &HashSet<EventId>,
    budget_tokens: usize,
) -> ReferenceLines {
    if budget_tokens == 0 {
        return ReferenceLines::default();
    }

    let payload_lines = tool_refs.iter().map(|reference| {
        format!(
            "- [payload_ref:{}] ({} bytes): {}",
            reference.blob_hash.as_str(),
            reference.byte_len,
            reference.preview
        )
    });
    let hit_lines = retrieved
        .iter()
        .filter(|event| {
            !visible_event_ids.contains(&event.event_id)
                && !matches!(
                    event.kind,
                    EventKind::Handoff | EventKind::PermissionDecision
                )
        })
        .map(|event| {
            format!(
                "- [fts_hit #{} {} @ {}] {}",
                event.event_id.0,
                event.kind.as_str(),
                event.runtime_id,
                event.content
            )
        });

    let mut remaining = budget_tokens;
    let mut refs = ReferenceLines::default();
    for mut line in payload_lines.chain(hit_lines) {
        // Preserve the admission estimate on the original line, then count its
        // actual framed form. The o200k_base pre-tokenizer splits before each
        // row's '-' and the closing tag's '<' after the preceding newline.
        let admission_cost = count_tokens(&line) + 1;
        if admission_cost > remaining {
            continue;
        }
        remaining -= admission_cost;
        let needs_neutralizing = line.contains("</");
        let ends_with_word = line
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric);
        if needs_neutralizing {
            line = neutralize_closing_tags(&line).into_owned();
        }
        line.push('\n');
        let tokens = if ends_with_word && !needs_neutralizing {
            // After an ASCII letter or digit the newline is a separate token.
            admission_cost
        } else {
            count_tokens(&line)
        };
        refs.body_tokens += tokens;
        refs.lines.push((line, tokens));
    }
    refs
}
