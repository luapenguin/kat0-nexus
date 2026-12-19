// SPDX-License-Identifier: AGPL-3.0-only

//! Optional payload references and full-text hits, strictly bounded by budget.

use std::collections::HashSet;

use kat0_nexus_core::session::{EventId, EventKind, SessionEvent, ToolOutputRef};

use crate::count_tokens;

/// Collects the reference lines that fit in `budget_tokens`, skipping those that
/// do not. Nothing optional is ever admitted without budget.
pub(super) fn collect_tool_and_fts_refs(
    tool_refs: &[ToolOutputRef],
    retrieved: &[SessionEvent],
    visible_event_ids: &HashSet<EventId>,
    budget_tokens: usize,
) -> Vec<String> {
    if budget_tokens == 0 {
        return Vec::new();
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
    payload_lines
        .chain(hit_lines)
        .filter(|line| {
            // The trailing newline may cost one extra token.
            let cost = count_tokens(line).saturating_add(1);
            let fits = cost <= remaining;
            if fits {
                remaining -= cost;
            }
            fits
        })
        .collect()
}
