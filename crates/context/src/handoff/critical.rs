// SPDX-License-Identifier: AGPL-3.0-only

//! Budget ceiling for critical diffs and failure summaries.
//!
//! Critical blocks are never truncated nor compressed: the oldest ones are
//! moved, whole, to a recoverable payload referenced from their section.

use kat0_nexus_core::session::ContentHash;

use super::envelope::preview_line;
use crate::count_tokens;

/// Maximum characters of the preview shown next to a degraded payload.
const PREVIEW_CHARS: usize = 80;
/// Token variance allowed between the estimated and the final reference line
/// (payload hashes and lengths do not all encode to the same token count).
const REF_LINE_TOKEN_MARGIN: usize = 12;

/// Lines of a critical section, oldest first.
#[derive(Debug, Default)]
pub(super) struct CriticalBlocks {
    lines: Vec<String>,
}

impl CriticalBlocks {
    pub(super) fn push(&mut self, block: String) {
        self.lines.push(block);
    }

    pub(super) fn lines(&self) -> &[String] {
        &self.lines
    }

    /// Moves the fewest oldest blocks needed to save `excess_tokens` into a
    /// single payload, replacing them by one reference line.
    ///
    /// Returns the payload the caller must persist, or `None` when degrading
    /// would not save anything.
    pub(super) fn degrade_oldest(&mut self, excess_tokens: usize) -> Option<String> {
        let oldest = self.lines.first()?;
        let ref_cost = count_tokens(&reference_line(oldest, oldest, self.lines.len()))
            .saturating_add(REF_LINE_TOKEN_MARGIN);

        let mut moved_tokens = 0_usize;
        let mut moved = 0_usize;
        for line in &self.lines {
            moved_tokens = moved_tokens.saturating_add(count_tokens(line));
            moved = moved.saturating_add(1);
            if moved_tokens.saturating_sub(ref_cost) >= excess_tokens {
                break;
            }
        }
        if moved_tokens <= ref_cost {
            return None;
        }

        let payload = self.lines[..moved].join("\n\n");
        let reference = reference_line(&payload, &self.lines[0], moved);
        self.lines.splice(..moved, [reference]);
        Some(payload)
    }
}

fn reference_line(payload: &str, oldest: &str, blocks: usize) -> String {
    format!(
        "- [payload_ref:{}] ({} bytes, {blocks} blocks): {}",
        ContentHash::from_bytes(payload.as_bytes()).as_str(),
        payload.len(),
        preview_line(oldest, PREVIEW_CHARS)
    )
}
