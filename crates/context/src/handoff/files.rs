// SPDX-License-Identifier: AGPL-3.0-only

//! Deterministic ranking and whole-line budgeting of verified file pointers.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use super::{EventKind, HandoffInput, Section, count_tokens};
use kat0_nexus_core::session::files::{
    ActiveFileHint, FileDiskState, FileTouchKind, FileTouchOutcome, WorkspaceRelPath,
};

const MAX_ACTIVE_FILES_PER_HANDOFF: usize = 20;

pub(super) fn render<'a>(
    input: &'a HandoffInput<'a>,
    nonce: &str,
    budget: usize,
) -> (String, BTreeSet<&'a WorkspaceRelPath>) {
    if input.active_files.is_empty() || budget == 0 {
        return (String::new(), BTreeSet::new());
    }
    // Bound mention matching independently of the size of the event store.
    let mentions: BTreeSet<_> = input
        .events
        .iter()
        .rev()
        .take(32)
        .filter(|event| event.kind == EventKind::AssistantMessage)
        .map(|event| event.content.as_str())
        .chain(input.tasks.iter().take(32).map(|task| task.title.as_str()))
        .flat_map(|text| {
            text.split(|c: char| c.is_whitespace() || "`'\"()[]{}:,;".contains(c))
                .map(|token| token.trim_end_matches('.'))
                .filter(|token| !token.is_empty())
        })
        .take(4096)
        .collect();
    let mut paths = BTreeMap::new();
    let mut turns = BTreeMap::new();
    for (touch, state) in input.active_files.iter().take(128) {
        if touch.session_id != input.session_id {
            continue;
        }
        let next = turns.len();
        let age = *turns.entry(&touch.turn_id).or_insert(next);
        let mutation = matches!(
            touch.touch_kind,
            FileTouchKind::Edit | FileTouchKind::Move | FileTouchKind::Delete
        );
        if *state == FileDiskState::Missing
            && !(matches!(
                touch.touch_kind,
                FileTouchKind::Delete | FileTouchKind::Move
            ) && touch.status == FileTouchOutcome::Completed)
        {
            continue;
        }
        let tier = if mutation || *state == FileDiskState::ModifiedInGit {
            0
        } else if (touch.status == FileTouchOutcome::Failed && age < 3)
            || mentions.contains(touch.rel_path.as_str())
        {
            1
        } else if touch.touch_kind == FileTouchKind::Read {
            2
        } else {
            3
        };
        let key = (tier, age, Reverse(touch.event_id), &touch.rel_path);
        let best = paths.entry(&touch.rel_path).or_insert((key, touch, state));
        if key < best.0 {
            *best = (key, touch, state);
        }
    }
    let mut ranked: Vec<_> = paths.into_values().collect();
    ranked.sort_unstable_by_key(|entry| entry.0);
    let mut lines = Vec::new();
    let mut emitted = BTreeSet::new();
    let mut remaining =
        budget.saturating_sub(Section::ActiveFiles.reference_delimiter_tokens(nonce));
    for (_, touch, state) in ranked {
        if lines.len() == MAX_ACTIVE_FILES_PER_HANDOFF || remaining < 16 {
            break;
        }
        let hint = ActiveFileHint {
            rel_path: touch.rel_path.clone(),
            line: touch.line,
            touch_kind: touch.touch_kind,
            status: touch.status,
            disk_state: *state,
        };
        let Ok(json) = serde_json::to_string(&hint) else {
            continue;
        };
        let line = json.replace('<', "\\u003c").replace('>', "\\u003e");
        let cost = count_tokens(&format!("{line}\n"));
        if cost <= remaining {
            lines.push(line);
            emitted.insert(&touch.rel_path);
            remaining -= cost;
        }
    }
    (Section::ActiveFiles.render(nonce, &lines), emitted)
}
