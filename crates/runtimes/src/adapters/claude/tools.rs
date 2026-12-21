// SPDX-License-Identifier: AGPL-3.0-only

//! Closed list of Claude tools reserved for host mediation.

use kat0_nexus_core::runtime::ToolCallEventKind;

struct MediatedTool {
    name: &'static str,
    kind: ToolCallEventKind,
    read_only: bool,
}

use ToolCallEventKind::{Edit, Execute, Fetch, Read, Search};

const TOOLS: &[MediatedTool] = &[
    MediatedTool {
        name: "Bash",
        kind: Execute,
        read_only: true,
    },
    MediatedTool {
        name: "Read",
        kind: Read,
        read_only: true,
    },
    MediatedTool {
        name: "Glob",
        kind: Search,
        read_only: true,
    },
    MediatedTool {
        name: "Grep",
        kind: Search,
        read_only: true,
    },
    MediatedTool {
        name: "Edit",
        kind: Edit,
        read_only: false,
    },
    MediatedTool {
        name: "Write",
        kind: Edit,
        read_only: false,
    },
    MediatedTool {
        name: "NotebookEdit",
        kind: Edit,
        read_only: false,
    },
    MediatedTool {
        name: "WebFetch",
        kind: Fetch,
        read_only: false,
    },
    MediatedTool {
        name: "WebSearch",
        kind: Fetch,
        read_only: false,
    },
];

pub(super) fn cli_list(read_only: bool) -> String {
    TOOLS
        .iter()
        .filter(|tool| !read_only || tool.read_only)
        .map(|tool| tool.name)
        .collect::<Vec<_>>()
        .join(",")
}

pub(super) fn event_kind(name: &str) -> ToolCallEventKind {
    TOOLS
        .iter()
        .find(|tool| tool.name == name)
        .map_or(ToolCallEventKind::Other, |tool| tool.kind)
}
