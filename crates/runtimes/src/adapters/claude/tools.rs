// SPDX-License-Identifier: AGPL-3.0-only

//! Closed list of Claude tools reserved for host mediation.

use kat0_nexus_core::runtime::ToolCallEventKind;

#[derive(Clone, Copy)]
pub(super) enum Access {
    Command,
    ReadFile,
    Glob,
    Grep,
    WriteFile,
    WriteNotebook,
    Fetch,
    Search,
}

struct MediatedTool {
    access: Access,
    name: &'static str,
    kind: ToolCallEventKind,
    read_only: bool,
}

use ToolCallEventKind::{Edit, Execute, Fetch, Read, Search};

const TOOLS: &[MediatedTool] = &[
    MediatedTool {
        name: "Bash",
        access: Access::Command,
        kind: Execute,
        read_only: true,
    },
    MediatedTool {
        name: "Read",
        access: Access::ReadFile,
        kind: Read,
        read_only: true,
    },
    MediatedTool {
        name: "Glob",
        access: Access::Glob,
        kind: Search,
        read_only: true,
    },
    MediatedTool {
        name: "Grep",
        access: Access::Grep,
        kind: Search,
        read_only: true,
    },
    MediatedTool {
        name: "Edit",
        access: Access::WriteFile,
        kind: Edit,
        read_only: false,
    },
    MediatedTool {
        name: "Write",
        access: Access::WriteFile,
        kind: Edit,
        read_only: false,
    },
    MediatedTool {
        name: "NotebookEdit",
        access: Access::WriteNotebook,
        kind: Edit,
        read_only: false,
    },
    MediatedTool {
        name: "WebFetch",
        access: Access::Fetch,
        kind: Fetch,
        read_only: false,
    },
    MediatedTool {
        name: "WebSearch",
        access: Access::Search,
        kind: Fetch,
        read_only: false,
    },
];

pub(super) fn names(read_only: bool) -> Vec<&'static str> {
    TOOLS
        .iter()
        .filter(|tool| !read_only || tool.read_only)
        .map(|tool| tool.name)
        .collect()
}

pub(super) fn event_kind(name: &str) -> ToolCallEventKind {
    TOOLS
        .iter()
        .find(|tool| tool.name == name)
        .map_or(ToolCallEventKind::Other, |tool| tool.kind)
}

pub(super) fn access(name: &str, read_only: bool) -> Option<Access> {
    TOOLS
        .iter()
        .find(|tool| tool.name == name && (!read_only || tool.read_only))
        .map(|tool| tool.access)
}
