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

/// Only the documented path field of a file tool can identify a location.
pub(super) fn locations(
    name: &str,
    input: &serde_json::Value,
    tracer: &kat0_nexus_core::redaction::WireTracer,
) -> Vec<kat0_nexus_core::runtime::ToolLocation> {
    let tool_access = access(name, false);
    let field = match tool_access {
        Some(Access::ReadFile | Access::WriteFile) => "file_path",
        Some(Access::WriteNotebook) => "notebook_path",
        Some(Access::Grep | Access::Glob) => "path",
        _ => return Vec::new(),
    };
    let Some(path) = input[field].as_str().filter(|s| {
        s.len() <= 4096
            && !s.trim().is_empty()
            && !s
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    }) else {
        return Vec::new();
    };
    let safe = tracer.redact(path);
    if safe != path {
        return Vec::new();
    }
    let line = if matches!(tool_access, Some(Access::ReadFile)) {
        input["offset"]
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .filter(|v| *v > 0)
    } else {
        None
    };
    vec![kat0_nexus_core::runtime::ToolLocation { path: safe, line }]
}

#[cfg(test)]
mod tests {
    use super::*;
    use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
    use serde_json::json;

    #[test]
    fn only_safe_file_inputs_produce_locations() -> Result<(), kat0_nexus_core::error::CoreError> {
        let mut redactor = SecretRedactor::new();
        redactor.register("sensitive".into());
        let tracer = WireTracer::new(false, 512, redactor)?;
        for (name, key, expected_line) in [
            ("Read", "file_path", Some(7)),
            ("Edit", "file_path", None),
            ("Write", "file_path", None),
            ("NotebookEdit", "notebook_path", None),
            ("Grep", "path", None),
            ("Glob", "path", None),
        ] {
            let locs = locations(name, &json!({(key):"src/a","offset":7}), &tracer);
            assert_eq!(locs.len(), 1);
            assert_eq!(locs[0].path, "src/a");
            assert_eq!(locs[0].line, expected_line);
        }
        for path in [
            json!(null),
            json!(false),
            json!(""),
            json!("a\u{0}b"),
            json!("a\u{2028}b"),
            json!("a\u{2029}b"),
            json!("sensitive/file"),
            json!("x".repeat(4097)),
        ] {
            assert!(locations("Read", &json!({"file_path":path}), &tracer).is_empty());
        }
        for offset in [json!(-1), json!(0), json!("1"), json!(u64::MAX)] {
            assert_eq!(
                locations("Read", &json!({"file_path":"a","offset":offset}), &tracer)[0].line,
                None
            );
        }
        assert!(locations("Bash", &json!({"file_path":"a","command":"cat a"}), &tracer).is_empty());
        Ok(())
    }
}
