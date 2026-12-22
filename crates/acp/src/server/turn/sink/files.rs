// SPDX-License-Identifier: AGPL-3.0-only

//! Validate tool locations once for ACP delivery and bounded per-turn storage.

use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::path::Path;

use agent_client_protocol::v1::schema::ToolCallLocation;
use kat0_nexus_core::permissions::{ProtectedCredentialRoots, WorkspaceRootSet};
use kat0_nexus_core::redaction::SecretRedactor;
use kat0_nexus_core::runtime::{ToolCallEventKind, ToolCallEventStatus, ToolLocation};
use kat0_nexus_core::session::SessionEvent;
use kat0_nexus_core::session::files::{
    FileTouchKind, FileTouchOutcome, SessionFileTouch, WorkspaceRelPath,
};

use super::TurnActivitySnapshot;
use crate::fs_bridge::resolve_contained_workspace_path;

pub(super) const MAX_LOCATIONS: usize = 32;
pub(in super::super) const MAX_FILE_ACTIVITY: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FileLocation {
    root_index: usize,
    rel_path: WorkspaceRelPath,
    line: Option<NonZeroU32>,
}

impl TurnActivitySnapshot {
    pub(in super::super) fn file_activity(&self, event: &SessionEvent) -> Vec<SessionFileTouch> {
        // v12 stores a bare workspace-relative path without a root identifier.
        // Persist only primary-root touches so multi-root sessions never conflate
        // identical relative paths across turns; ACP wire locations still cover
        // every authorized root with canonical absolute paths.
        let mut batch = Vec::new();
        let mut seen = BTreeSet::new();
        for tool in &self.tools {
            let touch_kind = match tool.kind {
                Some(ToolCallEventKind::Read) => FileTouchKind::Read,
                Some(ToolCallEventKind::Search) => FileTouchKind::Search,
                Some(ToolCallEventKind::Edit) => FileTouchKind::Edit,
                Some(ToolCallEventKind::Move) => FileTouchKind::Move,
                Some(ToolCallEventKind::Delete) => FileTouchKind::Delete,
                _ => continue,
            };
            let status = match tool.status {
                ToolCallEventStatus::Completed => FileTouchOutcome::Completed,
                ToolCallEventStatus::Failed => FileTouchOutcome::Failed,
                _ => continue,
            };
            for FileLocation {
                root_index,
                rel_path,
                line,
            } in &tool.locations
            {
                if *root_index != 0 {
                    continue;
                }
                if seen.insert((rel_path, line, touch_kind as u8, status as u8)) {
                    batch.push(SessionFileTouch {
                        session_id: event.session_id.clone(),
                        event_id: Some(event.event_id),
                        turn_id: event.turn_id.clone(),
                        runtime_id: event.runtime_id.clone(),
                        rel_path: rel_path.clone(),
                        line: *line,
                        touch_kind,
                        status,
                        created_at_ms: event.created_at_ms,
                    });
                    if batch.len() == MAX_FILE_ACTIVITY {
                        return batch;
                    }
                }
            }
        }
        batch
    }
}

pub(super) fn sanitize_tool_locations(
    roots: &WorkspaceRootSet,
    credentials: &ProtectedCredentialRoots,
    redactor: &SecretRedactor,
    locations: Vec<ToolLocation>,
) -> (Vec<ToolCallLocation>, Vec<FileLocation>) {
    let mut out = Vec::new();
    let mut files = Vec::new();
    for loc in locations.into_iter().take(MAX_LOCATIONS) {
        if loc.path.len() > 4096
            || loc.path.trim().is_empty()
            || redactor.contains_secret(&loc.path)
        {
            continue;
        }
        let absolute = Path::new(roots.primary().as_str()).join(&loc.path);
        let Some(raw) = absolute.to_str() else {
            continue;
        };
        let Some(root) = roots.resolve_owning_root(raw) else {
            continue;
        };
        if credentials.protects_path(root, raw) {
            continue;
        }
        let Ok(resolved) = resolve_contained_workspace_path(root, raw) else {
            continue;
        };
        if credentials.protects_path(root, &resolved) || redactor.contains_secret(&resolved) {
            continue;
        }
        let Some(rel) = Path::new(&resolved)
            .strip_prefix(root.as_str())
            .ok()
            .and_then(Path::to_str)
            .and_then(|p| WorkspaceRelPath::new(p).ok())
        else {
            continue;
        };
        let mut item = ToolCallLocation::new(resolved);
        let line = loc.line.and_then(NonZeroU32::new);
        if let Some(n) = line {
            item = item.line(n.get());
        }
        out.push(item);
        if let Some(root_index) = roots.all_roots().position(|candidate| candidate == root) {
            files.push(FileLocation {
                root_index,
                rel_path: rel,
                line,
            });
        }
    }
    (out, files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;

    #[test]
    fn locations_require_authorized_roots_and_exclude_credentials_and_links()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let base = dir.path().canonicalize()?;
        let primary = base.join("primary");
        let extra = base.join("extra");
        std::fs::create_dir(&primary)?;
        std::fs::create_dir(&extra)?;
        std::os::unix::fs::symlink(&base, extra.join("link"))?;
        let roots = WorkspaceRootSet::new(
            CanonicalWorkspaceRoot::new(primary.to_string_lossy())?,
            vec![CanonicalWorkspaceRoot::new(extra.to_string_lossy())?],
        )?;
        let credentials = ProtectedCredentialRoots::new(None, vec![extra.join("private")]);
        let mut redactor = SecretRedactor::new();
        redactor.register("secret-token".into());
        let paths = [
            Path::new("src/./a.rs").to_owned(),
            extra.join("lib.rs"),
            base.join("foreign"),
            extra.join("link/out"),
            primary.join("../extra/a"),
            extra.join("private/settings"),
            primary.join(".env"),
            extra.join(".ssh/id_rsa"),
            primary.join("secret-token"),
        ];
        let locations = paths
            .into_iter()
            .map(|p| ToolLocation {
                path: p.to_string_lossy().into_owned(),
                line: Some(0),
            })
            .collect();
        let (wire, files) = sanitize_tool_locations(&roots, &credentials, &redactor, locations);
        assert_eq!(wire.len(), 2);
        assert_eq!(
            files,
            vec![
                FileLocation {
                    root_index: 0,
                    rel_path: WorkspaceRelPath::new("src/a.rs")?,
                    line: None
                },
                FileLocation {
                    root_index: 1,
                    rel_path: WorkspaceRelPath::new("lib.rs")?,
                    line: None
                }
            ]
        );
        Ok(())
    }

    #[test]
    fn identical_touches_collapse_and_additional_roots_are_omitted_from_v12_storage()
    -> Result<(), Box<dyn std::error::Error>> {
        use kat0_nexus_core::session::{
            ContentHash, Criticality, EventId, EventKind, RuntimeId, SessionId, TurnId,
        };
        let event = SessionEvent {
            event_id: EventId(5),
            session_id: SessionId::new("s")?,
            turn_id: TurnId::new("t")?,
            runtime_id: RuntimeId::new("claude")?,
            model_id: None,
            kind: EventKind::ToolResult,
            criticality: Criticality::Compressible,
            content_hash: ContentHash::from_bytes(b""),
            content: String::new(),
            created_at_ms: 0,
        };
        let tracker = super::super::TurnActivityTracker::default();
        let loc = FileLocation {
            root_index: 0,
            rel_path: WorkspaceRelPath::new("a")?,
            line: None,
        };
        for id in ["a", "b"] {
            tracker.record_tool_updated(
                id,
                None,
                Some(ToolCallEventStatus::Failed),
                None,
                Some(ToolCallEventKind::Read),
                vec![loc.clone()],
            );
        }
        // Additional-root touches (root_index > 0) must not be persisted under bare
        // rel_path because v12 has no root column and would conflate roots across turns.
        tracker.record_tool_updated(
            "extra-only",
            None,
            Some(ToolCallEventStatus::Completed),
            None,
            Some(ToolCallEventKind::Edit),
            vec![FileLocation {
                root_index: 1,
                rel_path: WorkspaceRelPath::new("Cargo.toml")?,
                line: None,
            }],
        );
        let touches = tracker.snapshot().file_activity(&event);
        assert_eq!(touches.len(), 1);
        assert_eq!(touches[0].rel_path.as_str(), "a");
        assert_eq!(touches[0].status, FileTouchOutcome::Failed);
        Ok(())
    }
}
