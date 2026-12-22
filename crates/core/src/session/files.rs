// SPDX-License-Identifier: AGPL-3.0-only

//! Lexical file identities and activity metadata. Paths confer no access rights.

use std::fmt;
use std::num::NonZeroU32;

use super::{EventId, RuntimeId, SessionId, TurnId};
use crate::error::CoreError;
use serde::{Deserialize, Serialize};

/// Normalized slash-separated relative path, bounded to 1024 UTF-8 bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct WorkspaceRelPath(String);

impl WorkspaceRelPath {
    /// Rejects noncanonical spelling without resolving filesystem aliases.
    pub fn new(path: impl AsRef<str>) -> Result<Self, CoreError> {
        let path = path.as_ref();
        Self::validate(path)?;
        Ok(Self(path.to_owned()))
    }

    fn validate(path: &str) -> Result<(), CoreError> {
        if !(1..=1024).contains(&path.len())
            || path.contains('\\')
            || path
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
            || matches!(path.as_bytes(), [b'a'..=b'z' | b'A'..=b'Z', b':', ..])
            || path.split('/').any(|part| matches!(part, "" | "." | ".."))
        {
            return Err(CoreError::InvalidIdentifier {
                kind: "WorkspaceRelPath",
                reason: "expected a normalized relative path of 1 to 1024 bytes",
            });
        }
        Ok(())
    }

    /// Returns the validated spelling.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for WorkspaceRelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for WorkspaceRelPath {
    type Error = CoreError;

    fn try_from(path: String) -> Result<Self, Self::Error> {
        Self::validate(&path)?;
        Ok(Self(path))
    }
}

/// Operation reported by a runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileTouchKind {
    /// Content inspection.
    Read,
    /// Exploratory lookup.
    Search,
    /// Creation or modification.
    Edit,
    /// Removal.
    Delete,
    /// Rename or relocation.
    Move,
}

/// Terminal result of the operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileTouchOutcome {
    /// Operation completed successfully.
    Completed,
    /// Operation reported an error.
    Failed,
}

/// Observation supplied by a trusted workspace verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileDiskState {
    /// Present on disk.
    Exists,
    /// Present with changes reported by Git.
    ModifiedInGit,
    /// Confirmed absent, distinct from a verification error.
    Missing,
}

/// Activity linked to a logical session, without file contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionFileTouch {
    /// Owning session.
    pub session_id: SessionId,
    /// Corresponding event when available.
    pub event_id: Option<EventId>,
    /// Originating turn.
    pub turn_id: TurnId,
    /// Reporting runtime.
    pub runtime_id: RuntimeId,
    /// Validated relative location.
    pub rel_path: WorkspaceRelPath,
    /// One-based source line when reported.
    pub line: Option<NonZeroU32>,
    /// Reported operation.
    pub touch_kind: FileTouchKind,
    /// Reported result.
    pub status: FileTouchOutcome,
    /// Unix epoch milliseconds.
    pub created_at_ms: i64,
}

/// Compact pointer selected for a handoff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveFileHint {
    /// Relative location within the verified root.
    pub rel_path: WorkspaceRelPath,
    /// One-based source line when known.
    pub line: Option<NonZeroU32>,
    /// Representative operation.
    pub touch_kind: FileTouchKind,
    /// Result of that operation.
    pub status: FileTouchOutcome,
    /// Latest verified state.
    pub disk_state: FileDiskState,
}

/// Aggregate metadata for one path in a single workspace.
#[derive(Debug, Clone)]
pub struct WorkspaceSignal {
    /// Relative path requiring disk verification before use.
    pub path: WorkspaceRelPath,
    /// Most recently observed revision.
    pub head: Option<String>,
    /// Weighted edits and reads.
    pub weight: f64,
    /// Strongest co-access weight.
    pub affinity: f64,
    /// Last observation in Unix milliseconds.
    pub seen: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalized_paths_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        for raw in ["x", ".config/a..b", "src/文件 a.rs", &"é".repeat(512)] {
            let path = WorkspaceRelPath::new(raw)?;
            assert_eq!(path.as_str(), raw);
            assert_eq!(path.to_string(), raw);
            assert_eq!(
                serde_json::from_str::<WorkspaceRelPath>(&serde_json::to_string(&path)?)?,
                path
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_paths_fail_at_both_boundaries() -> Result<(), serde_json::Error> {
        for raw in [
            "",
            ".",
            "..",
            "../a",
            "a/../b",
            "a/..",
            "/a",
            "a/",
            "a//b",
            "a/./b",
            "a\0b",
            "a\nb",
            "a\u{2028}b",
            "a\u{2029}b",
            r"a\b",
            "C:/x",
            r"\\host\file",
            &"x".repeat(1025),
            &"界".repeat(342),
        ] {
            assert!(WorkspaceRelPath::new(raw).is_err());
            assert!(
                serde_json::from_str::<WorkspaceRelPath>(&serde_json::to_string(raw)?).is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn stable_file_records() -> Result<(), Box<dyn std::error::Error>> {
        let touch = SessionFileTouch {
            session_id: SessionId::new("s")?,
            event_id: Some(EventId(1)),
            turn_id: TurnId::new("t")?,
            runtime_id: RuntimeId::new("r")?,
            rel_path: WorkspaceRelPath::new("a")?,
            line: NonZeroU32::new(2),
            touch_kind: FileTouchKind::Edit,
            status: FileTouchOutcome::Completed,
            created_at_ms: 3,
        };
        let touch_json = r#"{"session_id":"s","event_id":1,"turn_id":"t","runtime_id":"r","rel_path":"a","line":2,"touch_kind":"edit","status":"completed","created_at_ms":3}"#;
        assert_eq!(serde_json::to_string(&touch)?, touch_json);
        assert_eq!(serde_json::from_str::<SessionFileTouch>(touch_json)?, touch);
        assert!(serde_json::from_str::<SessionFileTouch>(&touch_json.replace(":2", ":0")).is_err());
        assert!(
            serde_json::from_str::<SessionFileTouch>(
                &touch_json.replace(r#""rel_path":"a""#, r#""rel_path":"../a""#)
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<SessionFileTouch>(&touch_json.replace("}", r#","extra":true}"#))
                .is_err()
        );

        let hint = ActiveFileHint {
            rel_path: touch.rel_path,
            line: touch.line,
            touch_kind: touch.touch_kind,
            status: touch.status,
            disk_state: FileDiskState::ModifiedInGit,
        };
        let hint_json = r#"{"rel_path":"a","line":2,"touch_kind":"edit","status":"completed","disk_state":"modified_in_git"}"#;
        assert_eq!(serde_json::to_string(&hint)?, hint_json);
        assert_eq!(serde_json::from_str::<ActiveFileHint>(hint_json)?, hint);
        assert!(serde_json::from_str::<ActiveFileHint>(&hint_json.replace(":2", ":0")).is_err());
        assert!(
            serde_json::from_str::<ActiveFileHint>(&hint_json.replace("}", r#","extra":1}"#))
                .is_err()
        );
        Ok(())
    }
}
