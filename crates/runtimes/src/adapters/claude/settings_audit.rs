// SPDX-License-Identifier: AGPL-3.0-only

//! Read-only diagnostics for Claude settings passed in by the caller.

use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde::{Deserialize, de::IgnoredAny};
use zeroize::Zeroizing;

const MAX_BYTES: u64 = 2 * 1024 * 1024;

/// Presence of user settings that can affect tool authorization outside this adapter.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ClaudeSettingsAudit {
    /// The user settings contain at least one configured hook.
    pub hooks: bool,
    /// The user settings contain at least one explicit allow rule.
    pub permissions_allow: bool,
}

impl ClaudeSettingsAudit {
    /// Returns a static diagnostic without copying settings or rule text.
    #[must_use]
    pub const fn warning(self) -> Option<&'static str> {
        match (self.hooks, self.permissions_allow) {
            (true, true) => Some(
                "Claude user settings contain hooks and permission allow rules. This adapter excludes user settings. Organization-managed policies can still apply.",
            ),
            (true, false) => Some(
                "Claude user settings contain hooks. This adapter excludes user settings. Organization-managed policies can still apply.",
            ),
            (false, true) => Some(
                "Claude user settings contain permission allow rules. This adapter excludes user settings. Organization-managed policies can still apply.",
            ),
            (false, false) => None,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Settings {
    hooks: std::collections::BTreeMap<String, Vec<IgnoredAny>>,
    permissions: Permissions,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Permissions {
    allow: Vec<IgnoredAny>,
}

/// Reads at most 2 MiB from a regular user settings file and reports only flags.
///
/// Missing files report empty flags. I/O, size, and parse failures return errors
/// with no copy of the file contents.
pub fn audit_claude_settings(path: &Path) -> io::Result<ClaudeSettingsAudit> {
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
        .open(path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(ClaudeSettingsAudit::default());
        }
        Err(err) => return Err(err),
    };
    let metadata = file.metadata()?;
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid or oversized Claude settings",
        )
    };
    if !metadata.is_file() || metadata.len() > MAX_BYTES {
        return Err(invalid());
    }
    let mut buffer = Zeroizing::new(String::new());
    file.take(MAX_BYTES + 1).read_to_string(&mut buffer)?;
    if buffer.len() as u64 > MAX_BYTES {
        return Err(invalid());
    }
    let settings: Settings = serde_json::from_str(&buffer).map_err(|_| invalid())?;
    Ok(ClaudeSettingsAudit {
        hooks: settings.hooks.values().any(|hooks| !hooks.is_empty()),
        permissions_allow: !settings.permissions.allow.is_empty(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audits_flags_without_disclosing_content_or_blocking_on_fifo()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("settings.json");
        assert_eq!(
            audit_claude_settings(&file)?,
            ClaudeSettingsAudit::default()
        );
        std::fs::write(
            &file,
            r#"{"hooks":{"Stop":[{"hooks":[{"command":"test-canary"}]}]},"permissions":{"allow":["test-canary"]}}"#,
        )?;
        let settings = audit_claude_settings(&file)?;
        assert!(settings.hooks && settings.permissions_allow);
        assert!(
            settings
                .warning()
                .is_some_and(|warning| !warning.contains("test-canary"))
        );
        std::fs::File::create(&file)?.set_len(MAX_BYTES + 1)?;
        assert!(audit_claude_settings(&file).is_err());
        let fifo = dir.path().join("fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()?
                .success()
        );
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || tx.send(audit_claude_settings(&fifo).is_err()));
        assert!(rx.recv_timeout(std::time::Duration::from_secs(2))?);
        Ok(())
    }
}
