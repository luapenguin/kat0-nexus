// SPDX-License-Identifier: AGPL-3.0-only

//! Interactive session permission modes.

use super::{
    OperationCategory, OperationKind, PermissionDecision, PolicyEvaluation,
    paths::targets_agent_control_files,
};

/// Session-local adjustments to permission decisions.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SessionPermissionMode {
    /// Require approval for writes and non-trivial commands.
    Ask,
    /// Accept regular workspace edits subject to the remaining policy layers.
    AcceptEdits,
    /// Use the configured policy.
    #[default]
    Auto,
    /// Deny operations requiring interactive approval.
    DontAsk,
}

impl SessionPermissionMode {
    /// ACP wire identifier and display label for each supported mode.
    pub const OPTIONS: [(Self, &str, &str); 4] = [
        (Self::Ask, "ask", "Ask"),
        (Self::AcceptEdits, "accept_edits", "Accept edits"),
        (Self::Auto, "auto", "Auto"),
        (Self::DontAsk, "dont_ask", "Don't ask"),
    ];

    /// Adjusts the policy before the parent and Unicode caps are applied.
    ///
    /// The host supplies `regular_profile_edit` only for eligible filesystem
    /// writes with explicit root trust and independent runtime authorization.
    pub fn apply(
        self,
        operation: &OperationKind,
        eval: &mut PolicyEvaluation,
        regular_profile_edit: bool,
    ) {
        let (decision, reason) = match (self, eval.decision) {
            (Self::Ask, PermissionDecision::Allow)
                if matches!(operation, OperationKind::FilesystemWrite { .. })
                    || matches!(operation, OperationKind::TerminalCommand { .. })
                        && eval.category != OperationCategory::GitRead =>
            {
                (PermissionDecision::Ask, "session mode requires approval")
            }
            (Self::AcceptEdits, PermissionDecision::Ask)
                if regular_profile_edit
                    && eval.matched_rule.is_none()
                    && eval.category == OperationCategory::FilesystemWriteInsideWorkspace
                    && matches!(operation, OperationKind::FilesystemWrite { path } if !targets_agent_control_files(path)) =>
            {
                (
                    PermissionDecision::Allow,
                    "session mode accepts regular workspace edits",
                )
            }
            (Self::DontAsk, PermissionDecision::Ask) => (
                PermissionDecision::Deny,
                "session mode disallows interactive approval",
            ),
            _ => return,
        };
        eval.decision = decision;
        eval.reason = reason.to_owned();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_preserve_denials_and_elevate_only_eligible_operations() {
        use OperationCategory::{FilesystemWriteInsideWorkspace, GitMetadataWrite};
        use PermissionDecision::{Allow, Ask, Deny};
        use SessionPermissionMode::{AcceptEdits, Auto, DontAsk};

        for (mode, original, category, path, eligible, expected) in [
            (
                SessionPermissionMode::Ask,
                Allow,
                FilesystemWriteInsideWorkspace,
                "src/lib.rs",
                true,
                Ask,
            ),
            (
                AcceptEdits,
                Ask,
                FilesystemWriteInsideWorkspace,
                "src/lib.rs",
                true,
                Allow,
            ),
            (
                AcceptEdits,
                Ask,
                FilesystemWriteInsideWorkspace,
                "src/lib.rs",
                false,
                Ask,
            ),
            (
                AcceptEdits,
                Ask,
                FilesystemWriteInsideWorkspace,
                ".claude/settings.json",
                true,
                Ask,
            ),
            (
                AcceptEdits,
                Deny,
                GitMetadataWrite,
                ".git/config",
                true,
                Deny,
            ),
            (
                AcceptEdits,
                Deny,
                FilesystemWriteInsideWorkspace,
                "src/lib.rs",
                true,
                Deny,
            ),
            (
                Auto,
                Ask,
                FilesystemWriteInsideWorkspace,
                "src/lib.rs",
                true,
                Ask,
            ),
            (
                DontAsk,
                Ask,
                FilesystemWriteInsideWorkspace,
                "src/lib.rs",
                true,
                Deny,
            ),
            (
                DontAsk,
                Allow,
                FilesystemWriteInsideWorkspace,
                "src/lib.rs",
                true,
                Allow,
            ),
        ] {
            let operation = OperationKind::FilesystemWrite { path: path.into() };
            let mut evaluation = PolicyEvaluation {
                category,
                decision: original,
                reason: String::new(),
                matched_rule: None,
            };
            mode.apply(&operation, &mut evaluation, eligible);
            assert_eq!(evaluation.decision, expected, "{mode:?} {path}");
        }
    }
}
