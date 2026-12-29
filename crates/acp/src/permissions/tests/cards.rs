// SPDX-License-Identifier: AGPL-3.0-only

//! Decision-relevant warnings never hide behind a reused runtime card.

use super::*;
use kat0_nexus_core::permissions::OperationCategory;
use prompts::{OperationEscalation, card_candidate};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn protected_or_warned_operations_use_a_dedicated_card() -> TestResult {
    let session = SessionId::new("cards")?;
    let root = CanonicalWorkspaceRoot::new("/workspace")?;
    let runtime = RuntimeId::new("antigravity")?;
    let write = |path: &str| OperationKind::FilesystemWrite { path: path.into() };
    let cases = [
        (
            write("src/lib.rs"),
            OperationCategory::FilesystemWriteInsideWorkspace,
            None,
            true,
        ),
        (
            write("src/lib.rs"),
            OperationCategory::FilesystemWriteInsideWorkspace,
            Some("homoglyph"),
            false,
        ),
        (
            write(".mcp.json"),
            OperationCategory::FilesystemWriteInsideWorkspace,
            None,
            false,
        ),
        (
            write("../x"),
            OperationCategory::FilesystemOutsideWorkspace,
            None,
            false,
        ),
        (
            write(".git/config"),
            OperationCategory::GitMetadataWrite,
            None,
            false,
        ),
        (
            write("x"),
            OperationCategory::PersonalCredentialAccess,
            None,
            false,
        ),
        (write("x"), OperationCategory::UnixSocketAccess, None, false),
        (
            write("x"),
            OperationCategory::TerminalDestructive,
            None,
            false,
        ),
        (write("x"), OperationCategory::TerminalSudo, None, false),
        (write("x"), OperationCategory::GitPush, None, false),
        (write("x"), OperationCategory::NetworkAccess, None, false),
    ];
    for (operation, category, unicode_warning, reusable) in cases {
        let req = OperationEscalation {
            ticket_id: "test",
            session_id: &session,
            root: &root,
            runtime_id: &runtime,
            operation: &operation,
            category,
            reason: "test",
            tool_call_id: Some("native"),
            grant_key: None,
            unicode_warning,
        };
        let expected = reusable.then_some("native");
        assert_eq!(card_candidate(&req), expected, "{operation:?} {category:?}");
    }
    Ok(())
}
