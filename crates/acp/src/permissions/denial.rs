// SPDX-License-Identifier: AGPL-3.0-only

//! Denials resolved without a user decision, and the notice that makes them visible.

use std::time::Duration;

use agent_client_protocol::v1::schema::{
    ContentBlock, ContentChunk, SessionId as AcpSessionId, SessionNotification, SessionUpdate,
    TextContent,
};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::PolicyEvaluation;
use kat0_nexus_core::runtime::RuntimePermissionDenial;
use kat0_nexus_core::session::SessionId;
use kat0_nexus_core::text::truncate_utf8;
use kat0_nexus_core::unicode::escape_for_prompt_title;

use super::WorkspacePermissionManager;

/// Maximum bytes of the reason shown in a denial notice.
const MAX_NOTICE_REASON_BYTES: usize = 256;
/// Maximum wait for a slow client before the notice is dropped.
const NOTICE_SEND_TIMEOUT: Duration = Duration::from_secs(5);

/// Operation blocked by `kat0-nexus` without an answer from the user.
#[derive(Debug)]
pub(super) struct PolicyDenial {
    category: &'static str,
    reason: String,
}

impl PolicyDenial {
    pub(super) fn new(category: &'static str, reason: impl Into<String>) -> Self {
        Self {
            category,
            reason: reason.into(),
        }
    }

    /// The mandatory audit record of an otherwise allowed operation was not stored.
    pub(super) fn audit_unavailable() -> Self {
        Self::new(
            "audit_unavailable",
            "the required permission audit record could not be stored",
        )
    }

    /// The client did not return a usable answer to a permission request.
    pub(super) fn approval_unavailable() -> Self {
        Self::new(
            "approval_unavailable",
            "the client did not answer the permission request",
        )
    }
}

impl From<RuntimePermissionDenial> for PolicyDenial {
    fn from(value: RuntimePermissionDenial) -> Self {
        match value {
            RuntimePermissionDenial::CommandSandboxRequired => Self::new(
                "command_sandbox_required",
                "Claude requires an active command sandbox and isolated broker credentials",
            ),
            RuntimePermissionDenial::InvalidWorkspacePath => Self::new(
                "invalid_workspace_path",
                "the native tool path failed workspace containment checks",
            ),
            RuntimePermissionDenial::UnsupportedToolRequest => Self::new(
                "unsupported_tool_request",
                "the native tool request could not be mediated safely",
            ),
        }
    }
}

impl From<&PolicyEvaluation> for PolicyDenial {
    fn from(eval: &PolicyEvaluation) -> Self {
        Self::new(eval.category.as_str(), eval.reason.as_str())
    }
}

/// Why an authorization stopped before reaching a user or policy decision.
#[derive(Debug)]
pub(super) enum AuthorizationHalt {
    /// Policy blocked the operation; the runtime receives a denial.
    Blocked(PolicyDenial),
    /// Authorization itself failed; the runtime receives the error.
    Failed(CoreError),
}

impl From<PolicyDenial> for AuthorizationHalt {
    fn from(denial: PolicyDenial) -> Self {
        Self::Blocked(denial)
    }
}

impl From<CoreError> for AuthorizationHalt {
    fn from(error: CoreError) -> Self {
        Self::Failed(error)
    }
}

impl WorkspacePermissionManager {
    /// Tells the user why an operation was blocked without asking.
    ///
    /// The notice only goes to the client: it is not stored in the session
    /// history or sent to any runtime. Failing to deliver it never changes the
    /// decision.
    pub(super) async fn notify_denial(&self, session_id: &SessionId, denial: &PolicyDenial) {
        let notification = SessionNotification::new(
            AcpSessionId::new(session_id.as_str()),
            SessionUpdate::AgentMessageChunk(ContentChunk::new(ContentBlock::Text(
                TextContent::new(self.render_denial_notice(denial)),
            ))),
        );
        let delivered = match serde_json::to_value(&notification) {
            Ok(params) => {
                self.rpc
                    .send_notification("session/update", params, NOTICE_SEND_TIMEOUT)
                    .await
            }
            Err(_) => false,
        };
        if !delivered {
            tracing::warn!(
                category = denial.category,
                "could not deliver the permission denial notice to the client"
            );
        }
    }

    /// Renders the untrusted reason redacted, bounded, and inside a code span,
    /// so that it cannot break or inject Markdown.
    fn render_denial_notice(&self, denial: &PolicyDenial) -> String {
        // Redact before truncating: a cut secret would no longer match.
        let reason =
            escape_for_prompt_title(&self.redactor.redact(&denial.reason)).replace('`', "'");
        let bounded = truncate_utf8(&reason, MAX_NOTICE_REASON_BYTES);
        let ellipsis = if bounded.len() < reason.len() {
            "…"
        } else {
            ""
        };
        format!(
            "\n\n[kat0-nexus] Operation blocked without asking ({}): `{bounded}{ellipsis}`\n\n",
            denial.category
        )
    }
}
