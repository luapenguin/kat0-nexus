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
use crate::outbound_rpc::OutboundRpcError;

/// Category of a denial caused by a missing mandatory permission audit.
pub(super) const AUDIT_UNAVAILABLE_CATEGORY: &str = "audit_unavailable";
/// Reason of a denial caused by a missing mandatory permission audit.
pub(super) const AUDIT_UNAVAILABLE_REASON: &str =
    "the required permission audit record could not be stored";
/// Category of a denial caused by revocation state that could not be refreshed.
pub(super) const REVOCATION_UNAVAILABLE_CATEGORY: &str = "revocation_state_unavailable";
/// Reason of a denial caused by revocation state that could not be refreshed.
pub(super) const REVOCATION_UNAVAILABLE_REASON: &str =
    "the permission revocation state could not be refreshed";
/// Category of a denial caused by a stale permission ticket.
pub(super) const STALE_TICKET_CATEGORY: &str = "stale_permission_ticket";

/// Maximum bytes of the reason shown in a denial notice.
const MAX_NOTICE_REASON_BYTES: usize = 256;
/// Maximum wait for a slow client before the notice is dropped.
const NOTICE_SEND_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
enum NoticeOrigin {
    BlockedWithoutAsking,
    ApprovalFailed,
    Silent,
}

/// A permission denial and its client-visible origin.
#[derive(Debug)]
pub(crate) struct PolicyDenial {
    category: &'static str,
    reason: String,
    origin: NoticeOrigin,
}

impl PolicyDenial {
    pub(super) fn new(category: &'static str, reason: impl Into<String>) -> Self {
        Self {
            category,
            reason: reason.into(),
            origin: NoticeOrigin::BlockedWithoutAsking,
        }
    }

    pub(super) fn after_dialog(mut self, prompted: bool) -> Self {
        if prompted && matches!(self.origin, NoticeOrigin::BlockedWithoutAsking) {
            self.origin = NoticeOrigin::ApprovalFailed;
        }
        self
    }

    /// The mandatory audit record of an otherwise allowed operation was not stored.
    pub(super) fn audit_unavailable() -> Self {
        Self::new(AUDIT_UNAVAILABLE_CATEGORY, AUDIT_UNAVAILABLE_REASON)
    }

    /// SQLite revocations could not be refreshed within the freshness cap, so
    /// a policy-allowed operation fails closed (ADR-0016).
    pub(super) fn revocation_unavailable() -> Self {
        Self::new(
            REVOCATION_UNAVAILABLE_CATEGORY,
            REVOCATION_UNAVAILABLE_REASON,
        )
    }

    /// The ticket was revoked, cancelled or no longer matches the operation
    /// when revalidated before its effect (`StaleRejected`, ADR-0015).
    pub(super) fn stale_rejected(reason: &'static str) -> Self {
        Self::new(STALE_TICKET_CATEGORY, reason)
    }

    /// A workspace trust decision chosen in a dialog could not be persisted.
    pub(super) fn approval_persistence_failed() -> Self {
        Self {
            origin: NoticeOrigin::ApprovalFailed,
            ..Self::new(
                "approval_persistence_failed",
                "the workspace trust decision could not be stored",
            )
        }
    }

    /// Records an interactive failure without logging untrusted client error text.
    pub(crate) fn approval_failure(phase: &'static str, error: &OutboundRpcError) -> Self {
        let (category, rpc_code) = match error {
            OutboundRpcError::Cancelled => return Self::cancelled(),
            OutboundRpcError::ClientRejected { code } => ("approval_rpc_error", Some(*code)),
            OutboundRpcError::Disconnected => ("approval_disconnected", None),
            OutboundRpcError::ChannelClosed | OutboundRpcError::QueueTimedOut => {
                ("approval_send_failed", None)
            }
            OutboundRpcError::TimedOut => ("approval_timed_out", None),
            OutboundRpcError::ApprovalWaitCapExceeded => ("approval_wait_cap_exceeded", None),
            OutboundRpcError::Serialization | OutboundRpcError::IdRangeExhausted => {
                ("approval_preparation_failed", None)
            }
            OutboundRpcError::PermissionCapacity => ("approval_capacity", None),
            OutboundRpcError::MalformedPermission => ("approval_malformed_response", None),
            OutboundRpcError::UnknownOption => ("approval_unknown_option", None),
        };
        tracing::warn!(category, phase, rpc_code, "ACP permission request failed");
        Self {
            origin: NoticeOrigin::ApprovalFailed,
            ..Self::new(category, error.to_string())
        }
    }

    /// Represents a voluntary or local cancellation that needs no warning.
    pub(super) fn cancelled() -> Self {
        Self {
            origin: NoticeOrigin::Silent,
            ..Self::new("approval_cancelled", "the permission request was cancelled")
        }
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
    /// Authorization itself failed before asking; the runtime receives the error.
    Failed(CoreError),
    /// Persisting an interactive trust decision failed after asking.
    ApprovalPersistenceFailed(CoreError),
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
    /// Tells the user why an operation was blocked or why an interactive approval failed.
    ///
    /// The notice only goes to the client: it is not stored in the session
    /// history or sent to any runtime. Failing to deliver it never changes the
    /// decision.
    pub(crate) async fn notify_denial(&self, session_id: &SessionId, denial: &PolicyDenial) {
        if matches!(denial.origin, NoticeOrigin::Silent) {
            return;
        }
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
        let lead = match denial.origin {
            NoticeOrigin::BlockedWithoutAsking => "Operation blocked without asking",
            NoticeOrigin::ApprovalFailed => "Operation blocked because approval failed",
            NoticeOrigin::Silent => return String::new(),
        };
        format!(
            "\n\n[kat0-nexus] {lead} ({}): `{bounded}{ellipsis}`\n\n",
            denial.category
        )
    }
}
