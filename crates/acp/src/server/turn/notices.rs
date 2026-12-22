// SPDX-License-Identifier: AGPL-3.0-only

//! Ephemeral ACP notices for runtime errors.

use agent_client_protocol::v1::schema::{
    ContentBlock, ContentChunk, SessionId as AcpSessionId, SessionNotification, SessionUpdate,
    TextContent,
};
use kat0_nexus_core::capabilities::NegotiatedClientCapabilities;
use kat0_nexus_core::config::NexusConfig;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::build_notification;
use kat0_nexus_core::redaction::SecretRedactor;
use kat0_nexus_core::session::SessionId;
use serde_json::Value;
use tokio::sync::mpsc;

use crate::errors::runtime_login_command;
use crate::updates::emit_notice_if_supported;

pub(super) async fn emit_runtime_turn_error_notice(
    caps: NegotiatedClientCapabilities,
    out_tx: &mpsc::Sender<Value>,
    session_id: &SessionId,
    config: &NexusConfig,
    err: &CoreError,
    turn_redactor: &SecretRedactor,
) {
    if matches!(
        err,
        CoreError::RuntimeTimedOut(_) | CoreError::RuntimeExited(_)
    ) {
        let title = match err {
            CoreError::RuntimeTimedOut(_) => "Runtime timed out",
            _ => "Runtime disconnected before completing the turn",
        };
        let description = format!(
            "The turn stopped before completion. The configured idle timeout is {} seconds.",
            config.orchestrator.turn_idle_timeout_secs,
        );
        if caps.session_notices {
            emit_notice_if_supported(
                caps,
                out_tx,
                session_id,
                "error",
                title,
                &description,
                turn_redactor,
            )
            .await;
        } else {
            // Only static text and validated numeric configuration enter the banner.
            let text = turn_redactor.redact(&format!("[kat0-nexus] {title}. {description}\n"));
            let notification = SessionNotification::new(
                AcpSessionId::new(session_id.as_str()),
                SessionUpdate::AgentMessageChunk(ContentChunk::new(ContentBlock::Text(
                    TextContent::new(text),
                ))),
            );
            if let Ok(value) = serde_json::to_value(notification) {
                let _ = out_tx
                    .send(build_notification("session/update", value))
                    .await;
            }
        }
    } else if let CoreError::RuntimeAuthRequired { runtime, .. } = err {
        let login_cmd = runtime_login_command(config, runtime);
        emit_notice_if_supported(
            caps,
            out_tx,
            session_id,
            "error",
            &format!("Authentication required for '{runtime}'"),
            &format!(
                "Run '{login_cmd}' in your terminal or click Log in to re-authenticate '{runtime}'."
            ),
            turn_redactor,
        )
        .await;
    } else if let CoreError::RuntimeQuotaExhausted { runtime, .. } = err {
        emit_notice_if_supported(
            caps,
            out_tx,
            session_id,
            "warning",
            &format!("Quota exceeded for '{runtime}'"),
            &format!(
                "Runtime '{runtime}' reported quota exhaustion or rate limiting. Switch model/runtime in the selector to continue seamlessly."
            ),
            turn_redactor,
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn timeout_notice_is_visible_with_both_client_capability_sets() -> Result<(), CoreError> {
        let config = NexusConfig::default();
        let session_id = SessionId::new("runtime-timeout")?;
        let error = CoreError::RuntimeTimedOut("untrusted runtime diagnostics".to_owned());
        let (tx, mut rx) = mpsc::channel(2);

        for session_notices in [false, true] {
            let caps = NegotiatedClientCapabilities {
                session_notices,
                ..NegotiatedClientCapabilities::default()
            };
            emit_runtime_turn_error_notice(
                caps,
                &tx,
                &session_id,
                &config,
                &error,
                &SecretRedactor::new(),
            )
            .await;
            let message = rx
                .try_recv()
                .map_err(|err| CoreError::Runtime(err.to_string()))?;
            let update = &message["params"]["update"];
            let idle = config.orchestrator.turn_idle_timeout_secs;
            let expected = format!("idle timeout is {idle} seconds");
            if session_notices {
                assert_eq!(update["sessionUpdate"], "notice");
                assert_eq!(update["title"], "Runtime timed out");
                assert!(
                    update["description"]
                        .as_str()
                        .is_some_and(|text| text.contains(&expected))
                );
            } else {
                assert_eq!(update["sessionUpdate"], "agent_message_chunk");
                assert!(
                    update["content"]["text"]
                        .as_str()
                        .is_some_and(|text| text.contains(&expected))
                );
            }
            assert!(
                !message
                    .to_string()
                    .contains("untrusted runtime diagnostics")
            );
        }
        Ok(())
    }
}
