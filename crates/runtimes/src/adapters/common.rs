// SPDX-License-Identifier: AGPL-3.0-only

//! Shared helpers and timeout defaults used by native runtime adapters.

use std::time::Duration;

use kat0_nexus_core::config::AgentConfig;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::runtime::classify_runtime_error;
use kat0_nexus_core::session::RuntimeId;
use serde_json::{Map, Value};

use crate::registry::DiscoveryFailureKind;
use crate::supervisor::DEFAULT_SHUTDOWN_GRACE;
use crate::{PROBE_TIMEOUT, probe_runtime_with_timeout};

pub(crate) const DEFAULT_TURN_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
pub(crate) const DEFAULT_TURN_MAX_TIMEOUT: Duration = Duration::from_secs(1_800);

const CONTEXT_WINDOW_KEYS: &[&str] = &[
    "contextWindow",
    "context_window",
    "maxContextTokens",
    "max_context_tokens",
    "inputTokenLimit",
    "contextLength",
];

/// Probes a runtime binary with `--version` and returns the reported version string.
pub(crate) async fn probe_binary_version(
    runtime_id: &RuntimeId,
    config: &AgentConfig,
    blocked_env_vars: &[String],
) -> Result<String, CoreError> {
    let report = probe_runtime_with_timeout(
        runtime_id.as_str().to_owned(),
        config.clone(),
        blocked_env_vars.to_vec(),
        PROBE_TIMEOUT,
        DEFAULT_SHUTDOWN_GRACE,
    )
    .await;
    if !report.available {
        let detail = format!(
            "runtime '{runtime_id}' unavailable: {}",
            report.detail.as_deref().unwrap_or("unknown error")
        );
        return Err(match report.failure {
            Some(DiscoveryFailureKind::NotInstalled) => CoreError::RuntimeNotInstalled(detail),
            Some(DiscoveryFailureKind::TimedOut) => CoreError::RuntimeTimedOut(detail),
            Some(DiscoveryFailureKind::UnsupportedVersion) => {
                CoreError::RuntimeUnsupportedVersion(detail)
            }
            _ => CoreError::Runtime(detail),
        });
    }
    Ok(report.version.unwrap_or_else(|| "unknown".to_owned()))
}

/// Types a discovery error reported by the runtime as text. Errors that already
/// have a type, such as a timeout, are never reinterpreted.
pub(crate) fn classify_discovery_error(runtime_id: &RuntimeId, err: CoreError) -> CoreError {
    match err {
        CoreError::Runtime(detail) => classify_runtime_error(runtime_id.as_str(), detail),
        typed => typed,
    }
}

/// Classifies a runtime transport error into a typed [`CoreError`], upgrading
/// lost native session patterns into [`CoreError::NativeSessionLost`].
pub(crate) fn classify_session_error(
    runtime_label: &str,
    err: CoreError,
    lost_needles: &[&str],
) -> CoreError {
    if let CoreError::RuntimeExited(msg) = err {
        return match classify_session_error_text(runtime_label, msg, lost_needles) {
            CoreError::Runtime(detail) => CoreError::RuntimeExited(detail),
            typed => typed,
        };
    }
    if let CoreError::Runtime(msg) = err {
        return classify_session_error_text(runtime_label, msg, lost_needles);
    }
    err
}

fn classify_session_error_text(
    runtime_label: &str,
    msg: String,
    lost_needles: &[&str],
) -> CoreError {
    let classified = classify_runtime_error(runtime_label, msg);
    if let CoreError::Runtime(ref raw) = classified {
        let lower = raw.to_ascii_lowercase();
        let matched_needle = lost_needles.iter().any(|needle| lower.contains(needle));
        if matched_needle || (lower.contains("expired") && !lower.contains("token")) {
            return CoreError::NativeSessionLost(raw.clone());
        }
    }
    classified
}

/// Returns whether `err` is a structured JSON-RPC error response to `method`
/// on `channel` (meaning the runtime rejected the request cleanly rather than
/// failing mid-flight after potential side effects).
pub(crate) fn is_clean_rpc_rejection(err: &CoreError, channel: &str, method: &str) -> bool {
    let CoreError::Runtime(message) = err else {
        return false;
    };
    let Some(rest) = message
        .strip_prefix(channel)
        .and_then(|rest| rest.strip_prefix(" RPC error "))
    else {
        return false;
    };
    let suffix = format!(" on '{method}': ");
    rest.split_once(&suffix)
        .is_some_and(|(code, _)| code.parse::<i64>().is_ok())
}

/// Prevents automatic replay when a prompt could have performed external work.
pub(crate) fn restrict_session_retry(error: CoreError, may_retry: bool) -> CoreError {
    match error {
        CoreError::NativeSessionLost(reason) if !may_retry => CoreError::Runtime(reason),
        error => error,
    }
}

/// Extracts the first non-null string field matching any candidate key.
pub(crate) fn extract_string_field(value: &Value, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| value.get(*key).and_then(Value::as_str).map(str::to_owned))
}

/// Extracts a positive context-window token count from a JSON object map.
pub(crate) fn extract_context_window_from_map(meta: &Map<String, Value>) -> Option<u64> {
    CONTEXT_WINDOW_KEYS
        .iter()
        .find_map(|key| meta.get(*key).and_then(Value::as_u64).filter(|&v| v > 0))
}

/// Extracts a positive context-window token count from a model JSON value or its `_meta` object.
pub(crate) fn extract_context_window(item: &Value) -> Option<u64> {
    if let Some(obj) = item.as_object()
        && let Some(val) = extract_context_window_from_map(obj)
    {
        return Some(val);
    }
    item.get("_meta")
        .and_then(Value::as_object)
        .and_then(extract_context_window_from_map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_rpc_rejection_matches_structured_errors_only() {
        let clean_codex = CoreError::Runtime(
            "codex RPC error -32001 on 'turn/start': thread not found".to_owned(),
        );
        assert!(is_clean_rpc_rejection(&clean_codex, "codex", "turn/start"));
        assert!(!is_clean_rpc_rejection(
            &clean_codex,
            "acp-child",
            "turn/start"
        ));
        assert!(!is_clean_rpc_rejection(
            &clean_codex,
            "codex",
            "session/prompt"
        ));

        let clean_acp = CoreError::Runtime(
            "acp-child RPC error -32602 on 'session/prompt': unknown session".to_owned(),
        );
        assert!(is_clean_rpc_rejection(
            &clean_acp,
            "acp-child",
            "session/prompt"
        ));

        let non_numeric_code =
            CoreError::Runtime("codex RPC error abc on 'turn/start': thread not found".to_owned());
        assert!(!is_clean_rpc_rejection(
            &non_numeric_code,
            "codex",
            "turn/start"
        ));

        let crash = CoreError::Runtime(
            "codex runtime closed stdout before responding to 'turn/start'".to_owned(),
        );
        assert!(!is_clean_rpc_rejection(&crash, "codex", "turn/start"));

        let timeout = CoreError::RuntimeTimedOut(
            "acp-child idle timeout after 120000ms without activity waiting for 'session/prompt'"
                .to_owned(),
        );
        assert!(!is_clean_rpc_rejection(
            &timeout,
            "acp-child",
            "session/prompt"
        ));
    }

    #[test]
    fn discovery_errors_are_typed_without_reinterpreting_known_causes() -> Result<(), CoreError> {
        let id = RuntimeId::new("codex")?;
        assert!(matches!(
            classify_discovery_error(
                &id,
                CoreError::Runtime("RPC error -32000: Authentication required".to_owned()),
            ),
            CoreError::RuntimeAuthRequired { ref runtime, .. } if runtime == "codex"
        ));
        assert!(matches!(
            classify_discovery_error(
                &id,
                CoreError::RuntimeTimedOut("timed out: unauthorized".to_owned()),
            ),
            CoreError::RuntimeTimedOut(_)
        ));
        assert!(matches!(
            classify_discovery_error(&id, CoreError::Runtime("author list is empty".to_owned())),
            CoreError::Runtime(_)
        ));
        Ok(())
    }

    #[test]
    fn restrict_session_retry_downgrades_only_native_session_lost() {
        assert!(matches!(
            restrict_session_retry(
                CoreError::NativeSessionLost("thread not found".to_owned()),
                true,
            ),
            CoreError::NativeSessionLost(ref msg) if msg == "thread not found"
        ));
        assert!(matches!(
            restrict_session_retry(
                CoreError::NativeSessionLost("thread not found".to_owned()),
                false,
            ),
            CoreError::Runtime(ref msg) if msg == "thread not found"
        ));

        let auth = CoreError::RuntimeAuthRequired {
            runtime: "codex".to_owned(),
            detail: "login required".to_owned(),
        };
        assert!(matches!(
            restrict_session_retry(auth, false),
            CoreError::RuntimeAuthRequired { .. }
        ));
    }
}
