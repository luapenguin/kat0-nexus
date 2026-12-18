// SPDX-License-Identifier: AGPL-3.0-only

//! Shared helpers and timeout defaults used by native runtime adapters.

use std::time::Duration;

use kat0_nexus_core::config::AgentConfig;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::runtime::classify_runtime_error;
use kat0_nexus_core::session::RuntimeId;
use serde_json::{Map, Value};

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
        return Err(CoreError::Runtime(format!(
            "runtime '{}' unavailable: {}",
            runtime_id,
            report.detail.unwrap_or_else(|| "unknown error".to_owned())
        )));
    }
    Ok(report.version.unwrap_or_else(|| "unknown".to_owned()))
}

/// Classifies a runtime transport error into a typed [`CoreError`], upgrading
/// lost native session patterns into [`CoreError::NativeSessionLost`].
pub(crate) fn classify_session_error(
    runtime_label: &str,
    err: CoreError,
    lost_needles: &[&str],
) -> CoreError {
    if let CoreError::Runtime(msg) = err {
        let classified = classify_runtime_error(runtime_label, msg);
        if !matches!(classified, CoreError::Runtime(_)) {
            return classified;
        }
        if let CoreError::Runtime(ref raw) = classified {
            let lower = raw.to_ascii_lowercase();
            let matched_needle = lost_needles.iter().any(|needle| lower.contains(needle));
            if matched_needle || (lower.contains("expired") && !lower.contains("token")) {
                return CoreError::NativeSessionLost(raw.clone());
            }
        }
        return classified;
    }
    err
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
