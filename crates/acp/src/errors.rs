// SPDX-License-Identifier: AGPL-3.0-only

//! Centralized typed mapping from Layer-0 [`CoreError`] to redacted ACP
//! JSON-RPC 2.0 [`JsonRpcError`] responses.

use kat0_nexus_core::config::NexusConfig;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::{ERR_INTERNAL, ERR_INVALID_PARAMS, JsonRpcError};
use kat0_nexus_core::redaction::SharedRedactor;

/// Application-defined JSON-RPC error code for policy/permission denials.
pub(crate) const ERR_PERMISSION_DENIED: i64 = -32001;

/// Maps a [`CoreError`] to a redacted [`JsonRpcError`] using variant-appropriate
/// JSON-RPC status codes (`ERR_INVALID_PARAMS`, `ERR_PERMISSION_DENIED`, or
/// `ERR_INTERNAL`).
#[must_use]
pub(crate) fn core_to_rpc(err: &CoreError, redactor: &SharedRedactor) -> JsonRpcError {
    let safe_message = redactor.redact(&err.to_string());
    match err {
        CoreError::InvalidIdentifier { .. }
        | CoreError::InvalidConfig(_)
        | CoreError::InvalidPath(_)
        | CoreError::BudgetExceeded { .. } => JsonRpcError::new(ERR_INVALID_PARAMS, safe_message),
        CoreError::PermissionDenied(_)
        | CoreError::StaleRejected(_)
        | CoreError::CancelledAfterCommit(_)
        | CoreError::RevokedRemote(_)
        | CoreError::AuditUnavailable(_) => JsonRpcError::new(ERR_PERMISSION_DENIED, safe_message),
        CoreError::Storage(_)
        | CoreError::StorageCause { .. }
        | CoreError::Compression(_)
        | CoreError::Credential(_)
        | CoreError::Runtime(_)
        | CoreError::RuntimeNotInstalled(_)
        | CoreError::RuntimeExited(_)
        | CoreError::RuntimeTimedOut(_)
        | CoreError::RuntimeUnsupportedVersion(_)
        | CoreError::RuntimeContextExceeded(_)
        | CoreError::RuntimeAuthRequired { .. }
        | CoreError::RuntimeQuotaExhausted { .. }
        | CoreError::NativeSessionLost(_) => JsonRpcError::new(ERR_INTERNAL, safe_message),
    }
}

/// Maps a [`CoreError`] to a redacted [`JsonRpcError`], enriching runtime
/// authentication and quota errors with actionable remediation instructions.
#[must_use]
pub(crate) fn core_to_rpc_with_config(
    err: &CoreError,
    config: &NexusConfig,
    redactor: &SharedRedactor,
) -> JsonRpcError {
    match err {
        CoreError::RuntimeAuthRequired { runtime, detail } => {
            let safe = redactor.redact(detail);
            let login_cmd = runtime_login_command(config, runtime);
            JsonRpcError::new(
                ERR_INTERNAL,
                format!(
                    "runtime '{runtime}' requires authentication ({safe}). Action: run '{login_cmd}' in your terminal or select another authenticated runtime."
                ),
            )
        }
        CoreError::RuntimeQuotaExhausted { runtime, detail } => {
            let safe = redactor.redact(detail);
            JsonRpcError::new(
                ERR_INTERNAL,
                format!(
                    "runtime '{runtime}' quota or rate limit exceeded ({safe}). Action: switch to another model/runtime in the selector or wait for quota reset."
                ),
            )
        }
        other => core_to_rpc(other, redactor),
    }
}

pub(crate) fn runtime_login_command(config: &NexusConfig, runtime: &str) -> String {
    config
        .agents
        .get(runtime)
        .map(|cfg| cfg.runtime_type.login_command(&cfg.command))
        .unwrap_or_else(|| format!("{runtime} login"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kat0_nexus_core::redaction::SecretRedactor;

    #[test]
    fn core_to_rpc_maps_variants_to_typed_codes_and_redacts_secrets() {
        let mut raw = SecretRedactor::new();
        raw.register("SECRET_TOKEN_987654321".into());
        let redactor = SharedRedactor::new(raw);

        let invalid = core_to_rpc(
            &CoreError::InvalidPath("bad path SECRET_TOKEN_987654321".to_owned()),
            &redactor,
        );
        assert_eq!(invalid.code, ERR_INVALID_PARAMS);
        assert!(!invalid.message.contains("SECRET_TOKEN_987654321"));

        let denied = core_to_rpc(
            &CoreError::PermissionDenied("blocked SECRET_TOKEN_987654321".to_owned()),
            &redactor,
        );
        assert_eq!(denied.code, ERR_PERMISSION_DENIED);
        assert!(!denied.message.contains("SECRET_TOKEN_987654321"));

        for permission_err in [
            CoreError::StaleRejected("stale SECRET_TOKEN_987654321".to_owned()),
            CoreError::CancelledAfterCommit("cancelled SECRET_TOKEN_987654321".to_owned()),
            CoreError::RevokedRemote("remote SECRET_TOKEN_987654321".to_owned()),
            CoreError::AuditUnavailable("audit SECRET_TOKEN_987654321".to_owned()),
        ] {
            let mapped = core_to_rpc(&permission_err, &redactor);
            assert_eq!(mapped.code, ERR_PERMISSION_DENIED);
            assert!(!mapped.message.contains("SECRET_TOKEN_987654321"));
        }

        let storage = core_to_rpc(
            &CoreError::storage(
                "db query failed",
                std::io::Error::other("io SECRET_TOKEN_987654321"),
            ),
            &redactor,
        );
        assert_eq!(storage.code, ERR_INTERNAL);
        assert!(!storage.message.contains("SECRET_TOKEN_987654321"));

        let auth = core_to_rpc_with_config(
            &CoreError::RuntimeAuthRequired {
                runtime: "codex".to_owned(),
                detail: "expired SECRET_TOKEN_987654321".to_owned(),
            },
            &NexusConfig::default(),
            &redactor,
        );
        assert_eq!(auth.code, ERR_INTERNAL);
        assert!(auth.message.contains("codex login"));
        assert!(!auth.message.contains("SECRET_TOKEN_987654321"));
    }
}
