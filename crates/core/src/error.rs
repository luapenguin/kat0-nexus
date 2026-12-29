// SPDX-License-Identifier: AGPL-3.0-only

//! Typed domain errors for `kat0-nexus`.

use thiserror::Error;

/// Unified error type for pure domain validation and trait boundaries.
#[derive(Debug, Error)]
pub enum CoreError {
    /// An identifier or value violated structural invariants.
    #[error("invalid identifier for {kind}: {reason}")]
    InvalidIdentifier {
        /// Logical name of the identifier type.
        kind: &'static str,
        /// Explanation of why validation failed.
        reason: &'static str,
    },

    /// Configuration file parsing or validation failed.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// A workspace or filesystem path violated canonical safety rules.
    #[error("invalid path: {0}")]
    InvalidPath(String),

    /// An operation was blocked by effective workspace or MCP policy.
    #[error("permission denied: {0}")]
    PermissionDenied(String),

    /// Conditional admission rejected the operation because a revocation or
    /// `Deny` policy was recorded after the ticket opened.
    #[error("permission rejected as stale: {0}")]
    StaleRejected(String),

    /// Cancellation was observed after the admission transaction committed.
    #[error("permission cancelled after commit: {0}")]
    CancelledAfterCommit(String),

    /// A pending ticket was invalidated by a revocation from another process.
    #[error("permission revoked remotely: {0}")]
    RevokedRemote(String),

    /// Mandatory permission audit persistence failed (fail-closed).
    #[error("permission audit unavailable: {0}")]
    AuditUnavailable(String),

    /// Context or message size exceeded configured limits.
    #[error("budget exceeded: requested {requested} > limit {limit}")]
    BudgetExceeded {
        /// Requested size (tokens or bytes).
        requested: usize,
        /// Configured upper bound.
        limit: usize,
    },

    /// Persistence layer failure without an attached underlying error source.
    #[error("storage error: {0}")]
    Storage(String),

    /// Persistence layer failure preserving the typed underlying error cause.
    #[error("storage error: {context}: {source}")]
    StorageCause {
        /// High-level operation context (never contains secret values).
        context: String,
        /// Underlying persistence or I/O cause.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// Compression backend failure.
    #[error("compression error: {0}")]
    Compression(String),

    /// Credential lookup failure (never contains secret values).
    #[error("credential error: {0}")]
    Credential(String),

    /// External runtime failure.
    #[error("runtime error: {0}")]
    Runtime(String),

    /// The configured runtime executable does not exist on this machine.
    #[error("runtime error: {0}")]
    RuntimeNotInstalled(String),

    /// An external runtime closed its output before completing a request.
    #[error("runtime error: {0}")]
    RuntimeExited(String),

    /// An external runtime did not answer within its time budget.
    #[error("runtime error: {0}")]
    RuntimeTimedOut(String),

    /// The external binary does not meet the supported version contract.
    #[error("unsupported runtime version: {0}")]
    RuntimeUnsupportedVersion(String),

    /// The external runtime exceeded its model context capacity.
    #[error("runtime context exceeded: {0}")]
    RuntimeContextExceeded(String),

    /// External runtime reported missing or expired authentication.
    #[error("runtime '{runtime}' requires authentication: {detail}")]
    RuntimeAuthRequired {
        /// Logical runtime identifier (`codex`, `antigravity`, etc.).
        runtime: String,
        /// Redacted diagnostic detail from the runtime.
        detail: String,
    },

    /// External runtime reported quota exhaustion or rate limiting.
    #[error("runtime '{runtime}' quota or rate limit exceeded: {detail}")]
    RuntimeQuotaExhausted {
        /// Logical runtime identifier (`codex`, `antigravity`, etc.).
        runtime: String,
        /// Redacted diagnostic detail from the runtime.
        detail: String,
    },

    /// Native session/thread expired or was lost by the external runtime prior to execution.
    #[error("native runtime session lost: {0}")]
    NativeSessionLost(String),
}

impl CoreError {
    /// Wraps a storage or persistence failure while preserving its typed underlying
    /// `std::error::Error` source chain.
    #[must_use]
    pub fn storage(
        context: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::StorageCause {
            context: context.into(),
            source: Box::new(source),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use super::*;

    #[test]
    fn storage_cause_preserves_underlying_error_source_chain()
    -> Result<(), Box<dyn std::error::Error>> {
        let io_err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "disk read-only");
        let wrapped = CoreError::storage("failed to open sqlite db", io_err);
        let source = wrapped.source().ok_or("expected preserved error source")?;
        let downcast = source
            .downcast_ref::<std::io::Error>()
            .ok_or("expected std::io::Error source")?;
        assert_eq!(downcast.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(wrapped.to_string().contains("failed to open sqlite db"));
        Ok(())
    }
}
