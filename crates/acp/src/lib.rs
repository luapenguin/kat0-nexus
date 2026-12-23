// SPDX-License-Identifier: AGPL-3.0-only

//! Frontend Agent Client Protocol (ACP) v1 server for Zed and compatible editors
//! (Layer 2).
//!
//! Exposes a single stable ACP endpoint backed by [`kat0_nexus_runtimes::AgentRegistry`]
//! and [`kat0_nexus_store::AsyncSqliteStore`], enforcing bounded JSON-RPC frames,
//! redacted `--trace-wire` diagnostics, unified multi-runtime `configOptions`,
//! and clean child process-group teardown on `EOF`.

#![forbid(unsafe_code)]

mod commands;
mod config_options;
mod debug_log;
mod elicitation;
mod errors;
mod fs_bridge;
mod mcp_bridge;
mod outbound_rpc;
mod payload_spill;
mod permissions;
mod redaction;
mod server;
mod session_lifecycle;
mod subagents;
mod terminal_output;
mod terminal_stream;
#[cfg(feature = "acp-unstable-v2")]
mod unstable_v2;
mod updates;

/// Serializes tests that capture `tracing` output with a scoped subscriber.
///
/// On first use it installs a process-wide TRACE subscriber that writes to
/// [`std::io::sink`] and rebuilds the callsite interest cache. Without a global
/// subscriber, callsites first hit on another test thread can be cached as
/// "never interested" and the scoped capture misses their events. Side effect:
/// every later test in this binary runs with that discard-only global
/// subscriber; it emits nothing and changes no behaviour under test.
#[cfg(test)]
pub(crate) async fn lock_log_capture() -> tokio::sync::MutexGuard<'static, ()> {
    static INIT: std::sync::Once = std::sync::Once::new();
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let guard = LOCK.lock().await;
    INIT.call_once(|| {
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_writer(std::io::sink)
                .finish(),
        );
    });
    tracing::callsite::rebuild_interest_cache();
    guard
}

pub use debug_log::{DebugTraceRecord, TwoHopDebugLog, read_session_trace_records};
pub use server::{AcpServer, ExternalAgentConfigPaths};
