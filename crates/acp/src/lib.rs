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

pub use debug_log::{DebugTraceRecord, TwoHopDebugLog, read_session_trace_records};
pub use server::{AcpServer, ExternalAgentConfigPaths};
