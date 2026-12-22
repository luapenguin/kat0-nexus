// SPDX-License-Identifier: AGPL-3.0-only

//! Pure domain model, validated configuration, policies, redaction, and traits
//! for `kat0-nexus`.
//!
//! This crate sits at Layer 0/1: it performs no filesystem, network, or
//! subprocess I/O so all core invariants remain deterministic and fast to test.

#![forbid(unsafe_code)]

pub mod capabilities;
pub mod config;
pub mod elicitation;
pub mod error;
pub mod framing;
pub mod jsonrpc;
pub mod mcp;
pub mod permissions;
pub mod redaction;
pub mod rules;
pub mod runtime;
pub mod session;
pub mod text;
pub mod time;
pub mod timeouts;
pub mod traits;
pub mod unicode;
