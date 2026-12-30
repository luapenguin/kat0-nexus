// SPDX-License-Identifier: AGPL-3.0-only

//! Local SQLite persistence (`rusqlite` bundled + FTS5) with WAL mode,
//! `busy_timeout`, restrictive Unix permissions, versioned migrations, and a
//! non-blocking [`AsyncSqliteStore`] worker facade.
//!
//! Policy and permission audit tables (`workspace_policies`, `mcp_tool_grants`,
//! `permission_audit`) are stored strictly separately from session event tables
//! delivered to language models.

#![forbid(unsafe_code)]

mod async_store;
mod migrations;
mod sqlite;

pub use async_store::{AsyncSqliteStore, EventPages};
pub use kat0_nexus_core::permissions::{AdmissionRequest, AdmissionResult, AdmissionTarget};
pub use sqlite::RevocationDelta;
pub use sqlite::StoreHealth;

/// Runs a synchronous callback against a fresh in-memory SQLite store
/// (for offline retrieval benchmarks executed inside `spawn_blocking`).
pub fn with_in_memory_store<T>(
    f: impl FnOnce(
        &dyn kat0_nexus_core::traits::SessionStore,
    ) -> Result<T, kat0_nexus_core::error::CoreError>,
) -> Result<T, kat0_nexus_core::error::CoreError> {
    let store = sqlite::SqliteStore::open_in_memory()?;
    f(&store)
}

/// Runs an offline retrieval benchmark against a fresh store ranked by BM25
/// with the production lexical queries and candidate limits, without reranking bonuses.
pub fn with_bm25_benchmark_store<T>(
    f: impl FnOnce(
        &dyn kat0_nexus_core::traits::SessionStore,
    ) -> Result<T, kat0_nexus_core::error::CoreError>,
) -> Result<T, kat0_nexus_core::error::CoreError> {
    let store = sqlite::SqliteStore::open_bm25_benchmark()?;
    f(&store)
}
