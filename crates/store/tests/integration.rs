// SPDX-License-Identifier: AGPL-3.0-only

//! Integration test harness for `kat0-nexus-store`.

mod integration {
    pub(crate) mod admission;
    pub(crate) mod concurrency;
    pub(crate) mod events;
    pub(crate) mod fts5;
    pub(crate) mod grants;
    pub(crate) mod migrations;
    pub(crate) mod plans;
}
