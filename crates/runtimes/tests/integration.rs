// SPDX-License-Identifier: AGPL-3.0-only

//! Integration test harness for `kat0-nexus-runtimes`.

mod integration {
    pub(crate) mod adapters;
    #[cfg(unix)]
    pub(crate) mod claude;
    pub(crate) mod modes;
    pub(crate) mod sandbox_worktree;
    #[cfg(unix)]
    pub(crate) mod support;
    pub(crate) mod timeouts;
}
