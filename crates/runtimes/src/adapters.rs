// SPDX-License-Identifier: AGPL-3.0-only

//! Protocol-specific native runtime adapters (`codex app-server` and ACP v1 runtimes
//! such as `agy acp`).

pub(crate) mod antigravity;
pub(crate) mod claude;
pub(crate) mod codex;
pub(crate) mod common;
mod native_approval;
mod sessions;
