// SPDX-License-Identifier: AGPL-3.0-only

//! Domain-organized ACP v1/v2 contract and resilience test suite for `kat0-nexus-acp`.

mod support;

mod contracts {
    pub(crate) mod claude;
    pub(crate) mod handoff;
    pub(crate) mod lifecycle;
    pub(crate) mod model_switch;
    pub(crate) mod permissions;
    pub(crate) mod persistence;
    pub(crate) mod resilience;
    pub(crate) mod response_label;
    pub(crate) mod streaming;
    pub(crate) mod subagents_multiroot;
    pub(crate) mod terminal_elicitation;
}
