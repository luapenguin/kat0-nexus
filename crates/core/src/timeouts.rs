// SPDX-License-Identifier: AGPL-3.0-only

//! Shared execution budgets for mediated commands and the local MCP broker.

use std::time::Duration;

/// Maximum broker call budget, below Codex's 300-second tool timeout.
pub const BROKER_CEILING: Duration = Duration::from_secs(285);
/// Upper bound for a standalone MCP permission prompt.
const PERMISSION_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// Execution budgets derived from the validated orchestrator timeouts.
#[derive(Debug, Clone, Copy)]
pub struct DerivedTimeouts {
    /// Timeout for commands run by the host mediator.
    pub command_timeout: Duration,
    /// Total broker budget including approval, queueing, and upstream work.
    pub broker_budget: Duration,
    /// Maximum fraction of a call available to its permission prompt.
    pub permission_prompt_cap: Duration,
}

/// Derives execution budgets from the configured idle and total timeouts.
#[must_use]
pub fn derive_timeouts(idle: Duration, max: Duration) -> DerivedTimeouts {
    let margin = (idle / 10).max(Duration::from_secs(10)).min(idle / 2);
    let broker_budget = (idle - margin).min(BROKER_CEILING);
    DerivedTimeouts {
        command_timeout: idle.min(max),
        broker_budget,
        permission_prompt_cap: PERMISSION_REQUEST_TIMEOUT.min(broker_budget),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budgets_keep_broker_below_idle_and_cap_approval() {
        for (idle, broker_ms) in [
            (1, 500),
            (60, 50_000),
            (120, 108_000),
            (300, 270_000),
            (3600, 285_000),
        ] {
            let idle = Duration::from_secs(idle);
            let broker = Duration::from_millis(broker_ms);
            let limits = derive_timeouts(idle, Duration::from_secs(300));
            assert_eq!(limits.broker_budget, broker);
            assert_eq!(
                limits.permission_prompt_cap,
                broker.min(PERMISSION_REQUEST_TIMEOUT)
            );
            assert_eq!(limits.command_timeout, idle.min(Duration::from_secs(300)));
        }
    }
}
