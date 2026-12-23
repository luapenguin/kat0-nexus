// SPDX-License-Identifier: AGPL-3.0-only

//! Shared execution budgets for mediated commands, the local MCP broker, and
//! pure interval-union accounting for interactive human approval waits.

use std::time::Duration;

/// Maximum broker call budget, below Codex's 300-second tool timeout.
pub const BROKER_CEILING: Duration = Duration::from_secs(285);
/// Defensive upper bound on cumulative interactive human approval wait time
/// within a single runtime attempt (non-configurable, Rule 5).
pub const MAX_INTERACTIVE_APPROVAL_WAIT: Duration = Duration::from_secs(8 * 60 * 60);

/// Execution budgets derived from the validated orchestrator timeouts.
#[derive(Debug, Clone, Copy)]
pub struct DerivedTimeouts {
    /// Timeout for commands run by the host mediator.
    pub command_timeout: Duration,
    /// Technical broker budget for validation, queueing, and upstream tool execution
    /// (excluding interactive human approval wait time).
    pub broker_budget: Duration,
}

/// Derives execution budgets from the configured idle and total timeouts.
#[must_use]
pub fn derive_timeouts(idle: Duration, max: Duration) -> DerivedTimeouts {
    let margin = (idle / 10).max(Duration::from_secs(10)).min(idle / 2);
    let broker_budget = (idle - margin).min(BROKER_CEILING);
    DerivedTimeouts {
        command_timeout: idle.min(max),
        broker_budget,
    }
}

/// Pure interval-union tracker for overlapping interactive human approval waits
/// within a single runtime attempt.
///
/// Callers supply monotonic elapsed [`Duration`] offsets relative to an attempt
/// origin (for example `tokio::time::Instant`), keeping `core` free of I/O and
/// wall-clock coupling while remaining exact under virtual clocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HumanWaitTracker {
    active_waits: usize,
    active_since: Option<Duration>,
    accumulated: Duration,
    cap: Duration,
}

impl HumanWaitTracker {
    /// Creates a new tracker bounded by `cap` of cumulative human wait time.
    #[must_use]
    pub const fn new(cap: Duration) -> Self {
        Self {
            active_waits: 0,
            active_since: None,
            accumulated: Duration::ZERO,
            cap,
        }
    }

    /// Marks the start of an interactive wait at `now_offset` and returns the
    /// remaining defensive wait budget at that instant.
    pub fn enter(&mut self, now_offset: Duration) -> Duration {
        let remaining = self.remaining_cap(now_offset);
        if self.active_waits == 0 {
            self.active_since = Some(now_offset);
        }
        self.active_waits = self.active_waits.saturating_add(1);
        remaining
    }

    /// Marks the end of an interactive wait at `now_offset`.
    pub fn leave(&mut self, now_offset: Duration) {
        if self.active_waits == 0 {
            return;
        }
        self.active_waits -= 1;
        if self.active_waits == 0
            && let Some(start) = self.active_since.take()
        {
            self.accumulated = self
                .accumulated
                .saturating_add(now_offset.saturating_sub(start));
        }
    }

    /// Returns whether at least one interactive human wait is currently active.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active_waits > 0
    }

    /// Returns the total union duration spent in human waits up to `now_offset`.
    #[must_use]
    pub fn paused_total(&self, now_offset: Duration) -> Duration {
        let current = self
            .active_since
            .map_or(Duration::ZERO, |start| now_offset.saturating_sub(start));
        self.accumulated.saturating_add(current)
    }

    /// Returns the remaining defensive human-wait budget at `now_offset`.
    #[must_use]
    pub fn remaining_cap(&self, now_offset: Duration) -> Duration {
        self.cap.saturating_sub(self.paused_total(now_offset))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budgets_keep_broker_below_idle_and_ceiling() {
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
            assert_eq!(limits.command_timeout, idle.min(Duration::from_secs(300)));
        }
    }

    #[test]
    fn human_wait_tracker_computes_exact_union_of_overlapping_and_sequential_pauses() {
        let mut tracker = HumanWaitTracker::new(Duration::from_secs(1_000));
        assert!(!tracker.is_active());
        assert_eq!(tracker.paused_total(Duration::ZERO), Duration::ZERO);

        // Overlapping intervals [30, 430) and [130, 630) -> union is exactly 600s.
        assert_eq!(
            tracker.enter(Duration::from_secs(30)),
            Duration::from_secs(1_000)
        );
        assert!(tracker.is_active());
        assert_eq!(
            tracker.enter(Duration::from_secs(130)),
            Duration::from_secs(900)
        );
        assert_eq!(
            tracker.paused_total(Duration::from_secs(300)),
            Duration::from_secs(270)
        );
        tracker.leave(Duration::from_secs(430));
        assert!(tracker.is_active());
        tracker.leave(Duration::from_secs(630));
        assert!(!tracker.is_active());
        assert_eq!(
            tracker.paused_total(Duration::from_secs(630)),
            Duration::from_secs(600)
        );
        assert_eq!(
            tracker.remaining_cap(Duration::from_secs(630)),
            Duration::from_secs(400)
        );

        // Sequential pause [700, 1100) hits exact cap at 400s more.
        assert_eq!(
            tracker.enter(Duration::from_secs(700)),
            Duration::from_secs(400)
        );
        assert_eq!(
            tracker.remaining_cap(Duration::from_secs(1_100)),
            Duration::ZERO
        );
        tracker.leave(Duration::from_secs(1_100));
        assert_eq!(
            tracker.paused_total(Duration::from_secs(1_200)),
            Duration::from_secs(1_000)
        );
        assert_eq!(
            tracker.remaining_cap(Duration::from_secs(1_200)),
            Duration::ZERO
        );
    }
}
