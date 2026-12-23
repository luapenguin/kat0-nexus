// SPDX-License-Identifier: AGPL-3.0-only

//! Sequential request correlation, interleaved callbacks and turn deadlines.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::{
    ERR_METHOD_NOT_FOUND, InboundFrame, JsonRpcError, build_request, build_response_err,
    build_response_ok, parse_frame,
};
use kat0_nexus_core::runtime::{BoxFuture, HumanWaitObserver};
use serde_json::{Value, json};
use tokio::time::Instant;

use super::ChildJsonRpcClient;

/// Tracks a work-time budget that discounts intervals during which an
/// interactive human approval dialog is active on the current attempt.
///
/// Uses `tokio::time::Instant` exclusively so tests under `tokio::time::pause`
/// advance deterministically without wall-clock drift.
pub(crate) struct PauseAwareBudget {
    origin: Instant,
    budget: Duration,
    paused_at_origin: Duration,
    observer: Option<Arc<dyn HumanWaitObserver>>,
}

impl PauseAwareBudget {
    /// Starts tracking `budget` of non-paused work time from `Instant::now()`.
    pub(crate) fn new(budget: Duration, observer: Option<Arc<dyn HumanWaitObserver>>) -> Self {
        let origin = Instant::now();
        let paused_at_origin = observer
            .as_ref()
            .map_or(Duration::ZERO, |obs| obs.pause_state().1);
        Self {
            origin,
            budget,
            paused_at_origin,
            observer,
        }
    }

    /// Returns the remaining non-paused work time at `Instant::now()`.
    pub(crate) fn remaining(&self) -> Duration {
        let elapsed = Instant::now().saturating_duration_since(self.origin);
        let paused = self.observer.as_ref().map_or(Duration::ZERO, |obs| {
            obs.pause_state().1.saturating_sub(self.paused_at_origin)
        });
        let work_elapsed = elapsed.saturating_sub(paused);
        self.budget.saturating_sub(work_elapsed)
    }

    /// Returns `true` once the non-paused budget has been exhausted.
    ///
    /// Expiration is irreversible: opening an interactive pause after the
    /// remaining work time reaches zero never revives an expired budget.
    pub(crate) fn is_expired(&self) -> bool {
        self.remaining().is_zero()
    }

    /// Resolves once `self.budget` of non-paused work time has elapsed.
    pub(crate) async fn expired(&self) {
        let Some(observer) = &self.observer else {
            tokio::time::sleep_until(self.origin + self.budget).await;
            return;
        };
        loop {
            let now = Instant::now();
            let (is_paused, paused_now, version) = observer.pause_state();
            let elapsed = now.saturating_duration_since(self.origin);
            let paused = paused_now.saturating_sub(self.paused_at_origin);
            let remaining = self.budget.saturating_sub(elapsed.saturating_sub(paused));
            if remaining.is_zero() {
                return;
            }
            if is_paused {
                observer.wait_for_change(version).await;
                continue;
            }
            tokio::select! {
                biased;
                () = observer.wait_for_change(version) => {}
                () = tokio::time::sleep_until(now + remaining) => {}
            }
        }
    }
}

/// Activity-aware timeout budget for child JSON-RPC turns.
///
/// `idle` resets on every frame received from the child runtime, while
/// `max_total` enforces an absolute upper bound for the entire turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TurnTimeouts {
    /// Maximum silence between consecutive inbound frames or callbacks.
    pub(crate) idle: Duration,
    /// Hard wall-clock ceiling for the entire request/turn.
    pub(crate) max_total: Duration,
}

impl TurnTimeouts {
    /// Creates a fixed timeout where `idle == max_total` (suitable for short RPCs).
    #[must_use]
    pub(crate) const fn fixed(timeout: Duration) -> Self {
        Self {
            idle: timeout,
            max_total: timeout,
        }
    }

    /// Creates an activity-aware budget ensuring `idle <= max_total`.
    #[must_use]
    pub(crate) fn new(idle: Duration, max_total: Duration) -> Self {
        let clamped_max = max_total.max(Duration::from_millis(1));
        let clamped_idle = idle.max(Duration::from_millis(1)).min(clamped_max);
        Self {
            idle: clamped_idle,
            max_total: clamped_max,
        }
    }
}

#[derive(Clone, Copy)]
enum ReceiveMode<'a> {
    Request(&'a str),
    Stream,
}

impl fmt::Display for ReceiveMode<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Request(method) => write!(f, "waiting for '{method}'"),
            Self::Stream => f.write_str("while streaming turn"),
        }
    }
}

impl ChildJsonRpcClient {
    /// Sends a JSON-RPC request and awaits the matching response within `timeout`,
    /// forwarding any interleaved notifications to `on_notification`.
    pub(crate) async fn send_request(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
        on_notification: impl FnMut(&str, &Value),
    ) -> Result<Value, CoreError> {
        self.send_request_with_handler(
            method,
            params,
            TurnTimeouts::fixed(timeout),
            on_notification,
            |req_m, _| {
                let msg = format!("client callback '{req_m}' is not handled in this context");
                Box::pin(async move { Err(JsonRpcError::new(ERR_METHOD_NOT_FOUND, msg)) })
            },
        )
        .await
    }

    /// Sends a JSON-RPC request and awaits the matching response using an
    /// activity-aware [`TurnTimeouts`] budget (`idle` resets on every inbound
    /// frame while `max_total` enforces a hard wall-clock ceiling), forwarding
    /// notifications to `on_notification` and mediating inbound child-initiated
    /// requests (`requestApproval`, `session/request_permission`, `fs/*`,
    /// `terminal/*`) via `on_request`.
    pub(crate) async fn send_request_with_handler<F>(
        &mut self,
        method: &str,
        params: Value,
        timeouts: TurnTimeouts,
        on_notification: impl FnMut(&str, &Value),
        on_request: F,
    ) -> Result<Value, CoreError>
    where
        F: FnMut(String, Value) -> BoxFuture<'static, Result<Value, JsonRpcError>>,
    {
        self.send_request_with_pause_handler(
            method,
            params,
            timeouts,
            None,
            on_notification,
            on_request,
        )
        .await
    }

    /// Sends a JSON-RPC request with an optional [`HumanWaitObserver`] that
    /// discounts interactive approval waits from `timeouts.idle` and `timeouts.max_total`.
    pub(crate) async fn send_request_with_pause_handler<F>(
        &mut self,
        method: &str,
        params: Value,
        timeouts: TurnTimeouts,
        pause_observer: Option<Arc<dyn HumanWaitObserver>>,
        mut on_notification: impl FnMut(&str, &Value),
        on_request: F,
    ) -> Result<Value, CoreError>
    where
        F: FnMut(String, Value) -> BoxFuture<'static, Result<Value, JsonRpcError>>,
    {
        let request_id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let expected_id = json!(request_id);

        let frame = build_request(request_id, method, params);
        self.stdin.write_frame(&frame).await?;

        let channel = self.channel;
        self.receive_until(
            timeouts,
            pause_observer,
            ReceiveMode::Request(method),
            |notif_method, notif_params| {
                on_notification(notif_method, notif_params);
                None
            },
            |id, result, error| {
                (id == expected_id).then(|| match error {
                    Some(err) => Err(CoreError::Runtime(format!(
                        "{channel} RPC error {} on '{method}': {}",
                        err.code, err.message
                    ))),
                    None => Ok(result.unwrap_or(Value::Null)),
                })
            },
            on_request,
        )
        .await
    }

    /// Reads notifications until `on_notification` returns `Some(T)` using an
    /// activity-aware [`TurnTimeouts`] budget and optional [`HumanWaitObserver`],
    /// mediating any interleaved child-initiated requests via `on_request`.
    pub(crate) async fn read_notifications_until_with_pause_handler<T, F>(
        &mut self,
        timeouts: TurnTimeouts,
        pause_observer: Option<Arc<dyn HumanWaitObserver>>,
        on_notification: impl FnMut(&str, &Value) -> Option<T>,
        on_request: F,
    ) -> Result<T, CoreError>
    where
        F: FnMut(String, Value) -> BoxFuture<'static, Result<Value, JsonRpcError>>,
    {
        self.receive_until(
            timeouts,
            pause_observer,
            ReceiveMode::Stream,
            on_notification,
            |_, _, _| None,
            on_request,
        )
        .await
    }

    async fn receive_until<T>(
        &mut self,
        timeouts: TurnTimeouts,
        pause_observer: Option<Arc<dyn HumanWaitObserver>>,
        mode: ReceiveMode<'_>,
        mut on_notification: impl FnMut(&str, &Value) -> Option<T>,
        mut on_response: impl FnMut(
            Value,
            Option<Value>,
            Option<JsonRpcError>,
        ) -> Option<Result<T, CoreError>>,
        mut on_request: impl FnMut(String, Value) -> BoxFuture<'static, Result<Value, JsonRpcError>>,
    ) -> Result<T, CoreError> {
        let max_budget = PauseAwareBudget::new(timeouts.max_total, pause_observer.clone());
        let channel = self.channel;
        let max_total_ms = timeouts.max_total.as_millis();
        let max_timeout = || {
            CoreError::RuntimeTimedOut(format!(
                "{channel} exceeded max turn timeout ({max_total_ms}ms) {mode}"
            ))
        };

        loop {
            if max_budget.is_expired() {
                return Err(max_timeout());
            }
            let idle_budget = PauseAwareBudget::new(timeouts.idle, pause_observer.clone());
            let maybe_line = tokio::select! {
                biased;
                result = self.reader.read_line() => result?,
                () = max_budget.expired() => return Err(max_timeout()),
                () = idle_budget.expired() => {
                    return Err(CoreError::RuntimeTimedOut(format!(
                        "{channel} idle timeout after {}ms without activity {mode}",
                        timeouts.idle.as_millis()
                    )));
                }
            };

            let Some(line) = maybe_line else {
                let mut message = match mode {
                    ReceiveMode::Request(method) => {
                        format!("{channel} runtime closed stdout before responding to '{method}'")
                    }
                    ReceiveMode::Stream => format!("{channel} runtime exited while streaming turn"),
                };
                if let Some(detail) = self.reader.redacted_stderr_summary().await {
                    message.push_str(": ");
                    message.push_str(&detail);
                }
                return Err(CoreError::RuntimeExited(message));
            };
            if line.trim().is_empty() {
                continue;
            }
            self.reader.trace_frame(channel, &line);
            let parsed = match parse_frame(&line) {
                Ok(frame) => frame,
                Err(err) => {
                    if let ReceiveMode::Request(_) = mode {
                        tracing::warn!(
                            channel,
                            code = err.code,
                            "ignoring non-JSON-RPC line from runtime"
                        );
                    }
                    continue;
                }
            };
            match parsed {
                InboundFrame::Notification { method, params } => {
                    if let Some(done) = on_notification(&method, &params) {
                        return Ok(done);
                    }
                }
                InboundFrame::Request { id, method, params } => {
                    if max_budget.is_expired() {
                        return Err(CoreError::RuntimeTimedOut(format!(
                            "{channel} exceeded max turn timeout ({max_total_ms}ms) while handling '{method}'"
                        )));
                    }
                    let response = tokio::select! {
                        biased;
                        _ = self.process.wait_for_exit() => {
                            return Err(CoreError::RuntimeExited(format!(
                                "{channel} runtime exited during a host callback"
                            )));
                        }
                        result = on_request(method, params) => match result {
                            Ok(value) => build_response_ok(id, value),
                            Err(err) => build_response_err(id, &err),
                        },
                        () = max_budget.expired() => {
                            return Err(CoreError::RuntimeTimedOut(format!(
                                "{channel} exceeded max turn timeout ({max_total_ms}ms) waiting on host callback"
                            )));
                        }
                    };
                    self.stdin.write_frame(&response).await?;
                }
                InboundFrame::Response { id, result, error } => {
                    if let Some(done) = on_response(id, result, error) {
                        return done;
                    }
                }
            }
        }
    }
}
