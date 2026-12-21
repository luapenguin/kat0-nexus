// SPDX-License-Identifier: AGPL-3.0-only

//! Turn-scoped usage and lifecycle notifications from Codex App Server.

use std::collections::VecDeque;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::redaction::WireTracer;
use kat0_nexus_core::runtime::{TurnOutcome, classify_runtime_error};
use kat0_nexus_core::session::TurnState;
use kat0_nexus_core::text::truncate_utf8;
use serde_json::Value;

// Keep only normalized usage and lifecycle records while turn/start is pending.
const MAX_EARLY_UPDATES: usize = 32;
const MAX_BUFFERED_TURN_ID_BYTES: usize = 256;
const MAX_ERROR_BYTES: usize = 2048;
const MAX_ERROR_CODE_BYTES: usize = 128;

struct TokenCounts {
    input: Option<u64>,
    output: Option<u64>,
}

impl TokenCounts {
    fn parse(value: &Value) -> Self {
        Self {
            input: value
                .get("inputTokens")
                .or_else(|| value.get("input_tokens"))
                .and_then(token_count),
            output: value
                .get("outputTokens")
                .or_else(|| value.get("output_tokens"))
                .and_then(token_count),
        }
    }
}

struct TokenUsage {
    total: TokenCounts,
    context_used: Option<u64>,
    context_window: Option<u64>,
}

impl TokenUsage {
    fn parse(value: &Value) -> Option<Self> {
        let total = TokenCounts::parse(&value["total"]);
        let last = &value["last"];
        let context_used = last
            .get("totalTokens")
            .or_else(|| last.get("total_tokens"))
            .and_then(token_count);
        let context_window = value
            .get("modelContextWindow")
            .or_else(|| value.get("model_context_window"))
            .and_then(token_count)
            .filter(|&size| size > 0);
        (total.input.is_some()
            || total.output.is_some()
            || context_used.is_some()
            || context_window.is_some())
        .then_some(Self {
            total,
            context_used,
            context_window,
        })
    }
}

fn token_count(value: &Value) -> Option<u64> {
    u64::try_from(value.as_i64()?).ok()
}

pub(super) struct TurnCompletion {
    state: TurnState,
    legacy_usage: TokenCounts,
    error: Option<CoreError>,
}

impl TurnCompletion {
    pub(super) fn direct_response(response: &Value) -> Self {
        Self {
            state: TurnState::Completed,
            legacy_usage: TokenCounts::parse(response.get("usage").unwrap_or(response)),
            error: None,
        }
    }
}

enum TurnUpdate {
    Usage(TokenUsage),
    Error(CoreError),
    Completed(TurnCompletion),
}

pub(super) struct TurnNotifications<'a> {
    thread_id: &'a str,
    runtime_id: &'a str,
    tracer: &'a WireTracer,
    turn_id: Option<String>,
    early: VecDeque<(String, TurnUpdate)>,
    usage: Option<TokenUsage>,
    error: Option<CoreError>,
    completion: Option<TurnCompletion>,
}

impl<'a> TurnNotifications<'a> {
    pub(super) fn new(thread_id: &'a str, runtime_id: &'a str, tracer: &'a WireTracer) -> Self {
        Self {
            thread_id,
            runtime_id,
            tracer,
            turn_id: None,
            early: VecDeque::new(),
            usage: None,
            error: None,
            completion: None,
        }
    }

    pub(super) fn confirm_turn(&mut self, turn_id: Option<String>) {
        self.turn_id = turn_id;
        let mut early = std::mem::take(&mut self.early);
        while let Some((id, update)) = early.pop_front() {
            if Some(id.as_str()) == self.turn_id.as_deref() {
                self.apply(update);
            }
        }
    }

    pub(super) fn observe(&mut self, method: &str, params: &Value) -> bool {
        let thread_id = params["threadId"].as_str();
        let turn = params.get("turn").unwrap_or(params);
        let turn_id = params["turnId"]
            .as_str()
            .or_else(|| turn["id"].as_str().filter(|_| params.get("turn").is_some()));
        if thread_id.is_some_and(|id| id != self.thread_id)
            || matches!((self.turn_id.as_deref(), turn_id), (Some(active), Some(id)) if active != id)
        {
            return true;
        }

        let update = match method {
            "thread/tokenUsage/updated" => {
                if thread_id.is_none() || turn_id.is_none() {
                    return true;
                }
                let Some(usage) = TokenUsage::parse(&params["tokenUsage"]) else {
                    return true;
                };
                TurnUpdate::Usage(usage)
            }
            "error" | "turn/completed" | "turn/cancelled" | "turn/failed" => {
                if method == "error" && (thread_id.is_none() || turn_id.is_none()) {
                    return true;
                }
                if params["willRetry"].as_bool() == Some(true)
                    || turn["willRetry"].as_bool() == Some(true)
                {
                    return true;
                }
                let error = turn
                    .get("error")
                    .filter(|error| !error.is_null())
                    .or_else(|| params.get("error").filter(|error| !error.is_null()))
                    .unwrap_or(params);
                let error = parse_error(error, self.runtime_id, self.tracer);
                let state = match method {
                    "error" => {
                        if let Some(error) = error {
                            self.accept(turn_id, TurnUpdate::Error(error));
                        }
                        return true;
                    }
                    "turn/cancelled" => TurnState::Cancelled,
                    "turn/failed" => TurnState::Failed,
                    _ => parse_status(
                        params["status"]
                            .as_str()
                            .or_else(|| turn["status"].as_str()),
                    ),
                };
                let usage = params
                    .get("usage")
                    .or_else(|| turn.get("usage"))
                    .unwrap_or(params);
                TurnUpdate::Completed(TurnCompletion {
                    state,
                    legacy_usage: TokenCounts::parse(usage),
                    error,
                })
            }
            _ => return false,
        };
        self.accept(turn_id, update);
        true
    }

    fn accept(&mut self, turn_id: Option<&str>, update: TurnUpdate) {
        if let (None, Some(id)) = (self.turn_id.as_deref(), turn_id) {
            if id.len() <= MAX_BUFFERED_TURN_ID_BYTES {
                if self.early.len() == MAX_EARLY_UPDATES {
                    self.early.pop_front();
                }
                self.early.push_back((id.to_owned(), update));
            }
        } else {
            self.apply(update);
        }
    }

    fn apply(&mut self, update: TurnUpdate) {
        match update {
            TurnUpdate::Usage(usage) => self.usage = Some(usage),
            TurnUpdate::Error(error) => self.error = Some(error),
            TurnUpdate::Completed(completion) => {
                self.completion.get_or_insert(completion);
            }
        }
    }

    pub(super) fn take_error(&mut self) -> Option<CoreError> {
        self.error.take()
    }

    pub(super) fn take_completion(&mut self) -> Option<TurnCompletion> {
        self.completion.take()
    }

    pub(super) fn finish(
        self,
        completion: TurnCompletion,
        final_text: String,
        confirmed_model_id: Option<String>,
    ) -> TurnOutcome {
        let error = match completion.state {
            TurnState::Failed | TurnState::Cancelled => completion.error.or(self.error),
            _ => None,
        };
        let (counts, context_used_tokens, context_window_tokens) = match self.usage {
            Some(usage) => (usage.total, usage.context_used, usage.context_window),
            None => {
                let used = completion.legacy_usage.input;
                (completion.legacy_usage, used, None)
            }
        };
        TurnOutcome {
            state: completion.state,
            final_text,
            real_input_tokens: counts.input,
            real_output_tokens: counts.output,
            cache_tokens: None,
            context_used_tokens,
            context_window_tokens,
            error,
            confirmed_model_id,
        }
    }
}

fn parse_status(status: Option<&str>) -> TurnState {
    match status.map(str::to_ascii_lowercase).as_deref() {
        None | Some("completed" | "success" | "ok") => TurnState::Completed,
        Some("cancelled" | "canceled" | "interrupted") => TurnState::Cancelled,
        Some("failed" | "error") => TurnState::Failed,
        _ => TurnState::Uncertain,
    }
}

fn parse_error(error: &Value, runtime: &str, tracer: &WireTracer) -> Option<CoreError> {
    let info = &error["codexErrorInfo"];
    let variant = info.as_object().and_then(|object| object.iter().next());
    let code = info
        .as_str()
        .or_else(|| variant.map(|(key, _)| key.as_str()));
    let http_status = variant
        .and_then(|(_, payload)| payload["httpStatusCode"].as_u64())
        .or_else(|| error["httpStatusCode"].as_u64());
    let message = error.as_str().or_else(|| error["message"].as_str());
    let additional = error["additionalDetails"].as_str();
    if code.is_none() && http_status.is_none() && message.is_none() && additional.is_none() {
        return None;
    }

    let mut detail = String::new();
    if let Some(code) = code {
        let safe_code = tracer.redact(code);
        detail.push_str(truncate_utf8(&safe_code, MAX_ERROR_CODE_BYTES));
    }
    if let Some(status) = http_status {
        if !detail.is_empty() {
            detail.push(' ');
        }
        detail.push_str(&format!("(HTTP {status})"));
    }
    for part in [message, additional]
        .into_iter()
        .flatten()
        .filter(|part| !part.trim().is_empty())
    {
        if !detail.is_empty() {
            if detail.len() + 2 >= MAX_ERROR_BYTES {
                break;
            }
            detail.push_str(": ");
        }
        let safe_part = tracer.redact(part);
        detail.push_str(truncate_utf8(
            &safe_part,
            MAX_ERROR_BYTES.saturating_sub(detail.len()),
        ));
    }

    Some(match (code, http_status) {
        (Some("unauthorized"), _) | (_, Some(401)) => CoreError::RuntimeAuthRequired {
            runtime: runtime.to_owned(),
            detail,
        },
        (
            Some(
                "usageLimitExceeded"
                | "rateLimitExceeded"
                | "apiKeySpendLimitExceeded"
                | "projectSpendLimitExceeded"
                | "organizationSpendLimitExceeded"
                | "gatewaySpendLimitExceeded",
            ),
            _,
        )
        | (_, Some(429)) => CoreError::RuntimeQuotaExhausted {
            runtime: runtime.to_owned(),
            detail,
        },
        (
            Some(
                "badRequest"
                | "contextWindowExceeded"
                | "internalServerError"
                | "modelNotFound"
                | "sandboxError"
                | "serverOverloaded",
            ),
            _,
        )
        | (_, Some(_)) => CoreError::Runtime(detail),
        // Unknown variants remain compatible with older/future Codex releases.
        _ => classify_runtime_error(runtime, detail),
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn usage(thread: &str, turn: &str, total: u64, last: u64) -> Value {
        json!({
            "threadId": thread,
            "turnId": turn,
            "tokenUsage": {
                "total": {"inputTokens": total, "outputTokens": 37, "futureField": true},
                "last": {"totalTokens": last},
                "modelContextWindow": 128_000,
            },
        })
    }

    #[test]
    fn usage_is_correlated_before_and_after_turn_start() -> Result<(), Box<dyn std::error::Error>> {
        let tracer = WireTracer::new(
            false,
            MAX_ERROR_BYTES,
            kat0_nexus_core::redaction::SecretRedactor::new(),
        )?;
        let mut notifications = TurnNotifications::new("thread", "codex", &tracer);
        let method = "thread/tokenUsage/updated";
        notifications.observe(method, &usage("thread", "current", 500, 80));
        notifications.observe(method, &usage("thread", "old", 900, 600));
        notifications.observe(method, &usage("other", "current", 999, 999));
        notifications.observe(
            "turn/completed",
            &json!({
                "threadId": "thread", "turn": {"id": "old", "status": "failed"}
            }),
        );
        assert!(notifications.take_completion().is_none());

        notifications.confirm_turn(Some("current".to_owned()));
        assert!(notifications.take_completion().is_none());
        notifications.observe(method, &usage("thread", "current", 540, 90));
        notifications.observe(method, &usage("thread", "old", 999, 999));
        notifications.observe(method, &usage("other", "current", 999, 999));
        notifications.observe(
            "turn/completed",
            &json!({
                "threadId": "thread", "turn": {"id": "current", "status": "completed"}
            }),
        );

        let completion = notifications
            .take_completion()
            .ok_or("missing completion")?;
        let outcome = notifications.finish(completion, String::new(), None);
        assert_eq!(outcome.state, TurnState::Completed);
        assert_eq!(outcome.real_input_tokens, Some(540));
        assert_eq!(outcome.real_output_tokens, Some(37));
        assert_eq!(outcome.context_used_tokens, Some(90));
        assert_eq!(outcome.context_window_tokens, Some(128_000));
        Ok(())
    }

    #[test]
    fn early_updates_are_bounded_and_keep_the_latest_report()
    -> Result<(), Box<dyn std::error::Error>> {
        let tracer = WireTracer::new(
            false,
            MAX_ERROR_BYTES,
            kat0_nexus_core::redaction::SecretRedactor::new(),
        )?;
        let mut notifications = TurnNotifications::new("thread", "codex", &tracer);
        for count in 0..100 {
            notifications.observe(
                "thread/tokenUsage/updated",
                &usage("thread", "turn", count, count),
            );
        }
        assert_eq!(notifications.early.len(), MAX_EARLY_UPDATES);
        notifications.confirm_turn(Some("turn".to_owned()));
        assert_eq!(
            notifications.usage.and_then(|usage| usage.context_used),
            Some(99)
        );
        Ok(())
    }

    #[test]
    fn retryable_errors_leave_turn_open_and_final_error_is_redacted_and_typed()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut redactor = kat0_nexus_core::redaction::SecretRedactor::new();
        redactor.register("mock-ephemeral-token-private".into());
        let tracer = WireTracer::new(false, MAX_ERROR_BYTES, redactor)?;
        let mut notifications = TurnNotifications::new("thread", "codex", &tracer);
        notifications.observe(
            "error",
            &json!({
                "threadId": "thread", "turnId": "turn", "willRetry": true,
                "error": {"message": "first attempt failed", "codexErrorInfo": "unauthorized"}
            }),
        );
        notifications.confirm_turn(Some("turn".to_owned()));
        assert!(notifications.take_completion().is_none());
        assert!(notifications.error.is_none());

        notifications.observe("error", &json!({
            "threadId": "thread", "turnId": "turn", "willRetry": false,
            "error": {
                "message": format!("401 mock-ephemeral-token-private {}", "é".repeat(MAX_ERROR_BYTES)),
                "additionalDetails": "extra",
                "codexErrorInfo": {"responseStreamConnectionFailed": {"httpStatusCode": 429}},
                "futureField": true,
            }
        }));
        assert!(notifications.take_completion().is_none());
        notifications.observe(
            "turn/completed",
            &json!({
                "threadId": "thread", "turn": {"id": "turn", "status": "failed", "error": null}
            }),
        );

        let completion = notifications
            .take_completion()
            .ok_or("missing completion")?;
        let outcome = notifications.finish(completion, String::new(), None);
        assert_eq!(outcome.state, TurnState::Failed);
        let Some(CoreError::RuntimeQuotaExhausted { detail, .. }) = outcome.error else {
            return Err(
                "expected structured quota error even though its message mentions 401".into(),
            );
        };
        assert!(detail.starts_with("responseStreamConnectionFailed (HTTP 429)"));
        assert!(!detail.contains("mock-ephemeral-token-private"));
        assert!(detail.contains("[REDACTED]"));
        assert!(detail.len() <= MAX_ERROR_BYTES);
        Ok(())
    }

    #[test]
    fn legacy_failure_and_cancellation_keep_the_reported_cause()
    -> Result<(), Box<dyn std::error::Error>> {
        let tracer = WireTracer::new(
            false,
            MAX_ERROR_BYTES,
            kat0_nexus_core::redaction::SecretRedactor::new(),
        )?;
        for (method, state) in [
            ("turn/failed", TurnState::Failed),
            ("turn/cancelled", TurnState::Cancelled),
        ] {
            let mut notifications = TurnNotifications::new("thread", "codex", &tracer);
            notifications.observe(
                method,
                &json!({"turn": {"error": {"message": "line 4012"}}}),
            );
            let completion = notifications
                .take_completion()
                .ok_or("missing completion")?;
            let outcome = notifications.finish(completion, String::new(), None);
            assert_eq!(outcome.state, state);
            assert!(matches!(outcome.error, Some(CoreError::Runtime(text)) if text == "line 4012"));
        }
        Ok(())
    }

    #[test]
    fn error_formatting_skips_blank_message_and_usage_accepts_snake_case()
    -> Result<(), Box<dyn std::error::Error>> {
        let tracer = WireTracer::new(
            false,
            MAX_ERROR_BYTES,
            kat0_nexus_core::redaction::SecretRedactor::new(),
        )?;
        let err = parse_error(
            &json!({
                "codexErrorInfo": "contextWindowExceeded",
                "message": "   ",
                "additionalDetails": "context full",
            }),
            "codex",
            &tracer,
        )
        .ok_or("expected parsed error")?;
        assert!(
            matches!(err, CoreError::Runtime(text) if text == "contextWindowExceeded: context full")
        );

        let parsed = TokenUsage::parse(&json!({
            "total": {"input_tokens": 120, "output_tokens": 30},
            "last": {"total_tokens": 64},
            "model_context_window": 32_000,
        }))
        .ok_or("expected snake_case token usage")?;
        assert_eq!(parsed.total.input, Some(120));
        assert_eq!(parsed.total.output, Some(30));
        assert_eq!(parsed.context_used, Some(64));
        assert_eq!(parsed.context_window, Some(32_000));
        Ok(())
    }
}
