// SPDX-License-Identifier: AGPL-3.0-only

//! Characterization tests for the shared runtime transport over real child pipes.

use std::path::Path;
use std::time::{Duration, Instant};

use kat0_nexus_core::config::PayloadLimits;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
use secrecy::SecretString;
use serde_json::{Value, json};

use super::{ChildJsonRpcClient, ChildJsonRpcSpawn, TurnTimeouts};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const TIMEOUT: Duration = Duration::from_secs(5);
const GRACE: Duration = Duration::from_millis(100);
const SECRET: &str = "private-fixture-value";

async fn fixture(script: &str, input: Option<&Path>) -> TestResult<ChildJsonRpcClient> {
    let mut args = vec!["-c".to_owned(), script.to_owned(), "fixture".to_owned()];
    if let Some(path) = input {
        args.push(path.to_str().ok_or("non-UTF-8 temporary path")?.to_owned());
    }
    let limits = PayloadLimits {
        max_message_bytes: 512,
        ..PayloadLimits::default()
    };
    let mut redactor = SecretRedactor::new();
    redactor.register(SecretString::from(SECRET.to_owned()));
    Ok(ChildJsonRpcClient::spawn_with_env(ChildJsonRpcSpawn {
        channel: "fixture",
        program: "/bin/sh",
        args: &args,
        extra_env: &[("NEXUS_RPC_FIXTURE".to_owned(), "present".to_owned())],
        blocked_env_vars: &["HOME".to_owned()],
        limits,
        tracer: WireTracer::new(false, limits.max_trace_line_bytes, redactor)?,
    })
    .await?)
}

#[tokio::test]
async fn correlates_only_the_current_response_and_ignores_malformed_frames() -> TestResult {
    let mut client = fixture(
        r#"IFS= read -r line || exit 1
        printf '%s\n' \
          'not JSON' '' \
          '{"jsonrpc":"2.0","id":2,"result":"too early"}' \
          '{"jsonrpc":"2.0","id":99,"error":{"code":-32603,"message":"unknown"}}' \
          '{"jsonrpc":"2.0","method":"progress","params":{"step":1}}' \
          '{"jsonrpc":"2.0","id":1,"result":"first"}'
        IFS= read -r line || exit 1
        printf '%s\n' \
          '{"jsonrpc":"2.0","id":1,"result":"duplicate"}' \
          '{"jsonrpc":"2.0","id":2,"result":"second"}'"#,
        None,
    )
    .await?;
    let mut notifications = Vec::new();
    let result = client
        .send_request("first", json!({}), TIMEOUT, |method, params| {
            notifications.push((method.to_owned(), params.clone()));
        })
        .await?;
    assert_eq!(result, "first");
    assert_eq!(notifications, [("progress".to_owned(), json!({"step": 1}))]);
    assert_eq!(
        client
            .send_request("second", json!({}), TIMEOUT, |_, _| {})
            .await?,
        "second"
    );
    client.shutdown(GRACE).await;
    Ok(())
}

#[tokio::test]
async fn oversized_input_fails_the_request_and_drains_the_frame() -> TestResult {
    let mut client = fixture(
        r#"IFS= read -r line || exit 1
        printf '%0513d\n' 0
        printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":"expired"}'
        IFS= read -r line || exit 1
        printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":"synchronized"}'"#,
        None,
    )
    .await?;
    let result = client
        .send_request("large", Value::Null, TIMEOUT, |_, _| {})
        .await;
    assert!(matches!(
        result,
        Err(CoreError::BudgetExceeded {
            requested: 513,
            limit: 512
        })
    ));
    assert_eq!(
        client
            .send_request("next", Value::Null, TIMEOUT, |_, _| {})
            .await?,
        "synchronized"
    );
    client.shutdown(GRACE).await;
    Ok(())
}

#[tokio::test]
async fn closing_stdout_without_exiting_fails_the_pending_request() -> TestResult {
    let mut client = fixture(
        "IFS= read -r line || exit 1; exec 1>&-; IFS= read -r line",
        None,
    )
    .await?;
    let result = client
        .send_request("pending", Value::Null, TIMEOUT, |_, _| {})
        .await;
    assert!(matches!(result, Err(CoreError::RuntimeExited(message))
        if message.contains("runtime closed stdout before responding to 'pending'")));
    client.shutdown(GRACE).await;
    Ok(())
}

#[tokio::test]
async fn process_exit_fails_the_pending_request_with_redacted_stderr() -> TestResult {
    let mut client = fixture(
        r#"IFS= read -r line || exit 1
        test -z "${HOME+x}" && test "$NEXUS_RPC_FIXTURE" = present || exit 2
        printf '%s\n' 'crash private-fixture-value' >&2
        exit 23"#,
        None,
    )
    .await?;
    let result = client
        .send_request("pending", Value::Null, TIMEOUT, |_, _| {})
        .await;
    assert!(matches!(result, Err(CoreError::RuntimeExited(message))
        if message.contains("crash") && !message.contains(SECRET)));
    client.shutdown(GRACE).await;
    Ok(())
}

#[tokio::test]
async fn stderr_tail_redacts_before_discarding_old_bytes() -> TestResult {
    let script = format!(
        "IFS= read -r line || exit 1\nprintf '%s' '{SECRET}{}diagnostic' >&2\nexit 23",
        "x".repeat(2030)
    );
    let mut client = fixture(&script, None).await?;
    let result = client
        .send_request("pending", Value::Null, TIMEOUT, |_, _| {})
        .await;
    assert!(matches!(result, Err(CoreError::RuntimeExited(message))
        if message.contains("diagnostic") && !message.contains("re-value")));
    client.shutdown(GRACE).await;
    Ok(())
}

#[tokio::test]
async fn cancelling_a_pending_request_allows_shutdown_and_closes_the_writer() -> TestResult {
    let mut client = fixture(
        r#"IFS= read -r line || exit 1
        printf '%s\n' '{"jsonrpc":"2.0","method":"received"}'
        IFS= read -r line"#,
        None,
    )
    .await?;
    let stdin = client.stdin_handle();
    {
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let mut seen_tx = Some(seen_tx);
        let pending = client.send_request("pending", Value::Null, TIMEOUT, |method, _| {
            if method == "received"
                && let Some(tx) = seen_tx.take()
            {
                let _ = tx.send(());
            }
        });
        tokio::pin!(pending);
        tokio::select! {
            result = &mut pending => return Err(format!("pending request finished early: {result:?}").into()),
            seen = seen_rx => seen?,
        }
    }
    tokio::time::timeout(TIMEOUT, client.shutdown(GRACE)).await?;
    assert!(matches!(
        stdin.send_notification("afterClose", Value::Null).await,
        Err(CoreError::Runtime(_))
    ));
    Ok(())
}

#[tokio::test]
async fn runtime_exit_interrupts_a_pending_host_callback() -> TestResult {
    let mut client = fixture(
        r#"printf '%s\n' '{"jsonrpc":"2.0","id":"peer","method":"callback"}'
        IFS= read -r line"#,
        None,
    )
    .await?;
    let stdin = client.stdin_handle();
    let outcome = tokio::time::timeout(
        Duration::from_secs(2),
        client.read_notifications_until_with_pause_handler::<(), _>(
            TurnTimeouts::fixed(Duration::from_secs(10)),
            None,
            |_, _| None,
            |_, _| {
                let stdin = stdin.clone();
                Box::pin(async move {
                    stdin
                        .send_notification("fixture/exit", Value::Null)
                        .await
                        .map_err(|err| {
                            kat0_nexus_core::jsonrpc::JsonRpcError::new(-32603, err.to_string())
                        })?;
                    std::future::pending().await
                })
            },
        ),
    )
    .await?;
    assert!(matches!(
        outcome,
        Err(CoreError::RuntimeExited(message)) if message.contains("during a host callback")
    ));
    client.shutdown(GRACE).await;
    Ok(())
}

#[tokio::test]
async fn streaming_routes_callbacks_and_notifications_and_ignores_responses() -> TestResult {
    let mut client = fixture(
        r#"printf '%s\n' \
          'invalid' \
          '{"jsonrpc":"2.0","id":91,"result":null}' \
          '{"jsonrpc":"2.0","id":"peer","method":"callback","params":{"x":1}}'
        IFS= read -r line || exit 1
        case "$line" in
            *'"id":"peer"'*'"result":37'*) ;;
            *) exit 3;;
        esac
        printf '%s\n' '{"jsonrpc":"2.0","method":"finished","params":{"value":37}}'"#,
        None,
    )
    .await?;
    let result = client
        .read_notifications_until_with_pause_handler(
            TurnTimeouts::fixed(TIMEOUT),
            None,
            |method, params| (method == "finished").then(|| params["value"].clone()),
            |method, params| {
                assert_eq!(method, "callback");
                assert_eq!(params, json!({"x":1}));
                Box::pin(async { Ok(json!(37)) })
            },
        )
        .await?;
    assert_eq!(result, 37);
    let eof = client
        .read_notifications_until_with_pause_handler::<(), _>(
            TurnTimeouts::fixed(TIMEOUT),
            None,
            |_, _| None,
            |_, _| Box::pin(async { Ok(Value::Null) }),
        )
        .await;
    assert!(
        matches!(eof, Err(CoreError::RuntimeExited(message)) if message.contains("exited while streaming turn"))
    );
    client.shutdown(GRACE).await;
    Ok(())
}

#[tokio::test]
#[ignore = "local throughput benchmark, run explicitly in release mode"]
async fn throughput_10_000_messages() -> TestResult {
    const MESSAGES: usize = 10_000;
    let file = tempfile::NamedTempFile::new()?;
    let mut payload = "{\"jsonrpc\":\"2.0\",\"method\":\"progress\",\"params\":{\"value\":42}}\n"
        .repeat(MESSAGES - 1);
    payload.push_str("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":42}\n");
    std::fs::write(file.path(), payload)?;
    let mut samples = Vec::new();
    for _ in 0..16 {
        let mut client = fixture("IFS= read -r line && /bin/cat \"$1\"", Some(file.path())).await?;
        let mut seen = 0;
        let start = Instant::now();
        let result = client
            .send_request("benchmark", Value::Null, TIMEOUT, |_, _| seen += 1)
            .await?;
        samples.push(start.elapsed());
        assert_eq!(result, 42);
        assert_eq!(seen, MESSAGES - 1);
        client.shutdown(GRACE).await;
    }
    let (warmup, measured) = samples.split_at_mut(1);
    measured.sort_unstable();
    eprintln!(
        "{MESSAGES} messages, median {:?} ({} samples, warmup {:?})",
        measured[measured.len() / 2],
        measured.len(),
        warmup[0],
    );
    Ok(())
}

struct TestPauseObserver {
    origin: tokio::time::Instant,
    tracker: std::sync::Mutex<kat0_nexus_core::timeouts::HumanWaitTracker>,
    version: tokio::sync::watch::Sender<u64>,
}

impl TestPauseObserver {
    fn new() -> std::sync::Arc<Self> {
        let (version, _) = tokio::sync::watch::channel(0_u64);
        std::sync::Arc::new(Self {
            origin: tokio::time::Instant::now(),
            tracker: std::sync::Mutex::new(kat0_nexus_core::timeouts::HumanWaitTracker::new(
                kat0_nexus_core::timeouts::MAX_INTERACTIVE_APPROVAL_WAIT,
            )),
            version,
        })
    }

    fn enter(&self) {
        let now = self.origin.elapsed();
        let mut tracker = self
            .tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tracker.enter(now);
        self.version.send_modify(|v| *v = v.saturating_add(1));
    }

    fn leave(&self) {
        let now = self.origin.elapsed();
        let mut tracker = self
            .tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tracker.leave(now);
        self.version.send_modify(|v| *v = v.saturating_add(1));
    }
}

impl kat0_nexus_core::runtime::HumanWaitObserver for TestPauseObserver {
    fn pause_state(&self) -> (bool, Duration, u64) {
        let now = self.origin.elapsed();
        let tracker = self
            .tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let version = *self.version.borrow();
        (tracker.is_active(), tracker.paused_total(now), version)
    }

    fn wait_for_change(&self, since_version: u64) -> kat0_nexus_core::runtime::BoxFuture<'_, ()> {
        let mut rx = self.version.subscribe();
        Box::pin(async move {
            let _ = rx.wait_for(|v| *v != since_version).await;
        })
    }
}

#[tokio::test]
async fn pause_aware_budget_discounts_exact_union_of_overlapping_and_sequential_pauses()
-> TestResult {
    tokio::time::pause();

    let observer = TestPauseObserver::new();
    let idle = super::PauseAwareBudget::new(Duration::from_secs(120), Some(observer.clone()));
    let max_total = super::PauseAwareBudget::new(Duration::from_secs(180), Some(observer.clone()));
    let other_session_idle = super::PauseAwareBudget::new(Duration::from_secs(120), None);
    let other_session_total = super::PauseAwareBudget::new(Duration::from_secs(180), None);

    // t = 30s: 30s active elapsed -> 90s idle, 150s max_total remaining.
    tokio::time::advance(Duration::from_secs(30)).await;
    assert_eq!(idle.remaining(), Duration::from_secs(90));
    assert_eq!(max_total.remaining(), Duration::from_secs(150));

    // Overlapping approvals: [30, 430) and [130, 630) -> exact union = 600s.
    observer.enter();
    tokio::time::advance(Duration::from_secs(100)).await; // t = 130s
    // Unpaused session expired its 120s idle clock at t = 120s.
    assert!(other_session_idle.is_expired());
    assert!(!other_session_total.is_expired());

    observer.enter();
    tokio::time::advance(Duration::from_secs(60)).await; // t = 190s
    // Unpaused session expired its 180s max_total clock at t = 180s.
    assert!(other_session_total.is_expired());
    // Paused session still has full 90s idle and 150s max_total.
    assert_eq!(idle.remaining(), Duration::from_secs(90));
    assert_eq!(max_total.remaining(), Duration::from_secs(150));

    tokio::time::advance(Duration::from_secs(240)).await; // t = 430s
    observer.leave(); // first approval closes; second still open
    tokio::time::advance(Duration::from_secs(200)).await; // t = 630s
    observer.leave(); // second approval closes

    // At t = 630s, exact union discounted is 600s -> 90s idle and 150s max_total left.
    assert_eq!(idle.remaining(), Duration::from_secs(90));
    assert_eq!(max_total.remaining(), Duration::from_secs(150));

    // Sequential pause: 20s active [630, 650), then 100s pause [650, 750).
    tokio::time::advance(Duration::from_secs(20)).await; // t = 650s
    observer.enter();
    tokio::time::advance(Duration::from_secs(100)).await; // t = 750s
    observer.leave();
    assert_eq!(idle.remaining(), Duration::from_secs(70));
    assert_eq!(max_total.remaining(), Duration::from_secs(130));

    // Exact boundary: 70s later idle expires, max_total still has 60s.
    tokio::time::advance(Duration::from_secs(70)).await;
    assert!(idle.is_expired());
    assert_eq!(max_total.remaining(), Duration::from_secs(60));
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(max_total.is_expired());
    Ok(())
}

#[tokio::test]
async fn pause_aware_budget_defers_expired_future_across_pause_transition() -> TestResult {
    tokio::time::pause();

    let observer = TestPauseObserver::new();
    let budget = super::PauseAwareBudget::new(Duration::from_secs(60), Some(observer.clone()));
    let expired = budget.expired();
    tokio::pin!(expired);

    // Start polling expired() before pause so it registers its initial timer.
    let mut fired = false;
    tokio::select! {
        biased;
        () = &mut expired => fired = true,
        () = tokio::task::yield_now() => {}
    }
    assert!(!fired);

    // Advance 20s active, then enter a 600s pause.
    tokio::time::advance(Duration::from_secs(20)).await;
    observer.enter();
    tokio::time::advance(Duration::from_secs(600)).await;

    // Poll expired future: must still be pending because the clock was paused.
    tokio::select! {
        biased;
        () = &mut expired => fired = true,
        () = tokio::task::yield_now() => {}
    }
    assert!(
        !fired,
        "pause-aware budget must not expire while human approval is open"
    );

    // Leave pause: 40s active remain.
    observer.leave();
    tokio::time::advance(Duration::from_secs(39)).await;
    tokio::select! {
        biased;
        () = &mut expired => fired = true,
        () = tokio::task::yield_now() => {}
    }
    assert!(
        !fired,
        "budget must not expire 1s before remaining duration"
    );

    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::time::timeout(Duration::from_millis(10), &mut expired).await?;
    Ok(())
}

#[tokio::test]
async fn send_request_with_pause_handler_survives_paused_callback_beyond_rpc_timeout() -> TestResult
{
    let mut client = fixture(
        r#"IFS= read -r line || exit 1
        printf '%s\n' '{"jsonrpc":"2.0","id":"cb-1","method":"approval/ask","params":{}}'
        IFS= read -r reply || exit 1
        case "$reply" in
            *'"id":"cb-1"'*'"result":"allow"'*)
                printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"turn":{"id":"t-1"}}}'
                ;;
            *) exit 4 ;;
        esac"#,
        None,
    )
    .await?;

    let observer = TestPauseObserver::new();
    let obs_cb = observer.clone();
    // RPC timeout is 200ms, but callback pauses the clock for 450ms -> must succeed.
    let result = client
        .send_request_with_pause_handler(
            "turn/start",
            json!({}),
            TurnTimeouts::fixed(Duration::from_millis(200)),
            Some(observer),
            |_, _| {},
            move |method, _| {
                assert_eq!(method, "approval/ask");
                let obs = obs_cb.clone();
                Box::pin(async move {
                    obs.enter();
                    tokio::time::sleep(Duration::from_millis(450)).await;
                    obs.leave();
                    Ok(json!("allow"))
                })
            },
        )
        .await?;
    assert_eq!(result["turn"]["id"], "t-1");
    client.shutdown(GRACE).await;
    Ok(())
}

#[tokio::test]
async fn pause_aware_budget_expiration_is_irreversible_when_pause_opens_at_boundary() -> TestResult
{
    tokio::time::pause();

    let observer = TestPauseObserver::new();
    let budget = super::PauseAwareBudget::new(Duration::from_secs(5), Some(observer.clone()));

    tokio::time::advance(Duration::from_secs(5)).await;
    assert!(budget.is_expired());

    // Opening a pause after expiration must never revive the budget.
    observer.enter();
    assert_eq!(budget.remaining(), Duration::ZERO);
    assert!(budget.is_expired());
    tokio::time::timeout(Duration::from_millis(10), budget.expired()).await?;
    observer.leave();
    Ok(())
}

#[tokio::test]
async fn continuous_activity_expires_at_max_total_and_silent_rpc_expires_at_fixed_timeout()
-> TestResult {
    // 1. Continuous activity resets idle (150ms) but expires at max_total (350ms).
    let mut chatty = fixture(
        r#"i=0
        while [ "$i" -lt 20 ]; do
          printf '{"jsonrpc":"2.0","method":"progress","params":{"step":%d}}\n' "$i"
          sleep 0.05
          i=$((i + 1))
        done"#,
        None,
    )
    .await?;
    let err = chatty
        .read_notifications_until_with_pause_handler::<(), _>(
            TurnTimeouts {
                idle: Duration::from_millis(150),
                max_total: Duration::from_millis(350),
            },
            None,
            |_, _| None,
            |_, _| Box::pin(async { Ok(Value::Null) }),
        )
        .await;
    assert!(
        matches!(err, Err(CoreError::RuntimeTimedOut(ref msg)) if msg.contains("max turn timeout")),
        "expected max_total timeout on chatty child, got {err:?}"
    );
    chatty.shutdown(GRACE).await;

    // 2. Silent send_request_with_pause_handler (like turn/start without pause) times out at fixed timeout.
    let mut silent = fixture("IFS= read -r line; sleep 5", None).await?;
    let err = silent
        .send_request_with_pause_handler(
            "turn/start",
            json!({}),
            TurnTimeouts::fixed(Duration::from_millis(150)),
            None,
            |_, _| {},
            |_, _| Box::pin(async { Ok(Value::Null) }),
        )
        .await;
    assert!(
        matches!(err, Err(CoreError::RuntimeTimedOut(_))),
        "expected fixed RPC timeout on silent turn/start, got {err:?}"
    );
    silent.shutdown(GRACE).await;
    Ok(())
}

#[tokio::test]
async fn silent_child_read_survives_concurrent_http_approval_beyond_idle_and_max_total()
-> TestResult {
    // Child stays completely silent on stdout for 350ms (> idle 150ms and > max_total 250ms),
    // simulating a runtime blocked on a local HTTP MCP broker call while the user answers a prompt.
    let mut client = fixture(
        r#"sleep 0.35
        printf '%s\n' '{"jsonrpc":"2.0","method":"finished","params":{"value":"after-http-mcp"}}'"#,
        None,
    )
    .await?;
    let observer = TestPauseObserver::new();
    let pause_driver = {
        let obs = observer.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            obs.enter();
            tokio::time::sleep(Duration::from_millis(270)).await;
            obs.leave();
        })
    };
    let value = client
        .read_notifications_until_with_pause_handler(
            TurnTimeouts {
                idle: Duration::from_millis(150),
                max_total: Duration::from_millis(250),
            },
            Some(observer),
            |method, params| (method == "finished").then(|| params["value"].clone()),
            |_, _| Box::pin(async { Ok(Value::Null) }),
        )
        .await?;
    pause_driver.await?;
    assert_eq!(value, "after-http-mcp");
    client.shutdown(GRACE).await;
    Ok(())
}
