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
        client.read_notifications_until_with_handler::<(), _>(
            TurnTimeouts::fixed(Duration::from_secs(10)),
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
        .read_notifications_until_with_handler(
            TurnTimeouts::fixed(TIMEOUT),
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
        .read_notifications_until_with_handler::<(), _>(
            TurnTimeouts::fixed(TIMEOUT),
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
