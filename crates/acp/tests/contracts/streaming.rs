// SPDX-License-Identifier: AGPL-3.0-only

//! Lossless turn streaming, split-secret redaction, and bounded handoff
//! recovery contract tests.

use std::sync::{Arc, Mutex as StdMutex};

use kat0_nexus_core::config::NexusConfig;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::mcp::McpServerInjection;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, NativeSandboxPolicy};
use kat0_nexus_core::redaction::SecretRedactor;
use kat0_nexus_core::runtime::{
    BoxFuture, NativeSessionHandle, PromptInput, RuntimeAdapter, RuntimeCatalog, TurnEvent,
    TurnEventSink, TurnOutcome,
};
use kat0_nexus_core::session::{
    ContentHash, Criticality, EventKind, PayloadBlob, RuntimeId, SessionId, TurnId, TurnState,
};
use kat0_nexus_core::traits::NewSessionEvent;
use kat0_nexus_store::AsyncSqliteStore;
use secrecy::SecretString;
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::support::fake_acp_client::{
    ClientProfile, DEFAULT_IO_TIMEOUT, FakeAcpClient, TestResult,
};
use crate::support::mock_runtime::{
    MockRuntimeAdapter, build_multi_runtime_adapters, build_test_server,
};

/// Label that precedes every reply of [`BurstAdapter`].
const LABEL: &str = "**Codex · GPT-5.3 Codex**\n\n";

/// Adapter that emits a scripted burst of events without ever yielding.
struct BurstAdapter {
    inner: MockRuntimeAdapter,
    script: StdMutex<Vec<TurnEvent>>,
    state: TurnState,
}

impl BurstAdapter {
    fn new(script: Vec<TurnEvent>, state: TurnState) -> TestResult<Self> {
        Ok(Self {
            inner: MockRuntimeAdapter::new(
                "codex",
                "OpenAI",
                "gpt-5.3-codex",
                "GPT-5.3 Codex",
                vec![],
                "CODEX",
            )?,
            script: StdMutex::new(script),
            state,
        })
    }
}

impl RuntimeAdapter for BurstAdapter {
    fn runtime_id(&self) -> &RuntimeId {
        self.inner.runtime_id()
    }

    fn binary_version(&self) -> BoxFuture<'_, Result<String, CoreError>> {
        self.inner.binary_version()
    }

    fn discover_models(&self) -> BoxFuture<'_, Result<RuntimeCatalog, CoreError>> {
        self.inner.discover_models()
    }

    fn start_session(
        &self,
        logical_session_id: &SessionId,
        cwd: &CanonicalWorkspaceRoot,
        model_id: &str,
        reasoning_effort: Option<&str>,
        mcp_servers: &[McpServerInjection],
        sandbox: &NativeSandboxPolicy,
    ) -> BoxFuture<'_, Result<NativeSessionHandle, CoreError>> {
        self.inner.start_session(
            logical_session_id,
            cwd,
            model_id,
            reasoning_effort,
            mcp_servers,
            sandbox,
        )
    }

    fn run_turn(
        &self,
        _input: PromptInput,
        mut sink: TurnEventSink,
    ) -> BoxFuture<'_, Result<TurnOutcome, CoreError>> {
        let script = self
            .script
            .lock()
            .map(|mut script| std::mem::take(&mut *script))
            .unwrap_or_default();
        Box::pin(async move {
            for event in script {
                sink(event);
            }
            Ok(TurnOutcome {
                state: self.state,
                final_text: String::new(),
                real_input_tokens: None,
                real_output_tokens: None,
                cache_tokens: None,
                context_used_tokens: None,
                context_window_tokens: None,
                error: None,
                confirmed_model_id: None,
            })
        })
    }

    fn cancel_turn(
        &self,
        logical_session_id: &SessionId,
        native_session: &NativeSessionHandle,
    ) -> BoxFuture<'_, Result<(), CoreError>> {
        self.inner.cancel_turn(logical_session_id, native_session)
    }

    fn shutdown(&self) -> BoxFuture<'_, Result<(), CoreError>> {
        self.inner.shutdown()
    }
}

/// Runs one scripted turn and returns `(response, streamed reply, streamed thoughts)`.
pub(super) async fn run_scripted_turn(
    script: Vec<TurnEvent>,
    state: TurnState,
    redactor: SecretRedactor,
) -> TestResult<(Value, String, String)> {
    let (response, updates) =
        scripted_turn_updates(script, state, redactor, NexusConfig::default()).await?;
    let reply = streamed_text(&updates, "agent_message_chunk");
    let thoughts = streamed_text(&updates, "agent_thought_chunk");
    Ok((response, reply, thoughts))
}

/// Runs a scripted turn and returns its frames in delivery order.
pub(super) async fn scripted_turn_updates(
    script: Vec<TurnEvent>,
    state: TurnState,
    redactor: SecretRedactor,
    config: NexusConfig,
) -> TestResult<(Value, Vec<Value>)> {
    let adapter = Arc::new(BurstAdapter::new(script, state)?);
    let server = build_test_server(
        config,
        AsyncSqliteStore::open_in_memory().await?,
        vec![adapter as Arc<dyn RuntimeAdapter>],
        redactor,
        false,
    )
    .await?;
    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    client.initialize().await?;
    let workspace = TempDir::new()?;
    let session_id = new_session(&mut client, &workspace).await?;
    let result = prompt(&mut client, &session_id, "stream").await?;
    client.close_and_join().await?;
    Ok(result)
}

pub(super) async fn new_session(
    client: &mut FakeAcpClient,
    workspace: &TempDir,
) -> TestResult<String> {
    let response = client.session_new(workspace.path(), json!([])).await?;
    Ok(response["result"]["sessionId"]
        .as_str()
        .ok_or("missing sessionId")?
        .to_owned())
}

pub(super) async fn prompt(
    client: &mut FakeAcpClient,
    session_id: &str,
    text: &str,
) -> TestResult<(Value, Vec<Value>)> {
    let id = client
        .send_request_raw(
            "session/prompt",
            json!({ "sessionId": session_id, "prompt": [{"type": "text", "text": text}] }),
        )
        .await?;
    client.read_until_response(id, DEFAULT_IO_TIMEOUT).await
}

/// Concatenates the runtime text of `kind`, skipping the `[kat0-nexus]` banner.
pub(super) fn streamed_text(updates: &[Value], kind: &str) -> String {
    updates
        .iter()
        .map(|frame| &frame["params"]["update"])
        .filter(|update| update["sessionUpdate"] == kind)
        .filter_map(|update| update["content"]["text"].as_str())
        .filter(|text| !text.starts_with("[kat0-nexus] "))
        .collect()
}

async fn assert_bursts_are_lossless() -> TestResult<()> {
    for count in [100_usize, 512, 2_000] {
        let mut script = Vec::with_capacity(count + count / 50);
        let mut expected_reply = LABEL.to_owned();
        let mut expected_thoughts = String::new();
        for index in 0..count {
            let delta = format!("δ{index};");
            if index % 7 == 0 {
                expected_thoughts.push_str(&delta);
                script.push(TurnEvent::ThoughtDelta(delta));
            } else {
                expected_reply.push_str(&delta);
                script.push(TurnEvent::TextDelta(delta));
            }
            if index % 50 == 0 {
                script.push(TurnEvent::PlanUpdated(Vec::new()));
            }
        }
        let (response, reply, thoughts) =
            run_scripted_turn(script, TurnState::Completed, SecretRedactor::new()).await?;
        assert_eq!(response["result"]["stopReason"], "end_turn");
        assert_eq!(reply, expected_reply, "lost reply text with {count} deltas");
        assert_eq!(
            thoughts, expected_thoughts,
            "lost thought text with {count} deltas"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn stage3_delta_bursts_reach_the_client_before_end_turn_on_one_thread() -> TestResult<()> {
    assert_bursts_are_lossless().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stage3_delta_bursts_reach_the_client_before_end_turn_on_many_threads() -> TestResult<()> {
    assert_bursts_are_lossless().await
}

#[tokio::test]
async fn stage3_split_secrets_never_leak_and_withheld_text_survives_cancel() -> TestResult<()> {
    const SECRET: &str = "TOP_SECRET_KEY_999";
    for cut in (1..SECRET.len()).step_by(4) {
        let (head, tail) = SECRET.split_at(cut);
        let script = vec![
            TurnEvent::TextDelta(format!("reply {head}")),
            TurnEvent::ThoughtDelta(format!("thought {head}")),
            TurnEvent::TextDelta(format!("{tail} TOP_")),
            TurnEvent::ThoughtDelta(format!("{tail} TOP_")),
        ];
        let mut redactor = SecretRedactor::new();
        redactor.register(SecretString::from(SECRET.to_owned()));
        let (response, reply, thoughts) =
            run_scripted_turn(script, TurnState::Cancelled, redactor).await?;
        assert_eq!(response["result"]["stopReason"], "cancelled");
        assert_eq!(
            reply,
            format!("{LABEL}reply [REDACTED] TOP_"),
            "cut at {cut}"
        );
        assert_eq!(thoughts, "thought [REDACTED] TOP_", "cut at {cut}");
    }
    Ok(())
}

/// Seeds `events` into a fresh session and returns the handoff it produces,
/// together with the updates streamed by that turn. Each of `blobs` is owned by the
/// events that cite it.
async fn handoff_for_seeded_events(
    max_handoff_tokens: usize,
    store: &AsyncSqliteStore,
    events: Vec<(EventKind, Criticality, String)>,
    blobs: &[PayloadBlob],
    prompt_text: &str,
) -> TestResult<(String, Vec<Value>)> {
    let (codex, _agy) = build_multi_runtime_adapters()?;
    let mut config = NexusConfig::default();
    config.context.max_handoff_tokens = max_handoff_tokens;
    let server = build_test_server(
        config,
        store.clone(),
        vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
        SecretRedactor::new(),
        false,
    )
    .await?;
    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    client.initialize().await?;
    let workspace = TempDir::new()?;
    let session_id = new_session(&mut client, &workspace).await?;
    for (index, (kind, criticality, content)) in events.into_iter().enumerate() {
        let cited = blobs
            .iter()
            .filter(|blob| content.contains(blob.blob_hash.as_str()))
            .cloned()
            .collect();
        store
            .append_event_with_blobs(
                NewSessionEvent {
                    session_id: SessionId::new(&session_id)?,
                    turn_id: TurnId::new(format!("seed-{index}"))?,
                    runtime_id: RuntimeId::new("antigravity")?,
                    model_id: None,
                    kind,
                    criticality,
                    content,
                    created_at_ms: 1_000,
                },
                cited,
            )
            .await?;
    }
    let (response, updates) = prompt(&mut client, &session_id, prompt_text).await?;
    assert_eq!(response["result"]["stopReason"], "end_turn");
    client.close_and_join().await?;
    let handoff = codex
        .recorded_prompts()
        .first()
        .and_then(|turn| turn.handoff_context.clone())
        .ok_or("missing handoff")?;
    Ok((handoff, updates))
}

#[tokio::test]
async fn stage3_trimmed_history_is_recovered_by_search_without_a_checkpoint() -> TestResult<()> {
    let store = AsyncSqliteStore::open_in_memory().await?;
    let mut events = vec![(
        EventKind::AssistantMessage,
        Criticality::Compressible,
        "The zanzibar migration uses port 7443".to_owned(),
    )];
    events.extend((0..80).map(|index| {
        (
            EventKind::AssistantMessage,
            Criticality::Compressible,
            format!("Step {index}: refactored another unrelated module of the workspace"),
        )
    }));
    let (handoff, _) =
        handoff_for_seeded_events(500, &store, events, &[], "which port does zanzibar use").await?;
    let (_, refs) = handoff
        .split_once("<tool_output_refs")
        .ok_or("missing refs section")?;
    assert!(refs.contains("port 7443"), "{handoff}");
    Ok(())
}

#[tokio::test]
async fn stage3_oversized_critical_output_degrades_to_a_resolvable_ref_with_notice()
-> TestResult<()> {
    let data_dir = TempDir::new()?;
    let db_path = data_dir.path().join("sessions.db");
    let store = AsyncSqliteStore::open(&db_path).await?;
    let failure = format!("[failed] cargo test\n{}", "assertion mismatch ".repeat(600));
    let events = vec![
        (
            EventKind::UserPrompt,
            Criticality::Critical,
            "Never touch the public API".to_owned(),
        ),
        (EventKind::ToolResult, Criticality::Critical, failure),
    ];
    let (handoff, updates) =
        handoff_for_seeded_events(400, &store, events, &[], "continue").await?;
    assert!(handoff.contains("Never touch the public API"));
    let hash = handoff
        .split_once("[payload_ref:")
        .and_then(|(_, rest)| rest.split_once(']'))
        .map(|(hash, _)| hash.to_owned())
        .ok_or("missing payload_ref")?;
    let reader = AsyncSqliteStore::open(&db_path).await?;
    let blob = reader
        .get_payload_blob(ContentHash::from_hex(hash)?)
        .await?
        .ok_or("degraded payload was not persisted")?;
    assert!(String::from_utf8(blob.content_bytes)?.contains("[failed] cargo test"));
    assert!(
        serde_json::to_string(&updates)?.contains("recoverable payload_ref"),
        "the degradation must be announced to the client"
    );
    Ok(())
}

#[tokio::test]
async fn stage3_payload_refs_are_distinct_and_capped_per_handoff() -> TestResult<()> {
    let store = AsyncSqliteStore::open_in_memory().await?;
    let mut events = Vec::new();
    let mut blobs = Vec::new();
    for index in 0..40 {
        let blob = PayloadBlob::from_bytes(format!("payload {index}").into_bytes(), 1_000);
        let content = format!("output [payload_ref:{}]", blob.blob_hash.as_str());
        blobs.push(blob);
        // Every payload is referenced twice.
        events.push((
            EventKind::ToolResult,
            Criticality::Compressible,
            content.clone(),
        ));
        events.push((EventKind::ToolResult, Criticality::Compressible, content));
    }
    let (handoff, _) =
        handoff_for_seeded_events(100_000, &store, events, &blobs, "summarize").await?;
    let (_, refs) = handoff
        .split_once("<tool_output_refs")
        .ok_or("missing refs section")?;
    assert_eq!(refs.matches("[payload_ref:").count(), 32);
    assert!(refs.contains("payload 39"), "newest payloads win");
    assert!(!refs.contains("payload 7"), "oldest payloads are left out");
    Ok(())
}
