// SPDX-License-Identifier: AGPL-3.0-only

//! Contract tests for the agent and model label shown at the top of each reply.

use std::path::Path;
use std::sync::Arc;

use kat0_nexus_core::config::NexusConfig;
use kat0_nexus_core::redaction::SecretRedactor;
use kat0_nexus_core::runtime::{RuntimeAdapter, ToolCallEventKind, ToolCallEventStatus, TurnEvent};
use kat0_nexus_core::session::{
    Criticality, EventKind, RuntimeId, SessionEvent, SessionId, TurnId, TurnState,
};
use kat0_nexus_core::traits::NewSessionEvent;
use kat0_nexus_store::AsyncSqliteStore;
use serde_json::json;
use tempfile::TempDir;

use super::streaming::{
    new_session, prompt, run_scripted_turn, scripted_turn_updates, streamed_text,
};
use crate::support::fake_acp_client::{ClientProfile, FakeAcpClient, TestResult};
use crate::support::mock_runtime::{
    MockRuntimeAdapter, build_multi_runtime_adapters, build_test_server,
};

const CODEX: &str = "**Codex · GPT-5.3 Codex**\n\n";
const CODEX_54: &str = "**Codex · GPT-5.4**\n\n";
const GEMINI: &str = "**Antigravity · Gemini 3 Pro**\n\n";

async fn connect(
    config: NexusConfig,
    store: &AsyncSqliteStore,
    adapters: Vec<Arc<dyn RuntimeAdapter>>,
) -> TestResult<FakeAcpClient> {
    let server = build_test_server(
        config,
        store.clone(),
        adapters,
        SecretRedactor::new(),
        false,
    )
    .await?;
    let mut client = FakeAcpClient::connect(server, ClientProfile::FullV1);
    client.initialize().await?;
    Ok(client)
}

async fn reply_to(client: &mut FakeAcpClient, session_id: &str, text: &str) -> TestResult<String> {
    let (response, updates) = prompt(client, session_id, text).await?;
    assert_eq!(response["result"]["stopReason"], "end_turn");
    Ok(streamed_text(&updates, "agent_message_chunk"))
}

/// Reopens the session on a new server and returns each replayed reply.
async fn replayed_replies(
    config: NexusConfig,
    db_path: &Path,
    session_id: &str,
    workspace: &TempDir,
) -> TestResult<Vec<String>> {
    let (codex, agy) = build_multi_runtime_adapters()?;
    let store = AsyncSqliteStore::open(db_path).await?;
    let mut client = connect(config, &store, vec![codex, agy]).await?;
    let (response, updates) = client
        .session_load(session_id, workspace.path(), json!([]))
        .await?;
    assert!(response.get("error").is_none(), "{response}");
    client.close_and_join().await?;
    Ok(updates
        .iter()
        .map(|frame| &frame["params"]["update"])
        .filter(|update| update["sessionUpdate"] == "agent_message_chunk")
        .filter_map(|update| update["content"]["text"].as_str())
        .map(str::to_owned)
        .collect())
}

async fn stored_events(store: &AsyncSqliteStore, id: &str) -> TestResult<Vec<SessionEvent>> {
    Ok(store.list_events_after(SessionId::new(id)?, None).await?)
}

#[tokio::test]
async fn reopened_replies_keep_the_label_of_the_model_that_wrote_them() -> TestResult<()> {
    let workspace = TempDir::new()?;
    let db_path = workspace.path().join("sessions.db");
    let store = AsyncSqliteStore::open(&db_path).await?;
    let (codex, agy) = build_multi_runtime_adapters()?;
    let mut client = connect(
        NexusConfig::default(),
        &store,
        vec![
            Arc::clone(&codex) as Arc<dyn RuntimeAdapter>,
            Arc::clone(&agy) as Arc<dyn RuntimeAdapter>,
        ],
    )
    .await?;
    let session_id = new_session(&mut client, &workspace).await?;

    let mut live = Vec::new();
    for (model, label) in [
        ("codex:gpt-5.3-codex", CODEX),
        ("codex:gpt-5.4", CODEX_54),
        ("antigravity:gemini-3-pro", GEMINI),
        ("codex:gpt-5.3-codex", CODEX),
    ] {
        let (response, _) = client
            .set_config_option(&session_id, "model", model)
            .await?;
        assert!(response.get("error").is_none(), "{response}");
        let reply = reply_to(&mut client, &session_id, "go").await?;
        assert!(reply.starts_with(label), "{model}: {reply}");
        assert_eq!(reply.matches("**").count(), 2, "{reply}");
        live.push(reply);
    }
    // Selecting another model afterwards must not relabel earlier replies.
    client
        .set_config_option(&session_id, "model", "antigravity:gemini-3-pro")
        .await?;
    client.close_and_join().await?;

    let reopened =
        replayed_replies(NexusConfig::default(), &db_path, &session_id, &workspace).await?;
    assert_eq!(reopened, live);

    let reader = AsyncSqliteStore::open(&db_path).await?;
    for event in stored_events(&reader, &session_id).await? {
        assert!(!event.content.contains("**"), "{}", event.content);
    }
    let sent = [codex.recorded_prompts(), agy.recorded_prompts()].concat();
    assert_eq!(sent.len(), 4);
    assert!(sent.iter().any(|turn| turn.handoff_context.is_some()));
    for turn in sent {
        assert!(!turn.prompt.contains("**"));
        assert!(!turn.handoff_context.unwrap_or_default().contains("**"));
    }
    Ok(())
}

#[tokio::test]
async fn disabled_announcements_hide_the_label_live_and_on_reopen() -> TestResult<()> {
    let workspace = TempDir::new()?;
    let db_path = workspace.path().join("sessions.db");
    let store = AsyncSqliteStore::open(&db_path).await?;
    let mut config = NexusConfig::default();
    config.session.announce_active_model = false;
    let (codex, agy) = build_multi_runtime_adapters()?;
    let mut client = connect(config.clone(), &store, vec![codex, agy]).await?;
    let session_id = new_session(&mut client, &workspace).await?;
    let live = reply_to(&mut client, &session_id, "go").await?;
    client.close_and_join().await?;

    assert!(live.starts_with("CODEX"), "{live}");
    let reopened = replayed_replies(config, &db_path, &session_id, &workspace).await?;
    assert_eq!(reopened, [live]);
    Ok(())
}

#[tokio::test]
async fn retried_turn_shows_one_label_and_local_commands_show_none() -> TestResult<()> {
    let store = AsyncSqliteStore::open_in_memory().await?;
    let codex = Arc::new(MockRuntimeAdapter::new(
        "codex",
        "OpenAI",
        "gpt-5.3-codex",
        "GPT-5.3 Codex",
        vec![],
        "CODEX",
    )?);
    codex.set_override_reply(Some("done".to_owned()));
    let mut client = connect(
        NexusConfig::default(),
        &store,
        vec![Arc::clone(&codex) as Arc<dyn RuntimeAdapter>],
    )
    .await?;
    let workspace = TempDir::new()?;
    let session_id = new_session(&mut client, &workspace).await?;
    reply_to(&mut client, &session_id, "first").await?;

    codex.set_lose_session_id(Some("native-codex-1".to_owned()));
    let retried = reply_to(&mut client, &session_id, "second").await?;
    assert_eq!(codex.recorded().len(), 3, "the turn must have been retried");
    assert_eq!(retried, format!("{CODEX}done"));

    let (_, updates) = prompt(&mut client, &session_id, "/nexus-status").await?;
    let shown = streamed_text(&updates, "agent_message_chunk");
    assert!(!shown.is_empty());
    assert!(!shown.contains(CODEX.trim_end()), "{shown}");
    client.close_and_join().await
}

#[tokio::test]
async fn turns_without_visible_text_have_no_label() -> TestResult<()> {
    for (script, expected) in [
        (vec![TurnEvent::PlanUpdated(Vec::new())], ""),
        (vec![TurnEvent::ThoughtDelta(" \n".to_owned())], ""),
        (vec![TurnEvent::TextDelta(" \n".to_owned())], " \n"),
    ] {
        let (_, reply, _) =
            run_scripted_turn(script, TurnState::Completed, SecretRedactor::new()).await?;
        assert_eq!(reply, expected);
    }
    Ok(())
}

#[tokio::test]
async fn label_tracks_the_first_visible_activity() -> TestResult<()> {
    let thought = || TurnEvent::ThoughtDelta("thinking".to_owned());
    let tool = || TurnEvent::ToolCallStarted {
        call_id: "tool-1".to_owned(),
        title: "Inspect project".to_owned(),
        kind: ToolCallEventKind::Read,
        status: ToolCallEventStatus::InProgress,
        locations: Vec::new(),
        diff: None,
    };
    for (script, state, announce, first_activity) in [
        (
            vec![thought(), tool(), TurnEvent::TextDelta("done".to_owned())],
            TurnState::Completed,
            true,
            "agent_thought_chunk",
        ),
        (
            vec![thought()],
            TurnState::Failed,
            true,
            "agent_thought_chunk",
        ),
        (vec![tool()], TurnState::Failed, true, "tool_call"),
        (
            vec![thought(), tool(), TurnEvent::TextDelta("done".to_owned())],
            TurnState::Completed,
            false,
            "agent_thought_chunk",
        ),
    ] {
        let mut config = NexusConfig::default();
        config.session.announce_active_model = announce;
        let (_, frames) =
            scripted_turn_updates(script, state, SecretRedactor::new(), config).await?;
        let updates: Vec<_> = frames
            .iter()
            .map(|frame| &frame["params"]["update"])
            .collect();
        let labels: Vec<_> = updates
            .iter()
            .enumerate()
            .filter(|(_, update)| update["content"]["text"] == CODEX)
            .map(|(index, _)| index)
            .collect();
        let activity = updates
            .iter()
            .position(|update| {
                update["sessionUpdate"] == first_activity
                    && (first_activity != "agent_thought_chunk"
                        || update["content"]["text"] == "thinking")
            })
            .ok_or("missing activity")?;
        if announce {
            assert_eq!(labels.len(), 1, "{updates:?}");
            assert!(labels[0] < activity);
        } else {
            assert!(labels.is_empty(), "{updates:?}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn reopened_events_without_a_listed_model_fall_back_to_known_data() -> TestResult<()> {
    let workspace = TempDir::new()?;
    let db_path = workspace.path().join("sessions.db");
    let store = AsyncSqliteStore::open(&db_path).await?;
    let (codex, agy) = build_multi_runtime_adapters()?;
    let mut client = connect(NexusConfig::default(), &store, vec![codex, agy]).await?;
    let session_id = new_session(&mut client, &workspace).await?;
    client.close_and_join().await?;
    let store = AsyncSqliteStore::open(&db_path).await?;
    for (index, (model_id, content)) in [
        (None, "old"),
        (Some("retired\n# *x*"), "retired"),
        (Some("gpt-5.4"), " \n"),
    ]
    .into_iter()
    .enumerate()
    {
        store
            .append_event(NewSessionEvent {
                session_id: SessionId::new(&session_id)?,
                turn_id: TurnId::new(format!("seed-{index}"))?,
                runtime_id: RuntimeId::new("codex")?,
                model_id: model_id.map(str::to_owned),
                kind: EventKind::AssistantMessage,
                criticality: Criticality::Compressible,
                content: content.to_owned(),
                created_at_ms: 1_000,
            })
            .await?;
    }
    let reopened =
        replayed_replies(NexusConfig::default(), &db_path, &session_id, &workspace).await?;
    assert_eq!(
        reopened,
        [
            "**Codex**\n\nold",
            "**Codex · retired # \\*x\\***\n\nretired",
            " \n",
        ]
    );
    Ok(())
}
