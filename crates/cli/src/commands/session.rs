// SPDX-License-Identifier: AGPL-3.0-only

//! `kat0-nexus session` subcommand handler (`list`, `show`, `trace`).

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Subcommand;
use kat0_nexus_acp::{DebugTraceRecord, read_session_trace_records};
use kat0_nexus_context::count_tokens;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::session::{MAX_LIST_PAGE_SIZE, RuntimeId, SessionEvent, SessionId};
use kat0_nexus_core::text::truncate_utf8;
use kat0_nexus_store::AsyncSqliteStore;

use crate::paths::AppPaths;

#[derive(Debug, Subcommand)]
pub(crate) enum SessionAction {
    /// List stored logical sessions.
    List,
    /// Inspect a logical session's runtimes, checkpoints, tasks, workspace drift, and events.
    Show {
        /// Logical session identifier to inspect.
        session_id: String,
        /// Maximum number of recent events to display.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Inspect two-hop redacted traffic traces recorded by `kat0-nexus acp --debug-log`.
    Trace {
        /// Logical session identifier to correlate across both protocol hops.
        session_id: String,
        /// Maximum number of recent correlated trace frames to display.
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// Optional explicit traces directory (defaults to ~/.local/share/kat0-nexus/traces/).
        #[arg(long)]
        traces_dir: Option<PathBuf>,
    },
}

pub(crate) async fn run_session(
    paths: &AppPaths,
    action: SessionAction,
) -> Result<ExitCode, CoreError> {
    let store = AsyncSqliteStore::open(&paths.db_path).await?;
    match action {
        SessionAction::List => {
            let output = format_session_list(&store).await?;
            print!("{}", output.stdout);
            if let Some(warning) = output.warning {
                eprintln!("{warning}");
            }
        }
        SessionAction::Show { session_id, limit } => {
            let id = SessionId::new(&session_id)?;
            let report = format_session_show(&store, &id, limit).await?;
            print!("{report}");
        }
        SessionAction::Trace {
            session_id,
            limit,
            traces_dir,
        } => {
            let id = SessionId::new(&session_id)?;
            let dir = traces_dir.unwrap_or_else(|| paths.traces_dir.clone());
            let records = read_session_trace_records(&dir, id.as_str(), limit)?;
            print!("{}", format_session_trace(&id, &dir, &records));
        }
    }
    Ok(ExitCode::SUCCESS)
}

struct SessionListOutput {
    stdout: String,
    warning: Option<String>,
}

async fn format_session_list(store: &AsyncSqliteStore) -> Result<SessionListOutput, CoreError> {
    let page = store
        .list_session_summaries(None, None, MAX_LIST_PAGE_SIZE)
        .await?;
    if page.sessions.is_empty() {
        return Ok(SessionListOutput {
            stdout: "No logical sessions stored yet.\n".to_owned(),
            warning: None,
        });
    }
    let mut stdout = String::new();
    for summary in page.sessions {
        stdout.push_str(summary.session_id.as_str());
        stdout.push('\n');
    }
    let warning = page.next_cursor.map(|_| {
        format!("Showing the {MAX_LIST_PAGE_SIZE} most recent sessions. More sessions are stored.")
    });
    Ok(SessionListOutput { stdout, warning })
}

async fn format_session_show(
    store: &AsyncSqliteStore,
    session_id: &SessionId,
    limit: usize,
) -> Result<String, CoreError> {
    let Some(summary) = store.get_session_summary(session_id.clone()).await? else {
        return Err(CoreError::Storage(format!(
            "logical session '{session_id}' not found"
        )));
    };
    let runtime_sessions = store.list_runtime_sessions(session_id.clone()).await?;
    let checkpoints = store.list_checkpoints(session_id.clone()).await?;
    let tasks = store.list_tasks(session_id.clone()).await?;
    let snapshot = store.latest_workspace_snapshot(session_id.clone()).await?;
    let metrics = store.list_token_metrics(session_id.clone()).await?;
    let events = load_event_tail(store, session_id, limit).await?;

    let mut out = String::new();
    out.push_str(&format!("Session: {session_id}\n"));
    out.push_str(&format!(
        "Workspace: {}\n",
        summary
            .workspace_root
            .as_ref()
            .map(|w| w.as_str())
            .unwrap_or("(unspecified)")
    ));

    append_runtime_sessions_section(&mut out, &runtime_sessions);
    append_checkpoints_section(&mut out, &checkpoints);
    append_tasks_section(&mut out, &tasks);
    append_snapshot_section(&mut out, snapshot.as_ref());
    append_metrics_section(&mut out, &metrics);
    append_events_section(&mut out, events);

    Ok(out)
}

fn append_runtime_sessions_section(
    out: &mut String,
    runtime_sessions: &[(
        kat0_nexus_core::runtime::NativeSessionHandle,
        kat0_nexus_core::session::RuntimeSessionStatus,
    )],
) {
    out.push_str("Runtime sessions:\n");
    if runtime_sessions.is_empty() {
        out.push_str("  (none)\n");
        return;
    }
    for (handle, status) in runtime_sessions {
        out.push_str(&format!(
            "  - {} -> {} [{}]\n",
            handle.runtime_id, handle.native_session_id, status
        ));
    }
}

fn append_checkpoints_section(
    out: &mut String,
    checkpoints: &[kat0_nexus_core::session::Checkpoint],
) {
    out.push_str("Checkpoints:\n");
    if checkpoints.is_empty() {
        out.push_str("  (none)\n");
        return;
    }
    for cp in checkpoints {
        out.push_str(&format!(
            "  - {} -> event #{}\n",
            cp.runtime_id, cp.last_confirmed_event_id.0
        ));
    }
}

fn append_tasks_section(out: &mut String, tasks: &[kat0_nexus_core::session::TaskItem]) {
    out.push_str("Tasks:\n");
    if tasks.is_empty() {
        out.push_str("  (none)\n");
        return;
    }
    for task in tasks {
        out.push_str(&format!(
            "  - [{}] {}: {}\n",
            task.status.as_str(),
            task.task_id,
            task.title
        ));
    }
}

fn append_snapshot_section(
    out: &mut String,
    snapshot: Option<&kat0_nexus_core::session::WorkspaceSnapshot>,
) {
    out.push_str("Latest workspace snapshot:\n");
    if let Some(snap) = snapshot {
        for line in snap.render_summary().lines() {
            out.push_str(&format!("  {line}\n"));
        }
    } else {
        out.push_str("  (none)\n");
    }
}

fn append_metrics_section(
    out: &mut String,
    metrics: &[kat0_nexus_core::session::TokenMetricRecord],
) {
    out.push_str("Token metrics (estimated handoff vs real runtime usage):\n");
    if metrics.is_empty() {
        out.push_str("  (none)\n");
        return;
    }
    for m in metrics {
        let real_in = m
            .real_input_tokens
            .map_or_else(|| "n/a".to_owned(), |v| v.to_string());
        let real_out = m
            .real_output_tokens
            .map_or_else(|| "n/a".to_owned(), |v| v.to_string());
        let rss = m.peak_rss_kb.map_or_else(
            || "n/a".to_owned(),
            |kb| format!("{:.1}MiB", kb as f64 / 1024.0),
        );
        let target_label = format_runtime_model(&m.runtime_id, m.model_id.as_deref());
        let cache = m.cache_tokens.map_or_else(String::new, |cache| {
            let creation = cache
                .creation
                .map_or_else(|| "n/a".to_owned(), |v| v.to_string());
            let read = cache
                .read
                .map_or_else(|| "n/a".to_owned(), |v| v.to_string());
            format!(", cache_creation={creation}, cache_read={read}")
        });
        out.push_str(&format!(
            "  - {} @ {}: est_handoff={}->{} tok ({}->{} B), saved[cp={}, dedup={}, ref={}, mcp={}, comp={}], real_runtime=[in={}, out={}{cache}], backend={}, comp_ms={}, rss={}, fallback={}\n",
            m.turn_id.as_str(),
            target_label,
            m.estimated_original_tokens,
            m.estimated_final_tokens,
            m.estimated_original_bytes,
            m.estimated_final_bytes,
            m.savings.checkpoint_saved_tokens,
            m.savings.dedup_saved_tokens,
            m.savings.fts5_and_ref_saved_tokens,
            m.savings.mcp_progressive_saved_tokens,
            m.savings.compression_saved_tokens,
            real_in,
            real_out,
            m.compressor_backend,
            m.compression_ms,
            rss,
            m.used_fallback,
        ));
    }
}

/// Most recent events of a session plus the totals of its whole history.
struct EventTail {
    recent: VecDeque<SessionEvent>,
    total_events: u64,
    est_tokens: usize,
}

/// Reads the history page by page, keeping only its last `limit` events.
async fn load_event_tail(
    store: &AsyncSqliteStore,
    session_id: &SessionId,
    limit: usize,
) -> Result<EventTail, CoreError> {
    let mut pages = store.event_pages(session_id.clone(), None).await?;
    let mut tail = EventTail {
        recent: VecDeque::new(),
        total_events: store.count_events(session_id.clone()).await?,
        est_tokens: 0,
    };
    while let Some(page) = pages.next_page().await? {
        tail.est_tokens += page.iter().map(|e| count_tokens(&e.content)).sum::<usize>();
        tail.recent.extend(page);
        let excess = tail.recent.len().saturating_sub(limit);
        tail.recent.drain(..excess);
    }
    Ok(tail)
}

fn append_events_section(out: &mut String, events: EventTail) {
    out.push_str(&format!(
        "Events (showing {} of {}, ~{} est. tokens):\n",
        events.recent.len(),
        events.total_events,
        events.est_tokens
    ));
    for ev in events.recent {
        let single_line = ev.content.replace(['\r', '\n'], " ");
        let preview = truncate_utf8(&single_line, 120);
        let origin_label = format_runtime_model(&ev.runtime_id, ev.model_id.as_deref());
        out.push_str(&format!(
            "  #{} [{}|{}] @ {}: {}\n",
            ev.event_id.0,
            ev.kind.as_str(),
            ev.criticality.as_str(),
            origin_label,
            preview
        ));
    }
}

fn format_session_trace(
    session_id: &SessionId,
    traces_dir: &Path,
    records: &[DebugTraceRecord],
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Two-hop trace for session '{}' (dir: {})\n",
        session_id.as_str(),
        traces_dir.display()
    ));
    if records.is_empty() {
        out.push_str(
            "  (no correlated trace records found; launch with `kat0-nexus acp --debug-log` to capture traffic)\n",
        );
        return out;
    }
    for rec in records {
        let arrow = if rec.direction == "outbound" {
            "-->"
        } else {
            "<--"
        };
        let method = rec.method.as_deref().unwrap_or("-");
        let tp = rec.traceparent.as_deref().unwrap_or("-");
        let payload_str = serde_json::to_string(&rec.payload).unwrap_or_default();
        let preview = truncate_utf8(&payload_str, 160);
        out.push_str(&format!(
            "  [{}] {} {} method={} traceparent={} {}\n",
            rec.timestamp_ms, rec.channel, arrow, method, tp, preview
        ));
    }
    out
}

fn format_runtime_model(runtime_id: &RuntimeId, model_id: Option<&str>) -> String {
    match model_id.filter(|m| !m.trim().is_empty()) {
        Some(model) => format!("{runtime_id}/{model}"),
        None => runtime_id.as_str().to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
    use kat0_nexus_core::runtime::NativeSessionHandle;
    use kat0_nexus_core::session::{
        Checkpoint, Criticality, EventKind, RuntimeSessionStatus, TaskItem, TaskStatus,
        TokenMetricRecord, TokenSavingsBreakdown, TurnId, WorkspaceSnapshot,
    };
    use kat0_nexus_core::traits::NewSessionEvent;

    use super::*;

    #[tokio::test]
    async fn format_session_list_handles_empty_exact_page_and_truncation_warning()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = AsyncSqliteStore::open_in_memory().await?;
        let empty = format_session_list(&store).await?;
        assert_eq!(empty.stdout, "No logical sessions stored yet.\n");
        assert!(empty.warning.is_none());

        let ws = CanonicalWorkspaceRoot::new("/workspace/cli-list")?;
        for i in 1..=MAX_LIST_PAGE_SIZE {
            let root = (i % 2 == 0).then(|| ws.clone());
            store
                .ensure_session(SessionId::new(format!("sess-{i:03}"))?, root, i as i64)
                .await?;
        }
        let exact = format_session_list(&store).await?;
        let exact_lines: Vec<&str> = exact.stdout.lines().collect();
        assert_eq!(exact_lines.len(), MAX_LIST_PAGE_SIZE);
        assert_eq!(exact_lines[0], format!("sess-{MAX_LIST_PAGE_SIZE:03}"));
        assert_eq!(exact_lines[MAX_LIST_PAGE_SIZE - 1], "sess-001");
        assert!(exact.warning.is_none());

        let newest_index = MAX_LIST_PAGE_SIZE + 1;
        store
            .ensure_session(
                SessionId::new(format!("sess-{newest_index:03}"))?,
                None,
                newest_index as i64,
            )
            .await?;
        let truncated = format_session_list(&store).await?;
        let truncated_lines: Vec<&str> = truncated.stdout.lines().collect();
        assert_eq!(truncated_lines.len(), MAX_LIST_PAGE_SIZE);
        assert_eq!(truncated_lines[0], format!("sess-{newest_index:03}"));
        assert_eq!(truncated_lines[MAX_LIST_PAGE_SIZE - 1], "sess-002");
        assert_eq!(
            truncated.warning.as_deref(),
            Some(
                format!(
                    "Showing the {MAX_LIST_PAGE_SIZE} most recent sessions. More sessions are stored."
                )
                .as_str()
            )
        );
        Ok(())
    }

    #[tokio::test]
    async fn format_session_show_rejects_an_unknown_id() -> Result<(), Box<dyn std::error::Error>> {
        let store = AsyncSqliteStore::open_in_memory().await?;
        let id = SessionId::new("missing-session")?;
        let result = format_session_show(&store, &id, 10).await;
        assert!(matches!(result, Err(CoreError::Storage(message))
            if message == "logical session 'missing-session' not found"));
        Ok(())
    }

    #[tokio::test]
    async fn format_session_show_renders_runtimes_checkpoints_tasks_and_events()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = AsyncSqliteStore::open_in_memory().await?;
        let sid = SessionId::new("sess-show-1")?;
        let codex = RuntimeId::new("codex")?;
        let ws = CanonicalWorkspaceRoot::new("/workspace/demo")?;
        store
            .ensure_session(sid.clone(), Some(ws), 1_700_000_000_000)
            .await?;
        store
            .upsert_runtime_session(
                sid.clone(),
                NativeSessionHandle {
                    runtime_id: codex.clone(),
                    native_session_id: "thread-42".to_owned(),
                },
                RuntimeSessionStatus::Active,
                1_700_000_000_010,
            )
            .await?;
        let ev = store
            .append_event(NewSessionEvent {
                session_id: sid.clone(),
                turn_id: TurnId::new("turn-1")?,
                runtime_id: codex.clone(),
                model_id: None,
                kind: EventKind::UserPrompt,
                criticality: Criticality::Critical,
                content: "Implement session show".to_owned(),
                created_at_ms: 1_700_000_000_020,
            })
            .await?;
        store
            .set_checkpoint(Checkpoint {
                session_id: sid.clone(),
                runtime_id: codex,
                last_confirmed_event_id: ev.event_id,
                updated_at_ms: 1_700_000_000_030,
            })
            .await?;
        store
            .record_blocked_task(
                TaskItem {
                    task_id: "t-1".to_owned(),
                    session_id: sid.clone(),
                    title: "Verify handoff".to_owned(),
                    status: TaskStatus::Blocked,
                    updated_at_ms: 1_700_000_000_040,
                },
                ev.event_id,
            )
            .await?;
        store
            .record_workspace_snapshot(WorkspaceSnapshot::new(
                sid.clone(),
                TurnId::new("turn-1")?,
                Some("deadbee".to_owned()),
                " M src/main.rs".to_owned(),
                " 1 file changed".to_owned(),
                1_700_000_000_050,
            ))
            .await?;

        let rendered = format_session_show(&store, &sid, 10).await?;
        assert!(rendered.contains("Session: sess-show-1"));
        assert!(rendered.contains("Workspace: /workspace/demo"));
        assert!(rendered.contains("codex -> thread-42 [active]"));
        assert!(rendered.contains("codex -> event #1"));
        assert!(rendered.contains("[blocked] t-1: Verify handoff"));
        assert!(rendered.contains("HEAD: deadbee"));
        assert!(rendered.contains("Implement session show"));
        Ok(())
    }

    #[tokio::test]
    async fn format_session_show_renders_token_metrics() -> Result<(), Box<dyn std::error::Error>> {
        let store = AsyncSqliteStore::open_in_memory().await?;
        let sid = SessionId::new("sess-metrics-cli")?;
        store
            .ensure_session(sid.clone(), None, 1_700_000_000_000)
            .await?;
        let agy = RuntimeId::new("antigravity")?;
        store
            .append_event(NewSessionEvent {
                session_id: sid.clone(),
                turn_id: TurnId::new("turn-2")?,
                runtime_id: agy.clone(),
                model_id: Some("gemini-4-neon".to_owned()),
                kind: EventKind::AssistantMessage,
                criticality: Criticality::Compressible,
                content: "Answered by Gemini 4 Neon".to_owned(),
                created_at_ms: 1_700_000_000_080,
            })
            .await?;
        store
            .record_token_metric(TokenMetricRecord {
                metric_id: None,
                session_id: sid.clone(),
                runtime_id: agy,
                model_id: Some("gemini-4-neon".to_owned()),
                turn_id: TurnId::new("turn-2")?,
                estimated_original_bytes: 2_000,
                estimated_final_bytes: 900,
                estimated_original_tokens: 500,
                estimated_final_tokens: 220,
                savings: TokenSavingsBreakdown {
                    baseline_full_history_tokens: 1_000,
                    checkpoint_saved_tokens: 500,
                    dedup_saved_tokens: 80,
                    fts5_and_ref_saved_tokens: 0,
                    mcp_progressive_saved_tokens: 120,
                    compression_saved_tokens: 80,
                },
                real_input_tokens: Some(310),
                real_output_tokens: Some(64),
                cache_tokens: None,
                compression_ms: 2,
                peak_rss_kb: Some(40_960),
                used_fallback: false,
                compressor_backend: "llmlingua-2-local".to_owned(),
                recorded_at_ms: 1_700_000_000_100,
            })
            .await?;
        store
            .record_token_metric(TokenMetricRecord {
                metric_id: None,
                session_id: sid.clone(),
                runtime_id: RuntimeId::new("claude")?,
                model_id: Some("claude-sonnet".to_owned()),
                turn_id: TurnId::new("turn-3")?,
                estimated_original_bytes: 500,
                estimated_final_bytes: 500,
                estimated_original_tokens: 100,
                estimated_final_tokens: 100,
                savings: TokenSavingsBreakdown::default(),
                real_input_tokens: Some(8),
                real_output_tokens: Some(23),
                cache_tokens: kat0_nexus_core::session::CacheTokenUsage::from_counts(
                    Some(18),
                    None,
                ),
                compression_ms: 0,
                peak_rss_kb: None,
                used_fallback: false,
                compressor_backend: "noop".to_owned(),
                recorded_at_ms: 1_700_000_000_200,
            })
            .await?;

        let rendered = format_session_show(&store, &sid, 10).await?;
        assert!(rendered.contains("Token metrics (estimated handoff vs real runtime usage):"));
        assert!(rendered.contains("turn-2 @ antigravity/gemini-4-neon:"));
        assert!(rendered.contains("[assistant_message|compressible] @ antigravity/gemini-4-neon:"));
        assert!(rendered.contains("est_handoff=500->220 tok"));
        assert!(rendered.contains("real_runtime=[in=310, out=64]"));
        assert!(
            rendered.contains("real_runtime=[in=8, out=23, cache_creation=18, cache_read=n/a]")
        );
        assert!(rendered.contains("backend=llmlingua-2-local"));
        Ok(())
    }
}
