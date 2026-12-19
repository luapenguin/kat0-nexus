// SPDX-License-Identifier: AGPL-3.0-only

//! Atomic plan replacement, blocked tasks, and plan history across forks.

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::runtime::{PlanStep, PlanStepPriority};
use kat0_nexus_core::session::{
    Criticality, EventId, EventKind, RuntimeId, SessionId, TaskItem, TaskStatus, TurnId,
};
use kat0_nexus_core::traits::NewSessionEvent;
use kat0_nexus_store::AsyncSqliteStore;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn steps(label: &str, count: usize) -> Vec<PlanStep> {
    (1..=count)
        .map(|index| PlanStep {
            content: format!("{label} {index}"),
            priority: PlanStepPriority::Medium,
            status: TaskStatus::Pending,
        })
        .collect()
}

async fn append(store: &AsyncSqliteStore, session_id: &SessionId) -> Result<EventId, CoreError> {
    let event = store
        .append_event(NewSessionEvent {
            session_id: session_id.clone(),
            turn_id: TurnId::new("t-1")?,
            runtime_id: RuntimeId::new("codex")?,
            model_id: None,
            kind: EventKind::UserPrompt,
            criticality: Criticality::Critical,
            content: "prompt".to_owned(),
            created_at_ms: 1,
        })
        .await?;
    Ok(event.event_id)
}

async fn titles(
    store: &AsyncSqliteStore,
    session_id: &SessionId,
) -> Result<Vec<String>, CoreError> {
    let tasks = store.list_tasks(session_id.clone()).await?;
    Ok(tasks.into_iter().map(|task| task.title).collect())
}

fn blocked(session_id: &SessionId, task_id: &str, title: &str) -> TaskItem {
    TaskItem {
        task_id: task_id.to_owned(),
        session_id: session_id.clone(),
        title: title.to_owned(),
        status: TaskStatus::Blocked,
        updated_at_ms: 1,
    }
}

#[tokio::test]
async fn replacing_a_plan_retires_old_steps_and_keeps_blocked_tasks() -> TestResult {
    let store = AsyncSqliteStore::open_in_memory().await?;
    let sid = SessionId::new("plan")?;
    store.ensure_session(sid.clone(), None, 1).await?;
    let source = append(&store, &sid).await?;
    store
        .record_blocked_task(blocked(&sid, "open-a", "unfinished"), source)
        .await?;

    for count in [12_usize, 5, 2, 0] {
        store
            .replace_plan(sid.clone(), source, steps("step", count), 2)
            .await?;
        let mut expected: Vec<String> = (1..=count).map(|n| format!("step {n}")).collect();
        expected.push("unfinished".to_owned());
        assert_eq!(titles(&store, &sid).await?, expected);
    }
    Ok(())
}

#[tokio::test]
async fn fork_restores_the_plan_and_blocked_tasks_in_force_at_the_cutoff() -> TestResult {
    let store = AsyncSqliteStore::open_in_memory().await?;
    let sid = SessionId::new("source")?;
    store.ensure_session(sid.clone(), None, 1).await?;

    let first = append(&store, &sid).await?;
    store
        .replace_plan(sid.clone(), first, steps("old", 3), 1)
        .await?;
    store
        .record_blocked_task(blocked(&sid, "open-a", "early"), first)
        .await?;
    let second = append(&store, &sid).await?;
    store
        .replace_plan(sid.clone(), second, steps("new", 2), 2)
        .await?;
    store
        .record_blocked_task(blocked(&sid, "open-b", "later"), second)
        .await?;
    let third = append(&store, &sid).await?;
    store
        .replace_plan(sid.clone(), third, Vec::new(), 3)
        .await?;

    let cases: [(EventId, &[&str]); 3] = [
        (first, &["old 1", "old 2", "old 3", "early"]),
        (second, &["new 1", "new 2", "early", "later"]),
        (third, &["early", "later"]),
    ];
    for (cutoff, expected) in cases {
        let fork = SessionId::new(format!("fork-{}", cutoff.0))?;
        store
            .fork_session(sid.clone(), fork.clone(), Some(cutoff), None, 4)
            .await?;
        assert_eq!(titles(&store, &fork).await?, expected);

        // The copied history belongs to the fork, so it can be forked again.
        let nested = SessionId::new(format!("nested-{}", cutoff.0))?;
        store
            .fork_session(fork, nested.clone(), None, None, 5)
            .await?;
        assert_eq!(titles(&store, &nested).await?, expected);
    }
    Ok(())
}
