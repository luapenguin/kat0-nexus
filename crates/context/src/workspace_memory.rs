// SPDX-License-Identifier: AGPL-3.0-only
//! Ranking of local workspace signals before bounded disk verification.
use kat0_nexus_core::session::files::{WorkspaceRelPath, WorkspaceSignal};

/// Rank by age, revision and activity with a bounded co-access bonus.
pub fn rank(
    signals: Vec<WorkspaceSignal>,
    head: Option<&str>,
    now: i64,
    half_life_days: u32,
) -> Vec<WorkspaceRelPath> {
    let half_life = f64::from(half_life_days.max(1)) * 86_400_000.;
    let mut scores: Vec<_> = signals
        .into_iter()
        .take(2000)
        .map(|s| {
            let age = now.saturating_sub(s.seen).max(0) as f64;
            let penalty = if head.is_some() && head != s.head.as_deref() {
                0.25
            } else {
                1.
            };
            let score = (s.weight + s.affinity.min(4.) * 0.5) * penalty * (-age / half_life).exp2();
            (score, s.path)
        })
        .collect();
    scores.sort_unstable_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scores.into_iter().take(128).map(|(_, path)| path).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_memory_penalizes_changed_head_and_age()
    -> Result<(), kat0_nexus_core::error::CoreError> {
        let signal = WorkspaceSignal {
            path: WorkspaceRelPath::new("fresh")?,
            head: Some("abc".into()),
            weight: 1.,
            seen: 86_400_000,
            affinity: 0.,
        };
        let old = WorkspaceSignal {
            path: WorkspaceRelPath::new("old")?,
            seen: 0,
            ..signal.clone()
        };
        let changed = WorkspaceSignal {
            path: WorkspaceRelPath::new("changed")?,
            head: Some("def".into()),
            ..signal.clone()
        };
        let paths = rank(vec![changed, old, signal], Some("abc"), 86_400_000, 1);
        assert_eq!(
            paths
                .iter()
                .map(WorkspaceRelPath::as_str)
                .collect::<Vec<_>>(),
            ["fresh", "old", "changed"]
        );
        Ok(())
    }
}
