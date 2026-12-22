// SPDX-License-Identifier: AGPL-3.0-only

//! Fixed payloads and local measurements for the staged performance comparison.

use std::fmt::Write as _;
use std::time::Instant;

use kat0_nexus_core::config::PayloadLimits;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::mcp::format_untrusted_mcp_output;
use kat0_nexus_core::redaction::SecretRedactor;
use kat0_nexus_core::session::files::{
    FileDiskState, FileTouchKind, FileTouchOutcome, SessionFileTouch, WorkspaceRelPath,
};
use kat0_nexus_core::session::{
    ContentHash, EventId, RuntimeId, SessionId, TokenBudget, ToolOutputRef, TurnId,
};
use kat0_nexus_core::text::truncate_utf8;
use serde::{Deserialize, Serialize};

use super::{BENCHMARK_NONCE, read_peak_rss_kb};
use crate::{HandoffBuilder, HandoffInput, NoopCompressor, count_tokens};

const FIXTURE_SECRET: &str = "synthetic-benchmark-secret";
const STDERR: &str = "error: benchmark build failed\n";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct WorkloadMeasurement {
    name: String,
    input_bytes: usize,
    model_bytes: usize,
    estimated_tokens: usize,
    elapsed_ms_per_iteration: f64,
    cpu_ms_per_iteration: Option<f64>,
    process_peak_rss_kb: Option<u64>,
}

impl WorkloadMeasurement {
    pub(super) fn render_text(&self, out: &mut String) {
        let cpu = self
            .cpu_ms_per_iteration
            .map_or_else(|| "n/a".to_owned(), |ms| format!("{ms:.2} ms"));
        let rss = self
            .process_peak_rss_kb
            .map_or_else(|| "n/a".to_owned(), |kb| format!("{kb} KiB"));
        let _ = writeln!(
            out,
            "- {} | input={} B | model={} B | estimated_tokens={} | wall={:.2} ms/iteration | CPU={}/iteration | process peak RSS={}",
            self.name,
            self.input_bytes,
            self.model_bytes,
            self.estimated_tokens,
            self.elapsed_ms_per_iteration,
            cpu,
            rss,
        );
    }
}

pub(super) fn measure_workloads(iterations: usize) -> Result<Vec<WorkloadMeasurement>, CoreError> {
    let limit = PayloadLimits::default().max_tool_output_bytes;
    let mut redactor = SecretRedactor::new();
    redactor.register(FIXTURE_SECRET.to_owned().into());
    let mut measurements = Vec::with_capacity(7);
    for (name, size) in [
        ("MCP JSON 256 KiB", 256 * 1024),
        ("MCP JSON 1 MiB", 1024 * 1024),
    ] {
        let raw = pretty_json(size, limit);
        measurements.push(measure(name, raw.len(), iterations, || {
            // Model the current inline payload path locally using the same core
            // rendering helpers. Broker transport and storage are outside this benchmark.
            let redacted = redactor.redact(&raw);
            let output = if redacted.len() > limit {
                format!(
                    "{}\n[truncated to {limit} bytes by kat0-nexus payload limits]",
                    truncate_utf8(&redacted, limit),
                )
            } else {
                redacted
            };
            frame_mcp_fixture(&output)
        }));
    }

    let line = "\x1b]0;cargo build\x07\x1b[32mCompiling example-package v0.1.0\x1b[0m\r\x1b[2K";
    let stdout = line.repeat(3 * limit / line.len() + 1);
    measurements.push(measure(
        "Terminal ANSI/CR with late stderr",
        stdout.len() + STDERR.len(),
        iterations,
        || {
            let mut output = format!("{}\n{STDERR}", truncate_utf8(&stdout, limit));
            output.truncate(truncate_utf8(&output, limit).len());
            output
        },
    ));

    let refs = tool_refs();
    let input_bytes = refs.iter().map(|reference| reference.byte_len).sum();
    let session = SessionId::new("bench-many-refs")?;
    let runtime = RuntimeId::new("codex")?;
    let builder = HandoffBuilder::new(TokenBudget::new(2048)?, true);
    let files = active_files(&session, &runtime)?;
    let file_bytes = files
        .iter()
        .map(|(touch, _)| touch.rel_path.as_str().len())
        .sum();
    let hints = workspace_hints()?;
    let hint_bytes: usize = hints.iter().map(|path| path.as_str().len()).sum();
    for (name, bytes, active_files, workspace_hints, tool_output_refs) in [
        (
            "Handoff with 72 payload refs",
            input_bytes,
            &[][..],
            &[][..],
            refs.as_slice(),
        ),
        (
            "Handoff with 128 verified file touches",
            file_bytes,
            files.as_slice(),
            &[][..],
            &[][..],
        ),
        (
            "Handoff with 16 verified workspace hints",
            hint_bytes,
            &[][..],
            hints.as_slice(),
            &[][..],
        ),
        (
            "Handoff with 128 file touches + 16 workspace hints",
            file_bytes + hint_bytes,
            files.as_slice(),
            hints.as_slice(),
            &[][..],
        ),
    ] {
        measurements.push(measure(name, bytes, iterations, || {
            builder
                .build_with_nonce(
                    HandoffInput {
                        active_files,
                        workspace_hints,
                        session_id: session.clone(),
                        target_runtime: runtime.clone(),
                        checkpoint: None,
                        events: &[],
                        tasks: &[],
                        latest_workspace: None,
                        retrieved_events: &[],
                        tool_output_refs,
                        confirmed_history_tokens: 0,
                        spilled_payload_saved_tokens: 0,
                        mcp_progressive_saved_tokens: 0,
                    },
                    &NoopCompressor,
                    BENCHMARK_NONCE,
                )
                .rendered
        }));
    }
    Ok(measurements)
}

fn active_files(
    session: &SessionId,
    runtime: &RuntimeId,
) -> Result<Vec<(SessionFileTouch, FileDiskState)>, CoreError> {
    (0..128)
        .rev()
        .map(|i| {
            Ok((
                SessionFileTouch {
                    session_id: session.clone(),
                    event_id: Some(EventId(i)),
                    turn_id: TurnId::new(format!("turn-{}", i / 8))?,
                    runtime_id: runtime.clone(),
                    rel_path: WorkspaceRelPath::new(format!("src/module_{}.rs", i % 64))?,
                    line: None,
                    touch_kind: if i % 4 == 0 {
                        FileTouchKind::Edit
                    } else {
                        FileTouchKind::Read
                    },
                    status: FileTouchOutcome::Completed,
                    created_at_ms: 0,
                },
                FileDiskState::Exists,
            ))
        })
        .collect()
}

fn workspace_hints() -> Result<Vec<WorkspaceRelPath>, CoreError> {
    (0..16)
        .map(|i| WorkspaceRelPath::new(format!("src/coaccessed_{i:02}.rs")))
        .collect()
}

fn frame_mcp_fixture(payload: &str) -> String {
    let mut framed = format_untrusted_mcp_output("benchmark", "build_report", payload);
    let nonce_attribute = " nonce=\"";
    // Fix the random frame nonce only in the benchmark so BPE counts are repeatable.
    if let Some((prefix, rest)) = framed.split_once(nonce_attribute)
        && let Some((nonce, _)) = rest.split_once('"')
    {
        let start = prefix.len() + nonce_attribute.len();
        framed.replace_range(start..start + nonce.len(), BENCHMARK_NONCE);
    }
    framed
}

fn pretty_json(size: usize, limit: usize) -> String {
    let mut json = String::with_capacity(size);
    json.push_str("{\n  \"entries\": [");
    let entry = "\n    { \"status\": \"ok\", \"file\": \"workspace/src/lib.rs\" },";
    let marker_prefix = "\n    { \"label\": \"";
    let marker_suffix = "\" },";
    let marker_offset = if size > limit {
        limit - FIXTURE_SECRET.len() / 2
    } else {
        size - 128
    };
    while json.len() + entry.len() + marker_prefix.len() <= marker_offset {
        json.push_str(entry);
    }
    json.push_str(marker_prefix);
    json.extend(std::iter::repeat_n(' ', marker_offset - json.len()));
    json.push_str(FIXTURE_SECRET);
    json.push_str(marker_suffix);
    while json.len() + entry.len() <= size - 8 {
        json.push_str(entry);
    }
    json.pop();
    json.extend(std::iter::repeat_n(' ', size - 7 - json.len()));
    json.push_str("\n  ]\n}\n");
    json
}

fn tool_refs() -> Vec<ToolOutputRef> {
    (0..72)
        .map(|index| {
            let preview = format!("Build output {index} for workspace package");
            ToolOutputRef {
                blob_hash: ContentHash::from_bytes(preview.as_bytes()),
                byte_len: preview.len(),
                preview,
            }
        })
        .collect()
}

fn measure(
    name: &str,
    input_bytes: usize,
    iterations: usize,
    mut render: impl FnMut() -> String,
) -> WorkloadMeasurement {
    let sample = render();
    let model_bytes = sample.len();
    let estimated_tokens = count_tokens(&sample);
    let cpu_start = thread_cpu_ns();
    let start = Instant::now();
    for _ in 0..iterations {
        std::hint::black_box(render());
    }
    let elapsed_ms_per_iteration = start.elapsed().as_secs_f64() * 1000.0 / iterations as f64;
    let cpu_ms_per_iteration = cpu_start
        .zip(thread_cpu_ns())
        .and_then(|(start, end)| end.checked_sub(start))
        .map(|ns| ns as f64 / 1_000_000.0 / iterations as f64);
    WorkloadMeasurement {
        name: name.to_owned(),
        input_bytes,
        model_bytes,
        estimated_tokens,
        elapsed_ms_per_iteration,
        cpu_ms_per_iteration,
        process_peak_rss_kb: read_peak_rss_kb(),
    }
}

pub(super) fn thread_cpu_ns() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        // The first field in Linux schedstat is CPU runtime in nanoseconds.
        std::fs::read_to_string("/proc/thread-self/schedstat")
            .ok()?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    }
    #[cfg(not(target_os = "linux"))]
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workloads_have_reproducible_sizes_and_token_counts() -> Result<(), CoreError> {
        let limit = PayloadLimits::default().max_tool_output_bytes;
        for size in [256 * 1024, 1024 * 1024] {
            let json = pretty_json(size, limit);
            assert_eq!(json.len(), size);
            let value: serde_json::Value = serde_json::from_str(&json)
                .map_err(|error| CoreError::InvalidConfig(error.to_string()))?;
            let entries = value["entries"].as_array();
            assert!(entries.is_some_and(|entries| entries.iter().any(|entry| {
                entry["label"]
                    .as_str()
                    .is_some_and(|label| label.trim() == FIXTURE_SECRET)
            })));
            if size > limit {
                let offset = json
                    .find(FIXTURE_SECRET)
                    .ok_or_else(|| CoreError::InvalidConfig("missing benchmark secret".into()))?;
                assert!(offset < limit && offset + FIXTURE_SECRET.len() > limit);
            }
        }
        let first = measure_workloads(1)?;
        let second = measure_workloads(2)?;
        assert_eq!(first.len(), 7);
        for (first, second) in first.iter().zip(&second) {
            assert_eq!(first.input_bytes, second.input_bytes);
            assert_eq!(first.model_bytes, second.model_bytes);
            assert_eq!(first.estimated_tokens, second.estimated_tokens);
            assert!(first.model_bytes > 0 && first.estimated_tokens > 0);
        }
        Ok(())
    }
}
