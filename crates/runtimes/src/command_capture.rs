// SPDX-License-Identifier: AGPL-3.0-only

//! Redaction and bounded retention for mediated command pipes.

use std::collections::VecDeque;
use std::io;
use std::sync::Mutex;

use kat0_nexus_core::redaction::{SecretRedactor, StreamingRedactor};
use kat0_nexus_core::text::truncate_utf8;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::mpsc;

const CHUNK_BYTES: usize = 4096;

pub(crate) async fn capture_command(
    stdout: impl AsyncRead + Unpin,
    stderr: impl AsyncRead + Unpin,
    limit: usize,
    suffix_only: bool,
    redactor: &SecretRedactor,
    chunk_tx: Option<mpsc::Sender<String>>,
) -> io::Result<(String, bool)> {
    let capture = Mutex::new(Capture {
        limit,
        head_limit: if suffix_only { 0 } else { limit / 2 },
        suffix_only,
        ..Capture::default()
    });
    tokio::try_join!(
        read_redacted_pipe(stdout, redactor, |text| {
            retain_and_forward(text, false, &capture, chunk_tx.as_ref())
        }),
        read_redacted_pipe(stderr, redactor, |text| {
            retain_and_forward(text, true, &capture, chunk_tx.as_ref())
        }),
    )?;
    Ok(capture.into_inner().map_err(io::Error::other)?.finish())
}

/// Reads UTF-8 chunks and redacts registered secrets before forwarding them.
pub(crate) async fn read_redacted_pipe<F, Fut>(
    mut pipe: impl AsyncRead + Unpin,
    redactor: &SecretRedactor,
    mut consume: F,
) -> io::Result<()>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = io::Result<()>>,
{
    let mut redactor = StreamingRedactor::new(redactor.clone());
    let mut buf = vec![0; CHUNK_BYTES + 3].into_boxed_slice();
    let mut pending = 0;
    loop {
        let n = pipe.read(&mut buf[pending..pending + CHUNK_BYTES]).await?;
        let bytes = &buf[..pending + n];
        let mut complete = bytes.len();
        let mut rest = bytes;
        // Preserve incomplete UTF-8 between reads, replacing only malformed bytes.
        while let Err(err) = std::str::from_utf8(rest) {
            let Some(invalid_len) = err.error_len() else {
                if n != 0 {
                    complete -= rest.len() - err.valid_up_to();
                }
                break;
            };
            rest = &rest[err.valid_up_to() + invalid_len..];
        }
        let text = redactor.push_chunk(&String::from_utf8_lossy(&bytes[..complete]));
        consume(text).await?;
        if n == 0 {
            return consume(redactor.finish()).await;
        }
        pending = bytes.len() - complete;
        buf.copy_within(complete..complete + pending, 0);
    }
}

async fn retain_and_forward(
    text: String,
    stderr: bool,
    capture: &Mutex<Capture>,
    tx: Option<&mpsc::Sender<String>>,
) -> io::Result<()> {
    if text.is_empty() {
        return Ok(());
    }
    let live_bytes = capture
        .lock()
        .map_err(|_| io::Error::other("command capture poisoned"))?
        .push(&text, stderr, tx.is_some());
    if let Some(tx) = tx
        && live_bytes > 0
    {
        let _ = tx.send(text[..live_bytes].to_owned()).await;
    }
    Ok(())
}

#[derive(Default)]
struct Capture {
    limit: usize,
    head_limit: usize,
    suffix_only: bool,
    head_closed: bool,
    stdout_head: VecDeque<u8>,
    stdout_tail: VecDeque<u8>,
    stderr: VecDeque<u8>,
    total: usize,
    stderr_seen: usize,
    live_bytes: usize,
}

impl Capture {
    fn push(&mut self, text: &str, stderr: bool, live: bool) -> usize {
        self.total = self.total.saturating_add(text.len());
        if stderr {
            self.stderr_seen = self.stderr_seen.saturating_add(text.len());
            self.reserve_stderr(self.stderr_seen.min(self.limit));
            push_suffix(&mut self.stderr, text, self.limit);
        } else {
            let room = self.limit - self.stderr_seen.min(self.limit);
            let head_room = room
                .min(self.head_limit)
                .saturating_sub(self.stdout_head.len());
            let head = if self.head_closed {
                ""
            } else {
                truncate_utf8(text, head_room)
            };
            self.head_closed |= head.len() < text.len();
            extend(
                &mut self.stdout_head,
                head.as_bytes(),
                room.min(self.head_limit),
            );
            push_suffix(
                &mut self.stdout_tail,
                &text[head.len()..],
                room - self.stdout_head.len(),
            );
        }
        if !live {
            return 0;
        }
        let bytes = truncate_utf8(text, self.limit - self.live_bytes).len();
        self.live_bytes = if bytes < text.len() {
            self.limit
        } else {
            self.live_bytes + bytes
        };
        bytes
    }

    fn reserve_stderr(&mut self, stderr_len: usize) {
        let room = self.limit - stderr_len;
        let head_room = room - self.stdout_tail.len().min(room / 2);
        if self.stdout_head.len() > head_room {
            self.head_closed = true;
            keep_prefix(&mut self.stdout_head, head_room);
        }
        let tail_room = room - self.stdout_head.len();
        keep_suffix(&mut self.stdout_tail, tail_room);
        // Return capacity displaced by stderr. Round growth and shrinkage to
        // chunks to avoid reallocating for each short pipe read.
        let slack = allocation_slack(self.limit);
        let head_capacity = if self.head_closed {
            self.stdout_head.len()
        } else {
            self.head_limit.min(room)
        };
        shrink(&mut self.stdout_head, head_capacity, slack);
        shrink(&mut self.stdout_tail, tail_room, slack);
    }

    fn finish(mut self) -> (String, bool) {
        let requested_separator = self.stderr_seen > 0
            && self
                .stdout_tail
                .back()
                .or(self.stdout_head.back())
                .is_some_and(|last| *last != b'\n');
        let separator = requested_separator && self.stderr_seen < self.limit;
        if separator {
            self.reserve_stderr(self.stderr.len() + 1);
        }
        let omitted = |capture: &Self| {
            capture.total
                - capture.stdout_head.len()
                - capture.stdout_tail.len()
                - capture.stderr.len()
        };
        let truncated = omitted(&self) > 0;
        let mut marker = String::new();
        if truncated && !self.suffix_only {
            // Confirm that even the widest possible omission count fits before
            // trimming retained buffers, keeping at least one byte of output.
            let worst_marker_len = format!("[… {} bytes omitted …]", self.total).len();
            let marker_fits = if self.stderr.is_empty() || self.stderr_seen > self.stderr.len() {
                worst_marker_len < self.limit
            } else {
                self.stderr.len() + usize::from(separator) + worst_marker_len <= self.limit
            };
            if marker_fits {
                loop {
                    let candidate = format!("[… {} bytes omitted …]", omitted(&self));
                    let reserved = self.stderr.len() + usize::from(separator) + candidate.len();
                    if reserved > self.limit {
                        if self.stderr_seen <= self.stderr.len() {
                            break;
                        }
                        // A clipped diagnostic keeps its latest bytes after the marker.
                        keep_suffix(&mut self.stderr, self.limit - candidate.len());
                    } else if self.stdout_head.len() + self.stdout_tail.len()
                        > self.limit - reserved
                    {
                        self.reserve_stderr(reserved);
                    } else {
                        marker = candidate;
                        break;
                    }
                }
            }
        }
        let mut output = String::with_capacity(
            self.stdout_head.len()
                + self.stdout_tail.len()
                + self.stderr.len()
                + marker.len()
                + usize::from(separator),
        );
        append(&mut output, self.stdout_head);
        output.push_str(&marker);
        append(&mut output, self.stdout_tail);
        if separator && !output.is_empty() && !output.ends_with('\n') {
            output.push('\n');
        }
        append(&mut output, self.stderr);
        (output, truncated)
    }
}

fn append(out: &mut String, mut bytes: VecDeque<u8>) {
    out.push_str(&String::from_utf8_lossy(bytes.make_contiguous()));
}

fn keep_prefix(bytes: &mut VecDeque<u8>, limit: usize) {
    let mut end = limit.min(bytes.len());
    while bytes.get(end).is_some_and(|byte| continuation(*byte)) {
        end -= 1;
    }
    bytes.truncate(end);
}

fn keep_suffix(bytes: &mut VecDeque<u8>, limit: usize) {
    let mut start = bytes.len().saturating_sub(limit);
    while bytes.get(start).is_some_and(|byte| continuation(*byte)) {
        start += 1;
    }
    bytes.drain(..start);
}

/// Retains the latest complete UTF-8 characters within the byte limit.
pub(crate) fn push_suffix(bytes: &mut VecDeque<u8>, text: &str, limit: usize) {
    let mut start = text.len().saturating_sub(limit);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    if start > 0 {
        // The skipped bytes belong to this chunk, so any older data is
        // separated from the retained suffix by an omission.
        bytes.clear();
    }
    let text = &text[start..];
    keep_suffix(bytes, limit - text.len());
    extend(bytes, text.as_bytes(), limit);
}

fn continuation(byte: u8) -> bool {
    byte & 0b1100_0000 == 0b1000_0000
}

fn extend(bytes: &mut VecDeque<u8>, text: &[u8], limit: usize) {
    let needed = bytes.len() + text.len();
    if needed > bytes.capacity() {
        let target = needed
            .max(CHUNK_BYTES)
            .max(bytes.capacity().saturating_mul(2))
            .min(needed.saturating_add(allocation_slack(limit)))
            .min(limit);
        bytes.reserve_exact(target - bytes.len());
    }
    bytes.extend(text);
}

fn allocation_slack(limit: usize) -> usize {
    64.max(limit / 16)
}

fn shrink(bytes: &mut VecDeque<u8>, limit: usize, slack: usize) {
    if bytes.capacity().saturating_sub(limit) >= slack {
        bytes.shrink_to(limit);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn suffix_is_utf8_safe_and_secrets_are_redacted_across_reads() -> io::Result<()> {
        let mut redactor = SecretRedactor::new();
        redactor.register("秘密-synthetic-token".to_owned().into());
        // The first character of the secret crosses the fixed read boundary.
        let stdout = format!("{}秘密-synthetic-tokenZé界", "x".repeat(CHUNK_BYTES - 1));
        for (limit, expected) in [(0, ""), (4, "界"), (16, "[REDACTED]Zé界")] {
            let (output, truncated) = capture_command(
                stdout.as_bytes(),
                tokio::io::empty(),
                limit,
                true,
                &redactor,
                None,
            )
            .await?;
            assert!(truncated);
            assert_eq!(output, expected);
        }
        let (output, truncated) = capture_command(
            "é界".as_bytes(),
            tokio::io::empty(),
            5,
            true,
            &redactor,
            None,
        )
        .await?;
        assert_eq!(output, "é界");
        assert!(!truncated);
        Ok(())
    }

    #[test]
    fn capture_reuses_the_stdout_budget_for_stderr() {
        let limit = 256 * 1024;
        let mut capture = Capture {
            limit,
            head_limit: limit / 2,
            ..Capture::default()
        };
        let chunk = "x".repeat(CHUNK_BYTES);
        for stderr in [false, true] {
            for _ in 0..(3 * limit / CHUNK_BYTES) {
                capture.push(&chunk, stderr, false);
                let capacity = capture.stdout_head.capacity()
                    + capture.stdout_tail.capacity()
                    + capture.stderr.capacity();
                assert!(
                    capacity <= limit + 3 * allocation_slack(limit),
                    "capture allocated {capacity} bytes for a {limit}-byte budget",
                );
            }
        }
        let (output, truncated) = capture.finish();
        assert!(truncated);
        assert!(output.starts_with("[… "));
        assert_eq!(output.len(), limit);
    }

    #[tokio::test]
    async fn small_budgets_never_wipe_output_or_emit_orphan_separator() -> io::Result<()> {
        let redactor = SecretRedactor::new();
        let payload = "x".repeat(100);
        // Budget 26 matches "[… 74 bytes omitted …]" while the post-trim marker
        // "[… 100 bytes omitted …]" needs 27 bytes; retain output instead of returning empty.
        for limit in [26, 27] {
            let (out_stdout, trunc_stdout) = capture_command(
                payload.as_bytes(),
                tokio::io::empty(),
                limit,
                false,
                &redactor,
                None,
            )
            .await?;
            assert!(trunc_stdout);
            assert_eq!(out_stdout.len(), limit);
            assert_eq!(out_stdout, "x".repeat(limit));

            let (out_stderr, trunc_stderr) = capture_command(
                tokio::io::empty(),
                payload.as_bytes(),
                limit,
                false,
                &redactor,
                None,
            )
            .await?;
            assert!(trunc_stderr);
            assert_eq!(out_stderr.len(), limit);
            assert_eq!(out_stderr, "x".repeat(limit));
        }

        // When stderr leaves only 1 byte and stdout is displaced, do not prepend a stray '\n'.
        let (out_sep, trunc_sep) = capture_command(
            b"abcd".as_slice(),
            b"xyz".as_slice(),
            4,
            false,
            &redactor,
            None,
        )
        .await?;
        assert!(trunc_sep);
        assert_eq!(out_sep, "xyz");
        Ok(())
    }
}
