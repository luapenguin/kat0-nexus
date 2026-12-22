// SPDX-License-Identifier: AGPL-3.0-only

//! Zero-I/O lexical sanitization of external filesystem paths for `--debug-log`.
//!
//! Ensures paths outside registered canonical workspace roots (including
//! `file://` URIs, `~/` home paths, Windows drive paths, and `..` traversals)
//! are replaced with [`EXTERNAL_PATH_PLACEHOLDER`] before frames reach the
//! in-memory ring buffer or on-disk JSONL trace files.

use std::borrow::Cow;

/// Replacement marker emitted when an external filesystem path is scrubbed.
pub(super) const EXTERNAL_PATH_PLACEHOLDER: &str = "[EXTERNAL_PATH]";

/// Maximum number of canonical workspace roots tracked by one debug-log sink.
pub(super) const MAX_ALLOWED_ROOTS: usize = 128;

const KNOWN_UNIX_TOP_LEVEL_DIRS: &[&str] = &[
    "bin", "dev", "etc", "home", "lib", "mnt", "opt", "private", "proc", "root", "sbin", "sys",
    "tmp", "usr", "Users", "var", "Volumes",
];

/// Normalizes a candidate canonical workspace root for prefix containment checks.
///
/// Rejects empty paths, relative paths, paths containing NUL, and the filesystem
/// root `"/"` so external path redaction can never be weakened globally.
pub(super) fn normalize_allowed_root(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.contains('\0') || !raw.starts_with('/') {
        return None;
    }
    let normalized = lexically_normalize_abs_unix(raw)?;
    if normalized == "/" {
        return None;
    }
    Some(normalized)
}

/// Returns `true` when `key` identifies a JSON field whose string values represent
/// filesystem paths or URIs.
pub(super) fn is_path_field_key(key: &str) -> bool {
    matches!(
        key,
        "path"
            | "cwd"
            | "uri"
            | "file"
            | "filePath"
            | "file_path"
            | "directory"
            | "dir"
            | "root"
            | "rootUri"
            | "rootPath"
            | "roots"
            | "additionalDirectories"
            | "targetPath"
            | "sourcePath"
    )
}

/// Sanitizes a JSON string residing in a path-valued field (`path`, `cwd`, `uri`, etc.).
pub(super) fn sanitize_path_field_value<'a>(
    raw: &'a str,
    allowed_roots: &[String],
) -> Cow<'a, str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Cow::Borrowed(raw);
    }
    if let Some(uri_path) = strip_file_uri_prefix(trimmed) {
        if has_encoded_traversal(uri_path) || !is_within_allowed_roots(uri_path, allowed_roots) {
            return Cow::Borrowed(EXTERNAL_PATH_PLACEHOLDER);
        }
        return Cow::Borrowed(raw);
    }
    if trimmed.starts_with('/') {
        if is_within_allowed_roots(trimmed, allowed_roots) {
            return Cow::Borrowed(raw);
        }
        return Cow::Borrowed(EXTERNAL_PATH_PLACEHOLDER);
    }
    if trimmed == "~"
        || trimmed.starts_with("~/")
        || is_windows_drive_prefix(trimmed)
        || relative_path_escapes(trimmed)
    {
        return Cow::Borrowed(EXTERNAL_PATH_PLACEHOLDER);
    }
    sanitize_text_external_paths(raw, allowed_roots)
}

/// Scans arbitrary text (prompts, tool output, child `stderr`) and replaces any
/// external filesystem path (`/...`, `file://...`, `~/...`, `C:\...`) with
/// [`EXTERNAL_PATH_PLACEHOLDER`].
pub(super) fn sanitize_text_external_paths<'a>(
    input: &'a str,
    allowed_roots: &[String],
) -> Cow<'a, str> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out: Option<String> = None;
    let mut copied_until = 0usize;
    let mut idx = 0usize;

    while idx < len {
        // Non-ASCII bytes cannot start a URL scheme, `~/`, drive letter, or `/`.
        // Skipping them guarantees every slice index below is a UTF-8 char boundary.
        if bytes[idx] >= 0x80 {
            idx += 1;
            continue;
        }

        // 1. Check URL schemes (`file://...` vs non-file `https://...`).
        if let Some(scheme_len) = match_url_scheme_at(input, idx) {
            let token_end = scan_token_end(bytes, idx);
            let span_end = trim_trailing_sentence_punct(bytes, idx, token_end);
            let token = &input[idx..span_end];
            if input[idx..idx + scheme_len].eq_ignore_ascii_case("file")
                && let Some(uri_path) = strip_file_uri_prefix(token)
                && (has_encoded_traversal(uri_path)
                    || !is_within_allowed_roots(uri_path, allowed_roots))
            {
                push_replacement(&mut out, input, &mut copied_until, idx, span_end);
            }
            // Non-file URLs (https://, ws://, etc.) are skipped whole so their
            // URL paths are not misclassified as local filesystem paths.
            idx = token_end;
            continue;
        }

        // 2. Check home-tilde paths (`~/...`).
        if bytes[idx] == b'~'
            && idx + 1 < len
            && bytes[idx + 1] == b'/'
            && is_path_start_boundary(bytes, idx)
        {
            let token_end = scan_path_token_end(bytes, idx);
            let span_end = trim_trailing_sentence_punct(bytes, idx, token_end);
            if span_end > idx + 2 {
                push_replacement(&mut out, input, &mut copied_until, idx, span_end);
                idx = span_end;
                continue;
            }
        }

        // 3. Check Windows drive paths (`C:\...` or `C:/...`).
        if is_windows_drive_bytes(&bytes[idx..]) && is_path_start_boundary(bytes, idx) {
            let token_end = scan_path_token_end(bytes, idx + 2);
            let span_end = trim_trailing_sentence_punct(bytes, idx, token_end);
            if span_end > idx + 3 {
                push_replacement(&mut out, input, &mut copied_until, idx, span_end);
                idx = span_end;
                continue;
            }
        }

        // 4. Check absolute Unix paths (`/...`).
        if bytes[idx] == b'/' && is_path_start_boundary(bytes, idx) {
            let token_end = scan_path_token_end(bytes, idx);
            let span_end = trim_trailing_sentence_punct(bytes, idx, token_end);
            let candidate = &input[idx..span_end];
            if is_free_text_unix_path(candidate)
                && !is_within_allowed_roots(candidate, allowed_roots)
            {
                push_replacement(&mut out, input, &mut copied_until, idx, span_end);
                idx = span_end;
                continue;
            }
            idx = token_end.max(idx + 1);
            continue;
        }

        idx += 1;
    }

    match out {
        Some(mut buf) => {
            buf.push_str(&input[copied_until..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(input),
    }
}

fn push_replacement(
    out: &mut Option<String>,
    input: &str,
    copied_until: &mut usize,
    start: usize,
    end: usize,
) {
    let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
    buf.push_str(&input[*copied_until..start]);
    buf.push_str(EXTERNAL_PATH_PLACEHOLDER);
    *copied_until = end;
}

fn is_within_allowed_roots(raw_path: &str, allowed_roots: &[String]) -> bool {
    if allowed_roots.is_empty() {
        return false;
    }
    let Some(normalized) = lexically_normalize_abs_unix(raw_path) else {
        return false;
    };
    allowed_roots.iter().any(|root| {
        normalized == *root
            || normalized
                .strip_prefix(root.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

fn lexically_normalize_abs_unix(raw: &str) -> Option<String> {
    if !raw.starts_with('/') || raw.contains('\0') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for segment in raw.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                let _ = parts.pop();
            }
            normal => parts.push(normal),
        }
    }
    if parts.is_empty() {
        Some("/".to_owned())
    } else {
        let mut normalized = String::with_capacity(raw.len());
        for part in parts {
            normalized.push('/');
            normalized.push_str(part);
        }
        Some(normalized)
    }
}

fn relative_path_escapes(raw: &str) -> bool {
    let mut depth: isize = 0;
    for segment in raw.split(['/', '\\']) {
        match segment {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            }
            _ => depth += 1,
        }
    }
    false
}

fn strip_file_uri_prefix(raw: &str) -> Option<&str> {
    let prefix = raw.get(..7)?;
    if !prefix.eq_ignore_ascii_case("file://") {
        return None;
    }
    let rest = &raw[7..];
    if rest.starts_with('/') {
        Some(rest)
    } else if let Some(after_host) = rest
        .strip_prefix("localhost")
        .or_else(|| rest.strip_prefix("LOCALHOST"))
        && after_host.starts_with('/')
    {
        Some(after_host)
    } else {
        // Non-local authority (`file://other-host/share`) is always external.
        Some("")
    }
}

fn has_encoded_traversal(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c")
}

fn is_windows_drive_prefix(slice: &str) -> bool {
    is_windows_drive_bytes(slice.as_bytes())
}

fn is_windows_drive_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
}

fn is_path_start_boundary(bytes: &[u8], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = bytes[idx - 1];
    !(prev.is_ascii_alphanumeric() || matches!(prev, b'_' | b'.' | b'-' | b'/'))
}

fn match_url_scheme_at(input: &str, idx: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    if idx > 0 {
        let prev = bytes[idx - 1];
        if prev.is_ascii_alphanumeric() || matches!(prev, b'_' | b'.' | b'-' | b'+') {
            return None;
        }
    }
    if !bytes[idx].is_ascii_alphabetic() {
        return None;
    }
    let mut cur = idx + 1;
    let max_end = (idx + 16).min(bytes.len());
    while cur < max_end {
        let b = bytes[cur];
        if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
            cur += 1;
        } else {
            break;
        }
    }
    if cur + 2 < bytes.len()
        && bytes[cur] == b':'
        && bytes[cur + 1] == b'/'
        && bytes[cur + 2] == b'/'
    {
        Some(cur - idx)
    } else {
        None
    }
}

fn scan_token_end(bytes: &[u8], start: usize) -> usize {
    let mut cur = start;
    while cur < bytes.len() && !is_url_delimiter(bytes[cur]) {
        cur += 1;
    }
    cur
}

fn scan_path_token_end(bytes: &[u8], start: usize) -> usize {
    let mut cur = start;
    while cur < bytes.len() && !is_path_delimiter(bytes[cur]) {
        cur += 1;
    }
    cur
}

fn is_url_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'"' | b'\''
                | b'`'
                | b'('
                | b')'
                | b'['
                | b']'
                | b'{'
                | b'}'
                | b'<'
                | b'>'
                | b','
                | b';'
        )
}

fn is_path_delimiter(b: u8) -> bool {
    is_url_delimiter(b) || b == b':'
}

fn trim_trailing_sentence_punct(bytes: &[u8], start: usize, mut end: usize) -> usize {
    while end > start && matches!(bytes[end - 1], b'.' | b'!' | b'?') {
        end -= 1;
    }
    end
}

fn is_free_text_unix_path(candidate: &str) -> bool {
    let Some(rest) = candidate.strip_prefix('/') else {
        return false;
    };
    if rest.is_empty() || rest.starts_with('/') {
        return false;
    }
    if let Some((first, tail)) = rest.split_once('/') {
        return !first.is_empty() && !tail.is_empty();
    }
    KNOWN_UNIX_TOP_LEVEL_DIRS.contains(&rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_paths_are_scrubbed_while_workspace_and_protocol_tokens_survive() {
        let roots = vec!["/workspace/proj".to_owned()];

        assert_eq!(
            sanitize_text_external_paths("read /outside-workspace/e7-marker.rs please", &roots),
            "read [EXTERNAL_PATH] please"
        );
        assert_eq!(
            sanitize_text_external_paths("open file:///outside-workspace/e7-marker.rs.", &roots),
            "open [EXTERNAL_PATH]."
        );
        assert_eq!(
            sanitize_text_external_paths("cat ~/.ssh/id_rsa and /etc/passwd", &roots),
            "cat [EXTERNAL_PATH] and [EXTERNAL_PATH]"
        );
        assert_eq!(
            sanitize_text_external_paths(
                "escape /workspace/proj/../outside-workspace/e7-marker.rs",
                &roots
            ),
            "escape [EXTERNAL_PATH]"
        );
        assert_eq!(
            sanitize_text_external_paths("sibling /workspace/proj-other/secret.rs", &roots),
            "sibling [EXTERNAL_PATH]"
        );
        assert_eq!(
            sanitize_text_external_paths("windows C:\\Users\\alice\\secret.txt", &roots),
            "windows [EXTERNAL_PATH]"
        );
        assert_eq!(
            sanitize_text_external_paths(
                "sesión · /outside-workspace/e7-marker.rs y menú · 界",
                &roots
            ),
            "sesión · [EXTERNAL_PATH] y menú · 界"
        );

        // Allowed workspace paths, relative paths, ACP methods, slash commands, and HTTP URLs stay intact.
        assert_eq!(
            sanitize_text_external_paths("edit /workspace/proj/src/lib.rs", &roots),
            "edit /workspace/proj/src/lib.rs"
        );
        assert_eq!(
            sanitize_text_external_paths(
                "method session/prompt fs/read_text_file image/png /plan https://example.com/a/b",
                &roots
            ),
            "method session/prompt fs/read_text_file image/png /plan https://example.com/a/b"
        );
    }

    #[test]
    fn path_field_sanitizer_handles_spaces_and_parent_traversal() {
        let roots = vec!["/workspace/proj".to_owned()];
        assert_eq!(
            sanitize_path_field_value("/outside workspace/e7 marker.rs", &roots),
            EXTERNAL_PATH_PLACEHOLDER
        );
        assert_eq!(
            sanitize_path_field_value("../../outside/e7-marker.rs", &roots),
            EXTERNAL_PATH_PLACEHOLDER
        );
        assert_eq!(
            sanitize_path_field_value("/workspace/proj/src/main.rs", &roots),
            "/workspace/proj/src/main.rs"
        );
        assert_eq!(
            sanitize_path_field_value("src/main.rs", &roots),
            "src/main.rs"
        );
        assert_eq!(normalize_allowed_root("/"), None);
        assert_eq!(
            normalize_allowed_root("/workspace/proj/"),
            Some("/workspace/proj".to_owned())
        );
    }
}
