// SPDX-License-Identifier: AGPL-3.0-only

//! Deterministic Unicode confusable and Trojan Source guard for permission
//! prompts, paths, commands, and hostnames (Layer 0, zero I/O).
//!
//! Defends against visual prompt injection in escalation dialogs:
//! - Hard-denies bidirectional override/isolate controls (Trojan Source) and
//!   invisible/zero-width formatting characters.
//! - Flags mixed-script homoglyphs (Latin + Cyrillic/Greek in the same token)
//!   and Punycode (`xn--`) labels with explicit `U+XXXX` code points.

/// Outcome severity produced by [`audit_text_for_confusables`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnicodeAuditSeverity {
    /// No suspicious Unicode patterns detected.
    Clean,
    /// Visual spoofing risk detected (homoglyph script mix or Punycode);
    /// requires explicit warning with code points before approval.
    Warn,
    /// Hard-denied Trojan Source bidi control or invisible/zero-width character.
    Denied,
}

/// Category of suspicious Unicode finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnicodeAuditKind {
    /// Bidirectional override, embedding, or isolate control (Trojan Source).
    BidiControl,
    /// Zero-width, soft-hyphen, variation selector, or tag character.
    InvisibleOrZeroWidth,
    /// C0/C1 control, ANSI ESC (`0x1B`), DEL (`0x7F`), or Unicode line/paragraph separator (`U+2028`/`U+2029`).
    ControlCharacter,
    /// Confusable cross-script mixing (e.g., Latin + Cyrillic or Latin + Greek)
    /// inside the same identifier/path segment.
    MixedScriptConfusable,
    /// Internationalized domain label encoded with Punycode (`xn--`).
    PunycodeLabel,
}

/// Individual finding returned by [`audit_text_for_confusables`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnicodeAuditFinding {
    /// Classification of the suspicious pattern.
    pub kind: UnicodeAuditKind,
    /// Relevant Unicode scalar values (`U+XXXX`) for operator visibility.
    pub code_points: Vec<u32>,
    /// Short, deterministic explanation without leaking unrelated context.
    pub detail: String,
}

/// Complete audit report produced by [`audit_text_for_confusables`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnicodeAuditReport {
    /// Highest severity observed across all findings.
    pub severity: UnicodeAuditSeverity,
    /// Ordered, deduplicated findings.
    pub findings: Vec<UnicodeAuditFinding>,
}

impl UnicodeAuditReport {
    /// Returns `true` when the input must be denied unconditionally.
    #[must_use]
    pub const fn is_denied(&self) -> bool {
        matches!(self.severity, UnicodeAuditSeverity::Denied)
    }

    /// Returns `true` when explicit user warning with code points is required.
    #[must_use]
    pub const fn has_warnings(&self) -> bool {
        matches!(self.severity, UnicodeAuditSeverity::Warn)
    }

    /// Formats a concise warning banner listing detected `U+XXXX` code points.
    #[must_use]
    pub fn format_banner(&self) -> Option<String> {
        if self.findings.is_empty() {
            return None;
        }
        let mut parts = Vec::with_capacity(self.findings.len());
        for finding in &self.findings {
            let cps: Vec<String> = finding
                .code_points
                .iter()
                .map(|cp| format!("U+{cp:04X}"))
                .collect();
            if cps.is_empty() {
                parts.push(finding.detail.clone());
            } else {
                parts.push(format!("{} [{}]", finding.detail, cps.join(", ")));
            }
        }
        Some(format!("Unicode security check: {}", parts.join("; ")))
    }
}

/// Inspects `input` (file paths, commands, arguments, or hostnames) for
/// Trojan Source bidi controls, invisible/zero-width spoofing characters,
/// mixed-script homoglyphs, and Punycode labels.
#[must_use]
pub fn audit_text_for_confusables(input: &str) -> UnicodeAuditReport {
    audit_text(input, is_disallowed_control_char)
}

fn audit_text(input: &str, disallowed_control: fn(char) -> bool) -> UnicodeAuditReport {
    let mut severity = UnicodeAuditSeverity::Clean;
    let mut findings = Vec::new();
    let mut bidi_points = Vec::new();
    let mut invisible_points = Vec::new();
    let mut control_points = Vec::new();

    for ch in input.chars() {
        let cp = ch as u32;
        if is_bidi_control(ch) {
            push_unique(&mut bidi_points, cp);
        } else if is_invisible_or_zero_width(ch) {
            push_unique(&mut invisible_points, cp);
        } else if disallowed_control(ch) {
            push_unique(&mut control_points, cp);
        }
    }

    if !bidi_points.is_empty() {
        severity = UnicodeAuditSeverity::Denied;
        findings.push(UnicodeAuditFinding {
            kind: UnicodeAuditKind::BidiControl,
            code_points: bidi_points,
            detail: "bidirectional control character detected (Trojan Source risk)".to_owned(),
        });
    }

    if !invisible_points.is_empty() {
        severity = UnicodeAuditSeverity::Denied;
        findings.push(UnicodeAuditFinding {
            kind: UnicodeAuditKind::InvisibleOrZeroWidth,
            code_points: invisible_points,
            detail: "invisible or zero-width character detected".to_owned(),
        });
    }

    if !control_points.is_empty() {
        severity = UnicodeAuditSeverity::Denied;
        findings.push(UnicodeAuditFinding {
            kind: UnicodeAuditKind::ControlCharacter,
            code_points: control_points,
            detail: "disallowed control or line-separator character detected".to_owned(),
        });
    }

    let mut mixed_points = Vec::new();
    let mut saw_punycode = false;

    for token in input.split(|ch: char| {
        ch.is_whitespace()
            || matches!(
                ch,
                '/' | '\\' | ':' | '.' | '_' | '=' | '?' | '&' | ',' | ';' | '\'' | '"' | '@'
            )
    }) {
        if token.is_empty() {
            continue;
        }
        if token
            .as_bytes()
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"xn--"))
        {
            saw_punycode = true;
        }

        let mut has_latin = false;
        let mut non_latin_confusables = Vec::new();
        for ch in token.chars() {
            if is_latin_letter(ch) {
                has_latin = true;
            } else if is_cyrillic_or_greek_letter(ch) {
                push_unique(&mut non_latin_confusables, ch as u32);
            }
        }
        if has_latin && !non_latin_confusables.is_empty() {
            for cp in non_latin_confusables {
                push_unique(&mut mixed_points, cp);
            }
        }
    }

    if !mixed_points.is_empty() {
        if severity < UnicodeAuditSeverity::Warn {
            severity = UnicodeAuditSeverity::Warn;
        }
        findings.push(UnicodeAuditFinding {
            kind: UnicodeAuditKind::MixedScriptConfusable,
            code_points: mixed_points,
            detail: "mixed Latin and Cyrillic/Greek homoglyph characters in identifier".to_owned(),
        });
    }

    if saw_punycode {
        if severity < UnicodeAuditSeverity::Warn {
            severity = UnicodeAuditSeverity::Warn;
        }
        findings.push(UnicodeAuditFinding {
            kind: UnicodeAuditKind::PunycodeLabel,
            code_points: Vec::new(),
            detail: "Punycode label ('xn--') detected".to_owned(),
        });
    }

    UnicodeAuditReport { severity, findings }
}

/// Combines multiple text fragments (e.g. command + separated args) into a
/// single [`UnicodeAuditReport`] preserving the highest severity.
#[must_use]
pub fn audit_segments_for_confusables<'a>(
    segments: impl IntoIterator<Item = &'a str>,
) -> UnicodeAuditReport {
    audit_segments(segments, is_disallowed_control_char)
}

/// Audits terminal command segments, allowing ASCII newline and tab as shell whitespace.
#[must_use]
pub fn audit_command_segments_for_confusables<'a>(
    segments: impl IntoIterator<Item = &'a str>,
) -> UnicodeAuditReport {
    audit_segments(segments, is_disallowed_command_control_char)
}

fn is_disallowed_command_control_char(ch: char) -> bool {
    !matches!(ch, '\n' | '\t') && is_disallowed_control_char(ch)
}

fn audit_segments<'a>(
    segments: impl IntoIterator<Item = &'a str>,
    disallowed_control: fn(char) -> bool,
) -> UnicodeAuditReport {
    let mut combined_severity = UnicodeAuditSeverity::Clean;
    let mut combined_findings = Vec::new();
    for seg in segments {
        let report = audit_text(seg, disallowed_control);
        if report.severity > combined_severity {
            combined_severity = report.severity;
        }
        for finding in report.findings {
            if !combined_findings.contains(&finding) {
                combined_findings.push(finding);
            }
        }
    }
    UnicodeAuditReport {
        severity: combined_severity,
        findings: combined_findings,
    }
}

fn push_unique(target: &mut Vec<u32>, value: u32) {
    if !target.contains(&value) {
        target.push(value);
    }
}

/// Escapes control characters and Unicode line/paragraph separators for safe
/// single-line rendering in approval prompt titles.
#[must_use]
pub fn escape_for_prompt_title(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if is_disallowed_control_char(ch) || is_bidi_control(ch) || is_invisible_or_zero_width(ch) {
            out.push_str(&format!("\\u{{{:04X}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

const fn is_disallowed_control_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x0000..=0x001F | 0x007F..=0x009F | 0x2028..=0x2029
    )
}

const fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch as u32,
        0x061C | 0x200E..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069
    )
}

const fn is_invisible_or_zero_width(ch: char) -> bool {
    matches!(
        ch as u32,
        0x00AD
            | 0x034F
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180E
            | 0x200B..=0x200D
            | 0x2060..=0x2064
            | 0x3164
            | 0xFE00..=0xFE0F
            | 0xFEFF
            | 0xFFA0
            | 0xE0000..=0xE007F
            | 0xE0100..=0xE01EF
    )
}

const fn is_latin_letter(ch: char) -> bool {
    ch.is_ascii_alphabetic()
        || matches!(
            ch as u32,
            0x00C0..=0x00D6 | 0x00D8..=0x00F6 | 0x00F8..=0x024F | 0x1E00..=0x1EFF
        )
}

const fn is_cyrillic_or_greek_letter(ch: char) -> bool {
    matches!(
        ch as u32,
        0x0370..=0x03FF | 0x0400..=0x052F | 0x1F00..=0x1FFF
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_paths_and_legitimate_non_ascii_pass() {
        for sample in [
            "/workspace/src/main.rs",
            "/workspace/docs/diseño-técnico.md",
            "cargo test --workspace",
            "/workspace/документ/файл.txt",
            "/workspace/日本語/テスト.rs",
        ] {
            let report = audit_text_for_confusables(sample);
            assert_eq!(
                report.severity,
                UnicodeAuditSeverity::Clean,
                "unexpected warning/denial on clean input '{sample}': {:?}",
                report.findings
            );
            assert!(report.format_banner().is_none());
        }
    }

    #[test]
    fn trojan_source_bidi_controls_are_hard_denied() {
        let spoofed = "/workspace/src/safe\u{202E}gpj.sh";
        let report = audit_text_for_confusables(spoofed);
        assert!(report.is_denied());
        assert_eq!(report.findings[0].kind, UnicodeAuditKind::BidiControl);
        assert_eq!(report.findings[0].code_points, vec![0x202E]);
        assert!(report.format_banner().is_some_and(|b| b.contains("U+202E")));
    }

    #[test]
    fn zero_width_and_invisible_characters_are_hard_denied() {
        for ch in ['\u{200B}', '\u{200D}', '\u{FEFF}', '\u{00AD}'] {
            let input = format!("/workspace/sr{ch}c/lib.rs");
            let report = audit_text_for_confusables(&input);
            assert!(
                report.is_denied(),
                "expected denial for U+{:04X}",
                ch as u32
            );
            assert_eq!(
                report.findings[0].kind,
                UnicodeAuditKind::InvisibleOrZeroWidth
            );
        }
    }

    #[test]
    fn mixed_latin_cyrillic_or_greek_homoglyphs_warn_with_code_points() {
        // Cyrillic small letter 'а' (U+0430) inside Latin path segment.
        let spoofed_path = "/workspace/src/m\u{0430}in.rs";
        let report = audit_text_for_confusables(spoofed_path);
        assert!(report.has_warnings());
        assert!(!report.is_denied());
        assert_eq!(
            report.findings[0].kind,
            UnicodeAuditKind::MixedScriptConfusable
        );
        assert_eq!(report.findings[0].code_points, vec![0x0430]);
        assert!(report.format_banner().is_some_and(|b| b.contains("U+0430")));

        // Greek small letter omicron 'ο' (U+03BF) inside Latin hostname.
        let greek_host = "github.c\u{03BF}m";
        let greek_report = audit_text_for_confusables(greek_host);
        assert!(greek_report.has_warnings());
        assert_eq!(greek_report.findings[0].code_points, vec![0x03BF]);
    }

    #[test]
    fn punycode_labels_emit_warning() {
        let report = audit_text_for_confusables("https://xn--pple-43d.com/install.sh");
        assert!(report.has_warnings());
        assert_eq!(report.findings[0].kind, UnicodeAuditKind::PunycodeLabel);
    }

    #[test]
    fn segments_audit_aggregates_highest_severity() {
        let report =
            audit_segments_for_confusables(["curl", "https://xn--pple-43d.com", "file\u{202E}txt"]);
        assert!(report.is_denied());
        assert!(report.findings.len() >= 2);
    }

    #[test]
    fn command_audit_permits_only_linefeed_and_tab_as_control_characters() {
        let heredoc = "cat <<EOF\n\tline\nEOF";
        assert!(!audit_command_segments_for_confusables([heredoc]).is_denied());
        assert!(audit_text_for_confusables(heredoc).is_denied());
        assert!(!escape_for_prompt_title(heredoc).contains(['\n', '\t']));

        for ch in [
            '\0', '\x1b', '\r', '\x7f', '\u{0085}', '\u{2028}', '\u{2029}', '\u{202e}', '\u{200b}',
        ] {
            let argument = format!("one{ch}two");
            assert!(audit_command_segments_for_confusables(["cat", &argument]).is_denied());
        }
    }

    #[test]
    fn stage1_control_characters_and_line_separators_are_hard_denied_and_escaped() {
        for ch in [
            '\x1b', '\n', '\r', '\x7f', '\u{0085}', '\u{2028}', '\u{2029}',
        ] {
            let input = format!("safe{ch}hidden");
            let report = audit_text_for_confusables(&input);
            assert!(
                report.is_denied(),
                "expected control character U+{:04X} to be hard-denied",
                ch as u32
            );
            assert_eq!(report.findings[0].kind, UnicodeAuditKind::ControlCharacter);
            let escaped = escape_for_prompt_title(&input);
            assert!(!escaped.contains(ch));
            assert!(escaped.contains(&format!("\\u{{{:04X}}}", ch as u32)));
        }
    }
}
