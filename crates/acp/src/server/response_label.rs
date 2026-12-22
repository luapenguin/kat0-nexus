// SPDX-License-Identifier: AGPL-3.0-only

//! Agent and model label shown at the top of each reply.
//!
//! The label only exists in the updates sent to the client. It must never reach
//! `session_events`, handoffs, or the context sent to a runtime.

use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use kat0_nexus_core::redaction::SecretRedactor;
use kat0_nexus_core::session::RuntimeId;
use kat0_nexus_core::text::truncate_utf8;
use kat0_nexus_core::unicode::escape_for_prompt_title;
use kat0_nexus_runtimes::UnifiedCatalog;

use crate::config_options::{capitalize_runtime, runtime_catalog_for};

/// Maximum UTF-8 bytes of each name in the label, before Markdown escaping.
const MAX_NAME_BYTES: usize = 80;

/// Formats the label and the blank line that separates it from the reply.
///
/// The model is shown by its catalog display name, or by `model_id` when the
/// catalog no longer lists it. Without a known model only the agent is shown.
pub(super) fn format_response_label(
    catalog: &UnifiedCatalog,
    runtime_id: &RuntimeId,
    model_id: Option<&str>,
    redactor: &SecretRedactor,
) -> String {
    let agent = sanitize_name(&capitalize_runtime(runtime_id.as_str()), redactor);
    let model = model_id.and_then(|model_id| {
        runtime_catalog_for(catalog, runtime_id)
            .and_then(|runtime| runtime.models.iter().find(|m| m.model_id == model_id))
            .map(|model| sanitize_name(&model.display_name, redactor))
            .filter(|name| !name.is_empty())
            .or_else(|| Some(sanitize_name(model_id, redactor)))
            .filter(|name| !name.is_empty())
    });
    match model {
        Some(model) => format!("**{agent} · {model}**\n\n"),
        None => format!("**{agent}**\n\n"),
    }
}

/// Reduces an untrusted name to one bounded line that Markdown renders literally.
fn sanitize_name(raw: &str, redactor: &SecretRedactor) -> String {
    let redacted = redactor.redact(raw);
    let single_line = redacted.split_whitespace().collect::<Vec<_>>().join(" ");
    let printable = escape_for_prompt_title(&single_line);
    let bounded = truncate_utf8(&printable, MAX_NAME_BYTES).trim_end();
    let mut name = String::with_capacity(bounded.len());
    for ch in bounded.chars() {
        if matches!(
            ch,
            '\\' | '`' | '*' | '_' | '~' | '[' | ']' | '<' | '>' | '&' | '$' | '|'
        ) {
            name.push('\\');
        }
        name.push(ch);
    }
    name
}

/// Returns `true` when `text` shows something to the user.
pub(super) fn has_visible_text(text: &str) -> bool {
    !text.trim().is_empty()
}

/// Label of a turn that has not been shown yet.
///
/// Clones share their state, so the label is shown once per turn even when the
/// turn is retried on a new native session.
#[derive(Debug, Clone, Default)]
pub(super) struct PendingLabel(Arc<StdMutex<Option<String>>>);

impl PendingLabel {
    pub(super) fn new(label: String) -> Self {
        Self(Arc::new(StdMutex::new(Some(label))))
    }

    pub(super) fn is_pending(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Returns the label the first time, and `None` afterwards.
    pub(super) fn take(&self) -> Option<String> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

#[cfg(test)]
mod tests {
    use kat0_nexus_core::error::CoreError;
    use kat0_nexus_core::runtime::{ModelDescriptor, RuntimeCapabilities, RuntimeCatalog};
    use kat0_nexus_runtimes::RuntimeCatalogEntry;
    use secrecy::SecretString;

    use super::*;

    fn label(display_name: &str, model_id: Option<&str>) -> Result<String, CoreError> {
        let runtime_id = RuntimeId::new("codex")?;
        let catalog = UnifiedCatalog {
            runtimes: vec![RuntimeCatalogEntry {
                catalog: RuntimeCatalog {
                    catalog_format: kat0_nexus_core::runtime::CURRENT_CATALOG_FORMAT,
                    runtime_id: runtime_id.clone(),
                    binary_version: "1".to_owned(),
                    capabilities: RuntimeCapabilities {
                        load_session: true,
                        resume_session: true,
                        reasoning_options: false,
                        mcp_injection: false,
                    },
                    models: vec![ModelDescriptor {
                        fast_mode: None,
                        context_window_options: Vec::new(),
                        runtime_id: runtime_id.clone(),
                        provider: "OpenAI".to_owned(),
                        model_id: "known".to_owned(),
                        display_name: display_name.to_owned(),
                        reasoning_options: Vec::new(),
                        default_reasoning: None,
                        context_window_tokens: None,
                    }],
                    modes: Vec::new(),
                    default_mode: None,
                    discovered_at_ms: 0,
                },
                from_cache: false,
            }],
            failures: Vec::new(),
        };
        let mut redactor = SecretRedactor::new();
        redactor.register(SecretString::from("sk-label-secret-4711".to_owned()));
        Ok(format_response_label(
            &catalog,
            &runtime_id,
            model_id,
            &redactor,
        ))
    }

    #[test]
    fn label_prefers_the_display_name_and_falls_back_to_known_data() -> Result<(), CoreError> {
        for (display_name, model_id, expected) in [
            (
                "GPT-5.3 Codex",
                Some("known"),
                "**Codex · GPT-5.3 Codex**\n\n",
            ),
            (" \n", Some("known"), "**Codex · known**\n\n"),
            (
                "GPT-5.3 Codex",
                Some("retired-1"),
                "**Codex · retired-1**\n\n",
            ),
            ("GPT-5.3 Codex", Some(" "), "**Codex**\n\n"),
            ("GPT-5.3 Codex", None, "**Codex**\n\n"),
        ] {
            assert_eq!(label(display_name, model_id)?, expected);
        }
        Ok(())
    }

    #[test]
    fn untrusted_names_stay_on_one_literal_bounded_line() -> Result<(), CoreError> {
        assert_eq!(
            label("x**\n\n# Title\u{2028}[a](b) `c` <i>", Some("known"))?,
            "**Codex · x\\*\\* # Title \\[a\\](b) \\`c\\` \\<i\\>**\n\n"
        );
        let bidi = label("a\u{202E}b", Some("known"))?;
        assert!(!bidi.contains('\u{202E}'));
        assert!(!label("sk-label-secret-4711", Some("known"))?.contains("4711"));

        let long = label(&"ñ*".repeat(10_000), Some("known"))?;
        assert!(long.len() <= MAX_NAME_BYTES * 2 + "**Codex · **\n\n".len());
        assert!(long.ends_with("**\n\n"));
        // Truncation must not leave a space that would break the closing `**`.
        let spaced = label(&format!("{} tail", "a".repeat(79)), Some("known"))?;
        assert_eq!(spaced, format!("**Codex · {}**\n\n", "a".repeat(79)));
        Ok(())
    }

    #[test]
    fn clones_show_the_label_only_once() {
        let first_attempt = PendingLabel::new("label".to_owned());
        let retry = first_attempt.clone();
        assert!(retry.is_pending());
        assert_eq!(first_attempt.take().as_deref(), Some("label"));
        assert!(!retry.is_pending());
        assert_eq!(retry.take(), None);
        assert!(!PendingLabel::default().is_pending());
    }
}
