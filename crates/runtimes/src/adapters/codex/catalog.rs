// SPDX-License-Identifier: AGPL-3.0-only

//! Model and collaboration-mode catalog parsing for `codex app-server`.

use kat0_nexus_core::runtime::{ModeOption, ModelDescriptor, ReasoningOption};
use kat0_nexus_core::session::RuntimeId;
use serde_json::Value;

use crate::adapters::common::{extract_context_window, extract_string_field};

pub(super) fn parse_codex_collaboration_modes(result: &Value) -> (Vec<ModeOption>, Option<String>) {
    let entries = result
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| result.get("modes").and_then(Value::as_array))
        .or_else(|| result.as_array());

    let Some(entries) = entries else {
        return (Vec::new(), None);
    };

    let mut modes: Vec<ModeOption> = Vec::with_capacity(entries.len());
    for item in entries {
        let Some(id) = extract_string_field(item, &["mode", "id"]) else {
            continue;
        };
        if modes.iter().any(|existing| existing.id == id) {
            continue;
        }
        let label =
            extract_string_field(item, &["name", "label"]).unwrap_or_else(|| capitalize_label(&id));
        let description = extract_string_field(item, &["description"]);
        modes.push(ModeOption {
            id,
            label,
            description,
        });
    }

    if modes.is_empty() {
        return (modes, None);
    }

    // `codex app-server 0.175.0` returns `["plan", "default"]`; prefer `"default"`
    // explicitly when present so new sessions never start in Plan mode by accident.
    let default_mode = modes
        .iter()
        .find(|m| m.id == "default")
        .or_else(|| modes.first())
        .map(|m| m.id.clone());

    (modes, default_mode)
}

pub(super) fn parse_codex_models(runtime_id: &RuntimeId, result: &Value) -> Vec<ModelDescriptor> {
    let entries = result
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| result.get("models").and_then(Value::as_array))
        .or_else(|| result.as_array());

    let Some(entries) = entries else {
        return Vec::new();
    };

    let mut out = Vec::with_capacity(entries.len());
    for item in entries {
        let Some(model_id) = extract_string_field(item, &["id", "model"]) else {
            continue;
        };
        let display_name = extract_string_field(item, &["displayName", "name"])
            .unwrap_or_else(|| model_id.clone());
        let reasoning_options = parse_reasoning_options(item);
        let default_reasoning =
            extract_string_field(item, &["defaultReasoningEffort", "defaultEffort"])
                .or_else(|| reasoning_options.first().map(|opt| opt.id.clone()));
        let context_window_tokens = extract_context_window(item);

        let supports_fast = item["serviceTiers"]
            .as_array()
            .is_some_and(|tiers| tiers.iter().any(|tier| tier["id"] == "priority"))
            || item["additionalSpeedTiers"]
                .as_array()
                .is_some_and(|tiers| tiers.iter().any(|tier| tier == "fast"));
        out.push(ModelDescriptor {
            fast_mode: supports_fast.then(|| kat0_nexus_core::runtime::FastModeCapability {
                tier_id: "priority".to_owned(),
            }),
            context_window_options: Vec::new(),
            runtime_id: runtime_id.clone(),
            provider: "OpenAI".to_owned(),
            model_id,
            display_name,
            reasoning_options,
            default_reasoning,
            context_window_tokens,
        });
    }
    out
}

fn parse_reasoning_options(item: &Value) -> Vec<ReasoningOption> {
    let list = item
        .get("supportedReasoningEfforts")
        .and_then(Value::as_array)
        .or_else(|| item.get("reasoningEfforts").and_then(Value::as_array));

    let Some(list) = list else {
        return Vec::new();
    };

    let mut out = Vec::with_capacity(list.len());
    for entry in list {
        if let Some(raw) = entry.as_str() {
            out.push(ReasoningOption {
                id: raw.to_owned(),
                label: capitalize_label(raw),
                description: None,
            });
        } else if let Some(id) = extract_string_field(entry, &["reasoningEffort", "effort", "id"]) {
            let label = extract_string_field(entry, &["label", "name"])
                .unwrap_or_else(|| capitalize_label(&id));
            let description = extract_string_field(entry, &["description"]);
            out.push(ReasoningOption {
                id,
                label,
                description,
            });
        }
    }
    out
}

fn capitalize_label(raw: &str) -> String {
    let mut chars = raw.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn parse_codex_collaboration_modes_prefers_default_and_skips_null_entries() {
        // Sanitized Phase 0 Fixture C observed from `codex app-server 0.175.0`.
        let payload = json!({
            "data": [
                { "name": "Plan", "mode": "plan", "model": null, "reasoning_effort": "medium" },
                { "name": "Broken", "mode": null, "model": null, "reasoning_effort": null },
                { "name": "Default", "mode": "default", "model": null, "reasoning_effort": null },
                { "name": "Plan Dup", "mode": "plan", "model": null, "reasoning_effort": null }
            ]
        });

        let (modes, default_mode) = parse_codex_collaboration_modes(&payload);
        assert_eq!(modes.len(), 2);
        assert_eq!(modes[0].id, "plan");
        assert_eq!(modes[0].label, "Plan");
        assert_eq!(modes[1].id, "default");
        assert_eq!(modes[1].label, "Default");
        // Must explicitly prefer `"default"` even though `"plan"` is listed first.
        assert_eq!(default_mode.as_deref(), Some("default"));

        let (empty_modes, empty_default) = parse_codex_collaboration_modes(&json!({ "data": [] }));
        assert!(empty_modes.is_empty());
        assert_eq!(empty_default, None);
    }

    #[test]
    fn parse_codex_models_detects_service_tiers_and_normalizes_legacy_fast()
    -> Result<(), Box<dyn std::error::Error>> {
        let rt = RuntimeId::new("codex")?;
        let payload = json!({
            "data": [
                {
                    "id": "gpt-6.3-astra",
                    "displayName": "GPT-6.3-Astra",
                    "serviceTiers": [{"id": "priority", "name": "Fast"}],
                    "additionalSpeedTiers": ["fast"]
                },
                {
                    "id": "gpt-legacy-fast",
                    "additionalSpeedTiers": ["fast"]
                },
                {
                    "id": "gpt-standard",
                    "serviceTiers": [{"id": "flex"}]
                }
            ]
        });
        let models = parse_codex_models(&rt, &payload);
        assert_eq!(models.len(), 3);
        assert_eq!(
            models[0].fast_mode.as_ref().map(|c| c.tier_id.as_str()),
            Some("priority")
        );
        assert_eq!(
            models[1].fast_mode.as_ref().map(|c| c.tier_id.as_str()),
            Some("priority")
        );
        assert!(models[2].fast_mode.is_none());
        Ok(())
    }
}
