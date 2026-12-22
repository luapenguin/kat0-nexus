// SPDX-License-Identifier: AGPL-3.0-only

//! Capability, model, reasoning, and mode discovery parsers for ACP v1 runtimes.

use agent_client_protocol::v1::schema::{
    InitializeResponse, NewSessionResponse, SessionConfigKind, SessionConfigOption,
    SessionConfigOptionCategory, SessionConfigSelectOptions,
};
use kat0_nexus_core::runtime::{ModeOption, ModelDescriptor, ReasoningOption, RuntimeCapabilities};
use kat0_nexus_core::session::RuntimeId;
use serde_json::Value;

use crate::adapters::common::{extract_context_window, extract_context_window_from_map};

pub(super) fn parse_init_capabilities(raw: &Value) -> RuntimeCapabilities {
    if let Ok(parsed) = serde_json::from_value::<InitializeResponse>(raw.clone()) {
        return RuntimeCapabilities {
            load_session: parsed.agent_capabilities.load_session,
            resume_session: false,
            reasoning_options: false,
            // ACP v1 mandates STDIO mcpServers and optionally advertises HTTP mcpCapabilities.
            mcp_injection: true,
        };
    }

    let caps = raw.get("agentCapabilities");
    let load_session = caps
        .and_then(|c| c.get("loadSession"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let resume_session = caps
        .and_then(|c| c.get("sessionCapabilities"))
        .and_then(|s| s.get("resume"))
        .is_some();
    let mcp_http = caps
        .and_then(|c| c.get("mcpCapabilities"))
        .and_then(|m| m.get("http"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    RuntimeCapabilities {
        load_session,
        resume_session,
        reasoning_options: false,
        mcp_injection: mcp_http,
    }
}

pub(super) fn parse_acp_session_models(
    runtime_id: &RuntimeId,
    raw: &Value,
) -> (Vec<ModelDescriptor>, Option<String>) {
    let mut models = Vec::new();
    let mut reasoning_options = Vec::new();
    let mut default_reasoning = None;
    let mut reasoning_config_id = None;

    if let Ok(parsed) = serde_json::from_value::<NewSessionResponse>(raw.clone())
        && let Some(options) = parsed.config_options
    {
        for opt in &options {
            if is_reasoning_option(opt) {
                reasoning_config_id = Some(opt.id.0.to_string());
                extract_reasoning_from_config_option(
                    opt,
                    &mut reasoning_options,
                    &mut default_reasoning,
                );
            }
        }
        for opt in &options {
            if is_model_option(opt) {
                extract_models_from_config_option(
                    runtime_id,
                    opt,
                    &reasoning_options,
                    default_reasoning.as_deref(),
                    &mut models,
                );
            }
        }
    }

    // Fallback: some ACP servers expose a top-level `models.availableModels` array.
    if models.is_empty()
        && let Some(avail) = raw
            .get("models")
            .and_then(|m| m.get("availableModels"))
            .and_then(Value::as_array)
    {
        for item in avail {
            let Some(model_id) = item
                .get("modelId")
                .or_else(|| item.get("id"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let display_name = item
                .get("name")
                .or_else(|| item.get("displayName"))
                .and_then(Value::as_str)
                .unwrap_or(model_id)
                .to_owned();
            models.push(ModelDescriptor {
                fast_mode: None,
                context_window_options: Vec::new(),
                runtime_id: runtime_id.clone(),
                provider: infer_provider(runtime_id.as_str(), model_id, None),
                model_id: model_id.to_owned(),
                display_name,
                reasoning_options: reasoning_options.clone(),
                default_reasoning: default_reasoning.clone(),
                context_window_tokens: extract_context_window(item),
            });
        }
    }

    (models, reasoning_config_id)
}

pub(super) fn is_model_option(opt: &SessionConfigOption) -> bool {
    matches!(opt.category, Some(SessionConfigOptionCategory::Model))
        || opt.id.0.eq_ignore_ascii_case("model")
}

pub(super) fn is_reasoning_option(opt: &SessionConfigOption) -> bool {
    if matches!(
        opt.category,
        Some(SessionConfigOptionCategory::ThoughtLevel)
    ) {
        return true;
    }
    let lower = opt.id.0.to_ascii_lowercase();
    lower.contains("reason") || lower.contains("thought") || lower.contains("effort")
}

pub(super) fn is_mode_option(opt: &SessionConfigOption) -> bool {
    matches!(opt.category, Some(SessionConfigOptionCategory::Mode))
        || opt.id.0.eq_ignore_ascii_case("mode")
}

pub(super) fn extract_modes_from_config_option(
    opt: &SessionConfigOption,
    out: &mut Vec<ModeOption>,
    default_value: &mut Option<String>,
) {
    let SessionConfigKind::Select(select) = &opt.kind else {
        return;
    };
    let current = select.current_value.0.to_string();
    if !current.trim().is_empty() {
        *default_value = Some(current);
    }
    match &select.options {
        SessionConfigSelectOptions::Ungrouped(items) => {
            for item in items {
                push_mode_option(item, out);
            }
        }
        SessionConfigSelectOptions::Grouped(groups) => {
            for group in groups {
                for item in &group.options {
                    push_mode_option(item, out);
                }
            }
        }
        _ => {}
    }
}

fn push_mode_option(
    item: &agent_client_protocol::v1::schema::SessionConfigSelectOption,
    out: &mut Vec<ModeOption>,
) {
    let id = item.value.0.to_string();
    if id.trim().is_empty() {
        return;
    }
    out.push(ModeOption {
        id,
        label: item.name.clone(),
        description: item.description.clone(),
    });
}

pub(super) fn extract_legacy_modes(raw: &Value) -> (Vec<ModeOption>, Option<String>) {
    let Some(modes_obj) = raw.get("modes") else {
        return (Vec::new(), None);
    };
    let current = modes_obj
        .get("currentModeId")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned);
    let mut out = Vec::new();
    if let Some(avail) = modes_obj.get("availableModes").and_then(Value::as_array) {
        for item in avail {
            let Some(id) = item
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                continue;
            };
            let label = item
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(id)
                .to_owned();
            let description = item
                .get("description")
                .and_then(Value::as_str)
                .map(str::to_owned);
            out.push(ModeOption {
                id: id.to_owned(),
                label,
                description,
            });
        }
    }
    (out, current)
}

pub(super) fn resolve_default_mode(
    modes: &[ModeOption],
    current_mode: Option<String>,
) -> Option<String> {
    if modes.is_empty() {
        return None;
    }
    if let Some(cur) = current_mode
        && modes.iter().any(|m| m.id == cur)
    {
        return Some(cur);
    }
    modes.first().map(|m| m.id.clone())
}

pub(super) fn extract_reasoning_from_config_option(
    opt: &SessionConfigOption,
    out: &mut Vec<ReasoningOption>,
    default_value: &mut Option<String>,
) {
    let SessionConfigKind::Select(select) = &opt.kind else {
        return;
    };
    *default_value = Some(select.current_value.0.to_string());
    match &select.options {
        SessionConfigSelectOptions::Ungrouped(items) => {
            for item in items {
                out.push(ReasoningOption {
                    id: item.value.0.to_string(),
                    label: item.name.clone(),
                    description: item.description.clone(),
                });
            }
        }
        SessionConfigSelectOptions::Grouped(groups) => {
            for group in groups {
                for item in &group.options {
                    out.push(ReasoningOption {
                        id: item.value.0.to_string(),
                        label: item.name.clone(),
                        description: item.description.clone(),
                    });
                }
            }
        }
        _ => {}
    }
}

fn extract_models_from_config_option(
    runtime_id: &RuntimeId,
    opt: &SessionConfigOption,
    reasoning_options: &[ReasoningOption],
    default_reasoning: Option<&str>,
    out: &mut Vec<ModelDescriptor>,
) {
    let SessionConfigKind::Select(select) = &opt.kind else {
        return;
    };
    match &select.options {
        SessionConfigSelectOptions::Ungrouped(items) => {
            for item in items {
                push_model_descriptor(
                    runtime_id,
                    item,
                    None,
                    reasoning_options,
                    default_reasoning,
                    out,
                );
            }
        }
        SessionConfigSelectOptions::Grouped(groups) => {
            for group in groups {
                for item in &group.options {
                    push_model_descriptor(
                        runtime_id,
                        item,
                        Some(group.name.as_str()),
                        reasoning_options,
                        default_reasoning,
                        out,
                    );
                }
            }
        }
        _ => {}
    }
}

fn push_model_descriptor(
    runtime_id: &RuntimeId,
    item: &agent_client_protocol::v1::schema::SessionConfigSelectOption,
    group_name: Option<&str>,
    reasoning_options: &[ReasoningOption],
    default_reasoning: Option<&str>,
    out: &mut Vec<ModelDescriptor>,
) {
    let model_id = item.value.0.to_string();
    out.push(ModelDescriptor {
        fast_mode: None,
        context_window_options: Vec::new(),
        runtime_id: runtime_id.clone(),
        provider: infer_provider(runtime_id.as_str(), &model_id, group_name),
        model_id,
        display_name: item.name.clone(),
        reasoning_options: reasoning_options.to_vec(),
        default_reasoning: default_reasoning.map(str::to_owned),
        context_window_tokens: item.meta.as_ref().and_then(extract_context_window_from_map),
    });
}

fn infer_provider(runtime_id: &str, model_id: &str, group_name: Option<&str>) -> String {
    if let Some(group) = group_name
        && !group.trim().is_empty()
    {
        return group.to_owned();
    }
    let lower = model_id.to_ascii_lowercase();
    if lower.contains("claude") {
        "Anthropic".to_owned()
    } else if lower.contains("gemini") {
        "Google".to_owned()
    } else if lower.contains("gpt") || lower.contains("codex") || lower.starts_with('o') {
        "OpenAI".to_owned()
    } else if runtime_id.eq_ignore_ascii_case("antigravity") {
        "Google".to_owned()
    } else {
        runtime_id.to_owned()
    }
}
