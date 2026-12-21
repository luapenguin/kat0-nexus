// SPDX-License-Identifier: AGPL-3.0-only

//! Version contract and catalog discovery through Claude initialize.

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::runtime::{
    ModeOption, ModelDescriptor, ReasoningOption, RuntimeCapabilities, RuntimeCatalog,
};
use kat0_nexus_core::time::now_epoch_ms;
use serde::Deserialize;
use tokio::time::Instant;

use super::{ClaudeCodeAdapter, launch, wire};
use crate::adapters::common::{extract_context_window, probe_binary_version};

pub(crate) fn supported_version(version: &str) -> bool {
    let Some(number) = version.split_whitespace().next() else {
        return false;
    };
    let mut parts = number.split('.');
    let parsed = (|| {
        Some((
            parts.next()?.parse::<u32>().ok()?,
            parts.next()?.parse::<u32>().ok()?,
            parts.next()?.parse::<u32>().ok()?,
        ))
    })();
    parts.next().is_none() && parsed.is_some_and(|v| v >= (2, 1, 353))
}

pub(super) async fn binary_version(adapter: &ClaudeCodeAdapter) -> Result<String, CoreError> {
    probe_binary_version(
        &adapter.id,
        &adapter.config,
        &adapter.launch.blocked_env_vars,
    )
    .await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Model {
    value: String,
    display_name: String,
    #[serde(default)]
    supported_effort_levels: Vec<String>,
    default_effort_level: Option<String>,
}

pub(super) async fn discover(adapter: &ClaudeCodeAdapter) -> Result<RuntimeCatalog, CoreError> {
    let version = binary_version(adapter).await?;
    let mut child =
        launch::Child::spawn(adapter, None, None, &super::mcp::SessionMcp::default()).await?;
    let response = child
        .control(
            "init",
            wire::Request::Initialize,
            Instant::now() + crate::PROBE_TIMEOUT,
        )
        .await;
    child.finish().await;
    let payload = response?
        .ok_or_else(|| CoreError::Runtime("empty Claude initialize response".to_owned()))?;
    let account = &payload["account"];
    if account["tokenSource"] == "none"
        && account["subscriptionType"].is_null()
        && account["apiKeySource"]
            .as_str()
            .is_none_or(|source| source == "none")
    {
        return Err(CoreError::RuntimeAuthRequired {
            runtime: adapter.id.as_str().to_owned(),
            detail: "Claude reported no active authentication".to_owned(),
        });
    }
    let raw_models = payload["models"]
        .as_array()
        .ok_or_else(|| CoreError::Runtime("Claude did not report a model catalog".to_owned()))?;
    let mut models = Vec::new();
    for raw in raw_models {
        let model: Model = serde_json::from_value(raw.clone())
            .map_err(|_| CoreError::Runtime("invalid Claude model descriptor".to_owned()))?;
        if model.value.is_empty() || model.value.starts_with('-') || model.value.len() > 256 {
            continue;
        }
        models.push(ModelDescriptor {
            runtime_id: adapter.id.clone(),
            provider: "Anthropic".to_owned(),
            model_id: model.value,
            display_name: adapter.tracer.redact(&model.display_name),
            reasoning_options: model
                .supported_effort_levels
                .into_iter()
                .filter(|level| launch::effort_supported(level))
                .map(|id| ReasoningOption {
                    label: id.clone(),
                    id,
                    description: None,
                })
                .collect(),
            default_reasoning: model
                .default_effort_level
                .filter(|level| launch::effort_supported(level)),
            context_window_tokens: extract_context_window(raw),
        });
    }
    if models.is_empty() {
        return Err(CoreError::Runtime(
            "Claude reported no usable models".to_owned(),
        ));
    }
    let modes = [("manual", "Manual"), ("plan", "Plan")]
        .into_iter()
        .map(|(id, label)| ModeOption {
            id: id.to_owned(),
            label: label.to_owned(),
            description: None,
        })
        .collect();
    Ok(RuntimeCatalog {
        runtime_id: adapter.id.clone(),
        binary_version: version,
        capabilities: RuntimeCapabilities {
            resume_session: true,
            mcp_injection: true,
            reasoning_options: models
                .iter()
                .any(|model| !model.reasoning_options.is_empty()),
            ..RuntimeCapabilities::default()
        },
        models,
        modes,
        default_mode: Some("manual".to_owned()),
        discovered_at_ms: now_epoch_ms(),
    })
}

#[cfg(test)]
mod tests {
    use super::supported_version;

    #[test]
    fn supported_version_enforces_minimum_2_1_353() {
        for accepted in ["2.1.353 (Claude Code)", "2.1.354", "2.2.0", "3.0.0"] {
            assert!(supported_version(accepted), "should accept '{accepted}'");
        }
        for rejected in [
            "2.1.352 (Claude Code)",
            "2.0.999",
            "1.9.999",
            "2.1",
            "2.1.353.1",
            "v2.1.353",
            "",
            "Claude Code",
        ] {
            assert!(!supported_version(rejected), "should reject '{rejected}'");
        }
    }
}
