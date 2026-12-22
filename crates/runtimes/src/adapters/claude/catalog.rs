// SPDX-License-Identifier: AGPL-3.0-only

//! Version contract and catalog discovery through Claude initialize.

use std::collections::HashSet;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::redaction::WireTracer;
use kat0_nexus_core::runtime::{
    ContextWindowOption, FastModeCapability, ModeOption, ModelDescriptor, ReasoningOption,
    RuntimeCapabilities, RuntimeCatalog,
};
use kat0_nexus_core::session::RuntimeId;
use kat0_nexus_core::time::now_epoch_ms;
use serde::Deserialize;
use serde_json::Value;
use tokio::time::Instant;

use super::{ClaudeCodeAdapter, launch, wire};
use crate::adapters::common::{extract_context_window, probe_binary_version};

/// Context window capability class for a discovered Claude model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ClaudeContextMode {
    /// Fixed 200K window (or already an explicit `[1m]` catalog entry).
    Native200k,
    /// 1M default window; selecting `200k` sets `CLAUDE_CODE_DISABLE_1M_CONTEXT=1`.
    Native1m,
    /// 200K default window; selecting `1m` appends the literal `[1m]` suffix.
    Suffix1m,
}

pub(super) fn context_mode(
    model_id: &str,
    resolved_model: Option<&str>,
    reported_window: Option<u64>,
) -> ClaudeContextMode {
    if model_id.ends_with("[1m]") {
        return ClaudeContextMode::Native200k;
    }
    if reported_window.is_some_and(|tokens| tokens >= 1_000_000) {
        return ClaudeContextMode::Native1m;
    }
    let target = resolved_model.unwrap_or(model_id).to_ascii_lowercase();
    if target.contains("haiku") {
        return ClaudeContextMode::Native200k;
    }
    if target.contains("fable") {
        return ClaudeContextMode::Native1m;
    }
    if let Some((major, minor)) = parse_family_version(&target, "opus") {
        return if (major, minor) >= (4, 7) {
            ClaudeContextMode::Native1m
        } else if (major, minor) == (4, 6) {
            ClaudeContextMode::Suffix1m
        } else {
            ClaudeContextMode::Native200k
        };
    }
    if let Some((major, minor)) = parse_family_version(&target, "sonnet") {
        return if major >= 5 {
            ClaudeContextMode::Native1m
        } else if (major, minor) == (4, 6) {
            ClaudeContextMode::Suffix1m
        } else {
            ClaudeContextMode::Native200k
        };
    }
    ClaudeContextMode::Native200k
}

fn parse_family_version(model: &str, family: &str) -> Option<(u32, u32)> {
    let (_, after) = model.split_once(&format!("{family}-"))?;
    let mut parts = after.split('-');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts
        .next()
        .and_then(|segment| segment.parse::<u32>().ok())
        .unwrap_or(0);
    Some((major, minor))
}

fn context_window_options_for(
    mode: ClaudeContextMode,
    has_explicit_1m_variant: bool,
) -> Vec<ContextWindowOption> {
    match mode {
        ClaudeContextMode::Native1m => vec![
            ContextWindowOption {
                id: "1m".to_owned(),
                tokens: 1_000_000,
            },
            ContextWindowOption {
                id: "200k".to_owned(),
                tokens: 200_000,
            },
        ],
        ClaudeContextMode::Suffix1m if !has_explicit_1m_variant => vec![
            ContextWindowOption {
                id: "200k".to_owned(),
                tokens: 200_000,
            },
            ContextWindowOption {
                id: "1m".to_owned(),
                tokens: 1_000_000,
            },
        ],
        ClaudeContextMode::Native200k | ClaudeContextMode::Suffix1m => Vec::new(),
    }
}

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
    resolved_model: Option<String>,
    #[serde(default)]
    supports_fast_mode: bool,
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
    parse_initialize_catalog(&adapter.id, version, &payload, &adapter.tracer)
}

pub(super) fn parse_initialize_catalog(
    runtime_id: &RuntimeId,
    version: String,
    payload: &Value,
    tracer: &WireTracer,
) -> Result<RuntimeCatalog, CoreError> {
    let account = &payload["account"];
    if account["tokenSource"] == "none"
        && account["subscriptionType"].is_null()
        && account["apiKeySource"]
            .as_str()
            .is_none_or(|source| source == "none")
    {
        return Err(CoreError::RuntimeAuthRequired {
            runtime: runtime_id.as_str().to_owned(),
            detail: "Claude reported no active authentication".to_owned(),
        });
    }
    let raw_models = payload["models"]
        .as_array()
        .ok_or_else(|| CoreError::Runtime("Claude did not report a model catalog".to_owned()))?;
    let fast_mode_disabled_reason = payload["fast_mode_disabled_reason"].as_str();
    let fast_mode_blocked =
        fast_mode_disabled_reason.is_some_and(|reason| reason != "sdk_opt_in_required");
    if let Some(reason) = fast_mode_disabled_reason.filter(|_| fast_mode_blocked) {
        tracing::info!(
            runtime = %runtime_id,
            reason = %tracer.redact(reason),
            "Claude fast mode disabled by runtime policy or environment; hiding selector"
        );
    }
    let parsed_entries: Vec<(Model, &Value)> = raw_models
        .iter()
        .map(|raw| {
            let model: Model = serde_json::from_value(raw.clone())
                .map_err(|_| CoreError::Runtime("invalid Claude model descriptor".to_owned()))?;
            Ok((model, raw))
        })
        .collect::<Result<Vec<_>, CoreError>>()?;
    let known_ids: HashSet<String> = parsed_entries
        .iter()
        .map(|(model, _)| model.value.clone())
        .collect();
    let mut models = Vec::new();
    for (model, raw) in parsed_entries {
        if model.value.is_empty() || launch::validate_model_id(&model.value).is_err() {
            continue;
        }
        let reported_window = extract_context_window(raw);
        let ctx_mode = context_mode(
            &model.value,
            model.resolved_model.as_deref(),
            reported_window,
        );
        let has_explicit_1m = known_ids.contains(format!("{}[1m]", model.value).as_str());
        let context_window_options = context_window_options_for(ctx_mode, has_explicit_1m);
        let context_window_tokens =
            reported_window.or_else(|| context_window_options.first().map(|option| option.tokens));
        let fast_mode =
            (!fast_mode_blocked && model.supports_fast_mode).then(|| FastModeCapability {
                tier_id: "fast".to_owned(),
            });
        models.push(ModelDescriptor {
            fast_mode,
            context_window_options,
            runtime_id: runtime_id.clone(),
            provider: "Anthropic".to_owned(),
            model_id: model.value,
            display_name: tracer.redact(&model.display_name),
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
            context_window_tokens,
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
        catalog_format: kat0_nexus_core::runtime::CURRENT_CATALOG_FORMAT,
        runtime_id: runtime_id.clone(),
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
    use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
    use kat0_nexus_core::session::RuntimeId;
    use serde_json::json;

    use super::{ClaudeContextMode, context_mode, parse_initialize_catalog, supported_version};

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

    #[test]
    fn parse_initialize_catalog_detects_fast_mode_and_context_window_options()
    -> Result<(), Box<dyn std::error::Error>> {
        let rt = RuntimeId::new("claude")?;
        let tracer = WireTracer::new(false, 512, SecretRedactor::default())?;
        let payload = json!({
            "account": {"tokenSource": "oauth"},
            "fast_mode_state": "off",
            "fast_mode_disabled_reason": "sdk_opt_in_required",
            "models": [
                {"value": "opus", "resolvedModel": "claude-opus-5-6", "displayName": "Opus 5.6"},
                {"value": "fable", "resolvedModel": "claude-fable-5-2", "displayName": "Fable 5.2", "supportsFastMode": true},
                {"value": "haiku", "resolvedModel": "claude-haiku-5-5", "displayName": "Haiku 5.5"},
                {"value": "claude-opus-4-6", "resolvedModel": "claude-opus-4-6", "displayName": "Opus 4.6"},
                {"value": "claude-sonnet-4-6", "resolvedModel": "claude-sonnet-4-6", "displayName": "Sonnet 4.6"},
                {"value": "claude-sonnet-4-6[1m]", "resolvedModel": "claude-sonnet-4-6", "displayName": "Sonnet 4.6 (1M)"},
                {"value": "bad[2m]", "displayName": "Invalid"}
            ]
        });
        let catalog = parse_initialize_catalog(&rt, "2.1.353".to_owned(), &payload, &tracer)?;
        assert_eq!(catalog.models.len(), 6);
        let find = |id: &str| catalog.models.iter().find(|m| m.model_id == id);

        let opus = find("opus").ok_or("missing opus")?;
        assert!(opus.fast_mode.is_none());
        assert_eq!(opus.context_window_options.len(), 2);
        assert_eq!(opus.context_window_options[0].id, "1m");
        assert_eq!(opus.context_window_options[1].id, "200k");

        let fable = find("fable").ok_or("missing fable")?;
        assert_eq!(
            fable.fast_mode.as_ref().map(|c| c.tier_id.as_str()),
            Some("fast")
        );
        assert_eq!(fable.context_window_options[0].id, "1m");

        let haiku = find("haiku").ok_or("missing haiku")?;
        assert!(haiku.context_window_options.is_empty());

        let opus_46 = find("claude-opus-4-6").ok_or("missing opus 4.6")?;
        assert_eq!(opus_46.context_window_options.len(), 2);
        assert_eq!(opus_46.context_window_options[0].id, "200k");
        assert_eq!(opus_46.context_window_options[1].id, "1m");

        // Explicit `[1m]` catalog entry suppresses duplicate context window options.
        let sonnet_46 = find("claude-sonnet-4-6").ok_or("missing sonnet 4.6")?;
        assert!(sonnet_46.context_window_options.is_empty());
        let sonnet_46_1m = find("claude-sonnet-4-6[1m]").ok_or("missing sonnet 4.6[1m]")?;
        assert!(sonnet_46_1m.context_window_options.is_empty());

        // Environment or org block hides fast mode on every model.
        let mut blocked_payload = payload.clone();
        blocked_payload["fast_mode_disabled_reason"] = json!("disabled_by_env");
        let blocked =
            parse_initialize_catalog(&rt, "2.1.353".to_owned(), &blocked_payload, &tracer)?;
        assert!(blocked.models.iter().all(|m| m.fast_mode.is_none()));

        assert_eq!(
            context_mode("claude-opus-4-6", None, None),
            ClaudeContextMode::Suffix1m
        );
        assert_eq!(
            context_mode("claude-opus-4-7", None, None),
            ClaudeContextMode::Native1m
        );
        assert_eq!(
            context_mode("claude-haiku-4-5-20251001", None, None),
            ClaudeContextMode::Native200k
        );
        Ok(())
    }
}
