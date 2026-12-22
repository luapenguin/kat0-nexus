// SPDX-License-Identifier: AGPL-3.0-only

//! Translation between `kat0-nexus`'s [`UnifiedCatalog`] and official ACP v1
//! `SessionConfigOption` selectors (`model`, `reasoning`, and `mode`).

use std::collections::BTreeMap;

use agent_client_protocol::v1::schema::{
    SessionConfigGroupId, SessionConfigId, SessionConfigOption, SessionConfigOptionCategory,
    SessionConfigSelectGroup, SessionConfigSelectOption, SessionConfigSelectOptions,
    SessionConfigValueId,
};
use kat0_nexus_core::capabilities::NegotiatedClientCapabilities;
use kat0_nexus_core::permissions::SessionPermissionMode;
use kat0_nexus_core::runtime::{ModeOption, ModelDescriptor, RuntimeCatalog};
use kat0_nexus_core::session::RuntimeId;
use kat0_nexus_runtimes::UnifiedCatalog;
use serde_json::{Value, json};

/// Config option ID used for unified multi-runtime model selection.
pub(crate) const CONFIG_ID_MODEL: &str = "model";
/// Config option ID used for reasoning / thinking effort selection.
pub(crate) const CONFIG_ID_REASONING: &str = "reasoning";
/// Config option ID used for native execution/collaboration mode selection.
pub(crate) const CONFIG_ID_MODE: &str = "mode";
/// Config option ID for local permission mediation.
pub(crate) const CONFIG_ID_PERMISSION_MODE: &str = "nexus_permissions";
/// Local per-session Fast Mode selector.
pub(crate) const CONFIG_ID_FAST_MODE: &str = "nexus_fast_mode";
/// Local per-session context window selector.
pub(crate) const CONFIG_ID_CONTEXT_WINDOW: &str = "nexus_context_window";
/// Config option ID toggling lexical handoff compression for the active session.
pub(crate) const CONFIG_ID_COMPRESSION: &str = "nexus_compression";
/// Config option ID requesting a full clean handoff reconstruction on the next turn.
pub(crate) const CONFIG_ID_FRESH_HANDOFF: &str = "nexus_fresh_handoff";

/// Selected runtime/model/reasoning/mode/composer state for a single logical ACP session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionSelection {
    /// Selected model descriptor (if at least one model was discovered).
    pub(crate) model: Option<ModelDescriptor>,
    /// Selected reasoning option identifier for the current model.
    pub(crate) reasoning: Option<String>,
    /// Selected native mode identifier for the current runtime, if supported.
    pub(crate) mode: Option<String>,
    /// Whether the model's fast tier is selected.
    pub(crate) fast_mode: bool,
    /// User-selected context window, or the model default.
    pub(crate) context_window: Option<String>,
    /// Local permission mediation mode.
    pub(crate) permission_mode: SessionPermissionMode,
    /// Whether lexical context compression is enabled for this session.
    pub(crate) compression_enabled: bool,
    /// When `true`, forces a clean full handoff reconstruction on the next turn
    /// (auto-resets to `false` after being consumed).
    pub(crate) force_fresh_handoff: bool,
}

impl SessionSelection {
    /// Chooses an initial model preferring `default_agent`, falling back to
    /// the first discovered model across all available runtimes.
    #[must_use]
    pub(crate) fn initial(
        catalog: &UnifiedCatalog,
        default_agent: &str,
        default_compression_enabled: bool,
    ) -> Self {
        let models = catalog.all_models();
        let preferred = models
            .iter()
            .find(|m| m.runtime_id.as_str() == default_agent)
            .or_else(|| models.first())
            .cloned();
        let reasoning = preferred.as_ref().and_then(default_reasoning_for);
        let mode = preferred
            .as_ref()
            .and_then(|m| default_mode_for(catalog, &m.runtime_id));
        Self {
            model: preferred,
            reasoning,
            mode,
            permission_mode: SessionPermissionMode::Auto,
            fast_mode: false,
            context_window: None,
            compression_enabled: default_compression_enabled,
            force_fresh_handoff: false,
        }
    }

    /// Applies a validated boolean config option mutation (`type: "boolean"`).
    pub(crate) fn apply_bool(&mut self, config_id: &str, value: bool) -> Result<(), String> {
        match config_id {
            CONFIG_ID_FAST_MODE => {
                if !self
                    .model
                    .as_ref()
                    .is_some_and(|model| model.fast_mode.is_some())
                {
                    return Err("fast mode is unavailable for this model".to_owned());
                }
                self.fast_mode = value;
                Ok(())
            }
            CONFIG_ID_COMPRESSION => {
                self.compression_enabled = value;
                Ok(())
            }
            CONFIG_ID_FRESH_HANDOFF => {
                self.force_fresh_handoff = value;
                Ok(())
            }
            other => Err(format!("configId '{other}' does not accept boolean values")),
        }
    }

    /// Applies a validated `session/set_config_option` (or `session/set_mode`)
    /// mutation, returning an error message when `config_id` or `value` is
    /// unknown or unsupported by the active runtime/model.
    pub(crate) fn apply(
        &mut self,
        catalog: &UnifiedCatalog,
        config_id: &str,
        value: &str,
    ) -> Result<(), String> {
        match config_id {
            CONFIG_ID_PERMISSION_MODE => {
                self.permission_mode = SessionPermissionMode::OPTIONS
                    .into_iter()
                    .find(|(_, id, _)| *id == value)
                    .map(|(mode, _, _)| mode)
                    .ok_or("unknown session permission mode")?;
                Ok(())
            }
            CONFIG_ID_MODEL => {
                let Some(found) = catalog.find_qualified(value) else {
                    return Err(format!("unknown or unavailable model '{value}'"));
                };
                // Preserve compatible reasoning option if present; otherwise pick model default.
                let next_reasoning = self
                    .reasoning
                    .as_deref()
                    .filter(|curr| found.reasoning_options.iter().any(|opt| opt.id == *curr))
                    .map(str::to_owned)
                    .or_else(|| default_reasoning_for(&found));
                // Preserve compatible native mode across runtimes if supported; otherwise
                // reset to the target runtime's default mode (or `None` if none advertised).
                let target_modes = runtime_modes_for(catalog, &found.runtime_id);
                let next_mode = self
                    .mode
                    .as_deref()
                    .filter(|curr| target_modes.iter().any(|opt| opt.id == *curr))
                    .map(str::to_owned)
                    .or_else(|| default_mode_for(catalog, &found.runtime_id));
                if self.model.as_ref().is_none_or(|model| {
                    model.runtime_id != found.runtime_id || model.model_id != found.model_id
                }) {
                    self.fast_mode = false;
                    self.context_window = None;
                }
                self.model = Some(found);
                self.reasoning = next_reasoning;
                self.mode = next_mode;
                Ok(())
            }
            CONFIG_ID_REASONING => {
                let Some(model) = &self.model else {
                    return Err("no active model selected for reasoning option".to_owned());
                };
                if !model.reasoning_options.iter().any(|opt| opt.id == value) {
                    return Err(format!(
                        "reasoning option '{value}' is not supported by '{}'",
                        model.qualified_id()
                    ));
                }
                self.reasoning = Some(value.to_owned());
                Ok(())
            }
            CONFIG_ID_MODE => {
                let Some(model) = &self.model else {
                    return Err("no active model selected for mode option".to_owned());
                };
                let modes = runtime_modes_for(catalog, &model.runtime_id);
                if !modes.iter().any(|opt| opt.id == value) {
                    return Err(format!(
                        "mode '{value}' is not supported by runtime '{}'",
                        model.runtime_id
                    ));
                }
                self.mode = Some(value.to_owned());
                Ok(())
            }
            CONFIG_ID_CONTEXT_WINDOW => {
                let valid = self.model.as_ref().is_some_and(|model| {
                    model
                        .context_window_options
                        .iter()
                        .any(|option| option.id == value)
                });
                if !valid {
                    return Err("context window is unavailable for this model".into());
                }
                self.context_window = Some(value.to_owned());
                Ok(())
            }
            CONFIG_ID_COMPRESSION | CONFIG_ID_FRESH_HANDOFF | CONFIG_ID_FAST_MODE => {
                let parsed = parse_bool_toggle(value).ok_or_else(|| {
                    format!(
                        "invalid toggle value '{value}' for '{config_id}' (expected 'on'/'off' or 'true'/'false')"
                    )
                })?;
                self.apply_bool(config_id, parsed)
            }
            other => Err(format!("unknown configId '{other}'")),
        }
    }
}

fn parse_bool_toggle(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "on" | "1" => Some(true),
        "false" | "off" | "0" => Some(false),
        _ => None,
    }
}

fn default_reasoning_for(model: &ModelDescriptor) -> Option<String> {
    model
        .default_reasoning
        .clone()
        .or_else(|| model.reasoning_options.first().map(|o| o.id.clone()))
}

pub(crate) fn runtime_catalog_for<'a>(
    catalog: &'a UnifiedCatalog,
    runtime_id: &RuntimeId,
) -> Option<&'a RuntimeCatalog> {
    catalog
        .runtimes
        .iter()
        .find(|entry| &entry.catalog.runtime_id == runtime_id)
        .map(|entry| &entry.catalog)
}

fn runtime_modes_for<'a>(catalog: &'a UnifiedCatalog, runtime_id: &RuntimeId) -> &'a [ModeOption] {
    runtime_catalog_for(catalog, runtime_id)
        .map(|rt| rt.modes.as_slice())
        .unwrap_or(&[])
}

fn default_mode_for(catalog: &UnifiedCatalog, runtime_id: &RuntimeId) -> Option<String> {
    let rt = runtime_catalog_for(catalog, runtime_id)?;
    if rt.modes.is_empty() {
        return None;
    }
    if let Some(default_id) = &rt.default_mode
        && rt.modes.iter().any(|opt| &opt.id == default_id)
    {
        return Some(default_id.clone());
    }
    rt.modes.first().map(|opt| opt.id.clone())
}

/// Builds official ACP v1 `configOptions` advertising all discovered models
/// grouped by `<Provider> · <Runtime>` plus reasoning options when supported.
#[must_use]
pub(crate) fn build_config_options(
    catalog: &UnifiedCatalog,
    selection: &SessionSelection,
) -> Vec<SessionConfigOption> {
    let mut options = Vec::new();

    if let Some(current_model) = &selection.model {
        let mut grouped: BTreeMap<String, Vec<SessionConfigSelectOption>> = BTreeMap::new();
        for model in catalog.all_models() {
            let group_label = format!(
                "{} · {}",
                model.provider,
                capitalize_runtime(model.runtime_id.as_str())
            );
            let select_opt = SessionConfigSelectOption::new(
                SessionConfigValueId::new(model.qualified_id()),
                model.display_name.clone(),
            )
            .description(format!(
                "{} via {}",
                model.model_id,
                model.runtime_id.as_str()
            ));
            grouped.entry(group_label).or_default().push(select_opt);
        }

        let groups: Vec<SessionConfigSelectGroup> = grouped
            .into_iter()
            .map(|(label, opts)| {
                let group_id = label.to_ascii_lowercase().replace([' ', '·'], "_");
                SessionConfigSelectGroup::new(SessionConfigGroupId::new(group_id), label, opts)
            })
            .collect();

        let model_opt = SessionConfigOption::select(
            SessionConfigId::new(CONFIG_ID_MODEL),
            "Model",
            SessionConfigValueId::new(current_model.qualified_id()),
            SessionConfigSelectOptions::Grouped(groups),
        )
        .description("Select provider, runtime, and model")
        .category(SessionConfigOptionCategory::Model);
        options.push(model_opt);

        if !current_model.reasoning_options.is_empty()
            && let Some(current_reasoning) = &selection.reasoning
        {
            let reasoning_items: Vec<SessionConfigSelectOption> = current_model
                .reasoning_options
                .iter()
                .map(|opt| {
                    let mut item = SessionConfigSelectOption::new(
                        SessionConfigValueId::new(opt.id.clone()),
                        opt.label.clone(),
                    );
                    if let Some(desc) = &opt.description {
                        item = item.description(desc.clone());
                    }
                    item
                })
                .collect();

            let reasoning_opt = SessionConfigOption::select(
                SessionConfigId::new(CONFIG_ID_REASONING),
                "Reasoning",
                SessionConfigValueId::new(current_reasoning.clone()),
                SessionConfigSelectOptions::Ungrouped(reasoning_items),
            )
            .description("Reasoning effort for the active model")
            .category(SessionConfigOptionCategory::ThoughtLevel);
            options.push(reasoning_opt);
        }

        let runtime_modes = runtime_modes_for(catalog, &current_model.runtime_id);
        if !runtime_modes.is_empty()
            && let Some(current_mode) = &selection.mode
        {
            let mode_items: Vec<SessionConfigSelectOption> = runtime_modes
                .iter()
                .map(|opt| {
                    let mut item = SessionConfigSelectOption::new(
                        SessionConfigValueId::new(opt.id.clone()),
                        opt.label.clone(),
                    );
                    if let Some(desc) = &opt.description {
                        item = item.description(desc.clone());
                    }
                    item
                })
                .collect();

            let mode_opt = SessionConfigOption::select(
                SessionConfigId::new(CONFIG_ID_MODE),
                "Mode",
                SessionConfigValueId::new(current_mode.clone()),
                SessionConfigSelectOptions::Ungrouped(mode_items),
            )
            .description("Native execution or collaboration mode for the active runtime")
            .category(SessionConfigOptionCategory::Mode);
            options.push(mode_opt);
        }
    }

    let mut current = "auto";
    let modes = SessionPermissionMode::OPTIONS
        .into_iter()
        .map(|(mode, id, label)| {
            if mode == selection.permission_mode {
                current = id;
            }
            SessionConfigSelectOption::new(SessionConfigValueId::new(id), label)
        })
        .collect();
    options.push(
        SessionConfigOption::select(
            SessionConfigId::new(CONFIG_ID_PERMISSION_MODE),
            "Permissions",
            SessionConfigValueId::new(current),
            SessionConfigSelectOptions::Ungrouped(modes),
        )
        .description(
            "Controls host approvals. In Ask mode, Codex downgrades its turn sandbox to read-only so workspace writes request approval.",
        ),
    );
    if let Some(model) = &selection.model
        && model.context_window_options.len() >= 2
        && let Some(default) = model.context_window_options.first()
    {
        let current = selection.context_window.as_deref().unwrap_or(&default.id);
        options.push(
            SessionConfigOption::select(
                SessionConfigId::new(CONFIG_ID_CONTEXT_WINDOW),
                "Context Window",
                SessionConfigValueId::new(current.to_owned()),
                SessionConfigSelectOptions::Ungrouped(
                    model
                        .context_window_options
                        .iter()
                        .map(|window| {
                            let label = match window.id.as_str() {
                                "1m" => "1M",
                                "200k" => "200K",
                                id => id,
                            };
                            SessionConfigSelectOption::new(
                                SessionConfigValueId::new(window.id.clone()),
                                label.to_owned(),
                            )
                        })
                        .collect(),
                ),
            )
            .description("Select the context window for this model (applies on the next turn)."),
        );
    }
    options
}

/// Builds JSON-serialized ACP `configOptions`, appending `kat0-nexus` composer
/// toggles (`nexus_compression`, `nexus_fresh_handoff`) as native ACP boolean
/// options when the client negotiated `session.configOptions.boolean`, or as
/// two-value `select` fallbacks (`on` / `off`) on older ACP v1 clients.
#[must_use]
pub(crate) fn build_config_options_json(
    catalog: &UnifiedCatalog,
    selection: &SessionSelection,
    caps: NegotiatedClientCapabilities,
) -> Vec<Value> {
    let mut out: Vec<Value> = build_config_options(catalog, selection)
        .into_iter()
        .filter_map(|opt| serde_json::to_value(&opt).ok())
        .collect();

    if selection
        .model
        .as_ref()
        .is_some_and(|model| model.fast_mode.is_some())
    {
        out.push(build_toggle_option_json(
            CONFIG_ID_FAST_MODE,
            "Fast Mode",
            "Use the faster tier, which may cost more.",
            selection.fast_mode,
            caps.config_options_boolean,
        ));
    }
    if selection.model.is_some() {
        out.push(build_toggle_option_json(
            CONFIG_ID_COMPRESSION,
            "Lexical Compression",
            "Toggle lexical context compression for cross-runtime handoffs (requires a non-noop compression backend)",
            selection.compression_enabled,
            caps.config_options_boolean,
        ));
        out.push(build_toggle_option_json(
            CONFIG_ID_FRESH_HANDOFF,
            "Fresh Full Handoff",
            "Force a full clean handoff reconstruction on the next runtime turn",
            selection.force_fresh_handoff,
            caps.config_options_boolean,
        ));
    }

    out
}

fn build_toggle_option_json(
    id: &str,
    name: &str,
    description: &str,
    current: bool,
    supports_boolean: bool,
) -> Value {
    if supports_boolean {
        json!({
            "id": id,
            "name": name,
            "description": description,
            "type": "boolean",
            "currentValue": current,
        })
    } else {
        let opt = SessionConfigOption::select(
            SessionConfigId::new(id),
            name,
            SessionConfigValueId::new(if current { "on" } else { "off" }),
            SessionConfigSelectOptions::Ungrouped(vec![
                SessionConfigSelectOption::new(SessionConfigValueId::new("on"), "On"),
                SessionConfigSelectOption::new(SessionConfigValueId::new("off"), "Off"),
            ]),
        )
        .description(description);
        serde_json::to_value(&opt).unwrap_or_else(|_| json!({}))
    }
}

pub(crate) fn capitalize_runtime(raw: &str) -> String {
    let mut chars = raw.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kat0_nexus_core::runtime::RuntimeCapabilities;
    use kat0_nexus_runtimes::RuntimeCatalogEntry;

    fn sample_catalog() -> Result<UnifiedCatalog, Box<dyn std::error::Error>> {
        let agy_rt = RuntimeId::new("antigravity")?;
        let codex_rt = RuntimeId::new("codex")?;
        let minimal_rt = RuntimeId::new("minimal")?;

        Ok(UnifiedCatalog {
            runtimes: vec![
                RuntimeCatalogEntry {
                    catalog: RuntimeCatalog {
                        catalog_format: kat0_nexus_core::runtime::CURRENT_CATALOG_FORMAT,
                        runtime_id: agy_rt.clone(),
                        binary_version: "1.5.28".to_owned(),
                        capabilities: RuntimeCapabilities::default(),
                        models: vec![ModelDescriptor {
                            fast_mode: None,
                            context_window_options: Vec::new(),
                            runtime_id: agy_rt,
                            provider: "Google".to_owned(),
                            model_id: "gemini-4-neon".to_owned(),
                            display_name: "Gemini 4 Neon".to_owned(),
                            reasoning_options: Vec::new(),
                            default_reasoning: None,
                            context_window_tokens: None,
                        }],
                        modes: vec![
                            ModeOption {
                                id: "default".to_owned(),
                                label: "Default".to_owned(),
                                description: Some("Ask before edits.".to_owned()),
                            },
                            ModeOption {
                                id: "accept-edits".to_owned(),
                                label: "Accept edits".to_owned(),
                                description: Some("Auto-approve workspace edits.".to_owned()),
                            },
                            ModeOption {
                                id: "plan".to_owned(),
                                label: "Plan".to_owned(),
                                description: Some("Plan first.".to_owned()),
                            },
                        ],
                        default_mode: Some("default".to_owned()),
                        discovered_at_ms: 1_750_000_000_000,
                    },
                    from_cache: false,
                },
                RuntimeCatalogEntry {
                    catalog: RuntimeCatalog {
                        catalog_format: kat0_nexus_core::runtime::CURRENT_CATALOG_FORMAT,
                        runtime_id: codex_rt.clone(),
                        binary_version: "0.175.0".to_owned(),
                        capabilities: RuntimeCapabilities::default(),
                        models: vec![ModelDescriptor {
                            fast_mode: None,
                            context_window_options: Vec::new(),
                            runtime_id: codex_rt,
                            provider: "OpenAI".to_owned(),
                            model_id: "gpt-5.3-codex".to_owned(),
                            display_name: "GPT-5.3 Codex".to_owned(),
                            reasoning_options: Vec::new(),
                            default_reasoning: None,
                            context_window_tokens: None,
                        }],
                        modes: vec![
                            ModeOption {
                                id: "plan".to_owned(),
                                label: "Plan".to_owned(),
                                description: None,
                            },
                            ModeOption {
                                id: "default".to_owned(),
                                label: "Default".to_owned(),
                                description: None,
                            },
                        ],
                        default_mode: Some("default".to_owned()),
                        discovered_at_ms: 1_750_000_000_000,
                    },
                    from_cache: false,
                },
                RuntimeCatalogEntry {
                    catalog: RuntimeCatalog {
                        catalog_format: kat0_nexus_core::runtime::CURRENT_CATALOG_FORMAT,
                        runtime_id: minimal_rt.clone(),
                        binary_version: "0.1.0".to_owned(),
                        capabilities: RuntimeCapabilities::default(),
                        models: vec![ModelDescriptor {
                            fast_mode: None,
                            context_window_options: Vec::new(),
                            runtime_id: minimal_rt,
                            provider: "Local".to_owned(),
                            model_id: "plain-1".to_owned(),
                            display_name: "Plain 1".to_owned(),
                            reasoning_options: Vec::new(),
                            default_reasoning: None,
                            context_window_tokens: None,
                        }],
                        modes: Vec::new(),
                        default_mode: None,
                        discovered_at_ms: 1_750_000_000_000,
                    },
                    from_cache: false,
                },
            ],
            failures: Vec::new(),
        })
    }

    #[test]
    fn model_controls_are_conditional_and_reset_on_model_switch()
    -> Result<(), Box<dyn std::error::Error>> {
        let catalog = sample_catalog()?;
        let mut selection = SessionSelection::initial(&catalog, "codex", true);
        assert!(selection.apply_bool(CONFIG_ID_FAST_MODE, true).is_err());
        let model = selection.model.as_mut().ok_or("missing model")?;
        model.fast_mode = Some(kat0_nexus_core::runtime::FastModeCapability {
            tier_id: "priority".into(),
        });
        model.context_window_options = vec![
            kat0_nexus_core::runtime::ContextWindowOption {
                id: "1m".into(),
                tokens: 1_000_000,
            },
            kat0_nexus_core::runtime::ContextWindowOption {
                id: "200k".into(),
                tokens: 200_000,
            },
        ];
        selection.apply_bool(CONFIG_ID_FAST_MODE, true)?;
        selection.apply(&catalog, CONFIG_ID_CONTEXT_WINDOW, "200k")?;
        let options = build_config_options_json(
            &catalog,
            &selection,
            NegotiatedClientCapabilities::default(),
        );
        assert!(options.iter().any(|option| option["id"] == CONFIG_ID_FAST_MODE && option["currentValue"] == "on"));
        assert!(
            options
                .iter()
                .any(|option| option["id"] == CONFIG_ID_CONTEXT_WINDOW
                    && option["currentValue"] == "200k")
        );
        selection.apply(&catalog, CONFIG_ID_MODEL, "minimal:plain-1")?;
        assert!(!selection.fast_mode);
        assert!(selection.context_window.is_none());
        let options = build_config_options_json(
            &catalog,
            &selection,
            NegotiatedClientCapabilities::default(),
        );
        assert!(
            !options
                .iter()
                .any(|option| option["id"] == CONFIG_ID_FAST_MODE
                    || option["id"] == CONFIG_ID_CONTEXT_WINDOW)
        );
        Ok(())
    }

    #[test]
    fn selection_tracks_modes_recalculates_across_runtimes_and_rejects_foreign_modes()
    -> Result<(), Box<dyn std::error::Error>> {
        let catalog = sample_catalog()?;
        let mut sel = SessionSelection::initial(&catalog, "antigravity", true);
        assert_eq!(sel.mode.as_deref(), Some("default"));

        // Valid mode switch on Antigravity.
        sel.apply(&catalog, CONFIG_ID_MODE, "accept-edits")
            .map_err(|e| format!("unexpected error: {e}"))?;
        assert_eq!(sel.mode.as_deref(), Some("accept-edits"));

        // Switching to Codex resets incompatible `accept-edits` to Codex's `default`.
        sel.apply(&catalog, CONFIG_ID_MODEL, "codex:gpt-5.3-codex")
            .map_err(|e| format!("unexpected error: {e}"))?;
        assert_eq!(sel.mode.as_deref(), Some("default"));

        // Attempting Antigravity-only `accept-edits` while Codex is active must fail.
        let foreign_err = sel.apply(&catalog, CONFIG_ID_MODE, "accept-edits");
        assert!(foreign_err.is_err());
        assert_eq!(sel.mode.as_deref(), Some("default"));

        // Switching to shared `plan` on Codex and moving back to Antigravity preserves `plan`.
        sel.apply(&catalog, CONFIG_ID_MODE, "plan")
            .map_err(|e| format!("unexpected error: {e}"))?;
        assert_eq!(sel.mode.as_deref(), Some("plan"));
        sel.apply(&catalog, CONFIG_ID_MODEL, "antigravity:gemini-4-neon")
            .map_err(|e| format!("unexpected error: {e}"))?;
        assert_eq!(sel.mode.as_deref(), Some("plan"));

        // Moving to a runtime exposing no modes clears mode and omits the `mode` configOption.
        sel.apply(&catalog, CONFIG_ID_MODEL, "minimal:plain-1")
            .map_err(|e| format!("unexpected error: {e}"))?;
        assert_eq!(sel.mode, None);
        let minimal_opts = build_config_options(&catalog, &sel);
        assert!(
            !minimal_opts
                .iter()
                .any(|o| o.id.0.as_ref() == CONFIG_ID_MODE)
        );
        assert!(sel.apply(&catalog, CONFIG_ID_MODE, "default").is_err());

        // Returning to Antigravity restores `default` and emits `category: Mode`.
        sel.apply(&catalog, CONFIG_ID_MODEL, "antigravity:gemini-4-neon")
            .map_err(|e| format!("unexpected error: {e}"))?;
        assert_eq!(sel.mode.as_deref(), Some("default"));
        let agy_opts = build_config_options(&catalog, &sel);
        let mode_opt = agy_opts
            .iter()
            .find(|o| o.id.0.as_ref() == CONFIG_ID_MODE)
            .ok_or("expected mode config option")?;
        assert_eq!(mode_opt.category, Some(SessionConfigOptionCategory::Mode));
        Ok(())
    }

    #[test]
    fn composer_toggles_emit_native_boolean_when_negotiated_and_select_fallback_otherwise()
    -> Result<(), Box<dyn std::error::Error>> {
        let catalog = sample_catalog()?;
        let mut sel = SessionSelection::initial(&catalog, "antigravity", true);

        let full_caps = NegotiatedClientCapabilities {
            config_options_boolean: true,
            ..NegotiatedClientCapabilities::default()
        };
        let bool_opts = build_config_options_json(&catalog, &sel, full_caps);
        let comp = bool_opts
            .iter()
            .find(|o| o["id"] == CONFIG_ID_COMPRESSION)
            .ok_or("missing compression toggle")?;
        assert_eq!(comp["type"], "boolean");
        assert_eq!(comp["currentValue"], true);

        sel.apply_bool(CONFIG_ID_COMPRESSION, false)
            .map_err(|e| format!("unexpected error: {e}"))?;
        sel.apply(&catalog, CONFIG_ID_FRESH_HANDOFF, "on")
            .map_err(|e| format!("unexpected error: {e}"))?;
        assert!(!sel.compression_enabled);
        assert!(sel.force_fresh_handoff);

        let minimal_opts =
            build_config_options_json(&catalog, &sel, NegotiatedClientCapabilities::default());
        let comp_select = minimal_opts
            .iter()
            .find(|o| o["id"] == CONFIG_ID_COMPRESSION)
            .ok_or("missing compression fallback")?;
        assert_eq!(comp_select["type"], "select");
        assert_eq!(comp_select["currentValue"], "off");

        let handoff_select = minimal_opts
            .iter()
            .find(|o| o["id"] == CONFIG_ID_FRESH_HANDOFF)
            .ok_or("missing fresh handoff fallback")?;
        assert_eq!(handoff_select["type"], "select");
        assert_eq!(handoff_select["currentValue"], "on");
        Ok(())
    }
}
