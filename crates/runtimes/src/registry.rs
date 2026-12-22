// SPDX-License-Identifier: AGPL-3.0-only

//! Parallel Agent Registry and SQLite-backed model catalog cache.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use kat0_nexus_core::config::{NexusConfig, RuntimeType};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::redaction::{SharedRedactor, WireTracer};
use kat0_nexus_core::runtime::{
    CachedCatalogRecord, ModelDescriptor, RuntimeAdapter, RuntimeCatalog,
};
use kat0_nexus_core::session::RuntimeId;
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_core::traits::CatalogCache;
use tokio::task::JoinSet;

use crate::adapters::antigravity::AntigravityAcpAdapter;
use crate::adapters::claude::{ClaudeCodeAdapter, ClaudeLaunchOptions};
use crate::adapters::codex::CodexAppServerAdapter;
use crate::jsonrpc::TurnTimeouts;
use crate::tasks::{describe_join_error, join_keyed};

const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(20);

/// Discovery outcome for a single configured runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeCatalogEntry {
    /// Discovered or cached runtime catalog.
    pub catalog: RuntimeCatalog,
    /// `true` when served from SQLite `model_cache` without spawning the runtime.
    pub from_cache: bool,
}

/// Cause of a failed discovery or probe that callers must tell apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryFailureKind {
    /// The configured executable does not exist.
    NotInstalled,
    /// The runtime is installed but has no valid login.
    AuthRequired,
    /// The runtime did not answer within its time budget.
    TimedOut,
    /// The runtime version does not meet the protocol contract.
    UnsupportedVersion,
    /// Any other failure, described only by its diagnostic text.
    Other,
}

impl From<&CoreError> for DiscoveryFailureKind {
    fn from(err: &CoreError) -> Self {
        match err {
            CoreError::RuntimeNotInstalled(_) => Self::NotInstalled,
            CoreError::RuntimeAuthRequired { .. } => Self::AuthRequired,
            CoreError::RuntimeTimedOut(_) => Self::TimedOut,
            CoreError::RuntimeUnsupportedVersion(_) => Self::UnsupportedVersion,
            _ => Self::Other,
        }
    }
}

/// Non-fatal discovery diagnostic recorded when an individual runtime is unavailable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryFailure {
    /// Runtime that failed discovery.
    pub runtime_id: RuntimeId,
    /// Typed cause of the failure.
    pub kind: DiscoveryFailureKind,
    /// Diagnostic reason. It may quote the runtime, so redact it before showing it.
    pub reason: String,
}

/// Aggregated catalog discovered in parallel across all enabled runtimes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnifiedCatalog {
    /// Per-runtime catalogs sorted deterministically by `runtime_id`.
    pub runtimes: Vec<RuntimeCatalogEntry>,
    /// Non-fatal per-runtime errors so one missing runtime never blocks others.
    pub failures: Vec<DiscoveryFailure>,
}

impl UnifiedCatalog {
    /// Returns a flat, deterministically ordered view of all discovered models.
    #[must_use]
    pub fn all_models(&self) -> Vec<ModelDescriptor> {
        let mut out = Vec::new();
        for entry in &self.runtimes {
            out.extend(entry.catalog.models.iter().cloned());
        }
        out
    }

    /// Finds a model descriptor by its qualified `<runtime_id>:<model_id>` identifier.
    #[must_use]
    pub fn find_qualified(&self, qualified_id: &str) -> Option<ModelDescriptor> {
        self.all_models()
            .into_iter()
            .find(|m| m.qualified_id() == qualified_id)
    }
}

/// Registry coordinating native runtime adapters, parallel model discovery,
/// local catalog caching, and coordinated process-group shutdown.
#[derive(Clone)]
pub struct AgentRegistry {
    adapters: BTreeMap<RuntimeId, Arc<dyn RuntimeAdapter>>,
    skip_discovery: BTreeSet<RuntimeId>,
    cache_ttl_secs: u64,
    cache: Option<Arc<dyn CatalogCache>>,
    redactor: SharedRedactor,
}

impl std::fmt::Debug for AgentRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let keys: Vec<&str> = self.adapters.keys().map(RuntimeId::as_str).collect();
        f.debug_struct("AgentRegistry")
            .field("adapters", &keys)
            .field("cache_ttl_secs", &self.cache_ttl_secs)
            .field("has_cache", &self.cache.is_some())
            .finish()
    }
}

impl AgentRegistry {
    /// Builds an [`AgentRegistry`] from validated `kat0-nexus.toml` configuration.
    pub fn from_config(
        config: &NexusConfig,
        tracer: WireTracer,
        cache: Option<Arc<dyn CatalogCache>>,
    ) -> Result<Self, CoreError> {
        Self::from_config_with_claude_override(config, tracer, cache, None)
    }

    /// Builds adapters with an explicitly resolved Claude configuration directory.
    pub fn from_config_with_claude_override(
        config: &NexusConfig,
        tracer: WireTracer,
        cache: Option<Arc<dyn CatalogCache>>,
        claude_config_override: Option<String>,
    ) -> Result<Self, CoreError> {
        let turn_timeouts = TurnTimeouts::new(
            Duration::from_secs(config.orchestrator.turn_idle_timeout_secs),
            Duration::from_secs(config.orchestrator.turn_max_timeout_secs),
        );
        let blocked_env_vars = config.configured_secret_env_vars();
        let claude_config_override = claude_config_override.filter(|_| {
            !blocked_env_vars
                .iter()
                .any(|key| key == "CLAUDE_CONFIG_DIR")
        });
        let mut adapters: BTreeMap<RuntimeId, Arc<dyn RuntimeAdapter>> = BTreeMap::new();
        let mut skip_discovery = BTreeSet::new();
        for (name, agent_cfg) in &config.agents {
            if !agent_cfg.enabled {
                continue;
            }
            let runtime_id = RuntimeId::new(name)?;
            let adapter: Arc<dyn RuntimeAdapter> = match agent_cfg.runtime_type {
                RuntimeType::CodexAppServer => Arc::new(
                    CodexAppServerAdapter::new(
                        runtime_id.clone(),
                        agent_cfg.clone(),
                        config.limits,
                        tracer.clone(),
                    )
                    .with_turn_timeouts(turn_timeouts)
                    .with_mcp_access_mode(config.mcp.access_mode)
                    .with_blocked_env_vars(blocked_env_vars.clone()),
                ),
                RuntimeType::ClaudeCode => Arc::new(ClaudeCodeAdapter::new(
                    runtime_id.clone(),
                    agent_cfg.clone(),
                    config.limits,
                    tracer.clone(),
                    turn_timeouts,
                    ClaudeLaunchOptions {
                        blocked_env_vars: blocked_env_vars.clone(),
                        config_override: claude_config_override.clone(),
                        mcp_mode: config.mcp.access_mode,
                        use_sdk_broker: config.mcp.broker.transport == "auto",
                    },
                )),
                RuntimeType::Acp => Arc::new(
                    AntigravityAcpAdapter::new(
                        runtime_id.clone(),
                        agent_cfg.clone(),
                        config.limits,
                        tracer.clone(),
                    )
                    .with_turn_timeouts(turn_timeouts)
                    .with_mcp_access_mode(config.mcp.access_mode)
                    .with_blocked_env_vars(blocked_env_vars.clone()),
                ),
            };
            if !agent_cfg.discover_models {
                skip_discovery.insert(runtime_id.clone());
            }
            adapters.insert(runtime_id, adapter);
        }

        Ok(Self {
            adapters,
            skip_discovery,
            cache_ttl_secs: config.orchestrator.model_cache_ttl_secs,
            cache,
            redactor: tracer.shared_redactor(),
        })
    }

    /// Builds an [`AgentRegistry`] from explicit adapter instances (used by
    /// contract tests with simulated runtimes).
    #[must_use]
    pub fn with_adapters(
        adapters: Vec<Arc<dyn RuntimeAdapter>>,
        cache_ttl_secs: u64,
        cache: Option<Arc<dyn CatalogCache>>,
    ) -> Self {
        let mut map = BTreeMap::new();
        for adapter in adapters {
            map.insert(adapter.runtime_id().clone(), adapter);
        }
        Self {
            adapters: map,
            skip_discovery: BTreeSet::new(),
            cache_ttl_secs,
            cache,
            redactor: SharedRedactor::default(),
        }
    }

    /// Looks up a registered runtime adapter by identifier.
    #[must_use]
    pub fn adapter(&self, runtime_id: &RuntimeId) -> Option<Arc<dyn RuntimeAdapter>> {
        self.adapters.get(runtime_id).cloned()
    }

    /// Discovers models across runtimes with discovery enabled in parallel, using SQLite
    /// `model_cache` (validated by binary version and TTL) unless `force_refresh` is set.
    pub async fn discover_all(&self, force_refresh: bool) -> UnifiedCatalog {
        self.discover(self.adapters.keys(), force_refresh).await
    }

    /// Discovers only `runtime_ids` in parallel, always asking the runtime instead
    /// of the cache. Unknown runtimes and those with discovery disabled are skipped.
    pub async fn rediscover(&self, runtime_ids: &[RuntimeId]) -> UnifiedCatalog {
        self.discover(runtime_ids, true).await
    }

    async fn discover(
        &self,
        runtime_ids: impl IntoIterator<Item = &RuntimeId>,
        force_refresh: bool,
    ) -> UnifiedCatalog {
        let tasks = runtime_ids
            .into_iter()
            .filter(|id| !self.skip_discovery.contains(*id))
            .filter_map(|id| self.adapters.get_key_value(id))
            .map(|(id, adapter)| {
                let task = discover_single_runtime(
                    id.clone(),
                    Arc::clone(adapter),
                    self.cache.clone(),
                    self.cache_ttl_secs,
                    force_refresh,
                    self.redactor.clone(),
                );
                (id.clone(), task)
            });

        let mut catalog = UnifiedCatalog::default();
        for (runtime_id, outcome) in join_keyed(tasks).await {
            match outcome {
                Ok(Ok(entry)) => catalog.runtimes.push(entry),
                Ok(Err(failure)) => catalog.failures.push(failure),
                Err(err) => {
                    let reason = format!("model discovery {}", describe_join_error(&err));
                    tracing::warn!(runtime_id = %runtime_id, "{reason}");
                    catalog.failures.push(DiscoveryFailure {
                        runtime_id,
                        kind: DiscoveryFailureKind::Other,
                        reason,
                    });
                }
            }
        }

        catalog
            .runtimes
            .sort_by(|a, b| a.catalog.runtime_id.cmp(&b.catalog.runtime_id));
        catalog
            .failures
            .sort_by(|a, b| a.runtime_id.cmp(&b.runtime_id));
        catalog
    }

    /// Releases this logical session on every adapter, including pending starts.
    pub async fn close_session(&self, session_id: &kat0_nexus_core::session::SessionId) {
        for adapter in self.adapters.values() {
            adapter.close_session(session_id).await;
        }
    }

    /// Cleanly terminates child process groups owned by every registered runtime.
    pub async fn shutdown_all(&self) {
        let mut set = JoinSet::new();
        for adapter in self.adapters.values() {
            let adapter = Arc::clone(adapter);
            set.spawn(async move {
                let _ = adapter.shutdown().await;
            });
        }
        while set.join_next().await.is_some() {}
    }
}

async fn discover_single_runtime(
    runtime_id: RuntimeId,
    adapter: Arc<dyn RuntimeAdapter>,
    cache: Option<Arc<dyn CatalogCache>>,
    ttl_secs: u64,
    force_refresh: bool,
    redactor: SharedRedactor,
) -> Result<RuntimeCatalogEntry, DiscoveryFailure> {
    let now_ms = now_epoch_ms();

    if !force_refresh
        && let Some(cache_handle) = &cache
        && let Ok(current_version) = adapter.binary_version().await
        && let Ok(Some(cached)) = cache_handle.get_cached_catalog(runtime_id.clone()).await
        && cached.is_fresh(&current_version, now_ms)
        && let Ok(parsed) = serde_json::from_str::<RuntimeCatalog>(&cached.models_json)
        && parsed.catalog_format == kat0_nexus_core::runtime::CURRENT_CATALOG_FORMAT
    {
        return Ok(RuntimeCatalogEntry {
            catalog: parsed,
            from_cache: true,
        });
    }

    let discovered = tokio::time::timeout(DISCOVERY_TIMEOUT, adapter.discover_models())
        .await
        .unwrap_or_else(|_| {
            Err(CoreError::RuntimeTimedOut(format!(
                "model discovery timed out after {}s",
                DISCOVERY_TIMEOUT.as_secs()
            )))
        })
        .map_err(|err| DiscoveryFailure {
            runtime_id: runtime_id.clone(),
            kind: DiscoveryFailureKind::from(&err),
            reason: err.to_string(),
        })?;

    if let Some(cache_handle) = &cache
        && let Ok(models_json) = serde_json::to_string(&discovered)
    {
        let record = CachedCatalogRecord {
            runtime_id: discovered.runtime_id.clone(),
            binary_version: discovered.binary_version.clone(),
            models_json,
            cached_at_ms: now_ms,
            ttl_secs,
        };
        if let Err(err) = cache_handle.put_cached_catalog(record).await {
            tracing::warn!("{}", cache_write_warning(&runtime_id, &err, &redactor));
        }
    }

    Ok(RuntimeCatalogEntry {
        catalog: discovered,
        from_cache: false,
    })
}

/// Text logged when a discovered catalog could not be cached for later runs.
fn cache_write_warning(
    runtime_id: &RuntimeId,
    err: &CoreError,
    redactor: &SharedRedactor,
) -> String {
    redactor.redact(&format!(
        "could not cache the models of runtime '{runtime_id}'; they stay available for now: {err}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_kind_follows_the_error_type_and_ignores_its_text() {
        let text = || "authentication timed out: not installed".to_owned();
        let auth = CoreError::RuntimeAuthRequired {
            runtime: "codex".to_owned(),
            detail: text(),
        };
        for (err, kind) in [
            (
                CoreError::RuntimeNotInstalled(text()),
                DiscoveryFailureKind::NotInstalled,
            ),
            (auth, DiscoveryFailureKind::AuthRequired),
            (
                CoreError::RuntimeTimedOut(text()),
                DiscoveryFailureKind::TimedOut,
            ),
            (
                CoreError::RuntimeUnsupportedVersion(text()),
                DiscoveryFailureKind::UnsupportedVersion,
            ),
            (CoreError::Runtime(text()), DiscoveryFailureKind::Other),
        ] {
            assert_eq!(DiscoveryFailureKind::from(&err), kind);
        }
    }

    #[test]
    fn cache_write_warning_names_the_runtime_and_redacts_secrets() -> Result<(), CoreError> {
        let redactor = SharedRedactor::default();
        redactor.register("sk-cache-secret-123456".into());
        let warning = cache_write_warning(
            &RuntimeId::new("codex")?,
            &CoreError::Storage("disk full near sk-cache-secret-123456".to_owned()),
            &redactor,
        );
        assert!(warning.contains("'codex'"));
        assert!(warning.contains("disk full"));
        assert!(!warning.contains("sk-cache-secret-123456"));
        Ok(())
    }

    #[tokio::test]
    async fn discovery_skips_opted_out_runtime_even_on_refresh() -> Result<(), CoreError> {
        let mut config = NexusConfig::default();
        for agent in config.agents.values_mut() {
            agent.enabled = false;
        }
        assert!(config.agents.contains_key("codex"));
        if let Some(codex) = config.agents.get_mut("codex") {
            codex.enabled = true;
            codex.discover_models = false;
            codex.command = "nonexistent-stage5-codex".to_owned();
        }
        let tracer = WireTracer::new(
            false,
            512,
            kat0_nexus_core::redaction::SecretRedactor::default(),
        )?;
        let registry = AgentRegistry::from_config(&config, tracer, None)?;
        assert!(registry.adapter(&RuntimeId::new("codex")?).is_some());
        for force in [false, true] {
            assert_eq!(
                registry.discover_all(force).await,
                UnifiedCatalog::default()
            );
        }
        Ok(())
    }
}
