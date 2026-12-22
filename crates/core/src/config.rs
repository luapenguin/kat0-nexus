// SPDX-License-Identifier: AGPL-3.0-only

//! Strict, versioned configuration schema for `~/.config/kat0-nexus/kat0-nexus.toml`.
//!
//! Every configuration struct uses `#[serde(deny_unknown_fields)]` to fail fast
//! on typos or unexpected keys.

use std::collections::BTreeMap;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::mcp::validate_local_http_url;
use crate::permissions::{PermissionDecision, has_shell_metacharacters, is_shell_program};
use crate::rules::{PermissionRule, PermissionRuleSet};

/// Upper bound on configured parallel subagent concurrency (`orchestrator.max_parallel_agents`).
const MAX_PARALLEL_AGENTS_CAP: usize = 64;
/// Hard upper bound on `limits.max_message_bytes` (64 MiB).
const MAX_MESSAGE_BYTES_CAP: usize = 64 * 1024 * 1024;
/// Hard upper bound on `limits.max_tool_output_bytes` (16 MiB).
pub const MAX_TOOL_OUTPUT_BYTES_CAP: usize = 16 * 1024 * 1024;
/// Hard upper bound on `limits.max_trace_line_bytes` (1 MiB).
const MAX_TRACE_LINE_BYTES_CAP: usize = 1024 * 1024;
/// Hard upper bound on `limits.max_terminal_stream_bytes` (32 MiB).
const MAX_TERMINAL_STREAM_BYTES_CAP: usize = 32 * 1024 * 1024;

/// Minimum backward-compatible `kat0-nexus.toml` schema version.
const MIN_SUPPORTED_SCHEMA_VERSION: u32 = 1;
/// Latest supported `kat0-nexus.toml` schema version (ADR-0007).
pub const SUPPORTED_SCHEMA_VERSION: u32 = 2;

/// Root configuration loaded from `~/.config/kat0-nexus/kat0-nexus.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NexusConfig {
    /// Explicit configuration schema version.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Core orchestrator settings.
    #[serde(default)]
    pub orchestrator: OrchestratorConfig,
    /// Configured external runtime adapters keyed by runtime name.
    #[serde(default = "default_agents")]
    pub agents: BTreeMap<String, AgentConfig>,
    /// Shared session engine settings.
    #[serde(default)]
    pub session: SessionConfig,
    /// Centralized MCP manager settings.
    #[serde(default)]
    pub mcp: McpConfig,
    /// Context optimization engine settings.
    #[serde(default)]
    pub context: ContextConfig,
    /// Workspace trust detection settings.
    #[serde(default)]
    pub workspace: WorkspaceConfig,
    /// Workspace permission policy defaults.
    #[serde(default)]
    pub permissions: PermissionsConfig,
    /// Token and savings telemetry settings.
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    /// Bounded byte quotas for protocol frames, tool outputs, and wire traces.
    #[serde(default)]
    pub limits: PayloadLimits,
}

impl Default for NexusConfig {
    fn default() -> Self {
        Self {
            schema_version: SUPPORTED_SCHEMA_VERSION,
            orchestrator: OrchestratorConfig::default(),
            agents: default_agents(),
            session: SessionConfig::default(),
            mcp: McpConfig::default(),
            context: ContextConfig::default(),
            workspace: WorkspaceConfig::default(),
            permissions: PermissionsConfig::default(),
            telemetry: TelemetryConfig::default(),
            limits: PayloadLimits::default(),
        }
    }
}

impl NexusConfig {
    /// Parses and validates a `kat0-nexus.toml` document.
    pub fn from_toml_str(input: &str) -> Result<Self, CoreError> {
        let cfg: Self =
            toml::from_str(input).map_err(|err| CoreError::InvalidConfig(err.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates cross-field invariants on a parsed configuration.
    pub fn validate(&self) -> Result<(), CoreError> {
        if !(MIN_SUPPORTED_SCHEMA_VERSION..=SUPPORTED_SCHEMA_VERSION).contains(&self.schema_version)
        {
            return Err(CoreError::InvalidConfig(format!(
                "unsupported schema_version {} (supported: {MIN_SUPPORTED_SCHEMA_VERSION}..={SUPPORTED_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        for (field, configured, supported) in [
            ("session.backend", self.session.backend.as_str(), "sqlite"),
            (
                "context.strategy",
                self.context.strategy.as_str(),
                "incremental",
            ),
            (
                "context.retrieval.backend",
                self.context.retrieval.backend.as_str(),
                "sqlite-fts5",
            ),
            ("workspace.source", self.workspace.source.as_str(), "acp"),
            (
                "permissions.scope",
                self.permissions.scope.as_str(),
                "workspace",
            ),
            (
                "permissions.mcp.scope",
                self.permissions.mcp.scope.as_str(),
                "workspace",
            ),
        ] {
            if configured != supported {
                return Err(CoreError::InvalidConfig(format!(
                    "{field} only supports '{supported}'"
                )));
            }
        }
        for (field, enabled) in [
            ("workspace.auto_detect", self.workspace.auto_detect),
            (
                "workspace.inherit_permissions",
                self.workspace.inherit_permissions,
            ),
            ("permissions.mcp.inherit", self.permissions.mcp.inherit),
        ] {
            if !enabled {
                return Err(CoreError::InvalidConfig(format!("{field} must be true")));
            }
        }
        let compression = &self.context.compression;
        if compression.engine != LEGACY_COMPRESSION_ENGINE
            && (!matches!(
                compression.backend,
                CompressionBackend::Noop | CompressionBackend::Lexical
            ) || compression.engine != compression.backend.as_str())
        {
            return Err(CoreError::InvalidConfig(
                "context.compression.engine must match context.compression.backend ('noop' or 'lexical'); the legacy 'llmlingua-2' value is accepted for compatibility".to_owned(),
            ));
        }
        if compression.model != LEGACY_COMPRESSION_MODEL {
            return Err(CoreError::InvalidConfig(
                "context.compression.model cannot select a runtime model; remove the custom value to use the default".to_owned(),
            ));
        }
        let tokens = &self.telemetry.tokens;
        if tokens.enabled {
            for (field, enabled) in [
                ("telemetry.tokens.track_per_agent", tokens.track_per_agent),
                (
                    "telemetry.tokens.track_per_session",
                    tokens.track_per_session,
                ),
            ] {
                if !enabled {
                    return Err(CoreError::InvalidConfig(format!(
                        "{field} must be true when token telemetry is enabled; disable telemetry.tokens.enabled to omit those records"
                    )));
                }
            }
        }
        if self.orchestrator.max_parallel_agents == 0
            || self.orchestrator.max_parallel_agents > MAX_PARALLEL_AGENTS_CAP
        {
            return Err(CoreError::InvalidConfig(format!(
                "orchestrator.max_parallel_agents must be in 1..={MAX_PARALLEL_AGENTS_CAP}"
            )));
        }
        if self.orchestrator.turn_idle_timeout_secs == 0
            || self.orchestrator.turn_idle_timeout_secs > 3_600
        {
            return Err(CoreError::InvalidConfig(
                "orchestrator.turn_idle_timeout_secs must be in 1..=3600".to_owned(),
            ));
        }
        if self.orchestrator.turn_max_timeout_secs == 0
            || self.orchestrator.turn_max_timeout_secs > 7_200
        {
            return Err(CoreError::InvalidConfig(
                "orchestrator.turn_max_timeout_secs must be in 1..=7200".to_owned(),
            ));
        }
        if self.orchestrator.turn_idle_timeout_secs > self.orchestrator.turn_max_timeout_secs {
            return Err(CoreError::InvalidConfig(
                "orchestrator.turn_idle_timeout_secs must be <= orchestrator.turn_max_timeout_secs"
                    .to_owned(),
            ));
        }
        if !self.session.persist_history {
            return Err(CoreError::InvalidConfig(
                "session.persist_history must be true because diskless sessions are unsupported"
                    .to_owned(),
            ));
        }
        if self.session.max_queued_prompts > 4 {
            return Err(CoreError::InvalidConfig(format!(
                "session.max_queued_prompts must be in 0..=4, got {}",
                self.session.max_queued_prompts
            )));
        }
        let memory = self.context.workspace_memory;
        if !(1..=16).contains(&memory.max_hints)
            || !(1..=180).contains(&memory.half_life_days)
            || !(32..=2000).contains(&memory.max_tracked_files)
        {
            return Err(CoreError::InvalidConfig("context.workspace_memory requires max_hints 1..=16, half_life_days 1..=180 and max_tracked_files 32..=2000".into()));
        }
        if self.context.max_handoff_tokens == 0 || self.context.max_handoff_tokens > 128_000 {
            return Err(CoreError::InvalidConfig(
                "context.max_handoff_tokens must be in 1..=128000".to_owned(),
            ));
        }
        if self.context.compression.execution != "local" {
            return Err(CoreError::InvalidConfig(format!(
                "context.compression.execution must be 'local' (remote compression APIs are forbidden), got '{}'",
                self.context.compression.execution
            )));
        }
        if self.context.compression.backend == CompressionBackend::Reference {
            return Err(CoreError::InvalidConfig(
                "context.compression.backend 'reference' is an offline evaluation backend and is not available at runtime; use 'noop' or 'lexical'".to_owned(),
            ));
        }
        if self.context.compression.fallback != "uncompressed" {
            return Err(CoreError::InvalidConfig(format!(
                "context.compression.fallback must be 'uncompressed', got '{}'",
                self.context.compression.fallback
            )));
        }
        if self.context.compression.enabled && !self.context.compression.preserve_critical_content {
            return Err(CoreError::InvalidConfig(
                "context.compression.preserve_critical_content must remain true when compression is enabled"
                    .to_owned(),
            ));
        }
        if !matches!(
            self.permissions.profile.as_str(),
            "workspace-write" | "read-only"
        ) {
            return Err(CoreError::InvalidConfig(format!(
                "permissions.profile must be 'workspace-write' or 'read-only', got '{}'",
                self.permissions.profile
            )));
        }
        if self.permissions.profile == "read-only"
            && self
                .permissions
                .rules
                .allow
                .iter()
                .any(|rule| matches!(rule, PermissionRule::FsWrite { .. }))
        {
            return Err(CoreError::InvalidConfig(
                "permissions.profile = 'read-only' conflicts with an allow rule for fs_write"
                    .to_owned(),
            ));
        }
        if !self.agents.contains_key(&self.orchestrator.default_agent) {
            return Err(CoreError::InvalidConfig(format!(
                "orchestrator.default_agent '{}' is not defined under [agents]",
                self.orchestrator.default_agent
            )));
        }
        for (name, agent) in &self.agents {
            if agent.command.trim().is_empty() {
                return Err(CoreError::InvalidConfig(format!(
                    "agents.{name}.command must not be empty"
                )));
            }
        }
        if self.mcp.allow_manual_runtime_config {
            return Err(CoreError::InvalidConfig(
                "mcp.allow_manual_runtime_config must remain false so kat0-nexus manages local MCP injection centrally"
                    .to_owned(),
            ));
        }
        if !matches!(
            self.mcp.broker.transport.as_str(),
            "auto" | "http" | "stdio"
        ) {
            return Err(CoreError::InvalidConfig(format!(
                "mcp.broker.transport must be 'auto', 'http', or 'stdio', got '{}'",
                self.mcp.broker.transport
            )));
        }
        if !self.mcp.broker.require_session_auth {
            return Err(CoreError::InvalidConfig(
                "mcp.broker.require_session_auth must remain true to protect the local loopback broker"
                    .to_owned(),
            ));
        }
        for (name, server) in &self.mcp.servers {
            server.validate(name)?;
        }
        self.permissions.rules.validate()?;
        self.limits.validate()?;
        Ok(())
    }
    /// Returns all unique environment variable names declared as `token_env`
    /// across configured local MCP servers so subprocess spawners unconditionally
    /// strip them from inherited child environments.
    #[must_use]
    pub fn configured_secret_env_vars(&self) -> Vec<String> {
        let mut vars: Vec<String> = self
            .mcp
            .servers
            .values()
            .filter_map(|srv| srv.token_env.as_deref())
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect();
        vars.sort();
        vars.dedup();
        vars
    }

    /// Returns `true` when any configured MCP server declares an external `token_command`.
    #[must_use]
    pub fn has_any_token_command(&self) -> bool {
        self.mcp
            .servers
            .values()
            .any(|srv| srv.token_command.is_some())
    }
}

fn validate_mcp_server_name(server_name: &str) -> Result<(), CoreError> {
    if server_name.is_empty()
        || server_name.len() > 64
        || !server_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(CoreError::InvalidConfig(format!(
            "mcp.servers key '{server_name}' must be 1..=64 ASCII [A-Za-z0-9._-] characters"
        )));
    }
    Ok(())
}

const fn default_schema_version() -> u32 {
    SUPPORTED_SCHEMA_VERSION
}

const fn default_true() -> bool {
    true
}

fn default_agents() -> BTreeMap<String, AgentConfig> {
    let mut map = BTreeMap::new();
    map.insert(
        "codex".to_owned(),
        AgentConfig {
            enabled: true,
            runtime_type: RuntimeType::CodexAppServer,
            command: RuntimeType::CodexAppServer.official_command().to_owned(),
            args: vec!["app-server".to_owned()],
            discover_models: true,
        },
    );
    map.insert(
        "antigravity".to_owned(),
        AgentConfig {
            enabled: true,
            runtime_type: RuntimeType::Acp,
            command: RuntimeType::Acp.official_command().to_owned(),
            args: vec!["acp".to_owned(), "--process-per-session".to_owned()],
            discover_models: true,
        },
    );
    map.insert(
        "claude".to_owned(),
        AgentConfig {
            enabled: true,
            runtime_type: RuntimeType::ClaudeCode,
            command: RuntimeType::ClaudeCode.official_command().to_owned(),
            args: Vec::new(),
            discover_models: true,
        },
    );
    map.insert(
        "opencode".to_owned(),
        AgentConfig {
            enabled: false,
            runtime_type: RuntimeType::Acp,
            command: "opencode".to_owned(),
            args: vec!["acp".to_owned()],
            discover_models: true,
        },
    );
    map
}

/// Top-level orchestrator configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrchestratorConfig {
    /// Default runtime key selected on new sessions.
    #[serde(default = "default_agent_name")]
    pub default_agent: String,
    /// Upper bound on concurrent agent executions.
    #[serde(default = "default_max_parallel")]
    pub max_parallel_agents: usize,
    /// Local TTL in seconds for cached discovered model catalogs.
    #[serde(default = "default_model_cache_ttl")]
    pub model_cache_ttl_secs: u64,
    /// Per-turn inactivity timeout in seconds, reset on every valid runtime
    /// notification or callback (`1..=3600`, default `120`).
    #[serde(default = "default_turn_idle_timeout_secs")]
    pub turn_idle_timeout_secs: u64,
    /// Hard maximum wall-clock duration in seconds for a single turn
    /// (`1..=7200`, default `1800`).
    #[serde(default = "default_turn_max_timeout_secs")]
    pub turn_max_timeout_secs: u64,
}

impl Default for OrchestratorConfig {
    fn default() -> Self {
        Self {
            default_agent: default_agent_name(),
            max_parallel_agents: default_max_parallel(),
            model_cache_ttl_secs: default_model_cache_ttl(),
            turn_idle_timeout_secs: default_turn_idle_timeout_secs(),
            turn_max_timeout_secs: default_turn_max_timeout_secs(),
        }
    }
}

fn default_agent_name() -> String {
    "codex".to_owned()
}

const fn default_max_parallel() -> usize {
    1
}

const fn default_model_cache_ttl() -> u64 {
    300
}

const fn default_turn_idle_timeout_secs() -> u64 {
    120
}

const fn default_turn_max_timeout_secs() -> u64 {
    1_800
}

/// Supported external runtime protocol types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeType {
    /// OpenAI Codex CLI App Server JSON-RPC protocol.
    CodexAppServer,
    /// Standard Agent Client Protocol (ACP) runtime.
    Acp,
    /// Claude Code CLI stream-JSON protocol.
    ClaudeCode,
}

impl RuntimeType {
    /// Executable name of the official CLI launched by default for this protocol.
    #[must_use]
    pub const fn official_command(self) -> &'static str {
        match self {
            Self::CodexAppServer => "codex",
            Self::Acp => "agy",
            Self::ClaudeCode => "claude",
        }
    }

    /// Arguments that start the interactive login of the official CLI.
    #[must_use]
    pub const fn login_args(self) -> &'static [&'static str] {
        match self {
            Self::CodexAppServer | Self::Acp => &["login"],
            Self::ClaudeCode => &["auth", "login"],
        }
    }

    /// Login command shown to the user for the configured executable.
    #[must_use]
    pub fn login_command(self, command: &str) -> String {
        format!("{command} {}", self.login_args().join(" "))
    }

    /// Stable ACP authentication method identifier of a configured agent.
    #[must_use]
    pub fn login_method_id(agent_name: &str) -> String {
        format!("{agent_name}-login")
    }
}

/// Configuration for a single external native runtime binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// Whether this runtime is enabled for discovery and routing.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Communication protocol adapter.
    #[serde(rename = "type")]
    pub runtime_type: RuntimeType,
    /// Official executable name on `PATH` or absolute path.
    pub command: String,
    /// Separated command arguments (never passed through a shell).
    #[serde(default)]
    pub args: Vec<String>,
    /// Whether to dynamically discover models from this runtime.
    #[serde(default = "default_true")]
    pub discover_models: bool,
}

/// Session persistence and checkpointing settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionConfig {
    /// Persistence backend (`sqlite`).
    #[serde(default = "default_sqlite")]
    pub backend: String,
    /// Persist original append-only history locally. Must be enabled.
    #[serde(default = "default_true")]
    pub persist_history: bool,
    /// Enable cross-runtime context handoffs.
    #[serde(default = "default_true")]
    pub context_handoff: bool,
    /// Enable conservative checkpoint tracking.
    #[serde(default = "default_true")]
    pub checkpoint: bool,
    /// Emit a concise, runtime-confirmed active model banner in ACP clients
    /// when starting or switching `(runtime_id, model_id)`.
    #[serde(default = "default_true")]
    pub announce_active_model: bool,
    /// Optional bounded FIFO prompt queue depth (`0..=4`, default `0`) for ACP
    /// clients without a built-in UI queue. Editors like Zed manage their own
    /// queue and should keep this at `0`.
    #[serde(default)]
    pub max_queued_prompts: usize,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            backend: default_sqlite(),
            persist_history: true,
            context_handoff: true,
            checkpoint: true,
            announce_active_model: true,
            max_queued_prompts: 0,
        }
    }
}

fn default_sqlite() -> String {
    "sqlite".to_owned()
}

/// Access mode controlling how `kat0-nexus` delivers local MCP servers to runtimes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum McpAccessMode {
    /// Aggregate all configured local MCPs behind `kat0-nexus`'s hardened local
    /// loopback/STDIO broker with centralized policy, progressive discovery,
    /// and credential isolation.
    #[serde(alias = "broker-only")]
    LocalBroker,
    /// Expose each configured local MCP server individually to runtimes while
    /// strictly enforcing local-only transports (STDIO or loopback HTTP) and
    /// keeping upstream credentials isolated inside `kat0-nexus`.
    LocalIndividual,
}

impl McpAccessMode {
    /// Stable display and configuration string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalBroker => "local-broker",
            Self::LocalIndividual => "local-individual",
        }
    }
}

/// Role of a configured local MCP server entry in `kat0-nexus.toml`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum McpServerRole {
    /// Standalone individual local MCP server (e.g. `rust-code-mcp`, `engram-mcp`).
    #[default]
    Individual,
    /// Local centralized MCP broker/hub aggregating multiple MCPs (e.g. local MCPHub).
    Broker,
}

impl McpServerRole {
    /// Stable display string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Individual => "individual",
            Self::Broker => "broker",
        }
    }
}

/// Policy governing how `kat0-nexus` handles `mcpServers` forwarded by an ACP
/// client during `session/new` or `session/load`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClientForwardedMcpPolicy {
    /// Silently ignore client-forwarded `mcpServers` without starting or
    /// persisting them.
    Ignore,
    /// Ignore client-forwarded `mcpServers` and emit a redacted notice listing
    /// only their server names and how to configure them in `kat0-nexus.toml`.
    #[default]
    Notify,
    /// Stage eligible local STDIO servers for explicit user consent before
    /// importing them under `kat0-nexus`'s local MCP manager (never persists
    /// client `env`/`headers` and never edits editor configuration files).
    ImportWithConsent,
}

impl ClientForwardedMcpPolicy {
    /// Stable configuration and diagnostic tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ignore => "ignore",
            Self::Notify => "notify",
            Self::ImportWithConsent => "import-with-consent",
        }
    }
}

/// Tool discovery mode exposed by the local MCP broker.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolDiscoveryMode {
    /// Exposes lightweight discovery/invocation meta-tools to avoid flooding
    /// agent context with hundreds of upstream JSON schemas (default).
    #[default]
    Progressive,
    /// Exposes every discovered upstream MCP tool directly in `tools/list`.
    Direct,
}

impl ToolDiscoveryMode {
    /// Stable configuration and diagnostic string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Progressive => "progressive",
            Self::Direct => "direct",
        }
    }
}

impl std::fmt::Display for ToolDiscoveryMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Centralized local MCP manager configuration.
///
/// MCP servers are completely optional: leaving `servers` empty or setting
/// `enabled = false` runs sessions normally without requiring MCPHub or any
/// external MCP broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpConfig {
    /// Enable local MCP management and runtime injection.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Automatically discover tools from configured local MCP servers.
    #[serde(default = "default_true")]
    pub auto_discover: bool,
    /// Automatically inject local MCP endpoints into supported runtimes.
    #[serde(default = "default_true")]
    pub auto_inject: bool,
    /// Tool discovery strategy (`progressive` or `direct`).
    #[serde(default)]
    pub tool_discovery: ToolDiscoveryMode,
    /// Delivery mode (`local-broker` or `local-individual`).
    #[serde(default = "default_access_mode")]
    pub access_mode: McpAccessMode,
    /// Must remain `false` to avoid editing or relying on manual per-agent global configs.
    #[serde(default)]
    pub allow_manual_runtime_config: bool,
    /// Policy for `mcpServers` forwarded by ACP clients in `session/new` / `session/load`.
    #[serde(default)]
    pub client_forwarded: ClientForwardedMcpPolicy,
    /// Local broker listener settings (used when `access_mode = "local-broker"` or
    /// when proxying credentialed local servers).
    #[serde(default)]
    pub broker: McpBrokerConfig,
    /// Configured strictly local MCP servers (individual local servers and/or a
    /// local centralized broker/hub such as MCPHub). Empty by default.
    #[serde(default)]
    pub servers: BTreeMap<String, McpServerConfig>,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_discover: true,
            auto_inject: true,
            tool_discovery: ToolDiscoveryMode::Progressive,
            access_mode: McpAccessMode::LocalBroker,
            allow_manual_runtime_config: false,
            client_forwarded: ClientForwardedMcpPolicy::Notify,
            broker: McpBrokerConfig::default(),
            servers: BTreeMap::new(),
        }
    }
}

const fn default_access_mode() -> McpAccessMode {
    McpAccessMode::LocalBroker
}

/// Local MCP broker listener settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpBrokerConfig {
    /// Transport mode (`auto`, `http`, or `stdio`).
    #[serde(default = "default_auto")]
    pub transport: String,
    /// Require per-session authentication on local HTTP endpoints.
    #[serde(default = "default_true")]
    pub require_session_auth: bool,
}

impl Default for McpBrokerConfig {
    fn default() -> Self {
        Self {
            transport: default_auto(),
            require_session_auth: true,
        }
    }
}

fn default_auto() -> String {
    "auto".to_owned()
}

/// Configuration for a strictly local MCP server (never contains literal secrets).
///
/// Supports either:
/// - `transport = "stdio"` with `command` (and optional `args`, `env`), or
/// - `transport = "streamable-http"` with a strictly loopback `url` (`127.0.0.1`, `::1`, or `localhost`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerConfig {
    /// Whether this local MCP server is enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Logical role (`individual` or `broker`).
    #[serde(default)]
    pub role: McpServerRole,
    /// Local transport (`stdio` or `streamable-http`).
    pub transport: String,
    /// Strictly loopback HTTP(S) URL (required when `transport = "streamable-http"`).
    #[serde(default)]
    pub url: Option<String>,
    /// Local executable name or path (required when `transport = "stdio"`).
    #[serde(default)]
    pub command: Option<String>,
    /// Separated command arguments for `transport = "stdio"` (never passed through a shell).
    #[serde(default)]
    pub args: Vec<String>,
    /// Optional non-secret environment variables for `transport = "stdio"`.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Optional environment variable name holding a bearer token.
    #[serde(default)]
    pub token_env: Option<String>,
    /// Optional path to a restricted-permission token file for GUI sessions.
    #[serde(default)]
    pub token_file: Option<String>,
    /// Optional OS keyring service name for desktop GUI sessions.
    #[serde(default)]
    pub keyring_service: Option<String>,
    /// Optional OS keyring account/username paired with `keyring_service`.
    #[serde(default)]
    pub keyring_account: Option<String>,
    /// Optional external command argv (no shell interpolation) printing the bearer token on stdout.
    #[serde(default)]
    pub token_command: Option<Vec<String>>,
}

impl McpServerConfig {
    /// Returns `true` when at least one credential source is configured for this server.
    #[must_use]
    pub fn has_credential_source(&self) -> bool {
        self.token_env.is_some()
            || self.token_file.is_some()
            || (self.keyring_service.is_some() && self.keyring_account.is_some())
            || self.token_command.is_some()
    }

    /// Validates strictly local transport constraints and well-formed credential references.
    pub fn validate(&self, server_name: &str) -> Result<(), CoreError> {
        validate_mcp_server_name(server_name)?;
        match self.transport.as_str() {
            "streamable-http" => {
                let Some(url) = &self.url else {
                    return Err(CoreError::InvalidConfig(format!(
                        "mcp.servers.{server_name}.url is required for transport 'streamable-http'"
                    )));
                };
                validate_local_http_url(url)?;
                if self.command.is_some() {
                    return Err(CoreError::InvalidConfig(format!(
                        "mcp.servers.{server_name}.command is not allowed for transport 'streamable-http'"
                    )));
                }
            }
            "stdio" => {
                let Some(cmd) = &self.command else {
                    return Err(CoreError::InvalidConfig(format!(
                        "mcp.servers.{server_name}.command is required for transport 'stdio'"
                    )));
                };
                if cmd.trim().is_empty() {
                    return Err(CoreError::InvalidConfig(format!(
                        "mcp.servers.{server_name}.command must not be empty"
                    )));
                }
                if self.url.is_some() {
                    return Err(CoreError::InvalidConfig(format!(
                        "mcp.servers.{server_name}.url is not allowed for transport 'stdio'"
                    )));
                }
            }
            other => {
                return Err(CoreError::InvalidConfig(format!(
                    "mcp.servers.{server_name}.transport must be 'stdio' or 'streamable-http', got '{other}'"
                )));
            }
        }

        if let Some(env_name) = &self.token_env
            && env_name.trim().is_empty()
        {
            return Err(CoreError::InvalidConfig(format!(
                "mcp.servers.{server_name}.token_env must not be empty"
            )));
        }
        if let Some(file_path) = &self.token_file {
            let trimmed = file_path.trim();
            if trimmed.is_empty() || trimmed.contains('\0') {
                return Err(CoreError::InvalidConfig(format!(
                    "mcp.servers.{server_name}.token_file must not be empty or contain NUL"
                )));
            }
            let p = Path::new(trimmed);
            if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
                return Err(CoreError::InvalidConfig(format!(
                    "mcp.servers.{server_name}.token_file '{file_path}' must be an absolute path without '..'"
                )));
            }
        }
        match (&self.keyring_service, &self.keyring_account) {
            (Some(service), Some(account)) => {
                if service.trim().is_empty() || account.trim().is_empty() {
                    return Err(CoreError::InvalidConfig(format!(
                        "mcp.servers.{server_name}.keyring_service and keyring_account must not be empty"
                    )));
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(CoreError::InvalidConfig(format!(
                    "mcp.servers.{server_name} must configure both keyring_service and keyring_account together"
                )));
            }
            (None, None) => {}
        }
        if let Some(cmd) = &self.token_command {
            let Some(program) = cmd.first().map(|s| s.trim()) else {
                return Err(CoreError::InvalidConfig(format!(
                    "mcp.servers.{server_name}.token_command must include a non-empty program name"
                )));
            };
            if program.is_empty()
                || program.contains('\0')
                || program.chars().any(char::is_whitespace)
                || has_shell_metacharacters(program)
                || is_shell_program(program)
            {
                return Err(CoreError::InvalidConfig(format!(
                    "mcp.servers.{server_name}.token_command program '{program}' must be a direct non-shell executable without whitespace or shell metacharacters"
                )));
            }
            if program.contains('/') || program.contains('\\') {
                let p = Path::new(program);
                if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
                    return Err(CoreError::InvalidConfig(format!(
                        "mcp.servers.{server_name}.token_command program '{program}' must be a bare PATH name or an absolute path without '..'"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Context Optimization Engine settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextConfig {
    /// Selection strategy (`incremental`).
    #[serde(default = "default_incremental")]
    pub strategy: String,
    /// Opt-in cross-session file hints.
    #[serde(default)]
    pub workspace_memory: WorkspaceMemoryConfig,
    /// Upper bound on estimated tokens per handoff package.
    #[serde(default = "default_max_handoff_tokens")]
    pub max_handoff_tokens: usize,
    /// Deduplicate repeated non-critical fragments via `blake3`.
    #[serde(default = "default_true")]
    pub deduplicate: bool,
    /// Local FTS5 retrieval settings.
    #[serde(default)]
    pub retrieval: ContextRetrievalConfig,
    /// Local compression backend settings.
    #[serde(default)]
    pub compression: ContextCompressionConfig,
}

impl Default for ContextConfig {
    fn default() -> Self {
        Self {
            strategy: default_incremental(),
            workspace_memory: WorkspaceMemoryConfig::default(),
            max_handoff_tokens: default_max_handoff_tokens(),
            deduplicate: true,
            retrieval: ContextRetrievalConfig::default(),
            compression: ContextCompressionConfig::default(),
        }
    }
}

/// Limits for local per-workspace file memory.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct WorkspaceMemoryConfig {
    /// Collect and suggest paths in trusted workspaces.
    pub enabled: bool,
    /// Maximum number of verified paths per cold handoff.
    pub max_hints: usize,
    /// Age at which a signal loses half its weight.
    pub half_life_days: u32,
    /// Maximum retained paths per root.
    pub max_tracked_files: usize,
}
impl Default for WorkspaceMemoryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_hints: 6,
            half_life_days: 14,
            max_tracked_files: 500,
        }
    }
}

fn default_incremental() -> String {
    "incremental".to_owned()
}

const fn default_max_handoff_tokens() -> usize {
    4000
}

/// Local SQLite FTS5 retrieval settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextRetrievalConfig {
    /// Enable selective FTS5 context retrieval.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Retrieval backend (`sqlite-fts5`).
    #[serde(default = "default_fts5")]
    pub backend: String,
}

impl Default for ContextRetrievalConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            backend: default_fts5(),
        }
    }
}

fn default_fts5() -> String {
    "sqlite-fts5".to_owned()
}

/// Local prompt compression backend.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompressionBackend {
    /// Deliver the narrative uncompressed.
    #[default]
    Noop,
    /// Heuristic lexical token classifier (not an LLMLingua-2 model).
    ///
    /// `local` and `llmlingua-2-local` are accepted as compatibility aliases for
    /// configurations written for 0.1.0.
    #[serde(alias = "local", alias = "llmlingua-2-local")]
    Lexical,
    /// Offline evaluation backend; rejected by [`NexusConfig::validate`].
    Reference,
}

impl CompressionBackend {
    /// Stable configuration, telemetry, and diagnostic label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Noop => "noop",
            Self::Lexical => "lexical",
            Self::Reference => "reference",
        }
    }
}

/// Local prompt compression settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextCompressionConfig {
    /// Enable local prompt compression for eligible narrative content.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Compression engine (`llmlingua-2`).
    #[serde(default = "default_engine")]
    pub engine: String,
    /// Execution locality (`local`).
    #[serde(default = "default_local")]
    pub execution: String,
    /// Candidate local model identifier.
    #[serde(default = "default_model")]
    pub model: String,
    /// Compression backend (`noop` by default).
    #[serde(default)]
    pub backend: CompressionBackend,
    /// Always keep critical content verbatim.
    #[serde(default = "default_true")]
    pub preserve_critical_content: bool,
    /// Fallback strategy (`uncompressed`).
    #[serde(default = "default_fallback")]
    pub fallback: String,
}

impl Default for ContextCompressionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            engine: default_engine(),
            execution: default_local(),
            model: default_model(),
            backend: CompressionBackend::default(),
            preserve_critical_content: true,
            fallback: default_fallback(),
        }
    }
}

impl ContextCompressionConfig {
    /// Returns the backend applied to handoffs when the session toggle is `enabled`.
    #[must_use]
    pub const fn backend_for(&self, enabled: bool) -> CompressionBackend {
        if enabled {
            self.backend
        } else {
            CompressionBackend::Noop
        }
    }

    /// Returns whether handoffs are compressed by default in new sessions.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.backend_for(self.enabled) != CompressionBackend::Noop
    }
}

const LEGACY_COMPRESSION_ENGINE: &str = "llmlingua-2";
const LEGACY_COMPRESSION_MODEL: &str =
    "microsoft/llmlingua-2-bert-base-multilingual-cased-meetingbank";

fn default_engine() -> String {
    LEGACY_COMPRESSION_ENGINE.to_owned()
}

fn default_local() -> String {
    "local".to_owned()
}

fn default_model() -> String {
    LEGACY_COMPRESSION_MODEL.to_owned()
}

fn default_fallback() -> String {
    "uncompressed".to_owned()
}

/// Workspace auto-detection and trust settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceConfig {
    /// Detect workspace directory from ACP `cwd`.
    #[serde(default = "default_true")]
    pub auto_detect: bool,
    /// Workspace source (`acp`).
    #[serde(default = "default_acp")]
    pub source: String,
    /// Reuse equivalent permissions across runtimes inside the same workspace.
    #[serde(default = "default_true")]
    pub inherit_permissions: bool,
    /// Allow persistent per-project trust storage.
    #[serde(default = "default_true")]
    pub persist_trust: bool,
}

impl Default for WorkspaceConfig {
    fn default() -> Self {
        Self {
            auto_detect: true,
            source: default_acp(),
            inherit_permissions: true,
            persist_trust: true,
        }
    }
}

fn default_acp() -> String {
    "acp".to_owned()
}

/// Execution backend for mediated `fs/read_text_file` and `fs/write_text_file`
/// requests originated by external runtimes.
///
/// Always evaluated strictly *after* [`crate::permissions::WorkspacePolicyEvaluator`]
/// authorization and `.git` metadata protection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FsBackend {
    /// Always execute filesystem operations through `kat0-nexus`'s local
    /// `cap-std` workspace sandbox (secure default).
    #[default]
    Sandbox,
    /// Opt-in: delegate authorized workspace `fs/read_text_file` and
    /// `fs/write_text_file` operations to the connected ACP editor client
    /// (exposing unsaved editor buffers and populating the editor's Action Log)
    /// when the client negotiated `fs.readTextFile` / `fs.writeTextFile`.
    /// Falls back to `cap-std` strictly when the client did not advertise `fs.*`,
    /// never on permission denial or client rejection.
    Client,
}

/// Centralized workspace permission defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionsConfig {
    /// Sandbox profile (`workspace-write`).
    #[serde(default = "default_profile")]
    pub profile: String,
    /// Authorization scope (`workspace`).
    #[serde(default = "default_scope")]
    pub scope: String,
    /// Approval policy (`on-escalation`).
    #[serde(default = "default_approval")]
    pub approval: String,
    /// Mediated filesystem backend (`sandbox` by default; opt-in `client`).
    #[serde(default)]
    pub fs_backend: FsBackend,
    /// Filesystem rules.
    #[serde(default)]
    pub filesystem: FilesystemPermissions,
    /// Terminal execution rules.
    #[serde(default)]
    pub terminal: TerminalPermissions,
    /// Git operation rules.
    #[serde(default)]
    pub git: GitPermissions,
    /// MCP tool authorization rules.
    #[serde(default)]
    pub mcp: McpPermissions,
    /// Declarative, immutable permission rules (`deny > confirm > allow`, ADR-0007).
    #[serde(default)]
    pub rules: PermissionRuleSet,
}

impl Default for PermissionsConfig {
    fn default() -> Self {
        Self {
            profile: default_profile(),
            scope: default_scope(),
            approval: default_approval(),
            fs_backend: FsBackend::default(),
            filesystem: FilesystemPermissions::default(),
            terminal: TerminalPermissions::default(),
            git: GitPermissions::default(),
            mcp: McpPermissions::default(),
            rules: PermissionRuleSet::default(),
        }
    }
}

fn default_profile() -> String {
    "workspace-write".to_owned()
}

fn default_scope() -> String {
    "workspace".to_owned()
}

fn default_approval() -> String {
    "on-escalation".to_owned()
}

/// Filesystem access rules inside and outside the trusted workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemPermissions {
    /// Allow reading inside trusted workspace roots.
    #[serde(default = "default_true")]
    pub read: bool,
    /// Allow writing inside trusted workspace roots.
    #[serde(default = "default_true")]
    pub write: bool,
    /// Decision when accessing paths outside authorized roots.
    #[serde(default = "default_ask")]
    pub outside_workspace: PermissionDecision,
}

impl Default for FilesystemPermissions {
    fn default() -> Self {
        Self {
            read: true,
            write: true,
            outside_workspace: PermissionDecision::Ask,
        }
    }
}

/// Terminal command categories inside the workspace sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalPermissions {
    /// Build commands inside sandbox.
    #[serde(default = "default_allow")]
    pub build: PermissionDecision,
    /// Test commands inside sandbox.
    #[serde(default = "default_allow")]
    pub test: PermissionDecision,
    /// Lint commands inside sandbox.
    #[serde(default = "default_allow")]
    pub lint: PermissionDecision,
    /// Destructive commands.
    #[serde(default = "default_ask")]
    pub destructive: PermissionDecision,
    /// Privilege escalation (`sudo`) — denied by default.
    #[serde(default = "default_deny")]
    pub sudo: PermissionDecision,
}

impl Default for TerminalPermissions {
    fn default() -> Self {
        Self {
            build: PermissionDecision::Allow,
            test: PermissionDecision::Allow,
            lint: PermissionDecision::Allow,
            destructive: PermissionDecision::Ask,
            sudo: PermissionDecision::Deny,
        }
    }
}

/// Git command permissions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitPermissions {
    /// Read-only local Git queries (`status`, `diff`, `log`).
    #[serde(default = "default_allow")]
    pub read: PermissionDecision,
    /// Creating commits.
    #[serde(default = "default_ask")]
    pub commit: PermissionDecision,
    /// Pushing to remotes.
    #[serde(default = "default_ask")]
    pub push: PermissionDecision,
}

impl Default for GitPermissions {
    fn default() -> Self {
        Self {
            read: PermissionDecision::Allow,
            commit: PermissionDecision::Ask,
            push: PermissionDecision::Ask,
        }
    }
}

/// MCP tool authorization defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpPermissions {
    /// Reuse explicit equivalent MCP authorizations across runtimes.
    #[serde(default = "default_true")]
    pub inherit: bool,
    /// Scope of MCP authorizations (`workspace`).
    #[serde(default = "default_scope")]
    pub scope: String,
    /// Decision for tools without an explicit authorization.
    #[serde(default = "default_ask")]
    pub unknown_tool: PermissionDecision,
    /// Decision for sensitive operations.
    #[serde(default = "default_ask")]
    pub sensitive_operation: PermissionDecision,
    /// Decision for external resources (databases, external APIs).
    #[serde(default = "default_ask")]
    pub external_resource: PermissionDecision,
}

impl Default for McpPermissions {
    fn default() -> Self {
        Self {
            inherit: true,
            scope: default_scope(),
            unknown_tool: PermissionDecision::Ask,
            sensitive_operation: PermissionDecision::Ask,
            external_resource: PermissionDecision::Ask,
        }
    }
}

const fn default_allow() -> PermissionDecision {
    PermissionDecision::Allow
}

const fn default_ask() -> PermissionDecision {
    PermissionDecision::Ask
}

const fn default_deny() -> PermissionDecision {
    PermissionDecision::Deny
}

/// Telemetry settings.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    /// Token tracking settings.
    #[serde(default)]
    pub tokens: TokenTelemetryConfig,
}

/// Token savings and usage tracking configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenTelemetryConfig {
    /// Record estimated vs real token metrics.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Track metrics per runtime/agent.
    #[serde(default = "default_true")]
    pub track_per_agent: bool,
    /// Track metrics per logical session.
    #[serde(default = "default_true")]
    pub track_per_session: bool,
}

impl Default for TokenTelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            track_per_agent: true,
            track_per_session: true,
        }
    }
}

/// Upper bounds for protocol frames, inline tool outputs, and wire traces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayloadLimits {
    /// Maximum accepted byte size for a single ACP/App Server/MCP frame.
    #[serde(default = "default_max_message_bytes")]
    pub max_message_bytes: usize,
    /// Maximum retained MCP tool payload size and spill threshold for ACP assistant text.
    #[serde(default = "default_max_tool_output_bytes")]
    pub max_tool_output_bytes: usize,
    /// Maximum byte length emitted per `--trace-wire` diagnostic line.
    #[serde(default = "default_max_trace_line_bytes")]
    pub max_trace_line_bytes: usize,
    /// Maximum total UTF-8 bytes streamed live for a single agent-owned terminal.
    #[serde(default = "default_max_terminal_stream_bytes")]
    pub max_terminal_stream_bytes: usize,
}

impl Default for PayloadLimits {
    fn default() -> Self {
        Self {
            max_message_bytes: default_max_message_bytes(),
            max_tool_output_bytes: default_max_tool_output_bytes(),
            max_trace_line_bytes: default_max_trace_line_bytes(),
            max_terminal_stream_bytes: default_max_terminal_stream_bytes(),
        }
    }
}

impl PayloadLimits {
    /// Validates that every configured quota is strictly positive and within hard upper bounds.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.max_message_bytes == 0 || self.max_message_bytes > MAX_MESSAGE_BYTES_CAP {
            return Err(CoreError::InvalidConfig(format!(
                "limits.max_message_bytes must be in 1..={MAX_MESSAGE_BYTES_CAP}"
            )));
        }
        if self.max_tool_output_bytes == 0 || self.max_tool_output_bytes > MAX_TOOL_OUTPUT_BYTES_CAP
        {
            return Err(CoreError::InvalidConfig(format!(
                "limits.max_tool_output_bytes must be in 1..={MAX_TOOL_OUTPUT_BYTES_CAP}"
            )));
        }
        if self.max_trace_line_bytes == 0 || self.max_trace_line_bytes > MAX_TRACE_LINE_BYTES_CAP {
            return Err(CoreError::InvalidConfig(format!(
                "limits.max_trace_line_bytes must be in 1..={MAX_TRACE_LINE_BYTES_CAP}"
            )));
        }
        if self.max_terminal_stream_bytes == 0
            || self.max_terminal_stream_bytes > MAX_TERMINAL_STREAM_BYTES_CAP
        {
            return Err(CoreError::InvalidConfig(format!(
                "limits.max_terminal_stream_bytes must be in 1..={MAX_TERMINAL_STREAM_BYTES_CAP}"
            )));
        }
        Ok(())
    }

    /// Rejects protocol frames exceeding `max_message_bytes`.
    pub fn check_message_bytes(&self, bytes: usize) -> Result<(), CoreError> {
        if bytes > self.max_message_bytes {
            return Err(CoreError::BudgetExceeded {
                requested: bytes,
                limit: self.max_message_bytes,
            });
        }
        Ok(())
    }

    /// Rejects inline tool outputs exceeding `max_tool_output_bytes`.
    pub fn check_tool_output_bytes(&self, bytes: usize) -> Result<(), CoreError> {
        if bytes > self.max_tool_output_bytes {
            return Err(CoreError::BudgetExceeded {
                requested: bytes,
                limit: self.max_tool_output_bytes,
            });
        }
        Ok(())
    }
}

const fn default_max_message_bytes() -> usize {
    16_777_216
}

const fn default_max_tool_output_bytes() -> usize {
    524_288
}

const fn default_max_terminal_stream_bytes() -> usize {
    524_288
}

const fn default_max_trace_line_bytes() -> usize {
    4_096
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_data_keeps_the_public_identifiers_and_commands() {
        assert_eq!(
            RuntimeType::CodexAppServer.login_command("codex"),
            "codex login"
        );
        assert_eq!(
            RuntimeType::Acp.login_command("/opt/bin/agy"),
            "/opt/bin/agy login"
        );
        assert_eq!(
            RuntimeType::ClaudeCode.login_command("claude"),
            "claude auth login"
        );
        assert_eq!(RuntimeType::login_method_id("codex"), "codex-login");
        let defaults = NexusConfig::default();
        assert_eq!(defaults.agents["codex"].command, "codex");
        assert_eq!(defaults.agents["antigravity"].command, "agy");
        assert_eq!(defaults.agents["claude"].command, "claude");
        assert_eq!(
            defaults.agents["claude"].runtime_type,
            RuntimeType::ClaudeCode
        );
    }

    #[test]
    fn stage_five_rejects_unsupported_configuration() -> Result<(), CoreError> {
        for (table, setting, field) in [
            ("session", r#"backend = "memory""#, "session.backend"),
            ("context", r#"strategy = "full""#, "context.strategy"),
            (
                "context.retrieval",
                r#"backend = "memory""#,
                "context.retrieval.backend",
            ),
            (
                "context.compression",
                r#"engine = "unsupported""#,
                "context.compression.engine",
            ),
            (
                "context.compression",
                r#"engine = "lexical"
backend = "noop""#,
                "context.compression.engine",
            ),
            (
                "context.compression",
                r#"model = "custom""#,
                "context.compression.model",
            ),
            ("workspace", "auto_detect = false", "workspace.auto_detect"),
            ("workspace", r#"source = "manual""#, "workspace.source"),
            (
                "workspace",
                "inherit_permissions = false",
                "workspace.inherit_permissions",
            ),
            ("permissions", r#"scope = "global""#, "permissions.scope"),
            (
                "permissions.mcp",
                r#"scope = "global""#,
                "permissions.mcp.scope",
            ),
            (
                "permissions.mcp",
                "inherit = false",
                "permissions.mcp.inherit",
            ),
            (
                "telemetry.tokens",
                "track_per_agent = false",
                "telemetry.tokens.track_per_agent",
            ),
            (
                "telemetry.tokens",
                "track_per_session = false",
                "telemetry.tokens.track_per_session",
            ),
        ] {
            let result = NexusConfig::from_toml_str(&format!(
                "[{table}]
{setting}"
            ));
            assert!(
                matches!(result, Err(CoreError::InvalidConfig(ref message)) if message.contains(field)),
                "{field}: {result:?}"
            );
        }
        NexusConfig::from_toml_str(
            "[telemetry.tokens]
enabled = false
track_per_agent = false
track_per_session = false",
        )?;
        for backend in ["noop", "lexical"] {
            let config = NexusConfig::from_toml_str(&format!(
                "[context.compression]
engine = {backend:?}
backend = {backend:?}"
            ))?;
            assert_eq!(
                config.context.compression.backend_for(true).as_str(),
                backend
            );
        }
        Ok(())
    }

    #[test]
    fn default_config_roundtrips_and_validates() -> Result<(), Box<dyn std::error::Error>> {
        let cfg = NexusConfig::default();
        cfg.validate()?;
        assert_eq!(cfg.context.max_handoff_tokens, 4000);
        assert_eq!(cfg.context.compression.backend, CompressionBackend::Noop);
        assert!(!cfg.context.compression.is_active());
        assert_eq!(cfg.context.compression.execution, "local");
        assert!(cfg.context.compression.preserve_critical_content);
        let serialized = toml::to_string_pretty(&cfg)?;
        let reparsed = NexusConfig::from_toml_str(&serialized)?;
        assert_eq!(cfg, reparsed);
        Ok(())
    }

    #[test]
    fn stage3_compression_backend_aliases_and_explicit_reference_rejection()
    -> Result<(), Box<dyn std::error::Error>> {
        let with_backend = |backend: &str| {
            NexusConfig::from_toml_str(&format!("[context.compression]\nbackend = \"{backend}\"\n"))
        };
        for alias in ["lexical", "local", "llmlingua-2-local"] {
            let cfg = with_backend(alias)?;
            assert_eq!(cfg.context.compression.backend, CompressionBackend::Lexical);
            assert!(cfg.context.compression.is_active());
        }
        let Err(error) = with_backend("reference") else {
            return Err("reference backend must be rejected".into());
        };
        assert!(error.to_string().contains("reference"));
        assert!(with_backend("remote-api").is_err());
        Ok(())
    }

    #[test]
    fn rejects_diskless_history_and_read_only_write_rules() {
        assert!(NexusConfig::from_toml_str("[session]\npersist_history = false").is_err());
        assert!(
            NexusConfig::from_toml_str(
                r#"
[permissions]
profile = "read-only"
[[permissions.rules.allow]]
kind = "fs_write"
glob = "**"
"#
            )
            .is_err()
        );
    }

    #[test]
    fn enforces_v010_compression_budget_and_permission_profile_boundaries() {
        let remote_compression = r#"
schema_version = 1
[context.compression]
execution = "remote"
"#;
        assert!(NexusConfig::from_toml_str(remote_compression).is_err());

        let disable_critical_protection = r#"
schema_version = 1
[context.compression]
enabled = true
preserve_critical_content = false
"#;
        assert!(NexusConfig::from_toml_str(disable_critical_protection).is_err());

        let huge_handoff_budget = r#"
schema_version = 1
[context]
max_handoff_tokens = 250000
"#;
        assert!(NexusConfig::from_toml_str(huge_handoff_budget).is_err());

        let bad_profile = r#"
schema_version = 1
[permissions]
profile = "danger-full-access"
"#;
        assert!(NexusConfig::from_toml_str(bad_profile).is_err());

        let valid_ro = r#"
schema_version = 1
[orchestrator]
turn_idle_timeout_secs = 60
turn_max_timeout_secs = 600
[permissions]
profile = "read-only"
[context.compression]
backend = "noop"
"#;
        assert!(NexusConfig::from_toml_str(valid_ro).is_ok());

        let inverted_timeouts = r#"
schema_version = 1
[orchestrator]
turn_idle_timeout_secs = 500
turn_max_timeout_secs = 300
"#;
        assert!(NexusConfig::from_toml_str(inverted_timeouts).is_err());

        let zero_idle = r#"
schema_version = 1
[orchestrator]
turn_idle_timeout_secs = 0
"#;
        assert!(NexusConfig::from_toml_str(zero_idle).is_err());
    }

    #[test]
    fn rejects_unknown_fields() {
        let bad = r#"
schema_version = 1
unexpected_field = true
"#;
        assert!(NexusConfig::from_toml_str(bad).is_err());
    }

    #[test]
    fn rejects_manual_mcp_runtime_config() {
        let bad = r#"
schema_version = 1

[mcp]
allow_manual_runtime_config = true
"#;
        assert!(NexusConfig::from_toml_str(bad).is_err());
    }

    #[test]
    fn validates_gui_credential_sources_and_payload_limits()
    -> Result<(), Box<dyn std::error::Error>> {
        let ok_cfg = r#"
schema_version = 1

[mcp.servers.mcphub]
transport = "streamable-http"
url = "http://127.0.0.1:3000/mcp"
keyring_service = "kat0-nexus"
keyring_account = "mcphub"
token_command = ["pass", "show", "mcphub/token"]

[limits]
max_message_bytes = 65536
max_tool_output_bytes = 32768
max_trace_line_bytes = 1024
"#;
        let parsed = NexusConfig::from_toml_str(ok_cfg)?;
        assert_eq!(parsed.limits.max_message_bytes, 65_536);
        assert!(parsed.limits.check_message_bytes(65_536).is_ok());
        assert!(parsed.limits.check_message_bytes(65_537).is_err());
        assert!(parsed.limits.check_tool_output_bytes(32_769).is_err());

        let unpaired_keyring = r#"
schema_version = 1

[mcp.servers.mcphub]
transport = "streamable-http"
url = "http://127.0.0.1:3000/mcp"
keyring_service = "kat0-nexus"
"#;
        assert!(NexusConfig::from_toml_str(unpaired_keyring).is_err());

        let empty_cmd = r#"
schema_version = 1

[mcp.servers.mcphub]
transport = "streamable-http"
url = "http://127.0.0.1:3000/mcp"
token_command = []
"#;
        assert!(NexusConfig::from_toml_str(empty_cmd).is_err());

        let zero_limit = r#"
schema_version = 1

[limits]
max_message_bytes = 0
"#;
        assert!(NexusConfig::from_toml_str(zero_limit).is_err());
        Ok(())
    }

    #[test]
    fn supports_optional_mcps_individual_local_and_local_broker_while_rejecting_remote()
    -> Result<(), Box<dyn std::error::Error>> {
        // Default config requires no MCPHub or MCP servers at all.
        let default_cfg = NexusConfig::default();
        assert!(default_cfg.mcp.servers.is_empty());
        assert_eq!(default_cfg.mcp.access_mode, McpAccessMode::LocalBroker);

        // Individual local STDIO + local broker combined.
        let mixed = r#"
schema_version = 1

[mcp]
access_mode = "local-individual"

[mcp.servers.local_stdio]
role = "individual"
transport = "stdio"
command = "rust-code-mcp"
args = ["--stdio"]

[mcp.servers.local_hub]
role = "broker"
transport = "streamable-http"
url = "http://127.0.0.1:3000/mcp"
token_env = "MCPHUB_TOKEN"
"#;
        let parsed = NexusConfig::from_toml_str(mixed)?;
        assert_eq!(parsed.mcp.access_mode, McpAccessMode::LocalIndividual);
        assert_eq!(parsed.mcp.servers.len(), 2);
        assert_eq!(
            parsed.mcp.servers["local_stdio"].role,
            McpServerRole::Individual
        );
        assert_eq!(parsed.mcp.servers["local_hub"].role, McpServerRole::Broker);

        // Remote HTTP MCP URL must be rejected.
        let remote = r#"
schema_version = 1

[mcp.servers.remote_mcp]
transport = "streamable-http"
url = "https://mcp.example.com/mcp"
"#;
        assert!(NexusConfig::from_toml_str(remote).is_err());

        // Non-loopback IPv4 bind/target must be rejected.
        let lan = r#"
schema_version = 1

[mcp.servers.lan_mcp]
transport = "streamable-http"
url = "http://192.168.1.25:3000/mcp"
"#;
        assert!(NexusConfig::from_toml_str(lan).is_err());

        // STDIO missing command must be rejected.
        let bad_stdio = r#"
schema_version = 1

[mcp.servers.broken]
transport = "stdio"
"#;
        assert!(NexusConfig::from_toml_str(bad_stdio).is_err());
        Ok(())
    }

    #[test]
    fn session_announce_active_model_defaults_true_and_rejects_unknown_fields()
    -> Result<(), Box<dyn std::error::Error>> {
        let default_cfg = NexusConfig::default();
        assert!(default_cfg.session.announce_active_model);

        let disabled = NexusConfig::from_toml_str(
            r#"
schema_version = 1

[session]
announce_active_model = false
"#,
        )?;
        assert!(!disabled.session.announce_active_model);

        let unknown = NexusConfig::from_toml_str(
            r#"
schema_version = 1

[session]
announce_unknown_flag = true
"#,
        );
        assert!(unknown.is_err());
        Ok(())
    }

    #[test]
    fn mcp_client_forwarded_policy_defaults_to_notify_and_validates()
    -> Result<(), Box<dyn std::error::Error>> {
        let default_cfg = NexusConfig::default();
        assert_eq!(
            default_cfg.mcp.client_forwarded,
            ClientForwardedMcpPolicy::Notify
        );
        assert_eq!(default_cfg.mcp.client_forwarded.as_str(), "notify");

        for (raw, expected) in [
            ("ignore", ClientForwardedMcpPolicy::Ignore),
            ("notify", ClientForwardedMcpPolicy::Notify),
            (
                "import-with-consent",
                ClientForwardedMcpPolicy::ImportWithConsent,
            ),
        ] {
            let parsed = NexusConfig::from_toml_str(&format!(
                "schema_version = 1\n\n[mcp]\nclient_forwarded = \"{raw}\"\n"
            ))?;
            assert_eq!(parsed.mcp.client_forwarded, expected);
            assert_eq!(parsed.mcp.client_forwarded.as_str(), raw);
        }

        assert!(
            NexusConfig::from_toml_str(
                "schema_version = 1\n\n[mcp]\nclient_forwarded = \"auto-import\"\n"
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn permissions_fs_backend_defaults_to_sandbox_and_accepts_client_opt_in()
    -> Result<(), Box<dyn std::error::Error>> {
        let default_cfg = NexusConfig::default();
        assert_eq!(default_cfg.permissions.fs_backend, FsBackend::Sandbox);

        let opt_in = NexusConfig::from_toml_str(
            "schema_version = 1\n\n[permissions]\nfs_backend = \"client\"\n",
        )?;
        assert_eq!(opt_in.permissions.fs_backend, FsBackend::Client);

        assert!(
            NexusConfig::from_toml_str(
                "schema_version = 1\n\n[permissions]\nfs_backend = \"host-unrestricted\"\n"
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn config_v2_parses_declarative_rules_and_keeps_v1_backward_compatible()
    -> Result<(), Box<dyn std::error::Error>> {
        // Legacy v1 config remains 100% readable.
        let v1 = NexusConfig::from_toml_str("schema_version = 1\n")?;
        assert_eq!(v1.schema_version, 1);
        assert!(v1.permissions.rules.deny.is_empty());

        // Unsupported v0 or v3 must fail fast.
        assert!(NexusConfig::from_toml_str("schema_version = 0\n").is_err());
        assert!(NexusConfig::from_toml_str("schema_version = 3\n").is_err());

        // v2 config with `[permissions.rules]` parses strictly and validates.
        let v2 = NexusConfig::from_toml_str(
            r#"
schema_version = 2

[[permissions.rules.deny]]
id = "block-force-push"
kind = "exec"
program = "git"
arg_patterns = ["push", "--force*", "**"]

[[permissions.rules.confirm]]
id = "confirm-lock"
kind = "fs_write"
glob = "**/Cargo.lock"

[[permissions.rules.allow]]
id = "allow-rust-code-mcp"
kind = "mcp_tool"
server = "rust-code"
tool = "*"
"#,
        )?;
        assert_eq!(v2.schema_version, 2);
        assert_eq!(v2.permissions.rules.deny.len(), 1);
        assert_eq!(v2.permissions.rules.confirm.len(), 1);
        assert_eq!(v2.permissions.rules.allow.len(), 1);

        // Unknown field inside rules must fail (`deny_unknown_fields`).
        assert!(
            NexusConfig::from_toml_str(
                r#"
schema_version = 2
[[permissions.rules.allow]]
kind = "fs_read"
glob = "src/**"
rogue_key = true
"#,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn stage1_config_enforces_upper_bounds_server_names_and_credential_paths() {
        let too_many_agents = r#"
schema_version = 2
[orchestrator]
max_parallel_agents = 65
"#;
        assert!(NexusConfig::from_toml_str(too_many_agents).is_err());

        let huge_msg = r#"
schema_version = 2
[limits]
max_message_bytes = 999999999
"#;
        assert!(NexusConfig::from_toml_str(huge_msg).is_err());

        let bad_server_name = r#"
schema_version = 2
[mcp.servers."bad/name"]
transport = "stdio"
command = "/usr/bin/true"
"#;
        assert!(NexusConfig::from_toml_str(bad_server_name).is_err());

        let rel_token_file = r#"
schema_version = 2
[mcp.servers.hub]
transport = "streamable-http"
url = "http://127.0.0.1:3000/mcp"
token_file = "relative/hub.token"
"#;
        assert!(NexusConfig::from_toml_str(rel_token_file).is_err());

        let rel_token_cmd = r#"
schema_version = 2
[mcp.servers.hub]
transport = "streamable-http"
url = "http://127.0.0.1:3000/mcp"
token_command = ["./evil-helper"]
"#;
        assert!(NexusConfig::from_toml_str(rel_token_cmd).is_err());

        let shell_token_cmd = r#"
schema_version = 2
[mcp.servers.hub]
transport = "streamable-http"
url = "http://127.0.0.1:3000/mcp"
token_command = ["sh", "-c", "echo secret"]
"#;
        assert!(NexusConfig::from_toml_str(shell_token_cmd).is_err());

        // Stage 2 (L7): broker require_session_auth = false is rejected fail-closed.
        let disabled_broker_auth = r#"
schema_version = 2
[mcp.broker]
require_session_auth = false
"#;
        assert!(NexusConfig::from_toml_str(disabled_broker_auth).is_err());
    }

    #[test]
    fn tool_discovery_mode_enum_deserializes_valid_variants_and_rejects_invalid()
    -> Result<(), Box<dyn std::error::Error>> {
        let direct =
            NexusConfig::from_toml_str("schema_version = 2\n[mcp]\ntool_discovery = \"direct\"\n")?;
        assert_eq!(direct.mcp.tool_discovery, ToolDiscoveryMode::Direct);
        let prog = NexusConfig::from_toml_str(
            "schema_version = 2\n[mcp]\ntool_discovery = \"progressive\"\n",
        )?;
        assert_eq!(prog.mcp.tool_discovery, ToolDiscoveryMode::Progressive);
        assert!(
            NexusConfig::from_toml_str("schema_version = 2\n[mcp]\ntool_discovery = \"magic\"\n")
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn workspace_memory_config_is_strict_and_opt_in() -> Result<(), CoreError> {
        for version in [1, 2] {
            let config = |fields: &str| {
                NexusConfig::from_toml_str(&format!(
                    "schema_version={version}\n[context.workspace_memory]\n{fields}"
                ))
            };
            assert_eq!(
                config("")?.context.workspace_memory,
                WorkspaceMemoryConfig::default()
            );
            assert!(config("enabled=true")?.context.workspace_memory.enabled);
            for invalid in [
                "unknown=true",
                "max_hints=0",
                "max_hints=17",
                "half_life_days=0",
                "half_life_days=181",
                "max_tracked_files=31",
                "max_tracked_files=2001",
            ] {
                assert!(config(invalid).is_err());
            }
        }
        Ok(())
    }
}
