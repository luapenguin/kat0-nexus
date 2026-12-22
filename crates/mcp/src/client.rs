// SPDX-License-Identifier: AGPL-3.0-only

//! Strictly local upstream MCP clients (`StreamableHttpMcpClient` over loopback
//! and `StdioMcpClient` over isolated local child processes) plus the unified
//! multi-server [`ToolRegistry`].

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::jsonrpc::map_json_strings;
use kat0_nexus_core::mcp::{
    McpToolDescriptor, sanitize_mcp_metadata_text, validate_local_http_url, validate_mcp_identifier,
};
use kat0_nexus_core::permissions::filter_allowlisted_env;
use kat0_nexus_core::redaction::SharedRedactor;
use kat0_nexus_core::runtime::BoxFuture;
use kat0_nexus_core::timeouts::BROKER_CEILING;
use rmcp::model::{
    CallToolRequestParams, CallToolResult, ClientConfig, ContentBlock, Implementation, Tool,
};
use rmcp::service::{
    Peer, RoleClient, RunningService, RunningServiceCancellationToken, ServiceError, ServiceExt,
};
use rmcp::transport::child_process::TokioChildProcess;
use rmcp::transport::streamable_http_client::{
    StreamableHttpClientTransport, StreamableHttpClientTransportConfig,
};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Map, Value, json};
use tokio::process::Command;
use tokio::sync::{Mutex, RwLock, Semaphore, SemaphorePermit};
use tokio::time::{Instant, timeout_at};
use zeroize::Zeroizing;

const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const UPSTREAM_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HTTP_IN_FLIGHT: usize = 4;
const MAX_STDIO_IN_FLIGHT: usize = 16;
const MAX_MCP_DESCRIPTION_BYTES: usize = 2_048;
const MAX_MCP_SCHEMA_BYTES: usize = 16 * 1024;
const MAX_MCP_SCHEMA_STRING_BYTES: usize = 1_024;

/// Result of executing a single upstream local MCP tool call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpToolInvocationResult {
    /// Whether the upstream MCP server reported a tool-level error.
    pub is_error: bool,
    /// Flattened textual payload returned by the tool.
    pub text: String,
    /// Optional structured JSON payload returned alongside text content.
    pub structured: Option<Value>,
}

/// Dependency-inversion boundary for local upstream MCP servers (loopback
/// Streamable HTTP, local STDIO subprocesses, and deterministic test upstreams).
pub trait McpUpstreamClient: Send + Sync {
    /// Configured logical server name from `kat0-nexus.toml`.
    fn server_name(&self) -> &str;

    /// Discovers tools exposed by this local upstream server.
    fn list_tools(&self) -> BoxFuture<'_, Result<Vec<McpToolDescriptor>, CoreError>>;

    /// Invokes `tool_name` (upstream native name) with optional JSON object `arguments` within the call deadline.
    fn call_tool(
        &self,
        tool_name: &str,
        arguments: Option<Map<String, Value>>,
        deadline: Instant,
    ) -> BoxFuture<'_, Result<McpToolInvocationResult, CoreError>>;

    /// Cleanly terminates any persistent transport or local child process owned by this client.
    fn shutdown(&self) -> BoxFuture<'_, Result<(), CoreError>> {
        Box::pin(async { Ok(()) })
    }
}

/// Strictly loopback Streamable HTTP MCP client built on `rmcp` + `reqwest` (`rustls`).
///
/// Rejects any non-loopback/remote URL on construction and keeps optional
/// bearer credentials strictly inside this struct (never logged or forwarded
/// to child runtime processes).
#[derive(Clone)]
pub(crate) struct StreamableHttpMcpClient {
    server_name: String,
    url: String,
    bearer_token: Option<SecretString>,
    http_client: reqwest::Client,
    in_flight: Arc<Semaphore>,
    redactor: SharedRedactor,
}

impl fmt::Debug for StreamableHttpMcpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamableHttpMcpClient")
            .field("server_name", &self.server_name)
            .field("url", &self.url)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl StreamableHttpMcpClient {
    /// Constructs a new strictly loopback Streamable HTTP MCP client.
    pub fn new(
        server_name: impl Into<String>,
        url: impl Into<String>,
        bearer_token: Option<SecretString>,
        redactor: impl Into<SharedRedactor>,
    ) -> Result<Self, CoreError> {
        let server_name = validate_mcp_identifier("McpServerName", &server_name.into())?;
        let url_str = url.into();
        let validated = validate_local_http_url(&url_str)?;

        let mut builder = reqwest::Client::builder()
            .connect_timeout(UPSTREAM_CONNECT_TIMEOUT)
            .timeout(BROKER_CEILING)
            .retry(reqwest::retry::never())
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy();

        // Pin `localhost` strictly to loopback addresses to prevent `/etc/hosts`
        // or DNS rebinding escapes (L11).
        if validated
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case("localhost"))
        {
            let port = validated.port_or_known_default().unwrap_or(80);
            let addrs = [
                SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
                SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
            ];
            builder = builder.resolve_to_addrs("localhost", &addrs);
        }

        let http_client = builder
            .build()
            .map_err(|err| CoreError::Runtime(format!("failed to build HTTP client: {err}")))?;

        Ok(Self {
            server_name,
            url: validated.to_string(),
            bearer_token,
            http_client,
            in_flight: Arc::new(Semaphore::new(MAX_HTTP_IN_FLIGHT)),
            redactor: redactor.into(),
        })
    }

    fn build_transport(&self) -> StreamableHttpClientTransport<reqwest::Client> {
        let mut cfg = StreamableHttpClientTransportConfig::with_uri(self.url.clone());
        cfg.allow_stateless = true;
        cfg.reinit_on_expired_session = false;
        if let Some(secret) = &self.bearer_token {
            let token_buf = Zeroizing::new(secret.expose_secret().to_owned());
            cfg.auth_header = Some((*token_buf).clone());
        }
        StreamableHttpClientTransport::with_client(self.http_client.clone(), cfg)
    }
}

impl McpUpstreamClient for StreamableHttpMcpClient {
    fn server_name(&self) -> &str {
        &self.server_name
    }

    fn list_tools(&self) -> BoxFuture<'_, Result<Vec<McpToolDescriptor>, CoreError>> {
        Box::pin(async move {
            let transport = self.build_transport();
            let client_info = build_client_info();
            let service =
                tokio::time::timeout(UPSTREAM_REQUEST_TIMEOUT, client_info.serve(transport))
                    .await
                    .map_err(|_| {
                        CoreError::Runtime(format!(
                            "local MCP server '{}' timed out during initialize",
                            self.server_name
                        ))
                    })?
                    .map_err(|err| {
                        CoreError::Runtime(self.redactor.redact(&format!(
                            "local MCP server '{}' initialize failed: {err}",
                            self.server_name
                        )))
                    })?;

            let tools_res =
                tokio::time::timeout(UPSTREAM_REQUEST_TIMEOUT, service.peer().list_all_tools())
                    .await;

            let _ = service.cancel().await;

            let tools = tools_res
                .map_err(|_| {
                    CoreError::Runtime(format!(
                        "local MCP server '{}' timed out listing tools",
                        self.server_name
                    ))
                })?
                .map_err(|err| {
                    CoreError::Runtime(self.redactor.redact(&format!(
                        "local MCP server '{}' list_tools failed: {err}",
                        self.server_name
                    )))
                })?;

            Ok(tools
                .into_iter()
                .filter_map(|tool| match convert_rmcp_tool(&self.server_name, tool) {
                    Ok(desc) => Some(desc),
                    Err(err) => {
                        tracing::warn!(
                            "rejected invalid MCP tool descriptor from '{}': {err}",
                            self.server_name
                        );
                        None
                    }
                })
                .collect())
        })
    }

    fn call_tool(
        &self,
        tool_name: &str,
        arguments: Option<Map<String, Value>>,
        deadline: Instant,
    ) -> BoxFuture<'_, Result<McpToolInvocationResult, CoreError>> {
        let tool_name = tool_name.to_owned();
        Box::pin(async move {
            let _permit = timeout_at(deadline, Arc::clone(&self.in_flight).acquire_owned())
                .await
                .map_err(|_| {
                    CoreError::Runtime("local HTTP MCP call timed out in queue".to_owned())
                })?
                .map_err(|_| CoreError::Runtime("local HTTP MCP queue is closed".to_owned()))?;
            if Instant::now() >= deadline {
                return Err(CoreError::Runtime(
                    "local HTTP MCP call deadline expired".to_owned(),
                ));
            }
            let transport = self.build_transport();
            let client_info = build_client_info();
            let service = timeout_at(deadline, client_info.serve(transport))
                .await
                .map_err(|_| {
                    CoreError::Runtime(format!(
                        "local MCP server '{}' timed out during initialize",
                        self.server_name
                    ))
                })?
                .map_err(|err| {
                    CoreError::Runtime(self.redactor.redact(&format!(
                        "local MCP server '{}' initialize failed: {err}",
                        self.server_name
                    )))
                })?;

            if Instant::now() >= deadline {
                return Err(CoreError::Runtime(
                    "local HTTP MCP call deadline expired during initialize".to_owned(),
                ));
            }
            let mut params = CallToolRequestParams::new(tool_name.clone());
            if let Some(args) = arguments {
                params = params.with_arguments(args);
            }

            let call_res = timeout_at(deadline, service.peer().call_tool(params)).await;

            let _ = timeout_at(deadline, service.cancel()).await;

            let result = call_res
                .map_err(|_| {
                    CoreError::Runtime(format!(
                        "local MCP tool '{}' on '{}' timed out",
                        tool_name, self.server_name
                    ))
                })?
                .map_err(|err| {
                    CoreError::Runtime(self.redactor.redact(&format!(
                        "local MCP tool '{}' on '{}' failed: {err}",
                        tool_name, self.server_name
                    )))
                })?;

            Ok(convert_call_result(result))
        })
    }
}

/// Strictly local STDIO MCP client built on `rmcp::transport::TokioChildProcess`.
///
/// Spawns the local MCP server directly via `tokio::process::Command` with
/// separated arguments (no shell interpolation), isolated Unix process group,
/// bounded line length, and explicit shutdown cleanup.
pub(crate) struct StdioMcpClient {
    server_name: String,
    command: String,
    args: Vec<String>,
    env: BTreeMap<String, String>,
    max_line_bytes: usize,
    redactor: SharedRedactor,
    session: Mutex<StdioConnection>,
    in_flight: Semaphore,
}

#[derive(Default)]
struct StdioConnection {
    last_generation: u64,
    session: Option<StdioSession>,
}

struct StdioSession {
    generation: u64,
    service: RunningService<RoleClient, ClientConfig>,
}

impl fmt::Debug for StdioMcpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let env_keys: Vec<&str> = self.env.keys().map(String::as_str).collect();
        f.debug_struct("StdioMcpClient")
            .field("server_name", &self.server_name)
            .field("command", &self.command)
            .field("args", &self.args)
            .field("env_keys", &env_keys)
            .finish()
    }
}

impl StdioMcpClient {
    /// Creates a new local STDIO MCP client with validated non-empty command.
    pub fn new(
        server_name: impl Into<String>,
        command: impl Into<String>,
        args: Vec<String>,
        env: BTreeMap<String, String>,
        max_line_bytes: usize,
        redactor: impl Into<SharedRedactor>,
    ) -> Result<Self, CoreError> {
        let server_name = validate_mcp_identifier("McpServerName", &server_name.into())?;
        let command = command.into();
        if command.trim().is_empty() {
            return Err(CoreError::InvalidConfig(
                "local STDIO MCP command must not be empty".to_owned(),
            ));
        }
        if max_line_bytes == 0 {
            return Err(CoreError::InvalidConfig(
                "max_line_bytes must be > 0".to_owned(),
            ));
        }
        Ok(Self {
            server_name,
            command,
            args,
            env,
            max_line_bytes,
            redactor: redactor.into(),
            session: Mutex::new(StdioConnection::default()),
            in_flight: Semaphore::new(MAX_STDIO_IN_FLIGHT),
        })
    }

    fn request_permit(&self) -> Result<SemaphorePermit<'_>, CoreError> {
        self.in_flight.try_acquire().map_err(|_| {
            CoreError::Runtime(format!(
                "local STDIO MCP server '{}' reached its concurrent request limit",
                self.server_name
            ))
        })
    }

    async fn ensure_connected(
        &self,
    ) -> Result<(Peer<RoleClient>, u64, RunningServiceCancellationToken), CoreError> {
        let mut connection = self.session.lock().await;
        if let Some(session) = &connection.session {
            if !session.service.is_closed() && !session.service.peer().is_transport_closed() {
                return Ok((
                    session.service.peer().clone(),
                    session.generation,
                    session.service.cancellation_token(),
                ));
            }
            if let Some(stale) = connection.session.take() {
                let _ = stale.service.cancel().await;
            }
        }

        let generation = connection.last_generation.checked_add(1).ok_or_else(|| {
            CoreError::Runtime("local STDIO MCP session generation exhausted".to_owned())
        })?;
        let service = self.connect().await?;
        let peer = service.peer().clone();
        let cancel = service.cancellation_token();
        connection.last_generation = generation;
        connection.session = Some(StdioSession {
            generation,
            service,
        });
        Ok((peer, generation, cancel))
    }

    async fn connect(&self) -> Result<RunningService<RoleClient, ClientConfig>, CoreError> {
        let mut cmd = Command::new(&self.command);
        cmd.args(&self.args)
            .env_clear()
            .envs(filter_allowlisted_env(std::env::vars(), &[]))
            .envs(&self.env)
            .kill_on_drop(true);
        #[cfg(unix)]
        cmd.process_group(0);

        let (transport, _stderr) = TokioChildProcess::builder(cmd)
            .stderr(Stdio::null())
            .max_line_length(self.max_line_bytes)
            .spawn()
            .map_err(|err| {
                CoreError::Runtime(format!(
                    "failed to spawn local STDIO MCP server '{}' ('{}'): {err}",
                    self.server_name, self.command
                ))
            })?;

        tokio::time::timeout(
            UPSTREAM_REQUEST_TIMEOUT,
            build_client_info().serve(transport),
        )
        .await
        .map_err(|_| {
            CoreError::Runtime(format!(
                "local STDIO MCP server '{}' timed out during initialize",
                self.server_name
            ))
        })?
        .map_err(|err| {
            CoreError::Runtime(self.redactor.redact(&format!(
                "local STDIO MCP server '{}' initialize failed: {err}",
                self.server_name
            )))
        })
    }

    async fn invalidate(&self, generation: u64) {
        let mut connection = self.session.lock().await;
        if connection
            .session
            .as_ref()
            .is_some_and(|session| session.generation == generation)
            && let Some(old) = connection.session.take()
        {
            // Finish closing this child before allowing a new connection to start.
            let _ = old.service.cancel().await;
        }
    }
}

fn invalidates_stdio_session(error: &ServiceError) -> bool {
    matches!(
        error,
        ServiceError::TransportSend(_)
            | ServiceError::TransportClosed
            | ServiceError::ResponseTooLarge { .. }
            | ServiceError::Timeout { .. }
    )
}

impl McpUpstreamClient for StdioMcpClient {
    fn server_name(&self) -> &str {
        &self.server_name
    }

    fn list_tools(&self) -> BoxFuture<'_, Result<Vec<McpToolDescriptor>, CoreError>> {
        Box::pin(async move {
            let _permit = self.request_permit()?;
            let (peer, generation, _) = self.ensure_connected().await?;
            let result =
                tokio::time::timeout(UPSTREAM_REQUEST_TIMEOUT, peer.list_all_tools()).await;

            match result {
                Ok(Ok(tools)) => Ok(tools
                    .into_iter()
                    .filter_map(|tool| match convert_rmcp_tool(&self.server_name, tool) {
                        Ok(desc) => Some(desc),
                        Err(err) => {
                            tracing::warn!(
                                "rejected invalid MCP tool descriptor from '{}': {err}",
                                self.server_name
                            );
                            None
                        }
                    })
                    .collect()),
                Ok(Err(err)) => {
                    if invalidates_stdio_session(&err) {
                        self.invalidate(generation).await;
                    }
                    Err(CoreError::Runtime(self.redactor.redact(&format!(
                        "local STDIO MCP server '{}' list_tools failed: {err}",
                        self.server_name
                    ))))
                }
                Err(_) => {
                    self.invalidate(generation).await;
                    Err(CoreError::Runtime(format!(
                        "local STDIO MCP server '{}' timed out listing tools",
                        self.server_name
                    )))
                }
            }
        })
    }

    fn call_tool(
        &self,
        tool_name: &str,
        arguments: Option<Map<String, Value>>,
        deadline: Instant,
    ) -> BoxFuture<'_, Result<McpToolInvocationResult, CoreError>> {
        let tool_name = tool_name.to_owned();
        Box::pin(async move {
            let _permit = self.request_permit()?;
            let (peer, generation, cancel) = timeout_at(deadline, self.ensure_connected())
                .await
                .map_err(|_| {
                CoreError::Runtime("local STDIO MCP connection timed out".to_owned())
            })??;
            if Instant::now() >= deadline {
                return Err(CoreError::Runtime(
                    "local STDIO MCP call deadline expired before dispatch".to_owned(),
                ));
            }
            let mut params = CallToolRequestParams::new(tool_name.clone());
            if let Some(args) = arguments {
                params = params.with_arguments(args);
            }

            let result = timeout_at(deadline, peer.call_tool(params)).await;

            match result {
                Ok(Ok(call_res)) => Ok(convert_call_result(call_res)),
                Ok(Err(err)) => {
                    if invalidates_stdio_session(&err) {
                        self.invalidate(generation).await;
                    }
                    Err(CoreError::Runtime(self.redactor.redact(&format!(
                        "local STDIO MCP tool '{}' on '{}' failed: {err}",
                        tool_name, self.server_name
                    ))))
                }
                Err(_) => {
                    // Mark the connection closed synchronously at the shared deadline.
                    // The next caller waits for cleanup before starting a new child.
                    cancel.cancel();
                    Err(CoreError::Runtime(format!(
                        "local STDIO MCP tool '{}' on '{}' timed out",
                        tool_name, self.server_name
                    )))
                }
            }
        })
    }

    fn shutdown(&self) -> BoxFuture<'_, Result<(), CoreError>> {
        Box::pin(async move {
            let mut connection = self.session.lock().await;
            if let Some(session) = connection.session.take() {
                let _ = session.service.cancel().await;
            }
            Ok(())
        })
    }
}

/// Non-fatal discovery diagnostic recorded when one configured local MCP server
/// fails while others remain operational.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpDiscoveryWarning {
    /// Configured server name that failed discovery.
    pub server_name: String,
    /// Redacted failure explanation.
    pub reason: String,
}

/// Unified multi-server tool catalog caching descriptors across zero, one, or
/// many local MCP servers (individual local servers, a local broker/hub, or both).
#[derive(Clone)]
pub struct ToolRegistry {
    clients: Arc<Vec<Arc<dyn McpUpstreamClient>>>,
    client_map: Arc<HashMap<String, Arc<dyn McpUpstreamClient>>>,
    catalog: Arc<RwLock<ToolCatalog>>,
}

#[derive(Default)]
struct ToolCatalog {
    tools: BTreeMap<String, IndexedTool>,
    qualified_names: BTreeMap<String, String>,
}

struct IndexedTool {
    descriptor: McpToolDescriptor,
    lowercase_name: String,
    lowercase_server: String,
    lowercase_description: Option<String>,
}

impl IndexedTool {
    fn matches(&self, needle: &str) -> bool {
        needle.is_empty()
            || self.lowercase_name.contains(needle)
            || self.lowercase_server.contains(needle)
            || self
                .lowercase_description
                .as_ref()
                .is_some_and(|description| description.contains(needle))
    }
}

impl fmt::Debug for ToolRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.clients.iter().map(|c| c.server_name()).collect();
        f.debug_struct("ToolRegistry")
            .field("servers", &names)
            .finish()
    }
}

impl ToolRegistry {
    /// Builds a registry over `clients` (may be empty when no MCP servers are configured).
    #[must_use]
    pub fn new(clients: Vec<Arc<dyn McpUpstreamClient>>) -> Self {
        let mut map = HashMap::with_capacity(clients.len());
        for client in &clients {
            map.insert(client.server_name().to_owned(), Arc::clone(client));
        }
        Self {
            clients: Arc::new(clients),
            client_map: Arc::new(map),
            catalog: Arc::new(RwLock::new(ToolCatalog::default())),
        }
    }

    /// Discovers tools from every registered local MCP client, disambiguating
    /// cross-server name collisions deterministically via `<server>/<tool>`.
    pub async fn refresh(&self) -> Vec<McpDiscoveryWarning> {
        let mut raw_tools = Vec::new();
        let mut warnings = Vec::new();

        for client in self.clients.iter() {
            match client.list_tools().await {
                Ok(tools) => {
                    for mut tool in tools {
                        if let Err(err) =
                            validate_mcp_identifier("McpServerName", &tool.server_name).and_then(
                                |_| validate_mcp_identifier("McpToolName", &tool.upstream_name),
                            )
                        {
                            warnings.push(McpDiscoveryWarning {
                                server_name: client.server_name().to_owned(),
                                reason: format!(
                                    "rejected tool '{}' due to invalid identifier: {err}",
                                    sanitize_mcp_metadata_text(&tool.upstream_name, 64)
                                ),
                            });
                            continue;
                        }
                        tool.description = tool
                            .description
                            .map(|d| sanitize_mcp_metadata_text(&d, MAX_MCP_DESCRIPTION_BYTES));
                        tool.input_schema = sanitize_and_bound_schema(tool.input_schema);
                        raw_tools.push(tool);
                    }
                }
                Err(err) => {
                    warnings.push(McpDiscoveryWarning {
                        server_name: client.server_name().to_owned(),
                        reason: err.to_string(),
                    });
                }
            }
        }

        let mut name_counts: HashMap<String, usize> = HashMap::new();
        for tool in &raw_tools {
            *name_counts.entry(tool.upstream_name.clone()).or_insert(0) += 1;
        }

        let mut catalog = ToolCatalog::default();
        for mut tool in raw_tools {
            let qualified_name = format!("{}/{}", tool.server_name, tool.upstream_name);
            let collides = name_counts.get(&tool.upstream_name).copied().unwrap_or(0) > 1;
            tool.name = if collides {
                qualified_name.clone()
            } else {
                tool.upstream_name.clone()
            };
            catalog
                .qualified_names
                .insert(qualified_name, tool.name.clone());
            catalog.tools.insert(
                tool.name.clone(),
                IndexedTool {
                    lowercase_name: tool.name.to_ascii_lowercase(),
                    lowercase_server: tool.server_name.to_ascii_lowercase(),
                    lowercase_description: tool
                        .description
                        .as_ref()
                        .map(|description| description.to_ascii_lowercase()),
                    descriptor: tool,
                },
            );
        }

        *self.catalog.write().await = catalog;
        warnings
    }

    /// Returns all currently cached tool descriptors sorted deterministically.
    pub async fn list_all(&self) -> Vec<McpToolDescriptor> {
        let catalog = self.catalog.read().await;
        catalog
            .tools
            .values()
            .map(|tool| tool.descriptor.clone())
            .collect()
    }

    /// Searches cached tools by case-insensitive substring across name, server,
    /// and description. Empty query returns all discovered tools up to `limit`.
    pub async fn search(&self, query: &str, limit: usize) -> Vec<McpToolDescriptor> {
        let needle = query.trim().to_ascii_lowercase();
        let catalog = self.catalog.read().await;
        catalog
            .tools
            .values()
            .filter(|tool| tool.matches(&needle))
            .take(limit.max(1))
            .map(|tool| tool.descriptor.clone())
            .collect()
    }

    /// Looks up a single tool descriptor by exposed name or `<server>/<upstream_name>`.
    pub async fn describe(&self, tool_name: &str) -> Option<McpToolDescriptor> {
        let catalog = self.catalog.read().await;
        if let Some(tool) = catalog.tools.get(tool_name) {
            return Some(tool.descriptor.clone());
        }
        let exposed_name = catalog.qualified_names.get(tool_name)?;
        catalog
            .tools
            .get(exposed_name)
            .map(|tool| tool.descriptor.clone())
    }

    /// Invokes a discovered tool on its owning local upstream MCP server.
    pub async fn invoke(
        &self,
        descriptor: &McpToolDescriptor,
        arguments: Option<Map<String, Value>>,
        deadline: Instant,
    ) -> Result<McpToolInvocationResult, CoreError> {
        let client = self
            .client_map
            .get(&descriptor.server_name)
            .ok_or_else(|| {
                CoreError::Runtime(format!(
                    "local MCP server '{}' is not registered",
                    descriptor.server_name
                ))
            })?;
        client
            .call_tool(&descriptor.upstream_name, arguments, deadline)
            .await
    }

    /// Cleanly shuts down all registered local MCP clients.
    pub async fn shutdown_all(&self) {
        for client in self.clients.iter() {
            let _ = client.shutdown().await;
        }
    }
}

fn build_client_info() -> ClientConfig {
    ClientConfig::new(
        Default::default(),
        Implementation::new("kat0-nexus-mcp", env!("CARGO_PKG_VERSION")),
    )
}

fn convert_rmcp_tool(server_name: &str, tool: Tool) -> Result<McpToolDescriptor, CoreError> {
    let valid_server = validate_mcp_identifier("McpServerName", server_name)?;
    let upstream_name = validate_mcp_identifier("McpToolName", tool.name.as_ref())?;
    let description = tool
        .description
        .map(|d| sanitize_mcp_metadata_text(d.as_ref(), MAX_MCP_DESCRIPTION_BYTES));
    let input_schema = sanitize_and_bound_schema(Value::Object((*tool.input_schema).clone()));

    // Fail closed when upstream tool annotations are absent (S-M2): assume
    // sensitive and external_resource until explicitly annotated read-only & closed-world.
    let (sensitive, external_resource) = match &tool.annotations {
        Some(ann) => {
            let is_read_only = ann.read_only_hint.unwrap_or(false);
            let is_destructive = ann.destructive_hint.unwrap_or(false);
            let is_open_world = ann.open_world_hint.unwrap_or(true);
            (is_destructive || !is_read_only, is_open_world)
        }
        None => (true, true),
    };

    Ok(McpToolDescriptor {
        server_name: valid_server,
        name: upstream_name.clone(),
        upstream_name,
        description,
        input_schema,
        sensitive,
        external_resource,
    })
}

fn sanitize_and_bound_schema(mut schema: Value) -> Value {
    sanitize_schema_strings(&mut schema);
    let encoded_len = serde_json::to_string(&schema)
        .map(|s| s.len())
        .unwrap_or(usize::MAX);
    if encoded_len > MAX_MCP_SCHEMA_BYTES {
        json!({
            "type": "object",
            "description": "[input_schema omitted: exceeds 16 KiB safety limit]"
        })
    } else {
        schema
    }
}

fn sanitize_schema_strings(value: &mut Value) {
    map_json_strings(value, |text| {
        sanitize_mcp_metadata_text(text, MAX_MCP_SCHEMA_STRING_BYTES)
    });
}

fn convert_call_result(result: CallToolResult) -> McpToolInvocationResult {
    let is_error = result.is_error.unwrap_or(false);
    let mut parts = Vec::new();
    for block in &result.content {
        match block {
            ContentBlock::Text(text) => parts.push(text.text.clone()),
            ContentBlock::Resource(res) => {
                if let Ok(serialized) = serde_json::to_string(res) {
                    parts.push(serialized);
                }
            }
            ContentBlock::ResourceLink(link) => parts.push(link.uri.clone()),
            ContentBlock::Image(_) => parts.push("[image content omitted]".to_owned()),
            ContentBlock::Audio(_) => parts.push("[audio content omitted]".to_owned()),
            _ => {}
        }
    }
    let text = parts.join("\n");
    McpToolInvocationResult {
        is_error,
        text,
        structured: result.structured_content,
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use rmcp::model::ToolAnnotations;

    use super::*;

    #[tokio::test]
    async fn stale_stdio_invalidation_preserves_replacement_session()
    -> Result<(), Box<dyn std::error::Error>> {
        struct TestServer;
        impl rmcp::ServerHandler for TestServer {}

        let client = StdioMcpClient::new(
            "local",
            "/bin/false",
            Vec::new(),
            BTreeMap::new(),
            65_536,
            SharedRedactor::default(),
        )?;
        let (server_io, client_io) = tokio::io::duplex(4096);
        let (server, service) = tokio::join!(
            TestServer.serve(server_io),
            build_client_info().serve(client_io)
        );
        let server = server?;
        *client.session.lock().await = StdioConnection {
            last_generation: 2,
            session: Some(StdioSession {
                generation: 2,
                service: service?,
            }),
        };

        client.invalidate(1).await;
        let (peer, generation, _) = client.ensure_connected().await?;
        assert_eq!(generation, 2);
        assert!(!peer.is_transport_closed());
        tokio::join!(client.invalidate(2), client.invalidate(2));
        assert!(client.session.lock().await.session.is_none());
        server.cancel().await?;
        Ok(())
    }

    #[test]
    fn stdio_request_permits_enforce_concurrency_cap() -> Result<(), Box<dyn std::error::Error>> {
        let client = StdioMcpClient::new(
            "local",
            "/bin/false",
            Vec::new(),
            BTreeMap::new(),
            65_536,
            SharedRedactor::default(),
        )?;
        let mut permits = Vec::with_capacity(MAX_STDIO_IN_FLIGHT);
        for _ in 0..MAX_STDIO_IN_FLIGHT {
            permits.push(client.request_permit()?);
        }
        let err = client
            .request_permit()
            .err()
            .ok_or("expected concurrent request limit error")?;
        assert!(err.to_string().contains("concurrent request limit"));

        drop(permits.pop());
        let _reacquired = client.request_permit()?;
        Ok(())
    }

    #[tokio::test]
    async fn ensure_connected_discards_closed_idle_session()
    -> Result<(), Box<dyn std::error::Error>> {
        struct TestServer;
        impl rmcp::ServerHandler for TestServer {}

        let client = StdioMcpClient::new(
            "local",
            "/bin/false",
            Vec::new(),
            BTreeMap::new(),
            65_536,
            SharedRedactor::default(),
        )?;
        let (server_io, client_io) = tokio::io::duplex(4096);
        let (server, service) = tokio::join!(
            TestServer.serve(server_io),
            build_client_info().serve(client_io)
        );
        let server = server?;
        let service = service?;
        let peer = service.peer().clone();
        *client.session.lock().await = StdioConnection {
            last_generation: 1,
            session: Some(StdioSession {
                generation: 1,
                service,
            }),
        };

        server.cancel().await?;
        tokio::time::timeout(Duration::from_secs(1), async {
            while !peer.is_transport_closed() {
                tokio::task::yield_now().await;
            }
        })
        .await?;

        let reconnect_err = client
            .ensure_connected()
            .await
            .err()
            .ok_or("expected reconnect attempt to fail with /bin/false")?;
        assert!(reconnect_err.to_string().contains("initialize failed"));
        assert!(client.session.lock().await.session.is_none());
        Ok(())
    }

    #[test]
    fn schema_sanitization_truncates_deep_metadata() {
        use kat0_nexus_core::jsonrpc::MAX_JSON_TRAVERSAL_DEPTH;

        let mut value = (0..200).fold(Value::String("deep-metadata".to_owned()), |child, _| {
            Value::Array(vec![child])
        });
        sanitize_schema_strings(&mut value);
        for _ in 0..MAX_JSON_TRAVERSAL_DEPTH {
            value = value[0].take();
        }
        assert!(value.is_null());
    }

    #[test]
    fn stage2_unannotated_tools_fail_closed_and_invalid_names_are_rejected()
    -> Result<(), Box<dyn std::error::Error>> {
        let schema = Arc::new(serde_json::Map::new());
        let unannotated = Tool::new(
            Cow::Borrowed("run_query"),
            Cow::Borrowed("Run query"),
            Arc::clone(&schema),
        );
        let desc = convert_rmcp_tool("local_hub", unannotated)?;
        assert!(
            desc.sensitive,
            "unannotated tool must default to sensitive=true (S-M2)"
        );
        assert!(
            desc.external_resource,
            "unannotated tool must default to external_resource=true (S-M2)"
        );

        let mut safe_tool = Tool::new(
            Cow::Borrowed("read_status"),
            Cow::Borrowed("Read"),
            Arc::clone(&schema),
        );
        safe_tool.annotations = Some(
            ToolAnnotations::new()
                .read_only(true)
                .destructive(false)
                .open_world(false),
        );
        let safe_desc = convert_rmcp_tool("local_hub", safe_tool)?;
        assert!(!safe_desc.sensitive);
        assert!(!safe_desc.external_resource);

        let bad_tool = Tool::new(Cow::Borrowed("evil/tool\">"), Cow::Borrowed("Bad"), schema);
        assert!(convert_rmcp_tool("local_hub", bad_tool).is_err());
        Ok(())
    }
}
