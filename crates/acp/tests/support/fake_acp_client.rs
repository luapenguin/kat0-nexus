// SPDX-License-Identifier: AGPL-3.0-only

//! Fake ACP client harness and deterministic mock runtime for contract tests.
//!
//! Mirrors real ACP v1 editor handshakes (`clientCapabilities`, `clientInfo`),
//! bidirectional server-to-client request handling, and full JSON-RPC wire
//! recording so Stages 0–6 can verify protocol behavior without sleeping or
//! spawning external LLM runtimes.

use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use kat0_nexus_acp::AcpServer;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::mcp::McpServerInjection;
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, GateRequest, NativeSandboxPolicy, OperationKind, PermissionDecision,
};
use kat0_nexus_core::runtime::{
    BoxFuture, ConfirmedSessionConfig, ModeOption, ModelDescriptor, NativeSessionHandle,
    PromptInput, PromptResource, ReasoningOption, RuntimeAdapter, RuntimeCapabilities,
    RuntimeCatalog, SessionConfigRequest, TurnEvent, TurnEventSink, TurnOutcome,
};
use kat0_nexus_core::session::{RuntimeId, SessionId, TurnState};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

/// Shared error type for integration tests avoiding `unwrap`/`expect`/`panic!`.
pub type TestResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Default bounded timeout for waiting on JSON-RPC frames in contract tests.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Capability profile advertised by [`FakeAcpClient`] during `initialize`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientProfile {
    /// Minimal ACP v1 client advertising no optional capabilities.
    MinimalV1,
    /// Full-featured ACP client advertising `fs`, `terminal`, `auth.terminal`,
    /// boolean config options, compaction, notices, cursors, elicitation,
    /// subagents, plan, and `_meta.{terminal_output, terminal-auth}`.
    FullV1,
}

impl ClientProfile {
    /// Builds the `initialize` `params` payload corresponding to this profile.
    #[must_use]
    pub fn initialize_params(self) -> Value {
        match self {
            Self::MinimalV1 => json!({
                "protocolVersion": 1
            }),
            Self::FullV1 => json!({
                "protocolVersion": 1,
                "clientCapabilities": {
                    "fs": {
                        "readTextFile": true,
                        "writeTextFile": true
                    },
                    "terminal": true,
                    "auth": {
                        "terminal": true
                    },
                    "session": {
                        "configOptions": {
                            "boolean": {}
                        },
                        "compaction": {},
                        "notices": {},
                        "cursors": {},
                        "state": {}
                    },
                    "elicitation": {
                        "form": {},
                        "url": {}
                    },
                    "subagents": {},
                    "plan": {},
                    "_meta": {
                        "terminal_output": true,
                        "terminal-auth": true
                    }
                },
                "clientInfo": {
                    "name": "acp-fake-client",
                    "version": "1.0.0-test"
                }
            }),
        }
    }
}

/// Callback used by [`FakeAcpClient`] to answer server-initiated JSON-RPC
/// requests (`session/request_permission`, `fs/*`, `elicitation/create`, etc.).
pub type ServerRequestResponder =
    Box<dyn FnMut(&str, &Value) -> Result<Value, (i64, String)> + Send>;

/// Recorded wire frames observed from the client's perspective.
#[derive(Debug, Default)]
pub struct RecordedTraffic {
    /// Frames transmitted from [`FakeAcpClient`] to `kat0-nexus`.
    pub outbound_frames: Vec<Value>,
    /// Frames received by [`FakeAcpClient`] from `kat0-nexus` (responses,
    /// notifications, and server-initiated requests).
    pub inbound_frames: Vec<Value>,
    /// Server-initiated JSON-RPC requests handled during the session.
    pub server_requests: Vec<Value>,
}

/// Deterministic in-process ACP client mirroring real editor wire sequences.
pub struct FakeAcpClient {
    profile: ClientProfile,
    writer: Option<DuplexStream>,
    reader: BufReader<DuplexStream>,
    server_task: JoinHandle<Result<(), CoreError>>,
    next_id: AtomicU64,
    responder: ServerRequestResponder,
    traffic: RecordedTraffic,
}

impl FakeAcpClient {
    /// Connects a new [`FakeAcpClient`] to `server` over an in-memory duplex
    /// transport using `profile`.
    #[must_use]
    pub fn connect(server: AcpServer, profile: ClientProfile) -> Self {
        let (client_to_srv, srv_from_client) = tokio::io::duplex(64 * 1024);
        let (srv_to_client, client_from_srv) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            server
                .serve_io(BufReader::new(srv_from_client), srv_to_client)
                .await
        });

        Self {
            profile,
            writer: Some(client_to_srv),
            reader: BufReader::new(client_from_srv),
            server_task,
            next_id: AtomicU64::new(1),
            responder: Box::new(default_server_request_responder),
            traffic: RecordedTraffic::default(),
        }
    }

    /// Overrides the handler for server-initiated JSON-RPC requests.
    #[must_use]
    pub fn with_server_request_responder(mut self, responder: ServerRequestResponder) -> Self {
        self.responder = responder;
        self
    }

    /// Returns all recorded outbound/inbound frames and server requests.
    #[must_use]
    pub fn traffic(&self) -> &RecordedTraffic {
        &self.traffic
    }

    /// Performs the ACP `initialize` handshake according to the configured [`ClientProfile`].
    pub async fn initialize(&mut self) -> TestResult<Value> {
        let id = self
            .send_request_raw("initialize", self.profile.initialize_params())
            .await?;
        let (resp, _updates) = self.read_until_response(id, DEFAULT_IO_TIMEOUT).await?;
        Ok(resp)
    }

    /// Sends `session/new` for `cwd` with explicit `mcp_servers` JSON array.
    pub async fn session_new(&mut self, cwd: &Path, mcp_servers: Value) -> TestResult<Value> {
        let cwd_str = cwd.to_str().ok_or("workspace path is not valid UTF-8")?;
        let id = self
            .send_request_raw(
                "session/new",
                json!({
                    "cwd": cwd_str,
                    "mcpServers": mcp_servers,
                }),
            )
            .await?;
        let (resp, _updates) = self.read_until_response(id, DEFAULT_IO_TIMEOUT).await?;
        Ok(resp)
    }

    /// Sends `session/load` and returns `(response, replayed_notifications)`.
    pub async fn session_load(
        &mut self,
        session_id: &str,
        cwd: &Path,
        mcp_servers: Value,
    ) -> TestResult<(Value, Vec<Value>)> {
        let cwd_str = cwd.to_str().ok_or("workspace path is not valid UTF-8")?;
        let id = self
            .send_request_raw(
                "session/load",
                json!({
                    "sessionId": session_id,
                    "cwd": cwd_str,
                    "mcpServers": mcp_servers,
                }),
            )
            .await?;
        self.read_until_response(id, DEFAULT_IO_TIMEOUT).await
    }

    /// Sends `session/set_config_option` and returns `(response, notifications)`.
    pub async fn set_config_option(
        &mut self,
        session_id: &str,
        config_id: &str,
        value: &str,
    ) -> TestResult<(Value, Vec<Value>)> {
        let id = self
            .send_request_raw(
                "session/set_config_option",
                json!({
                    "sessionId": session_id,
                    "configId": config_id,
                    "value": value,
                }),
            )
            .await?;
        self.read_until_response(id, DEFAULT_IO_TIMEOUT).await
    }

    /// Sends an arbitrary JSON-RPC request and returns its allocated request ID
    /// without waiting for the response (useful for concurrent `cancel` / `EOF` tests).
    pub async fn send_request_raw(&mut self, method: &str, params: Value) -> TestResult<u64> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let frame = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        self.send_frame(&frame).await?;
        Ok(id)
    }

    /// Sends a JSON-RPC notification (no `id`).
    pub async fn send_notification(&mut self, method: &str, params: Value) -> TestResult<()> {
        let frame = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        self.send_frame(&frame).await
    }

    /// Reads one JSON-RPC frame from the server within `timeout`, automatically
    /// dispatching any server-initiated request through the configured responder.
    pub async fn read_next_frame(&mut self, timeout: Duration) -> TestResult<Value> {
        loop {
            let frame = self.read_raw_frame(timeout).await?;
            if frame.get("method").is_some() && frame.get("id").is_some() {
                self.handle_server_request(frame).await?;
                continue;
            }
            return Ok(frame);
        }
    }

    /// Reads frames until a JSON-RPC response matching `target_id` arrives,
    /// dispatching server-initiated requests transparently and returning
    /// `(response, collected_notifications_and_other_frames)`.
    pub async fn read_until_response(
        &mut self,
        target_id: u64,
        timeout: Duration,
    ) -> TestResult<(Value, Vec<Value>)> {
        let mut notifications = Vec::new();
        loop {
            let frame = self.read_next_frame(timeout).await?;
            if frame.get("id").and_then(Value::as_u64) == Some(target_id)
                && frame.get("method").is_none()
            {
                return Ok((frame, notifications));
            }
            notifications.push(frame);
        }
    }

    /// Reads frames until a server-initiated JSON-RPC request matching `method`
    /// arrives and returns it **without** sending a reply (useful for testing
    /// `session/cancel` while a permission or elicitation prompt is in flight).
    pub async fn read_until_server_request_unanswered(
        &mut self,
        expected_method: &str,
        timeout: Duration,
    ) -> TestResult<Value> {
        loop {
            let frame = self.read_raw_frame(timeout).await?;
            if frame.get("method").and_then(Value::as_str) == Some(expected_method)
                && frame.get("id").is_some()
            {
                self.traffic.server_requests.push(frame.clone());
                return Ok(frame);
            }
        }
    }

    /// Closes client stdin (`EOF`) and awaits clean server shutdown within a
    /// bounded timeout.
    pub async fn close_and_join(mut self) -> TestResult<()> {
        drop(self.writer.take());
        let outcome = tokio::time::timeout(DEFAULT_IO_TIMEOUT, self.server_task).await??;
        outcome?;
        Ok(())
    }

    async fn send_frame(&mut self, frame: &Value) -> TestResult<()> {
        let writer = self
            .writer
            .as_mut()
            .ok_or("cannot send ACP frame after client EOF")?;
        self.traffic.outbound_frames.push(frame.clone());
        let mut line = serde_json::to_string(frame)?;
        line.push('\n');
        writer.write_all(line.as_bytes()).await?;
        writer.flush().await?;
        Ok(())
    }

    async fn read_raw_frame(&mut self, timeout: Duration) -> TestResult<Value> {
        let mut line = String::new();
        let bytes = tokio::time::timeout(timeout, self.reader.read_line(&mut line)).await??;
        if bytes == 0 {
            return Err("unexpected EOF while waiting for ACP frame from server".into());
        }
        let parsed: Value = serde_json::from_str(&line)?;
        self.traffic.inbound_frames.push(parsed.clone());
        Ok(parsed)
    }

    async fn handle_server_request(&mut self, frame: Value) -> TestResult<()> {
        self.traffic.server_requests.push(frame.clone());
        let id = frame.get("id").cloned().unwrap_or(Value::Null);
        let method = frame
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let params = frame.get("params").cloned().unwrap_or(Value::Null);
        let reply = match (self.responder)(method, &params) {
            Ok(result) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result,
            }),
            Err((code, message)) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": code,
                    "message": message,
                }
            }),
        };
        self.send_frame(&reply).await
    }
}

fn default_server_request_responder(method: &str, params: &Value) -> Result<Value, (i64, String)> {
    match method {
        "session/request_permission" => {
            let option_id = params
                .get("options")
                .and_then(Value::as_array)
                .and_then(|opts| opts.first())
                .and_then(|opt| opt.get("optionId"))
                .and_then(Value::as_str)
                .unwrap_or("allow_once");
            Ok(json!({
                "outcome": {
                    "outcome": "selected",
                    "optionId": option_id
                }
            }))
        }
        other => Err((-32601, format!("fake ACP client does not handle '{other}'"))),
    }
}

/// Model + reasoning specification for [`ConfigurableMockRuntime`].
#[derive(Debug, Clone)]
pub struct MockModelSpec {
    /// Runtime-local model identifier.
    pub model_id: &'static str,
    /// Human-readable display name.
    pub display_name: &'static str,
    /// Supported reasoning efforts for this model.
    pub reasoning: Vec<ReasoningOption>,
    /// Optional real context window size advertised by this model.
    pub context_window_tokens: Option<u64>,
}

/// Recorded turn invocation observed by [`ConfigurableMockRuntime`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedMockPrompt {
    /// Active model identifier sent to the runtime.
    pub model_id: String,
    /// Active reasoning effort sent to the runtime, if any.
    pub reasoning: Option<String>,
    /// Active native mode identifier sent to the runtime, if any.
    pub mode: Option<String>,
    /// User prompt text sent to the runtime.
    pub prompt: String,
    /// Propagated W3C `traceparent`, if any.
    pub traceparent: Option<String>,
    /// Validated embedded context resources forwarded to this turn.
    pub embedded_resources: Vec<PromptResource>,
    /// Optional handoff context envelope sent to the runtime.
    pub handoff_context: Option<String>,
}

/// Optional mediated filesystem operation executed by [`ConfigurableMockRuntime`]
/// during `run_turn` via `RuntimeHostMediator`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockFsAction {
    /// Calls `host_mediator.read_file` for the given path.
    Read(String),
    /// Calls `host_mediator.write_file` for the given path and content.
    Write {
        /// Target file path (absolute or workspace-relative).
        path: String,
        /// Text content to write.
        content: String,
    },
}

/// Deterministic mock [`RuntimeAdapter`] supporting multi-model catalogs,
/// native modes, host permission mediation, and barrier-synchronized cancellation.
pub struct ConfigurableMockRuntime {
    runtime_id: RuntimeId,
    provider: &'static str,
    models: Vec<MockModelSpec>,
    modes: Vec<ModeOption>,
    default_mode: Option<String>,
    reply_prefix: &'static str,
    session_seq: AtomicUsize,
    turn_calls: AtomicUsize,
    cancel_calls: AtomicUsize,
    shutdown_calls: AtomicUsize,
    turn_started: Arc<Notify>,
    cancel_requested: Arc<Notify>,
    release_cancelled_turn: Arc<Notify>,
    block_until_released: StdMutex<bool>,
    trigger_permission_path: StdMutex<Option<String>>,
    trigger_permission_runtime_decision: StdMutex<PermissionDecision>,
    mediated_fs_action: StdMutex<Option<MockFsAction>>,
    mediated_command_action: StdMutex<Option<(String, Vec<String>)>>,
    mediated_elicitation_action: StdMutex<Option<Value>>,
    mediated_mcp_call: StdMutex<Option<(String, String)>>,
    extra_turn_events: StdMutex<Vec<TurnEvent>>,
    real_input_tokens: StdMutex<Option<u64>>,
    context_usage: StdMutex<Option<ReportedContextUsage>>,
    forced_error: StdMutex<Option<CoreError>>,
    recorded_prompts: StdMutex<Vec<RecordedMockPrompt>>,
}

#[derive(Clone, Copy)]
struct ReportedContextUsage {
    used: u64,
    window: u64,
}

impl ConfigurableMockRuntime {
    /// Creates a new [`ConfigurableMockRuntime`] with explicit models and native modes.
    pub fn new(
        runtime_id: &str,
        provider: &'static str,
        models: Vec<MockModelSpec>,
        modes: Vec<ModeOption>,
        default_mode: Option<&str>,
        reply_prefix: &'static str,
    ) -> Result<Self, CoreError> {
        Ok(Self {
            runtime_id: RuntimeId::new(runtime_id)?,
            provider,
            models,
            modes,
            default_mode: default_mode.map(str::to_owned),
            reply_prefix,
            session_seq: AtomicUsize::new(0),
            turn_calls: AtomicUsize::new(0),
            cancel_calls: AtomicUsize::new(0),
            shutdown_calls: AtomicUsize::new(0),
            turn_started: Arc::new(Notify::new()),
            cancel_requested: Arc::new(Notify::new()),
            release_cancelled_turn: Arc::new(Notify::new()),
            block_until_released: StdMutex::new(false),
            trigger_permission_path: StdMutex::new(None),
            trigger_permission_runtime_decision: StdMutex::new(PermissionDecision::Ask),
            mediated_fs_action: StdMutex::new(None),
            mediated_command_action: StdMutex::new(None),
            mediated_elicitation_action: StdMutex::new(None),
            mediated_mcp_call: StdMutex::new(None),
            extra_turn_events: StdMutex::new(Vec::new()),
            real_input_tokens: StdMutex::new(Some(42)),
            context_usage: StdMutex::new(None),
            forced_error: StdMutex::new(None),
            recorded_prompts: StdMutex::new(Vec::new()),
        })
    }

    /// Configures whether the next turn blocks on `cancel_requested` + `release_cancelled_turn`.
    pub fn set_block_until_released(&self, enabled: bool) {
        if let Ok(mut guard) = self.block_until_released.lock() {
            *guard = enabled;
        }
    }

    /// Configures a file path that triggers a mediated permission check via `RuntimeHostMediator`.
    pub fn set_trigger_permission_path(&self, path: Option<String>) {
        if let Ok(mut guard) = self.trigger_permission_path.lock() {
            *guard = path;
        }
    }

    /// Configures the simulated runtime-side decision passed into the permission gate.
    pub fn set_trigger_permission_runtime_decision(&self, decision: PermissionDecision) {
        if let Ok(mut guard) = self.trigger_permission_runtime_decision.lock() {
            *guard = decision;
        }
    }

    /// Configures real input token count returned by completed turns (`None` simulates
    /// runtimes that do not report real usage).
    pub fn set_real_input_tokens(&self, tokens: Option<u64>) {
        if let Ok(mut guard) = self.real_input_tokens.lock() {
            *guard = tokens;
        }
    }

    /// Supplies reported context usage separately from cumulative token counts.
    pub fn set_reported_context_usage(&self, used: u64, window: u64) {
        if let Ok(mut guard) = self.context_usage.lock() {
            *guard = Some(ReportedContextUsage { used, window });
        }
    }

    /// Configures a one-shot error returned by the next `run_turn` call.
    pub fn set_forced_error(&self, err: Option<CoreError>) {
        if let Ok(mut guard) = self.forced_error.lock() {
            *guard = err;
        }
    }

    /// Configures a one-shot mediated filesystem read or write performed via
    /// `RuntimeHostMediator` on the next `run_turn` call.
    pub fn set_mediated_fs_action(&self, action: Option<MockFsAction>) {
        if let Ok(mut guard) = self.mediated_fs_action.lock() {
            *guard = action;
        }
    }

    /// Configures a one-shot mediated sandbox command executed via
    /// `RuntimeHostMediator::run_command` on the next `run_turn` call.
    pub fn set_mediated_command(&self, cmd: Option<(String, Vec<String>)>) {
        if let Ok(mut guard) = self.mediated_command_action.lock() {
            *guard = cmd;
        }
    }

    /// Configures a one-shot mediated `elicitation/create` call performed via
    /// `RuntimeHostMediator::request_elicitation` on the next `run_turn` call.
    pub fn set_mediated_elicitation(&self, params: Option<Value>) {
        if let Ok(mut guard) = self.mediated_elicitation_action.lock() {
            *guard = params;
        }
    }

    /// Configures a one-shot non-sensitive local MCP call `(server, tool)`
    /// that the runtime itself allows, authorized through
    /// `PermissionGate::authorize_mcp_call` on the next `run_turn` call.
    pub fn set_mediated_mcp_call(&self, call: Option<(String, String)>) {
        if let Ok(mut guard) = self.mediated_mcp_call.lock() {
            *guard = call;
        }
    }

    /// Enqueues extra [`TurnEvent`] values emitted through the turn sink on the
    /// next `run_turn` call.
    pub fn set_extra_turn_events(&self, events: Vec<TurnEvent>) {
        if let Ok(mut guard) = self.extra_turn_events.lock() {
            *guard = events;
        }
    }

    /// Returns a handle notified as soon as `run_turn` begins executing.
    #[must_use]
    pub fn turn_started_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.turn_started)
    }

    /// Releases a blocked cancelling turn so it returns `TurnState::Cancelled`.
    pub fn release_cancelled_turn(&self) {
        self.release_cancelled_turn.notify_one();
    }

    /// Returns the number of `cancel_turn` invocations observed.
    #[must_use]
    pub fn cancel_calls(&self) -> usize {
        self.cancel_calls.load(Ordering::SeqCst)
    }

    /// Returns the number of `shutdown` invocations observed.
    #[must_use]
    pub fn shutdown_calls(&self) -> usize {
        self.shutdown_calls.load(Ordering::SeqCst)
    }

    /// Returns recorded turn invocations observed by this runtime.
    #[must_use]
    pub fn recorded_prompts(&self) -> Vec<RecordedMockPrompt> {
        self.recorded_prompts
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl RuntimeAdapter for ConfigurableMockRuntime {
    fn runtime_id(&self) -> &RuntimeId {
        &self.runtime_id
    }

    fn binary_version(&self) -> BoxFuture<'_, Result<String, CoreError>> {
        Box::pin(async move { Ok("acp-mock-1.0".to_owned()) })
    }

    fn discover_models(&self) -> BoxFuture<'_, Result<RuntimeCatalog, CoreError>> {
        let models = self
            .models
            .iter()
            .map(|spec| ModelDescriptor {
                fast_mode: None,
                context_window_options: Vec::new(),
                runtime_id: self.runtime_id.clone(),
                provider: self.provider.to_owned(),
                model_id: spec.model_id.to_owned(),
                display_name: spec.display_name.to_owned(),
                reasoning_options: spec.reasoning.clone(),
                default_reasoning: spec.reasoning.first().map(|r| r.id.clone()),
                context_window_tokens: spec.context_window_tokens,
            })
            .collect();
        let has_reasoning = self.models.iter().any(|m| !m.reasoning.is_empty());
        let modes = self.modes.clone();
        let default_mode = self.default_mode.clone();

        Box::pin(async move {
            Ok(RuntimeCatalog {
                catalog_format: kat0_nexus_core::runtime::CURRENT_CATALOG_FORMAT,
                runtime_id: self.runtime_id.clone(),
                binary_version: "acp-mock-1.0".to_owned(),
                capabilities: RuntimeCapabilities {
                    load_session: true,
                    resume_session: true,
                    reasoning_options: has_reasoning,
                    mcp_injection: false,
                },
                models,
                modes,
                default_mode,
                discovered_at_ms: 1_700_000_000_000,
            })
        })
    }

    fn start_session(
        &self,
        _logical_session_id: &SessionId,
        _cwd: &CanonicalWorkspaceRoot,
        _model_id: &str,
        _reasoning_effort: Option<&str>,
        _mcp_servers: &[McpServerInjection],
        _sandbox: &NativeSandboxPolicy,
    ) -> BoxFuture<'_, Result<NativeSessionHandle, CoreError>> {
        Box::pin(async move {
            let seq = self.session_seq.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(NativeSessionHandle {
                runtime_id: self.runtime_id.clone(),
                native_session_id: format!("mock-{}-{seq}", self.runtime_id.as_str()),
            })
        })
    }

    fn configure_session(
        &self,
        _logical_session_id: &SessionId,
        _native_session: &NativeSessionHandle,
        config: SessionConfigRequest<'_>,
    ) -> BoxFuture<'_, Result<ConfirmedSessionConfig, CoreError>> {
        let model_id = config.model_id.to_owned();
        let reasoning_effort = config.reasoning_effort.map(str::to_owned);
        let confirmed_mode_id = config.mode_id.map(str::to_owned);
        Box::pin(async move {
            Ok(ConfirmedSessionConfig {
                model_id,
                reasoning_effort,
                confirmed_mode_id,
                verified_by_runtime: true,
            })
        })
    }

    fn run_turn(
        &self,
        input: PromptInput,
        mut sink: TurnEventSink,
    ) -> BoxFuture<'_, Result<TurnOutcome, CoreError>> {
        self.turn_calls.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut guard) = self.recorded_prompts.lock() {
            guard.push(RecordedMockPrompt {
                model_id: input.model_id.clone(),
                reasoning: input.reasoning_effort.clone(),
                mode: input.mode_id.clone(),
                prompt: input.prompt.clone(),
                traceparent: input.traceparent.as_ref().map(|tp| tp.as_str().to_owned()),
                embedded_resources: input.embedded_resources.to_vec(),
                handoff_context: input.handoff_context.clone(),
            });
        }
        let forced_err = self.forced_error.lock().ok().and_then(|mut g| g.take());
        let fs_action = self
            .mediated_fs_action
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        let cmd_action = self
            .mediated_command_action
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        let elicitation_action = self
            .mediated_elicitation_action
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        let mcp_call = self
            .mediated_mcp_call
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        let extra_events: Vec<TurnEvent> = self
            .extra_turn_events
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        let reported_real_input = self.real_input_tokens.lock().ok().and_then(|g| *g);
        let context_usage = self.context_usage.lock().ok().and_then(|g| *g);

        let block_until_released = self
            .block_until_released
            .lock()
            .map(|guard| *guard)
            .unwrap_or(false);
        let permission_path = self
            .trigger_permission_path
            .lock()
            .ok()
            .and_then(|guard| guard.clone());
        let permission_runtime_decision = self
            .trigger_permission_runtime_decision
            .lock()
            .map(|guard| *guard)
            .unwrap_or(PermissionDecision::Ask);
        let turn_started = Arc::clone(&self.turn_started);
        let cancel_requested = Arc::clone(&self.cancel_requested);
        let release_cancelled_turn = Arc::clone(&self.release_cancelled_turn);
        let prefix = self.reply_prefix;

        let runtime_id = self.runtime_id.clone();
        Box::pin(async move {
            turn_started.notify_waiters();

            if let Some(err) = forced_err {
                for event in extra_events {
                    sink(event);
                }
                return Err(err);
            }

            if let Some(target_path) = permission_path
                && let Some(mediator) = input.host_mediator.as_ref()
            {
                let permit = mediator
                    .permission_gate()
                    .ok_or_else(|| CoreError::Runtime("missing permission gate".to_owned()))?
                    .authorize_fs_write(GateRequest {
                        session_id: &input.session_id,
                        workspace_root: &input.workspace_root,
                        runtime_id: &runtime_id,
                        operation: &OperationKind::FilesystemWrite {
                            path: target_path.clone(),
                        },
                        runtime_decision: permission_runtime_decision,
                        tool_call_id: None,
                    })
                    .await?;
                if permit.is_none() {
                    return Err(CoreError::PermissionDenied(format!(
                        "mock runtime denied write to '{target_path}'"
                    )));
                }
            }

            let mut fs_suffix = String::new();
            if let Some(action) = fs_action
                && let Some(mediator) = input.host_mediator.as_ref()
            {
                match action {
                    MockFsAction::Read(path) => {
                        let content = mediator
                            .read_file(
                                input.session_id.clone(),
                                input.workspace_root.clone(),
                                runtime_id.clone(),
                                path,
                            )
                            .await?;
                        fs_suffix = format!(" | fs_read={content}");
                    }
                    MockFsAction::Write { path, content } => {
                        mediator
                            .write_file(
                                input.session_id.clone(),
                                input.workspace_root.clone(),
                                runtime_id.clone(),
                                path,
                                content,
                            )
                            .await?;
                        fs_suffix = " | fs_write=ok".to_owned();
                    }
                }
            }

            if let Some((cmd, args)) = cmd_action
                && let Some(mediator) = input.host_mediator.as_ref()
            {
                let out = mediator
                    .run_command(
                        input.session_id.clone(),
                        input.workspace_root.clone(),
                        runtime_id.clone(),
                        cmd,
                        args,
                        None,
                    )
                    .await?;
                fs_suffix.push_str(&format!(" | cmd_out={}", out.output.trim()));
            }

            if let Some(elicit_params) = elicitation_action
                && let Some(mediator) = input.host_mediator.as_ref()
            {
                let resp = mediator
                    .request_elicitation(
                        input.session_id.clone(),
                        runtime_id.clone(),
                        elicit_params,
                    )
                    .await?;
                fs_suffix.push_str(&format!(" | elicit={resp}"));
            }

            if let Some((server_name, tool_name)) = mcp_call
                && let Some(mediator) = input.host_mediator.as_ref()
            {
                let permit = mediator
                    .permission_gate()
                    .ok_or_else(|| CoreError::Runtime("missing permission gate".to_owned()))?
                    .authorize_mcp_call(GateRequest {
                        session_id: &input.session_id,
                        workspace_root: &input.workspace_root,
                        runtime_id: &runtime_id,
                        operation: &OperationKind::McpTool {
                            server_name: server_name.clone(),
                            tool_name: tool_name.clone(),
                            sensitive: false,
                            external_resource: false,
                        },
                        // A runtime-approved call is eligible for session grants.
                        runtime_decision: PermissionDecision::Allow,
                        tool_call_id: None,
                    })
                    .await?;
                if permit.is_none() {
                    return Err(CoreError::PermissionDenied(format!(
                        "mock runtime denied MCP call '{server_name}/{tool_name}'"
                    )));
                }
                fs_suffix.push_str(" | mcp_call=ok");
            }

            for event in extra_events {
                sink(event);
            }

            if block_until_released {
                cancel_requested.notified().await;
                release_cancelled_turn.notified().await;
                return Ok(TurnOutcome {
                    state: TurnState::Cancelled,
                    final_text: String::new(),
                    real_input_tokens: None,
                    real_output_tokens: None,
                    cache_tokens: None,
                    context_used_tokens: None,
                    context_window_tokens: None,
                    error: None,
                    confirmed_model_id: Some(input.model_id),
                });
            }

            let text = format!(
                "{prefix}[{}|{}|{}]: {}{fs_suffix}",
                input.model_id,
                input.reasoning_effort.as_deref().unwrap_or("none"),
                input.mode_id.as_deref().unwrap_or("none"),
                input.prompt
            );
            sink(TurnEvent::TextDelta(text.clone()));
            Ok(TurnOutcome {
                state: TurnState::Completed,
                final_text: text,
                real_input_tokens: reported_real_input,
                real_output_tokens: reported_real_input.map(|_| 12),
                cache_tokens: None,
                context_used_tokens: context_usage
                    .map(|usage| usage.used)
                    .or(reported_real_input),
                context_window_tokens: context_usage.map(|usage| usage.window),
                error: None,
                confirmed_model_id: Some(input.model_id),
            })
        })
    }

    fn cancel_turn(
        &self,
        _logical_session_id: &SessionId,
        _native_session: &NativeSessionHandle,
    ) -> BoxFuture<'_, Result<(), CoreError>> {
        let cancel_requested = Arc::clone(&self.cancel_requested);
        Box::pin(async move {
            self.cancel_calls.fetch_add(1, Ordering::SeqCst);
            cancel_requested.notify_one();
            Ok(())
        })
    }

    fn shutdown(&self) -> BoxFuture<'_, Result<(), CoreError>> {
        Box::pin(async move {
            self.shutdown_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
}
