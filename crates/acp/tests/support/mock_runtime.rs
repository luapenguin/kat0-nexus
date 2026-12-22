// SPDX-License-Identifier: AGPL-3.0-only

//! Shared mock runtime adapters and server builders for ACP contract tests.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use kat0_nexus_acp::AcpServer;
use kat0_nexus_core::config::NexusConfig;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::mcp::McpServerInjection;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, NativeSandboxPolicy};
use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
use kat0_nexus_core::runtime::{
    BoxFuture, ModeOption, ModelDescriptor, NativeSessionHandle, PromptImage, PromptInput,
    ReasoningOption, RuntimeAdapter, RuntimeCapabilities, RuntimeCatalog, TurnEvent, TurnEventSink,
    TurnOutcome,
};
use kat0_nexus_core::session::{RuntimeId, SessionId, TurnState};
use kat0_nexus_runtimes::AgentRegistry;
use kat0_nexus_store::AsyncSqliteStore;
use serde_json::Value;
use tokio::sync::Notify;

use super::fake_acp_client::{ConfigurableMockRuntime, MockModelSpec, TestResult};

#[derive(Debug, Clone)]
pub struct RecordedTurn {
    pub native_session_id: String,
    pub prompt: String,
    pub handoff_context: Option<String>,
    pub images: Vec<PromptImage>,
}

pub struct MockRuntimeAdapter {
    pub runtime_id: RuntimeId,
    pub provider: &'static str,
    pub model_id: &'static str,
    pub display_name: &'static str,
    pub reasoning: Vec<ReasoningOption>,
    pub reply_prefix: &'static str,
    pub wait_for_cancel: bool,
    pub cancel_notify: Arc<Notify>,
    pub cancel_calls: AtomicUsize,
    pub shutdown_calls: AtomicUsize,
    pub session_seq: AtomicUsize,
    pub start_session_calls: AtomicUsize,
    pub run_turn_calls: AtomicUsize,
    pub recorded_turns: StdMutex<Vec<RecordedTurn>>,
    pub lose_session_id: StdMutex<Option<String>>,
    pub forced_turn_state: StdMutex<Option<TurnState>>,
    pub override_reply: StdMutex<Option<String>>,
}

impl MockRuntimeAdapter {
    pub fn new(
        runtime_id: &str,
        provider: &'static str,
        model_id: &'static str,
        display_name: &'static str,
        reasoning: Vec<ReasoningOption>,
        reply_prefix: &'static str,
    ) -> Result<Self, CoreError> {
        Ok(Self {
            runtime_id: RuntimeId::new(runtime_id)?,
            provider,
            model_id,
            display_name,
            reasoning,
            reply_prefix,
            wait_for_cancel: false,
            cancel_notify: Arc::new(Notify::new()),
            cancel_calls: AtomicUsize::new(0),
            shutdown_calls: AtomicUsize::new(0),
            session_seq: AtomicUsize::new(0),
            start_session_calls: AtomicUsize::new(0),
            run_turn_calls: AtomicUsize::new(0),
            recorded_turns: StdMutex::new(Vec::new()),
            lose_session_id: StdMutex::new(None),
            forced_turn_state: StdMutex::new(None),
            override_reply: StdMutex::new(None),
        })
    }

    pub fn recorded(&self) -> Vec<RecordedTurn> {
        self.recorded_turns
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    pub fn set_lose_session_id(&self, session_id: Option<String>) {
        if let Ok(mut guard) = self.lose_session_id.lock() {
            *guard = session_id;
        }
    }

    pub fn set_forced_turn_state(&self, state: Option<TurnState>) {
        if let Ok(mut guard) = self.forced_turn_state.lock() {
            *guard = state;
        }
    }

    pub fn set_override_reply(&self, reply: Option<String>) {
        if let Ok(mut guard) = self.override_reply.lock() {
            *guard = reply;
        }
    }
}

impl RuntimeAdapter for MockRuntimeAdapter {
    fn runtime_id(&self) -> &RuntimeId {
        &self.runtime_id
    }

    fn binary_version(&self) -> BoxFuture<'_, Result<String, CoreError>> {
        Box::pin(async move { Ok("mock-1.0".to_owned()) })
    }

    fn discover_models(&self) -> BoxFuture<'_, Result<RuntimeCatalog, CoreError>> {
        Box::pin(async move {
            Ok(RuntimeCatalog {
                catalog_format: kat0_nexus_core::runtime::CURRENT_CATALOG_FORMAT,
                runtime_id: self.runtime_id.clone(),
                binary_version: "mock-1.0".to_owned(),
                capabilities: RuntimeCapabilities {
                    load_session: true,
                    resume_session: true,
                    reasoning_options: !self.reasoning.is_empty(),
                    mcp_injection: false,
                },
                models: vec![ModelDescriptor {
                    fast_mode: None,
                    context_window_options: Vec::new(),
                    runtime_id: self.runtime_id.clone(),
                    provider: self.provider.to_owned(),
                    model_id: self.model_id.to_owned(),
                    display_name: self.display_name.to_owned(),
                    reasoning_options: self.reasoning.clone(),
                    default_reasoning: self.reasoning.first().map(|r| r.id.clone()),
                    context_window_tokens: None,
                }],
                modes: Vec::new(),
                default_mode: None,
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
            self.start_session_calls.fetch_add(1, Ordering::SeqCst);
            Ok(NativeSessionHandle {
                runtime_id: self.runtime_id.clone(),
                native_session_id: format!("native-{}-{seq}", self.runtime_id.as_str()),
            })
        })
    }

    fn run_turn(
        &self,
        input: PromptInput,
        mut sink: TurnEventSink,
    ) -> BoxFuture<'_, Result<TurnOutcome, CoreError>> {
        let prefix = self.reply_prefix;
        let wait_cancel = self.wait_for_cancel;
        let notify = Arc::clone(&self.cancel_notify);
        self.run_turn_calls.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut guard) = self.recorded_turns.lock() {
            guard.push(RecordedTurn {
                native_session_id: input.native_session.native_session_id.clone(),
                prompt: input.prompt.clone(),
                handoff_context: input.handoff_context.clone(),
                images: input.images.to_vec(),
            });
        }
        let should_lose = self
            .lose_session_id
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .is_some_and(|lost| lost == input.native_session.native_session_id);
        let forced_state = self.forced_turn_state.lock().ok().and_then(|g| *g);
        let custom_reply = self.override_reply.lock().ok().and_then(|g| g.clone());

        Box::pin(async move {
            if should_lose {
                return Err(CoreError::NativeSessionLost(format!(
                    "native session '{}' expired",
                    input.native_session.native_session_id
                )));
            }
            if wait_cancel {
                notify.notified().await;
                return Ok(TurnOutcome {
                    state: TurnState::Cancelled,
                    final_text: String::new(),
                    real_input_tokens: None,
                    real_output_tokens: None,
                    cache_tokens: None,
                    context_used_tokens: None,
                    context_window_tokens: None,
                    error: None,
                    confirmed_model_id: None,
                });
            }
            if let Some(state) = forced_state {
                return Ok(TurnOutcome {
                    state,
                    final_text: String::new(),
                    real_input_tokens: None,
                    real_output_tokens: None,
                    cache_tokens: None,
                    context_used_tokens: None,
                    context_window_tokens: None,
                    error: None,
                    confirmed_model_id: None,
                });
            }
            let text = custom_reply.unwrap_or_else(|| {
                format!(
                    "{prefix}[{}|{}]: {}",
                    input.model_id,
                    input.reasoning_effort.as_deref().unwrap_or("none"),
                    input.prompt
                )
            });
            sink(TurnEvent::TextDelta(text.clone()));
            Ok(TurnOutcome {
                state: TurnState::Completed,
                final_text: text,
                real_input_tokens: Some(10),
                real_output_tokens: Some(5),
                cache_tokens: None,
                context_used_tokens: Some(10),
                context_window_tokens: None,
                error: None,
                confirmed_model_id: None,
            })
        })
    }

    fn cancel_turn(
        &self,
        _logical_session_id: &SessionId,
        _native_session: &NativeSessionHandle,
    ) -> BoxFuture<'_, Result<(), CoreError>> {
        let notify = Arc::clone(&self.cancel_notify);
        Box::pin(async move {
            self.cancel_calls.fetch_add(1, Ordering::SeqCst);
            notify.notify_waiters();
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

pub fn reasoning(id: &str, label: &str) -> ReasoningOption {
    ReasoningOption {
        id: id.to_owned(),
        label: label.to_owned(),
        description: None,
    }
}

pub fn mode(id: &str, label: &str) -> ModeOption {
    ModeOption {
        id: id.to_owned(),
        label: label.to_owned(),
        description: None,
    }
}

pub fn build_multi_runtime_adapters()
-> TestResult<(Arc<ConfigurableMockRuntime>, Arc<ConfigurableMockRuntime>)> {
    let codex = Arc::new(ConfigurableMockRuntime::new(
        "codex",
        "OpenAI",
        vec![
            MockModelSpec {
                model_id: "gpt-5.3-codex",
                display_name: "GPT-5.3 Codex",
                reasoning: vec![reasoning("low", "Low"), reasoning("high", "High")],
                context_window_tokens: Some(200_000),
            },
            MockModelSpec {
                model_id: "gpt-5.4",
                display_name: "GPT-5.4",
                reasoning: vec![reasoning("medium", "Medium"), reasoning("xhigh", "XHigh")],
                context_window_tokens: None,
            },
        ],
        vec![mode("default", "Default"), mode("plan", "Plan")],
        Some("default"),
        "CODEX",
    )?);

    let agy = Arc::new(ConfigurableMockRuntime::new(
        "antigravity",
        "Google",
        vec![MockModelSpec {
            model_id: "gemini-3-pro",
            display_name: "Gemini 3 Pro",
            reasoning: vec![reasoning("deep", "Deep"), reasoning("fast", "Fast")],
            context_window_tokens: Some(1_000_000),
        }],
        vec![
            mode("default", "Default"),
            mode("accept-edits", "Accept Edits"),
            mode("plan", "Plan"),
        ],
        Some("default"),
        "AGY",
    )?);

    Ok((codex, agy))
}

pub async fn build_test_server(
    config: NexusConfig,
    store: AsyncSqliteStore,
    adapters: Vec<Arc<dyn RuntimeAdapter>>,
    redactor: SecretRedactor,
    trace_enabled: bool,
) -> TestResult<AcpServer> {
    let registry = AgentRegistry::with_adapters(adapters, 300, Some(Arc::new(store.clone())));
    let tracer = WireTracer::new(trace_enabled, 4096, redactor.clone())?;
    Ok(AcpServer::new(config, store, registry, redactor, tracer))
}

pub fn extract_config_value<'a>(resp: &'a Value, config_id: &str) -> Option<&'a str> {
    resp.get("result")
        .and_then(|r| r.get("configOptions"))
        .and_then(Value::as_array)?
        .iter()
        .find(|opt| opt.get("id").and_then(Value::as_str) == Some(config_id))
        .and_then(|opt| opt.get("currentValue"))
        .and_then(Value::as_str)
}
