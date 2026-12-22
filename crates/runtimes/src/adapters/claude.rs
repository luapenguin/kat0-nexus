// SPDX-License-Identifier: AGPL-3.0-only

//! Claude Code stream-JSON runtime adapter.

mod approvals;
pub(crate) mod catalog;
mod events;
mod launch;
mod mcp;
pub(crate) mod settings_audit;
mod tools;
mod turn;
mod wire;

use std::sync::PoisonError;

use kat0_nexus_core::config::{AgentConfig, McpAccessMode, PayloadLimits};
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::mcp::McpServerInjection;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, NativeSandboxPolicy};
use kat0_nexus_core::redaction::WireTracer;
use kat0_nexus_core::runtime::{
    BoxFuture, ConfirmedSessionConfig, NativeSessionHandle, PromptInput, RuntimeAdapter,
    RuntimeCatalog, SessionConfigRequest, TurnEventSink, TurnOutcome,
};
use kat0_nexus_core::session::{RuntimeId, SessionId};
use tokio::sync::watch;

use super::sessions::SessionSlots;
use crate::jsonrpc::TurnTimeouts;

/// Owns bounded Claude session state and supervises each turn subprocess.
pub(crate) struct ClaudeCodeAdapter {
    id: RuntimeId,
    config: AgentConfig,
    limits: PayloadLimits,
    tracer: WireTracer,
    timeouts: TurnTimeouts,
    launch: ClaudeLaunchOptions,
    sessions: SessionSlots<NativeSession, Option<ActiveTurn>>,
}

pub(crate) struct ClaudeLaunchOptions {
    pub(crate) blocked_env_vars: Vec<String>,
    pub(crate) config_override: Option<String>,
    pub(crate) mcp_mode: McpAccessMode,
    pub(crate) use_sdk_broker: bool,
}

struct NativeSession {
    id: String,
    cwd: CanonicalWorkspaceRoot,
    sandbox: NativeSandboxPolicy,
    mcp: std::sync::Arc<mcp::SessionMcp>,
    confirmed: bool,
    invalid: bool,
}

struct ActiveTurn {
    native_id: String,
    cancel: watch::Sender<bool>,
}

impl ClaudeCodeAdapter {
    /// Constructs an adapter without launching the external executable.
    pub(crate) fn new(
        id: RuntimeId,
        config: AgentConfig,
        limits: PayloadLimits,
        tracer: WireTracer,
        timeouts: TurnTimeouts,
        launch: ClaudeLaunchOptions,
    ) -> Self {
        Self {
            id,
            config,
            limits,
            tracer,
            timeouts,
            launch,
            sessions: SessionSlots::default(),
        }
    }
}

fn new_id() -> Result<String, CoreError> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| CoreError::Runtime("Claude session ID generation failed".to_owned()))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    use std::fmt::Write;
    let mut id = String::with_capacity(36);
    for (i, byte) in bytes.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            id.push('-');
        }
        let _ = write!(id, "{byte:02x}");
    }
    Ok(id)
}

fn session_lost() -> CoreError {
    CoreError::NativeSessionLost(
        "Claude session is unavailable or requires reconstruction".to_owned(),
    )
}

impl RuntimeAdapter for ClaudeCodeAdapter {
    fn runtime_id(&self) -> &RuntimeId {
        &self.id
    }

    fn binary_version(&self) -> BoxFuture<'_, Result<String, CoreError>> {
        Box::pin(catalog::binary_version(self))
    }

    fn discover_models(&self) -> BoxFuture<'_, Result<RuntimeCatalog, CoreError>> {
        Box::pin(catalog::discover(self))
    }

    fn start_session(
        &self,
        logical_session_id: &SessionId,
        cwd: &CanonicalWorkspaceRoot,
        _model_id: &str,
        _reasoning_effort: Option<&str>,
        mcp_servers: &[McpServerInjection],
        sandbox: &NativeSandboxPolicy,
    ) -> BoxFuture<'_, Result<NativeSessionHandle, CoreError>> {
        let logical_id = logical_session_id.clone();
        let cwd = cwd.clone();
        let sandbox = sandbox.clone();
        let mcp = mcp::SessionMcp::new(
            mcp_servers,
            self.launch.mcp_mode,
            self.launch.use_sdk_broker,
        );
        Box::pin(async move {
            catalog::binary_version(self).await?;
            if !self.config.args.is_empty() {
                return Err(CoreError::InvalidConfig(
                    "Claude adapter arguments are fixed".to_owned(),
                ));
            }
            let id = new_id()?;
            let mcp = std::sync::Arc::new(mcp?);
            let slot = self.sessions.open(logical_id)?;
            slot.run(async {
                *slot.state.lock().await = Some(NativeSession {
                    id: id.clone(),
                    cwd,
                    sandbox,
                    mcp,
                    confirmed: false,
                    invalid: false,
                });
                Ok(NativeSessionHandle {
                    runtime_id: self.id.clone(),
                    native_session_id: id,
                })
            })
            .await
        })
    }

    fn configure_session(
        &self,
        logical_session_id: &SessionId,
        handle: &NativeSessionHandle,
        config: SessionConfigRequest<'_>,
    ) -> BoxFuture<'_, Result<ConfirmedSessionConfig, CoreError>> {
        let slot = self.sessions.get(logical_session_id);
        let handle = handle.clone();
        let model_id = config.model_id.to_owned();
        let reasoning_effort = config.reasoning_effort.map(str::to_owned);
        let mode = config.mode_id.map(str::to_owned);
        let sandbox = config.sandbox.cloned();
        Box::pin(async move {
            let slot = slot?;
            let state = slot.state.lock().await;
            let native = state
                .as_ref()
                .filter(|native| {
                    handle.runtime_id == self.id
                        && native.id == handle.native_session_id
                        && !native.invalid
                })
                .ok_or_else(session_lost)?;
            if sandbox.is_some_and(|sandbox| sandbox != native.sandbox) {
                return Err(CoreError::NativeSessionLost(
                    "Claude workspace policy changed".to_owned(),
                ));
            }
            launch::validate_model_id(&model_id)?;
            launch::validate_effort(reasoning_effort.as_deref())?;
            turn::permission_mode(mode.as_deref())?;
            Ok(ConfirmedSessionConfig {
                model_id,
                reasoning_effort,
                confirmed_mode_id: mode,
                verified_by_runtime: false,
            })
        })
    }

    fn run_turn(
        &self,
        input: PromptInput,
        sink: TurnEventSink,
    ) -> BoxFuture<'_, Result<TurnOutcome, CoreError>> {
        Box::pin(async move {
            let slot = self.sessions.get(&input.session_id)?;
            slot.run(async {
                let mut state = slot.state.lock().await;
                let native = state
                    .as_mut()
                    .filter(|state| {
                        !state.invalid && state.id == input.native_session.native_session_id
                    })
                    .ok_or_else(session_lost)?;
                if input.native_session.runtime_id != self.id || native.cwd != input.workspace_root
                {
                    return Err(CoreError::PermissionDenied(
                        "Claude session binding differs from the prompt".to_owned(),
                    ));
                }
                let (cancel, receiver) = watch::channel(false);
                *slot.control.lock().unwrap_or_else(PoisonError::into_inner) = Some(ActiveTurn {
                    native_id: native.id.clone(),
                    cancel,
                });
                // Preserve the session only after the turn returns a definite outcome.
                // A dropped outer future leaves this slot invalid.
                let mut in_flight = NativeSession {
                    id: native.id.clone(),
                    cwd: native.cwd.clone(),
                    sandbox: native.sandbox.clone(),
                    mcp: native.mcp.clone(),
                    confirmed: native.confirmed,
                    invalid: false,
                };
                native.invalid = true;
                let result = turn::run(self, &mut in_flight, input, sink, receiver).await;
                *native = in_flight;
                slot.control
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take();
                result
            })
            .await
        })
    }

    fn cancel_turn(
        &self,
        logical_session_id: &SessionId,
        handle: &NativeSessionHandle,
    ) -> BoxFuture<'_, Result<(), CoreError>> {
        let slot = self.sessions.get(logical_session_id);
        let handle = handle.clone();
        Box::pin(async move {
            if let Ok(slot) = slot
                && handle.runtime_id == self.id
                && let Some(active) = slot
                    .control
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_ref()
                && active.native_id == handle.native_session_id
            {
                active.cancel.send_replace(true);
            }
            Ok(())
        })
    }

    fn close_session(&self, session_id: &SessionId) -> BoxFuture<'_, ()> {
        let slot = self.sessions.remove(session_id);
        Box::pin(async move {
            if let Some(slot) = slot {
                slot.take().await;
            }
        })
    }

    fn shutdown(&self) -> BoxFuture<'_, Result<(), CoreError>> {
        Box::pin(async move {
            for slot in self.sessions.shutdown() {
                slot.take().await;
            }
            Ok(())
        })
    }
}
