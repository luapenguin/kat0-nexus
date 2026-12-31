// SPDX-License-Identifier: AGPL-3.0-only

//! Shared server state, session lifecycle types, and atomically initialized
//! runtime [`Services`] for [`crate::AcpServer`].

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock as StdRwLock};

use kat0_nexus_context::{Llmlingua2Compressor, NoopCompressor};
use kat0_nexus_core::capabilities::{ClientIdentity, NegotiatedClientCapabilities};
use kat0_nexus_core::config::{CompressionBackend, NexusConfig};
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, WorkspaceRootSet};
use kat0_nexus_core::redaction::SharedRedactor;
use kat0_nexus_core::runtime::NativeSessionHandle;
#[cfg(feature = "acp-unstable-v2")]
use kat0_nexus_core::session::EventId;
use kat0_nexus_core::session::{RuntimeId, SessionId, TurnId};
use kat0_nexus_core::traits::PromptCompressor;
use kat0_nexus_mcp::LocalMcpManager;
use kat0_nexus_runtimes::AgentRegistry;
use kat0_nexus_store::AsyncSqliteStore;
use tokio::sync::{Mutex, RwLock, oneshot};
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::config_options::SessionSelection;
use crate::elicitation::ElicitationBroker;
use crate::permissions::WorkspacePermissionManager;
use crate::permissions::revocation::RevocationWatcher;
use crate::subagents::SubagentManager;

use super::catalog::CatalogCoordinator;

/// Connection-scoped services initialized once when [`crate::AcpServer::serve_io`]
/// starts and torn down cleanly on EOF.
///
/// Storing these behind a single synchronous `StdRwLock<Option<Arc<Services>>>`
/// ensures callers clone an `Arc<Services>` without awaiting or holding any lock
/// across an `.await` point.
pub(crate) struct Services {
    pub(crate) mcp_manager: Option<Arc<LocalMcpManager>>,
    pub(crate) permission_manager: Arc<WorkspacePermissionManager>,
    pub(crate) elicitation_broker: Arc<ElicitationBroker>,
    pub(crate) revocation_watcher: RevocationWatcher,
}

#[derive(Debug)]
pub(crate) struct ActiveTurn {
    pub(crate) model_id: String,
    pub(crate) runtime_id: RuntimeId,
    pub(crate) native_session: NativeSessionHandle,
    pub(crate) cancelled: CancellationToken,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AnnouncedSessionState {
    pub(crate) runtime_id: RuntimeId,
    pub(crate) model_id: String,
    pub(crate) reasoning: Option<String>,
    pub(crate) mode: Option<String>,
}

/// Explicit per-session turn execution lifecycle supporting bounded "Send now"
/// cancel-drain transitions (`Running -> Cancelling -> Idle`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TurnLifecycle {
    /// No turn is executing; prompt or config updates may proceed immediately.
    Idle,
    /// A turn is actively running.
    Running { turn_id: TurnId },
    /// Cancellation was requested for the active turn; awaiting clean drain.
    Cancelling { turn_id: TurnId },
}

impl TurnLifecycle {
    #[must_use]
    pub(crate) const fn is_active(&self) -> bool {
        !matches!(self, Self::Idle)
    }

    #[must_use]
    pub(crate) const fn is_cancelling(&self) -> bool {
        matches!(self, Self::Cancelling { .. })
    }

    pub(crate) fn mark_cancelling(&mut self) {
        if let Self::Running { turn_id } = self {
            *self = Self::Cancelling {
                turn_id: turn_id.clone(),
            };
        }
    }
}

#[derive(Debug)]
pub(crate) struct QueuedPrompt {
    pub(crate) turn_id: TurnId,
    /// Taken when the prompt at the head of the queue may claim the turn.
    pub(crate) ready: Option<oneshot::Sender<()>>,
}

#[derive(Debug)]
pub(crate) struct LogicalSessionState {
    pub(crate) cwd: CanonicalWorkspaceRoot,
    pub(crate) additional_roots: Vec<CanonicalWorkspaceRoot>,
    pub(crate) parent_session_id: Option<SessionId>,
    pub(crate) selection: SessionSelection,
    pub(crate) native_sessions: HashMap<RuntimeId, NativeSessionHandle>,
    pub(crate) last_announced_model: Option<AnnouncedSessionState>,
    pub(crate) title_set_by_client: bool,
    pub(crate) lifecycle: TurnLifecycle,
    pub(crate) cancellation: CancellationToken,
    _cancel_on_drop: DropGuard,
    pub(crate) reserved_cancellation: Option<CancellationToken>,
    pub(crate) queued_prompts: VecDeque<QueuedPrompt>,
    pub(crate) active_turn: Option<ActiveTurn>,
    #[cfg(feature = "acp-unstable-v2")]
    pub(crate) fork_cursors: HashMap<String, EventId>,
}

impl LogicalSessionState {
    #[must_use]
    pub(crate) fn new(
        cwd: CanonicalWorkspaceRoot,
        selection: SessionSelection,
        title_set_by_client: bool,
        parent: &CancellationToken,
    ) -> Self {
        let cancellation = parent.child_token();
        Self {
            cwd,
            additional_roots: Vec::new(),
            parent_session_id: None,
            selection,
            native_sessions: HashMap::new(),
            last_announced_model: None,
            title_set_by_client,
            lifecycle: TurnLifecycle::Idle,
            _cancel_on_drop: cancellation.clone().drop_guard(),
            cancellation,
            reserved_cancellation: None,
            queued_prompts: VecDeque::new(),
            active_turn: None,
            #[cfg(feature = "acp-unstable-v2")]
            fork_cursors: HashMap::new(),
        }
    }

    #[must_use]
    pub(crate) fn root_set(&self) -> WorkspaceRootSet {
        WorkspaceRootSet::new(self.cwd.clone(), self.additional_roots.clone())
            .unwrap_or_else(|_| WorkspaceRootSet::single(self.cwd.clone()))
    }
}

pub(crate) struct ServerState {
    pub(crate) claude_settings: Option<PathBuf>,
    pub(crate) credential_roots: kat0_nexus_core::permissions::ProtectedCredentialRoots,
    pub(crate) config: NexusConfig,
    pub(crate) store: AsyncSqliteStore,
    pub(crate) registry: AgentRegistry,
    pub(crate) compressor: Arc<dyn PromptCompressor>,
    pub(crate) redactor: SharedRedactor,
    pub(super) catalog: CatalogCoordinator,
    pub(crate) cancellation: CancellationToken,
    pub(crate) sessions: Mutex<HashMap<SessionId, LogicalSessionState>>,
    pub(crate) session_registry: super::SessionRegistry,
    pub(super) revocation: Mutex<()>,
    #[cfg(test)]
    pub(super) prompt_task_peak: std::sync::atomic::AtomicUsize,
    services: StdRwLock<Option<Arc<Services>>>,
    pub(crate) subagents: SubagentManager,
    pub(crate) client_capabilities: Arc<RwLock<NegotiatedClientCapabilities>>,
    pub(crate) client_identity: RwLock<Option<ClientIdentity>>,
    pub(crate) initialized: AtomicBool,
    pub(crate) pending_forwarded_mcp_consent: Mutex<HashMap<SessionId, Vec<String>>>,
    pub(crate) config_path: Option<PathBuf>,
    pub(crate) db_path: Option<PathBuf>,
    pub(crate) next_session_seq: AtomicU64,
    pub(crate) next_compaction_seq: AtomicU64,
}

impl std::fmt::Debug for ServerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerState")
            .field("registry", &self.registry)
            .field("initialized", &self.initialized.load(Ordering::Acquire))
            .finish()
    }
}

impl ServerState {
    pub(super) fn new(
        config: NexusConfig,
        store: AsyncSqliteStore,
        registry: AgentRegistry,
        compressor: Arc<dyn PromptCompressor>,
        redactor: SharedRedactor,
        config_path: Option<PathBuf>,
        db_path: Option<PathBuf>,
    ) -> Self {
        let max_parallel_agents = config.orchestrator.max_parallel_agents;
        Self {
            claude_settings: None,
            credential_roots: Default::default(),
            config,
            store,
            registry,
            compressor,
            redactor,
            catalog: CatalogCoordinator::default(),
            cancellation: CancellationToken::new(),
            sessions: Mutex::new(HashMap::new()),
            session_registry: super::SessionRegistry::default(),
            revocation: Mutex::new(()),
            #[cfg(test)]
            prompt_task_peak: std::sync::atomic::AtomicUsize::new(0),
            services: StdRwLock::new(None),
            subagents: SubagentManager::new(max_parallel_agents),
            client_capabilities: Arc::new(RwLock::new(NegotiatedClientCapabilities::default())),
            client_identity: RwLock::new(None),
            initialized: AtomicBool::new(false),
            pending_forwarded_mcp_consent: Mutex::new(HashMap::new()),
            config_path,
            db_path,
            next_session_seq: AtomicU64::new(1),
            next_compaction_seq: AtomicU64::new(1),
        }
    }

    #[cfg(test)]
    pub(super) async fn register_test_session(
        &self,
        id: SessionId,
        session: LogicalSessionState,
    ) -> Result<(), kat0_nexus_core::jsonrpc::JsonRpcError> {
        let mut reservation = self.session_registry.reserve(&id).await?;
        reservation.publish(&session.cancellation);
        self.sessions.lock().await.insert(id, session);
        Ok(())
    }

    pub(crate) fn set_services(&self, services: Arc<Services>) {
        *self
            .services
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(services);
    }

    pub(super) fn take_services(&self) -> Option<Arc<Services>> {
        self.services
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    #[must_use]
    pub(crate) fn services(&self) -> Option<Arc<Services>> {
        self.services
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    #[must_use]
    pub(crate) fn mcp_manager(&self) -> Option<Arc<LocalMcpManager>> {
        self.services().and_then(|s| s.mcp_manager.clone())
    }

    #[must_use]
    pub(crate) fn permission_manager(&self) -> Option<Arc<WorkspacePermissionManager>> {
        self.services().map(|s| Arc::clone(&s.permission_manager))
    }

    #[must_use]
    pub(crate) fn elicitation_broker(&self) -> Option<Arc<ElicitationBroker>> {
        self.services().map(|s| Arc::clone(&s.elicitation_broker))
    }
}

pub(super) fn build_configured_compressor(config: &NexusConfig) -> Arc<dyn PromptCompressor> {
    match config.context.compression.backend_for(true) {
        CompressionBackend::Lexical => Arc::new(Llmlingua2Compressor::local_default()),
        // `NexusConfig::validate` rejects `Reference` before a server is built.
        CompressionBackend::Noop | CompressionBackend::Reference => Arc::new(NoopCompressor),
    }
}
