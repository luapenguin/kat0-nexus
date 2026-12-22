// SPDX-License-Identifier: AGPL-3.0-only

//! Retry, invalidation, and concurrency tests of the catalog coordinator.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, NativeSandboxPolicy};
use kat0_nexus_core::runtime::{
    BoxFuture, ModelDescriptor, NativeSessionHandle, PromptInput, RuntimeAdapter,
    RuntimeCapabilities, RuntimeCatalog, TurnEventSink, TurnOutcome,
};
use kat0_nexus_core::session::SessionId;

use super::*;

const NEVER: Duration = Duration::from_secs(3_600);

struct SwitchableRuntime {
    id: RuntimeId,
    signed_in: AtomicBool,
    discoveries: AtomicUsize,
}

impl SwitchableRuntime {
    fn new(id: &str, signed_in: bool) -> Result<Arc<Self>, CoreError> {
        Ok(Arc::new(Self {
            id: RuntimeId::new(id)?,
            signed_in: AtomicBool::new(signed_in),
            discoveries: AtomicUsize::new(0),
        }))
    }

    fn discoveries(&self) -> usize {
        self.discoveries.load(Ordering::SeqCst)
    }

    fn auth_error(&self) -> CoreError {
        CoreError::RuntimeAuthRequired {
            runtime: self.id.to_string(),
            detail: "login expired".to_owned(),
        }
    }

    fn unsupported<T>() -> Result<T, CoreError> {
        Err(CoreError::Runtime("not used by these tests".to_owned()))
    }
}

impl RuntimeAdapter for SwitchableRuntime {
    fn runtime_id(&self) -> &RuntimeId {
        &self.id
    }

    fn binary_version(&self) -> BoxFuture<'_, Result<String, CoreError>> {
        Box::pin(async { Ok("1.0.0".to_owned()) })
    }

    fn discover_models(&self) -> BoxFuture<'_, Result<RuntimeCatalog, CoreError>> {
        Box::pin(async {
            self.discoveries.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
            if !self.signed_in.load(Ordering::SeqCst) {
                return Err(self.auth_error());
            }
            Ok(RuntimeCatalog {
                catalog_format: kat0_nexus_core::runtime::CURRENT_CATALOG_FORMAT,
                runtime_id: self.id.clone(),
                binary_version: "1.0.0".to_owned(),
                capabilities: RuntimeCapabilities::default(),
                models: vec![ModelDescriptor {
                    fast_mode: None,
                    context_window_options: Vec::new(),
                    runtime_id: self.id.clone(),
                    provider: "Mock".to_owned(),
                    model_id: "model".to_owned(),
                    display_name: "Model".to_owned(),
                    reasoning_options: Vec::new(),
                    default_reasoning: None,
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
        _mcp_servers: &[kat0_nexus_core::mcp::McpServerInjection],
        _sandbox: &NativeSandboxPolicy,
    ) -> BoxFuture<'_, Result<NativeSessionHandle, CoreError>> {
        Box::pin(async { Self::unsupported() })
    }

    fn run_turn(
        &self,
        _input: PromptInput,
        _sink: TurnEventSink,
    ) -> BoxFuture<'_, Result<TurnOutcome, CoreError>> {
        Box::pin(async { Self::unsupported() })
    }

    fn cancel_turn(
        &self,
        _logical_session_id: &SessionId,
        _native_session: &NativeSessionHandle,
    ) -> BoxFuture<'_, Result<(), CoreError>> {
        Box::pin(async { Self::unsupported() })
    }

    fn shutdown(&self) -> BoxFuture<'_, Result<(), CoreError>> {
        Box::pin(async { Ok(()) })
    }
}

fn registry(runtimes: &[&Arc<SwitchableRuntime>]) -> AgentRegistry {
    let adapters = runtimes
        .iter()
        .map(|runtime| Arc::clone(runtime) as Arc<dyn RuntimeAdapter>)
        .collect();
    AgentRegistry::with_adapters(adapters, 300, None)
}

#[tokio::test]
async fn a_signed_out_runtime_returns_after_login_without_probing_the_healthy_one()
-> Result<(), CoreError> {
    let healthy = SwitchableRuntime::new("codex", true)?;
    let signed_out = SwitchableRuntime::new("antigravity", false)?;
    let registry = registry(&[&healthy, &signed_out]);
    let coordinator = CatalogCoordinator::with_retry_interval(Duration::ZERO);

    let first = coordinator.latest(&registry).await;
    assert!(first.find_qualified("codex:model").is_some());
    assert_eq!(first.failures[0].kind, DiscoveryFailureKind::AuthRequired);

    signed_out.signed_in.store(true, Ordering::SeqCst);
    let second = coordinator.latest(&registry).await;
    assert!(second.find_qualified("antigravity:model").is_some());
    assert!(second.failures.is_empty());
    assert_eq!(healthy.discoveries(), 1);
    assert_eq!(signed_out.discoveries(), 2);

    coordinator.latest(&registry).await;
    assert_eq!(
        signed_out.discoveries(),
        2,
        "a recovered runtime is healthy"
    );
    Ok(())
}

#[tokio::test]
async fn failed_runtimes_wait_for_the_retry_interval() -> Result<(), CoreError> {
    let signed_out = SwitchableRuntime::new("codex", false)?;
    let registry = registry(&[&signed_out]);
    let coordinator = CatalogCoordinator::with_retry_interval(NEVER);
    for _ in 0..5 {
        assert_eq!(coordinator.latest(&registry).await.failures.len(), 1);
    }
    assert_eq!(signed_out.discoveries(), 1);
    Ok(())
}

#[tokio::test]
async fn concurrent_requests_share_one_discovery_and_one_retry() -> Result<(), CoreError> {
    let signed_out = SwitchableRuntime::new("codex", false)?;
    let registry = registry(&[&signed_out]);
    let coordinator = CatalogCoordinator::with_retry_interval(Duration::ZERO);

    let (first, second) = tokio::join!(
        coordinator.current(&registry),
        coordinator.current(&registry)
    );
    assert_eq!(first, second);
    assert_eq!(signed_out.discoveries(), 1);

    let (retried, waiting) =
        tokio::join!(coordinator.latest(&registry), coordinator.latest(&registry));
    assert_eq!(retried.failures.len(), 1);
    assert_eq!(waiting.failures.len(), 1);
    assert_eq!(signed_out.discoveries(), 2);
    Ok(())
}

#[tokio::test]
async fn only_an_auth_error_invalidates_the_runtime_and_its_models_stay_selectable()
-> Result<(), CoreError> {
    let codex = SwitchableRuntime::new("codex", true)?;
    let other = SwitchableRuntime::new("other", true)?;
    let registry = registry(&[&codex, &other]);
    let coordinator = CatalogCoordinator::with_retry_interval(Duration::ZERO);

    coordinator.observe_turn_error(&codex.id, &codex.auth_error());
    assert!(
        coordinator.retry_failed(&registry).await.is_none(),
        "nothing is known before the first discovery"
    );
    coordinator.current(&registry).await;

    coordinator.observe_turn_error(&codex.id, &CoreError::Runtime("auth login".to_owned()));
    assert!(coordinator.current(&registry).await.failures.is_empty());

    coordinator.observe_turn_error(&codex.id, &codex.auth_error());
    let invalidated = coordinator.current(&registry).await;
    assert_eq!(invalidated.failures.len(), 1);
    assert_eq!(invalidated.failures[0].runtime_id, codex.id);
    assert!(invalidated.find_qualified("codex:model").is_some());

    assert!(coordinator.latest(&registry).await.failures.is_empty());
    assert_eq!(codex.discoveries(), 2);
    assert_eq!(other.discoveries(), 1);
    Ok(())
}

#[tokio::test]
async fn repeated_auth_errors_do_not_postpone_the_retry() -> Result<(), CoreError> {
    let codex = SwitchableRuntime::new("codex", false)?;
    let registry = registry(&[&codex]);
    let interval = Duration::from_millis(60);
    let coordinator = CatalogCoordinator::with_retry_interval(interval);
    coordinator.current(&registry).await;
    tokio::time::sleep(interval).await;
    coordinator.observe_turn_error(&codex.id, &codex.auth_error());
    coordinator.latest(&registry).await;
    assert_eq!(codex.discoveries(), 2);
    Ok(())
}
