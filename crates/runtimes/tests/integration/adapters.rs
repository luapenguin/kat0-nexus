// SPDX-License-Identifier: AGPL-3.0-only

//! Runtime adapter STDIO protocol, registry discovery, MCP injection, mediation, and image tests.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use kat0_nexus_core::config::NexusConfig;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
use kat0_nexus_core::redaction::{SecretRedactor, WireTracer};
use kat0_nexus_core::runtime::{
    BoxFuture, CachedCatalogRecord, ModelDescriptor, NativeSessionHandle, PromptInput,
    RuntimeAdapter, RuntimeCapabilities, RuntimeCatalog, TurnEventSink, TurnOutcome,
};
use kat0_nexus_core::session::{RuntimeId, SessionId, TurnState};
use kat0_nexus_core::traits::CatalogCache;
use kat0_nexus_runtimes::{AgentRegistry, DiscoveryFailureKind};
use tokio::sync::Mutex;

#[derive(Default)]
struct InMemoryCatalogCache {
    entries: Mutex<HashMap<RuntimeId, CachedCatalogRecord>>,
    read_only: bool,
}

impl CatalogCache for InMemoryCatalogCache {
    fn get_cached_catalog(
        &self,
        runtime_id: RuntimeId,
    ) -> BoxFuture<'_, Result<Option<CachedCatalogRecord>, CoreError>> {
        Box::pin(async move { Ok(self.entries.lock().await.get(&runtime_id).cloned()) })
    }

    fn put_cached_catalog(
        &self,
        record: CachedCatalogRecord,
    ) -> BoxFuture<'_, Result<(), CoreError>> {
        Box::pin(async move {
            if self.read_only {
                return Err(CoreError::Storage("simulated read-only cache".to_owned()));
            }
            self.entries
                .lock()
                .await
                .insert(record.runtime_id.clone(), record);
            Ok(())
        })
    }
}

#[derive(Clone, Copy)]
enum StubDiscovery {
    Succeeds,
    Offline,
    AuthRequired,
    Panics,
}

struct StubAdapter {
    id: RuntimeId,
    version: Mutex<String>,
    discovery: StubDiscovery,
    discover_calls: AtomicUsize,
    shutdown_calls: AtomicUsize,
}

impl RuntimeAdapter for StubAdapter {
    fn runtime_id(&self) -> &RuntimeId {
        &self.id
    }

    fn binary_version(&self) -> BoxFuture<'_, Result<String, CoreError>> {
        Box::pin(async move { Ok(self.version.lock().await.clone()) })
    }

    fn discover_models(&self) -> BoxFuture<'_, Result<RuntimeCatalog, CoreError>> {
        Box::pin(async move {
            self.discover_calls.fetch_add(1, Ordering::SeqCst);
            match self.discovery {
                StubDiscovery::Succeeds => {}
                StubDiscovery::Offline => {
                    return Err(CoreError::Runtime("simulated offline runtime".to_owned()));
                }
                StubDiscovery::AuthRequired => {
                    return Err(CoreError::RuntimeAuthRequired {
                        runtime: self.id.to_string(),
                        detail: "sign in first".to_owned(),
                    });
                }
                StubDiscovery::Panics => std::panic::resume_unwind(Box::new(())),
            }
            let ver = self.version.lock().await.clone();
            Ok(RuntimeCatalog {
                catalog_format: kat0_nexus_core::runtime::CURRENT_CATALOG_FORMAT,
                runtime_id: self.id.clone(),
                binary_version: ver,
                capabilities: RuntimeCapabilities::default(),
                models: vec![ModelDescriptor {
                    fast_mode: None,
                    context_window_options: Vec::new(),
                    runtime_id: self.id.clone(),
                    provider: "OpenAI".to_owned(),
                    model_id: "gpt-mock".to_owned(),
                    display_name: "GPT Mock".to_owned(),
                    reasoning_options: vec![],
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
        _sandbox: &kat0_nexus_core::permissions::NativeSandboxPolicy,
    ) -> BoxFuture<'_, Result<NativeSessionHandle, CoreError>> {
        Box::pin(async move {
            Ok(NativeSessionHandle {
                runtime_id: self.id.clone(),
                native_session_id: "mock-sess".to_owned(),
            })
        })
    }

    fn run_turn(
        &self,
        _input: PromptInput,
        _sink: TurnEventSink,
    ) -> BoxFuture<'_, Result<TurnOutcome, CoreError>> {
        Box::pin(async move {
            Ok(TurnOutcome {
                state: TurnState::Completed,
                final_text: "ok".to_owned(),
                real_input_tokens: None,
                real_output_tokens: None,
                cache_tokens: None,
                context_used_tokens: None,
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
        Box::pin(async move { Ok(()) })
    }

    fn shutdown(&self) -> BoxFuture<'_, Result<(), CoreError>> {
        Box::pin(async move {
            self.shutdown_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
}

impl StubAdapter {
    fn new(id: &str, version: &str, discovery: StubDiscovery) -> Result<Arc<Self>, CoreError> {
        Ok(Arc::new(Self {
            id: RuntimeId::new(id)?,
            version: Mutex::new(version.to_owned()),
            discovery,
            discover_calls: AtomicUsize::new(0),
            shutdown_calls: AtomicUsize::new(0),
        }))
    }
}

#[tokio::test]
async fn registry_discovers_in_parallel_caches_by_version_and_degrades_on_failure()
-> Result<(), Box<dyn std::error::Error>> {
    let healthy = StubAdapter::new("codex", "1.0.0", StubDiscovery::Succeeds)?;
    let broken = StubAdapter::new("broken", "0.1.0", StubDiscovery::Offline)?;

    let cache: Arc<dyn CatalogCache> = Arc::new(InMemoryCatalogCache::default());
    let registry = AgentRegistry::with_adapters(
        vec![
            Arc::clone(&healthy) as Arc<dyn RuntimeAdapter>,
            Arc::clone(&broken) as Arc<dyn RuntimeAdapter>,
        ],
        300,
        Some(cache),
    );

    let first = registry.discover_all(false).await;
    assert_eq!(first.runtimes.len(), 1);
    assert!(!first.runtimes[0].from_cache);
    assert_eq!(first.failures.len(), 1);
    assert_eq!(healthy.discover_calls.load(Ordering::SeqCst), 1);

    let second = registry.discover_all(false).await;
    assert_eq!(second.runtimes.len(), 1);
    assert!(second.runtimes[0].from_cache);
    assert_eq!(healthy.discover_calls.load(Ordering::SeqCst), 1);

    *healthy.version.lock().await = "1.0.1".to_owned();
    let third = registry.discover_all(false).await;
    assert!(!third.runtimes[0].from_cache);
    assert_eq!(healthy.discover_calls.load(Ordering::SeqCst), 2);

    let fourth = registry.discover_all(true).await;
    assert!(!fourth.runtimes[0].from_cache);
    assert_eq!(healthy.discover_calls.load(Ordering::SeqCst), 3);

    registry.shutdown_all().await;
    assert_eq!(healthy.shutdown_calls.load(Ordering::SeqCst), 1);
    assert_eq!(broken.shutdown_calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn a_failed_discovery_task_is_reported_under_its_own_runtime()
-> Result<(), Box<dyn std::error::Error>> {
    let registry = AgentRegistry::with_adapters(
        vec![
            StubAdapter::new("codex", "1.0.0", StubDiscovery::Succeeds)?,
            StubAdapter::new("crashing", "1.0.0", StubDiscovery::Panics)?,
            StubAdapter::new("signed-out", "1.0.0", StubDiscovery::AuthRequired)?,
        ],
        300,
        None,
    );
    let catalog = registry.discover_all(false).await;
    assert_eq!(catalog.runtimes.len(), 1);
    assert_eq!(catalog.runtimes[0].catalog.runtime_id.as_str(), "codex");
    let failures: Vec<_> = catalog
        .failures
        .iter()
        .map(|failure| (failure.runtime_id.as_str(), failure.kind))
        .collect();
    assert_eq!(
        failures,
        [
            ("crashing", DiscoveryFailureKind::Other),
            ("signed-out", DiscoveryFailureKind::AuthRequired),
        ]
    );
    assert!(catalog.failures[0].reason.contains("panicked"));
    Ok(())
}

#[tokio::test]
async fn rediscovery_only_queries_the_requested_runtimes() -> Result<(), Box<dyn std::error::Error>>
{
    let codex = StubAdapter::new("codex", "1.0.0", StubDiscovery::Succeeds)?;
    let other = StubAdapter::new("other", "1.0.0", StubDiscovery::Succeeds)?;
    let registry = AgentRegistry::with_adapters(
        vec![
            Arc::clone(&codex) as Arc<dyn RuntimeAdapter>,
            Arc::clone(&other) as Arc<dyn RuntimeAdapter>,
        ],
        300,
        None,
    );
    let catalog = registry
        .rediscover(&[RuntimeId::new("other")?, RuntimeId::new("unknown")?])
        .await;
    assert_eq!(catalog.runtimes.len(), 1);
    assert!(catalog.failures.is_empty());
    assert_eq!(codex.discover_calls.load(Ordering::SeqCst), 0);
    assert_eq!(other.discover_calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn a_cache_write_failure_keeps_the_discovered_models()
-> Result<(), Box<dyn std::error::Error>> {
    let registry = AgentRegistry::with_adapters(
        vec![StubAdapter::new("codex", "1.0.0", StubDiscovery::Succeeds)?],
        300,
        Some(Arc::new(InMemoryCatalogCache {
            read_only: true,
            ..InMemoryCatalogCache::default()
        })),
    );
    let catalog = registry.discover_all(false).await;
    assert!(catalog.failures.is_empty());
    assert!(catalog.find_qualified("codex:gpt-mock").is_some());
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn codex_and_antigravity_adapters_execute_real_stdio_mock_scripts()
-> Result<(), Box<dyn std::error::Error>> {
    use kat0_nexus_core::config::{PermissionsConfig, RuntimeType};
    use kat0_nexus_core::permissions::NativeSandboxPolicy;
    use kat0_nexus_core::runtime::TurnEvent;
    use kat0_nexus_core::session::TurnId;
    use tempfile::TempDir;

    use super::support::{build_adapter, write_executable_script};

    let dir = TempDir::new()?;
    let codex_script = dir.path().join("mock-codex.sh");
    write_executable_script(
        &codex_script,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "codex-cli 0.99.0"
  exit 0
fi
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"serverInfo":{"name":"mock-codex"}}}\n' "$id"
      ;;
    *'"method":"model/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"data":[{"id":"gpt-5.3-codex","displayName":"GPT-5.3 Codex","supportedReasoningEfforts":["low","high"],"defaultReasoningEffort":"high"}]}}\n' "$id"
      ;;
    *'"method":"collaborationMode/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"Method not found"}}\n' "$id"
      ;;
    *'"method":"thread/start"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"thread":{"id":"thread-mock-1"}}}\n' "$id"
      ;;
    *'"method":"turn/start"'*)
      printf '%s\n' '{"jsonrpc":"2.0","method":"thread/tokenUsage/updated","params":{"threadId":"thread-mock-1","turnId":"turn-mock-1","tokenUsage":{"total":{"inputTokens":42,"outputTokens":11},"last":{"totalTokens":19},"modelContextWindow":64000}}}'
      printf '%s\n' '{"jsonrpc":"2.0","method":"error","params":{"threadId":"thread-mock-1","turnId":"turn-mock-1","willRetry":true,"error":{"message":"temporary","codexErrorInfo":"serverOverloaded"}}}'
      printf '{"jsonrpc":"2.0","id":%s,"result":{"turn":{"id":"turn-mock-1"}}}\n' "$id"
      printf '%s\n' '{"jsonrpc":"2.0","method":"thread/tokenUsage/updated","params":{"threadId":"thread-mock-1","turnId":"old","tokenUsage":{"total":{"inputTokens":999},"last":{"totalTokens":999}}}}'
      printf '%s\n' '{"jsonrpc":"2.0","method":"item/agentMessage/delta","params":{"delta":"Hello from Codex"}}'
      printf '%s\n' '{"jsonrpc":"2.0","method":"turn/completed","params":{"threadId":"thread-mock-1","turn":{"id":"turn-mock-1","status":"completed"}}}'
      ;;
  esac
done
"#,
    )?;

    let agy_script = dir.path().join("mock-agy.sh");
    write_executable_script(
        &agy_script,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "1.5.27"
  exit 0
fi
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":true}}}\n' "$id"
      ;;
    *'"method":"session/new"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"sessionId":"agy-sess-1","configOptions":[{"id":"model","name":"Model","category":"model","type":"select","currentValue":"gemini-3-pro","options":[{"value":"gemini-3-pro","name":"Gemini 3 Pro"},{"value":"claude-sonnet","name":"Claude Sonnet"}]},{"id":"thought_level","name":"Reasoning","category":"thought_level","type":"select","currentValue":"medium","options":[{"value":"low","name":"Low"},{"value":"medium","name":"Medium"}]}]}}\n' "$id"
      ;;
    *'"method":"session/set_config_option"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"configOptions":[]}}\n' "$id"
      ;;
    *'"method":"session/prompt"'*)
      printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"agy-sess-1","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"Hello from Antigravity"}}}}\n'
      printf '{"jsonrpc":"2.0","id":%s,"result":{"stopReason":"end_turn"}}\n' "$id"
      ;;
  esac
done
"#,
    )?;

    let cwd = CanonicalWorkspaceRoot::new(
        dir.path()
            .canonicalize()?
            .to_str()
            .ok_or("non-utf8 tempdir")?,
    )?;

    let codex = build_adapter(
        "codex",
        RuntimeType::CodexAppServer,
        &codex_script,
        vec!["app-server".to_owned()],
        None,
    )?;

    let codex_cat = codex.discover_models().await?;
    assert_eq!(codex_cat.binary_version, "codex-cli 0.99.0");
    assert_eq!(codex_cat.models.len(), 1);
    assert_eq!(codex_cat.models[0].qualified_id(), "codex:gpt-5.3-codex");
    assert_eq!(codex_cat.models[0].reasoning_options.len(), 2);

    let sandbox_policy = NativeSandboxPolicy::from_config(&PermissionsConfig::default(), true);
    let codex_sess = codex
        .start_session(
            &SessionId::new("s1")?,
            &cwd,
            "gpt-5.3-codex",
            Some("high"),
            &[],
            &sandbox_policy,
        )
        .await?;
    assert_eq!(codex_sess.native_session_id, "thread-mock-1");

    let mut codex_chunks = Vec::new();
    let codex_outcome = codex
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s1")?,
                workspace_root: cwd.clone(),
                turn_id: TurnId::new("t1")?,
                native_session: codex_sess,
                model_id: "gpt-5.3-codex".to_owned(),
                reasoning_effort: Some("high".to_owned()),
                mode_id: None,
                handoff_context: None,
                prompt: "ping".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: None,
                traceparent: None,
            },
            Box::new(move |ev| {
                if let TurnEvent::TextDelta(t) = ev {
                    codex_chunks.push(t);
                }
            }),
        )
        .await?;
    assert_eq!(codex_outcome.state, TurnState::Completed);
    assert_eq!(codex_outcome.final_text, "Hello from Codex");
    assert_eq!(codex_outcome.real_input_tokens, Some(42));
    assert_eq!(codex_outcome.real_output_tokens, Some(11));
    assert_eq!(codex_outcome.context_used_tokens, Some(19));
    assert_eq!(codex_outcome.context_window_tokens, Some(64_000));
    assert!(codex_outcome.error.is_none());
    codex.shutdown().await?;

    let agy = build_adapter(
        "antigravity",
        RuntimeType::Acp,
        &agy_script,
        vec!["acp".to_owned()],
        None,
    )?;

    let agy_cat = agy.discover_models().await?;
    assert_eq!(agy_cat.binary_version, "1.5.27");
    assert!(agy_cat.capabilities.load_session);
    assert_eq!(agy_cat.models.len(), 2);
    assert_eq!(agy_cat.models[0].provider, "Google");
    assert_eq!(agy_cat.models[1].provider, "Anthropic");
    assert_eq!(agy_cat.models[0].reasoning_options.len(), 2);

    let agy_sess = agy
        .start_session(
            &SessionId::new("s1")?,
            &cwd,
            "gemini-3-pro",
            Some("medium"),
            &[],
            &sandbox_policy,
        )
        .await?;
    assert_eq!(agy_sess.native_session_id, "agy-sess-1");

    let agy_outcome = agy
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s1")?,
                workspace_root: cwd,
                turn_id: TurnId::new("t2")?,
                native_session: agy_sess,
                model_id: "gemini-3-pro".to_owned(),
                reasoning_effort: Some("medium".to_owned()),
                mode_id: None,
                handoff_context: None,
                prompt: "ping".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: None,
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(agy_outcome.state, TurnState::Completed);
    assert_eq!(agy_outcome.final_text, "Hello from Antigravity");
    agy.shutdown().await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn codex_and_antigravity_inject_local_mcp_without_upstream_secret_leak()
-> Result<(), Box<dyn std::error::Error>> {
    use std::collections::BTreeMap;

    use kat0_nexus_core::config::{PermissionsConfig, RuntimeType};
    use kat0_nexus_core::mcp::McpServerInjection;
    use kat0_nexus_core::permissions::NativeSandboxPolicy;
    use secrecy::SecretString;
    use tempfile::TempDir;

    use super::support::{build_adapter, write_executable_script};

    let dir = TempDir::new()?;
    let codex_args_log = dir.path().join("codex-args.txt");
    let codex_env_log = dir.path().join("codex-env.txt");
    let agy_req_log = dir.path().join("agy-session-new.txt");

    let codex_script = dir.path().join("mock-codex-mcp.sh");
    write_executable_script(
        &codex_script,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "codex-cli 0.99.0"; exit 0; fi
printf '%s\n' "$@" > "{}"
env > "{}"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"serverInfo":{{"name":"mock-codex"}}}}}}\n' "$id"
      ;;
    *'"method":"thread/start"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"thread":{{"id":"thread-mcp-1"}}}}}}\n' "$id"
      ;;
  esac
done
"#,
            codex_args_log.display(),
            codex_env_log.display(),
        ),
    )?;

    let agy_script = dir.path().join("mock-agy-mcp.sh");
    write_executable_script(
        &agy_script,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "1.5.27"; exit 0; fi
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"protocolVersion":1,"agentCapabilities":{{"loadSession":true,"mcpCapabilities":{{"http":true}}}}}}}}\n' "$id"
      ;;
    *'"method":"session/new"'*)
      printf '%s\n' "$line" > "{}"
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"sessionId":"agy-mcp-1"}}}}\n' "$id"
      ;;
    *'"method":"session/set_config_option"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"configOptions":[]}}}}\n' "$id"
      ;;
  esac
done
"#,
            agy_req_log.display(),
        ),
    )?;

    let injections = vec![
        McpServerInjection::LoopbackHttp {
            name: "kat0-nexus".to_owned(),
            url: "http://127.0.0.1:41234/mcp".to_owned(),
            ephemeral_session_token: Some(SecretString::from("ephemeral-tok-123".to_owned())),
        },
        McpServerInjection::Stdio {
            name: "local-rust-mcp".to_owned(),
            command: "/usr/local/bin/local-mcp".to_owned(),
            args: vec!["--stdio".to_owned()],
            env: BTreeMap::new(),
        },
    ];

    let cwd = CanonicalWorkspaceRoot::new(
        dir.path()
            .canonicalize()?
            .to_str()
            .ok_or("non-utf8 tempdir")?,
    )?;
    let sandbox_policy = NativeSandboxPolicy::from_config(&PermissionsConfig::default(), true);

    let codex = build_adapter(
        "codex",
        RuntimeType::CodexAppServer,
        &codex_script,
        vec!["app-server".to_owned()],
        None,
    )?;
    let _ = codex
        .start_session(
            &SessionId::new("s-mcp")?,
            &cwd,
            "gpt-5.3-codex",
            None,
            &injections,
            &sandbox_policy,
        )
        .await?;
    codex.shutdown().await?;

    let recorded_codex_args = std::fs::read_to_string(&codex_args_log)?;
    let recorded_codex_env = std::fs::read_to_string(&codex_env_log)?;
    assert!(recorded_codex_args.contains("sandbox_mode=\"workspace-write\""));
    assert!(recorded_codex_args.contains("approval_policy=\"on-request\""));
    assert!(
        recorded_codex_args.contains("mcp_servers.kat0-nexus.url=\"http://127.0.0.1:41234/mcp\"")
    );
    assert!(
        recorded_codex_args.contains(
            "mcp_servers.kat0-nexus.bearer_token_env_var=\"KAT0_NEXUS_MCP_SESSION_TOKEN\""
        )
    );
    assert!(
        recorded_codex_args
            .contains("mcp_servers.local-rust-mcp.command=\"/usr/local/bin/local-mcp\"")
    );
    assert!(recorded_codex_env.contains("KAT0_NEXUS_MCP_SESSION_TOKEN=ephemeral-tok-123"));
    assert!(!recorded_codex_args.contains("ephemeral-tok-123"));

    let agy = build_adapter(
        "antigravity",
        RuntimeType::Acp,
        &agy_script,
        vec!["acp".to_owned()],
        None,
    )?;
    let _ = agy
        .start_session(
            &SessionId::new("s-mcp")?,
            &cwd,
            "gemini-3-pro",
            None,
            &injections,
            &sandbox_policy,
        )
        .await?;
    agy.shutdown().await?;

    let recorded_agy = std::fs::read_to_string(&agy_req_log)?;
    assert!(recorded_agy.contains("http://127.0.0.1:41234/mcp"));
    assert!(recorded_agy.contains("local-rust-mcp"));
    assert!(recorded_agy.contains("/usr/local/bin/local-mcp"));
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn bidirectional_proxy_approver_mediates_codex_and_antigravity_callbacks()
-> Result<(), Box<dyn std::error::Error>> {
    use kat0_nexus_core::config::{PermissionsConfig, RuntimeType};
    use kat0_nexus_core::permissions::{
        NativeSandboxPolicy, OperationKind, PermissionDecision, TrustScope,
        WorkspacePolicyEvaluator,
    };
    use kat0_nexus_core::runtime::{MediatedCommandOutput, RuntimeHostMediator};
    use kat0_nexus_core::session::TurnId;
    use kat0_nexus_runtimes::{DEFAULT_COMMAND_TIMEOUT, WorkspaceSandbox};
    use tempfile::TempDir;

    use super::support::{build_adapter, write_executable_script};

    struct PolicySandboxMediator {
        evaluator: WorkspacePolicyEvaluator,
    }

    impl PolicySandboxMediator {
        fn test_decision(
            &self,
            request: kat0_nexus_core::permissions::GateRequest<'_>,
        ) -> BoxFuture<'_, Result<PermissionDecision, CoreError>> {
            let eval = self.evaluator.evaluate(
                request.workspace_root,
                Some(TrustScope::Session),
                request.operation,
                request.runtime_decision,
            );
            Box::pin(async move { Ok(eval.decision) })
        }
    }
    crate::test_permission_gate::test_permission_gate!(PolicySandboxMediator);

    impl RuntimeHostMediator for PolicySandboxMediator {
        fn permission_gate(&self) -> Option<&dyn kat0_nexus_core::permissions::PermissionGate> {
            Some(self)
        }
        fn read_file(
            &self,
            _session_id: SessionId,
            workspace_root: CanonicalWorkspaceRoot,
            _runtime_id: RuntimeId,
            path: String,
        ) -> BoxFuture<'_, Result<String, CoreError>> {
            Box::pin(async move {
                let sb = WorkspaceSandbox::open(workspace_root)?;
                sb.read_text_file(&path, 65_536)
            })
        }

        fn write_file(
            &self,
            _session_id: SessionId,
            workspace_root: CanonicalWorkspaceRoot,
            _runtime_id: RuntimeId,
            path: String,
            content: String,
        ) -> BoxFuture<'_, Result<(), CoreError>> {
            Box::pin(async move {
                let sb = WorkspaceSandbox::open(workspace_root)?;
                sb.write_text_file(&path, &content, 65_536)
            })
        }

        fn run_command(
            &self,
            _session_id: SessionId,
            workspace_root: CanonicalWorkspaceRoot,
            _runtime_id: RuntimeId,
            command: String,
            args: Vec<String>,
            _output_byte_limit: Option<usize>,
        ) -> BoxFuture<'_, Result<MediatedCommandOutput, CoreError>> {
            let eval = self.evaluator.evaluate(
                &workspace_root,
                Some(TrustScope::Session),
                &OperationKind::TerminalCommand {
                    command: command.clone(),
                    args: args.clone(),
                },
                PermissionDecision::Allow,
            );
            Box::pin(async move {
                if eval.decision != PermissionDecision::Allow {
                    return Err(CoreError::PermissionDenied(eval.reason));
                }
                WorkspaceSandbox::run_command(
                    &workspace_root,
                    &command,
                    &args,
                    DEFAULT_COMMAND_TIMEOUT,
                    65_536,
                )
                .await
            })
        }
    }

    let dir = TempDir::new()?;
    let cwd = CanonicalWorkspaceRoot::new(
        dir.path()
            .canonicalize()?
            .to_str()
            .ok_or("non-utf8 tempdir")?,
    )?;
    let codex_decisions = dir.path().join("codex-decisions.txt");
    let agy_decisions = dir.path().join("agy-decisions.txt");

    let codex_script = dir.path().join("mock-codex-approval.sh");
    write_executable_script(
        &codex_script,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "codex-cli 0.99.0"; exit 0; fi
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"serverInfo":{{"name":"mock-codex"}}}}}}\n' "$id"
      ;;
    *'"method":"thread/start"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"thread":{{"id":"thread-appr-1"}}}}}}\n' "$id"
      ;;
    *'"method":"turn/start"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"turn":{{"id":"turn-appr-1"}}}}}}\n' "$id"
      printf '{{"jsonrpc":"2.0","id":101,"method":"item/commandExecution/requestApproval","params":{{"command":["cargo","test"]}}}}\n'
      IFS= read -r resp1
      printf 'cargo_test=%s\n' "$resp1" >> "{0}"
      printf '{{"jsonrpc":"2.0","id":102,"method":"item/commandExecution/requestApproval","params":{{"command":["sudo","ls"]}}}}\n'
      IFS= read -r resp2
      printf 'sudo_ls=%s\n' "$resp2" >> "{0}"
      printf '{{"jsonrpc":"2.0","method":"item/agentMessage/delta","params":{{"delta":"codex-mediated-ok"}}}}\n'
      printf '{{"jsonrpc":"2.0","method":"turn/completed","params":{{"status":"completed"}}}}\n'
      ;;
  esac
done
"#,
            codex_decisions.display()
        ),
    )?;

    let agy_script = dir.path().join("mock-agy-callbacks.sh");
    write_executable_script(
        &agy_script,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "1.5.27"; exit 0; fi
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"protocolVersion":1,"agentCapabilities":{{"loadSession":true}}}}}}\n' "$id"
      ;;
    *'"method":"session/new"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"sessionId":"agy-cb-1"}}}}\n' "$id"
      ;;
    *'"method":"session/set_config_option"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"configOptions":[]}}}}\n' "$id"
      ;;
    *'"method":"session/prompt"'*)
      printf '{{"jsonrpc":"2.0","id":201,"method":"fs/write_text_file","params":{{"path":"notes.txt","content":"hello-cap-std"}}}}\n'
      IFS= read -r wresp
      printf 'write=%s\n' "$wresp" >> "{0}"
      printf '{{"jsonrpc":"2.0","id":202,"method":"fs/read_text_file","params":{{"path":"notes.txt"}}}}\n'
      IFS= read -r rresp
      printf 'read=%s\n' "$rresp" >> "{0}"
      printf '{{"jsonrpc":"2.0","id":203,"method":"session/request_permission","params":{{"sessionId":"agy-cb-1","toolCall":{{"toolCallId":"tc-1","title":"sudo rm -rf /","kind":"execute","rawInput":{{"command":"sudo","args":["rm","-rf","/"]}}}},"options":[{{"optionId":"allow_once","name":"Allow","kind":"allow_once"}},{{"optionId":"reject_once","name":"Deny","kind":"reject_once"}}]}}}}\n'
      IFS= read -r presp
      printf 'sudo=%s\n' "$presp" >> "{0}"
      printf '{{"jsonrpc":"2.0","method":"session/update","params":{{"sessionId":"agy-cb-1","update":{{"sessionUpdate":"agent_message_chunk","content":{{"type":"text","text":"agy-mediated-ok"}}}}}}}}\n'
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"stopReason":"end_turn"}}}}\n' "$id"
      ;;
  esac
done
"#,
            agy_decisions.display()
        ),
    )?;

    let mediator: Arc<dyn RuntimeHostMediator> = Arc::new(PolicySandboxMediator {
        evaluator: WorkspacePolicyEvaluator::new(PermissionsConfig::default()),
    });
    let sandbox = NativeSandboxPolicy::from_config(&PermissionsConfig::default(), true);

    let codex = build_adapter(
        "codex",
        RuntimeType::CodexAppServer,
        &codex_script,
        vec!["app-server".to_owned()],
        None,
    )?;
    let codex_sess = codex
        .start_session(
            &SessionId::new("s-med")?,
            &cwd,
            "gpt-5.3-codex",
            None,
            &[],
            &sandbox,
        )
        .await?;
    let codex_out = codex
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s-med")?,
                workspace_root: cwd.clone(),
                turn_id: TurnId::new("t1")?,
                native_session: codex_sess,
                model_id: "gpt-5.3-codex".to_owned(),
                reasoning_effort: None,
                mode_id: None,
                handoff_context: None,
                prompt: "run tests".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: Some(Arc::clone(&mediator)),
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(codex_out.state, TurnState::Completed);
    codex.shutdown().await?;

    let codex_log = std::fs::read_to_string(&codex_decisions)?;
    assert!(codex_log.contains("cargo_test=") && codex_log.contains("\"accept\""));
    assert!(codex_log.contains("sudo_ls=") && codex_log.contains("\"decline\""));

    let agy = build_adapter(
        "antigravity",
        RuntimeType::Acp,
        &agy_script,
        vec!["acp".to_owned()],
        None,
    )?;
    let agy_sess = agy
        .start_session(
            &SessionId::new("s-med")?,
            &cwd,
            "gemini-3-pro",
            None,
            &[],
            &sandbox,
        )
        .await?;
    let agy_out = agy
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s-med")?,
                workspace_root: cwd,
                turn_id: TurnId::new("t2")?,
                native_session: agy_sess,
                model_id: "gemini-3-pro".to_owned(),
                reasoning_effort: None,
                mode_id: None,
                handoff_context: None,
                prompt: "edit notes".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: Some(mediator),
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(agy_out.state, TurnState::Completed);
    agy.shutdown().await?;

    let agy_log = std::fs::read_to_string(&agy_decisions)?;
    assert!(agy_log.contains("hello-cap-std"));
    assert!(agy_log.contains("reject_once"));
    assert_eq!(
        std::fs::read_to_string(dir.path().join("notes.txt"))?,
        "hello-cap-std"
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn codex_and_antigravity_forward_inline_image_blocks_over_stdio()
-> Result<(), Box<dyn std::error::Error>> {
    use kat0_nexus_core::config::{PermissionsConfig, RuntimeType};
    use kat0_nexus_core::permissions::NativeSandboxPolicy;
    use kat0_nexus_core::runtime::PromptImage;
    use kat0_nexus_core::session::TurnId;
    use tempfile::TempDir;

    use super::support::{build_adapter, write_executable_script};

    let dir = TempDir::new()?;
    let codex_wire = dir.path().join("codex-turn.json");
    let agy_wire = dir.path().join("agy-prompt.json");

    let codex_script = dir.path().join("mock-codex-img.sh");
    write_executable_script(
        &codex_script,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "codex 0.50.0"; exit 0; fi
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"serverInfo":{{"name":"mock-codex"}}}}}}' ;;
    *'"method":"thread/start"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"threadId":"thread-img-1"}}}}' ;;
    *'"method":"turn/start"'*)
      printf '%s\n' "$line" > "{}"
      printf '%s\n' '{{"jsonrpc":"2.0","id":3,"result":{{"turnId":"turn-img-1","text":"Codex saw image"}}}}' ;;
  esac
done
"#,
            codex_wire.display()
        ),
    )?;

    let agy_script = dir.path().join("mock-agy-img.sh");
    write_executable_script(
        &agy_script,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "1.5.27"; exit 0; fi
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":1,"agentCapabilities":{{"loadSession":true,"promptCapabilities":{{"image":true}}}}}}}}' ;;
    *'"method":"session/new"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":2,"result":{{"sessionId":"agy-img-1"}}}}' ;;
    *'"method":"session/set_config_option"'*)
      printf '%s\n' '{{"jsonrpc":"2.0","id":3,"result":{{"configOptions":[]}}}}' ;;
    *'"method":"session/prompt"'*)
      printf '%s\n' "$line" > "{}"
      printf '%s\n' '{{"jsonrpc":"2.0","method":"session/update","params":{{"sessionId":"agy-img-1","update":{{"sessionUpdate":"agent_message_chunk","content":{{"type":"text","text":"AGY saw image"}}}}}}}}'
      printf '%s\n' '{{"jsonrpc":"2.0","id":4,"result":{{"stopReason":"end_turn"}}}}' ;;
  esac
done
"#,
            agy_wire.display()
        ),
    )?;

    let cwd =
        CanonicalWorkspaceRoot::new(std::fs::canonicalize(dir.path())?.to_str().ok_or("utf8")?)?;
    let sandbox = NativeSandboxPolicy::from_config(&PermissionsConfig::default(), true);
    let img = PromptImage::new("iVBORw0KGgoAAAANSUhEUg==", "image/png", None)?;

    let codex = build_adapter(
        "codex",
        RuntimeType::CodexAppServer,
        &codex_script,
        vec!["app-server".to_owned()],
        None,
    )?;
    let codex_sess = codex
        .start_session(
            &SessionId::new("s-img")?,
            &cwd,
            "gpt-5.3-codex",
            None,
            &[],
            &sandbox,
        )
        .await?;
    let codex_out = codex
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s-img")?,
                workspace_root: cwd.clone(),
                turn_id: TurnId::new("t-img-1")?,
                native_session: codex_sess,
                model_id: "gpt-5.3-codex".to_owned(),
                reasoning_effort: None,
                mode_id: None,
                handoff_context: None,
                prompt: "Describe screenshot".to_owned(),
                images: Arc::from([img.clone()]),
                embedded_resources: Arc::from([]),
                host_mediator: None,
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(codex_out.state, TurnState::Completed);
    codex.shutdown().await?;

    let codex_payload = std::fs::read_to_string(&codex_wire)?;
    assert!(codex_payload.contains("\"type\":\"image\""));
    assert!(codex_payload.contains("data:image/png;base64,iVBORw0KGgoAAAANSUhEUg=="));

    let agy = build_adapter(
        "antigravity",
        RuntimeType::Acp,
        &agy_script,
        vec!["acp".to_owned()],
        None,
    )?;
    let agy_sess = agy
        .start_session(
            &SessionId::new("s-img")?,
            &cwd,
            "gemini-3-pro",
            None,
            &[],
            &sandbox,
        )
        .await?;
    let agy_out = agy
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s-img")?,
                workspace_root: cwd,
                turn_id: TurnId::new("t-img-2")?,
                native_session: agy_sess,
                model_id: "gemini-3-pro".to_owned(),
                reasoning_effort: None,
                mode_id: None,
                handoff_context: None,
                prompt: String::new(),
                images: Arc::from([img]),
                embedded_resources: Arc::from([]),
                host_mediator: None,
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(agy_out.state, TurnState::Completed);
    agy.shutdown().await?;

    let agy_payload = std::fs::read_to_string(&agy_wire)?;
    assert!(agy_payload.contains("\"type\":\"image\""));
    assert!(agy_payload.contains("\"mimeType\":\"image/png\""));
    assert!(agy_payload.contains("\"data\":\"iVBORw0KGgoAAAANSUhEUg==\""));
    Ok(())
}

// Entry point for the opt-in protocol in docs/real-runtime-validation.md.
#[tokio::test]
#[ignore = "requires real local codex/agy binaries and active user authentication"]
async fn real_installed_runtimes_discover_models() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = NexusConfig::default();
    let tracer = WireTracer::new(
        false,
        cfg.limits.max_trace_line_bytes,
        SecretRedactor::new(),
    )?;
    let registry = AgentRegistry::from_config(&cfg, tracer, None)?;
    let catalog = registry.discover_all(true).await;
    registry.shutdown_all().await;
    for runtime in ["codex", "antigravity"] {
        assert!(
            catalog.runtimes.iter().any(|entry| {
                entry.catalog.runtime_id.as_str() == runtime && !entry.catalog.models.is_empty()
            }),
            "expected a model catalog from {runtime}; failures: {:?}",
            catalog.failures
        );
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn native_sessions_run_in_parallel_and_shutdown_interrupts_blocked_turns()
-> Result<(), Box<dyn std::error::Error>> {
    use std::time::{Duration, Instant};

    use kat0_nexus_core::config::{PermissionsConfig, RuntimeType};
    use kat0_nexus_core::mcp::McpServerInjection;
    use kat0_nexus_core::permissions::NativeSandboxPolicy;
    use kat0_nexus_core::runtime::TurnEvent;
    use kat0_nexus_core::session::TurnId;
    use secrecy::SecretString;
    use tokio::sync::Notify;

    use super::support::{build_adapter, write_executable_script};

    let dir = tempfile::TempDir::new()?;
    let script = dir.path().join("native-sessions");
    write_executable_script(
        &script,
        r#"#!/bin/sh
for arg in "$@"; do release="$arg"; done
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      case "$release" in
        *codex-v2) printf '{"jsonrpc":"2.0","id":%s,"result":{"userAgent":"codex-test"}}\n' "$id";;
        *) printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":1}}\n' "$id";;
      esac;;
    *'"method":"thread/start"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"thread":{"id":"shared-native-id"}}}\n' "$id";;
    *'"method":"session/new"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"sessionId":"shared-native-id"}}\n' "$id";;
    *'"method":"turn/start"'*)
      printf '{"jsonrpc":"2.0","method":"item/agentMessage/delta","params":{"delta":"started:%s"}}\n' "${KAT0_NEXUS_MCP_SESSION_TOKEN:-none}"
      case "$line" in
        *'"text":"cancel early"'*) while [ ! -f "$release" ]; do sleep 0.01; done;;
        *'"text":"blocked"'*) sleep 20;;
        *) sleep 0.5;;
      esac
      printf '{"jsonrpc":"2.0","id":%s,"result":{"turn":{"id":"actual-turn-id"}}}\n' "$id"
      case "$line" in
        *'"text":"cancel early"'*) ;;
        *) printf '{"jsonrpc":"2.0","method":"turn/completed","params":{"status":"completed"}}\n';;
      esac;;
    *'"id":"interrupt-actual-turn-id"'*'"method":"turn/interrupt"'*'"threadId":"shared-native-id"'*'"turnId":"actual-turn-id"'*)
      case "$release" in
        *codex-v2) printf '{"jsonrpc":"2.0","method":"turn/completed","params":{"turn":{"status":"interrupted"}}}\n';;
      esac;;
    *'"method":"turn/cancel"'*'"threadId":"shared-native-id"'*'"turnId":"actual-turn-id"'*)
      case "$release" in *codex-v2) continue;; esac
      printf '{"jsonrpc":"2.0","method":"turn/completed","params":{"status":"cancelled"}}\n';;
    *'"method":"session/prompt"'*)
      printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"shared-native-id","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"started"}}}}\n'
      case "$line" in
        *'"text":"blocked"'*) sleep 20;;
        *) sleep 0.5;;
      esac
      printf '{"jsonrpc":"2.0","id":%s,"result":{"stopReason":"end_turn"}}\n' "$id";;
  esac
done
"#,
    )?;
    let cwd = CanonicalWorkspaceRoot::new(dir.path().to_str().ok_or("non-UTF-8 workspace")?)?;
    let sandbox = NativeSandboxPolicy::from_config(&PermissionsConfig::default(), true);
    let a = SessionId::new("parallel-a")?;
    let b = SessionId::new("parallel-b")?;
    for (name, runtime_type) in [
        ("codex", RuntimeType::CodexAppServer),
        ("codex-v2", RuntimeType::CodexAppServer),
        ("antigravity", RuntimeType::Acp),
    ] {
        let release = dir.path().join(name);
        let adapter = build_adapter(
            name,
            runtime_type,
            &script,
            vec![release.to_string_lossy().into_owned()],
            None,
        )?;
        let mcp_a = [McpServerInjection::LoopbackHttp {
            name: "kat0-nexus".to_owned(),
            url: "http://127.0.0.1:41234/mcp".to_owned(),
            ephemeral_session_token: Some(SecretString::from("codex-session-a-token".to_owned())),
        }];
        let mcp_b = [McpServerInjection::LoopbackHttp {
            name: "kat0-nexus".to_owned(),
            url: "http://127.0.0.1:41234/mcp".to_owned(),
            ephemeral_session_token: Some(SecretString::from("codex-session-b-token".to_owned())),
        }];
        let native_a = adapter
            .start_session(&a, &cwd, "", None, &mcp_a, &sandbox)
            .await?;
        let native_b = adapter
            .start_session(&b, &cwd, "", None, &mcp_b, &sandbox)
            .await?;
        assert_eq!(native_a.native_session_id, native_b.native_session_id);
        let turn_input = |session_id: &SessionId, native: &NativeSessionHandle, prompt: &str| {
            Ok::<_, CoreError>(PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: session_id.clone(),
                workspace_root: cwd.clone(),
                turn_id: TurnId::new("turn")?,
                native_session: native.clone(),
                model_id: String::new(),
                reasoning_effort: None,
                mode_id: None,
                handoff_context: None,
                prompt: prompt.to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: None,
                traceparent: None,
            })
        };

        let start = Instant::now();
        let (out_a, out_b) = tokio::join!(
            adapter.run_turn(turn_input(&a, &native_a, "parallel")?, Box::new(|_| {})),
            adapter.run_turn(turn_input(&b, &native_b, "parallel")?, Box::new(|_| {})),
        );
        let out_a = out_a?;
        let out_b = out_b?;
        assert_eq!(out_a.state, TurnState::Completed);
        assert_eq!(out_b.state, TurnState::Completed);
        if name.starts_with("codex") {
            assert_eq!(out_a.final_text, "started:codex-session-a-token");
            assert_eq!(out_b.final_text, "started:codex-session-b-token");
        }
        assert!(
            start.elapsed() < Duration::from_millis(750),
            "{name}: {:?}",
            start.elapsed()
        );

        if name.starts_with("codex") {
            let started = Arc::new(Notify::new());
            let sink = Arc::clone(&started);
            let outcome = tokio::time::timeout(Duration::from_secs(3), async {
                let (turn, cancelled) = tokio::join!(
                    adapter.run_turn(
                        turn_input(&a, &native_a, "cancel early")?,
                        Box::new(move |event| {
                            if matches!(event, TurnEvent::TextDelta(_)) {
                                sink.notify_one();
                            }
                        }),
                    ),
                    async {
                        started.notified().await;
                        adapter.cancel_turn(&a, &native_a).await?;
                        std::fs::write(&release, [])?;
                        Ok::<_, Box<dyn std::error::Error>>(())
                    },
                );
                cancelled?;
                Ok::<_, Box<dyn std::error::Error>>(turn?)
            })
            .await??;
            assert_eq!(outcome.state, TurnState::Cancelled);
        }

        let started = Arc::new(Notify::new());
        let sink = Arc::clone(&started);
        let blocked_turn = turn_input(&b, &native_b, "blocked")?;
        let (turn, shutdown) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(
                adapter.run_turn(
                    blocked_turn,
                    Box::new(move |event| {
                        if matches!(event, TurnEvent::TextDelta(_)) {
                            sink.notify_one();
                        }
                    }),
                ),
                async {
                    started.notified().await;
                    adapter.shutdown().await
                },
            )
        })
        .await?;
        shutdown?;
        assert!(matches!(turn, Err(CoreError::NativeSessionLost(_))));
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn codex_final_error_notification_survives_abrupt_stdout_close()
-> Result<(), Box<dyn std::error::Error>> {
    use kat0_nexus_core::config::{PermissionsConfig, RuntimeType};
    use kat0_nexus_core::permissions::NativeSandboxPolicy;
    use kat0_nexus_core::session::TurnId;
    use tempfile::TempDir;

    use super::support::{build_adapter, write_executable_script};

    let dir = TempDir::new()?;
    let codex_script = dir.path().join("mock-codex-crash.sh");
    write_executable_script(
        &codex_script,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "codex-cli 0.179.0"
  exit 0
fi
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"serverInfo":{"name":"mock-codex"}}}\n' "$id"
      ;;
    *'"method":"thread/start"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"thread":{"id":"thread-err-1"}}}\n' "$id"
      ;;
    *'"method":"turn/start"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"turn":{"id":"turn-err-1"}}}\n' "$id"
      printf '%s\n' '{"jsonrpc":"2.0","method":"error","params":{"threadId":"thread-err-1","turnId":"turn-err-1","willRetry":false,"error":{"message":"plan quota reached","codexErrorInfo":"usageLimitExceeded"}}}'
      exit 1
      ;;
  esac
done
"#,
    )?;

    let cwd = CanonicalWorkspaceRoot::new(
        dir.path()
            .canonicalize()?
            .to_str()
            .ok_or("non-utf8 tempdir")?,
    )?;
    let codex = build_adapter(
        "codex",
        RuntimeType::CodexAppServer,
        &codex_script,
        vec!["app-server".to_owned()],
        None,
    )?;
    let sandbox_policy = NativeSandboxPolicy::from_config(&PermissionsConfig::default(), true);
    let session = codex
        .start_session(
            &SessionId::new("s-err")?,
            &cwd,
            "gpt-5.3-codex",
            None,
            &[],
            &sandbox_policy,
        )
        .await?;
    let res = codex
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: SessionId::new("s-err")?,
                workspace_root: cwd,
                turn_id: TurnId::new("t-err")?,
                native_session: session,
                model_id: "gpt-5.3-codex".to_owned(),
                reasoning_effort: None,
                mode_id: None,
                handoff_context: None,
                prompt: "trigger quota crash".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: None,
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await;
    codex.shutdown().await?;
    assert!(
        matches!(
            res,
            Err(CoreError::RuntimeQuotaExhausted { ref runtime, ref detail })
                if runtime == "codex"
                    && detail.contains("usageLimitExceeded")
                    && detail.contains("plan quota reached")
        ),
        "expected typed quota error from final error notification, got {res:?}"
    );
    Ok(())
}

#[tokio::test]
async fn legacy_catalog_cache_without_format_version_forces_refresh()
-> Result<(), Box<dyn std::error::Error>> {
    let adapter = StubAdapter::new("codex", "0.179.0", StubDiscovery::Succeeds)?;
    let cache = Arc::new(InMemoryCatalogCache::default());
    let now_ms = kat0_nexus_core::time::now_epoch_ms();
    let legacy_json = r#"{
        "runtime_id": "codex",
        "binary_version": "0.179.0",
        "capabilities": {
            "load_session": true,
            "resume_session": true,
            "reasoning_options": false,
            "mcp_injection": true
        },
        "models": [],
        "discovered_at_ms": 1750000000000
    }"#;
    cache
        .put_cached_catalog(CachedCatalogRecord {
            runtime_id: RuntimeId::new("codex")?,
            binary_version: "0.179.0".to_owned(),
            models_json: legacy_json.to_owned(),
            cached_at_ms: now_ms,
            ttl_secs: 3600,
        })
        .await?;

    let registry = AgentRegistry::with_adapters(
        vec![Arc::clone(&adapter) as Arc<dyn RuntimeAdapter>],
        3600,
        Some(cache as Arc<dyn CatalogCache>),
    );

    let first = registry.discover_all(false).await;
    assert_eq!(first.runtimes.len(), 1);
    assert!(
        !first.runtimes[0].from_cache,
        "legacy format 0 cache must trigger live refresh"
    );
    assert_eq!(
        first.runtimes[0].catalog.catalog_format,
        kat0_nexus_core::runtime::CURRENT_CATALOG_FORMAT
    );
    assert_eq!(adapter.discover_calls.load(Ordering::SeqCst), 1);

    let second = registry.discover_all(false).await;
    assert!(second.runtimes[0].from_cache);
    assert_eq!(adapter.discover_calls.load(Ordering::SeqCst), 1);
    registry.shutdown_all().await;
    Ok(())
}

#[tokio::test]
async fn antigravity_usage_update_and_codex_per_turn_tier_lifecycle()
-> Result<(), Box<dyn std::error::Error>> {
    use kat0_nexus_core::config::{PermissionsConfig, RuntimeType};
    use kat0_nexus_core::permissions::NativeSandboxPolicy;
    use kat0_nexus_core::session::TurnId;

    use crate::integration::support::{build_adapter, write_executable_script};

    let dir = tempfile::tempdir()?;
    let cwd = CanonicalWorkspaceRoot::new(
        dir.path()
            .canonicalize()?
            .to_str()
            .ok_or("non-utf8 tempdir")?,
    )?;

    // 1. Antigravity ACP usage_update propagation (with and without `size`).
    let agy_script = dir.path().join("fake-agy-usage.sh");
    write_executable_script(
        &agy_script,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "1.6.2"
  exit 0
fi
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":1,"agentCapabilities":{"loadSession":true}}}\n' "$id"
      ;;
    *'"method":"session/new"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"sessionId":"agy-u1","models":{"currentModelId":"gemini-4-neon","availableModels":[{"modelId":"gemini-4-neon","name":"Gemini 4 Neon"}]}}}\n' "$id"
      ;;
    *'"method":"session/prompt"'*)
      if printf '%s' "$line" | grep -q 'no-size'; then
        printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"agy-u1","update":{"sessionUpdate":"usage_update","used":555}}}'
      else
        printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"agy-u1","update":{"sessionUpdate":"usage_update","used":4321,"size":1048576}}}'
      fi
      printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"agy-u1","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"ok"}}}}'
      printf '{"jsonrpc":"2.0","id":%s,"result":{"stopReason":"end_turn"}}\n' "$id"
      ;;
  esac
done
"#,
    )?;
    let agy = build_adapter(
        "antigravity",
        RuntimeType::Acp,
        &agy_script,
        vec!["acp".to_owned()],
        None,
    )?;
    let sandbox = NativeSandboxPolicy::from_config(&PermissionsConfig::default(), true);
    let agy_sid = SessionId::new("s-agy-usage")?;
    let agy_native = agy
        .start_session(&agy_sid, &cwd, "gemini-4-neon", None, &[], &sandbox)
        .await?;
    let out_full = agy
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: agy_sid.clone(),
                workspace_root: cwd.clone(),
                turn_id: TurnId::new("t-agy-1")?,
                native_session: agy_native.clone(),
                model_id: "gemini-4-neon".to_owned(),
                reasoning_effort: None,
                mode_id: None,
                handoff_context: None,
                prompt: "with-size".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: None,
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(out_full.context_used_tokens, Some(4321));
    assert_eq!(out_full.context_window_tokens, Some(1_048_576));

    let out_partial = agy
        .run_turn(
            PromptInput {
                service_tier_for_turn: None,
                context_window: None,
                session_id: agy_sid,
                workspace_root: cwd.clone(),
                turn_id: TurnId::new("t-agy-2")?,
                native_session: agy_native,
                model_id: "gemini-4-neon".to_owned(),
                reasoning_effort: None,
                mode_id: None,
                handoff_context: None,
                prompt: "no-size".to_owned(),
                images: Arc::from([]),
                embedded_resources: Arc::from([]),
                host_mediator: None,
                traceparent: None,
            },
            Box::new(|_| {}),
        )
        .await?;
    assert_eq!(out_partial.context_used_tokens, Some(555));
    assert_eq!(out_partial.context_window_tokens, None);
    agy.shutdown().await?;

    // 2. Codex per-turn serviceTierForTurn lifecycle: omit -> priority -> default -> omit.
    let turn_log = dir.path().join("codex-turns.log");
    let codex_script = dir.path().join("fake-codex-tier.sh");
    write_executable_script(
        &codex_script,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "codex-cli 0.179.0"
  exit 0
fi
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"serverInfo":{{"name":"mock-codex"}}}}}}\n' "$id"
      ;;
    *'"method":"thread/start"'*)
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"thread":{{"id":"thread-tier-1"}}}}}}\n' "$id"
      ;;
    *'"method":"turn/start"'*)
      printf '%s\n' "$line" >> "{}"
      printf '{{"jsonrpc":"2.0","id":%s,"result":{{"turn":{{"id":"turn-%s"}}}}}}\n' "$id" "$id"
      printf '{{"jsonrpc":"2.0","method":"turn/completed","params":{{"threadId":"thread-tier-1","turn":{{"id":"turn-%s","status":"completed"}}}}}}\n' "$id"
      ;;
  esac
done
"#,
            turn_log.display()
        ),
    )?;
    let codex = build_adapter(
        "codex",
        RuntimeType::CodexAppServer,
        &codex_script,
        vec!["app-server".to_owned()],
        None,
    )?;
    let codex_sid = SessionId::new("s-codex-tier")?;
    let codex_native = codex
        .start_session(&codex_sid, &cwd, "gpt-6.3-astra", None, &[], &sandbox)
        .await?;
    for (idx, tier) in [None, Some("priority"), None, None].into_iter().enumerate() {
        let out = codex
            .run_turn(
                PromptInput {
                    service_tier_for_turn: tier.map(str::to_owned),
                    context_window: None,
                    session_id: codex_sid.clone(),
                    workspace_root: cwd.clone(),
                    turn_id: TurnId::new(format!("t-codex-{idx}"))?,
                    native_session: codex_native.clone(),
                    model_id: "gpt-6.3-astra".to_owned(),
                    reasoning_effort: None,
                    mode_id: None,
                    handoff_context: None,
                    prompt: format!("turn-{idx}"),
                    images: Arc::from([]),
                    embedded_resources: Arc::from([]),
                    host_mediator: None,
                    traceparent: None,
                },
                Box::new(|_| {}),
            )
            .await?;
        assert_eq!(out.state, TurnState::Completed);
    }
    codex.shutdown().await?;

    let logged: Vec<serde_json::Value> = std::fs::read_to_string(&turn_log)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(logged.len(), 4);
    assert!(logged[0]["params"].get("serviceTierForTurn").is_none());
    assert_eq!(logged[1]["params"]["serviceTierForTurn"], "priority");
    assert_eq!(logged[2]["params"]["serviceTierForTurn"], "default");
    assert!(logged[3]["params"].get("serviceTierForTurn").is_none());
    Ok(())
}
