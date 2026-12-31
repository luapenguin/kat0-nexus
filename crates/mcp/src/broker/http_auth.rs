// SPDX-License-Identifier: AGPL-3.0-only

//! Local HTTP transport, session registration, and bearer authentication.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError, RwLock as StdRwLock};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderValue, Method, Request, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use constant_time_eq::constant_time_eq;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::CanonicalWorkspaceRoot;
use kat0_nexus_core::redaction::EphemeralRedaction;
use kat0_nexus_core::session::SessionId;
use kat0_nexus_core::traits::McpSessionIdentity;
use rmcp::service::{RequestContext, RoleServer};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use secrecy::{ExposeSecret, SecretString};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::BrokerBindTarget;

use super::{BrokerSessionBinding, McpBrokerService};
pub(super) const MAX_BROKER_INFLIGHT_REQUESTS: usize = 64;
/// Maximum number of authenticated POST bodies buffered (or cancellation
/// notifications dispatched) concurrently. Bounds worst-case ingress memory to
/// `MAX_BROKER_INGRESS_READS * max_message_bytes`, the same bound the removed
/// global concurrency layer provided.
const MAX_BROKER_INGRESS_READS: usize = 64;
const BROKER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);
const BROKER_RESPONSE_GRACE: Duration = Duration::from_secs(2);
const MAX_ACTIVE_SESSION_TOKENS: usize = 256;

/// Generates a 256-bit cryptographically random hex token for per-session
/// authentication of the local loopback broker.
fn generate_ephemeral_session_token() -> Result<SecretString, CoreError> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|err| {
        CoreError::Credential(format!(
            "failed to generate cryptographic session token: {err}"
        ))
    })?;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(SecretString::from(hex))
}

#[derive(Clone)]
struct RegisteredSessionToken {
    token: SecretString,
    binding: BrokerSessionBinding,
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct InflightRequestKey {
    token_hash: [u8; 32],
    request_id: String,
}

#[derive(Default)]
struct InflightHttpRequests {
    entries: StdMutex<HashMap<InflightRequestKey, Vec<Arc<CancellationToken>>>>,
    total_entries: StdMutex<usize>,
}

impl InflightHttpRequests {
    fn register(
        self: &Arc<Self>,
        token_hash: [u8; 32],
        request_id: String,
    ) -> Option<Arc<HttpRequestCancellation>> {
        let key = InflightRequestKey {
            token_hash,
            request_id,
        };
        let ct = Arc::new(CancellationToken::new());
        {
            let mut total = self
                .total_entries
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if *total >= MAX_BROKER_INFLIGHT_REQUESTS {
                return None;
            }
            let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            guard.entry(key.clone()).or_default().push(Arc::clone(&ct));
            *total += 1;
        }
        Some(Arc::new(HttpRequestCancellation {
            registry: Arc::clone(self),
            key,
            ct,
        }))
    }

    fn cancel(&self, token_hash: [u8; 32], request_id: &str) {
        let key = InflightRequestKey {
            token_hash,
            request_id: request_id.to_owned(),
        };
        let tokens = self
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .cloned()
            .unwrap_or_default();
        for ct in tokens {
            ct.cancel();
        }
    }

    fn cancel_for_token(&self, token_hash: [u8; 32]) {
        let tokens: Vec<Arc<CancellationToken>> = {
            let mut total = self
                .total_entries
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            let mut removed = Vec::new();
            guard.retain(|k, list| {
                if k.token_hash == token_hash {
                    *total = total.saturating_sub(list.len());
                    removed.extend(list.iter().cloned());
                    false
                } else {
                    true
                }
            });
            removed
        };
        for ct in tokens {
            ct.cancel();
        }
    }

    fn cancel_all(&self) {
        let tokens: Vec<Arc<CancellationToken>> = {
            let mut total = self
                .total_entries
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            *total = 0;
            guard.drain().flat_map(|(_, list)| list).collect()
        };
        for ct in tokens {
            ct.cancel();
        }
    }
}

/// RAII registration binding an in-flight HTTP `tools/call` request to its
/// authenticated session token hash so `notifications/cancelled` cancels it
/// even in stateless Streamable HTTP mode (`legacy_session_mode = false`).
pub(super) struct HttpRequestCancellation {
    registry: Arc<InflightHttpRequests>,
    key: InflightRequestKey,
    ct: Arc<CancellationToken>,
}

impl HttpRequestCancellation {
    pub(super) fn token(&self) -> &CancellationToken {
        &self.ct
    }
}

impl Drop for HttpRequestCancellation {
    fn drop(&mut self) {
        let mut total = self
            .registry
            .total_entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut guard = self
            .registry
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(list) = guard.get_mut(&self.key) {
            let before = list.len();
            list.retain(|existing| !Arc::ptr_eq(existing, &self.ct));
            *total = total.saturating_sub(before.saturating_sub(list.len()));
            if list.is_empty() {
                guard.remove(&self.key);
            }
        }
    }
}

#[derive(Clone)]
struct AuthState {
    expected_token: Option<SecretString>,
    session_tokens: Arc<StdRwLock<HashMap<[u8; 32], RegisteredSessionToken>>>,
    inflight_requests: Arc<InflightHttpRequests>,
    control_slots: Arc<Semaphore>,
    ingress_slots: Arc<Semaphore>,
    max_body_bytes: usize,
    request_timeout: Duration,
    revoked: Arc<AtomicBool>,
}

/// Hardened local Streamable HTTP MCP broker bound strictly to a loopback
/// ephemeral socket (`127.0.0.1:0` or `::1:0`) with constant-time per-session
/// Bearer authentication, Host/Origin validation, body/concurrency/timeout limits,
/// and graceful shutdown.
pub struct LocalHttpBroker {
    bound_addr: SocketAddr,
    endpoint_url: String,
    session_token: Option<SecretString>,
    _master_redaction: Option<EphemeralRedaction>,
    session_tokens: Arc<StdRwLock<HashMap<[u8; 32], RegisteredSessionToken>>>,
    inflight_requests: Arc<InflightHttpRequests>,
    revoked: Arc<AtomicBool>,
    cancellation: CancellationToken,
    server_task: Option<tokio::task::JoinHandle<()>>,
    service: McpBrokerService,
}

impl fmt::Debug for LocalHttpBroker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalHttpBroker")
            .field("bound_addr", &self.bound_addr)
            .field("endpoint_url", &self.endpoint_url)
            .field("session_token", &"[REDACTED]")
            .field("revoked", &self.revoked.load(Ordering::Acquire))
            .finish()
    }
}

impl LocalHttpBroker {
    /// Spawns a hardened local Streamable HTTP broker bound to `bind_target`.
    ///
    /// Rejects non-loopback bindings, STDIO targets, and disabled session authentication.
    pub async fn start(
        bind_target: BrokerBindTarget,
        require_session_auth: bool,
        service: McpBrokerService,
    ) -> Result<Self, CoreError> {
        Self::start_with_auth(bind_target, require_session_auth, service, false).await
    }

    /// Starts a broker requiring a distinct, scoped Bearer token on every request.
    pub async fn start_scoped(
        bind_target: BrokerBindTarget,
        require_session_auth: bool,
        service: McpBrokerService,
    ) -> Result<Self, CoreError> {
        Self::start_with_auth(bind_target, require_session_auth, service, true).await
    }

    async fn start_with_auth(
        bind_target: BrokerBindTarget,
        require_session_auth: bool,
        service: McpBrokerService,
        scoped: bool,
    ) -> Result<Self, CoreError> {
        if !require_session_auth {
            return Err(CoreError::InvalidConfig(
                "LocalHttpBroker requires require_session_auth = true".to_owned(),
            ));
        }
        let addr = match bind_target {
            BrokerBindTarget::LoopbackHttp(addr) => {
                if !addr.ip().is_loopback() {
                    return Err(CoreError::PermissionDenied(format!(
                        "MCP broker refuses non-loopback address {addr}"
                    )));
                }
                addr
            }
            BrokerBindTarget::StdioIsolated => {
                return Err(CoreError::InvalidConfig(
                    "LocalHttpBroker requires BrokerBindTarget::LoopbackHttp".to_owned(),
                ));
            }
        };

        let session_token = (!scoped)
            .then(generate_ephemeral_session_token)
            .transpose()?;
        let master_redaction = session_token
            .clone()
            .map(|token| service.redactor().register_ephemeral_token(token))
            .transpose()?;

        let listener = TcpListener::bind(addr).await.map_err(|err| {
            CoreError::Runtime(format!("failed to bind local MCP broker on {addr}: {err}"))
        })?;
        let bound_addr = listener.local_addr().map_err(|err| {
            CoreError::Runtime(format!("failed to read local MCP broker address: {err}"))
        })?;
        if !bound_addr.ip().is_loopback() {
            return Err(CoreError::PermissionDenied(format!(
                "bound MCP broker address {bound_addr} is not loopback"
            )));
        }

        let cancellation = CancellationToken::new();
        let revoked = Arc::new(AtomicBool::new(false));
        let session_tokens = Arc::new(StdRwLock::new(HashMap::new()));
        let inflight_requests = Arc::new(InflightHttpRequests::default());
        let max_body_bytes = service.config.limits.max_message_bytes;
        let request_timeout = service.config.broker_budget + BROKER_RESPONSE_GRACE;
        let auth_state = AuthState {
            expected_token: session_token.clone(),
            session_tokens: Arc::clone(&session_tokens),
            inflight_requests: Arc::clone(&inflight_requests),
            control_slots: Arc::new(Semaphore::new(MAX_BROKER_INFLIGHT_REQUESTS)),
            ingress_slots: Arc::new(Semaphore::new(MAX_BROKER_INGRESS_READS)),
            max_body_bytes,
            request_timeout,
            revoked: Arc::clone(&revoked),
        };
        let port = bound_addr.port();
        let allowed_hosts = [
            format!("127.0.0.1:{port}"),
            format!("[::1]:{port}"),
            format!("localhost:{port}"),
            "127.0.0.1".to_owned(),
            "[::1]".to_owned(),
            "localhost".to_owned(),
        ];
        let svc_clone = service.clone();
        let http_cfg = StreamableHttpServerConfig::default()
            .with_cancellation_token(cancellation.child_token())
            .with_max_request_body_bytes(max_body_bytes)
            .with_legacy_session_mode(!scoped)
            .with_allowed_hosts(allowed_hosts)
            .enforce_origin_validation();
        let mcp_service = StreamableHttpService::new(
            move || Ok(svc_clone.clone()),
            Arc::new(LocalSessionManager::default()),
            http_cfg,
        );

        let router = Router::new()
            .nest_service("/mcp", mcp_service)
            .layer(middleware::from_fn_with_state(
                auth_state,
                require_local_auth,
            ))
            .layer(DefaultBodyLimit::max(max_body_bytes));

        let shutdown_ct = cancellation.clone();
        let server_task = tokio::spawn(async move {
            let serve_res = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    shutdown_ct.cancelled().await;
                })
                .await;
            if let Err(err) = serve_res {
                tracing::warn!("local MCP HTTP broker stopped with error: {err}");
            }
        });

        let endpoint_url = match bound_addr {
            SocketAddr::V4(v4) => format!("http://{}/mcp", v4),
            SocketAddr::V6(v6) => format!("http://{}/mcp", v6),
        };

        Ok(Self {
            bound_addr,
            endpoint_url,
            session_token,
            _master_redaction: master_redaction,
            session_tokens,
            inflight_requests,
            revoked,
            cancellation,
            server_task: Some(server_task),
            service,
        })
    }

    /// Issues an isolated per-session Bearer token bound permanently to
    /// `(session_id, workspace_root)` so concurrent ACP sessions on this broker
    /// never share workspace grant scope or `session_recall` visibility (`S-H7`).
    /// Reuses a live binding for the same logical session and workspace.
    /// Closing the owning session cancels the binding and invalidates its token.
    pub fn issue_session_token(
        &self,
        session_id: SessionId,
        workspace_root: CanonicalWorkspaceRoot,
        session_cancellation: &CancellationToken,
    ) -> Result<SecretString, CoreError> {
        let mut guard = self
            .session_tokens
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if self.revoked.load(Ordering::Acquire) {
            return Err(CoreError::PermissionDenied(
                "MCP broker was revoked".to_owned(),
            ));
        }
        if session_cancellation.is_cancelled() {
            return Err(CoreError::PermissionDenied("MCP session was closed".into()));
        }
        if let Some(entry) = guard.values().find(|entry| {
            entry.binding.identity.session_id == session_id
                && entry.binding.identity.workspace_root == workspace_root
                && !entry.binding.revoked.is_cancelled()
        }) {
            return Ok(entry.token.clone());
        }
        Self::revoke_matching(&mut guard, &self.inflight_requests, |identity| {
            identity.session_id == session_id
        });
        if guard.len() >= MAX_ACTIVE_SESSION_TOKENS {
            return Err(CoreError::BudgetExceeded {
                requested: guard.len() + 1,
                limit: MAX_ACTIVE_SESSION_TOKENS,
            });
        }
        let revoked = session_cancellation.child_token();
        let token = generate_ephemeral_session_token()?;
        let key = *blake3::hash(token.expose_secret().as_bytes()).as_bytes();
        let redaction = self
            .service
            .redactor()
            .register_ephemeral_token(token.clone())?;
        guard.insert(
            key,
            RegisteredSessionToken {
                token: token.clone(),
                binding: BrokerSessionBinding {
                    identity: McpSessionIdentity {
                        session_id,
                        workspace_root,
                    },
                    revoked,
                    _redaction: Arc::new(redaction),
                },
            },
        );
        Ok(token)
    }

    fn revoke_matching(
        tokens: &mut HashMap<[u8; 32], RegisteredSessionToken>,
        inflight: &InflightHttpRequests,
        matches: impl Fn(&McpSessionIdentity) -> bool,
    ) {
        tokens.retain(|token_hash, entry| {
            if matches(&entry.binding.identity) {
                entry.binding.revoked.cancel();
                inflight.cancel_for_token(*token_hash);
                false
            } else {
                true
            }
        });
    }

    /// Revokes all per-session tokens associated with `session_id`.
    pub fn revoke_session_tokens(&self, session_id: &SessionId) {
        let mut guard = self
            .session_tokens
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        Self::revoke_matching(&mut guard, &self.inflight_requests, |identity| {
            &identity.session_id == session_id
        });
    }

    /// Revokes per-session tokens associated with the workspace or its descendants.
    pub fn revoke_workspace_tokens(&self, workspace_root: &CanonicalWorkspaceRoot) {
        let mut guard = self
            .session_tokens
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        Self::revoke_matching(&mut guard, &self.inflight_requests, |identity| {
            workspace_root.strictly_contains_lexical(identity.workspace_root.as_str())
        });
    }

    /// Returns the strictly loopback endpoint URL (`http://127.0.0.1:<port>/mcp`).
    #[must_use]
    pub fn endpoint_url(&self) -> &str {
        &self.endpoint_url
    }

    /// Returns the bound loopback socket address.
    #[must_use]
    pub const fn bound_addr(&self) -> SocketAddr {
        self.bound_addr
    }

    /// Returns the ephemeral bearer token for this broker.
    #[must_use]
    pub fn session_token(&self) -> Option<&SecretString> {
        self.session_token.as_ref()
    }

    pub(crate) fn sdk_binding(
        &self,
        identity: &McpSessionIdentity,
    ) -> Result<BrokerSessionBinding, CoreError> {
        self.session_tokens
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .find(|entry| &entry.binding.identity == identity)
            .map(|entry| entry.binding.clone())
            .ok_or_else(|| CoreError::PermissionDenied("MCP session binding unavailable".into()))
    }

    /// Returns the underlying [`McpBrokerService`].
    #[must_use]
    pub fn service(&self) -> &McpBrokerService {
        &self.service
    }

    /// Immediately revokes both HTTP session authentication and active broker tool execution.
    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
        Self::revoke_matching(
            &mut self
                .session_tokens
                .write()
                .unwrap_or_else(PoisonError::into_inner),
            &self.inflight_requests,
            |_| true,
        );
        self.inflight_requests.cancel_all();
        self.service.revoke_all_active();
    }

    /// Gracefully shuts down the loopback HTTP listener.
    pub async fn shutdown(&mut self) {
        self.revoke();
        self.cancellation.cancel();
        if let Some(handle) = self.server_task.as_mut()
            && tokio::time::timeout(BROKER_SHUTDOWN_TIMEOUT, &mut *handle)
                .await
                .is_err()
        {
            handle.abort();
            let _ = handle.await;
        }
        self.server_task.take();
    }
}

impl Drop for LocalHttpBroker {
    fn drop(&mut self) {
        self.revoke();
        self.cancellation.cancel();
        if let Some(handle) = &self.server_task {
            handle.abort();
        }
    }
}

fn canonical_jsonrpc_id(id: &serde_json::Value) -> Option<String> {
    match id {
        serde_json::Value::String(s) if !s.is_empty() && s.len() <= 256 => Some(format!("s:{s}")),
        serde_json::Value::Number(n) => Some(format!("n:{n}")),
        _ => None,
    }
}

async fn require_local_auth(
    State(auth): State<AuthState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if auth.revoked.load(Ordering::Acquire) {
        return (
            StatusCode::UNAUTHORIZED,
            "kat0-nexus local MCP broker session revoked",
        )
            .into_response();
    }

    let Some(raw_header) = req.headers().get(header::AUTHORIZATION) else {
        return (StatusCode::UNAUTHORIZED, "missing Authorization header").into_response();
    };
    let Ok(header_text) = raw_header.to_str() else {
        return (StatusCode::UNAUTHORIZED, "invalid Authorization header").into_response();
    };
    let Some(provided) = header_text.strip_prefix("Bearer ") else {
        return (StatusCode::UNAUTHORIZED, "invalid local session token").into_response();
    };

    let provided_hash = *blake3::hash(provided.as_bytes()).as_bytes();
    let matched_binding = {
        let guard = auth
            .session_tokens
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        guard.get(&provided_hash).and_then(|entry| {
            (!entry.binding.revoked.is_cancelled()
                && constant_time_eq(provided.as_bytes(), entry.token.expose_secret().as_bytes()))
            .then(|| entry.binding.clone())
        })
    };

    if matched_binding.is_none()
        && !auth
            .expected_token
            .as_ref()
            .is_some_and(|token| matches_bearer_constant_time(raw_header, token))
    {
        tracing::warn!("rejected MCP request without valid session authentication");
        return (StatusCode::UNAUTHORIZED, "invalid local session token").into_response();
    }

    let (mut parts, body) = req.into_parts();
    if let Some(binding) = matched_binding {
        parts.extensions.insert(binding);
    }

    // Correlate `tools/call` and `notifications/cancelled` by authenticated
    // token hash so explicit MCP cancellation works identically in both
    // stateful (`start`) and stateless (`start_scoped`) HTTP modes.
    // Concurrency is enforced fail-fast (503) per traffic class instead of
    // queueing behind a shared outer layer:
    // - `notifications/cancelled` consumes no slot so clients can always cancel;
    // - `tools/call` is bounded by `InflightHttpRequests` (64 slots) +
    //   `McpBrokerService::inflight_calls`;
    // - all other methods (`initialize`, `tools/list`, `ping`, etc.) use a
    //   dedicated fail-fast `control_slots` semaphore (64 slots) + timeout.
    // Every authenticated POST first takes a fail-fast `ingress_slots` permit
    // while its body is buffered and parsed, so body buffering and
    // cancellation dispatch stay bounded even though they hold no class slot.
    let mut is_tool_call = false;
    let mut is_cancel_notification = false;
    let mut ingress_permit = None;
    let body = if parts.method == Method::POST {
        let Ok(permit) = Arc::clone(&auth.ingress_slots).try_acquire_owned() else {
            tracing::warn!("rejected MCP request because ingress body-read limit reached capacity");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "local MCP broker overloaded",
            )
                .into_response();
        };
        ingress_permit = Some(permit);
        let bytes =
            match tokio::time::timeout(auth.request_timeout, to_bytes(body, auth.max_body_bytes))
                .await
            {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(_)) => {
                    return (
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "local MCP broker request body exceeded limit",
                    )
                        .into_response();
                }
                Err(_) => {
                    return (
                        StatusCode::REQUEST_TIMEOUT,
                        "local MCP broker request timed out",
                    )
                        .into_response();
                }
            };
        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) {
            match value.get("method").and_then(serde_json::Value::as_str) {
                Some("notifications/cancelled") => {
                    is_cancel_notification = true;
                    if let Some(req_id) = value
                        .get("params")
                        .and_then(|p| p.get("requestId"))
                        .and_then(canonical_jsonrpc_id)
                    {
                        auth.inflight_requests.cancel(provided_hash, &req_id);
                    }
                }
                Some("tools/call") => {
                    if let Some(req_id) = value.get("id").and_then(canonical_jsonrpc_id) {
                        let Some(reg) = auth.inflight_requests.register(provided_hash, req_id)
                        else {
                            tracing::warn!(
                                "rejected MCP tools/call because inflight cancellation registry reached capacity"
                            );
                            return (
                                StatusCode::SERVICE_UNAVAILABLE,
                                "local MCP broker overloaded",
                            )
                                .into_response();
                        };
                        is_tool_call = true;
                        parts.extensions.insert(reg);
                    }
                }
                _ => {}
            }
        }
        Body::from(bytes)
    } else {
        body
    };

    let req = Request::from_parts(parts, body);
    // Cancellation notifications keep their ingress permit while dispatched (a
    // short, non-blocking step) so they stay bounded without a class slot;
    // every other request releases it as soon as its body is buffered.
    let _ingress_permit = ingress_permit.filter(|_| is_cancel_notification);
    if is_tool_call {
        // `tools/call` is bounded internally by `broker_budget` for pre/post/upstream
        // work and by the 8 h defensive cap for interactive human approval. Exempting
        // it from the outer header timeout ensures negotiated 2026-07-28 requests
        // (which defer HTTP headers until the first message) survive long approvals.
        next.run(req).await
    } else {
        let _control_permit = if is_cancel_notification {
            None
        } else {
            let Ok(permit) = Arc::clone(&auth.control_slots).try_acquire_owned() else {
                tracing::warn!(
                    "rejected non-tool MCP request because control concurrency limit reached capacity"
                );
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "local MCP broker overloaded",
                )
                    .into_response();
            };
            Some(permit)
        };
        match tokio::time::timeout(auth.request_timeout, next.run(req)).await {
            Ok(response) => response,
            Err(_) => (
                StatusCode::REQUEST_TIMEOUT,
                "local MCP broker request timed out",
            )
                .into_response(),
        }
    }
}

pub(super) fn extract_session_binding(
    context: &RequestContext<RoleServer>,
) -> Option<BrokerSessionBinding> {
    context
        .extensions
        .get::<axum::http::request::Parts>()
        .and_then(|parts| parts.extensions.get::<BrokerSessionBinding>())
        .cloned()
}

pub(super) fn extract_http_request_cancellation(
    context: &RequestContext<RoleServer>,
) -> Option<Arc<HttpRequestCancellation>> {
    context
        .extensions
        .get::<axum::http::request::Parts>()
        .and_then(|parts| parts.extensions.get::<Arc<HttpRequestCancellation>>())
        .cloned()
}

fn matches_bearer_constant_time(header_val: &HeaderValue, expected: &SecretString) -> bool {
    let Ok(text) = header_val.to_str() else {
        return false;
    };
    let Some(provided) = text.strip_prefix("Bearer ") else {
        return false;
    };
    constant_time_eq(provided.as_bytes(), expected.expose_secret().as_bytes())
}
