// SPDX-License-Identifier: AGPL-3.0-only

//! Local HTTP transport, session registration, and bearer authentication.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock as StdRwLock};
use std::time::Duration;

use axum::body::Body;
use axum::error_handling::HandleErrorLayer;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderValue, Request, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::{BoxError, Router};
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
use tokio_util::sync::CancellationToken;
use tower::ServiceBuilder;
use tower::limit::ConcurrencyLimitLayer;
use tower::timeout::TimeoutLayer;

use crate::BrokerBindTarget;

use super::{BrokerSessionBinding, McpBrokerService};
const MAX_BROKER_INFLIGHT_REQUESTS: usize = 64;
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

#[derive(Clone)]
struct AuthState {
    expected_token: Option<SecretString>,
    session_tokens: Arc<StdRwLock<HashMap<[u8; 32], RegisteredSessionToken>>>,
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
        let auth_state = AuthState {
            expected_token: session_token.clone(),
            session_tokens: Arc::clone(&session_tokens),
            revoked: Arc::clone(&revoked),
        };

        let max_body_bytes = service.config.limits.max_message_bytes;
        let request_timeout = service.config.broker_budget + BROKER_RESPONSE_GRACE;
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
            .layer(DefaultBodyLimit::max(max_body_bytes))
            .layer(
                ServiceBuilder::new()
                    .layer(HandleErrorLayer::new(handle_broker_middleware_error))
                    .layer(TimeoutLayer::new(request_timeout))
                    .layer(ConcurrencyLimitLayer::new(MAX_BROKER_INFLIGHT_REQUESTS)),
            );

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
            revoked,
            cancellation,
            server_task: Some(server_task),
            service,
        })
    }

    /// Issues an isolated per-session Bearer token bound permanently to
    /// `(session_id, workspace_root)` so concurrent ACP sessions on this broker
    /// never share workspace grant scope or `session_recall` visibility (`S-H7`).
    pub fn issue_session_token(
        &self,
        session_id: SessionId,
        workspace_root: CanonicalWorkspaceRoot,
    ) -> Result<SecretString, CoreError> {
        let token = generate_ephemeral_session_token()?;
        let key = *blake3::hash(token.expose_secret().as_bytes()).as_bytes();
        let mut guard = self
            .session_tokens
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if self.revoked.load(Ordering::Acquire) {
            return Err(CoreError::PermissionDenied(
                "MCP broker was revoked".to_owned(),
            ));
        }
        Self::revoke_matching(&mut guard, |identity| identity.session_id == session_id);
        if guard.len() >= MAX_ACTIVE_SESSION_TOKENS {
            return Err(CoreError::BudgetExceeded {
                requested: guard.len() + 1,
                limit: MAX_ACTIVE_SESSION_TOKENS,
            });
        }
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
                    revoked: CancellationToken::new(),
                    _redaction: Arc::new(redaction),
                },
            },
        );
        Ok(token)
    }

    fn revoke_matching(
        tokens: &mut HashMap<[u8; 32], RegisteredSessionToken>,
        matches: impl Fn(&McpSessionIdentity) -> bool,
    ) {
        tokens.retain(|_, entry| {
            if matches(&entry.binding.identity) {
                entry.binding.revoked.cancel();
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
        Self::revoke_matching(&mut guard, |identity| &identity.session_id == session_id);
    }

    /// Revokes per-session tokens associated with the workspace or its descendants.
    pub fn revoke_workspace_tokens(&self, workspace_root: &CanonicalWorkspaceRoot) {
        let mut guard = self
            .session_tokens
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        Self::revoke_matching(&mut guard, |identity| {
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
            |_| true,
        );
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

async fn handle_broker_middleware_error(err: BoxError) -> (StatusCode, &'static str) {
    if err.is::<tower::timeout::error::Elapsed>() {
        (
            StatusCode::REQUEST_TIMEOUT,
            "local MCP broker request timed out",
        )
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "local MCP broker overloaded",
        )
    }
}

async fn require_local_auth(
    State(auth): State<AuthState>,
    mut req: Request<Body>,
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
            constant_time_eq(provided.as_bytes(), entry.token.expose_secret().as_bytes())
                .then(|| entry.binding.clone())
        })
    };

    if let Some(binding) = matched_binding {
        req.extensions_mut().insert(binding);
        return next.run(req).await;
    }

    if !auth
        .expected_token
        .as_ref()
        .is_some_and(|token| matches_bearer_constant_time(raw_header, token))
    {
        tracing::warn!("rejected MCP request without valid session authentication");
        return (StatusCode::UNAUTHORIZED, "invalid local session token").into_response();
    }

    next.run(req).await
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

fn matches_bearer_constant_time(header_val: &HeaderValue, expected: &SecretString) -> bool {
    let Ok(text) = header_val.to_str() else {
        return false;
    };
    let Some(provided) = text.strip_prefix("Bearer ") else {
        return false;
    };
    constant_time_eq(provided.as_bytes(), expected.expose_secret().as_bytes())
}
