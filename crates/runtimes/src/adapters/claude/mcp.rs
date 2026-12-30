// SPDX-License-Identifier: AGPL-3.0-only

//! Isolated per-session MCP configuration and exact broker identity.

use std::collections::BTreeMap;

use kat0_nexus_core::config::McpAccessMode;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::mcp::{LOCAL_BROKER_SERVER_NAME, McpServerInjection, validate_local_http_url};
use kat0_nexus_core::redaction::{EphemeralRedaction, SharedRedactor};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const MAX_SERVERS: usize = 64;

#[derive(Default)]
pub(super) struct SessionMcp {
    servers: BTreeMap<String, Peer>,
}

pub(super) struct Peer {
    pub(super) name: String,
    pub(super) session_broker: bool,
    sdk: bool,
    config: Value,
    token: Option<(String, SecretString)>,
}

type LaunchCredentials = (Zeroizing<Vec<(String, String)>>, Vec<EphemeralRedaction>);

impl SessionMcp {
    pub(super) fn new(
        injections: &[McpServerInjection],
        mode: McpAccessMode,
        use_sdk_broker: bool,
    ) -> Result<Self, CoreError> {
        if injections.len() > MAX_SERVERS {
            return Err(CoreError::BudgetExceeded {
                requested: injections.len(),
                limit: MAX_SERVERS,
            });
        }
        let authenticated = injections
            .iter()
            .any(|injection| injection.ephemeral_token().is_some());
        let mut result = Self::default();
        for (idx, injection) in injections.iter().enumerate() {
            let name = injection.name();
            if name.is_empty()
                || name.len() > 128
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(CoreError::InvalidConfig(
                    "invalid Claude MCP server name".into(),
                ));
            }
            let alias = if name.contains("__") || name.ends_with('_') {
                format!("kat0server{idx}")
            } else {
                name.to_owned()
            };
            let session_broker = mode == McpAccessMode::LocalBroker
                && name == LOCAL_BROKER_SERVER_NAME
                && injection.ephemeral_token().is_some();
            let sdk = use_sdk_broker && session_broker;
            let mut token = None;
            let config = match injection {
                McpServerInjection::LoopbackHttp { .. } if sdk => {
                    json!({"type":"sdk","name":alias})
                }
                McpServerInjection::LoopbackHttp {
                    url,
                    ephemeral_session_token,
                    ..
                } => {
                    let mut parsed = validate_local_http_url(url).map_err(|_| {
                        CoreError::PermissionDenied(
                            "Claude MCP endpoints must be local HTTP(S) without credentials".into(),
                        )
                    })?;
                    if parsed.query().is_some() || parsed.fragment().is_some() || url.contains('$')
                    {
                        return Err(CoreError::InvalidConfig(
                            "unsupported Claude MCP URL".into(),
                        ));
                    }
                    if parsed.host_str() == Some("localhost") {
                        parsed.set_host(Some("127.0.0.1")).map_err(|_| {
                            CoreError::InvalidConfig("invalid Claude MCP host".into())
                        })?;
                    }
                    let mut entry = json!({"type":"http","url":parsed.as_str()});
                    if let Some(secret) = ephemeral_session_token {
                        let variable = format!("KAT0_NEXUS_MCP_SESSION_TOKEN_{idx}");
                        entry["headers"] =
                            json!({"Authorization":format!("Bearer ${{{variable}}}")});
                        token = Some((variable, secret.clone()));
                    }
                    entry
                }
                McpServerInjection::Stdio {
                    command, args, env, ..
                } => {
                    // STDIO executables inherit Claude's environment. Never place
                    // them in a process that receives an HTTP session bearer.
                    if authenticated
                        || !env.is_empty()
                        || std::iter::once(command)
                            .chain(args)
                            .any(|part| part.contains('$'))
                    {
                        continue;
                    }
                    json!({"type":"stdio","command":command,"args":args})
                }
            };
            let peer = Peer {
                name: name.to_owned(),
                session_broker,
                sdk,
                config,
                token,
            };
            if result.servers.insert(alias, peer).is_some() {
                return Err(CoreError::InvalidConfig(
                    "conflicting Claude MCP server aliases".into(),
                ));
            }
        }
        Ok(result)
    }

    pub(super) fn config(&self) -> Value {
        let servers: serde_json::Map<_, _> = self
            .servers
            .iter()
            .map(|(name, peer)| (name.clone(), peer.config.clone()))
            .collect();
        json!({"mcpServers": servers})
    }

    pub(super) fn ask_rules(&self) -> impl Iterator<Item = String> + '_ {
        self.servers.keys().map(|name| format!("mcp__{name}"))
    }

    pub(super) async fn sdk_response(
        &self,
        input: &kat0_nexus_core::runtime::PromptInput,
        request_id: &str,
        request: &Value,
        tools_enabled: bool,
    ) -> Value {
        let deny = || super::wire::deny(request_id, request);
        let Some(alias) = request["server_name"].as_str() else {
            return deny();
        };
        let Some(mediator) = &input.host_mediator else {
            return deny();
        };
        if request["subtype"] != "mcp_message"
            || !self.servers.get(alias).is_some_and(|peer| peer.sdk)
            || !request["agent_id"].is_null()
            || !request["parent_tool_use_id"].is_null()
        {
            return deny();
        }
        let message = &request["message"];
        if message["method"] == "tools/call" && !tools_enabled {
            return deny();
        }
        match mediator
            .broker_message(
                input.session_id.clone(),
                input.workspace_root.clone(),
                message.clone(),
            )
            .await
        {
            Ok(response) => json!({"type":"control_response", "response":{
                "subtype":"success", "request_id":request_id, "response":{"mcp_response":response}
            }}),
            Err(_) => deny(),
        }
    }

    pub(super) fn has_token(&self) -> bool {
        self.servers.values().any(|peer| peer.token.is_some())
    }

    pub(super) fn peer(&self, name: &str) -> Option<&Peer> {
        self.servers.get(name)
    }

    pub(super) fn credentials(
        &self,
        redactor: &SharedRedactor,
    ) -> Result<LaunchCredentials, CoreError> {
        let mut env = Zeroizing::new(Vec::new());
        let mut redactions = Vec::new();
        for (variable, token) in self.servers.values().filter_map(|peer| peer.token.as_ref()) {
            redactions.push(redactor.register_ephemeral_token(token.clone())?);
            env.push((variable.clone(), token.expose_secret().to_owned()));
        }
        Ok((env, redactions))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_local_broker_mode_skips_the_second_prompt_and_secret_stays_out_of_json()
    -> Result<(), CoreError> {
        let upstream = McpServerInjection::LoopbackHttp {
            name: LOCAL_BROKER_SERVER_NAME.into(),
            url: "http://127.0.0.1:32101/mcp".into(),
            ephemeral_session_token: Some("synthetic-session-secret".into()),
        };
        let stdio = McpServerInjection::Stdio {
            name: "stdio".into(),
            command: "approved-local-program".into(),
            args: Vec::new(),
            env: BTreeMap::new(),
        };
        for (mode, bypass) in [
            (McpAccessMode::LocalBroker, true),
            (McpAccessMode::LocalIndividual, false),
        ] {
            let mcp = SessionMcp::new(&[upstream.clone(), stdio.clone()], mode, false)?;
            let config = mcp.config();
            assert_eq!(
                config["mcpServers"][LOCAL_BROKER_SERVER_NAME]["headers"]["Authorization"],
                "Bearer ${KAT0_NEXUS_MCP_SESSION_TOKEN_0}"
            );
            assert!(!config.to_string().contains("synthetic-session-secret"));
            assert!(mcp.peer("stdio").is_none());
            assert_eq!(
                mcp.peer(LOCAL_BROKER_SERVER_NAME)
                    .map(|peer| peer.session_broker),
                Some(bypass)
            );
            let redactor = SharedRedactor::default();
            let (env, _guards) = mcp.credentials(&redactor)?;
            assert_eq!(env[0].0, "KAT0_NEXUS_MCP_SESSION_TOKEN_0");
            assert!(env[0].1 == "synthetic-session-secret");
            assert!(
                !redactor
                    .redact(&env[0].1)
                    .contains("synthetic-session-secret")
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn sdk_response_gates_tools_call_and_rejects_foreign_or_subagent_requests()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, PermissionDecision};
        use kat0_nexus_core::runtime::{
            BoxFuture, MediatedCommandOutput, NativeSessionHandle, PromptInput, RuntimeHostMediator,
        };
        use kat0_nexus_core::session::{RuntimeId, SessionId, TurnId};

        struct StubBrokerMediator(AtomicUsize);
        impl StubBrokerMediator {
            fn test_decision(
                &self,
                _request: kat0_nexus_core::permissions::GateRequest<'_>,
            ) -> BoxFuture<'_, Result<PermissionDecision, CoreError>> {
                Box::pin(async { Ok(PermissionDecision::Allow) })
            }
        }
        crate::test_permission_gate::test_permission_gate!(StubBrokerMediator);

        impl RuntimeHostMediator for StubBrokerMediator {
            fn permission_gate(&self) -> Option<&dyn kat0_nexus_core::permissions::PermissionGate> {
                Some(self)
            }
            fn read_file(
                &self,
                _: SessionId,
                _: CanonicalWorkspaceRoot,
                _: RuntimeId,
                _: String,
            ) -> BoxFuture<'_, Result<String, CoreError>> {
                Box::pin(async { Ok(String::new()) })
            }
            fn write_file(
                &self,
                _: SessionId,
                _: CanonicalWorkspaceRoot,
                _: RuntimeId,
                _: String,
                _: String,
            ) -> BoxFuture<'_, Result<(), CoreError>> {
                Box::pin(async { Ok(()) })
            }
            fn run_command(
                &self,
                _: SessionId,
                _: CanonicalWorkspaceRoot,
                _: RuntimeId,
                _: String,
                _: Vec<String>,
                _: Option<usize>,
            ) -> BoxFuture<'_, Result<MediatedCommandOutput, CoreError>> {
                Box::pin(async {
                    Ok(MediatedCommandOutput {
                        output: String::new(),
                        exit_code: Some(0),
                        truncated: false,
                    })
                })
            }
            fn broker_message(
                &self,
                _: SessionId,
                _: CanonicalWorkspaceRoot,
                message: Value,
            ) -> BoxFuture<'_, Result<Value, CoreError>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    Ok(json!({"jsonrpc":"2.0","id":message["id"],"result":{"ok":true}}))
                })
            }
        }

        let upstream = McpServerInjection::LoopbackHttp {
            name: LOCAL_BROKER_SERVER_NAME.into(),
            url: "http://127.0.0.1:32101/mcp".into(),
            ephemeral_session_token: Some("synthetic-session-secret".into()),
        };
        let mcp = SessionMcp::new(&[upstream], McpAccessMode::LocalBroker, true)?;
        assert!(!mcp.has_token());

        let dir = tempfile::tempdir()?;
        let cwd = CanonicalWorkspaceRoot::new(dir.path().canonicalize()?.to_string_lossy())?;
        let mediator = Arc::new(StubBrokerMediator(AtomicUsize::new(0)));
        let prompt = PromptInput {
            service_tier_for_turn: None,
            context_window: None,
            session_id: SessionId::new("sdk-gate")?,
            workspace_root: cwd,
            turn_id: TurnId::new("t-1")?,
            native_session: NativeSessionHandle {
                runtime_id: RuntimeId::new("claude")?,
                native_session_id: "claude-sdk-1".to_owned(),
            },
            model_id: "sonnet".to_owned(),
            reasoning_effort: None,
            mode_id: None,
            handoff_context: None,
            prompt: "hi".to_owned(),
            images: Arc::from([]),
            embedded_resources: Arc::from([]),
            host_mediator: Some(mediator.clone()),
            traceparent: None,
        };

        // tools/list succeeds even with tools_enabled = false.
        let list = mcp
            .sdk_response(
                &prompt,
                "r1",
                &json!({
                    "subtype": "mcp_message",
                    "server_name": LOCAL_BROKER_SERVER_NAME,
                    "agent_id": null,
                    "parent_tool_use_id": null,
                    "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
                }),
                false,
            )
            .await;
        assert_eq!(list["response"]["subtype"], "success");
        assert_eq!(
            list["response"]["response"]["mcp_response"]["result"]["ok"],
            true
        );

        // tools/call is denied when tools_enabled = false and allowed when true.
        let call_req = json!({
            "subtype": "mcp_message",
            "server_name": LOCAL_BROKER_SERVER_NAME,
            "agent_id": null,
            "parent_tool_use_id": null,
            "message": {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "session_recall"}}
        });
        let blocked = mcp.sdk_response(&prompt, "r2", &call_req, false).await;
        assert_eq!(blocked["response"]["subtype"], "error");

        let allowed = mcp.sdk_response(&prompt, "r3", &call_req, true).await;
        assert_eq!(allowed["response"]["subtype"], "success");
        assert_eq!(mediator.0.load(Ordering::SeqCst), 2);

        // Foreign server and subagent requests are denied even when tools_enabled = true.
        for bad in [
            json!({
                "subtype": "mcp_message",
                "server_name": "foreign",
                "agent_id": null,
                "parent_tool_use_id": null,
                "message": {"jsonrpc": "2.0", "id": 3, "method": "tools/list"}
            }),
            json!({
                "subtype": "mcp_message",
                "server_name": LOCAL_BROKER_SERVER_NAME,
                "agent_id": "sub-1",
                "parent_tool_use_id": null,
                "message": {"jsonrpc": "2.0", "id": 4, "method": "tools/list"}
            }),
        ] {
            let denied = mcp.sdk_response(&prompt, "r4", &bad, true).await;
            assert_eq!(denied["response"]["subtype"], "error");
        }
        assert_eq!(mediator.0.load(Ordering::SeqCst), 2);
        Ok(())
    }
}
