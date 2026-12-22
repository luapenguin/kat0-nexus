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
    config: Value,
    token: Option<(String, SecretString)>,
}

type LaunchCredentials = (Zeroizing<Vec<(String, String)>>, Vec<EphemeralRedaction>);

impl SessionMcp {
    pub(super) fn new(
        injections: &[McpServerInjection],
        mode: McpAccessMode,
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
            let mut token = None;
            let config = match injection {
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
                session_broker: mode == McpAccessMode::LocalBroker
                    && name == LOCAL_BROKER_SERVER_NAME
                    && token.is_some(),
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
            let mcp = SessionMcp::new(&[upstream.clone(), stdio.clone()], mode)?;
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
}
