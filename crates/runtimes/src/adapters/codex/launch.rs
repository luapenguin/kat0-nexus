// SPDX-License-Identifier: AGPL-3.0-only

//! Ephemeral CLI argument construction, sandboxing, and `turn/start` payload builders
//! for the Codex App Server adapter.

use kat0_nexus_core::mcp::McpServerInjection;
use kat0_nexus_core::permissions::NativeSandboxPolicy;
use kat0_nexus_core::runtime::PromptInput;
use secrecy::ExposeSecret;
use serde_json::{Value, json};

pub(super) fn build_codex_prompt_items(input: &PromptInput) -> Vec<Value> {
    let effective_prompt = input.effective_prompt();
    let mut input_items =
        Vec::with_capacity(input.images.len() + input.embedded_resources.len() + 1);
    if !effective_prompt.is_empty()
        || (input.images.is_empty() && input.embedded_resources.is_empty())
    {
        input_items.push(json!({
            "type": "text",
            "text": effective_prompt,
        }));
    }
    for resource in input.embedded_resources.iter() {
        input_items.push(json!({
            "type": "text",
            "text": resource.format_untrusted_block(),
        }));
    }
    for img in input.images.iter() {
        input_items.push(json!({
            "type": "image",
            "url": img.to_data_url(),
        }));
    }
    input_items
}

pub(super) fn build_codex_turn_start_params(
    thread_id: &str,
    model_id: &str,
    reasoning_effort: Option<&str>,
    mode_id: Option<&str>,
    input_items: Vec<Value>,
) -> Value {
    let mut params = json!({
        "threadId": thread_id,
        "model": model_id,
        "input": input_items,
    });
    if let Some(obj) = params.as_object_mut() {
        if let Some(effort) = reasoning_effort.filter(|e| !e.trim().is_empty()) {
            obj.insert("effort".to_owned(), Value::String(effort.to_owned()));
        }
        // Per official `codex app-server 0.175.0` `TurnStartParams.json`:
        // `collaborationMode` takes precedence over top-level `model`, `effort`,
        // and `developer_instructions`. Always carry the active `model_id` and
        // `reasoning_effort` inside `settings` with `developer_instructions: null`
        // (use built-in instructions for the selected mode), leaving `approvalPolicy`
        // and `sandboxPolicy` strictly governed by `WorkspacePermissionManager`.
        if let Some(mode) = mode_id.filter(|m| !m.trim().is_empty())
            && !model_id.trim().is_empty()
        {
            let effort_val = reasoning_effort
                .filter(|e| !e.trim().is_empty())
                .map_or(Value::Null, |e| Value::String(e.to_owned()));
            obj.insert(
                "collaborationMode".to_owned(),
                json!({
                    "mode": mode,
                    "settings": {
                        "model": model_id,
                        "reasoning_effort": effort_val,
                        "developer_instructions": Value::Null,
                    }
                }),
            );
        }
    }
    params
}

fn sanitize_codex_key(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub(super) fn effective_codex_sandbox_mode(sandbox: &NativeSandboxPolicy) -> &str {
    if !sandbox.workspace_trusted {
        // Untrusted workspaces downgrade to read-only containment until explicit trust is granted.
        "read-only"
    } else {
        sandbox.profile.as_str()
    }
}

pub(super) fn map_codex_approval_policy(_sandbox: &NativeSandboxPolicy) -> &'static str {
    // Codex CLI 0.175+ supports "on-request" and "never" ("untrusted" was removed).
    // Never emit "never": keep Codex's native escalation gate active.
    "on-request"
}

pub(super) fn codex_launch_fingerprint(
    mcp_servers: &[McpServerInjection],
    sandbox: Option<&NativeSandboxPolicy>,
) -> String {
    let mut parts = Vec::with_capacity(mcp_servers.len() + 1);
    if let Some(sb) = sandbox {
        parts.push(format!(
            "sandbox:{}:{}:{}",
            sb.profile, sb.approval_policy, sb.workspace_trusted
        ));
    }
    for inj in mcp_servers {
        match inj {
            McpServerInjection::LoopbackHttp { name, url, .. } => {
                parts.push(format!("http:{name}:{url}"));
            }
            McpServerInjection::Stdio {
                name,
                command,
                args,
                ..
            } => {
                parts.push(format!("stdio:{name}:{command}:{}", args.join(",")));
            }
        }
    }
    parts.join("|")
}

/// Builds ephemeral `codex -c ...` overrides for native sandboxing and strictly
/// local MCP servers without ever touching `~/.codex/config.toml` or forwarding
/// upstream MCP credentials.
pub(super) fn build_codex_ephemeral_args(
    mcp_servers: &[McpServerInjection],
    sandbox: Option<&NativeSandboxPolicy>,
) -> (Vec<String>, Vec<(String, String)>) {
    let mut args = Vec::new();
    let mut extra_env = Vec::new();

    if let Some(sb) = sandbox {
        let sandbox_mode = effective_codex_sandbox_mode(sb);
        let encoded_sandbox =
            serde_json::to_string(sandbox_mode).unwrap_or_else(|_| "\"read-only\"".to_owned());
        args.push("-c".to_owned());
        args.push(format!("sandbox_mode={encoded_sandbox}"));

        let approval = map_codex_approval_policy(sb);
        args.push("-c".to_owned());
        args.push(format!("approval_policy=\"{approval}\""));
    }

    for (idx, server) in mcp_servers.iter().enumerate() {
        let key = sanitize_codex_key(server.name());
        match server {
            McpServerInjection::LoopbackHttp {
                url,
                ephemeral_session_token,
                ..
            } => {
                let encoded_url = serde_json::to_string(url).unwrap_or_else(|_| "\"\"".to_owned());
                args.push("-c".to_owned());
                args.push(format!("mcp_servers.{key}.url={encoded_url}"));

                if let Some(tok) = ephemeral_session_token {
                    let env_name = if idx == 0 {
                        "KAT0_NEXUS_MCP_SESSION_TOKEN".to_owned()
                    } else {
                        format!("KAT0_NEXUS_MCP_SESSION_TOKEN_{idx}")
                    };
                    args.push("-c".to_owned());
                    args.push(format!(
                        "mcp_servers.{key}.bearer_token_env_var=\"{env_name}\""
                    ));
                    extra_env.push((env_name, tok.expose_secret().to_owned()));
                }
            }
            McpServerInjection::Stdio {
                command,
                args: srv_args,
                env,
                ..
            } => {
                let encoded_cmd =
                    serde_json::to_string(command).unwrap_or_else(|_| "\"\"".to_owned());
                args.push("-c".to_owned());
                args.push(format!("mcp_servers.{key}.command={encoded_cmd}"));

                if !srv_args.is_empty() {
                    let encoded_args =
                        serde_json::to_string(srv_args).unwrap_or_else(|_| "[]".to_owned());
                    args.push("-c".to_owned());
                    args.push(format!("mcp_servers.{key}.args={encoded_args}"));
                }

                if !env.is_empty() {
                    // Pass STDIO MCP env values through the child process environment
                    // + `env_vars` allowlist instead of `-c mcp_servers.*.env.*` argv,
                    // preventing exposure via `/proc/<pid>/cmdline`.
                    let env_names: Vec<&str> = env.keys().map(String::as_str).collect();
                    let encoded_names =
                        serde_json::to_string(&env_names).unwrap_or_else(|_| "[]".to_owned());
                    args.push("-c".to_owned());
                    args.push(format!("mcp_servers.{key}.env_vars={encoded_names}"));
                    for (k, v) in env {
                        extra_env.push((k.clone(), v.clone()));
                    }
                }
            }
        }
    }

    (args, extra_env)
}

#[cfg(test)]
mod tests {
    use kat0_nexus_core::config::PermissionsConfig;

    use super::*;

    #[test]
    fn untrusted_workspace_downgrades_sandbox_to_read_only_with_on_request_approval() {
        let cfg = PermissionsConfig::default();
        let untrusted = NativeSandboxPolicy::from_config(&cfg, false);
        let (args_untrusted, _) = build_codex_ephemeral_args(&[], Some(&untrusted));
        assert!(
            args_untrusted
                .iter()
                .any(|a| a == "sandbox_mode=\"read-only\"")
        );
        assert!(
            args_untrusted
                .iter()
                .any(|a| a == "approval_policy=\"on-request\"")
        );
        assert!(!args_untrusted.iter().any(|a| a.contains("untrusted")));
        assert!(!args_untrusted.iter().any(|a| a.contains("\"never\"")));

        let trusted = NativeSandboxPolicy::from_config(&cfg, true);
        let (args_trusted, _) = build_codex_ephemeral_args(&[], Some(&trusted));
        assert!(
            args_trusted
                .iter()
                .any(|a| a == "sandbox_mode=\"workspace-write\"")
        );
        assert!(
            args_trusted
                .iter()
                .any(|a| a == "approval_policy=\"on-request\"")
        );
    }

    #[test]
    fn build_codex_turn_start_params_propagates_collaboration_mode_without_weakening_permissions() {
        let with_mode = build_codex_turn_start_params(
            "thread-1",
            "gpt-5.3-codex",
            Some("high"),
            Some("plan"),
            vec![json!({ "type": "text", "text": "outline plan" })],
        );
        assert_eq!(with_mode["threadId"], "thread-1");
        assert_eq!(with_mode["model"], "gpt-5.3-codex");
        assert_eq!(with_mode["effort"], "high");
        assert_eq!(with_mode["collaborationMode"]["mode"], "plan");
        assert_eq!(
            with_mode["collaborationMode"]["settings"]["model"],
            "gpt-5.3-codex"
        );
        assert_eq!(
            with_mode["collaborationMode"]["settings"]["reasoning_effort"],
            "high"
        );
        assert!(with_mode["collaborationMode"]["settings"]["developer_instructions"].is_null());
        // Must never inject approvalPolicy or sandboxPolicy escalations into turn/start.
        assert!(with_mode.get("approvalPolicy").is_none());
        assert!(with_mode.get("sandboxPolicy").is_none());

        let without_mode = build_codex_turn_start_params(
            "thread-1",
            "gpt-5.3-codex",
            None,
            None,
            vec![json!({ "type": "text", "text": "hello" })],
        );
        assert!(without_mode.get("collaborationMode").is_none());
        assert!(without_mode.get("effort").is_none());
    }

    #[test]
    fn stage1_codex_keeps_stdio_env_out_of_argv() {
        let mut env = std::collections::BTreeMap::new();
        env.insert(
            "LOCAL_CFG_SECRET".to_owned(),
            "super-sensitive-val".to_owned(),
        );
        let injections = vec![McpServerInjection::Stdio {
            name: "local-tool".to_owned(),
            command: "/usr/bin/true".to_owned(),
            args: Vec::new(),
            env,
        }];
        let (args, extra_env) = build_codex_ephemeral_args(&injections, None);
        assert!(
            args.iter().all(|a| !a.contains("super-sensitive-val")),
            "STDIO MCP env values must never appear in codex argv"
        );
        assert!(
            args.iter()
                .any(|a| a == "mcp_servers.local-tool.env_vars=[\"LOCAL_CFG_SECRET\"]")
        );
        assert!(
            extra_env
                .iter()
                .any(|(k, v)| k == "LOCAL_CFG_SECRET" && v == "super-sensitive-val")
        );
    }
}
