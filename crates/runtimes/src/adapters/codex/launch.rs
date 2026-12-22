// SPDX-License-Identifier: AGPL-3.0-only

//! Ephemeral CLI argument construction, sandboxing, and `turn/start` payload builders
//! for the Codex App Server adapter.

use kat0_nexus_core::mcp::McpServerInjection;
use kat0_nexus_core::permissions::{
    CanonicalWorkspaceRoot, NativeSandboxPolicy, SessionPermissionMode,
};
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

/// Computes an optional per-turn `sandboxPolicy` override for Codex `turn/start`.
///
/// Only downgrades a `workspace-write` launch baseline to `readOnly` during
/// `SessionPermissionMode::Ask`, and explicitly restores the exact launch
/// baseline (`workspaceWrite` with `networkAccess: false`) on the first turn
/// after leaving `Ask`. Never escalates a `read-only` or untrusted baseline.
pub(super) fn build_codex_turn_sandbox_policy(
    baseline: Option<&NativeSandboxPolicy>,
    cwd: &CanonicalWorkspaceRoot,
    permission_mode: SessionPermissionMode,
    previously_downgraded: bool,
) -> (Option<Value>, bool) {
    let Some(baseline) = baseline else {
        return (None, false);
    };
    if effective_codex_sandbox_mode(baseline) != "workspace-write" {
        return (None, false);
    }
    if permission_mode == SessionPermissionMode::Ask {
        return (
            Some(json!({
                "type": "readOnly",
                "networkAccess": false,
            })),
            true,
        );
    }
    if previously_downgraded {
        return (
            Some(json!({
                "type": "workspaceWrite",
                "writableRoots": [cwd.as_str()],
                "networkAccess": false,
            })),
            false,
        );
    }
    (None, false)
}

/// Resolves the per-turn `serviceTierForTurn` field for Codex `turn/start`.
///
/// Omits the field when Fast Mode was never activated on the thread so user
/// defaults remain untouched, sends the requested fast tier while active, and
/// emits `"default"` once when returning from Fast Mode to prevent persistence.
pub(super) fn resolve_codex_turn_service_tier(
    requested: Option<&str>,
    previously_fast: bool,
) -> (Option<&str>, bool) {
    match requested {
        Some(tier @ ("priority" | "fast")) => (Some(tier), true),
        Some("default") => (Some("default"), false),
        None if previously_fast => (Some("default"), false),
        _ => (None, previously_fast),
    }
}

pub(super) fn build_codex_turn_start_params(
    thread_id: &str,
    model_id: &str,
    reasoning_effort: Option<&str>,
    mode_id: Option<&str>,
    input_items: Vec<Value>,
    sandbox_policy: Option<Value>,
    service_tier_for_turn: Option<&str>,
) -> Value {
    let mut params = json!({
        "threadId": thread_id,
        "model": model_id,
        "input": input_items,
    });
    if let Some(obj) = params.as_object_mut() {
        if let Some(tier @ ("priority" | "fast" | "default")) = service_tier_for_turn {
            obj.insert("serviceTierForTurn".into(), json!(tier));
        }
        if let Some(effort) = reasoning_effort.filter(|e| !e.trim().is_empty()) {
            obj.insert("effort".to_owned(), Value::String(effort.to_owned()));
        }
        // Per official `codex app-server 0.175.0` `TurnStartParams.json`:
        // `collaborationMode` takes precedence over top-level `model`, `effort`,
        // and `developer_instructions`. Always carry the active `model_id` and
        // `reasoning_effort` inside `settings` with `developer_instructions: null`
        // (use built-in instructions for the selected mode), leaving `approvalPolicy`
        // strictly governed by `WorkspacePermissionManager`.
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
        if let Some(policy) = sandbox_policy {
            obj.insert("sandboxPolicy".to_owned(), policy);
        }
    }
    params
}

pub(super) fn sanitize_codex_key(name: &str) -> String {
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
                    // Strip this broker bearer variable from shells spawned by Codex tools
                    // while merging cleanly with any user-configured shell_environment_policy.
                    args.push("-c".to_owned());
                    args.push(format!(
                        "shell_environment_policy.filters.{env_name}=\"exclude\""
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
            None,
            Some("priority"),
        );
        assert_eq!(with_mode["serviceTierForTurn"], "priority");
        assert!(with_mode.get("serviceTier").is_none());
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
        // Must never inject approvalPolicy escalations or unsolicited sandboxPolicy into turn/start.
        assert!(with_mode.get("approvalPolicy").is_none());
        assert!(with_mode.get("sandboxPolicy").is_none());

        let without_mode = build_codex_turn_start_params(
            "thread-1",
            "gpt-5.3-codex",
            None,
            None,
            vec![json!({ "type": "text", "text": "hello" })],
            Some(json!({"type": "readOnly", "networkAccess": false})),
            Some("default"),
        );
        assert_eq!(without_mode["serviceTierForTurn"], "default");
        assert!(without_mode.get("collaborationMode").is_none());
        assert!(without_mode.get("effort").is_none());
        assert_eq!(
            without_mode["sandboxPolicy"],
            json!({"type": "readOnly", "networkAccess": false})
        );
    }

    #[test]
    fn codex_turn_sandbox_policy_downgrades_for_ask_restores_baseline_and_never_escalates()
    -> Result<(), kat0_nexus_core::error::CoreError> {
        let cwd = CanonicalWorkspaceRoot::new("/tmp/workspace")?;
        let trusted_write = NativeSandboxPolicy::from_config(&PermissionsConfig::default(), true);
        let untrusted = NativeSandboxPolicy::from_config(&PermissionsConfig::default(), false);
        let ro_cfg = PermissionsConfig {
            profile: "read-only".to_owned(),
            ..PermissionsConfig::default()
        };
        let trusted_ro = NativeSandboxPolicy::from_config(&ro_cfg, true);

        // Normal Auto turn sends no override.
        assert_eq!(
            build_codex_turn_sandbox_policy(
                Some(&trusted_write),
                &cwd,
                SessionPermissionMode::Auto,
                false,
            ),
            (None, false)
        );
        // Entering Ask downgrades workspace-write to readOnly without enabling network.
        assert_eq!(
            build_codex_turn_sandbox_policy(
                Some(&trusted_write),
                &cwd,
                SessionPermissionMode::Ask,
                false,
            ),
            (
                Some(json!({"type": "readOnly", "networkAccess": false})),
                true,
            )
        );
        // Leaving Ask explicitly restores exact workspaceWrite baseline once.
        assert_eq!(
            build_codex_turn_sandbox_policy(
                Some(&trusted_write),
                &cwd,
                SessionPermissionMode::Auto,
                true,
            ),
            (
                Some(json!({
                    "type": "workspaceWrite",
                    "writableRoots": ["/tmp/workspace"],
                    "networkAccess": false,
                })),
                false,
            )
        );
        // Untrusted and read-only baselines are NEVER escalated even if previously_downgraded=true.
        for baseline in [&untrusted, &trusted_ro] {
            for mode in [
                SessionPermissionMode::Ask,
                SessionPermissionMode::Auto,
                SessionPermissionMode::AcceptEdits,
            ] {
                assert_eq!(
                    build_codex_turn_sandbox_policy(Some(baseline), &cwd, mode, true),
                    (None, false)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn codex_excludes_broker_bearer_env_vars_from_child_shell_policy() {
        let injections = vec![McpServerInjection::LoopbackHttp {
            name: "kat0-nexus".to_owned(),
            url: "http://127.0.0.1:41234/mcp".to_owned(),
            ephemeral_session_token: Some("synthetic-codex-secret".into()),
        }];
        let (args, extra_env) = build_codex_ephemeral_args(&injections, None);
        assert!(args.iter().any(|arg| arg
            == "shell_environment_policy.filters.KAT0_NEXUS_MCP_SESSION_TOKEN=\"exclude\""));
        assert!(
            args.iter()
                .all(|arg| !arg.contains("synthetic-codex-secret"))
        );
        assert!(
            extra_env
                .iter()
                .any(|(k, v)| k == "KAT0_NEXUS_MCP_SESSION_TOKEN" && v == "synthetic-codex-secret")
        );
    }

    #[test]
    fn resolve_codex_turn_service_tier_avoids_noise_and_resets_after_fast_turn() {
        assert_eq!(resolve_codex_turn_service_tier(None, false), (None, false));
        assert_eq!(
            resolve_codex_turn_service_tier(Some("priority"), false),
            (Some("priority"), true)
        );
        assert_eq!(
            resolve_codex_turn_service_tier(None, true),
            (Some("default"), false)
        );
        assert_eq!(resolve_codex_turn_service_tier(None, false), (None, false));
        assert_eq!(
            resolve_codex_turn_service_tier(Some("unknown"), true),
            (None, true)
        );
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
