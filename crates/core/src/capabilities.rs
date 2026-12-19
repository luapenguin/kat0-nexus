// SPDX-License-Identifier: AGPL-3.0-only

//! Pure ACP client capability negotiation, sanitized client identity, and W3C
//! `traceparent` validation (Layer 0, zero I/O).

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::CoreError;

/// Maximum UTF-8 byte length retained for `clientInfo.name` / `clientInfo.version`.
const MAX_CLIENT_INFO_BYTES: usize = 128;

/// Immutable per-connection capability snapshot negotiated during ACP `initialize`.
///
/// Defaults to all `false` so clients that omit optional capabilities receive
/// clean base ACP v1 behavior without unsupported extensions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegotiatedClientCapabilities {
    /// Client supports `fs/read_text_file`.
    pub fs_read_text_file: bool,
    /// Client supports `fs/write_text_file`.
    pub fs_write_text_file: bool,
    /// Client supports `terminal/*` client-hosted terminals.
    pub terminal: bool,
    /// Client supports agent-owned display-only terminal metadata (`_meta.terminal_output`).
    pub terminal_output_meta: bool,
    /// Client supports terminal-based authentication (`auth.terminal` or `_meta["terminal-auth"]`).
    pub auth_terminal: bool,
    /// Client supports boolean composer options (`session.configOptions.boolean`).
    pub config_options_boolean: bool,
    /// Client renders `compaction_update` timeline entities (`session.compaction`).
    pub session_compaction: bool,
    /// Client renders ephemeral `notice` updates (`session.notices`).
    pub session_notices: bool,
    /// Client supports session fork cursors (`session.cursors`).
    pub session_cursors: bool,
    /// Client renders explicit session state transitions (`session.state`).
    pub session_state: bool,
    /// Client renders `elicitation/create` in `form` mode (`elicitation.form`).
    pub elicitation_form: bool,
    /// Client opens `elicitation/create` in `url` mode (`elicitation.url`).
    pub elicitation_url: bool,
    /// Client renders `subagent_update` child sessions (`subagents`).
    pub subagents: bool,
    /// Client renders structured plan updates (`plan`).
    pub plan: bool,
}

impl NegotiatedClientCapabilities {
    /// Parses ACP `initialize` `params` into a validated capability snapshot.
    ///
    /// Unknown or malformed optional fields degrade safely to `false` per the
    /// ACP specification.
    #[must_use]
    pub fn from_initialize_params(params: &Value) -> Self {
        let Some(caps) = params.get("clientCapabilities").and_then(Value::as_object) else {
            return Self::default();
        };

        let fs = caps.get("fs").and_then(Value::as_object);
        let auth = caps.get("auth").and_then(Value::as_object);
        let session = caps.get("session").and_then(Value::as_object);
        let elicitation = caps.get("elicitation").and_then(Value::as_object);
        let meta = caps.get("_meta").and_then(Value::as_object);

        let fs_read_text_file = fs
            .and_then(|o| o.get("readTextFile"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let fs_write_text_file = fs
            .and_then(|o| o.get("writeTextFile"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let terminal = caps
            .get("terminal")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let terminal_output_meta = meta
            .and_then(|m| m.get("terminal_output"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let auth_terminal = auth
            .and_then(|o| o.get("terminal"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || meta
                .and_then(|m| m.get("terminal-auth"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
        let config_options_boolean = capability_present(
            session
                .and_then(|s| s.get("configOptions"))
                .and_then(Value::as_object)
                .and_then(|co| co.get("boolean")),
        );
        let session_compaction = capability_present(session.and_then(|s| s.get("compaction")));
        let session_notices = capability_present(session.and_then(|s| s.get("notices")));
        let session_cursors = capability_present(session.and_then(|s| s.get("cursors")));
        let session_state = capability_present(session.and_then(|s| s.get("state")));
        let elicitation_form = capability_present(elicitation.and_then(|e| e.get("form")));
        let elicitation_url = capability_present(elicitation.and_then(|e| e.get("url")));
        let subagents = capability_present(caps.get("subagents"));
        let plan = capability_present(caps.get("plan"));

        Self {
            fs_read_text_file,
            fs_write_text_file,
            terminal,
            terminal_output_meta,
            auth_terminal,
            config_options_boolean,
            session_compaction,
            session_notices,
            session_cursors,
            session_state,
            elicitation_form,
            elicitation_url,
            subagents,
            plan,
        }
    }
}

/// Sanitized client identity extracted from ACP `initialize` `clientInfo`.
///
/// Retained strictly for redacted diagnostics — never trusted for authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    /// Sanitized client name (bounded, control-character free).
    pub name: String,
    /// Sanitized client version (bounded, control-character free).
    pub version: String,
}

impl ClientIdentity {
    /// Extracts and sanitizes `clientInfo.{name, version}` from `initialize` `params`.
    #[must_use]
    pub fn from_initialize_params(params: &Value) -> Option<Self> {
        let info = params.get("clientInfo")?.as_object()?;
        let name = sanitize_diagnostic_token(info.get("name")?.as_str()?);
        if name.is_empty() {
            return None;
        }
        let version = info
            .get("version")
            .and_then(Value::as_str)
            .map(sanitize_diagnostic_token)
            .unwrap_or_default();
        Some(Self { name, version })
    }
}

/// Validated W3C Trace Context `traceparent` header value
/// (`<version:2hex>-<trace-id:32hex>-<parent-id:16hex>-<flags:2hex>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TraceParent(String);

impl TraceParent {
    /// Parses and strictly validates a W3C `traceparent` string.
    ///
    /// Rejects non-hex characters, version `ff`, all-zero `trace-id`, and
    /// all-zero `parent-id` per the W3C Trace Context specification.
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        let trimmed = raw.trim();
        let parts: Vec<&str> = trimmed.split('-').collect();
        if parts.len() != 4 {
            return Err(CoreError::InvalidIdentifier {
                kind: "TraceParent",
                reason: "expected 4 hyphen-separated W3C traceparent fields",
            });
        }

        let [version, trace_id, parent_id, flags] = [parts[0], parts[1], parts[2], parts[3]];
        if version.len() != 2 || trace_id.len() != 32 || parent_id.len() != 16 || flags.len() != 2 {
            return Err(CoreError::InvalidIdentifier {
                kind: "TraceParent",
                reason: "invalid W3C traceparent field length",
            });
        }

        if ![version, trace_id, parent_id, flags]
            .into_iter()
            .all(is_lowercase_hex)
        {
            return Err(CoreError::InvalidIdentifier {
                kind: "TraceParent",
                reason: "W3C traceparent fields must be lowercase hexadecimal",
            });
        }

        if version == "ff" {
            return Err(CoreError::InvalidIdentifier {
                kind: "TraceParent",
                reason: "W3C traceparent version 'ff' is forbidden",
            });
        }
        if trace_id.bytes().all(|b| b == b'0') || parent_id.bytes().all(|b| b == b'0') {
            return Err(CoreError::InvalidIdentifier {
                kind: "TraceParent",
                reason: "W3C traceparent trace-id and parent-id must be non-zero",
            });
        }

        Ok(Self(trimmed.to_owned()))
    }

    /// Extracts and validates `_meta.traceparent` from an ACP JSON-RPC `params`
    /// object, deliberately ignoring untrusted `_meta.baggage`.
    #[must_use]
    pub fn from_meta_params(params: &Value) -> Option<Self> {
        let raw = params
            .get("_meta")
            .and_then(Value::as_object)
            .and_then(|meta| meta.get("traceparent"))
            .and_then(Value::as_str)?;
        Self::parse(raw).ok()
    }

    /// Returns the validated canonical `traceparent` string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TraceParent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn capability_present(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Object(_)) => true,
        Some(Value::Bool(enabled)) => *enabled,
        _ => false,
    }
}

fn is_lowercase_hex(input: &str) -> bool {
    !input.is_empty()
        && input
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn sanitize_diagnostic_token(raw: &str) -> String {
    let cleaned: String = raw.trim().chars().filter(|ch| !ch.is_control()).collect();
    if cleaned.len() <= MAX_CLIENT_INFO_BYTES {
        return cleaned;
    }
    crate::text::truncate_utf8(&cleaned, MAX_CLIENT_INFO_BYTES).to_owned()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn minimal_initialize_degrades_all_capabilities_to_false() {
        let caps = NegotiatedClientCapabilities::from_initialize_params(&json!({
            "protocolVersion": 1
        }));
        assert_eq!(caps, NegotiatedClientCapabilities::default());
        assert!(ClientIdentity::from_initialize_params(&json!({"protocolVersion": 1})).is_none());
    }

    #[test]
    fn full_initialize_parses_granular_capabilities_and_meta() {
        let params = json!({
            "protocolVersion": 1,
            "clientCapabilities": {
                "fs": { "readTextFile": true, "writeTextFile": true },
                "terminal": true,
                "auth": { "terminal": true },
                "session": {
                    "configOptions": { "boolean": {} },
                    "compaction": {},
                    "notices": {},
                    "cursors": {},
                    "state": {}
                },
                "elicitation": { "form": {}, "url": {} },
                "subagents": {},
                "plan": {},
                "_meta": {
                    "terminal_output": true,
                    "terminal-auth": true,
                    "unknownFutureField": "ignored"
                }
            },
            "clientInfo": {
                "name": "zed\n\r",
                "version": "0.180.0"
            }
        });

        let caps = NegotiatedClientCapabilities::from_initialize_params(&params);
        assert!(caps.fs_read_text_file);
        assert!(caps.fs_write_text_file);
        assert!(caps.terminal);
        assert!(caps.terminal_output_meta);
        assert!(caps.auth_terminal);
        assert!(caps.config_options_boolean);
        assert!(caps.session_compaction);
        assert!(caps.session_notices);
        assert!(caps.session_cursors);
        assert!(caps.session_state);
        assert!(caps.elicitation_form);
        assert!(caps.elicitation_url);
        assert!(caps.subagents);
        assert!(caps.plan);

        let info = ClientIdentity::from_initialize_params(&params);
        assert_eq!(
            info,
            Some(ClientIdentity {
                name: "zed".to_owned(),
                version: "0.180.0".to_owned(),
            })
        );
    }

    #[test]
    fn null_or_empty_elicitation_modes_stay_disabled() {
        let caps = NegotiatedClientCapabilities::from_initialize_params(&json!({
            "clientCapabilities": {
                "elicitation": { "form": null, "url": null },
                "session": { "compaction": null, "notices": false }
            }
        }));
        assert!(!caps.elicitation_form);
        assert!(!caps.elicitation_url);
        assert!(!caps.session_compaction);
        assert!(!caps.session_notices);
    }

    #[test]
    fn traceparent_validates_w3c_format_and_ignores_baggage() {
        let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let parsed = TraceParent::from_meta_params(&json!({
            "_meta": {
                "traceparent": valid,
                "baggage": "user_secret=do_not_forward"
            }
        }));
        assert_eq!(parsed.as_ref().map(TraceParent::as_str), Some(valid));

        // Invalid cases must fail closed.
        assert!(
            TraceParent::parse("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").is_err()
        );
        assert!(
            TraceParent::parse("00-00000000000000000000000000000000-00f067aa0ba902b7-01").is_err()
        );
        assert!(
            TraceParent::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01").is_err()
        );
        assert!(
            TraceParent::parse("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01").is_err()
        );
        assert!(TraceParent::parse("not-a-traceparent").is_err());
    }
}
