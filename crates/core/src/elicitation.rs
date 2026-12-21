// SPDX-License-Identifier: AGPL-3.0-only

//! Pure validation contracts for ACP `elicitation/create` (`form` / `url`) and
//! `elicitation/complete` payloads (Layer 0, zero I/O).
//!
//! Enforces strict size quotas, safe URL schemes (`https://` or strictly local
//! loopback `http://127.0.0.1|localhost|[::1]`), and forbids requesting secrets,
//! passwords, or OAuth tokens through `form` mode.

use std::net::IpAddr;

use serde_json::Value;
use url::{Host, Url};

use crate::error::CoreError;
use crate::jsonrpc::{MAX_JSON_TRAVERSAL_DEPTH, omit_json_subtree};
use crate::redaction::SharedRedactor;

/// Maximum serialized UTF-8 byte length accepted for an elicitation `requestedSchema`.
const MAX_ELICITATION_SCHEMA_BYTES: usize = 16 * 1024;
/// Maximum number of top-level properties accepted in a `form` elicitation schema.
const MAX_ELICITATION_PROPERTIES: usize = 32;
/// Maximum UTF-8 byte length accepted for an elicitation `message`.
const MAX_ELICITATION_MESSAGE_BYTES: usize = 2_048;

/// Supported ACP elicitation modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElicitationMode {
    /// Structured JSON Schema form rendered by the ACP client.
    Form,
    /// Out-of-band secure browser/URL interaction (`elicitation/complete`).
    Url,
}

impl ElicitationMode {
    /// Stable ACP wire mode identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Form => "form",
            Self::Url => "url",
        }
    }
}

/// Validated metadata extracted from an `elicitation/create` request payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedElicitation {
    /// Validated elicitation mode (`Form` or `Url`).
    pub mode: ElicitationMode,
    /// Optional explicit elicitation identifier (always present for `Url` mode).
    pub elicitation_id: Option<String>,
    /// Validated user-facing prompt message.
    pub message: String,
    /// Validated target URL for `Url` mode.
    pub url: Option<String>,
}

/// Validates an ACP `elicitation/create` `params` JSON object against schema
/// bounds, URL scheme restrictions, and forbidden secret-harvesting field names.
pub fn validate_elicitation_request(params: &Value) -> Result<ValidatedElicitation, CoreError> {
    let Some(obj) = params.as_object() else {
        return Err(CoreError::InvalidConfig(
            "elicitation/create params must be a JSON object".to_owned(),
        ));
    };

    let mode = match obj.get("mode").and_then(Value::as_str) {
        Some("form") => ElicitationMode::Form,
        Some("url") => ElicitationMode::Url,
        Some(other) => {
            return Err(CoreError::InvalidConfig(format!(
                "unsupported elicitation mode '{other}' (expected 'form' or 'url')"
            )));
        }
        None => {
            return Err(CoreError::InvalidConfig(
                "elicitation/create missing string 'mode'".to_owned(),
            ));
        }
    };

    let Some(raw_message) = obj.get("message").and_then(Value::as_str) else {
        return Err(CoreError::InvalidConfig(
            "elicitation/create missing string 'message'".to_owned(),
        ));
    };
    let message = raw_message.trim();
    if message.is_empty() {
        return Err(CoreError::InvalidConfig(
            "elicitation/create 'message' must not be empty".to_owned(),
        ));
    }
    if message.len() > MAX_ELICITATION_MESSAGE_BYTES {
        return Err(CoreError::BudgetExceeded {
            requested: message.len(),
            limit: MAX_ELICITATION_MESSAGE_BYTES,
        });
    }

    match mode {
        ElicitationMode::Form => {
            let Some(schema) = obj.get("requestedSchema") else {
                return Err(CoreError::InvalidConfig(
                    "form elicitation missing 'requestedSchema'".to_owned(),
                ));
            };
            validate_form_schema(schema)?;
            let elicitation_id = obj
                .get("elicitationId")
                .and_then(Value::as_str)
                .map(validate_elicitation_id)
                .transpose()?;
            Ok(ValidatedElicitation {
                mode,
                elicitation_id,
                message: message.to_owned(),
                url: None,
            })
        }
        ElicitationMode::Url => {
            let raw_id = obj
                .get("elicitationId")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    CoreError::InvalidConfig(
                        "url elicitation missing string 'elicitationId'".to_owned(),
                    )
                })?;
            let elicitation_id = validate_elicitation_id(raw_id)?;

            let raw_url = obj.get("url").and_then(Value::as_str).ok_or_else(|| {
                CoreError::InvalidConfig("url elicitation missing string 'url'".to_owned())
            })?;
            let validated_url = validate_elicitation_url(raw_url)?;
            Ok(ValidatedElicitation {
                mode,
                elicitation_id: Some(elicitation_id),
                message: message.to_owned(),
                url: Some(validated_url),
            })
        }
    }
}

fn validate_elicitation_id(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(CoreError::InvalidIdentifier {
            kind: "ElicitationId",
            reason: "must be 1..=128 bytes",
        });
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(CoreError::InvalidIdentifier {
            kind: "ElicitationId",
            reason: "contains disallowed characters",
        });
    }
    Ok(trimmed.to_owned())
}

fn validate_form_schema(schema: &Value) -> Result<(), CoreError> {
    let encoded = serde_json::to_string(schema)
        .map_err(|err| CoreError::InvalidConfig(format!("invalid requestedSchema JSON: {err}")))?;
    if encoded.len() > MAX_ELICITATION_SCHEMA_BYTES {
        return Err(CoreError::BudgetExceeded {
            requested: encoded.len(),
            limit: MAX_ELICITATION_SCHEMA_BYTES,
        });
    }

    let Some(obj) = schema.as_object() else {
        return Err(CoreError::InvalidConfig(
            "requestedSchema must be a JSON object".to_owned(),
        ));
    };
    if obj.get("type").and_then(Value::as_str) != Some("object") {
        return Err(CoreError::InvalidConfig(
            "requestedSchema.type must be 'object'".to_owned(),
        ));
    }

    let Some(props) = obj.get("properties").and_then(Value::as_object) else {
        return Err(CoreError::InvalidConfig(
            "requestedSchema must define a 'properties' object".to_owned(),
        ));
    };
    if props.is_empty() {
        return Err(CoreError::InvalidConfig(
            "requestedSchema.properties must contain at least one field".to_owned(),
        ));
    }
    if props.len() > MAX_ELICITATION_PROPERTIES {
        return Err(CoreError::BudgetExceeded {
            requested: props.len(),
            limit: MAX_ELICITATION_PROPERTIES,
        });
    }

    for (field_name, field_schema) in props {
        if is_forbidden_secret_field(field_name) {
            return Err(CoreError::PermissionDenied(format!(
                "form elicitation may not request sensitive credential field '{field_name}'; use out-of-band 'url' mode instead"
            )));
        }
        let Some(field_obj) = field_schema.as_object() else {
            return Err(CoreError::InvalidConfig(format!(
                "form elicitation property '{field_name}' must be a JSON Schema object"
            )));
        };
        let Some(prop_type) = field_obj.get("type").and_then(Value::as_str) else {
            return Err(CoreError::InvalidConfig(format!(
                "form elicitation property '{field_name}' must declare a primitive 'type'"
            )));
        };
        if !matches!(prop_type, "string" | "number" | "integer" | "boolean") {
            return Err(CoreError::InvalidConfig(format!(
                "form elicitation property '{field_name}' uses non-primitive type '{prop_type}' (only string, number, integer, boolean are allowed)"
            )));
        }
        if let Some(format_val) = field_obj.get("format").and_then(Value::as_str)
            && format_val.eq_ignore_ascii_case("password")
        {
            return Err(CoreError::PermissionDenied(format!(
                "form elicitation field '{field_name}' uses forbidden format 'password'"
            )));
        }
        for meta_key in ["title", "description"] {
            if let Some(text) = field_obj.get(meta_key).and_then(Value::as_str)
                && is_forbidden_secret_text(text)
            {
                return Err(CoreError::PermissionDenied(format!(
                    "form elicitation field '{field_name}' appears to request credentials or secrets via '{meta_key}'"
                )));
            }
        }
    }

    Ok(())
}

/// Redacts registered secrets across user-visible fields of an `elicitation/create`
/// JSON `params` object, including `message`, `requestedSchema` metadata
/// (`title`, `description`, `default`, string `enum`/`examples`), and `url` query
/// parameter values.
pub fn redact_elicitation_params(params: &mut Value, redactor: &SharedRedactor) {
    let snap = redactor.snapshot();
    let Some(obj) = params.as_object_mut() else {
        return;
    };
    if let Some(Value::String(msg)) = obj.get_mut("message") {
        *msg = snap.redact(msg);
    }
    if let Some(schema) = obj.get_mut("requestedSchema") {
        redact_schema_value(schema, &snap, MAX_JSON_TRAVERSAL_DEPTH);
    }
    if let Some(Value::String(raw_url)) = obj.get_mut("url") {
        *raw_url = redact_url_query_and_text(raw_url, &snap);
    }
}

/// Traverses schema metadata with a budget of [`MAX_JSON_TRAVERSAL_DEPTH`] JSON levels.
/// Recursing into a child spends one level. Visiting an item directly under
/// `enum` or `examples` spends two. At zero, the subtree is omitted.
fn redact_schema_value(
    value: &mut Value,
    redactor: &crate::redaction::SecretRedactor,
    remaining: usize,
) {
    if remaining == 0 {
        omit_json_subtree(value);
        return;
    }
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if matches!(k.as_str(), "title" | "description" | "default") {
                    if let Value::String(s) = v {
                        *s = redactor.redact(s);
                    } else {
                        redact_schema_value(v, redactor, remaining - 1);
                    }
                } else if matches!(k.as_str(), "enum" | "examples") {
                    if remaining > 2
                        && let Value::Array(items) = v
                    {
                        for item in items {
                            if let Value::String(s) = item {
                                *s = redactor.redact(s);
                            } else {
                                redact_schema_value(item, redactor, remaining - 2);
                            }
                        }
                    } else {
                        redact_schema_value(v, redactor, remaining - 1);
                    }
                } else {
                    redact_schema_value(v, redactor, remaining - 1);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_schema_value(item, redactor, remaining - 1);
            }
        }
        _ => {}
    }
}

fn redact_url_query_and_text(raw_url: &str, redactor: &crate::redaction::SecretRedactor) -> String {
    let Ok(mut parsed) = Url::parse(raw_url) else {
        return redactor.redact(raw_url);
    };
    if parsed.query().is_some() {
        let pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| (redactor.redact(&k), redactor.redact(&v)))
            .collect();
        parsed.query_pairs_mut().clear().extend_pairs(pairs);
    }
    if let Some(fragment) = parsed.fragment() {
        let redacted_frag = redactor.redact(fragment);
        parsed.set_fragment(Some(&redacted_frag));
    }
    redactor.redact(parsed.as_str())
}

/// Validates that an out-of-band `url` elicitation uses `https://` or strictly
/// loopback `http://` (`127.0.0.1`, `::1`, `localhost`) with no embedded
/// `username:password@` credentials.
fn validate_elicitation_url(raw_url: &str) -> Result<String, CoreError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > 2_048 {
        return Err(CoreError::InvalidConfig(
            "elicitation URL must be 1..=2048 bytes".to_owned(),
        ));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|err| CoreError::InvalidConfig(format!("invalid elicitation URL: {err}")))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CoreError::PermissionDenied(
            "elicitation URL must not embed userinfo credentials".to_owned(),
        ));
    }

    match parsed.scheme() {
        "https" => {
            if parsed.host().is_none() {
                return Err(CoreError::InvalidConfig(
                    "https elicitation URL missing host".to_owned(),
                ));
            }
            Ok(parsed.to_string())
        }
        "http" => {
            let is_loopback = match parsed.host() {
                Some(Host::Ipv4(ip)) => IpAddr::V4(ip).is_loopback(),
                Some(Host::Ipv6(ip)) => IpAddr::V6(ip).is_loopback(),
                Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
                None => false,
            };
            if !is_loopback {
                return Err(CoreError::PermissionDenied(
                    "plain http:// elicitation URLs are restricted to loopback (127.0.0.1, ::1, localhost)"
                        .to_owned(),
                ));
            }
            Ok(parsed.to_string())
        }
        other => Err(CoreError::PermissionDenied(format!(
            "disallowed elicitation URL scheme '{other}' (only https or loopback http allowed)"
        ))),
    }
}

fn is_forbidden_secret_field(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const FORBIDDEN_SUBSTRINGS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "passcode",
        "secret",
        "token",
        "api_key",
        "api-key",
        "apikey",
        "access_key",
        "access-key",
        "private_key",
        "private-key",
        "ssh_key",
        "ssh-key",
        "oauth",
        "credential",
        "bearer",
        "cookie",
        "authorization",
        "totp",
    ];
    if FORBIDDEN_SUBSTRINGS.iter().any(|kw| lower.contains(kw)) {
        return true;
    }
    const FORBIDDEN_SEGMENTS: &[&str] = &["pwd", "otp", "pin", "mfa", "cvv", "ssn"];
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|seg| FORBIDDEN_SEGMENTS.contains(&seg))
}

fn is_forbidden_secret_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    const FORBIDDEN: &[&str] = &[
        "api key",
        "api_key",
        "api-key",
        "oauth token",
        "access token",
        "bearer token",
        "private key",
        "password",
        "passphrase",
        "passcode",
        "client secret",
        "one-time password",
        "mfa code",
        "otp code",
        "pin code",
    ];
    FORBIDDEN.iter().any(|kw| lower.contains(kw))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn elicitation_redaction_truncates_deep_schema() {
        let nested = (0..200).fold(json!({"description": "deep-secret"}), |child, _| {
            Value::Array(vec![child])
        });
        let mut params = json!({"requestedSchema": nested});
        redact_elicitation_params(&mut params, &SharedRedactor::default());
        let mut schema = params["requestedSchema"].take();
        for _ in 0..MAX_JSON_TRAVERSAL_DEPTH {
            schema = schema[0].take();
        }
        assert!(schema.is_null());
    }

    #[test]
    fn validates_safe_form_and_url_elicitations() -> Result<(), Box<dyn std::error::Error>> {
        let form = validate_elicitation_request(&json!({
            "mode": "form",
            "message": "Configure workspace trust options",
            "requestedSchema": {
                "type": "object",
                "properties": {
                    "scope": {
                        "type": "string",
                        "title": "Trust Scope",
                        "enum": ["session", "persistent", "deny"]
                    },
                    "enable_mcp": {
                        "type": "boolean",
                        "title": "Enable local MCP servers"
                    }
                },
                "required": ["scope"]
            }
        }))?;
        assert_eq!(form.mode, ElicitationMode::Form);

        let local_url = validate_elicitation_request(&json!({
            "mode": "url",
            "elicitationId": "mcphub-auth-1",
            "url": "http://127.0.0.1:8080/login",
            "message": "Authenticate with your local MCPHub portal"
        }))?;
        assert_eq!(local_url.mode, ElicitationMode::Url);
        assert_eq!(local_url.elicitation_id.as_deref(), Some("mcphub-auth-1"));

        let https_url = validate_elicitation_request(&json!({
            "mode": "url",
            "elicitationId": "ext-portal-2",
            "url": "https://portal.example.com/authorize?id=1",
            "message": "Open external authorization portal"
        }))?;
        assert_eq!(https_url.mode, ElicitationMode::Url);
        Ok(())
    }

    #[test]
    fn rejects_secret_fields_oversized_schemas_and_unsafe_urls() {
        // Forbidden secret field name in form mode.
        assert!(
            validate_elicitation_request(&json!({
                "mode": "form",
                "message": "Provide credentials",
                "requestedSchema": {
                    "type": "object",
                    "properties": {
                        "api_key": { "type": "string", "title": "Key" }
                    }
                }
            }))
            .is_err()
        );

        // Forbidden password format or secret wording in description.
        assert!(
            validate_elicitation_request(&json!({
                "mode": "form",
                "message": "Enter value",
                "requestedSchema": {
                    "type": "object",
                    "properties": {
                        "input": { "type": "string", "format": "password" }
                    }
                }
            }))
            .is_err()
        );
        assert!(
            validate_elicitation_request(&json!({
                "mode": "form",
                "message": "Enter value",
                "requestedSchema": {
                    "type": "object",
                    "properties": {
                        "value": { "type": "string", "description": "Paste your OAuth token here" }
                    }
                }
            }))
            .is_err()
        );

        // Oversized schema (> 16 KiB).
        let huge = "a".repeat(MAX_ELICITATION_SCHEMA_BYTES + 100);
        assert!(
            validate_elicitation_request(&json!({
                "mode": "form",
                "message": "Oversized",
                "requestedSchema": {
                    "type": "object",
                    "properties": {
                        "note": { "type": "string", "description": huge }
                    }
                }
            }))
            .is_err()
        );

        // Disallowed URL schemes, non-loopback http, and embedded userinfo.
        for bad_url in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "http://example.com/auth",
            "https://user:pass@example.com/auth",
        ] {
            assert!(
                validate_elicitation_request(&json!({
                    "mode": "url",
                    "elicitationId": "bad-1",
                    "url": bad_url,
                    "message": "Click link"
                }))
                .is_err(),
                "expected '{bad_url}' to be rejected"
            );
        }
    }

    #[test]
    fn stage2_elicitation_rejects_non_primitives_expanded_secrets_and_redacts_schema_and_url() {
        // Non-primitive object/array properties are rejected.
        assert!(
            validate_elicitation_request(&json!({
                "mode": "form",
                "message": "Nested form",
                "requestedSchema": {
                    "type": "object",
                    "properties": {
                        "nested": { "type": "object", "properties": {} }
                    }
                }
            }))
            .is_err()
        );

        // Expanded secret denylist catches api-key, pwd, otp, pin, mfa while allowing "mapping".
        for bad_field in [
            "user_api-key",
            "account_pwd",
            "login_otp",
            "card_pin",
            "mfa",
        ] {
            assert!(
                validate_elicitation_request(&json!({
                    "mode": "form",
                    "message": "Confirm",
                    "requestedSchema": {
                        "type": "object",
                        "properties": {
                            bad_field: { "type": "string", "title": "Value" }
                        }
                    }
                }))
                .is_err(),
                "expected '{bad_field}' to be blocked"
            );
        }
        assert!(
            validate_elicitation_request(&json!({
                "mode": "form",
                "message": "Confirm",
                "requestedSchema": {
                    "type": "object",
                    "properties": {
                        "mapping": { "type": "string", "title": "Path mapping" }
                    }
                }
            }))
            .is_ok()
        );

        // Redact secrets inside message, requestedSchema metadata, and url query parameters.
        let shared = SharedRedactor::default();
        shared.register(secrecy::SecretString::from("SECRET_VAL_4242".to_owned()));
        let mut form_params = json!({
            "mode": "form",
            "message": "Using SECRET_VAL_4242",
            "requestedSchema": {
                "type": "object",
                "properties": {
                    "env": {
                        "type": "string",
                        "title": "Env SECRET_VAL_4242",
                        "description": "Desc SECRET_VAL_4242",
                        "default": "SECRET_VAL_4242",
                        "enum": ["prod", "SECRET_VAL_4242"]
                    }
                }
            }
        });
        redact_elicitation_params(&mut form_params, &shared);
        assert!(!form_params.to_string().contains("SECRET_VAL_4242"));

        let mut url_params = json!({
            "mode": "url",
            "elicitationId": "auth-1",
            "message": "Open link",
            "url": "https://auth.example.com/cb?state=SECRET_VAL_4242#SECRET_VAL_4242"
        });
        redact_elicitation_params(&mut url_params, &shared);
        assert!(!url_params.to_string().contains("SECRET_VAL_4242"));
    }
}
