// SPDX-License-Identifier: AGPL-3.0-only

//! Pure JSON-RPC 2.0 frame types, error codes, and serialization helpers.
//!
//! This module contains zero async or I/O dependencies so both `kat0-nexus-acp`
//! and `kat0-nexus-runtimes` share a single Layer-0 framing contract without
//! coupling ACP protocol dispatch to subprocess transport internals.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Maximum JSON depth visited by redaction and sanitization code.
pub const MAX_JSON_TRAVERSAL_DEPTH: usize = 64;

/// Replaces a subtree with null, disposing of its children without recursive drops.
pub fn omit_json_subtree(value: &mut Value) {
    let mut pending = vec![std::mem::take(value)];
    while let Some(node) = pending.pop() {
        match node {
            Value::Object(map) => pending.extend(map.into_values()),
            Value::Array(items) => pending.extend(items),
            _ => {}
        }
    }
}

/// Transforms string values and omits subtrees beyond the traversal limit.
pub fn map_json_strings(value: &mut Value, transform: impl Fn(&str) -> String) {
    fn visit(value: &mut Value, remaining: usize, transform: &impl Fn(&str) -> String) {
        if remaining == 0 {
            omit_json_subtree(value);
            return;
        }
        match value {
            Value::String(text) => *text = transform(text),
            Value::Array(items) => {
                for item in items {
                    visit(item, remaining - 1, transform);
                }
            }
            Value::Object(map) => {
                for item in map.values_mut() {
                    visit(item, remaining - 1, transform);
                }
            }
            _ => {}
        }
    }
    visit(value, MAX_JSON_TRAVERSAL_DEPTH, &transform);
}

/// Standard JSON-RPC 2.0 parse error code.
pub(crate) const ERR_PARSE: i64 = -32700;
/// Standard JSON-RPC 2.0 invalid request error code.
pub(crate) const ERR_INVALID_REQUEST: i64 = -32600;
/// Standard JSON-RPC 2.0 method not found error code.
pub const ERR_METHOD_NOT_FOUND: i64 = -32601;
/// Standard JSON-RPC 2.0 invalid params error code.
pub const ERR_INVALID_PARAMS: i64 = -32602;
/// Standard JSON-RPC 2.0 internal error code.
pub const ERR_INTERNAL: i64 = -32603;

/// Structured JSON-RPC 2.0 error payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcError {
    /// Numeric JSON-RPC error code.
    pub code: i64,
    /// Human-readable error message (never contains secrets).
    pub message: String,
    /// Optional structured error details.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcError {
    /// Creates a new JSON-RPC error without extra data.
    #[must_use]
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    /// Attaches optional structured error details to this JSON-RPC error.
    #[must_use]
    pub fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }
}

/// Decoded inbound JSON-RPC 2.0 frame.
#[derive(Debug, Clone, PartialEq)]
pub enum InboundFrame {
    /// Request expecting a response carrying the same `id`.
    Request {
        /// Request identifier (`string` or `number`).
        id: Value,
        /// JSON-RPC method name.
        method: String,
        /// Optional request parameters (defaults to `{}` when omitted).
        params: Value,
    },
    /// One-way notification (no `id` field).
    Notification {
        /// JSON-RPC notification method name.
        method: String,
        /// Optional notification parameters.
        params: Value,
    },
    /// Response to an outbound request.
    Response {
        /// Matching request identifier.
        id: Value,
        /// Successful result payload, if any.
        result: Option<Value>,
        /// Error payload, if the request failed.
        error: Option<JsonRpcError>,
    },
}

/// Parses a single JSON-RPC 2.0 line into a typed [`InboundFrame`].
pub fn parse_frame(line: &str) -> Result<InboundFrame, JsonRpcError> {
    let raw: Value = serde_json::from_str(line)
        .map_err(|err| JsonRpcError::new(ERR_PARSE, format!("malformed JSON: {err}")))?;
    let Some(obj) = raw.as_object() else {
        return Err(JsonRpcError::new(
            ERR_INVALID_REQUEST,
            "JSON-RPC frame must be an object",
        ));
    };

    if let Some(method_val) = obj.get("method") {
        let Some(method) = method_val.as_str() else {
            return Err(JsonRpcError::new(
                ERR_INVALID_REQUEST,
                "JSON-RPC method must be a string",
            ));
        };
        let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));
        if let Some(id) = obj.get("id") {
            Ok(InboundFrame::Request {
                id: id.clone(),
                method: method.to_owned(),
                params,
            })
        } else {
            Ok(InboundFrame::Notification {
                method: method.to_owned(),
                params,
            })
        }
    } else if let Some(id) = obj.get("id") {
        let error = match obj.get("error") {
            Some(err_val) if !err_val.is_null() => Some(
                serde_json::from_value::<JsonRpcError>(err_val.clone()).map_err(|err| {
                    JsonRpcError::new(ERR_INVALID_REQUEST, format!("invalid error object: {err}"))
                })?,
            ),
            _ => None,
        };
        let result = obj.get("result").cloned();
        Ok(InboundFrame::Response {
            id: id.clone(),
            result,
            error,
        })
    } else {
        Err(JsonRpcError::new(
            ERR_INVALID_REQUEST,
            "JSON-RPC frame must contain either 'method' or 'id'",
        ))
    }
}

/// Builds a JSON-RPC 2.0 success response object.
#[must_use]
pub fn build_response_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

/// Builds a JSON-RPC 2.0 error response object.
#[must_use]
pub fn build_response_err(id: Value, error: &JsonRpcError) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": error,
    })
}

/// Builds a JSON-RPC 2.0 notification object.
#[must_use]
pub fn build_notification(method: &str, params: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": method,
        "params": params,
    })
}

/// Builds a JSON-RPC 2.0 request object.
#[must_use]
pub fn build_request(id: u64, method: &str, params: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_frame_decodes_request_notification_response_and_rejects_malformed()
    -> Result<(), Box<dyn std::error::Error>> {
        let req = parse_frame(r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{"ok":true}}"#)
            .map_err(|e| e.message)?;
        assert!(matches!(req, InboundFrame::Request { method, .. } if method == "ping"));

        let notif =
            parse_frame(r#"{"jsonrpc":"2.0","method":"session/update"}"#).map_err(|e| e.message)?;
        assert!(
            matches!(notif, InboundFrame::Notification { method, .. } if method == "session/update")
        );

        let resp = parse_frame(r#"{"jsonrpc":"2.0","id":2,"result":{"ok":true}}"#)
            .map_err(|e| e.message)?;
        assert!(matches!(
            resp,
            InboundFrame::Response {
                result: Some(_),
                error: None,
                ..
            }
        ));

        assert!(matches!(parse_frame("{bad"), Err(e) if e.code == ERR_PARSE));
        assert!(matches!(parse_frame("[]"), Err(e) if e.code == ERR_INVALID_REQUEST));
        Ok(())
    }
}
