// SPDX-License-Identifier: AGPL-3.0-only

//! Extensible Claude stream-JSON input and output envelopes.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::adapters::native_approval::NativeApproval;

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(super) enum Frame {
    System {
        subtype: String,
        session_id: Option<String>,
    },
    StreamEvent {
        event: Value,
        parent_tool_use_id: Option<String>,
    },
    Assistant {
        message: Message,
        parent_tool_use_id: Option<String>,
        error: Option<String>,
    },
    User {
        message: Message,
        parent_tool_use_id: Option<String>,
    },
    RateLimitEvent,
    Result {
        subtype: String,
        #[serde(default)]
        is_error: bool,
        #[serde(default)]
        usage: Usage,
        #[serde(default)]
        errors: Vec<String>,
        result: Option<String>,
        session_id: String,
        #[serde(rename = "modelUsage", default)]
        model_usage: serde_json::Map<String, Value>,
    },
    ControlRequest {
        request_id: String,
        request: Value,
    },
    ControlResponse {
        response: Response,
    },
    #[serde(other)]
    Unknown,
}

#[derive(Deserialize)]
pub(super) struct Response {
    pub(super) subtype: String,
    pub(super) request_id: String,
    pub(super) response: Option<Value>,
    pub(super) error: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct Message {
    pub(super) id: Option<String>,
    pub(super) model: Option<String>,
    #[serde(default)]
    pub(super) usage: Usage,
    #[serde(default)]
    pub(super) content: Value,
}

#[derive(Clone, Copy, Default, Deserialize)]
pub(super) struct Usage {
    pub(super) input_tokens: Option<u64>,
    pub(super) output_tokens: Option<u64>,
    pub(super) cache_creation_input_tokens: Option<u64>,
    pub(super) cache_read_input_tokens: Option<u64>,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum PermissionMode {
    Manual,
    Plan,
}

#[derive(Serialize)]
#[serde(tag = "subtype", rename_all = "snake_case")]
pub(super) enum Request<'a> {
    Initialize,
    SetModel { model: &'a str },
    SetPermissionMode { mode: PermissionMode },
    Interrupt,
}

pub(super) fn request(id: &str, request: Request<'_>) -> Value {
    json!({"type":"control_request", "request_id":id, "request":request})
}

pub(super) fn deny(id: &str, request: &Value) -> Value {
    let response = if request["subtype"] == "can_use_tool" {
        json!({"subtype":"success", "request_id":id,
            "response":{"behavior":"deny", "message":"Operation denied by kat0-nexus policy."}})
    } else {
        json!({"subtype":"error", "request_id":id, "error":"Unsupported host request"})
    };
    json!({"type":"control_response", "response":response})
}

/// Allows a tool request, consuming the permit that authorizes it.
pub(super) fn allow(id: &str, input: &Value, _admitted: NativeApproval) -> Value {
    allow_input(id, input)
}

/// Allows a call to the session broker, which admits every tool call itself.
pub(super) fn allow_session_broker(id: &str, input: &Value) -> Value {
    allow_input(id, input)
}

fn allow_input(id: &str, input: &Value) -> Value {
    json!({"type":"control_response", "response":{"subtype":"success", "request_id":id,
        "response":{"behavior":"allow", "updatedInput":input}}})
}
