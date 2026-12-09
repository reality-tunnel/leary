use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

pub const PROTOCOL_VERSION: &str = "2026-07-28";
pub const TASKS_EXTENSION_ID: &str = "io.modelcontextprotocol/tasks";
pub const EVENTS_EXTENSION_ID: &str = "io.modelcontextprotocol/events";
pub const SERVER_INFO_META_KEY: &str = "io.modelcontextprotocol/serverInfo";

pub const ERR_INVALID_REQUEST: i64 = -32600;
pub const ERR_METHOD_NOT_FOUND: i64 = -32601;
pub const ERR_INVALID_PARAMS: i64 = -32602;
pub const ERR_INTERNAL: i64 = -32603;

#[derive(Debug, Clone, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Option<Value>,
}

pub fn json_rpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

pub fn json_rpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        },
    })
}

pub fn error_object(code: i64, message: impl Into<String>) -> Value {
    json!({
        "code": code,
        "message": message.into(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Working,
    InputRequired,
    Completed,
    Failed,
    Cancelled,
}

impl TaskStatus {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolWire {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub input_schema: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventWire {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub input_schema: Value,
    pub payload_schema: Value,
    pub delivery_modes: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallToolParams {
    pub name: String,
    #[serde(default)]
    pub arguments: Option<Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetTaskParams {
    pub task_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateTaskParams {
    pub task_id: String,
    pub input_responses: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelTaskParams {
    pub task_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PollEventsParams {
    pub name: String,
    #[serde(default)]
    pub arguments: Option<Value>,
    #[serde(default)]
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ElicitAction {
    Accept,
    Decline,
    Cancel,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ElicitResponse {
    pub action: ElicitAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<Value>,
}

pub fn discover_result(
    server_name: &str,
    server_version: &str,
    instructions: Option<&str>,
    has_events: bool,
) -> Value {
    let mut extensions = Map::new();
    extensions.insert(TASKS_EXTENSION_ID.to_owned(), json!({}));
    if has_events {
        extensions.insert(
            EVENTS_EXTENSION_ID.to_owned(),
            json!({ "deliveryModes": ["poll"] }),
        );
    }

    let mut result = Map::new();
    result.insert("resultType".to_owned(), json!("complete"));
    result.insert("supportedVersions".to_owned(), json!([PROTOCOL_VERSION]));
    result.insert(
        "capabilities".to_owned(),
        json!({
            "tools": {},
            "extensions": Value::Object(extensions),
        }),
    );
    if let Some(inst) = instructions {
        result.insert("instructions".to_owned(), json!(inst));
    }
    result.insert("ttlMs".to_owned(), json!(60_000));
    result.insert("cacheScope".to_owned(), json!("private"));
    result.insert(
        "_meta".to_owned(),
        json!({
            SERVER_INFO_META_KEY: {
                "name": server_name,
                "version": server_version,
            }
        }),
    );
    Value::Object(result)
}

pub fn call_tool_result(value: Value, is_error: bool) -> Value {
    let text = match &value {
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_default(),
    };
    let mut result = Map::new();
    result.insert("resultType".to_owned(), json!("complete"));
    result.insert(
        "content".to_owned(),
        json!([{ "type": "text", "text": text }]),
    );
    if !is_error && value.is_object() {
        result.insert("structuredContent".to_owned(), value);
    }
    result.insert("isError".to_owned(), json!(is_error));
    Value::Object(result)
}

pub fn task_ack_result() -> Value {
    json!({ "resultType": "complete" })
}

pub fn elicit_input_request(message: &str, requested_schema: &Value) -> Value {
    json!({
        "method": "elicitation/create",
        "params": {
            "message": message,
            "requestedSchema": requested_schema,
        }
    })
}
