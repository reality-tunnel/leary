use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

pub(crate) const PROTOCOL_VERSION: &str = "2026-07-28";
pub(crate) const TASKS_EXTENSION_ID: &str = "io.modelcontextprotocol/tasks";
pub(crate) const EVENTS_EXTENSION_ID: &str = "io.modelcontextprotocol/events";
pub(crate) const SERVER_INFO_META_KEY: &str = "io.modelcontextprotocol/serverInfo";
pub(crate) const CLIENT_CAPABILITIES_META_KEY: &str = "io.modelcontextprotocol/clientCapabilities";

pub(crate) const SUBSCRIPTION_ID_META_KEY: &str = "io.modelcontextprotocol/subscriptionId";

pub(crate) const ERR_MISSING_CLIENT_CAPABILITY: i64 = -32021;
pub(crate) const ERR_NOT_FOUND: i64 = -32023;
pub(crate) const ERR_FORBIDDEN: i64 = -32024;
pub(crate) const ERR_RESOURCE_EXHAUSTED: i64 = -32025;
pub(crate) const ERR_UNSUPPORTED: i64 = -32026;
pub(crate) const ERR_CALLBACK_ENDPOINT_ERROR: i64 = -32027;
pub(crate) const ERR_INVALID_REQUEST: i64 = -32600;
pub(crate) const ERR_METHOD_NOT_FOUND: i64 = -32601;
pub(crate) const ERR_INVALID_PARAMS: i64 = -32602;
pub(crate) const ERR_INTERNAL: i64 = -32603;

#[derive(Debug, Clone)]
pub(crate) enum IncomingMessage {
    Request {
        id: Value,
        method: String,
        params: Option<Value>,
    },
    Notification,
}

pub(crate) fn parse_incoming_message(raw: Value) -> Result<IncomingMessage, &'static str> {
    let Value::Object(mut obj) = raw else {
        return Err("invalid JSON-RPC request");
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err("jsonrpc version must be 2.0");
    }
    let Some(method) = obj.remove("method").and_then(|v| match v {
        Value::String(s) => Some(s),
        _ => None,
    }) else {
        return Err("invalid JSON-RPC request");
    };
    let params = obj.remove("params");
    match obj.remove("id") {
        None => Ok(IncomingMessage::Notification),
        Some(Value::String(s)) => Ok(IncomingMessage::Request {
            id: Value::String(s),
            method,
            params,
        }),
        Some(Value::Number(n)) => Ok(IncomingMessage::Request {
            id: Value::Number(n),
            method,
            params,
        }),
        Some(_) => Err("JSON-RPC request requires a string or number id"),
    }
}

pub(crate) fn json_rpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

pub(crate) fn json_rpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        },
    })
}

pub(crate) fn json_rpc_error_with_data(
    id: Value,
    code: i64,
    message: impl Into<String>,
    data: Value,
) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
            "data": data,
        },
    })
}

pub(crate) fn error_object(code: i64, message: impl Into<String>) -> Value {
    json!({
        "code": code,
        "message": message.into(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ClientCapabilities {
    pub(crate) tasks: bool,
    pub(crate) elicitation: bool,
}

impl ClientCapabilities {
    pub(crate) fn from_params(params: Option<&Value>) -> Self {
        let Some(caps) = params
            .and_then(|p| p.get("_meta"))
            .and_then(|m| m.get(CLIENT_CAPABILITIES_META_KEY))
            .and_then(Value::as_object)
        else {
            return Self::default();
        };
        let tasks = caps
            .get("extensions")
            .and_then(Value::as_object)
            .is_some_and(|ext| ext.contains_key(TASKS_EXTENSION_ID));
        let elicitation = caps.contains_key("elicitation");
        Self { tasks, elicitation }
    }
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

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Working => "working",
            Self::InputRequired => "input_required",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ToolWire {
    pub(crate) name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) description: Option<String>,
    pub(crate) input_schema: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventDeliveryMode {
    Poll,
    Push,
    Webhook,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookErrorCategory {
    ConnectionRefused,
    Timeout,
    TlsError,
    #[serde(rename = "http_4xx")]
    Http4xx,
    #[serde(rename = "http_5xx")]
    Http5xx,
    ChallengeFailed,
}

impl WebhookErrorCategory {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::ConnectionRefused => "connection_refused",
            Self::Timeout => "timeout",
            Self::TlsError => "tls_error",
            Self::Http4xx => "http_4xx",
            Self::Http5xx => "http_5xx",
            Self::ChallengeFailed => "challenge_failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EventWire {
    pub(crate) name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) title: Option<String>,
    pub(crate) description: String,
    pub(crate) delivery: Vec<EventDeliveryMode>,
    pub(crate) input_schema: Value,
    pub(crate) payload_schema: Value,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CallToolParams {
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) arguments: Option<Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GetTaskParams {
    pub(crate) task_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UpdateTaskParams {
    pub(crate) task_id: String,
    pub(crate) input_responses: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CancelTaskParams {
    pub(crate) task_id: String,
}

fn de_some<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PollEventsParams {
    pub(crate) name: String,
    #[serde(default, deserialize_with = "de_some")]
    pub(crate) arguments: Option<Value>,
    #[serde(default)]
    pub(crate) cursor: Option<String>,
    #[serde(default, deserialize_with = "de_some")]
    pub(crate) max_age_ms: Option<u64>,
    #[serde(default, deserialize_with = "de_some")]
    pub(crate) max_events: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StreamEventsParams {
    pub(crate) name: String,
    #[serde(default, deserialize_with = "de_some")]
    pub(crate) arguments: Option<Value>,
    #[serde(default)]
    pub(crate) cursor: Option<String>,
    #[serde(default, deserialize_with = "de_some")]
    pub(crate) max_age_ms: Option<u64>,
    #[serde(default, deserialize_with = "de_some")]
    pub(crate) heartbeat_ms: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WebhookDeliveryParams {
    pub(crate) mode: String,
    pub(crate) url: String,
    pub(crate) secret: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SubscribeEventsParams {
    pub(crate) name: String,
    #[serde(default, deserialize_with = "de_some")]
    pub(crate) arguments: Option<Value>,
    pub(crate) delivery: WebhookDeliveryParams,
    #[serde(default)]
    pub(crate) cursor: Option<String>,
    #[serde(default, deserialize_with = "de_some")]
    pub(crate) max_age_ms: Option<u64>,
    #[serde(default, deserialize_with = "de_some")]
    pub(crate) ttl_ms: Option<Option<u64>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UnsubscribeDeliveryParams {
    pub(crate) url: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UnsubscribeEventsParams {
    pub(crate) name: String,
    #[serde(default, deserialize_with = "de_some")]
    pub(crate) arguments: Option<Value>,
    pub(crate) delivery: UnsubscribeDeliveryParams,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ElicitAction {
    Accept,
    Decline,
    Cancel,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct ElicitResponse {
    pub(crate) action: ElicitAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) content: Option<Value>,
}

pub(crate) fn discover_result(
    server_name: &str,
    server_version: &str,
    instructions: Option<&str>,
    has_events: bool,
) -> Value {
    let mut extensions = Map::new();
    extensions.insert(TASKS_EXTENSION_ID.to_owned(), json!({}));
    if has_events {
        extensions.insert(EVENTS_EXTENSION_ID.to_owned(), json!({}));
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

pub(crate) fn call_tool_result(value: Value, is_error: bool) -> Value {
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

pub(crate) fn task_ack_result() -> Value {
    json!({ "resultType": "complete" })
}

pub(crate) fn event_active_notification(
    subscription_id: &Value,
    cursor: Option<&str>,
    truncated: bool,
    heartbeat_ms: u64,
) -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "notifications/events/active",
        "params": {
            "cursor": cursor,
            "truncated": truncated,
            "heartbeatMs": heartbeat_ms,
            "_meta": {
                SUBSCRIPTION_ID_META_KEY: subscription_id,
            },
        },
    })
}

pub(crate) fn event_occurrence_notification(
    subscription_id: &Value,
    event: &crate::store::EventRecord,
    cursor: Option<&str>,
) -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "notifications/events/event",
        "params": {
            "eventId": event.event_id,
            "name": event.name,
            "timestamp": event.timestamp,
            "data": event.data,
            "cursor": cursor,
            "_meta": {
                SUBSCRIPTION_ID_META_KEY: subscription_id,
            },
        },
    })
}

pub(crate) fn event_heartbeat_notification(subscription_id: &Value, cursor: Option<&str>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "notifications/events/heartbeat",
        "params": {
            "cursor": cursor,
            "_meta": {
                SUBSCRIPTION_ID_META_KEY: subscription_id,
            },
        },
    })
}

pub(crate) fn event_terminated_notification(
    subscription_id: &Value,
    code: i64,
    message: &str,
    data: Option<Value>,
) -> Value {
    let mut err = Map::new();
    err.insert("code".to_owned(), json!(code));
    err.insert("message".to_owned(), json!(message));
    if let Some(d) = data {
        err.insert("data".to_owned(), d);
    }
    json!({
        "jsonrpc": "2.0",
        "method": "notifications/events/terminated",
        "params": {
            "error": Value::Object(err),
            "_meta": {
                SUBSCRIPTION_ID_META_KEY: subscription_id,
            },
        },
    })
}

pub(crate) fn event_stream_result(subscription_id: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": subscription_id,
        "result": {
            "resultType": "complete",
            "_meta": {
                SUBSCRIPTION_ID_META_KEY: subscription_id,
            },
        },
    })
}

pub(crate) fn elicit_input_request(message: &str, requested_schema: &Value) -> Value {
    json!({
        "method": "elicitation/create",
        "params": {
            "message": message,
            "requestedSchema": requested_schema,
        }
    })
}

pub(crate) fn build_validator(
    schema: &Value,
) -> Result<crate::schema::Validator, crate::schema::SchemaError> {
    crate::schema::Validator::compile(schema)
}

pub(crate) fn validate_elicit_schema(schema: &Value) -> bool {
    const ALLOWED_ROOT_KEYS: &[&str] = &[
        "$schema",
        "type",
        "title",
        "description",
        "properties",
        "required",
        "additionalProperties",
    ];
    const ALLOWED_SCHEMAS: &[&str] = &[
        "https://json-schema.org/draft/2020-12/schema",
        "https://json-schema.org/draft/2019-09/schema",
        "http://json-schema.org/draft-07/schema#",
        "http://json-schema.org/draft-07/schema",
        "https://json-schema.org/draft-07/schema#",
        "https://json-schema.org/draft-07/schema",
    ];
    const MAX_ELICIT_PROPERTIES: usize = 64;
    let Some(obj) = schema.as_object() else {
        return false;
    };
    if obj.get("type").and_then(Value::as_str) != Some("object") {
        return false;
    }
    if obj.keys().any(|k| !ALLOWED_ROOT_KEYS.contains(&k.as_str())) {
        return false;
    }
    if !validate_string_annotations(obj) {
        return false;
    }
    if let Some(meta) = obj.get("$schema")
        && !meta.as_str().is_some_and(|s| ALLOWED_SCHEMAS.contains(&s))
    {
        return false;
    }
    if let Some(ap) = obj.get("additionalProperties")
        && !ap.is_boolean()
    {
        return false;
    }
    let Some(props) = obj.get("properties").and_then(Value::as_object) else {
        return false;
    };
    if props.len() > MAX_ELICIT_PROPERTIES {
        return false;
    }
    for prop in props.values() {
        if !validate_elicit_property(prop) {
            return false;
        }
    }
    build_validator(schema).is_ok()
}

fn validate_elicit_property(prop: &Value) -> bool {
    const STRING_KEYS: &[&str] = &[
        "type",
        "title",
        "description",
        "default",
        "minLength",
        "maxLength",
        "pattern",
        "format",
        "enum",
        "oneOf",
    ];
    const NUMBER_KEYS: &[&str] = &[
        "type",
        "title",
        "description",
        "default",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "multipleOf",
    ];
    const BOOLEAN_KEYS: &[&str] = &["type", "title", "description", "default"];
    const ARRAY_KEYS: &[&str] = &[
        "type",
        "title",
        "description",
        "default",
        "items",
        "minItems",
        "maxItems",
        "uniqueItems",
    ];
    const ITEM_KEYS: &[&str] = &["type", "enum", "anyOf", "title", "description"];

    let Some(prop_obj) = prop.as_object() else {
        return false;
    };
    if !validate_string_annotations(prop_obj) {
        return false;
    }
    let Some(ty) = prop_obj.get("type").and_then(Value::as_str) else {
        return false;
    };
    match ty {
        "string" => {
            if prop_obj.keys().any(|k| !STRING_KEYS.contains(&k.as_str())) {
                return false;
            }
            if prop_obj.get("default").is_some_and(|v| !v.is_string()) {
                return false;
            }
            if prop_obj
                .get("pattern")
                .is_some_and(|v| v.as_str().is_none_or(|p| p.len() > 1_024))
            {
                return false;
            }
            if let Some(one_of) = prop_obj.get("oneOf") {
                if prop_obj.contains_key("enum") {
                    return false;
                }
                return validate_const_title_options(one_of);
            }
            if let Some(en) = prop_obj.get("enum") {
                return validate_string_enum(en);
            }
            true
        }
        "number" => {
            prop_obj.keys().all(|k| NUMBER_KEYS.contains(&k.as_str()))
                && prop_obj.get("default").is_none_or(Value::is_number)
        }
        "integer" => {
            prop_obj.keys().all(|k| NUMBER_KEYS.contains(&k.as_str()))
                && prop_obj
                    .get("default")
                    .is_none_or(|v| v.is_i64() || v.is_u64())
        }
        "boolean" => {
            prop_obj.keys().all(|k| BOOLEAN_KEYS.contains(&k.as_str()))
                && prop_obj.get("default").is_none_or(Value::is_boolean)
        }
        "array" => {
            if prop_obj.keys().any(|k| !ARRAY_KEYS.contains(&k.as_str())) {
                return false;
            }
            if prop_obj
                .get("default")
                .is_some_and(|v| !v.as_array().is_some_and(|a| a.iter().all(Value::is_string)))
            {
                return false;
            }
            let Some(items) = prop_obj.get("items").and_then(Value::as_object) else {
                return false;
            };
            if items.keys().any(|k| !ITEM_KEYS.contains(&k.as_str())) {
                return false;
            }
            if !validate_string_annotations(items) {
                return false;
            }
            if items
                .get("type")
                .is_some_and(|t| t.as_str() != Some("string"))
            {
                return false;
            }
            if let Some(any_of) = items.get("anyOf") {
                return !items.contains_key("enum") && validate_const_title_options(any_of);
            }
            if items.get("type").and_then(Value::as_str) == Some("string")
                && let Some(en) = items.get("enum")
            {
                return validate_string_enum(en);
            }
            false
        }
        _ => false,
    }
}

const MAX_ELICIT_OPTIONS: usize = 256;

fn validate_string_annotations(obj: &Map<String, Value>) -> bool {
    ["title", "description", "format"]
        .into_iter()
        .all(|k| obj.get(k).is_none_or(Value::is_string))
}

fn validate_string_enum(value: &Value) -> bool {
    let Some(arr) = value.as_array() else {
        return false;
    };
    !arr.is_empty() && arr.len() <= MAX_ELICIT_OPTIONS && arr.iter().all(Value::is_string)
}

fn validate_const_title_options(value: &Value) -> bool {
    let Some(arr) = value.as_array() else {
        return false;
    };
    !arr.is_empty()
        && arr.len() <= MAX_ELICIT_OPTIONS
        && arr.iter().all(|item| {
            item.as_object().is_some_and(|m| {
                m.get("const").is_some_and(Value::is_string)
                    && m.get("title").is_some_and(Value::is_string)
                    && m.len() == 2
            })
        })
}
