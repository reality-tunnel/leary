use serde_json::{Value, json};

use super::StepOutput;
use crate::mcp::{ERR_MISSING_CLIENT_CAPABILITY, TASKS_EXTENSION_ID, json_rpc_error_with_data};
use crate::vm::VmError;

const MAX_ERROR_MESSAGE_CHARS: usize = 512;

pub(super) fn rejected(code: &str, message: &str) -> StepOutput {
    StepOutput::done(json!({ "ok": false, "code": code, "error": message }))
}

pub(super) fn missing_capabilities_error(
    id: Value,
    need_tasks: bool,
    need_elicitation: bool,
) -> Value {
    let mut required = serde_json::Map::new();
    if need_tasks {
        required.insert("extensions".to_owned(), json!({ TASKS_EXTENSION_ID: {} }));
    }
    if need_elicitation {
        required.insert("elicitation".to_owned(), json!({}));
    }
    json_rpc_error_with_data(
        id,
        ERR_MISSING_CLIENT_CAPABILITY,
        "missing required client capability",
        json!({ "requiredCapabilities": Value::Object(required) }),
    )
}

pub(super) fn value_to_message(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

pub(super) fn sanitize_vm_error(err: &VmError) -> String {
    match err {
        VmError::Compile(_) => "workflow failed to compile".to_owned(),
        VmError::Limit(msg) | VmError::LabelPolicy(msg) => msg.clone(),
        VmError::SnapshotTooLarge { .. } => "workflow snapshot exceeded size limit".to_owned(),
        VmError::Snapshot(_) => "workflow snapshot could not be saved or restored".to_owned(),
        VmError::Runtime(_) => "workflow runtime error".to_owned(),
    }
}

pub(super) fn sanitize_error(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(MAX_ERROR_MESSAGE_CHARS)
        .collect();
    if cleaned.is_empty() {
        "internal error".to_owned()
    } else {
        cleaned
    }
}
