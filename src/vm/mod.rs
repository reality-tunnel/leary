mod labels;
mod nesting;
mod prelude;
mod preparer;
mod session;
#[cfg(test)]
mod tests;

pub(crate) use preparer::{PreparedWorkflow, prepare_workflow};
pub(crate) use session::WorkflowSession;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VmLimits {
    #[serde(default = "default_max_steps")]
    pub max_steps: u64,
    #[serde(default = "default_max_heap_bytes")]
    pub max_heap_bytes: u64,
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: usize,
    #[serde(default = "default_max_snapshot_bytes")]
    pub max_snapshot_bytes: usize,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_max_steps() -> u64 {
    250_000
}

fn default_max_heap_bytes() -> u64 {
    16 * 1024 * 1024
}

fn default_max_output_bytes() -> usize {
    256 * 1024
}

fn default_max_snapshot_bytes() -> usize {
    512 * 1024
}

fn default_timeout_ms() -> u64 {
    5_000
}

impl Default for VmLimits {
    fn default() -> Self {
        Self {
            max_steps: default_max_steps(),
            max_heap_bytes: default_max_heap_bytes(),
            max_output_bytes: default_max_output_bytes(),
            max_snapshot_bytes: default_max_snapshot_bytes(),
            timeout_ms: default_timeout_ms(),
        }
    }
}

impl VmLimits {
    pub fn validate(&self) -> Result<(), String> {
        if self.max_steps == 0 {
            return Err("limits.maxSteps must be >= 1".to_owned());
        }
        if self.max_heap_bytes == 0 {
            return Err("limits.maxHeapBytes must be >= 1".to_owned());
        }
        if self.max_output_bytes == 0 {
            return Err("limits.maxOutputBytes must be >= 1".to_owned());
        }
        if self.max_snapshot_bytes == 0 {
            return Err("limits.maxSnapshotBytes must be >= 1".to_owned());
        }
        if self.timeout_ms == 0 {
            return Err("limits.timeoutMs must be >= 1".to_owned());
        }
        Ok(())
    }

    pub fn max_snapshot_base64_len(&self) -> usize {
        self.max_snapshot_bytes.div_ceil(3).saturating_mul(4)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum VmTurn {
    Done {
        value: Value,
    },
    Error {
        message: String,
    },
    Call {
        name: String,
        args: Value,
    },
    Elicit {
        message: String,
        #[serde(rename = "requestedSchema")]
        requested_schema: Value,
    },
    WaitEvent {
        #[serde(rename = "eventName")]
        event_name: String,
        filter: Option<Value>,
    },
    EmitEvent {
        #[serde(rename = "eventName")]
        event_name: String,
        payload: Value,
    },
}

impl VmTurn {
    fn from_value(value: Value) -> Result<Self, &'static str> {
        let Value::Object(mut obj) = value else {
            return Err("expected object");
        };
        let Some(Value::String(status)) = obj.remove("status") else {
            return Err("missing string `status`");
        };
        let take_str = |m: &mut serde_json::Map<String, Value>, k: &str| match m.remove(k) {
            Some(Value::String(s)) => Ok(s),
            _ => Err("missing or invalid string field"),
        };
        match status.as_str() {
            "done" => Ok(Self::Done {
                value: obj.remove("value").ok_or("missing `value`")?,
            }),
            "error" => Ok(Self::Error {
                message: take_str(&mut obj, "message")?,
            }),
            "call" => Ok(Self::Call {
                name: take_str(&mut obj, "name")?,
                args: obj.remove("args").unwrap_or(Value::Null),
            }),
            "elicit" => Ok(Self::Elicit {
                message: take_str(&mut obj, "message")?,
                requested_schema: obj
                    .remove("requestedSchema")
                    .ok_or("missing `requestedSchema`")?,
            }),
            "wait_event" => Ok(Self::WaitEvent {
                event_name: take_str(&mut obj, "eventName")?,
                filter: match obj.remove("filter") {
                    None | Some(Value::Null) => None,
                    Some(v) => Some(v),
                },
            }),
            "emit_event" => Ok(Self::EmitEvent {
                event_name: take_str(&mut obj, "eventName")?,
                payload: obj.remove("payload").unwrap_or(Value::Null),
            }),
            _ => Err("unknown status"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmError {
    Compile(String),
    Limit(String),
    LabelPolicy(String),
    Runtime(String),
    SnapshotTooLarge { bytes: usize, max: usize },
    Snapshot(String),
}

impl std::fmt::Display for VmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Compile(msg)
            | Self::Limit(msg)
            | Self::LabelPolicy(msg)
            | Self::Runtime(msg)
            | Self::Snapshot(msg) => f.write_str(msg),
            Self::SnapshotTooLarge { bytes, max } => {
                write!(f, "snapshot size {bytes} exceeds limit {max}")
            }
        }
    }
}
