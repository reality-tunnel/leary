use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::config::{de_some, unwrap_non_null_default};
use crate::store::{
    Caller, EventAppendInput, EventAppended, EventRecord, EventScope, StoredEvent, TaskRecord,
    WaiterPage,
};

/// Capability failure classification so internal host exceptions never leak across the boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityError {
    Public(String),
    Internal,
}

/// A single I/O operation that `leary` asks the host to perform.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Effect {
    TaskGet {
        #[serde(rename = "taskId")]
        task_id: String,
    },
    TaskPutIfVersion {
        #[serde(rename = "expectedVersion")]
        expected_version: u64,
        task: Box<TaskRecord>,
    },
    TaskFindWaiters {
        #[serde(rename = "eventName")]
        event_name: String,
        scope: EventScope,
        limit: usize,
        #[serde(
            rename = "afterTaskId",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        after_task_id: Option<String>,
        #[serde(
            rename = "eventCursor",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        event_cursor: Option<String>,
    },
    EventAppend(EventAppendInput),
    EventPoll {
        scope: EventScope,
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        arguments: Option<Value>,
        #[serde(
            rename = "afterCursor",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        after_cursor: Option<String>,
        #[serde(rename = "maxAgeMs", default, skip_serializing_if = "Option::is_none")]
        max_age_ms: Option<u64>,
        #[serde(rename = "nowMs")]
        now_ms: u64,
        limit: usize,
        #[serde(rename = "maxBytes")]
        max_bytes: usize,
    },
    EventGet {
        scope: EventScope,
        #[serde(rename = "eventId")]
        event_id: String,
    },
    CallCapability {
        capability: String,
        caller: Caller,
        args: Value,
        #[serde(rename = "idempotencyKey")]
        idempotency_key: String,
    },
}

/// Host's reply to an [`Effect`].
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EffectResult {
    Task {
        task: Option<Box<TaskRecord>>,
    },
    Cas {
        ok: bool,
    },
    Tasks(WaiterPage),
    EventAppended(EventAppended),
    Event {
        event: Option<StoredEvent>,
    },
    EventsPolled {
        events: Vec<EventRecord>,
        #[serde(
            rename = "eventCursors",
            default,
            skip_serializing_if = "Vec::is_empty"
        )]
        event_cursors: Vec<String>,
        cursor: String,
        #[serde(default)]
        truncated: bool,
        #[serde(rename = "hasMore", default)]
        has_more: bool,
        #[serde(rename = "invalidCursor", default)]
        invalid_cursor: bool,
    },
    Capability {
        ok: bool,
        value: Value,
    },
}

impl<'de> Deserialize<'de> for EffectResult {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RawEffectResult {
            kind: String,
            #[serde(default)]
            task: Option<Box<TaskRecord>>,
            #[serde(default)]
            ok: Option<bool>,
            #[serde(default)]
            tasks: Option<Vec<TaskRecord>>,
            #[serde(default, deserialize_with = "de_some")]
            has_more: Option<Option<bool>>,
            #[serde(default)]
            record: Option<EventRecord>,
            #[serde(default)]
            cursor: Option<String>,
            #[serde(default)]
            duplicate: Option<bool>,
            #[serde(default)]
            event: Option<StoredEvent>,
            #[serde(default)]
            events: Option<Vec<EventRecord>>,
            #[serde(default, deserialize_with = "de_some")]
            event_cursors: Option<Option<Vec<String>>>,
            #[serde(default, deserialize_with = "de_some")]
            truncated: Option<Option<bool>>,
            #[serde(default, deserialize_with = "de_some")]
            invalid_cursor: Option<Option<bool>>,
            #[serde(default, deserialize_with = "de_some")]
            value: Option<Value>,
        }

        let raw = RawEffectResult::deserialize(deserializer)?;
        match raw.kind.as_str() {
            "task" => Ok(Self::Task { task: raw.task }),
            "cas" => Ok(Self::Cas {
                ok: raw
                    .ok
                    .ok_or_else(|| serde::de::Error::missing_field("ok"))?,
            }),
            "tasks" => Ok(Self::Tasks(WaiterPage {
                tasks: raw
                    .tasks
                    .ok_or_else(|| serde::de::Error::missing_field("tasks"))?,
                has_more: unwrap_non_null_default(raw.has_more, "hasMore")?,
            })),
            "event_appended" => Ok(Self::EventAppended(EventAppended {
                record: raw
                    .record
                    .ok_or_else(|| serde::de::Error::missing_field("record"))?,
                cursor: raw
                    .cursor
                    .ok_or_else(|| serde::de::Error::missing_field("cursor"))?,
                duplicate: raw
                    .duplicate
                    .ok_or_else(|| serde::de::Error::missing_field("duplicate"))?,
            })),
            "event" => Ok(Self::Event { event: raw.event }),
            "events_polled" => Ok(Self::EventsPolled {
                events: raw
                    .events
                    .ok_or_else(|| serde::de::Error::missing_field("events"))?,
                event_cursors: unwrap_non_null_default(raw.event_cursors, "eventCursors")?,
                cursor: raw
                    .cursor
                    .ok_or_else(|| serde::de::Error::missing_field("cursor"))?,
                truncated: unwrap_non_null_default(raw.truncated, "truncated")?,
                has_more: unwrap_non_null_default(raw.has_more, "hasMore")?,
                invalid_cursor: unwrap_non_null_default(raw.invalid_cursor, "invalidCursor")?,
            }),
            "capability" => Ok(Self::Capability {
                ok: raw
                    .ok
                    .ok_or_else(|| serde::de::Error::missing_field("ok"))?,
                value: raw
                    .value
                    .ok_or_else(|| serde::de::Error::missing_field("value"))?,
            }),
            other => Err(serde::de::Error::unknown_variant(
                other,
                &[
                    "task",
                    "cas",
                    "tasks",
                    "event_appended",
                    "event",
                    "events_polled",
                    "capability",
                ],
            )),
        }
    }
}

/// Result of advancing the sans-IO engine by one turn.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum StepOutput {
    NeedEffect {
        #[serde(rename = "stepId")]
        step_id: u64,
        effect: Effect,
    },
    /// `wakes` holds opaque continuation tokens for events emitted by workflows during this step.
    /// Hosts drain them (`start_continue_wake`) after the step returns; delivery is best-effort
    /// across a crash between the emitter's task persist and the drain.
    Done {
        response: Value,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        wakes: Vec<String>,
    },
}

impl StepOutput {
    pub(super) fn done(response: Value) -> Self {
        Self::Done {
            response,
            wakes: Vec::new(),
        }
    }

    pub(super) fn done_with(response: Value, wakes: Vec<String>) -> Self {
        Self::Done { response, wakes }
    }
}
