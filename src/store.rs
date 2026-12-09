use std::collections::BTreeMap;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::mcp::{TaskStatus, elicit_input_request};

/// Verified caller identity supplied by the host on every request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Caller {
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
}

impl Caller {
    pub fn local() -> Self {
        Self {
            subject: "local".to_owned(),
            tenant: None,
        }
    }

    pub fn event_scope(&self) -> EventScope {
        match &self.tenant {
            Some(tenant) => EventScope {
                tenant: Some(tenant.clone()),
                subject: None,
            },
            None => EventScope {
                tenant: None,
                subject: Some(self.subject.clone()),
            },
        }
    }
}

/// Partition scope for event storage and matching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventScope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
}

impl EventScope {
    pub fn matches_caller(&self, caller: &Caller) -> bool {
        if let Some(tenant) = &self.tenant
            && caller.tenant.as_deref() != Some(tenant.as_str())
        {
            return false;
        }
        if let Some(subject) = &self.subject
            && caller.subject != *subject
        {
            return false;
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WaitCondition {
    InputRequired {
        key: String,
        message: String,
        #[serde(rename = "requestedSchema")]
        requested_schema: Value,
    },
    Event {
        #[serde(rename = "eventName")]
        event_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        filter: Option<Value>,
    },
}

/// Persisted MCP task state, including its server-side Psychoscript snapshot when suspended.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskRecord {
    pub task_id: String,
    pub version: u64,
    pub caller: Caller,
    pub tool_name: String,
    pub build_tag: String,
    pub status: TaskStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_message: Option<String>,
    pub created_at: String,
    pub created_at_ms: u64,
    pub last_updated_at: String,
    pub ttl_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poll_interval_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait: Option<WaitCondition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_b64: Option<String>,
    pub round: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
}

impl TaskRecord {
    pub fn is_expired(&self, now_ms: u64) -> bool {
        self.ttl_ms
            .is_some_and(|ttl| now_ms > self.created_at_ms.saturating_add(ttl))
    }

    pub fn to_create_task_result(&self) -> Value {
        let mut map = self.base_wire_fields();
        map.insert("resultType".to_owned(), json!("task"));
        Value::Object(map)
    }

    pub fn to_get_task_result(&self) -> Value {
        let mut map = self.base_wire_fields();
        map.insert("resultType".to_owned(), json!("complete"));
        match self.status {
            TaskStatus::Working | TaskStatus::Cancelled => {}
            TaskStatus::InputRequired => {
                if let Some(WaitCondition::InputRequired {
                    key,
                    message,
                    requested_schema,
                }) = &self.wait
                {
                    let mut reqs = serde_json::Map::new();
                    reqs.insert(key.clone(), elicit_input_request(message, requested_schema));
                    map.insert("inputRequests".to_owned(), Value::Object(reqs));
                }
            }
            TaskStatus::Completed => {
                if let Some(result) = &self.result {
                    map.insert("result".to_owned(), result.clone());
                }
            }
            TaskStatus::Failed => {
                if let Some(error) = &self.error {
                    map.insert("error".to_owned(), error.clone());
                }
            }
        }
        Value::Object(map)
    }

    fn base_wire_fields(&self) -> serde_json::Map<String, Value> {
        let mut map = serde_json::Map::new();
        map.insert("taskId".to_owned(), json!(self.task_id));
        map.insert(
            "status".to_owned(),
            serde_json::to_value(self.status).unwrap_or_else(|_| json!("working")),
        );
        if let Some(msg) = &self.status_message {
            map.insert("statusMessage".to_owned(), json!(msg));
        }
        map.insert("createdAt".to_owned(), json!(self.created_at));
        map.insert("lastUpdatedAt".to_owned(), json!(self.last_updated_at));
        map.insert(
            "ttlMs".to_owned(),
            match self.ttl_ms {
                Some(v) => json!(v),
                None => Value::Null,
            },
        );
        if let Some(interval) = self.poll_interval_ms {
            map.insert("pollIntervalMs".to_owned(), json!(interval));
        }
        map
    }
}

/// Persisted event occurrence returned by `events/poll`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventRecord {
    pub event_id: String,
    pub name: String,
    pub timestamp: String,
    pub data: Value,
    pub cursor: String,
}

#[derive(Debug, Clone)]
struct StoredEvent {
    seq: u64,
    scope: EventScope,
    record: EventRecord,
}

#[derive(Debug, Default)]
struct InnerStore {
    tasks: BTreeMap<String, TaskRecord>,
    events: Vec<StoredEvent>,
    next_seq: u64,
}

/// Thread-safe in-memory store for native Rust usage and tests.
#[derive(Debug, Default)]
pub struct InMemoryStore {
    inner: Mutex<InnerStore>,
}

impl InMemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn task_get(&self, task_id: &str) -> Option<TaskRecord> {
        let guard = self.lock();
        guard.tasks.get(task_id).cloned()
    }

    pub fn task_put_if_version(&self, expected_version: u64, task: TaskRecord) -> bool {
        let mut guard = self.lock();
        match guard.tasks.get(&task.task_id) {
            None if expected_version == 0 => {
                guard.tasks.insert(task.task_id.clone(), task);
                true
            }
            Some(existing) if existing.version == expected_version => {
                guard.tasks.insert(task.task_id.clone(), task);
                true
            }
            _ => false,
        }
    }

    pub fn task_find_waiters(&self, event_name: &str, scope: &EventScope) -> Vec<TaskRecord> {
        let guard = self.lock();
        guard
            .tasks
            .values()
            .filter(|task| {
                task.status == TaskStatus::Working
                    && matches!(
                        &task.wait,
                        Some(WaitCondition::Event { event_name: wanted, .. }) if wanted == event_name
                    )
                    && scope.matches_caller(&task.caller)
            })
            .cloned()
            .collect()
    }

    pub fn event_append(
        &self,
        scope: EventScope,
        name: String,
        timestamp: String,
        data: Value,
    ) -> (String, String) {
        let mut guard = self.lock();
        guard.next_seq = guard.next_seq.saturating_add(1);
        let seq = guard.next_seq;
        let event_id = format!("evt_{seq}");
        let cursor = seq.to_string();
        let record = EventRecord {
            event_id: event_id.clone(),
            name,
            timestamp,
            data,
            cursor: cursor.clone(),
        };
        guard.events.push(StoredEvent { seq, scope, record });
        (event_id, cursor)
    }

    pub fn event_poll(
        &self,
        scope: &EventScope,
        name: &str,
        arguments: Option<&Value>,
        after_cursor: Option<&str>,
        limit: usize,
    ) -> (Vec<EventRecord>, Option<String>, bool) {
        let guard = self.lock();
        let after_seq = after_cursor
            .and_then(|c| c.parse::<u64>().ok())
            .unwrap_or(0);
        let mut matched = Vec::new();
        for stored in &guard.events {
            if stored.seq <= after_seq {
                continue;
            }
            if stored.record.name != name {
                continue;
            }
            if stored.scope != *scope {
                continue;
            }
            if let Some(filter) = arguments
                && !matches_filter(filter, &stored.record.data)
            {
                continue;
            }
            matched.push(stored.record.clone());
            if matched.len() >= limit {
                break;
            }
        }
        let next_cursor = matched
            .last()
            .map(|e| e.cursor.clone())
            .or_else(|| after_cursor.map(str::to_owned));
        (matched, next_cursor, false)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, InnerStore> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

pub fn matches_filter(filter: &Value, data: &Value) -> bool {
    match (filter, data) {
        (Value::Null, _) => true,
        (Value::Object(f_map), Value::Object(d_map)) => f_map
            .iter()
            .all(|(k, fv)| d_map.get(k).is_some_and(|dv| matches_filter(fv, dv))),
        (f, d) => f == d,
    }
}
