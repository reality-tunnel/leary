use std::collections::{BTreeMap, HashMap};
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
    pub fn is_valid(&self) -> bool {
        !self.subject.is_empty() && !matches!(self.tenant.as_deref(), Some(""))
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

/// Partition scope for event storage and matching. Exactly one of `tenant` or `subject` must be set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventScope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
}

impl EventScope {
    pub fn is_valid(&self) -> bool {
        matches!(
            (self.tenant.as_deref(), self.subject.as_deref()),
            (Some(t), None) if !t.is_empty()
        ) || matches!(
            (self.tenant.as_deref(), self.subject.as_deref()),
            (None, Some(s)) if !s.is_empty()
        )
    }

    pub fn matches_caller(&self, caller: &Caller) -> bool {
        self.is_valid() && caller.is_valid() && *self == caller.event_scope()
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_until_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_input: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_event_id: Option<String>,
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

    pub fn is_claim_active(&self, now_ms: u64) -> bool {
        self.claimed_until_ms.is_some_and(|until| now_ms < until)
    }

    pub fn to_get_task_result(&self, now_ms: u64) -> Value {
        let effective_status = if self.status == TaskStatus::Working
            && self.claimed_until_ms.is_some()
            && !self.is_claim_active(now_ms)
            && matches!(&self.wait, Some(WaitCondition::InputRequired { .. }))
        {
            TaskStatus::InputRequired
        } else {
            self.status
        };
        let mut map = self.base_wire_fields(effective_status);
        map.insert("resultType".to_owned(), json!("complete"));
        match effective_status {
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

    pub fn to_create_task_result(&self) -> Value {
        let mut map = self.base_wire_fields(self.status);
        map.insert("resultType".to_owned(), json!("task"));
        Value::Object(map)
    }

    fn base_wire_fields(&self, status: TaskStatus) -> serde_json::Map<String, Value> {
        let mut map = serde_json::Map::new();
        map.insert("taskId".to_owned(), json!(self.task_id));
        map.insert(
            "status".to_owned(),
            serde_json::to_value(status).unwrap_or_else(|_| json!("working")),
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
}

#[derive(Debug, Clone)]
struct StoredEvent {
    seq: u64,
    created_at_ms: u64,
    scope: EventScope,
    record: EventRecord,
}

#[derive(Debug, Default)]
struct InnerStore {
    tasks: BTreeMap<String, TaskRecord>,
    events: Vec<StoredEvent>,
    emitted_by_key: HashMap<String, (String, String, String)>,
    next_seq: u64,
}

/// Thread-safe in-memory store for native Rust usage and tests.
#[derive(Debug, Default)]
pub struct InMemoryStore {
    inner: Mutex<InnerStore>,
}

pub struct EventPollQuery<'a> {
    pub scope: &'a EventScope,
    pub name: &'a str,
    pub arguments: Option<&'a Value>,
    pub after_cursor: Option<&'a str>,
    pub max_age_ms: Option<u64>,
    pub now_ms: u64,
    pub limit: usize,
    pub max_bytes: usize,
}

pub struct PollPage {
    pub events: Vec<EventRecord>,
    pub cursor: String,
    pub truncated: bool,
    pub has_more: bool,
    pub invalid_cursor: bool,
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

    pub fn task_find_waiters(
        &self,
        event_name: &str,
        scope: &EventScope,
        after_task_id: Option<&str>,
        limit: usize,
    ) -> (Vec<TaskRecord>, bool) {
        if !scope.is_valid() || limit == 0 {
            return (Vec::new(), false);
        }
        let guard = self.lock();
        let mut matched = Vec::new();
        let mut has_more = false;
        for task in guard.tasks.values() {
            if after_task_id.is_some_and(|after| task.task_id.as_str() <= after) {
                continue;
            }
            if task.status != TaskStatus::Working {
                continue;
            }
            if !matches!(
                &task.wait,
                Some(WaitCondition::Event { event_name: wanted, .. }) if wanted == event_name
            ) {
                continue;
            }
            if !scope.matches_caller(&task.caller) {
                continue;
            }
            if matched.len() >= limit {
                has_more = true;
                break;
            }
            matched.push(task.clone());
        }
        (matched, has_more)
    }

    pub fn event_append(
        &self,
        scope: EventScope,
        name: String,
        timestamp: String,
        created_at_ms: u64,
        data: Value,
        idempotency_key: Option<&str>,
    ) -> (String, String, String) {
        let mut guard = self.lock();
        if let Some(key) = idempotency_key
            && let Some(existing) = guard.emitted_by_key.get(key)
        {
            return existing.clone();
        }
        guard.next_seq = guard.next_seq.saturating_add(1);
        let seq = guard.next_seq;
        let event_id = format!("evt_{seq}");
        let cursor = seq.to_string();
        let record = EventRecord {
            event_id: event_id.clone(),
            name,
            timestamp: timestamp.clone(),
            data,
        };
        guard.events.push(StoredEvent {
            seq,
            created_at_ms,
            scope,
            record,
        });
        if let Some(key) = idempotency_key {
            guard.emitted_by_key.insert(
                key.to_owned(),
                (event_id.clone(), cursor.clone(), timestamp.clone()),
            );
        }
        (event_id, cursor, timestamp)
    }

    pub fn event_poll(&self, query: &EventPollQuery<'_>) -> PollPage {
        let guard = self.lock();
        let Some(raw_cursor) = query.after_cursor else {
            return PollPage {
                events: Vec::new(),
                cursor: guard.next_seq.to_string(),
                truncated: false,
                has_more: false,
                invalid_cursor: false,
            };
        };

        let Ok(after_seq) = raw_cursor.parse::<u64>() else {
            return PollPage {
                events: Vec::new(),
                cursor: String::new(),
                truncated: false,
                has_more: false,
                invalid_cursor: true,
            };
        };
        if after_seq > guard.next_seq {
            return PollPage {
                events: Vec::new(),
                cursor: String::new(),
                truncated: false,
                has_more: false,
                invalid_cursor: true,
            };
        }
        let min_ts = query.max_age_ms.map(|age| query.now_ms.saturating_sub(age));

        let mut matched = Vec::new();
        let mut total_bytes = 0usize;
        let mut last_seq = after_seq;
        let mut truncated = false;
        let mut has_more = false;

        for stored in &guard.events {
            if stored.seq <= after_seq {
                continue;
            }
            if stored.record.name != query.name || stored.scope != *query.scope {
                continue;
            }
            if let Some(filter) = query.arguments
                && !matches_filter(filter, &stored.record.data)
            {
                continue;
            }
            if min_ts.is_some_and(|min| stored.created_at_ms < min) {
                truncated = true;
                last_seq = stored.seq;
                continue;
            }
            let item_bytes = serde_json::to_vec(&stored.record)
                .map(|b| b.len())
                .unwrap_or(0);
            if item_bytes > query.max_bytes {
                truncated = true;
                last_seq = stored.seq;
                continue;
            }
            if matched.len() >= query.limit
                || total_bytes.saturating_add(item_bytes) > query.max_bytes
            {
                has_more = true;
                break;
            }
            total_bytes = total_bytes.saturating_add(item_bytes);
            last_seq = stored.seq;
            matched.push(stored.record.clone());
        }

        let cursor = if has_more {
            last_seq.to_string()
        } else {
            guard.next_seq.max(last_seq).to_string()
        };

        PollPage {
            events: matched,
            cursor,
            truncated,
            has_more,
            invalid_cursor: false,
        }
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
        (Value::Array(f_arr), Value::Array(d_arr)) => {
            f_arr.len() == d_arr.len()
                && f_arr
                    .iter()
                    .zip(d_arr.iter())
                    .all(|(a, b)| matches_filter(a, b))
        }
        (f, d) => f == d,
    }
}
