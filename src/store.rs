use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::mcp::{TaskStatus, WebhookErrorCategory, elicit_input_request};

const MAX_IDENTITY_BYTES: usize = 512;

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
        is_valid_identity(&self.subject) && self.tenant.as_deref().is_none_or(is_valid_identity)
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
            (Some(t), None) if is_valid_identity(t)
        ) || matches!(
            (self.tenant.as_deref(), self.subject.as_deref()),
            (None, Some(s)) if is_valid_identity(s)
        )
    }

    pub fn matches_caller(&self, caller: &Caller) -> bool {
        self.is_valid() && caller.is_valid() && *self == caller.event_scope()
    }
}

fn is_valid_identity(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_IDENTITY_BYTES && !value.chars().any(char::is_control)
}

#[derive(Debug, Clone, PartialEq, Serialize)]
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
        /// Event-store head when the waiter registered; events at or before it never wake this task.
        #[serde(
            rename = "afterCursor",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        after_cursor: Option<String>,
    },
}

fn de_some<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

impl<'de> Deserialize<'de> for WaitCondition {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RawWaitCondition {
            kind: String,
            #[serde(default)]
            key: Option<String>,
            #[serde(default)]
            message: Option<String>,
            #[serde(default, deserialize_with = "de_some")]
            requested_schema: Option<Value>,
            #[serde(default)]
            event_name: Option<String>,
            #[serde(default)]
            filter: Option<Value>,
            #[serde(default)]
            after_cursor: Option<String>,
        }

        let raw = RawWaitCondition::deserialize(deserializer)?;
        match raw.kind.as_str() {
            "input_required" => Ok(Self::InputRequired {
                key: raw
                    .key
                    .ok_or_else(|| serde::de::Error::missing_field("key"))?,
                message: raw
                    .message
                    .ok_or_else(|| serde::de::Error::missing_field("message"))?,
                requested_schema: raw
                    .requested_schema
                    .ok_or_else(|| serde::de::Error::missing_field("requestedSchema"))?,
            }),
            "event" => Ok(Self::Event {
                event_name: raw
                    .event_name
                    .ok_or_else(|| serde::de::Error::missing_field("eventName"))?,
                filter: raw.filter,
                after_cursor: raw.after_cursor,
            }),
            other => Err(serde::de::Error::unknown_variant(
                other,
                &["input_required", "event"],
            )),
        }
    }
}

impl WaitCondition {
    /// True when an event at `event_cursor` should wake this condition's task.
    /// Opaque (non-numeric) cursors cannot be ordered, so they never suppress a wake.
    pub fn accepts_event_cursor(&self, event_cursor: Option<&str>) -> bool {
        match (self, event_cursor) {
            (
                Self::Event {
                    after_cursor: Some(after),
                    ..
                },
                Some(event),
            ) => match (after.parse::<u64>(), event.parse::<u64>()) {
                (Ok(after), Ok(event)) => event > after,
                _ => true,
            },
            _ => true,
        }
    }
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
    pub claimed_event_cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_token: Option<String>,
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
            Value::String(status.as_str().to_owned()),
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

/// A stored event together with its scope and position in the event stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredEvent {
    pub scope: EventScope,
    pub record: EventRecord,
    pub cursor: String,
}

/// Canonical stored event returned by [`Store::event_append`]; `duplicate` is true when an earlier
/// append with the same idempotency key won.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventAppended {
    pub record: EventRecord,
    pub cursor: String,
    pub duplicate: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventAppendInput {
    pub scope: EventScope,
    pub name: String,
    pub timestamp: String,
    pub created_at_ms: u64,
    pub data: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WaiterPage {
    pub tasks: Vec<TaskRecord>,
    #[serde(default)]
    pub has_more: bool,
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
    pub event_cursors: Vec<String>,
    pub cursor: String,
    pub truncated: bool,
    pub has_more: bool,
    pub invalid_cursor: bool,
}

/// Host persistence port. Every method must be atomic with respect to concurrent callers.
pub trait Store {
    fn task_get(&self, task_id: &str) -> Option<TaskRecord>;

    /// Writes `task` only if the stored version equals `expected_version` (0 = must not exist).
    fn task_put_if_version(&self, expected_version: u64, task: TaskRecord) -> bool;

    /// Working tasks waiting on `event_name` in `scope`, ordered by task id after `after_task_id`.
    /// When `event_cursor` is given, skips waiters whose `afterCursor` is at or past it.
    fn task_find_waiters(
        &self,
        event_name: &str,
        scope: &EventScope,
        limit: usize,
        after_task_id: Option<&str>,
        event_cursor: Option<&str>,
    ) -> WaiterPage;

    /// Appends an event; with an idempotency key the first append wins and later calls return it.
    fn event_append(&self, input: EventAppendInput) -> EventAppended;

    fn event_poll(&self, query: &EventPollQuery<'_>) -> PollPage;

    /// Looks up an event by id, returning `None` unless its scope matches exactly.
    fn event_get(&self, scope: &EventScope, event_id: &str) -> Option<StoredEvent>;
}

/// Persisted webhook subscription state for `events/subscribe`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookSubscriptionRecord {
    pub id: String,
    #[serde(default)]
    pub version: u64,
    /// Immutable per-creation instance ID so stale outcome retries never commit onto a
    /// recreated subscription with the same deterministic `id`.
    #[serde(default)]
    pub generation: u64,
    pub caller: Caller,
    pub scope: EventScope,
    pub event_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Value>,
    pub url: String,
    pub secret: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_secret_until_ms: Option<u64>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    /// `None` means no expiry (`refreshBefore: null`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    /// Safe-to-persist cursor watermark.
    pub cursor: String,
    pub active: bool,
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_delivery_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<WebhookErrorCategory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_since_ms: Option<u64>,
    #[serde(default)]
    pub consecutive_failures: u32,
}

impl WebhookSubscriptionRecord {
    pub fn is_expired(&self, now_ms: u64) -> bool {
        self.expires_at_ms.is_some_and(|exp| now_ms >= exp)
    }
}

/// Outcome of a conditional compare-and-set write to [`WebhookSubscriptionStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionPutStatus {
    Ok,
    Conflict,
    QuotaExceeded,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookSubscriptionPage {
    pub subscriptions: Vec<WebhookSubscriptionRecord>,
    #[serde(default)]
    pub has_more: bool,
}

/// Optional persistence port for SEP-3415 webhook subscriptions (`events/subscribe`).
/// Existing [`Store`] implementations remain unchanged unless webhook delivery is enabled.
pub trait WebhookSubscriptionStore {
    fn subscription_get(&self, id: &str) -> Option<WebhookSubscriptionRecord>;

    /// Conditionally writes `record`:
    /// - `expected_version == 0`: creates or replaces an expired record; returns `Conflict` if a
    ///   live non-expired record exists, or `QuotaExceeded` if the caller already holds at least
    ///   `max_per_caller` live subscriptions at `now_ms`.
    /// - `expected_version > 0`: updates only if the record exists, is not expired at `now_ms`,
    ///   and its stored `version == expected_version`; otherwise returns `Conflict`.
    fn subscription_put_if_version(
        &self,
        expected_version: u64,
        record: WebhookSubscriptionRecord,
        max_per_caller: usize,
        now_ms: u64,
    ) -> SubscriptionPutStatus;

    fn subscription_delete(&self, id: &str) -> bool;

    /// Counts live (non-expired at `now_ms`) subscriptions belonging to `caller`.
    fn subscription_count(&self, caller: &Caller, now_ms: u64) -> usize;

    /// Active, verified, non-expired subscriptions for `event_name` in `scope`, ordered strictly
    /// by `id > after_id`.
    fn subscription_find_matching(
        &self,
        event_name: &str,
        scope: &EventScope,
        now_ms: u64,
        limit: usize,
        after_id: Option<&str>,
    ) -> WebhookSubscriptionPage;

    /// True if `(principal, url)` verification key is cached and valid at `now_ms`.
    fn verification_get(&self, key: &str, now_ms: u64) -> bool;

    fn verification_put(&self, key: String, verified_until_ms: u64);
}

#[derive(Debug, Clone)]
struct EventRow {
    seq: u64,
    created_at_ms: u64,
    scope: EventScope,
    record: EventRecord,
}

#[derive(Debug, Default)]
struct InnerStore {
    tasks: BTreeMap<String, TaskRecord>,
    events: Vec<EventRow>,
    seq_by_key: HashMap<String, u64>,
    next_seq: u64,
    subscriptions: BTreeMap<String, WebhookSubscriptionRecord>,
    verifications: HashMap<String, u64>,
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

    fn lock(&self) -> std::sync::MutexGuard<'_, InnerStore> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl InnerStore {
    fn row(&self, seq: u64) -> Option<&EventRow> {
        let idx = usize::try_from(seq.checked_sub(1)?).ok()?;
        self.events.get(idx)
    }
}

impl Store for InMemoryStore {
    fn task_get(&self, task_id: &str) -> Option<TaskRecord> {
        self.lock().tasks.get(task_id).cloned()
    }

    fn task_put_if_version(&self, expected_version: u64, task: TaskRecord) -> bool {
        let mut guard = self.lock();
        match guard.tasks.get(&task.task_id) {
            None if expected_version == 0 => {}
            Some(existing) if existing.version == expected_version => {}
            _ => return false,
        }
        guard.tasks.insert(task.task_id.clone(), task);
        true
    }

    fn task_find_waiters(
        &self,
        event_name: &str,
        scope: &EventScope,
        limit: usize,
        after_task_id: Option<&str>,
        event_cursor: Option<&str>,
    ) -> WaiterPage {
        let mut page = WaiterPage {
            tasks: Vec::new(),
            has_more: false,
        };
        if !scope.is_valid() || limit == 0 {
            return page;
        }
        let guard = self.lock();
        for task in guard.tasks.values() {
            if after_task_id.is_some_and(|after| task.task_id.as_str() <= after)
                || task.status != TaskStatus::Working
                || !scope.matches_caller(&task.caller)
            {
                continue;
            }
            let Some(
                wait @ WaitCondition::Event {
                    event_name: wanted, ..
                },
            ) = &task.wait
            else {
                continue;
            };
            if wanted != event_name || !wait.accepts_event_cursor(event_cursor) {
                continue;
            }
            if page.tasks.len() >= limit {
                page.has_more = true;
                break;
            }
            page.tasks.push(task.clone());
        }
        page
    }

    fn event_append(&self, input: EventAppendInput) -> EventAppended {
        let mut guard = self.lock();
        if let Some(key) = &input.idempotency_key
            && let Some(seq) = guard.seq_by_key.get(key).copied()
            && let Some(row) = guard.row(seq)
        {
            return EventAppended {
                record: row.record.clone(),
                cursor: seq.to_string(),
                duplicate: true,
            };
        }
        guard.next_seq = guard.next_seq.saturating_add(1);
        let seq = guard.next_seq;
        let record = EventRecord {
            event_id: format!("evt_{seq}"),
            name: input.name,
            timestamp: input.timestamp,
            data: input.data,
        };
        guard.events.push(EventRow {
            seq,
            created_at_ms: input.created_at_ms,
            scope: input.scope,
            record: record.clone(),
        });
        if let Some(key) = input.idempotency_key {
            guard.seq_by_key.insert(key, seq);
        }
        EventAppended {
            record,
            cursor: seq.to_string(),
            duplicate: false,
        }
    }

    fn event_poll(&self, query: &EventPollQuery<'_>) -> PollPage {
        let guard = self.lock();
        let invalid = PollPage {
            events: Vec::new(),
            event_cursors: Vec::new(),
            cursor: String::new(),
            truncated: false,
            has_more: false,
            invalid_cursor: true,
        };
        let Some(raw_cursor) = query.after_cursor else {
            return PollPage {
                events: Vec::new(),
                event_cursors: Vec::new(),
                cursor: guard.next_seq.to_string(),
                truncated: false,
                has_more: false,
                invalid_cursor: false,
            };
        };
        let Ok(after_seq) = raw_cursor.parse::<u64>() else {
            return invalid;
        };
        if after_seq > guard.next_seq {
            return invalid;
        }
        let min_ts = query.max_age_ms.map(|age| query.now_ms.saturating_sub(age));

        let mut matched = Vec::new();
        let mut event_cursors = Vec::new();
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
            event_cursors.push(stored.seq.to_string());
            matched.push(stored.record.clone());
        }

        let cursor = if has_more {
            last_seq.to_string()
        } else {
            guard.next_seq.max(last_seq).to_string()
        };

        PollPage {
            events: matched,
            event_cursors,
            cursor,
            truncated,
            has_more,
            invalid_cursor: false,
        }
    }

    fn event_get(&self, scope: &EventScope, event_id: &str) -> Option<StoredEvent> {
        let guard = self.lock();
        let seq = event_id.strip_prefix("evt_")?.parse::<u64>().ok()?;
        let row = guard.row(seq)?;
        (row.scope == *scope && row.record.event_id == event_id).then(|| StoredEvent {
            scope: row.scope.clone(),
            record: row.record.clone(),
            cursor: row.seq.to_string(),
        })
    }
}

impl WebhookSubscriptionStore for InMemoryStore {
    fn subscription_get(&self, id: &str) -> Option<WebhookSubscriptionRecord> {
        self.lock().subscriptions.get(id).cloned()
    }

    fn subscription_put_if_version(
        &self,
        expected_version: u64,
        record: WebhookSubscriptionRecord,
        max_per_caller: usize,
        now_ms: u64,
    ) -> SubscriptionPutStatus {
        let mut guard = self.lock();
        guard.subscriptions.retain(|_, s| !s.is_expired(now_ms));
        guard.verifications.retain(|_, until| now_ms < *until);
        if expected_version == 0 {
            if guard.subscriptions.contains_key(&record.id) {
                return SubscriptionPutStatus::Conflict;
            }
            let live_for_caller = guard
                .subscriptions
                .values()
                .filter(|s| s.caller == record.caller)
                .count();
            if live_for_caller >= max_per_caller {
                return SubscriptionPutStatus::QuotaExceeded;
            }
            guard.subscriptions.insert(record.id.clone(), record);
            SubscriptionPutStatus::Ok
        } else {
            let matches = guard
                .subscriptions
                .get(&record.id)
                .is_some_and(|existing| existing.version == expected_version);
            if !matches {
                return SubscriptionPutStatus::Conflict;
            }
            guard.subscriptions.insert(record.id.clone(), record);
            SubscriptionPutStatus::Ok
        }
    }

    fn subscription_delete(&self, id: &str) -> bool {
        self.lock().subscriptions.remove(id).is_some()
    }

    fn subscription_count(&self, caller: &Caller, now_ms: u64) -> usize {
        let mut guard = self.lock();
        guard.subscriptions.retain(|_, s| !s.is_expired(now_ms));
        guard
            .subscriptions
            .values()
            .filter(|s| s.caller == *caller)
            .count()
    }

    fn subscription_find_matching(
        &self,
        event_name: &str,
        scope: &EventScope,
        now_ms: u64,
        limit: usize,
        after_id: Option<&str>,
    ) -> WebhookSubscriptionPage {
        let mut page = WebhookSubscriptionPage {
            subscriptions: Vec::new(),
            has_more: false,
        };
        if !scope.is_valid() || limit == 0 {
            return page;
        }
        let mut guard = self.lock();
        guard.subscriptions.retain(|_, s| !s.is_expired(now_ms));
        for sub in guard.subscriptions.values() {
            if after_id.is_some_and(|after| sub.id.as_str() <= after)
                || sub.event_name != event_name
                || sub.scope != *scope
                || !sub.active
                || !sub.verified
            {
                continue;
            }
            if page.subscriptions.len() >= limit {
                page.has_more = true;
                break;
            }
            page.subscriptions.push(sub.clone());
        }
        page
    }

    fn verification_get(&self, key: &str, now_ms: u64) -> bool {
        let mut guard = self.lock();
        guard.verifications.retain(|_, until| now_ms < *until);
        guard.verifications.contains_key(key)
    }

    fn verification_put(&self, key: String, verified_until_ms: u64) {
        self.lock().verifications.insert(key, verified_until_ms);
    }
}

pub fn matches_filter(filter: &Value, data: &Value) -> bool {
    if filter.is_null() {
        return true;
    }
    matches_value(filter, data)
}

fn matches_value(filter: &Value, data: &Value) -> bool {
    match (filter, data) {
        (Value::Object(f_map), Value::Object(d_map)) => f_map
            .iter()
            .all(|(k, fv)| d_map.get(k).is_some_and(|dv| matches_value(fv, dv))),
        (Value::Array(f_arr), Value::Array(d_arr)) => {
            f_arr.len() == d_arr.len()
                && f_arr
                    .iter()
                    .zip(d_arr.iter())
                    .all(|(a, b)| matches_value(a, b))
        }
        (f, d) => f == d,
    }
}
