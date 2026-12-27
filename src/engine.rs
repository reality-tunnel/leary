use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::Arc;

use crate::schema::Validator;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD as BASE64URL};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::labels::{EnforceError, LabelConfig, LabelPolicy};
use crate::mcp::{
    CallToolParams, CancelTaskParams, ClientCapabilities, ERR_INTERNAL, ERR_INVALID_PARAMS,
    ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND, ERR_MISSING_CLIENT_CAPABILITY, ElicitAction,
    ElicitResponse, EventWire, GetTaskParams, IncomingMessage, PollEventsParams,
    TASKS_EXTENSION_ID, TaskStatus, ToolWire, UpdateTaskParams, build_validator, call_tool_result,
    discover_result, error_object, json_rpc_error, json_rpc_error_with_data, json_rpc_result,
    parse_incoming_message, task_ack_result, validate_elicit_schema,
};
use crate::store::{
    Caller, EventAppendInput, EventAppended, EventPollQuery, EventRecord, EventScope, Store,
    StoredEvent, TaskRecord, WaitCondition, WaiterPage, matches_filter,
};
use crate::time::format_iso8601;
use crate::vm::{PreparedWorkflow, VmError, VmLimits, VmTurn, WorkflowSession, prepare_workflow};

const MAX_ERROR_MESSAGE_CHARS: usize = 512;
const MAX_ELICIT_MESSAGE_CHARS: usize = 2_048;
const MAX_IDEMPOTENCY_KEY_BYTES: usize = 255;
const MAX_WAKE_TOKEN_CHARS: usize = 4_096;
const MAX_STEP_TURNS_LIMIT: u32 = 256;
const MAX_SYNC_ERROR_RESUMES: u32 = 8;
const MAX_INLINE_WAKE_DEPTH: usize = 4;
const MAX_WAITER_PAGE_BYTES: usize = 3 * 1024 * 1024;
const WAITER_RECORD_OVERHEAD_BYTES: usize = 4_096;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ToolKind {
    Direct {
        capability: String,
    },
    /// `source` is either one async function expression or a `.workflow.ts` module
    /// (`import type` + `export default async function`); modules always compile as TypeScript.
    Workflow {
        source: String,
        #[serde(default)]
        typescript: bool,
    },
}

impl<'de> Deserialize<'de> for ToolKind {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let Value::Object(mut obj) = Value::deserialize(deserializer)? else {
            return Err(serde::de::Error::custom("expected ToolKind object"));
        };
        let Some(Value::String(kind)) = obj.remove("kind") else {
            return Err(serde::de::Error::missing_field("kind"));
        };
        match kind.as_str() {
            "direct" => match obj.remove("capability") {
                Some(Value::String(capability)) => Ok(Self::Direct { capability }),
                Some(_) => Err(serde::de::Error::custom("expected string `capability`")),
                None => Err(serde::de::Error::missing_field("capability")),
            },
            "workflow" => {
                let source = match obj.remove("source") {
                    Some(Value::String(s)) => s,
                    Some(_) => return Err(serde::de::Error::custom("expected string `source`")),
                    None => return Err(serde::de::Error::missing_field("source")),
                };
                let typescript = match obj.remove("typescript") {
                    None => false,
                    Some(Value::Bool(b)) => b,
                    Some(_) => return Err(serde::de::Error::custom("expected bool `typescript`")),
                };
                Ok(Self::Workflow { source, typescript })
            }
            other => Err(serde::de::Error::unknown_variant(
                other,
                &["direct", "workflow"],
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolConfig {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Workflow tools only; direct tools inherit their capability's `inputSchema`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<Value>,
    pub handler: ToolKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityConfig {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<Value>,
    #[serde(default = "default_true")]
    pub workflow_callable: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub returns_labels: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub return_field_labels: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepts_labels: Vec<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventConfig {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default = "default_object_schema")]
    pub payload_schema: Value,
    /// Payload properties usable in `events/poll` arguments and `waitEvent` filters (default: all).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filterable: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub payload_field_labels: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepts_labels: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerConfig {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, LabelConfig>,
    #[serde(default)]
    pub tools: Vec<ToolConfig>,
    #[serde(default)]
    pub capabilities: Vec<CapabilityConfig>,
    #[serde(default)]
    pub events: Vec<EventConfig>,
    #[serde(default)]
    pub limits: VmLimits,
    #[serde(default = "default_task_ttl_ms")]
    pub task_ttl_ms: Option<u64>,
    #[serde(default = "default_poll_interval_ms")]
    pub poll_interval_ms: Option<u64>,
    #[serde(default = "default_claim_lease_ms")]
    pub claim_lease_ms: u64,
    #[serde(default = "default_max_event_poll_limit")]
    pub max_event_poll_limit: usize,
    #[serde(default = "default_max_event_poll_bytes")]
    pub max_event_poll_bytes: usize,
    #[serde(default = "default_max_step_turns")]
    pub max_step_turns: u32,
    #[serde(default = "default_max_wake_batch")]
    pub max_wake_batch: usize,
    #[serde(default = "default_max_active_steps")]
    pub max_active_steps: usize,
}

fn default_object_schema() -> Value {
    json!({ "type": "object", "properties": {} })
}

fn default_task_ttl_ms() -> Option<u64> {
    Some(3_600_000)
}

fn default_poll_interval_ms() -> Option<u64> {
    Some(1_000)
}

fn default_claim_lease_ms() -> u64 {
    30_000
}

fn default_max_event_poll_limit() -> usize {
    100
}

fn default_max_event_poll_bytes() -> usize {
    1024 * 1024
}

fn default_max_step_turns() -> u32 {
    64
}

fn default_max_wake_batch() -> usize {
    16
}

fn default_max_active_steps() -> usize {
    64
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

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
        let Value::Object(mut obj) = Value::deserialize(deserializer)? else {
            return Err(serde::de::Error::custom("expected EffectResult object"));
        };
        let Some(Value::String(kind)) = obj.remove("kind") else {
            return Err(serde::de::Error::missing_field("kind"));
        };
        let take_bool = |m: &mut serde_json::Map<String, Value>, k: &'static str| match m.remove(k)
        {
            Some(Value::Bool(b)) => Ok(b),
            Some(_) => Err(serde::de::Error::custom(format!("expected bool `{k}`"))),
            None => Err(serde::de::Error::missing_field(k)),
        };
        let take_opt_bool =
            |m: &mut serde_json::Map<String, Value>, k: &'static str| match m.remove(k) {
                None => Ok(false),
                Some(Value::Bool(b)) => Ok(b),
                Some(_) => Err(serde::de::Error::custom(format!("expected bool `{k}`"))),
            };
        match kind.as_str() {
            "task" => {
                let task = match obj.remove("task") {
                    None | Some(Value::Null) => None,
                    Some(v) => Some(serde_json::from_value(v).map_err(serde::de::Error::custom)?),
                };
                Ok(Self::Task { task })
            }
            "cas" => Ok(Self::Cas {
                ok: take_bool(&mut obj, "ok")?,
            }),
            "tasks" => Ok(Self::Tasks(
                serde_json::from_value(Value::Object(obj)).map_err(serde::de::Error::custom)?,
            )),
            "event_appended" => Ok(Self::EventAppended(
                serde_json::from_value(Value::Object(obj)).map_err(serde::de::Error::custom)?,
            )),
            "event" => {
                let event = match obj.remove("event") {
                    None | Some(Value::Null) => None,
                    Some(v) => Some(serde_json::from_value(v).map_err(serde::de::Error::custom)?),
                };
                Ok(Self::Event { event })
            }
            "events_polled" => {
                let events = match obj.remove("events") {
                    Some(v) => serde_json::from_value(v).map_err(serde::de::Error::custom)?,
                    None => return Err(serde::de::Error::missing_field("events")),
                };
                let event_cursors = match obj.remove("eventCursors") {
                    None | Some(Value::Null) => Vec::new(),
                    Some(v) => serde_json::from_value(v).map_err(serde::de::Error::custom)?,
                };
                let cursor = match obj.remove("cursor") {
                    Some(Value::String(s)) => s,
                    Some(_) => return Err(serde::de::Error::custom("expected string `cursor`")),
                    None => return Err(serde::de::Error::missing_field("cursor")),
                };
                Ok(Self::EventsPolled {
                    events,
                    event_cursors,
                    cursor,
                    truncated: take_opt_bool(&mut obj, "truncated")?,
                    has_more: take_opt_bool(&mut obj, "hasMore")?,
                    invalid_cursor: take_opt_bool(&mut obj, "invalidCursor")?,
                })
            }
            "capability" => Ok(Self::Capability {
                ok: take_bool(&mut obj, "ok")?,
                value: obj
                    .remove("value")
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
    fn done(response: Value) -> Self {
        Self::Done {
            response,
            wakes: Vec::new(),
        }
    }

    fn done_with(response: Value, wakes: Vec<String>) -> Self {
        Self::Done { response, wakes }
    }
}

struct CompiledTool {
    wire: ToolWire,
    input_validator: Validator,
    kind: CompiledToolKind,
}

enum CompiledToolKind {
    Direct { capability: String },
    Workflow(PreparedWorkflow),
}

struct CompiledEvent {
    wire: EventWire,
    filter_validator: Validator,
    poll_filter_validator: Validator,
    payload_validator: Validator,
}

struct CompiledCapability {
    input_schema: Option<Value>,
    input_validator: Option<Validator>,
    workflow_callable: bool,
}

/// Sans-IO MCP server state machine for tools, tasks, events, and Psychoscript workflows.
pub struct Engine {
    name: String,
    version: String,
    instructions: Option<String>,
    limits: VmLimits,
    label_policy: Arc<LabelPolicy>,
    task_ttl_ms: Option<u64>,
    poll_interval_ms: Option<u64>,
    claim_lease_ms: u64,
    max_event_poll_limit: usize,
    max_event_poll_bytes: usize,
    max_step_turns: u32,
    max_wake_batch: usize,
    max_active_steps: usize,
    tools: BTreeMap<String, CompiledTool>,
    capabilities: HashMap<String, CompiledCapability>,
    events: BTreeMap<String, CompiledEvent>,
    last_now_ms: u64,
    next_step_id: u64,
    pending: HashMap<u64, PendingStep>,
}

impl Engine {
    pub fn new(config: ServerConfig) -> Result<Self, ConfigError> {
        config.limits.validate().map_err(ConfigError)?;
        if config.max_step_turns == 0 || config.max_step_turns > MAX_STEP_TURNS_LIMIT {
            return Err(ConfigError(format!(
                "maxStepTurns must be in 1..={MAX_STEP_TURNS_LIMIT}"
            )));
        }
        if config.max_event_poll_limit == 0 {
            return Err(ConfigError("maxEventPollLimit must be >= 1".to_owned()));
        }
        if config.max_event_poll_bytes == 0 {
            return Err(ConfigError("maxEventPollBytes must be >= 1".to_owned()));
        }
        if config.claim_lease_ms == 0 {
            return Err(ConfigError("claimLeaseMs must be >= 1".to_owned()));
        }
        if config.max_wake_batch == 0 {
            return Err(ConfigError("maxWakeBatch must be >= 1".to_owned()));
        }
        if config.max_active_steps == 0 {
            return Err(ConfigError("maxActiveSteps must be >= 1".to_owned()));
        }

        let label_policy = Arc::new(
            LabelPolicy::compile(&config.labels, &config.capabilities, &config.events)
                .map_err(ConfigError)?,
        );

        let mut capabilities = HashMap::new();
        for cap in config.capabilities {
            if capabilities.contains_key(&cap.name) {
                return Err(ConfigError(format!("duplicate capability: {}", cap.name)));
            }
            let input_validator = match &cap.input_schema {
                Some(schema) => Some(compile_schema(schema, &format!("capability {}", cap.name))?),
                None => None,
            };
            capabilities.insert(
                cap.name,
                CompiledCapability {
                    input_schema: cap.input_schema,
                    input_validator,
                    workflow_callable: cap.workflow_callable,
                },
            );
        }

        let mut tools = BTreeMap::new();
        for tool in config.tools {
            if tools.contains_key(&tool.name) {
                return Err(ConfigError(format!("duplicate tool: {}", tool.name)));
            }
            let (input_schema, kind) = match tool.handler {
                ToolKind::Direct { capability } => {
                    if tool.input_schema.is_some() {
                        return Err(ConfigError(format!(
                            "direct tool {} inherits inputSchema from capability {capability}; remove the explicit inputSchema",
                            tool.name
                        )));
                    }
                    let Some(cap) = capabilities.get(&capability) else {
                        return Err(ConfigError(format!(
                            "direct tool {} references unknown capability {capability}",
                            tool.name
                        )));
                    };
                    (
                        cap.input_schema
                            .clone()
                            .unwrap_or_else(default_object_schema),
                        CompiledToolKind::Direct { capability },
                    )
                }
                ToolKind::Workflow { source, typescript } => (
                    tool.input_schema.unwrap_or_else(default_object_schema),
                    CompiledToolKind::Workflow(
                        prepare_workflow(
                            &tool.name,
                            &source,
                            typescript,
                            &config.limits,
                            &label_policy,
                        )
                        .map_err(ConfigError)?,
                    ),
                ),
            };
            let input_validator = compile_schema(&input_schema, &format!("tool {}", tool.name))?;
            let wire = ToolWire {
                name: tool.name.clone(),
                description: tool.description,
                input_schema,
            };
            tools.insert(
                tool.name,
                CompiledTool {
                    wire,
                    input_validator,
                    kind,
                },
            );
        }

        let mut events = BTreeMap::new();
        for ev in config.events {
            if events.contains_key(&ev.name) {
                return Err(ConfigError(format!("duplicate event: {}", ev.name)));
            }
            let payload_validator =
                compile_schema(&ev.payload_schema, &format!("event {} payload", ev.name))?;
            let filter_schema =
                derive_filter_schema(&ev.name, &ev.payload_schema, ev.filterable.as_deref())?;
            let restricted_poll = label_policy.restricted_poll_fields(&ev.name);
            if let Some(explicit) = ev.filterable.as_deref() {
                match &restricted_poll {
                    None if !explicit.is_empty() => {
                        return Err(ConfigError(format!(
                            "event {} cannot expose filterable properties when labels restrict all payload fields",
                            ev.name
                        )));
                    }
                    Some(set) => {
                        for prop in explicit {
                            if set.contains(prop) {
                                return Err(ConfigError(format!(
                                    "event {} filterable property {prop} is restricted by payloadFieldLabels",
                                    ev.name
                                )));
                            }
                        }
                    }
                    None => {}
                }
            }
            let poll_filter_schema =
                strip_restricted_filter_properties(&filter_schema, restricted_poll.as_ref());
            let restricted_wait = label_policy.restricted_wait_filter_fields(&ev.name);
            let wait_filter_schema =
                strip_restricted_filter_properties(&filter_schema, restricted_wait.as_ref());
            let filter_validator =
                compile_schema(&wait_filter_schema, &format!("event {} filter", ev.name))?;
            let poll_filter_validator = compile_schema(
                &poll_filter_schema,
                &format!("event {} poll filter", ev.name),
            )?;
            let wire = EventWire {
                name: ev.name.clone(),
                description: ev.description,
                delivery: vec!["poll".to_owned()],
                input_schema: poll_filter_schema,
                payload_schema: ev.payload_schema,
            };
            events.insert(
                ev.name,
                CompiledEvent {
                    wire,
                    filter_validator,
                    poll_filter_validator,
                    payload_validator,
                },
            );
        }

        Ok(Self {
            name: config.name,
            version: config.version,
            instructions: config.instructions,
            limits: config.limits,
            label_policy,
            task_ttl_ms: config.task_ttl_ms,
            poll_interval_ms: config.poll_interval_ms,
            claim_lease_ms: config.claim_lease_ms,
            max_event_poll_limit: config.max_event_poll_limit,
            max_event_poll_bytes: config.max_event_poll_bytes,
            max_step_turns: config.max_step_turns,
            max_wake_batch: config.max_wake_batch,
            max_active_steps: config.max_active_steps,
            tools,
            capabilities,
            events,
            last_now_ms: 0,
            next_step_id: 0,
            pending: HashMap::new(),
        })
    }

    pub fn active_steps(&self) -> usize {
        self.pending.len()
    }

    pub fn update_clock(&mut self, now_ms: u64) {
        self.last_now_ms = self.last_now_ms.max(now_ms);
    }

    pub fn max_host_step_turns(&self) -> u32 {
        let batch = u32::try_from(self.max_wake_batch).unwrap_or(16);
        let per_workflow = self.max_step_turns.saturating_mul(3).saturating_add(4);
        per_workflow
            .saturating_mul(batch.saturating_mul(2).saturating_add(1))
            .saturating_add(32)
    }

    pub fn cancel_step(&mut self, step_id: u64) {
        self.pending.remove(&step_id);
    }

    /// Compensates acknowledged claimed tasks (and verifies in-flight claim CAS ownership via
    /// `claim_token`) when the host aborts a step mid-flight, preserving committed wake tokens.
    pub fn abort_step(&mut self, step_id: u64, now_ms: u64) -> StepOutput {
        let Some(step) = self.pending.remove(&step_id) else {
            return StepOutput::done(json!({ "ok": true }));
        };
        let effective_now = if now_ms == 0 {
            self.last_now_ms
        } else {
            now_ms
        };
        let (verify, aborts, wakes) = collect_abort_state(step);
        if let Some(claim) = verify {
            let task_id = claim.task.task_id.clone();
            return self.park(
                PendingStep::AbortVerifyClaim {
                    claim: Box::new(claim),
                    remaining: aborts,
                    wakes,
                    now_ms: effective_now,
                },
                Effect::TaskGet { task_id },
            );
        }
        self.drive_abort_chain(aborts, wakes, effective_now)
    }

    fn drive_abort_chain(
        &mut self,
        mut remaining: Vec<ClaimedAbort>,
        wakes: Vec<String>,
        now_ms: u64,
    ) -> StepOutput {
        if remaining.is_empty() {
            return StepOutput::done_with(json!({ "ok": true }), wakes);
        }
        let mut abort = remaining.remove(0);
        abort.task.version = abort.task.version.saturating_add(1);
        abort.task.last_updated_at = format_iso8601(now_ms);

        if abort.side_effects_started {
            let msg = "task interrupted during execution".to_owned();
            abort.task.status = TaskStatus::Failed;
            abort.task.status_message = Some(msg.clone());
            abort.task.wait = None;
            abort.task.snapshot_b64 = None;
            abort.task.claimed_until_ms = None;
            abort.task.claimed_input = None;
            abort.task.claimed_event_cursor = None;
            abort.task.claim_token = None;
            abort.task.error = Some(error_object(ERR_INTERNAL, msg));
        } else if abort.recovered {
            abort.task.status = TaskStatus::Working;
            abort.task.claimed_until_ms = Some(0);
            abort.task.claim_token = None;
        } else {
            abort.task.status = abort.prior_status;
            abort.task.claimed_until_ms = None;
            abort.task.claimed_input = None;
            abort.task.claimed_event_cursor = None;
            abort.task.claim_token = None;
        }

        let effect = Effect::TaskPutIfVersion {
            expected_version: abort.expected_version,
            task: Box::new(abort.task),
        };
        self.park(
            PendingStep::AbortPersist {
                remaining,
                wakes,
                now_ms,
            },
            effect,
        )
    }

    pub fn start_request(&mut self, caller: Caller, request: Value, now_ms: u64) -> StepOutput {
        self.last_now_ms = now_ms;
        if !caller.is_valid() {
            return StepOutput::done(json_rpc_error(
                Value::Null,
                ERR_INVALID_REQUEST,
                "caller subject and tenant must be non-empty",
            ));
        }
        let (rpc_id, method, params) = match parse_incoming_message(request) {
            Ok(IncomingMessage::Notification) => {
                return StepOutput::done(Value::Null);
            }
            Ok(IncomingMessage::Request { id, method, params }) => (id, method, params),
            Err(msg) => {
                return StepOutput::done(json_rpc_error(Value::Null, ERR_INVALID_REQUEST, msg));
            }
        };

        match method.as_str() {
            "ping" => {
                StepOutput::done(json_rpc_result(rpc_id, json!({ "resultType": "complete" })))
            }
            "server/discover" => StepOutput::done(json_rpc_result(
                rpc_id,
                discover_result(
                    &self.name,
                    &self.version,
                    self.instructions.as_deref(),
                    !self.events.is_empty(),
                ),
            )),
            "tools/list" => {
                let list: Vec<&ToolWire> = self.tools.values().map(|t| &t.wire).collect();
                StepOutput::done(json_rpc_result(
                    rpc_id,
                    json!({
                        "resultType": "complete",
                        "ttlMs": 60_000,
                        "cacheScope": "private",
                        "tools": list,
                    }),
                ))
            }
            "tools/call" => self.start_tool_call(rpc_id, caller, params, now_ms),
            "tasks/get" => self.start_task_get(rpc_id, caller, params, now_ms),
            "tasks/update" => self.start_task_update(rpc_id, caller, params, now_ms),
            "tasks/cancel" => self.start_task_cancel(rpc_id, caller, params, now_ms),
            "events/list" => {
                if self.events.is_empty() {
                    return StepOutput::done(json_rpc_error(
                        rpc_id,
                        ERR_METHOD_NOT_FOUND,
                        "method not found",
                    ));
                }
                let list: Vec<&EventWire> = self.events.values().map(|e| &e.wire).collect();
                StepOutput::done(json_rpc_result(
                    rpc_id,
                    json!({
                        "resultType": "complete",
                        "events": list,
                    }),
                ))
            }
            "events/poll" => {
                if self.events.is_empty() {
                    return StepOutput::done(json_rpc_error(
                        rpc_id,
                        ERR_METHOD_NOT_FOUND,
                        "method not found",
                    ));
                }
                self.start_event_poll(rpc_id, caller, params, now_ms)
            }
            _ => StepOutput::done(json_rpc_error(
                rpc_id,
                ERR_METHOD_NOT_FOUND,
                "method not found",
            )),
        }
    }

    /// Host-initiated domain event ingestion: appends to the event store, then wakes one page of
    /// matching waiters (`max_wake`: `Some(0)` appends only; otherwise capped at `maxWakeBatch`).
    ///
    /// With an `idempotency_key` (1..=255 bytes) the first append wins; a duplicate still fans out
    /// using the stored event, so retrying an interrupted ingest resumes any un-claimed waiters
    /// (and recovers crashed in-flight claims once `claimLeaseMs` expires).
    /// The response carries an opaque `continuation` token for [`Engine::start_continue_wake`].
    pub fn start_ingest_event(
        &mut self,
        scope: EventScope,
        name: String,
        data: Value,
        idempotency_key: Option<String>,
        max_wake: Option<usize>,
        now_ms: u64,
    ) -> StepOutput {
        self.last_now_ms = now_ms;
        if !scope.is_valid() {
            return rejected(
                "invalid_scope",
                "event scope must specify exactly one non-empty tenant or subject",
            );
        }
        let Some(event_def) = self.events.get(&name) else {
            return rejected("unknown_event", "unknown event type");
        };
        if !event_def.payload_validator.is_valid(&data) {
            return rejected(
                "invalid_payload",
                "event payload does not match payloadSchema",
            );
        }
        let dedupe_key = match idempotency_key {
            Some(key) if key.is_empty() || key.len() > MAX_IDEMPOTENCY_KEY_BYTES => {
                return rejected("invalid_key", "idempotencyKey must be 1..=255 bytes");
            }
            Some(key) => Some(ingest_dedupe_key(&scope, &name, &key)),
            None => None,
        };
        let effect = Effect::EventAppend(EventAppendInput {
            scope: scope.clone(),
            name,
            timestamp: format_iso8601(now_ms),
            created_at_ms: now_ms,
            data,
            idempotency_key: dedupe_key,
        });
        self.park(
            PendingStep::IngestAppend {
                scope,
                page_limit: self.page_limit(max_wake),
                now_ms,
            },
            effect,
        )
    }

    /// Wakes the next page of waiters for an event named by a continuation token from
    /// `start_ingest_event`, a previous continue, or a `StepOutput::Done.wakes` entry.
    pub fn start_continue_wake(
        &mut self,
        token: &str,
        max_wake: Option<usize>,
        now_ms: u64,
    ) -> StepOutput {
        self.last_now_ms = now_ms;
        let Some(token_data) = WakeToken::decode(token) else {
            return rejected("invalid_token", "invalid wake continuation token");
        };
        if max_wake == Some(0) {
            return StepOutput::done(json!({
                "ok": true,
                "resumedTaskIds": [],
                "failedTaskIds": [],
                "continuation": token,
            }));
        }
        let effect = Effect::EventGet {
            scope: token_data.scope.clone(),
            event_id: token_data.event_id.clone(),
        };
        self.park(
            PendingStep::ContinueGet {
                token: token_data,
                page_limit: self.page_limit(max_wake),
                now_ms,
            },
            effect,
        )
    }

    fn page_limit(&self, max_wake: Option<usize>) -> usize {
        if max_wake == Some(0) {
            return 0;
        }
        let per_waiter = self
            .limits
            .max_snapshot_base64_len()
            .saturating_add(WAITER_RECORD_OVERHEAD_BYTES);
        let safe_max = (MAX_WAITER_PAGE_BYTES / per_waiter).max(1);
        let effective = self.max_wake_batch.min(safe_max);
        max_wake.map_or(effective, |n| n.min(effective))
    }

    fn start_wake_page(
        &mut self,
        scope: EventScope,
        stored: StoredEvent,
        after_task_id: Option<String>,
        page_limit: usize,
        now_ms: u64,
        origin: WakeOrigin,
    ) -> StepOutput {
        if page_limit == 0 {
            let continuation =
                WakeToken::new(scope, stored.record.event_id.clone(), after_task_id).encode();
            let wake = WakeLoop {
                event: stored.record,
                cursor: stored.cursor,
                remaining: Vec::new(),
                resumed_ids: Vec::new(),
                failed_ids: Vec::new(),
                continuation: Some(continuation),
                now_ms,
                origin,
                wakes: Vec::new(),
            };
            return self.advance_wake_loop(wake);
        }
        let effect = Effect::TaskFindWaiters {
            event_name: stored.record.name.clone(),
            scope: scope.clone(),
            limit: page_limit,
            after_task_id: after_task_id.clone(),
            event_cursor: Some(stored.cursor.clone()),
        };
        self.park(
            PendingStep::IngestFindWaiters {
                scope,
                stored,
                after_task_id,
                page_limit,
                now_ms,
                origin,
            },
            effect,
        )
    }

    pub fn resume_step(&mut self, step_id: u64, result: EffectResult) -> StepOutput {
        let Some(step) = self.pending.remove(&step_id) else {
            return StepOutput::done(json_rpc_error(
                Value::Null,
                ERR_INVALID_PARAMS,
                "unknown step id",
            ));
        };

        match step {
            PendingStep::AbortVerifyClaim {
                claim,
                mut remaining,
                wakes,
                now_ms,
            } => {
                if let EffectResult::Task { task: Some(loaded) } = result
                    && loaded.task_id == claim.task.task_id
                    && loaded.version == claim.expected_version
                    && loaded.status == TaskStatus::Working
                    && claim.task.claim_token.is_some()
                    && loaded.claim_token == claim.task.claim_token
                {
                    remaining.insert(0, *claim);
                }
                self.drive_abort_chain(remaining, wakes, now_ms)
            }

            PendingStep::AbortPersist {
                remaining,
                wakes,
                now_ms,
            } => self.drive_abort_chain(remaining, wakes, now_ms),

            PendingStep::DirectTool { rpc_id, capability } => match result {
                EffectResult::Capability { ok, value } => {
                    if !ok {
                        let msg = if self
                            .label_policy
                            .capability_restricts_public_errors(&capability)
                        {
                            "capability failed".to_owned()
                        } else {
                            sanitize_error(&value_to_message(&value))
                        };
                        return StepOutput::done(json_rpc_result(
                            rpc_id,
                            call_tool_result(Value::String(msg), true),
                        ));
                    }
                    let (payload, is_err) = if let Some(cap_labels) =
                        self.label_policy.capability(&capability)
                        && cap_labels.has_return_labels()
                    {
                        match self.label_policy.enforce_json_tool_return(
                            &value,
                            &cap_labels.returns,
                            &cap_labels.return_fields,
                        ) {
                            Ok(sanitized) => (sanitized, false),
                            Err(EnforceError::Denied) => (
                                Value::String("tool output blocked by label policy".to_owned()),
                                true,
                            ),
                            Err(
                                EnforceError::SizeLimit
                                | EnforceError::DepthLimit
                                | EnforceError::InvalidValue,
                            ) => (
                                Value::String("tool output exceeded limits".to_owned()),
                                true,
                            ),
                        }
                    } else {
                        (value, false)
                    };
                    StepOutput::done(json_rpc_result(rpc_id, call_tool_result(payload, is_err)))
                }
                _ => StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INTERNAL,
                    "unexpected effect result",
                )),
            },

            PendingStep::TaskGet {
                rpc_id,
                task_id,
                caller,
                now_ms,
            } => match result {
                EffectResult::Task { task: Some(task) }
                    if task.task_id == task_id
                        && task.caller == caller
                        && !task.is_expired(now_ms) =>
                {
                    StepOutput::done(json_rpc_result(rpc_id, task.to_get_task_result(now_ms)))
                }
                EffectResult::Task { .. } => {
                    StepOutput::done(json_rpc_error(rpc_id, ERR_INVALID_PARAMS, "task not found"))
                }
                _ => StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INTERNAL,
                    "unexpected effect result",
                )),
            },

            PendingStep::TaskCancelLoad {
                rpc_id,
                task_id,
                caller,
                now_ms,
            } => match result {
                EffectResult::Task {
                    task: Some(mut task),
                } if task.task_id == task_id
                    && task.caller == caller
                    && !task.is_expired(now_ms) =>
                {
                    if task.status.is_terminal() {
                        return StepOutput::done(json_rpc_result(rpc_id, task_ack_result()));
                    }
                    let expected_version = task.version;
                    task.version = task.version.saturating_add(1);
                    task.status = TaskStatus::Cancelled;
                    task.status_message = Some("cancelled by client".to_owned());
                    task.last_updated_at = format_iso8601(now_ms);
                    task.wait = None;
                    task.snapshot_b64 = None;
                    task.claimed_until_ms = None;
                    task.claimed_input = None;
                    task.claimed_event_cursor = None;
                    task.claim_token = None;
                    let effect = Effect::TaskPutIfVersion {
                        expected_version,
                        task,
                    };
                    self.park(PendingStep::TaskCancelPersist { rpc_id }, effect)
                }
                EffectResult::Task { .. } => {
                    StepOutput::done(json_rpc_error(rpc_id, ERR_INVALID_PARAMS, "task not found"))
                }
                _ => StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INTERNAL,
                    "unexpected effect result",
                )),
            },

            PendingStep::TaskCancelPersist { rpc_id } => match result {
                EffectResult::Cas { ok: true } => {
                    StepOutput::done(json_rpc_result(rpc_id, task_ack_result()))
                }
                EffectResult::Cas { ok: false } => StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "task state changed concurrently; retry",
                )),
                _ => StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INTERNAL,
                    "unexpected effect result",
                )),
            },

            PendingStep::TaskUpdateLoad {
                rpc_id,
                caller,
                params,
                now_ms,
            } => self.handle_task_update_loaded(rpc_id, caller, params, now_ms, result),

            PendingStep::TaskUpdateClaim(claim) => self.handle_task_update_claimed(*claim, result),

            PendingStep::EventPoll { rpc_id, event_name } => match result {
                EffectResult::EventsPolled {
                    mut events,
                    event_cursors,
                    mut cursor,
                    mut truncated,
                    mut has_more,
                    invalid_cursor,
                } => {
                    if invalid_cursor {
                        return StepOutput::done(json_rpc_error(
                            rpc_id,
                            ERR_INVALID_PARAMS,
                            "invalid poll cursor",
                        ));
                    }
                    if let Some(ev_labels) = self.label_policy.event(&event_name)
                        && ev_labels.has_payload_labels()
                    {
                        let empty = psychoscript::Labels::default();
                        let per_event_cursors = (event_cursors.len() == events.len())
                            .then_some(event_cursors.as_slice());
                        let mut filtered = Vec::with_capacity(events.len());
                        let mut total_bytes = 0usize;
                        let mut last_consumed_cursor: Option<&str> = None;
                        for (idx, mut ev) in events.into_iter().enumerate() {
                            let ev_cursor = per_event_cursors
                                .and_then(|cs| cs.get(idx))
                                .map(String::as_str);
                            match self.label_policy.enforce_json_tool_return(
                                &ev.data,
                                &empty,
                                &ev_labels.payload_fields,
                            ) {
                                Ok(sanitized) => {
                                    ev.data = sanitized;
                                    let item_bytes = serde_json::to_vec(&ev)
                                        .map(|b| b.len())
                                        .unwrap_or(usize::MAX);
                                    if item_bytes > self.max_event_poll_bytes {
                                        truncated = true;
                                        last_consumed_cursor = ev_cursor;
                                        continue;
                                    }
                                    if total_bytes.saturating_add(item_bytes)
                                        > self.max_event_poll_bytes
                                    {
                                        if let Some(resume_cursor) = last_consumed_cursor {
                                            cursor = resume_cursor.to_owned();
                                            has_more = true;
                                        } else {
                                            truncated = true;
                                        }
                                        break;
                                    }
                                    total_bytes = total_bytes.saturating_add(item_bytes);
                                    last_consumed_cursor = ev_cursor;
                                    filtered.push(ev);
                                }
                                Err(EnforceError::Denied) => {
                                    last_consumed_cursor = ev_cursor;
                                }
                                Err(
                                    EnforceError::SizeLimit
                                    | EnforceError::DepthLimit
                                    | EnforceError::InvalidValue,
                                ) => {
                                    truncated = true;
                                    last_consumed_cursor = ev_cursor;
                                }
                            }
                        }
                        events = filtered;
                    }
                    StepOutput::done(json_rpc_result(
                        rpc_id,
                        json!({
                            "resultType": "complete",
                            "events": events,
                            "cursor": cursor,
                            "truncated": truncated,
                            "hasMore": has_more,
                            "nextPollMs": self.poll_interval_ms.unwrap_or(1_000),
                        }),
                    ))
                }
                _ => StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INTERNAL,
                    "unexpected effect result",
                )),
            },

            PendingStep::WorkflowFence { state, pending } => {
                self.handle_workflow_fence(*state, pending, result)
            }

            PendingStep::WorkflowEffect { state, expected } => {
                self.handle_workflow_effect_result(*state, expected, result)
            }

            PendingStep::WorkflowHead {
                state,
                event_name,
                filter,
                snapshot_b64,
            } => match result {
                EffectResult::EventsPolled {
                    cursor,
                    invalid_cursor: false,
                    ..
                } => {
                    let status_message = format!("waiting for event {event_name}");
                    let wait = WaitCondition::Event {
                        event_name,
                        filter,
                        after_cursor: Some(cursor),
                    };
                    self.persist_suspended_workflow(
                        *state,
                        TaskStatus::Working,
                        Some(status_message),
                        wait,
                        snapshot_b64,
                    )
                }
                _ => self.finish_workflow_infra_error(*state, "unexpected effect result"),
            },

            PendingStep::WorkflowPersist {
                finish,
                created_task,
                wake,
                wakes,
                ..
            } => self.handle_workflow_persisted(
                finish,
                created_task,
                wake.map(|w| *w),
                wakes,
                result,
            ),

            PendingStep::IngestAppend {
                scope,
                page_limit,
                now_ms,
            } => match result {
                EffectResult::EventAppended(EventAppended {
                    record,
                    cursor,
                    duplicate,
                }) => self.start_wake_page(
                    scope.clone(),
                    StoredEvent {
                        scope,
                        record,
                        cursor,
                    },
                    None,
                    page_limit,
                    now_ms,
                    WakeOrigin::Ingest { duplicate },
                ),
                _ => rejected("store_error", "unexpected effect result"),
            },

            PendingStep::ContinueGet {
                token,
                page_limit,
                now_ms,
            } => match result {
                EffectResult::Event {
                    event: Some(stored),
                } if stored.scope == token.scope
                    && stored.record.event_id == token.event_id
                    && self.events.contains_key(&stored.record.name) =>
                {
                    self.start_wake_page(
                        token.scope,
                        stored,
                        token.after_task_id,
                        page_limit,
                        now_ms,
                        WakeOrigin::Continue,
                    )
                }
                EffectResult::Event { .. } => {
                    rejected("event_not_found", "wake event not found in scope")
                }
                _ => rejected("store_error", "unexpected effect result"),
            },

            PendingStep::IngestFindWaiters {
                scope,
                stored,
                after_task_id,
                page_limit,
                now_ms,
                origin,
            } => match result {
                EffectResult::Tasks(WaiterPage { tasks, has_more }) => {
                    let page_truncated = tasks.len() > page_limit;
                    let page: Vec<TaskRecord> = tasks.into_iter().take(page_limit).collect();
                    let last_seen = page.last().map(|t| t.task_id.clone());
                    let advanced = last_seen.as_deref().is_some_and(|last| {
                        after_task_id.as_deref().is_none_or(|after| last > after)
                    });
                    let continuation = ((has_more || page_truncated) && advanced).then(|| {
                        WakeToken::new(scope.clone(), stored.record.event_id.clone(), last_seen)
                            .encode()
                    });

                    let event = stored.record;
                    let matching: Vec<TaskRecord> = page
                        .into_iter()
                        .rev()
                        .filter(|task| {
                            !task.is_expired(now_ms)
                                && !task.is_claim_active(now_ms)
                                && task.last_event_id.as_deref() != Some(event.event_id.as_str())
                                && scope.matches_caller(&task.caller)
                                && task.wait.as_ref().is_some_and(|wait| {
                                    wait.accepts_event_cursor(Some(&stored.cursor))
                                        && matches!(
                                            wait,
                                            WaitCondition::Event { event_name, filter, .. }
                                            if *event_name == event.name
                                                && filter
                                                    .as_ref()
                                                    .is_none_or(|f| matches_filter(f, &event.data))
                                        )
                                })
                        })
                        .collect();
                    let wake = WakeLoop {
                        event,
                        cursor: stored.cursor,
                        remaining: matching,
                        resumed_ids: Vec::new(),
                        failed_ids: Vec::new(),
                        continuation,
                        now_ms,
                        origin,
                        wakes: Vec::new(),
                    };
                    self.advance_wake_loop(wake)
                }
                _ => rejected("store_error", "unexpected effect result"),
            },

            PendingStep::IngestClaimWaiter {
                task,
                snapshot_b64,
                resume_value,
                recovered,
                wake,
            } => self.handle_waiter_claimed(
                *task,
                snapshot_b64,
                resume_value,
                recovered,
                *wake,
                result,
            ),
        }
    }

    fn start_tool_call(
        &mut self,
        rpc_id: Value,
        caller: Caller,
        params: Option<Value>,
        now_ms: u64,
    ) -> StepOutput {
        let client_caps = ClientCapabilities::from_params(params.as_ref());
        let params: CallToolParams = match params.and_then(|v| serde_json::from_value(v).ok()) {
            Some(p) => p,
            None => {
                return StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "invalid tools/call params",
                ));
            }
        };
        let args = params.arguments.unwrap_or_else(|| json!({}));
        let Some(tool) = self.tools.get(&params.name) else {
            return StepOutput::done(json_rpc_error(rpc_id, ERR_INVALID_PARAMS, "unknown tool"));
        };
        if !tool.input_validator.is_valid(&args) {
            return StepOutput::done(json_rpc_error(
                rpc_id,
                ERR_INVALID_PARAMS,
                "tool arguments do not match inputSchema",
            ));
        }

        match &tool.kind {
            CompiledToolKind::Direct { capability } => {
                if let Err(msg) = self.validate_capability_args(capability, &args, true) {
                    return StepOutput::done(json_rpc_error(rpc_id, ERR_INVALID_PARAMS, msg));
                }
                let cap_name = capability.clone();
                let effect = Effect::CallCapability {
                    capability: cap_name.clone(),
                    caller,
                    args,
                    idempotency_key: format!("direct:{}", Uuid::new_v4()),
                };
                self.park(
                    PendingStep::DirectTool {
                        rpc_id,
                        capability: cap_name,
                    },
                    effect,
                )
            }
            CompiledToolKind::Workflow(prepared) => {
                let build_tag = prepared.build_tag.clone();
                match WorkflowSession::start(prepared, &args, &self.limits, &self.label_policy) {
                    Ok((session, turn)) => {
                        let task_id = format!("task_{}", Uuid::new_v4());
                        let input_digest = canonical_value_digest(&args);
                        let state = WorkflowState {
                            session,
                            caller,
                            tool_name: params.name,
                            build_tag,
                            task_id,
                            round: 0,
                            input_digest,
                            call_seq: 0,
                            now_ms,
                            turns: 0,
                            consumed_event_id: None,
                            consumed_event_cursor: None,
                            recovered: false,
                            side_effects_started: false,
                            pending_wakes: Vec::new(),
                            mode: WorkflowMode::Fresh {
                                rpc_id,
                                client_caps,
                            },
                        };
                        self.drive_workflow_turn(state, turn)
                    }
                    Err(err) => StepOutput::done(json_rpc_result(
                        rpc_id,
                        call_tool_result(Value::String(sanitize_vm_error(&err)), true),
                    )),
                }
            }
        }
    }

    fn start_task_get(
        &mut self,
        rpc_id: Value,
        caller: Caller,
        params: Option<Value>,
        now_ms: u64,
    ) -> StepOutput {
        let params: GetTaskParams = match params.and_then(|v| serde_json::from_value(v).ok()) {
            Some(p) => p,
            None => {
                return StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "invalid tasks/get params",
                ));
            }
        };
        let task_id = params.task_id;
        self.park(
            PendingStep::TaskGet {
                rpc_id,
                task_id: task_id.clone(),
                caller,
                now_ms,
            },
            Effect::TaskGet { task_id },
        )
    }

    fn start_task_update(
        &mut self,
        rpc_id: Value,
        caller: Caller,
        params: Option<Value>,
        now_ms: u64,
    ) -> StepOutput {
        let params: UpdateTaskParams = match params.and_then(|v| serde_json::from_value(v).ok()) {
            Some(p) => p,
            None => {
                return StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "invalid tasks/update params",
                ));
            }
        };
        let task_id = params.task_id.clone();
        self.park(
            PendingStep::TaskUpdateLoad {
                rpc_id,
                caller,
                params,
                now_ms,
            },
            Effect::TaskGet { task_id },
        )
    }

    fn start_task_cancel(
        &mut self,
        rpc_id: Value,
        caller: Caller,
        params: Option<Value>,
        now_ms: u64,
    ) -> StepOutput {
        let params: CancelTaskParams = match params.and_then(|v| serde_json::from_value(v).ok()) {
            Some(p) => p,
            None => {
                return StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "invalid tasks/cancel params",
                ));
            }
        };
        let task_id = params.task_id;
        self.park(
            PendingStep::TaskCancelLoad {
                rpc_id,
                task_id: task_id.clone(),
                caller,
                now_ms,
            },
            Effect::TaskGet { task_id },
        )
    }

    fn start_event_poll(
        &mut self,
        rpc_id: Value,
        caller: Caller,
        params: Option<Value>,
        now_ms: u64,
    ) -> StepOutput {
        let params: PollEventsParams = match params.and_then(|v| serde_json::from_value(v).ok()) {
            Some(p) => p,
            None => {
                return StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "invalid events/poll params",
                ));
            }
        };
        let Some(event_def) = self.events.get(&params.name) else {
            return StepOutput::done(json_rpc_error(
                rpc_id,
                ERR_INVALID_PARAMS,
                "unknown event type",
            ));
        };
        if let Some(args) = &params.arguments
            && !event_def.poll_filter_validator.is_valid(args)
        {
            return StepOutput::done(json_rpc_error(
                rpc_id,
                ERR_INVALID_PARAMS,
                "event arguments do not match inputSchema",
            ));
        }
        if let Some(cursor) = &params.cursor
            && (cursor.is_empty() || cursor.len() > 256 || cursor.chars().any(char::is_control))
        {
            return StepOutput::done(json_rpc_error(
                rpc_id,
                ERR_INVALID_PARAMS,
                "invalid poll cursor",
            ));
        }
        let limit = match params.max_events {
            Some(0) => {
                return StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "maxEvents must be >= 1",
                ));
            }
            Some(n) => n.min(self.max_event_poll_limit),
            None => self.max_event_poll_limit,
        };
        let event_name = params.name;
        let effect = Effect::EventPoll {
            scope: caller.event_scope(),
            name: event_name.clone(),
            arguments: params.arguments,
            after_cursor: params.cursor,
            max_age_ms: params.max_age_ms,
            now_ms,
            limit,
            max_bytes: self.max_event_poll_bytes,
        };
        self.park(PendingStep::EventPoll { rpc_id, event_name }, effect)
    }

    fn handle_task_update_loaded(
        &mut self,
        rpc_id: Value,
        caller: Caller,
        params: UpdateTaskParams,
        now_ms: u64,
        result: EffectResult,
    ) -> StepOutput {
        let task = match result {
            EffectResult::Task { task: Some(task) }
                if task.task_id == params.task_id
                    && task.caller == caller
                    && !task.is_expired(now_ms) =>
            {
                *task
            }
            EffectResult::Task { .. } => {
                return StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "task not found",
                ));
            }
            _ => {
                return StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INTERNAL,
                    "unexpected effect result",
                ));
            }
        };

        if task.is_claim_active(now_ms) {
            return StepOutput::done(json_rpc_error(
                rpc_id,
                ERR_INVALID_PARAMS,
                "task already resumed or updated concurrently",
            ));
        }

        let awaiting_input = matches!(
            (&task.status, &task.wait),
            (
                TaskStatus::InputRequired,
                Some(WaitCondition::InputRequired { .. })
            )
        ) || (task.status == TaskStatus::Working
            && task.claimed_until_ms.is_some()
            && matches!(&task.wait, Some(WaitCondition::InputRequired { .. })));

        if !awaiting_input {
            return StepOutput::done(json_rpc_error(
                rpc_id,
                ERR_INVALID_PARAMS,
                "task is not waiting for input",
            ));
        }
        let Some(WaitCondition::InputRequired {
            key,
            requested_schema,
            ..
        }) = &task.wait
        else {
            return StepOutput::done(json_rpc_error(
                rpc_id,
                ERR_INTERNAL,
                "task missing pending input request",
            ));
        };

        if params.input_responses.len() != 1 {
            return StepOutput::done(json_rpc_error(
                rpc_id,
                ERR_INVALID_PARAMS,
                "inputResponses must match pending inputRequests",
            ));
        }
        let Some(raw_response) = params.input_responses.get(key) else {
            return StepOutput::done(json_rpc_error(
                rpc_id,
                ERR_INVALID_PARAMS,
                "inputResponses key does not match pending request",
            ));
        };
        let mut elicit_response: ElicitResponse = match serde_json::from_value(raw_response.clone())
        {
            Ok(resp) => resp,
            Err(_) => {
                return StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "invalid elicitation response payload",
                ));
            }
        };
        if elicit_response.action == ElicitAction::Accept {
            let Some(content) = &elicit_response.content else {
                return StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "accepted elicitation must include content",
                ));
            };
            let Ok(validator) = build_validator(requested_schema) else {
                return StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INTERNAL,
                    "invalid pending schema",
                ));
            };
            if !validator.is_valid(content) {
                return StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "elicitation content does not match requestedSchema",
                ));
            }
        } else {
            elicit_response.content = None;
        }

        let Some(snapshot_b64) = task.snapshot_b64.clone() else {
            return StepOutput::done(json_rpc_error(
                rpc_id,
                ERR_INTERNAL,
                "task snapshot missing",
            ));
        };

        let Ok(incoming_resume_value) = serde_json::to_value(&elicit_response) else {
            return StepOutput::done(json_rpc_error(
                rpc_id,
                ERR_INTERNAL,
                "failed to encode elicitation response",
            ));
        };

        let expected_version = task.version;
        let recovering = task.claimed_until_ms.is_some();
        let (resume_value, reuse_round) = if recovering {
            match task.claimed_input.clone() {
                Some(accepted) => (accepted, true),
                None => (incoming_resume_value, false),
            }
        } else {
            (incoming_resume_value, false)
        };
        let mut claimed = task;
        claimed.version = claimed.version.saturating_add(1);
        if !reuse_round {
            claimed.round = claimed.round.saturating_add(1);
        }
        claimed.status = TaskStatus::Working;
        claimed.last_updated_at = format_iso8601(now_ms);
        claimed.claimed_until_ms = Some(now_ms.saturating_add(self.claim_lease_ms));
        claimed.claimed_input = Some(resume_value.clone());
        claimed.claim_token = Some(Uuid::new_v4().to_string());

        let effect = Effect::TaskPutIfVersion {
            expected_version,
            task: Box::new(claimed.clone()),
        };
        self.park(
            PendingStep::TaskUpdateClaim(Box::new(TaskUpdateClaim {
                rpc_id,
                task: claimed,
                prior_status: TaskStatus::InputRequired,
                snapshot_b64,
                resume_value,
                recovered: reuse_round,
                now_ms,
            })),
            effect,
        )
    }

    fn handle_task_update_claimed(
        &mut self,
        claim: TaskUpdateClaim,
        result: EffectResult,
    ) -> StepOutput {
        let TaskUpdateClaim {
            rpc_id,
            task,
            prior_status,
            snapshot_b64,
            resume_value,
            recovered,
            now_ms,
        } = claim;
        match result {
            EffectResult::Cas { ok: true } => {}
            EffectResult::Cas { ok: false } => {
                return StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "task already resumed or updated concurrently",
                ));
            }
            _ => {
                return StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INTERNAL,
                    "unexpected effect result",
                ));
            }
        }

        let expected_version = task.version;
        self.restore_and_resume_task(ResumeTaskRequest {
            task,
            snapshot_b64,
            resume_value,
            consumed_event_id: None,
            consumed_event_cursor: None,
            recovered,
            now_ms,
            mode: ResumeMode::UpdateTask {
                rpc_id: rpc_id.clone(),
                expected_version,
                prior_status,
            },
            fail_finish: PersistFinish::TaskAck { rpc_id },
            wake: None,
        })
    }

    fn advance_wake_loop(&mut self, mut wake: WakeLoop) -> StepOutput {
        let incoming_event_payload = json!({
            "eventId": wake.event.event_id,
            "name": wake.event.name,
            "timestamp": wake.event.timestamp,
            "data": wake.event.data,
        });
        let claim_now = self.last_now_ms.max(wake.now_ms);
        while let Some(task) = wake.remaining.pop() {
            if task.is_expired(claim_now) || task.is_claim_active(claim_now) {
                continue;
            }
            let Some(snapshot_b64) = task.snapshot_b64.clone() else {
                continue;
            };
            let expected_version = task.version;
            let recovering = task.claimed_until_ms.is_some();
            let (resume_value, claimed_cursor, reuse_round) = if recovering {
                match task.claimed_input.clone() {
                    Some(accepted) => (accepted, task.claimed_event_cursor.clone(), true),
                    None => (
                        incoming_event_payload.clone(),
                        Some(wake.cursor.clone()),
                        false,
                    ),
                }
            } else {
                (
                    incoming_event_payload.clone(),
                    Some(wake.cursor.clone()),
                    false,
                )
            };
            let mut claimed = task;
            claimed.version = claimed.version.saturating_add(1);
            if !reuse_round {
                claimed.round = claimed.round.saturating_add(1);
            }
            claimed.status = TaskStatus::Working;
            claimed.last_updated_at = format_iso8601(claim_now);
            claimed.claimed_until_ms = Some(claim_now.saturating_add(self.claim_lease_ms));
            claimed.claimed_input = Some(resume_value.clone());
            claimed.claimed_event_cursor = claimed_cursor;
            claimed.claim_token = Some(Uuid::new_v4().to_string());

            let effect = Effect::TaskPutIfVersion {
                expected_version,
                task: Box::new(claimed.clone()),
            };
            return self.park(
                PendingStep::IngestClaimWaiter {
                    task: Box::new(claimed),
                    snapshot_b64,
                    resume_value,
                    recovered: reuse_round,
                    wake: Box::new(wake),
                },
                effect,
            );
        }

        let mut response = json!({
            "ok": true,
            "resumedTaskIds": wake.resumed_ids,
            "failedTaskIds": wake.failed_ids,
            "continuation": wake.continuation,
        });
        if let WakeOrigin::Ingest { duplicate } = wake.origin {
            response["event"] = json!(wake.event);
            response["cursor"] = json!(wake.cursor);
            response["duplicate"] = json!(duplicate);
        }
        StepOutput::done_with(response, wake.wakes)
    }

    fn handle_waiter_claimed(
        &mut self,
        task: TaskRecord,
        snapshot_b64: String,
        resume_value: Value,
        recovered: bool,
        wake: WakeLoop,
        result: EffectResult,
    ) -> StepOutput {
        match result {
            EffectResult::Cas { ok: true } => {}
            EffectResult::Cas { ok: false } => return self.advance_wake_loop(wake),
            _ => {
                return StepOutput::done_with(
                    json!({ "ok": false, "code": "store_error", "error": "unexpected effect result" }),
                    wake.wakes,
                );
            }
        }

        let now_ms = self.last_now_ms.max(wake.now_ms);
        let task_id = task.task_id.clone();
        let expected_version = task.version;
        let consumed_event_id = resume_value
            .get("eventId")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let consumed_event_cursor = task.claimed_event_cursor.clone();

        self.restore_and_resume_task(ResumeTaskRequest {
            task,
            snapshot_b64,
            resume_value,
            consumed_event_id,
            consumed_event_cursor,
            recovered,
            now_ms,
            mode: ResumeMode::WakeTask { expected_version },
            fail_finish: PersistFinish::WakeContinue {
                task_id,
                failed: true,
                redeliver_task: None,
            },
            wake: Some(wake),
        })
    }

    fn restore_and_resume_task(&mut self, req: ResumeTaskRequest) -> StepOutput {
        let ResumeTaskRequest {
            task,
            snapshot_b64,
            resume_value,
            consumed_event_id,
            consumed_event_cursor,
            recovered,
            now_ms,
            mode,
            fail_finish,
            wake,
        } = req;

        let Some(prepared) = self.workflow_spec(&task.tool_name) else {
            return self.fail_claimed_task(
                task,
                now_ms,
                fail_finish,
                wake,
                "task build version expired; restart the tool",
            );
        };
        if prepared.build_tag != task.build_tag {
            return self.fail_claimed_task(
                task,
                now_ms,
                fail_finish,
                wake,
                "task build version expired; restart the tool",
            );
        }

        if snapshot_b64.len() > self.limits.max_snapshot_base64_len() {
            return self.fail_claimed_task(
                task,
                now_ms,
                fail_finish,
                wake,
                "workflow snapshot exceeded size limit",
            );
        }
        let Ok(bytes) = BASE64.decode(&snapshot_b64) else {
            return self.fail_claimed_task(
                task,
                now_ms,
                fail_finish,
                wake,
                "task snapshot could not be decoded",
            );
        };
        let mut session =
            match WorkflowSession::restore(&bytes, &prepared, &self.limits, &self.label_policy) {
                Ok(s) => s,
                Err(err) => {
                    return self.fail_claimed_task(
                        task,
                        now_ms,
                        fail_finish,
                        wake,
                        &sanitize_vm_error(&err),
                    );
                }
            };

        let turn_res = if self.label_policy.is_enabled()
            && matches!(mode, ResumeMode::WakeTask { .. })
            && let Some(WaitCondition::Event { event_name, .. }) = &task.wait
        {
            match self
                .label_policy
                .label_event_record(event_name, &resume_value)
            {
                Ok(host_val) => session.resume_host(true, host_val),
                Err(msg) => Err(VmError::Runtime(msg)),
            }
        } else {
            session.resume(true, &resume_value)
        };
        let turn = match turn_res {
            Ok(turn) => turn,
            Err(err) => {
                return self.fail_claimed_task(
                    task,
                    now_ms,
                    fail_finish,
                    wake,
                    &sanitize_vm_error(&err),
                );
            }
        };

        let caller = task.caller.clone();
        let tool_name = task.tool_name.clone();
        let build_tag = task.build_tag.clone();
        let task_id = task.task_id.clone();
        let round = task.round;
        let input_digest = canonical_value_digest(&resume_value);

        let workflow_mode = match mode {
            ResumeMode::UpdateTask {
                rpc_id,
                expected_version,
                prior_status,
            } => WorkflowMode::UpdateTask {
                rpc_id,
                expected_version,
                prior_status,
                base_task: Box::new(task),
            },
            ResumeMode::WakeTask { expected_version } => match wake {
                Some(w) => WorkflowMode::WakeTask {
                    wake: Box::new(w),
                    expected_version,
                    base_task: Box::new(task),
                },
                None => return rejected("internal", "missing wake state"),
            },
        };

        let state = WorkflowState {
            session,
            caller,
            tool_name,
            build_tag,
            task_id,
            round,
            input_digest,
            call_seq: 0,
            now_ms,
            turns: 0,
            consumed_event_id,
            consumed_event_cursor,
            recovered,
            side_effects_started: false,
            pending_wakes: Vec::new(),
            mode: workflow_mode,
        };
        self.drive_workflow_turn(state, turn)
    }

    fn drive_workflow_turn(&mut self, mut state: WorkflowState, mut turn: VmTurn) -> StepOutput {
        let mut sync_errors = 0u32;
        loop {
            if state.turns >= self.max_step_turns {
                return self.finish_workflow_infra_error(state, "workflow exceeded step limit");
            }
            state.turns = state.turns.saturating_add(1);

            let sync_err_msg = match turn {
                VmTurn::Done { value } => {
                    return self.finish_workflow_tool_result(state, value, false);
                }
                VmTurn::Error { message } => {
                    return self.finish_workflow_tool_result(
                        state,
                        Value::String(sanitize_error(&message)),
                        true,
                    );
                }
                VmTurn::Call { name, args } => {
                    if let Err(msg) = self.validate_capability_args(&name, &args, false) {
                        msg
                    } else if state.needs_cancel_fence() {
                        let task_id = state.task_id.clone();
                        return self.park(
                            PendingStep::WorkflowFence {
                                state: Box::new(state),
                                pending: FencedAction::Call { name, args },
                            },
                            Effect::TaskGet { task_id },
                        );
                    } else {
                        return self.dispatch_workflow_call(state, name, args);
                    }
                }
                VmTurn::EmitEvent {
                    event_name,
                    payload,
                } => {
                    let Some(ev) = self.events.get(&event_name) else {
                        sync_errors = sync_errors.saturating_add(1);
                        if sync_errors > MAX_SYNC_ERROR_RESUMES {
                            return self.finish_workflow_infra_error(
                                state,
                                "workflow exceeded validation error limit",
                            );
                        }
                        match state
                            .session
                            .resume(false, &Value::String("unknown event type".to_owned()))
                        {
                            Ok(next) => {
                                turn = next;
                                continue;
                            }
                            Err(err) => {
                                return self
                                    .finish_workflow_infra_error(state, &sanitize_vm_error(&err));
                            }
                        }
                    };
                    if !ev.payload_validator.is_valid(&payload) {
                        "event payload does not match payloadSchema".to_owned()
                    } else if state.needs_cancel_fence() {
                        let task_id = state.task_id.clone();
                        return self.park(
                            PendingStep::WorkflowFence {
                                state: Box::new(state),
                                pending: FencedAction::EmitEvent {
                                    event_name,
                                    payload,
                                },
                            },
                            Effect::TaskGet { task_id },
                        );
                    } else {
                        return self.dispatch_workflow_emit(state, event_name, payload);
                    }
                }
                VmTurn::Elicit {
                    message,
                    requested_schema,
                } => {
                    if let WorkflowMode::Fresh {
                        rpc_id,
                        client_caps,
                    } = &state.mode
                        && (!client_caps.tasks || !client_caps.elicitation)
                    {
                        let response = missing_capabilities_error(
                            rpc_id.clone(),
                            !client_caps.tasks,
                            !client_caps.elicitation,
                        );
                        return StepOutput::done_with(response, state.pending_wakes);
                    }
                    if message.is_empty() || message.chars().count() > MAX_ELICIT_MESSAGE_CHARS {
                        "elicitation message must be non-empty and bounded".to_owned()
                    } else if !validate_elicit_schema(&requested_schema) {
                        "elicitation requestedSchema must be a valid flat JSON Schema object"
                            .to_owned()
                    } else {
                        let snapshot_b64 = match state.session.save() {
                            Ok(bytes) => BASE64.encode(bytes),
                            Err(err) => {
                                return self
                                    .finish_workflow_infra_error(state, &sanitize_vm_error(&err));
                            }
                        };
                        let key = format!("req_{}", state.round.saturating_add(1));
                        let wait = WaitCondition::InputRequired {
                            key,
                            message: message.clone(),
                            requested_schema,
                        };
                        return self.persist_suspended_workflow(
                            state,
                            TaskStatus::InputRequired,
                            Some(message),
                            wait,
                            snapshot_b64,
                        );
                    }
                }
                VmTurn::WaitEvent { event_name, filter } => {
                    if let WorkflowMode::Fresh {
                        rpc_id,
                        client_caps,
                    } = &state.mode
                        && !client_caps.tasks
                    {
                        let response = missing_capabilities_error(rpc_id.clone(), true, false);
                        return StepOutput::done_with(response, state.pending_wakes);
                    }
                    let Some(ev) = self.events.get(&event_name) else {
                        sync_errors = sync_errors.saturating_add(1);
                        if sync_errors > MAX_SYNC_ERROR_RESUMES {
                            return self.finish_workflow_infra_error(
                                state,
                                "workflow exceeded validation error limit",
                            );
                        }
                        match state
                            .session
                            .resume(false, &Value::String("unknown event type".to_owned()))
                        {
                            Ok(next) => {
                                turn = next;
                                continue;
                            }
                            Err(err) => {
                                return self
                                    .finish_workflow_infra_error(state, &sanitize_vm_error(&err));
                            }
                        }
                    };
                    let filter = filter.filter(|f| !f.is_null());
                    if filter
                        .as_ref()
                        .is_some_and(|f| !ev.filter_validator.is_valid(f))
                    {
                        "waitEvent filter does not match event inputSchema".to_owned()
                    } else {
                        let snapshot_b64 = match state.session.save() {
                            Ok(bytes) => BASE64.encode(bytes),
                            Err(err) => {
                                return self
                                    .finish_workflow_infra_error(state, &sanitize_vm_error(&err));
                            }
                        };
                        if state.recovered
                            && state.pending_wakes.is_empty()
                            && let Some(after_cursor) = state.consumed_event_cursor.clone()
                        {
                            let status_message = format!("waiting for event {event_name}");
                            let wait = WaitCondition::Event {
                                event_name,
                                filter,
                                after_cursor: Some(after_cursor),
                            };
                            return self.persist_suspended_workflow(
                                state,
                                TaskStatus::Working,
                                Some(status_message),
                                wait,
                                snapshot_b64,
                            );
                        }
                        let effect = Effect::EventPoll {
                            scope: state.caller.event_scope(),
                            name: event_name.clone(),
                            arguments: None,
                            after_cursor: None,
                            max_age_ms: None,
                            now_ms: state.now_ms,
                            limit: 0,
                            max_bytes: self.max_event_poll_bytes,
                        };
                        return self.park(
                            PendingStep::WorkflowHead {
                                state: Box::new(state),
                                event_name,
                                filter,
                                snapshot_b64,
                            },
                            effect,
                        );
                    }
                }
            };

            sync_errors = sync_errors.saturating_add(1);
            if sync_errors > MAX_SYNC_ERROR_RESUMES {
                return self.finish_workflow_infra_error(
                    state,
                    "workflow exceeded validation error limit",
                );
            }
            match state
                .session
                .resume(false, &Value::String(sanitize_error(&sync_err_msg)))
            {
                Ok(next) => turn = next,
                Err(err) => {
                    return self.finish_workflow_infra_error(state, &sanitize_vm_error(&err));
                }
            }
        }
    }

    fn handle_workflow_fence(
        &mut self,
        state: WorkflowState,
        pending: FencedAction,
        result: EffectResult,
    ) -> StepOutput {
        let Some(expected_version) = state.claimed_version() else {
            return match pending {
                FencedAction::Call { name, args } => self.dispatch_workflow_call(state, name, args),
                FencedAction::EmitEvent {
                    event_name,
                    payload,
                } => self.dispatch_workflow_emit(state, event_name, payload),
            };
        };

        let still_owned = matches!(
            result,
            EffectResult::Task { task: Some(ref t) }
                if t.task_id == state.task_id
                    && t.version == expected_version
                    && !t.status.is_terminal()
        );
        if !still_owned {
            return match state.mode {
                WorkflowMode::UpdateTask { rpc_id, .. } => StepOutput::done_with(
                    json_rpc_error(
                        rpc_id,
                        ERR_INVALID_PARAMS,
                        "task state changed concurrently",
                    ),
                    state.pending_wakes,
                ),
                WorkflowMode::WakeTask { mut wake, .. } => {
                    wake.wakes.extend(state.pending_wakes);
                    self.advance_wake_loop(*wake)
                }
                WorkflowMode::Fresh { rpc_id, .. } => StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INTERNAL,
                    "unexpected fence state",
                )),
            };
        }

        match pending {
            FencedAction::Call { name, args } => self.dispatch_workflow_call(state, name, args),
            FencedAction::EmitEvent {
                event_name,
                payload,
            } => self.dispatch_workflow_emit(state, event_name, payload),
        }
    }

    fn dispatch_workflow_call(
        &mut self,
        mut state: WorkflowState,
        name: String,
        args: Value,
    ) -> StepOutput {
        state.side_effects_started = true;
        let idempotency_key = state.next_idempotency_key();
        let effect = Effect::CallCapability {
            capability: name.clone(),
            caller: state.caller.clone(),
            args,
            idempotency_key,
        };
        self.park(
            PendingStep::WorkflowEffect {
                state: Box::new(state),
                expected: ExpectedWorkflowEffect::Capability { capability: name },
            },
            effect,
        )
    }

    fn dispatch_workflow_emit(
        &mut self,
        mut state: WorkflowState,
        event_name: String,
        payload: Value,
    ) -> StepOutput {
        state.side_effects_started = true;
        let idempotency_key = state.next_idempotency_key();
        let effect = Effect::EventAppend(EventAppendInput {
            scope: state.caller.event_scope(),
            name: event_name,
            timestamp: format_iso8601(state.now_ms),
            created_at_ms: state.now_ms,
            data: payload,
            idempotency_key: Some(idempotency_key),
        });
        self.park(
            PendingStep::WorkflowEffect {
                state: Box::new(state),
                expected: ExpectedWorkflowEffect::EventAppend,
            },
            effect,
        )
    }

    fn resume_workflow_ok(&mut self, mut state: WorkflowState, value: &Value) -> StepOutput {
        match state.session.resume(true, value) {
            Ok(turn) => self.drive_workflow_turn(state, turn),
            Err(err) => self.finish_workflow_infra_error(state, &sanitize_vm_error(&err)),
        }
    }

    fn resume_workflow_with_error(
        &mut self,
        mut state: WorkflowState,
        message: &str,
    ) -> StepOutput {
        match state
            .session
            .resume(false, &Value::String(sanitize_error(message)))
        {
            Ok(turn) => self.drive_workflow_turn(state, turn),
            Err(err) => self.finish_workflow_infra_error(state, &sanitize_vm_error(&err)),
        }
    }

    fn handle_workflow_effect_result(
        &mut self,
        mut state: WorkflowState,
        expected: ExpectedWorkflowEffect,
        result: EffectResult,
    ) -> StepOutput {
        match (expected, result) {
            (
                ExpectedWorkflowEffect::Capability { capability },
                EffectResult::Capability { ok, value },
            ) => {
                if ok {
                    if self.label_policy.is_enabled() {
                        match self
                            .label_policy
                            .label_capability_return(&capability, &value)
                        {
                            Ok(host_val) => match state.session.resume_host(true, host_val) {
                                Ok(turn) => self.drive_workflow_turn(state, turn),
                                Err(err) => self
                                    .finish_workflow_infra_error(state, &sanitize_vm_error(&err)),
                            },
                            Err(_) => {
                                self.finish_workflow_infra_error(state, "workflow runtime error")
                            }
                        }
                    } else {
                        self.resume_workflow_ok(state, &value)
                    }
                } else {
                    let msg = if self
                        .label_policy
                        .capability_restricts_public_errors(&capability)
                    {
                        "capability failed".to_owned()
                    } else {
                        value_to_message(&value)
                    };
                    self.resume_workflow_with_error(state, &msg)
                }
            }
            (
                ExpectedWorkflowEffect::EventAppend,
                EffectResult::EventAppended(EventAppended { record, cursor, .. }),
            ) => {
                state.pending_wakes.push(
                    WakeToken::new(state.caller.event_scope(), record.event_id.clone(), None)
                        .encode(),
                );
                let receipt = json!({ "eventId": record.event_id, "cursor": cursor });
                self.resume_workflow_ok(state, &receipt)
            }
            _ => self.finish_workflow_infra_error(state, "unexpected effect result"),
        }
    }

    fn persist_suspended_workflow(
        &mut self,
        state: WorkflowState,
        status: TaskStatus,
        status_message: Option<String>,
        wait: WaitCondition,
        snapshot_b64: String,
    ) -> StepOutput {
        let now_iso = format_iso8601(state.now_ms);
        let wakes = state.pending_wakes;
        match state.mode {
            WorkflowMode::Fresh { rpc_id, .. } => {
                let task = TaskRecord {
                    task_id: state.task_id,
                    version: 1,
                    caller: state.caller,
                    tool_name: state.tool_name,
                    build_tag: state.build_tag,
                    status,
                    status_message,
                    created_at: now_iso.clone(),
                    created_at_ms: state.now_ms,
                    last_updated_at: now_iso,
                    ttl_ms: self.task_ttl_ms,
                    poll_interval_ms: self.poll_interval_ms,
                    wait: Some(wait),
                    snapshot_b64: Some(snapshot_b64),
                    claimed_until_ms: None,
                    claimed_input: None,
                    claimed_event_cursor: None,
                    claim_token: None,
                    last_event_id: None,
                    round: state.round,
                    result: None,
                    error: None,
                };
                let wire = task.to_create_task_result();
                let effect = Effect::TaskPutIfVersion {
                    expected_version: 0,
                    task: Box::new(task),
                };
                self.park(
                    PendingStep::WorkflowPersist {
                        finish: PersistFinish::CreateTask { rpc_id },
                        created_task: Some(wire),
                        wake: None,
                        wakes,
                        abort: None,
                    },
                    effect,
                )
            }
            other => {
                let consumed_event_id = state.consumed_event_id;
                let flags = PersistFlags {
                    failed: false,
                    side_effects_started: state.side_effects_started,
                    recovered: state.recovered,
                };
                self.persist_resumed_task(other, now_iso, flags, wakes, |task| {
                    task.status = status;
                    task.status_message = status_message;
                    task.wait = Some(wait);
                    task.snapshot_b64 = Some(snapshot_b64);
                    task.claimed_until_ms = None;
                    task.claimed_input = None;
                    task.claimed_event_cursor = None;
                    task.claim_token = None;
                    if let Some(eid) = consumed_event_id {
                        task.last_event_id = Some(eid);
                    }
                })
            }
        }
    }

    fn finish_workflow_tool_result(
        &mut self,
        state: WorkflowState,
        value: Value,
        is_error: bool,
    ) -> StepOutput {
        let tool_result = call_tool_result(value, is_error);
        let now_iso = format_iso8601(state.now_ms);
        let flags = PersistFlags {
            failed: false,
            side_effects_started: state.side_effects_started,
            recovered: state.recovered,
        };
        let consumed_event_id = state.consumed_event_id;
        let wakes = state.pending_wakes;
        match state.mode {
            WorkflowMode::Fresh { rpc_id, .. } => {
                StepOutput::done_with(json_rpc_result(rpc_id, tool_result), wakes)
            }
            other => self.persist_resumed_task(other, now_iso, flags, wakes, |task| {
                task.status = TaskStatus::Completed;
                task.status_message = None;
                task.wait = None;
                task.snapshot_b64 = None;
                task.claimed_until_ms = None;
                task.claimed_input = None;
                task.claimed_event_cursor = None;
                task.claim_token = None;
                if let Some(eid) = consumed_event_id {
                    task.last_event_id = Some(eid);
                }
                task.result = Some(tool_result);
            }),
        }
    }

    fn finish_workflow_infra_error(&mut self, state: WorkflowState, message: &str) -> StepOutput {
        let safe = sanitize_error(message);
        let now_iso = format_iso8601(state.now_ms);
        let flags = PersistFlags {
            failed: true,
            side_effects_started: state.side_effects_started,
            recovered: state.recovered,
        };
        let wakes = state.pending_wakes;
        match state.mode {
            WorkflowMode::Fresh { rpc_id, .. } => StepOutput::done_with(
                json_rpc_result(rpc_id, call_tool_result(Value::String(safe), true)),
                wakes,
            ),
            other => self.persist_resumed_task(other, now_iso, flags, wakes, |task| {
                task.status = TaskStatus::Failed;
                task.status_message = Some(safe.clone());
                task.wait = None;
                task.snapshot_b64 = None;
                task.claimed_until_ms = None;
                task.claimed_input = None;
                task.claimed_event_cursor = None;
                task.claim_token = None;
                task.error = Some(error_object(ERR_INTERNAL, safe));
            }),
        }
    }

    fn persist_resumed_task(
        &mut self,
        mode: WorkflowMode,
        now_iso: String,
        flags: PersistFlags,
        wakes: Vec<String>,
        mutate: impl FnOnce(&mut TaskRecord),
    ) -> StepOutput {
        let PersistFlags {
            failed,
            side_effects_started,
            recovered,
        } = flags;
        match mode {
            WorkflowMode::UpdateTask {
                rpc_id,
                expected_version,
                prior_status,
                mut base_task,
            } => {
                let abort = ClaimedAbort {
                    expected_version,
                    task: (*base_task).clone(),
                    prior_status,
                    recovered,
                    side_effects_started: side_effects_started || failed,
                };
                base_task.version = base_task.version.saturating_add(1);
                base_task.last_updated_at = now_iso;
                mutate(&mut base_task);
                let effect = Effect::TaskPutIfVersion {
                    expected_version,
                    task: base_task,
                };
                self.park(
                    PendingStep::WorkflowPersist {
                        finish: PersistFinish::TaskAck { rpc_id },
                        created_task: None,
                        wake: None,
                        wakes,
                        abort: Some(Box::new(abort)),
                    },
                    effect,
                )
            }
            WorkflowMode::WakeTask {
                wake,
                expected_version,
                mut base_task,
            } => {
                let abort = ClaimedAbort {
                    expected_version,
                    task: (*base_task).clone(),
                    prior_status: TaskStatus::Working,
                    recovered,
                    side_effects_started: side_effects_started || failed,
                };
                let task_id = base_task.task_id.clone();
                base_task.version = base_task.version.saturating_add(1);
                base_task.last_updated_at = now_iso;
                mutate(&mut base_task);
                let redeliver_task = (recovered
                    && !failed
                    && base_task.status == TaskStatus::Working
                    && base_task.last_event_id.as_deref() != Some(wake.event.event_id.as_str())
                    && base_task.wait.as_ref().is_some_and(|wait| {
                        wait.accepts_event_cursor(Some(&wake.cursor))
                            && matches!(
                                wait,
                                WaitCondition::Event { event_name, filter, .. }
                                if *event_name == wake.event.name
                                    && filter
                                        .as_ref()
                                        .is_none_or(|f| matches_filter(f, &wake.event.data))
                            )
                    }))
                .then(|| base_task.clone());
                let effect = Effect::TaskPutIfVersion {
                    expected_version,
                    task: base_task,
                };
                self.park(
                    PendingStep::WorkflowPersist {
                        finish: PersistFinish::WakeContinue {
                            task_id,
                            failed,
                            redeliver_task,
                        },
                        created_task: None,
                        wake: Some(wake),
                        wakes,
                        abort: Some(Box::new(abort)),
                    },
                    effect,
                )
            }
            WorkflowMode::Fresh { rpc_id, .. } => StepOutput::done_with(
                json_rpc_error(rpc_id, ERR_INTERNAL, "unexpected workflow persist mode"),
                wakes,
            ),
        }
    }

    fn fail_claimed_task(
        &mut self,
        mut task: TaskRecord,
        now_ms: u64,
        finish: PersistFinish,
        wake: Option<WakeLoop>,
        message: &str,
    ) -> StepOutput {
        let safe = sanitize_error(message);
        let expected_version = task.version;
        let abort = ClaimedAbort {
            expected_version,
            task: task.clone(),
            prior_status: TaskStatus::Working,
            recovered: false,
            side_effects_started: true,
        };
        task.version = task.version.saturating_add(1);
        task.status = TaskStatus::Failed;
        task.status_message = Some(safe.clone());
        task.last_updated_at = format_iso8601(now_ms);
        task.wait = None;
        task.snapshot_b64 = None;
        task.claimed_until_ms = None;
        task.claimed_input = None;
        task.claimed_event_cursor = None;
        task.claim_token = None;
        task.error = Some(error_object(ERR_INTERNAL, safe));
        let effect = Effect::TaskPutIfVersion {
            expected_version,
            task: Box::new(task),
        };
        self.park(
            PendingStep::WorkflowPersist {
                finish,
                created_task: None,
                wake: wake.map(Box::new),
                wakes: Vec::new(),
                abort: Some(Box::new(abort)),
            },
            effect,
        )
    }

    fn handle_workflow_persisted(
        &mut self,
        finish: PersistFinish,
        created_task: Option<Value>,
        wake: Option<WakeLoop>,
        wakes: Vec<String>,
        result: EffectResult,
    ) -> StepOutput {
        let response = match finish {
            PersistFinish::CreateTask { rpc_id } => match (result, created_task) {
                (EffectResult::Cas { ok: true }, Some(wire)) => json_rpc_result(rpc_id, wire),
                _ => json_rpc_error(rpc_id, ERR_INTERNAL, "failed to persist task"),
            },
            PersistFinish::TaskAck { rpc_id } => match result {
                EffectResult::Cas { ok: true } => json_rpc_result(rpc_id, task_ack_result()),
                EffectResult::Cas { ok: false } => json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "task state changed concurrently",
                ),
                _ => json_rpc_error(rpc_id, ERR_INTERNAL, "unexpected effect result"),
            },
            PersistFinish::WakeContinue {
                task_id,
                failed,
                redeliver_task,
            } => {
                let Some(mut wake) = wake else {
                    return rejected("internal", "missing wake state");
                };
                if matches!(result, EffectResult::Cas { ok: true }) {
                    if let Some(next_task) = redeliver_task {
                        wake.remaining.push(*next_task);
                    } else if failed {
                        wake.failed_ids.push(task_id);
                    } else {
                        wake.resumed_ids.push(task_id);
                    }
                }
                wake.wakes.extend(wakes);
                return self.advance_wake_loop(wake);
            }
        };
        StepOutput::done_with(response, wakes)
    }

    fn validate_capability_args(
        &self,
        capability: &str,
        args: &Value,
        for_direct_tool: bool,
    ) -> Result<(), String> {
        let Some(cap) = self.capabilities.get(capability) else {
            return if for_direct_tool {
                Ok(())
            } else {
                Err("capability not allowed".to_owned())
            };
        };
        if !for_direct_tool && !cap.workflow_callable {
            return Err("capability not allowed".to_owned());
        }
        if let Some(validator) = &cap.input_validator
            && !validator.is_valid(args)
        {
            return Err("capability arguments do not match inputSchema".to_owned());
        }
        Ok(())
    }

    fn workflow_spec(&self, tool_name: &str) -> Option<PreparedWorkflow> {
        match &self.tools.get(tool_name)?.kind {
            CompiledToolKind::Workflow(prepared) => Some(prepared.clone()),
            CompiledToolKind::Direct { .. } => None,
        }
    }

    fn park(&mut self, step: PendingStep, effect: Effect) -> StepOutput {
        if self.pending.len() >= self.max_active_steps {
            return match step.rpc_id() {
                Some(id) => {
                    StepOutput::done(json_rpc_error(id, ERR_INTERNAL, "too many active steps"))
                }
                None => rejected("busy", "too many active steps"),
            };
        }
        self.next_step_id = self.next_step_id.saturating_add(1);
        let step_id = self.next_step_id;
        self.pending.insert(step_id, step);
        StepOutput::NeedEffect { step_id, effect }
    }
}

/// Answers a store [`Effect`] from `store`, handing back capability calls (`Err`) for the caller.
pub fn execute_store_effect(
    store: &impl Store,
    effect: Effect,
) -> Result<EffectResult, Box<Effect>> {
    Ok(match effect {
        Effect::TaskGet { task_id } => EffectResult::Task {
            task: store.task_get(&task_id).map(Box::new),
        },
        Effect::TaskPutIfVersion {
            expected_version,
            task,
        } => EffectResult::Cas {
            ok: store.task_put_if_version(expected_version, *task),
        },
        Effect::TaskFindWaiters {
            event_name,
            scope,
            limit,
            after_task_id,
            event_cursor,
        } => EffectResult::Tasks(store.task_find_waiters(
            &event_name,
            &scope,
            limit,
            after_task_id.as_deref(),
            event_cursor.as_deref(),
        )),
        Effect::EventAppend(input) => EffectResult::EventAppended(store.event_append(input)),
        Effect::EventPoll {
            scope,
            name,
            arguments,
            after_cursor,
            max_age_ms,
            now_ms,
            limit,
            max_bytes,
        } => {
            let page = store.event_poll(&EventPollQuery {
                scope: &scope,
                name: &name,
                arguments: arguments.as_ref(),
                after_cursor: after_cursor.as_deref(),
                max_age_ms,
                now_ms,
                limit,
                max_bytes,
            });
            EffectResult::EventsPolled {
                events: page.events,
                event_cursors: page.event_cursors,
                cursor: page.cursor,
                truncated: page.truncated,
                has_more: page.has_more,
                invalid_cursor: page.invalid_cursor,
            }
        }
        Effect::EventGet { scope, event_id } => EffectResult::Event {
            event: store.event_get(&scope, &event_id),
        },
        call @ Effect::CallCapability { .. } => return Err(Box::new(call)),
    })
}

/// Runs a step-loop to completion against a [`Store`] and capability callback, then drains any
/// emitted-event wakeups (`StepOutput::Done.wakes`) inline in FIFO emission order up to
/// `MAX_INLINE_WAKE_DEPTH` before returning the response.
pub fn run_in_memory(
    engine: &mut Engine,
    step: StepOutput,
    store: &impl Store,
    mut call_capability: impl FnMut(&str, &Caller, Value, &str) -> Result<Value, CapabilityError>,
) -> Value {
    let (response, wakes) = drive_to_done(engine, step, store, &mut call_capability);
    let mut queue: VecDeque<(String, usize)> = wakes.into_iter().map(|t| (t, 0)).collect();
    while let Some((token, depth)) = queue.pop_front() {
        let step = engine.start_continue_wake(&token, None, engine.last_now_ms);
        let (page, more) = drive_to_done(engine, step, store, &mut call_capability);
        if let Some(next) = page["continuation"].as_str() {
            queue.push_front((next.to_owned(), depth));
        }
        if depth + 1 < MAX_INLINE_WAKE_DEPTH {
            for child in more {
                queue.push_back((child, depth + 1));
            }
        }
    }
    response
}

fn drive_to_done(
    engine: &mut Engine,
    mut step: StepOutput,
    store: &impl Store,
    call_capability: &mut impl FnMut(&str, &Caller, Value, &str) -> Result<Value, CapabilityError>,
) -> (Value, Vec<String>) {
    let max_turns = engine.max_host_step_turns();
    let mut turns = 0u32;
    while let StepOutput::NeedEffect { step_id, effect } = step {
        turns = turns.saturating_add(1);
        if turns > max_turns {
            let mut abort_step = engine.abort_step(step_id, 0);
            let mut preserved_wakes = Vec::new();
            for _ in 0..8 {
                match abort_step {
                    StepOutput::NeedEffect {
                        step_id: abort_id,
                        effect: Effect::TaskGet { task_id },
                    } => {
                        let task = store.task_get(&task_id).map(Box::new);
                        abort_step = engine.resume_step(abort_id, EffectResult::Task { task });
                    }
                    StepOutput::NeedEffect {
                        step_id: abort_id,
                        effect:
                            Effect::TaskPutIfVersion {
                                expected_version,
                                task,
                            },
                    } => {
                        let ok = store.task_put_if_version(expected_version, *task);
                        abort_step = engine.resume_step(abort_id, EffectResult::Cas { ok });
                    }
                    StepOutput::Done { wakes, .. } => {
                        preserved_wakes = wakes;
                        abort_step = StepOutput::done(Value::Null);
                        break;
                    }
                    StepOutput::NeedEffect {
                        step_id: rem_id, ..
                    } => {
                        engine.cancel_step(rem_id);
                        abort_step = StepOutput::done(Value::Null);
                        break;
                    }
                }
            }
            if let StepOutput::NeedEffect {
                step_id: rem_id, ..
            } = abort_step
            {
                engine.cancel_step(rem_id);
            } else if let StepOutput::Done { wakes, .. } = abort_step
                && preserved_wakes.is_empty()
            {
                preserved_wakes = wakes;
            }
            return (
                json_rpc_error(Value::Null, ERR_INTERNAL, "host step limit exceeded"),
                preserved_wakes,
            );
        }
        let result = match execute_store_effect(store, effect).map_err(|e| *e) {
            Ok(result) => result,
            Err(Effect::CallCapability {
                capability,
                caller,
                args,
                idempotency_key,
            }) => match call_capability(&capability, &caller, args, &idempotency_key) {
                Ok(value) => EffectResult::Capability { ok: true, value },
                Err(CapabilityError::Public(msg)) => EffectResult::Capability {
                    ok: false,
                    value: Value::String(msg),
                },
                Err(CapabilityError::Internal) => EffectResult::Capability {
                    ok: false,
                    value: Value::String("capability failed".to_owned()),
                },
            },
            Err(_) => EffectResult::Cas { ok: false },
        };
        step = engine.resume_step(step_id, result);
    }
    match step {
        StepOutput::Done { response, wakes } => (response, wakes),
        StepOutput::NeedEffect { .. } => (
            json_rpc_error(Value::Null, ERR_INTERNAL, "step loop did not finish"),
            Vec::new(),
        ),
    }
}

enum PendingStep {
    AbortVerifyClaim {
        claim: Box<ClaimedAbort>,
        remaining: Vec<ClaimedAbort>,
        wakes: Vec<String>,
        now_ms: u64,
    },
    AbortPersist {
        remaining: Vec<ClaimedAbort>,
        wakes: Vec<String>,
        now_ms: u64,
    },
    DirectTool {
        rpc_id: Value,
        capability: String,
    },
    TaskGet {
        rpc_id: Value,
        task_id: String,
        caller: Caller,
        now_ms: u64,
    },
    TaskUpdateLoad {
        rpc_id: Value,
        caller: Caller,
        params: UpdateTaskParams,
        now_ms: u64,
    },
    TaskUpdateClaim(Box<TaskUpdateClaim>),
    TaskCancelLoad {
        rpc_id: Value,
        task_id: String,
        caller: Caller,
        now_ms: u64,
    },
    TaskCancelPersist {
        rpc_id: Value,
    },
    EventPoll {
        rpc_id: Value,
        event_name: String,
    },
    WorkflowFence {
        state: Box<WorkflowState>,
        pending: FencedAction,
    },
    WorkflowEffect {
        state: Box<WorkflowState>,
        expected: ExpectedWorkflowEffect,
    },
    WorkflowHead {
        state: Box<WorkflowState>,
        event_name: String,
        filter: Option<Value>,
        snapshot_b64: String,
    },
    WorkflowPersist {
        finish: PersistFinish,
        created_task: Option<Value>,
        wake: Option<Box<WakeLoop>>,
        wakes: Vec<String>,
        abort: Option<Box<ClaimedAbort>>,
    },
    IngestAppend {
        scope: EventScope,
        page_limit: usize,
        now_ms: u64,
    },
    ContinueGet {
        token: WakeToken,
        page_limit: usize,
        now_ms: u64,
    },
    IngestFindWaiters {
        scope: EventScope,
        stored: StoredEvent,
        after_task_id: Option<String>,
        page_limit: usize,
        now_ms: u64,
        origin: WakeOrigin,
    },
    IngestClaimWaiter {
        task: Box<TaskRecord>,
        snapshot_b64: String,
        resume_value: Value,
        recovered: bool,
        wake: Box<WakeLoop>,
    },
}

impl PendingStep {
    fn rpc_id(&self) -> Option<Value> {
        match self {
            Self::DirectTool { rpc_id, .. }
            | Self::TaskGet { rpc_id, .. }
            | Self::TaskUpdateLoad { rpc_id, .. }
            | Self::TaskCancelLoad { rpc_id, .. }
            | Self::TaskCancelPersist { rpc_id }
            | Self::EventPoll { rpc_id, .. } => Some(rpc_id.clone()),
            Self::TaskUpdateClaim(c) => Some(c.rpc_id.clone()),
            Self::WorkflowFence { state, .. }
            | Self::WorkflowEffect { state, .. }
            | Self::WorkflowHead { state, .. } => state.rpc_id(),
            Self::WorkflowPersist { finish, .. } => match finish {
                PersistFinish::CreateTask { rpc_id } | PersistFinish::TaskAck { rpc_id } => {
                    Some(rpc_id.clone())
                }
                PersistFinish::WakeContinue { .. } => None,
            },
            Self::AbortVerifyClaim { .. }
            | Self::AbortPersist { .. }
            | Self::IngestAppend { .. }
            | Self::ContinueGet { .. }
            | Self::IngestFindWaiters { .. }
            | Self::IngestClaimWaiter { .. } => None,
        }
    }
}

fn collect_abort_state(
    step: PendingStep,
) -> (Option<ClaimedAbort>, Vec<ClaimedAbort>, Vec<String>) {
    match step {
        PendingStep::WorkflowEffect { state, .. }
        | PendingStep::WorkflowFence { state, .. }
        | PendingStep::WorkflowHead { state, .. } => {
            let (aborts, wakes) = state.into_abort_state();
            (None, aborts, wakes)
        }
        PendingStep::WorkflowPersist {
            wake, wakes, abort, ..
        } => {
            let mut all_wakes = wake.map(|w| w.wakes).unwrap_or_default();
            all_wakes.extend(wakes);
            (None, abort.map(|a| vec![*a]).unwrap_or_default(), all_wakes)
        }
        PendingStep::TaskUpdateClaim(claim) => {
            let expected_version = claim.task.version;
            (
                Some(ClaimedAbort {
                    expected_version,
                    task: claim.task,
                    prior_status: claim.prior_status,
                    recovered: claim.recovered,
                    side_effects_started: false,
                }),
                Vec::new(),
                Vec::new(),
            )
        }
        PendingStep::IngestClaimWaiter {
            task,
            recovered,
            wake,
            ..
        } => {
            let expected_version = task.version;
            (
                Some(ClaimedAbort {
                    expected_version,
                    task: *task,
                    prior_status: TaskStatus::Working,
                    recovered,
                    side_effects_started: false,
                }),
                Vec::new(),
                wake.wakes,
            )
        }
        PendingStep::AbortVerifyClaim {
            remaining, wakes, ..
        }
        | PendingStep::AbortPersist {
            remaining, wakes, ..
        } => (None, remaining, wakes),
        PendingStep::DirectTool { .. }
        | PendingStep::TaskGet { .. }
        | PendingStep::TaskUpdateLoad { .. }
        | PendingStep::TaskCancelLoad { .. }
        | PendingStep::TaskCancelPersist { .. }
        | PendingStep::EventPoll { .. }
        | PendingStep::IngestAppend { .. }
        | PendingStep::ContinueGet { .. }
        | PendingStep::IngestFindWaiters { .. } => (None, Vec::new(), Vec::new()),
    }
}

enum FencedAction {
    Call { name: String, args: Value },
    EmitEvent { event_name: String, payload: Value },
}

enum ExpectedWorkflowEffect {
    Capability { capability: String },
    EventAppend,
}

enum PersistFinish {
    CreateTask {
        rpc_id: Value,
    },
    TaskAck {
        rpc_id: Value,
    },
    WakeContinue {
        task_id: String,
        failed: bool,
        redeliver_task: Option<Box<TaskRecord>>,
    },
}

struct PersistFlags {
    failed: bool,
    side_effects_started: bool,
    recovered: bool,
}

struct TaskUpdateClaim {
    rpc_id: Value,
    task: TaskRecord,
    prior_status: TaskStatus,
    snapshot_b64: String,
    resume_value: Value,
    recovered: bool,
    now_ms: u64,
}

enum ResumeMode {
    UpdateTask {
        rpc_id: Value,
        expected_version: u64,
        prior_status: TaskStatus,
    },
    WakeTask {
        expected_version: u64,
    },
}

struct ResumeTaskRequest {
    task: TaskRecord,
    snapshot_b64: String,
    resume_value: Value,
    consumed_event_id: Option<String>,
    consumed_event_cursor: Option<String>,
    recovered: bool,
    now_ms: u64,
    mode: ResumeMode,
    fail_finish: PersistFinish,
    wake: Option<WakeLoop>,
}

enum WakeOrigin {
    Ingest { duplicate: bool },
    Continue,
}

struct WakeLoop {
    event: EventRecord,
    cursor: String,
    remaining: Vec<TaskRecord>,
    resumed_ids: Vec<String>,
    failed_ids: Vec<String>,
    continuation: Option<String>,
    now_ms: u64,
    origin: WakeOrigin,
    wakes: Vec<String>,
}

/// Opaque, host-side cursor into an event's waiter fan-out (`base64url` JSON).
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WakeToken {
    v: u8,
    scope: EventScope,
    event_id: String,
    after_task_id: Option<String>,
}

impl WakeToken {
    fn new(scope: EventScope, event_id: String, after_task_id: Option<String>) -> Self {
        Self {
            v: 1,
            scope,
            event_id,
            after_task_id,
        }
    }

    fn encode(&self) -> String {
        let raw = serde_json::to_string(self).unwrap_or_default();
        BASE64URL.encode(raw)
    }

    fn decode(token: &str) -> Option<Self> {
        if token.is_empty() || token.len() > MAX_WAKE_TOKEN_CHARS {
            return None;
        }
        let bytes = BASE64URL.decode(token).ok()?;
        let parsed: Self = serde_json::from_slice(&bytes).ok()?;
        (parsed.v == 1 && parsed.scope.is_valid() && !parsed.event_id.is_empty()).then_some(parsed)
    }
}

struct ClaimedAbort {
    expected_version: u64,
    task: TaskRecord,
    prior_status: TaskStatus,
    recovered: bool,
    side_effects_started: bool,
}

struct WorkflowState {
    session: WorkflowSession,
    caller: Caller,
    tool_name: String,
    build_tag: String,
    task_id: String,
    round: u32,
    input_digest: String,
    call_seq: u32,
    now_ms: u64,
    turns: u32,
    consumed_event_id: Option<String>,
    consumed_event_cursor: Option<String>,
    recovered: bool,
    side_effects_started: bool,
    pending_wakes: Vec<String>,
    mode: WorkflowMode,
}

impl WorkflowState {
    fn next_idempotency_key(&mut self) -> String {
        self.call_seq = self.call_seq.saturating_add(1);
        format!(
            "{}:{}:{}:{}",
            self.task_id, self.round, self.input_digest, self.call_seq
        )
    }

    fn needs_cancel_fence(&self) -> bool {
        matches!(
            self.mode,
            WorkflowMode::UpdateTask { .. } | WorkflowMode::WakeTask { .. }
        )
    }

    fn claimed_version(&self) -> Option<u64> {
        match &self.mode {
            WorkflowMode::UpdateTask {
                expected_version, ..
            }
            | WorkflowMode::WakeTask {
                expected_version, ..
            } => Some(*expected_version),
            WorkflowMode::Fresh { .. } => None,
        }
    }

    fn rpc_id(&self) -> Option<Value> {
        match &self.mode {
            WorkflowMode::Fresh { rpc_id, .. } | WorkflowMode::UpdateTask { rpc_id, .. } => {
                Some(rpc_id.clone())
            }
            WorkflowMode::WakeTask { .. } => None,
        }
    }

    fn into_abort_state(self) -> (Vec<ClaimedAbort>, Vec<String>) {
        let side_effects_started = self.side_effects_started;
        let recovered = self.recovered;
        let pending_wakes = self.pending_wakes;
        match self.mode {
            WorkflowMode::UpdateTask {
                expected_version,
                prior_status,
                base_task,
                ..
            } => (
                vec![ClaimedAbort {
                    expected_version,
                    task: *base_task,
                    prior_status,
                    recovered,
                    side_effects_started,
                }],
                pending_wakes,
            ),
            WorkflowMode::WakeTask {
                expected_version,
                base_task,
                wake,
            } => {
                let mut all_wakes = wake.wakes;
                all_wakes.extend(pending_wakes);
                (
                    vec![ClaimedAbort {
                        expected_version,
                        task: *base_task,
                        prior_status: TaskStatus::Working,
                        recovered,
                        side_effects_started,
                    }],
                    all_wakes,
                )
            }
            WorkflowMode::Fresh { .. } => (Vec::new(), pending_wakes),
        }
    }
}

enum WorkflowMode {
    Fresh {
        rpc_id: Value,
        client_caps: ClientCapabilities,
    },
    UpdateTask {
        rpc_id: Value,
        expected_version: u64,
        prior_status: TaskStatus,
        base_task: Box<TaskRecord>,
    },
    WakeTask {
        wake: Box<WakeLoop>,
        expected_version: u64,
        base_task: Box<TaskRecord>,
    },
}

fn rejected(code: &str, message: &str) -> StepOutput {
    StepOutput::done(json!({ "ok": false, "code": code, "error": message }))
}

/// Injective store key for host ingest idempotency: JSON-escaping keeps scope, name and key
/// components from colliding regardless of embedded separators.
fn ingest_dedupe_key(scope: &EventScope, name: &str, key: &str) -> String {
    let tuple = json!(["ingest/v1", scope, name, key]);
    hex::encode(Sha256::digest(canonical_json(&tuple).as_bytes()))
}

fn canonical_json(value: &Value) -> String {
    match value {
        Value::Array(items) => format!(
            "[{}]",
            items
                .iter()
                .map(canonical_json)
                .collect::<Vec<_>>()
                .join(",")
        ),
        Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
            let body: Vec<String> = entries
                .into_iter()
                .map(|(k, v)| format!("{}:{}", Value::String(k.clone()), canonical_json(v)))
                .collect();
            format!("{{{}}}", body.join(","))
        }
        scalar => scalar.to_string(),
    }
}

/// `events/poll` arguments and `waitEvent` filters may only name (filterable) payload properties.
fn derive_filter_schema(
    event: &str,
    payload_schema: &Value,
    filterable: Option<&[String]>,
) -> Result<Value, ConfigError> {
    let properties = payload_schema
        .get("properties")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let selected = match filterable {
        None => properties,
        Some(names) => {
            let mut out = serde_json::Map::new();
            for name in names {
                let Some(schema) = properties.get(name) else {
                    return Err(ConfigError(format!(
                        "event {event} filterable property {name} is not in payloadSchema.properties"
                    )));
                };
                out.insert(name.clone(), schema.clone());
            }
            out
        }
    };
    let mut schema = serde_json::Map::new();
    if let Some(meta) = payload_schema.get("$schema") {
        schema.insert("$schema".to_owned(), meta.clone());
    }
    if let Some(defs) = payload_schema.get("$defs") {
        schema.insert("$defs".to_owned(), defs.clone());
    }
    if let Some(defs) = payload_schema.get("definitions") {
        schema.insert("definitions".to_owned(), defs.clone());
    }
    schema.insert("type".to_owned(), json!("object"));
    schema.insert("properties".to_owned(), Value::Object(selected));
    schema.insert("additionalProperties".to_owned(), json!(false));
    Ok(Value::Object(schema))
}

fn strip_restricted_filter_properties(
    filter_schema: &Value,
    restricted: Option<&BTreeSet<String>>,
) -> Value {
    if restricted.is_some_and(BTreeSet::is_empty) {
        return filter_schema.clone();
    }
    let mut cloned = filter_schema.clone();
    if let Some(props) = cloned.get_mut("properties").and_then(Value::as_object_mut) {
        match restricted {
            None => props.clear(),
            Some(set) => {
                props.retain(|k, _| !set.contains(k));
            }
        }
    }
    cloned
}

fn missing_capabilities_error(id: Value, need_tasks: bool, need_elicitation: bool) -> Value {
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

fn canonical_value_digest(value: &Value) -> String {
    let mut hasher = Sha256::new();
    hash_canonical(&mut hasher, value);
    let full = hex::encode(hasher.finalize());
    full[..16].to_owned()
}

fn hash_canonical(hasher: &mut Sha256, value: &Value) {
    match value {
        Value::Null => hasher.update(b"N"),
        Value::Bool(b) => hasher.update(if *b { b"T" } else { b"F" }),
        Value::Number(n) => {
            hasher.update(b"#");
            let s = n.to_string();
            hasher.update((s.len() as u64).to_le_bytes());
            hasher.update(s.as_bytes());
        }
        Value::String(s) => {
            hasher.update(b"S");
            hasher.update((s.len() as u64).to_le_bytes());
            hasher.update(s.as_bytes());
        }
        Value::Array(arr) => {
            hasher.update(b"[");
            hasher.update((arr.len() as u64).to_le_bytes());
            for item in arr {
                hash_canonical(hasher, item);
            }
            hasher.update(b"]");
        }
        Value::Object(map) => {
            let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
            keys.sort_unstable();
            hasher.update(b"{");
            hasher.update((keys.len() as u64).to_le_bytes());
            for k in keys {
                hasher.update((k.len() as u64).to_le_bytes());
                hasher.update(k.as_bytes());
                if let Some(v) = map.get(k) {
                    hash_canonical(hasher, v);
                }
            }
            hasher.update(b"}");
        }
    }
}

fn compile_schema(schema: &Value, context: &str) -> Result<Validator, ConfigError> {
    build_validator(schema)
        .map_err(|err| ConfigError(format!("invalid JSON schema for {context}: {err}")))
}

fn value_to_message(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn sanitize_vm_error(err: &VmError) -> String {
    match err {
        VmError::Compile(_) => "workflow failed to compile".to_owned(),
        VmError::Limit(msg) | VmError::LabelPolicy(msg) => msg.clone(),
        VmError::SnapshotTooLarge { .. } => "workflow snapshot exceeded size limit".to_owned(),
        VmError::Snapshot(_) => "workflow snapshot could not be saved or restored".to_owned(),
        VmError::Runtime(_) => "workflow runtime error".to_owned(),
    }
}

fn sanitize_error(raw: &str) -> String {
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
