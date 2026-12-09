use std::collections::{BTreeMap, HashMap};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use jsonschema::Validator;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::mcp::{
    CallToolParams, CancelTaskParams, ClientCapabilities, ERR_INTERNAL, ERR_INVALID_PARAMS,
    ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND, ERR_MISSING_CLIENT_CAPABILITY, ElicitAction,
    ElicitResponse, EventWire, GetTaskParams, IncomingMessage, PollEventsParams,
    TASKS_EXTENSION_ID, TaskStatus, ToolWire, UpdateTaskParams, call_tool_result, discover_result,
    error_object, json_rpc_error, json_rpc_error_with_data, json_rpc_result,
    parse_incoming_message, task_ack_result, validate_elicit_schema,
};
use crate::store::{
    Caller, EventPollQuery, EventRecord, EventScope, InMemoryStore, TaskRecord, WaitCondition,
    matches_filter,
};
use crate::time::format_iso8601;
use crate::vm::{VmError, VmLimits, VmTurn, WorkflowSession, build_tag, validate_workflow_source};

const MAX_ERROR_MESSAGE_CHARS: usize = 512;
const MAX_ELICIT_MESSAGE_CHARS: usize = 2_048;
const MAX_EMITTER_WAKE_PAGES: u8 = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ToolKind {
    Direct {
        capability: String,
    },
    Workflow {
        source: String,
        #[serde(default)]
        typescript: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolConfig {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default = "default_object_schema")]
    pub input_schema: Value,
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
    pub input_schema: Value,
    #[serde(default = "default_object_schema")]
    pub payload_schema: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerConfig {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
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
        #[serde(
            rename = "afterTaskId",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        after_task_id: Option<String>,
        limit: usize,
    },
    EventAppend {
        scope: EventScope,
        name: String,
        timestamp: String,
        #[serde(rename = "createdAtMs")]
        created_at_ms: u64,
        data: Value,
        #[serde(
            rename = "idempotencyKey",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        idempotency_key: Option<String>,
    },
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
    CallCapability {
        capability: String,
        caller: Caller,
        args: Value,
        #[serde(rename = "idempotencyKey")]
        idempotency_key: String,
    },
}

/// Host's reply to an [`Effect`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EffectResult {
    Task {
        task: Option<Box<TaskRecord>>,
    },
    Cas {
        ok: bool,
    },
    Tasks {
        tasks: Vec<TaskRecord>,
        #[serde(rename = "hasMore", default)]
        has_more: bool,
    },
    EventAppended {
        #[serde(rename = "eventId")]
        event_id: String,
        cursor: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timestamp: Option<String>,
    },
    EventsPolled {
        events: Vec<EventRecord>,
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

/// Result of advancing the sans-IO engine by one turn.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum StepOutput {
    NeedEffect {
        #[serde(rename = "stepId")]
        step_id: u64,
        effect: Effect,
    },
    Done {
        response: Value,
    },
}

struct CompiledTool {
    wire: ToolWire,
    input_validator: Validator,
    kind: CompiledToolKind,
}

enum CompiledToolKind {
    Direct {
        capability: String,
    },
    Workflow {
        wrapped_source: String,
        typescript: bool,
        build_tag: String,
    },
}

struct CompiledEvent {
    wire: EventWire,
    input_validator: Validator,
    payload_validator: Validator,
}

struct CompiledCapability {
    input_validator: Option<Validator>,
    workflow_callable: bool,
}

/// Sans-IO MCP server state machine for tools, tasks, events, and Psychoscript workflows.
pub struct Engine {
    name: String,
    version: String,
    instructions: Option<String>,
    limits: VmLimits,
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
        if config.max_step_turns == 0 {
            return Err(ConfigError("maxStepTurns must be >= 1".to_owned()));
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

        let mut capabilities = HashMap::new();
        for cap in config.capabilities {
            if capabilities.contains_key(&cap.name) {
                return Err(ConfigError(format!("duplicate capability: {}", cap.name)));
            }
            let input_validator = match cap.input_schema {
                Some(schema) => Some(compile_schema(
                    &schema,
                    &format!("capability {}", cap.name),
                )?),
                None => None,
            };
            capabilities.insert(
                cap.name,
                CompiledCapability {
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
            let input_validator =
                compile_schema(&tool.input_schema, &format!("tool {}", tool.name))?;
            let kind = match tool.handler {
                ToolKind::Direct { capability } => CompiledToolKind::Direct { capability },
                ToolKind::Workflow { source, typescript } => {
                    let wrapped_source =
                        validate_workflow_source(&source, typescript, &config.limits)
                            .map_err(ConfigError)?;
                    let tag = build_tag(&wrapped_source, typescript);
                    CompiledToolKind::Workflow {
                        wrapped_source,
                        typescript,
                        build_tag: tag,
                    }
                }
            };
            let wire = ToolWire {
                name: tool.name.clone(),
                description: tool.description,
                input_schema: tool.input_schema,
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
            let input_validator =
                compile_schema(&ev.input_schema, &format!("event {} input", ev.name))?;
            let payload_validator =
                compile_schema(&ev.payload_schema, &format!("event {} payload", ev.name))?;
            let wire = EventWire {
                name: ev.name.clone(),
                description: ev.description,
                delivery: vec!["poll".to_owned()],
                input_schema: ev.input_schema,
                payload_schema: ev.payload_schema,
            };
            events.insert(
                ev.name,
                CompiledEvent {
                    wire,
                    input_validator,
                    payload_validator,
                },
            );
        }

        Ok(Self {
            name: config.name,
            version: config.version,
            instructions: config.instructions,
            limits: config.limits,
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

    pub fn max_host_step_turns(&self) -> u32 {
        let batch = u32::try_from(self.max_wake_batch).unwrap_or(16);
        let per_workflow = self.max_step_turns.saturating_mul(2).saturating_add(4);
        per_workflow
            .saturating_mul(batch.saturating_add(1))
            .saturating_add(u32::from(MAX_EMITTER_WAKE_PAGES))
            .saturating_add(32)
    }

    pub fn cancel_step(&mut self, step_id: u64) {
        self.pending.remove(&step_id);
    }

    /// Compensates acknowledged claimed tasks when the host aborts a step mid-flight.
    pub fn abort_step(&mut self, step_id: u64, now_ms: u64) -> StepOutput {
        let Some(step) = self.pending.remove(&step_id) else {
            return StepOutput::Done {
                response: json!({ "ok": true }),
            };
        };
        let effective_now = if now_ms == 0 {
            self.last_now_ms
        } else {
            now_ms
        };
        let aborts = collect_claimed_aborts(step);
        self.drive_abort_chain(aborts, effective_now)
    }

    fn drive_abort_chain(&mut self, mut remaining: Vec<ClaimedAbort>, now_ms: u64) -> StepOutput {
        if remaining.is_empty() {
            return StepOutput::Done {
                response: json!({ "ok": true }),
            };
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
            abort.task.error = Some(error_object(ERR_INTERNAL, msg));
        } else if abort.recovered {
            abort.task.status = TaskStatus::Working;
            abort.task.claimed_until_ms = Some(0);
        } else {
            abort.task.status = abort.prior_status;
            abort.task.claimed_until_ms = None;
            abort.task.claimed_input = None;
        }

        let effect = Effect::TaskPutIfVersion {
            expected_version: abort.expected_version,
            task: Box::new(abort.task),
        };
        self.park(PendingStep::AbortPersist { remaining, now_ms }, effect)
    }

    pub fn start_request(&mut self, caller: Caller, request: Value, now_ms: u64) -> StepOutput {
        self.last_now_ms = now_ms;
        if !caller.is_valid() {
            return StepOutput::Done {
                response: json_rpc_error(
                    Value::Null,
                    ERR_INVALID_REQUEST,
                    "caller subject and tenant must be non-empty",
                ),
            };
        }
        let (rpc_id, method, params) = match parse_incoming_message(request) {
            Ok(IncomingMessage::Notification) => {
                return StepOutput::Done {
                    response: Value::Null,
                };
            }
            Ok(IncomingMessage::Request { id, method, params }) => (id, method, params),
            Err(msg) => {
                return StepOutput::Done {
                    response: json_rpc_error(Value::Null, ERR_INVALID_REQUEST, msg),
                };
            }
        };

        match method.as_str() {
            "ping" => StepOutput::Done {
                response: json_rpc_result(rpc_id, json!({ "resultType": "complete" })),
            },
            "server/discover" => StepOutput::Done {
                response: json_rpc_result(
                    rpc_id,
                    discover_result(
                        &self.name,
                        &self.version,
                        self.instructions.as_deref(),
                        !self.events.is_empty(),
                    ),
                ),
            },
            "tools/list" => {
                let list: Vec<&ToolWire> = self.tools.values().map(|t| &t.wire).collect();
                StepOutput::Done {
                    response: json_rpc_result(
                        rpc_id,
                        json!({
                            "resultType": "complete",
                            "ttlMs": 60_000,
                            "cacheScope": "private",
                            "tools": list,
                        }),
                    ),
                }
            }
            "tools/call" => self.start_tool_call(rpc_id, caller, params, now_ms),
            "tasks/get" => self.start_task_get(rpc_id, caller, params, now_ms),
            "tasks/update" => self.start_task_update(rpc_id, caller, params, now_ms),
            "tasks/cancel" => self.start_task_cancel(rpc_id, caller, params, now_ms),
            "events/list" => {
                if self.events.is_empty() {
                    return StepOutput::Done {
                        response: json_rpc_error(rpc_id, ERR_METHOD_NOT_FOUND, "method not found"),
                    };
                }
                let list: Vec<&EventWire> = self.events.values().map(|e| &e.wire).collect();
                StepOutput::Done {
                    response: json_rpc_result(
                        rpc_id,
                        json!({
                            "resultType": "complete",
                            "events": list,
                        }),
                    ),
                }
            }
            "events/poll" => {
                if self.events.is_empty() {
                    return StepOutput::Done {
                        response: json_rpc_error(rpc_id, ERR_METHOD_NOT_FOUND, "method not found"),
                    };
                }
                self.start_event_poll(rpc_id, caller, params, now_ms)
            }
            _ => StepOutput::Done {
                response: json_rpc_error(rpc_id, ERR_METHOD_NOT_FOUND, "method not found"),
            },
        }
    }

    /// Host-initiated domain event ingestion: appends to the event store and resumes matching waiting tasks.
    pub fn start_ingest_event(
        &mut self,
        scope: EventScope,
        name: String,
        data: Value,
        now_ms: u64,
    ) -> StepOutput {
        self.last_now_ms = now_ms;
        if !scope.is_valid() {
            return StepOutput::Done {
                response: json!({
                    "ok": false,
                    "error": "event scope must specify exactly one non-empty tenant or subject",
                }),
            };
        }
        let Some(event_def) = self.events.get(&name) else {
            return StepOutput::Done {
                response: json!({ "ok": false, "error": "unknown event type" }),
            };
        };
        if !event_def.payload_validator.is_valid(&data) {
            return StepOutput::Done {
                response: json!({ "ok": false, "error": "event payload does not match schema" }),
            };
        }
        let timestamp = format_iso8601(now_ms);
        let effect = Effect::EventAppend {
            scope: scope.clone(),
            name: name.clone(),
            timestamp: timestamp.clone(),
            created_at_ms: now_ms,
            data: data.clone(),
            idempotency_key: None,
        };
        self.park(
            PendingStep::IngestAppend {
                scope,
                name,
                data,
                timestamp,
                now_ms,
            },
            effect,
        )
    }

    /// Continues waking remaining waiting tasks for an already-appended event when `hasMore` was `true`.
    pub fn start_wake_event(
        &mut self,
        scope: EventScope,
        event: EventRecord,
        cursor: String,
        after_task_id: Option<String>,
        now_ms: u64,
    ) -> StepOutput {
        self.last_now_ms = now_ms;
        if !scope.is_valid() {
            return StepOutput::Done {
                response: json!({
                    "ok": false,
                    "error": "event scope must specify exactly one non-empty tenant or subject",
                }),
            };
        }
        let Some(event_def) = self.events.get(&event.name) else {
            return StepOutput::Done {
                response: json!({ "ok": false, "error": "unknown event type" }),
            };
        };
        if !event_def.payload_validator.is_valid(&event.data) {
            return StepOutput::Done {
                response: json!({ "ok": false, "error": "event payload does not match schema" }),
            };
        }
        let effect = Effect::TaskFindWaiters {
            event_name: event.name.clone(),
            scope: scope.clone(),
            after_task_id: after_task_id.clone(),
            limit: self.max_wake_batch,
        };
        self.park(
            PendingStep::IngestFindWaiters {
                scope,
                event,
                cursor,
                after_task_id,
                now_ms,
                on_done: WakeFinish::ReturnIngest,
            },
            effect,
        )
    }

    pub fn resume_step(&mut self, step_id: u64, result: EffectResult) -> StepOutput {
        let Some(step) = self.pending.remove(&step_id) else {
            return StepOutput::Done {
                response: json_rpc_error(Value::Null, ERR_INVALID_PARAMS, "unknown step id"),
            };
        };

        match step {
            PendingStep::AbortPersist { remaining, now_ms } => {
                self.drive_abort_chain(remaining, now_ms)
            }

            PendingStep::DirectTool { rpc_id } => match result {
                EffectResult::Capability { ok, value } => {
                    let payload = if ok {
                        value
                    } else {
                        Value::String(sanitize_error(&value_to_message(&value)))
                    };
                    StepOutput::Done {
                        response: json_rpc_result(rpc_id, call_tool_result(payload, !ok)),
                    }
                }
                _ => StepOutput::Done {
                    response: json_rpc_error(rpc_id, ERR_INTERNAL, "unexpected effect result"),
                },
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
                    StepOutput::Done {
                        response: json_rpc_result(rpc_id, task.to_get_task_result(now_ms)),
                    }
                }
                EffectResult::Task { .. } => StepOutput::Done {
                    response: json_rpc_error(rpc_id, ERR_INVALID_PARAMS, "task not found"),
                },
                _ => StepOutput::Done {
                    response: json_rpc_error(rpc_id, ERR_INTERNAL, "unexpected effect result"),
                },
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
                        return StepOutput::Done {
                            response: json_rpc_result(rpc_id, task_ack_result()),
                        };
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
                    let effect = Effect::TaskPutIfVersion {
                        expected_version,
                        task,
                    };
                    self.park(PendingStep::TaskCancelPersist { rpc_id }, effect)
                }
                EffectResult::Task { .. } => StepOutput::Done {
                    response: json_rpc_error(rpc_id, ERR_INVALID_PARAMS, "task not found"),
                },
                _ => StepOutput::Done {
                    response: json_rpc_error(rpc_id, ERR_INTERNAL, "unexpected effect result"),
                },
            },

            PendingStep::TaskCancelPersist { rpc_id } => match result {
                EffectResult::Cas { ok: true } => StepOutput::Done {
                    response: json_rpc_result(rpc_id, task_ack_result()),
                },
                EffectResult::Cas { ok: false } => StepOutput::Done {
                    response: json_rpc_error(
                        rpc_id,
                        ERR_INVALID_PARAMS,
                        "task state changed concurrently; retry",
                    ),
                },
                _ => StepOutput::Done {
                    response: json_rpc_error(rpc_id, ERR_INTERNAL, "unexpected effect result"),
                },
            },

            PendingStep::TaskUpdateLoad {
                rpc_id,
                caller,
                params,
                now_ms,
            } => self.handle_task_update_loaded(rpc_id, caller, params, now_ms, result),

            PendingStep::TaskUpdateClaim(claim) => self.handle_task_update_claimed(*claim, result),

            PendingStep::EventPoll { rpc_id } => match result {
                EffectResult::EventsPolled {
                    events,
                    cursor,
                    truncated,
                    has_more,
                    invalid_cursor,
                } => {
                    if invalid_cursor {
                        return StepOutput::Done {
                            response: json_rpc_error(
                                rpc_id,
                                ERR_INVALID_PARAMS,
                                "invalid poll cursor",
                            ),
                        };
                    }
                    StepOutput::Done {
                        response: json_rpc_result(
                            rpc_id,
                            json!({
                                "resultType": "complete",
                                "events": events,
                                "cursor": cursor,
                                "truncated": truncated,
                                "hasMore": has_more,
                                "nextPollMs": self.poll_interval_ms.unwrap_or(1_000),
                            }),
                        ),
                    }
                }
                _ => StepOutput::Done {
                    response: json_rpc_error(rpc_id, ERR_INTERNAL, "unexpected effect result"),
                },
            },

            PendingStep::WorkflowFence { state, pending } => {
                self.handle_workflow_fence(*state, pending, result)
            }

            PendingStep::WorkflowEffect { state, expected } => {
                self.handle_workflow_effect_result(*state, expected, result)
            }

            PendingStep::WorkflowPersist {
                finish,
                created_task,
                wake,
                ..
            } => self.handle_workflow_persisted(finish, created_task, wake.map(|w| *w), result),

            PendingStep::IngestAppend {
                scope,
                name,
                data,
                timestamp,
                now_ms,
            } => match result {
                EffectResult::EventAppended {
                    event_id,
                    cursor,
                    timestamp: stored_ts,
                } => {
                    let event = EventRecord {
                        event_id,
                        name: name.clone(),
                        timestamp: stored_ts.unwrap_or(timestamp),
                        data,
                    };
                    let effect = Effect::TaskFindWaiters {
                        event_name: name,
                        scope: scope.clone(),
                        after_task_id: None,
                        limit: self.max_wake_batch,
                    };
                    self.park(
                        PendingStep::IngestFindWaiters {
                            scope,
                            event,
                            cursor,
                            after_task_id: None,
                            now_ms,
                            on_done: WakeFinish::ReturnIngest,
                        },
                        effect,
                    )
                }
                _ => StepOutput::Done {
                    response: json!({ "ok": false, "error": "unexpected effect result" }),
                },
            },

            PendingStep::IngestFindWaiters {
                scope,
                event,
                cursor,
                after_task_id,
                now_ms,
                on_done,
            } => match result {
                EffectResult::Tasks { tasks, has_more } => {
                    let page_limit = match &on_done {
                        WakeFinish::ResumeEmitter { wake_budget, .. } => {
                            (*wake_budget).min(self.max_wake_batch)
                        }
                        WakeFinish::ReturnIngest => self.max_wake_batch,
                    };
                    let page_truncated = tasks.len() > page_limit;
                    let page: Vec<TaskRecord> = tasks.into_iter().take(page_limit).collect();
                    let last_seen = page.last().map(|t| t.task_id.clone());
                    let advanced = last_seen.is_some() && last_seen != after_task_id;
                    let more = (has_more || page_truncated) && advanced;
                    let next_after_task_id = if more { last_seen } else { None };

                    let matching: Vec<TaskRecord> = page
                        .into_iter()
                        .filter(|task| {
                            !task.is_expired(now_ms)
                                && !task.is_claim_active(now_ms)
                                && task.last_event_id.as_deref() != Some(event.event_id.as_str())
                                && scope.matches_caller(&task.caller)
                                && matches!(
                                    &task.wait,
                                    Some(WaitCondition::Event { event_name, filter })
                                    if *event_name == event.name
                                        && filter
                                            .as_ref()
                                            .is_none_or(|f| matches_filter(f, &event.data))
                                )
                        })
                        .collect();
                    let wake = WakeLoop {
                        scope,
                        event,
                        cursor,
                        remaining: matching,
                        resumed_ids: Vec::new(),
                        failed_ids: Vec::new(),
                        has_more: more,
                        next_after_task_id,
                        now_ms,
                        on_done,
                    };
                    self.advance_wake_loop(wake)
                }
                _ => self.finish_wake_error(on_done, "unexpected effect result"),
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
                return StepOutput::Done {
                    response: json_rpc_error(
                        rpc_id,
                        ERR_INVALID_PARAMS,
                        "invalid tools/call params",
                    ),
                };
            }
        };
        let args = params.arguments.unwrap_or_else(|| json!({}));
        let Some(tool) = self.tools.get(&params.name) else {
            return StepOutput::Done {
                response: json_rpc_error(rpc_id, ERR_INVALID_PARAMS, "unknown tool"),
            };
        };
        if !tool.input_validator.is_valid(&args) {
            return StepOutput::Done {
                response: json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "tool arguments do not match inputSchema",
                ),
            };
        }

        match &tool.kind {
            CompiledToolKind::Direct { capability } => {
                if let Err(msg) = self.validate_capability_args(capability, &args, true) {
                    return StepOutput::Done {
                        response: json_rpc_error(rpc_id, ERR_INVALID_PARAMS, msg),
                    };
                }
                let effect = Effect::CallCapability {
                    capability: capability.clone(),
                    caller,
                    args,
                    idempotency_key: format!("direct:{}", Uuid::new_v4()),
                };
                self.park(PendingStep::DirectTool { rpc_id }, effect)
            }
            CompiledToolKind::Workflow {
                wrapped_source,
                typescript,
                build_tag,
            } => {
                let wrapped_source = wrapped_source.clone();
                let typescript = *typescript;
                let build_tag = build_tag.clone();
                match WorkflowSession::start(&wrapped_source, typescript, &args, &self.limits) {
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
                            wake_depth: 0,
                            wake_budget_left: self.max_wake_batch,
                            consumed_event_id: None,
                            recovered: false,
                            side_effects_started: false,
                            mode: WorkflowMode::Fresh {
                                rpc_id,
                                client_caps,
                            },
                        };
                        self.drive_workflow_turn(state, turn)
                    }
                    Err(err) => StepOutput::Done {
                        response: json_rpc_result(
                            rpc_id,
                            call_tool_result(Value::String(sanitize_vm_error(&err)), true),
                        ),
                    },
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
                return StepOutput::Done {
                    response: json_rpc_error(
                        rpc_id,
                        ERR_INVALID_PARAMS,
                        "invalid tasks/get params",
                    ),
                };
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
                return StepOutput::Done {
                    response: json_rpc_error(
                        rpc_id,
                        ERR_INVALID_PARAMS,
                        "invalid tasks/update params",
                    ),
                };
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
                return StepOutput::Done {
                    response: json_rpc_error(
                        rpc_id,
                        ERR_INVALID_PARAMS,
                        "invalid tasks/cancel params",
                    ),
                };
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
                return StepOutput::Done {
                    response: json_rpc_error(
                        rpc_id,
                        ERR_INVALID_PARAMS,
                        "invalid events/poll params",
                    ),
                };
            }
        };
        let Some(event_def) = self.events.get(&params.name) else {
            return StepOutput::Done {
                response: json_rpc_error(rpc_id, ERR_INVALID_PARAMS, "unknown event type"),
            };
        };
        if let Some(args) = &params.arguments
            && !event_def.input_validator.is_valid(args)
        {
            return StepOutput::Done {
                response: json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "event arguments do not match inputSchema",
                ),
            };
        }
        if let Some(cursor) = &params.cursor
            && (cursor.is_empty() || cursor.len() > 256 || cursor.chars().any(char::is_control))
        {
            return StepOutput::Done {
                response: json_rpc_error(rpc_id, ERR_INVALID_PARAMS, "invalid poll cursor"),
            };
        }
        let limit = match params.max_events {
            Some(0) => {
                return StepOutput::Done {
                    response: json_rpc_error(rpc_id, ERR_INVALID_PARAMS, "maxEvents must be >= 1"),
                };
            }
            Some(n) => n.min(self.max_event_poll_limit),
            None => self.max_event_poll_limit,
        };
        let effect = Effect::EventPoll {
            scope: caller.event_scope(),
            name: params.name,
            arguments: params.arguments,
            after_cursor: params.cursor,
            max_age_ms: params.max_age_ms,
            now_ms,
            limit,
            max_bytes: self.max_event_poll_bytes,
        };
        self.park(PendingStep::EventPoll { rpc_id }, effect)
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
                return StepOutput::Done {
                    response: json_rpc_error(rpc_id, ERR_INVALID_PARAMS, "task not found"),
                };
            }
            _ => {
                return StepOutput::Done {
                    response: json_rpc_error(rpc_id, ERR_INTERNAL, "unexpected effect result"),
                };
            }
        };

        if task.is_claim_active(now_ms) {
            return StepOutput::Done {
                response: json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "task already resumed or updated concurrently",
                ),
            };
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
            return StepOutput::Done {
                response: json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "task is not waiting for input",
                ),
            };
        }
        let Some(WaitCondition::InputRequired {
            key,
            requested_schema,
            ..
        }) = &task.wait
        else {
            return StepOutput::Done {
                response: json_rpc_error(
                    rpc_id,
                    ERR_INTERNAL,
                    "task missing pending input request",
                ),
            };
        };

        if params.input_responses.len() != 1 {
            return StepOutput::Done {
                response: json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "inputResponses must match pending inputRequests",
                ),
            };
        }
        let Some(raw_response) = params.input_responses.get(key) else {
            return StepOutput::Done {
                response: json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "inputResponses key does not match pending request",
                ),
            };
        };
        let mut elicit_response: ElicitResponse = match serde_json::from_value(raw_response.clone())
        {
            Ok(resp) => resp,
            Err(_) => {
                return StepOutput::Done {
                    response: json_rpc_error(
                        rpc_id,
                        ERR_INVALID_PARAMS,
                        "invalid elicitation response payload",
                    ),
                };
            }
        };
        if elicit_response.action == ElicitAction::Accept {
            let Some(content) = &elicit_response.content else {
                return StepOutput::Done {
                    response: json_rpc_error(
                        rpc_id,
                        ERR_INVALID_PARAMS,
                        "accepted elicitation must include content",
                    ),
                };
            };
            let Ok(validator) = jsonschema::validator_for(requested_schema) else {
                return StepOutput::Done {
                    response: json_rpc_error(rpc_id, ERR_INTERNAL, "invalid pending schema"),
                };
            };
            if !validator.is_valid(content) {
                return StepOutput::Done {
                    response: json_rpc_error(
                        rpc_id,
                        ERR_INVALID_PARAMS,
                        "elicitation content does not match requestedSchema",
                    ),
                };
            }
        } else {
            elicit_response.content = None;
        }

        let Some(snapshot_b64) = task.snapshot_b64.clone() else {
            return StepOutput::Done {
                response: json_rpc_error(rpc_id, ERR_INTERNAL, "task snapshot missing"),
            };
        };

        let Ok(incoming_resume_value) = serde_json::to_value(&elicit_response) else {
            return StepOutput::Done {
                response: json_rpc_error(
                    rpc_id,
                    ERR_INTERNAL,
                    "failed to encode elicitation response",
                ),
            };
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
                return StepOutput::Done {
                    response: json_rpc_error(
                        rpc_id,
                        ERR_INVALID_PARAMS,
                        "task already resumed or updated concurrently",
                    ),
                };
            }
            _ => {
                return StepOutput::Done {
                    response: json_rpc_error(rpc_id, ERR_INTERNAL, "unexpected effect result"),
                };
            }
        }

        let expected_version = task.version;
        self.restore_and_resume_task(ResumeTaskRequest {
            task,
            snapshot_b64,
            resume_value,
            consumed_event_id: None,
            recovered,
            now_ms,
            wake_depth: 0,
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
        while let Some(task) = wake.remaining.pop() {
            if task.is_claim_active(wake.now_ms) {
                continue;
            }
            let Some(snapshot_b64) = task.snapshot_b64.clone() else {
                continue;
            };
            let expected_version = task.version;
            let recovering = task.claimed_until_ms.is_some();
            let (resume_value, reuse_round) = if recovering {
                match task.claimed_input.clone() {
                    Some(accepted) => (accepted, true),
                    None => (incoming_event_payload.clone(), false),
                }
            } else {
                (incoming_event_payload.clone(), false)
            };
            let mut claimed = task;
            claimed.version = claimed.version.saturating_add(1);
            if !reuse_round {
                claimed.round = claimed.round.saturating_add(1);
            }
            claimed.status = TaskStatus::Working;
            claimed.last_updated_at = format_iso8601(wake.now_ms);
            claimed.claimed_until_ms = Some(wake.now_ms.saturating_add(self.claim_lease_ms));
            claimed.claimed_input = Some(resume_value.clone());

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

        match wake.on_done {
            WakeFinish::ReturnIngest => StepOutput::Done {
                response: json!({
                    "ok": true,
                    "eventId": wake.event.event_id,
                    "cursor": wake.cursor,
                    "resumedTaskIds": wake.resumed_ids,
                    "failedTaskIds": wake.failed_ids,
                    "hasMore": wake.has_more,
                    "nextAfterTaskId": wake.next_after_task_id,
                }),
            },
            WakeFinish::ResumeEmitter {
                mut emitting_state,
                emitted_receipt,
                wake_budget,
                pages_left,
            } => {
                let processed = wake.resumed_ids.len().saturating_add(wake.failed_ids.len());
                let remaining_budget = wake_budget.saturating_sub(processed);
                if wake.has_more
                    && wake.next_after_task_id.is_some()
                    && remaining_budget > 0
                    && pages_left > 0
                {
                    let effect = Effect::TaskFindWaiters {
                        event_name: wake.event.name.clone(),
                        scope: wake.scope.clone(),
                        after_task_id: wake.next_after_task_id.clone(),
                        limit: remaining_budget,
                    };
                    return self.park(
                        PendingStep::IngestFindWaiters {
                            scope: wake.scope,
                            event: wake.event,
                            cursor: wake.cursor,
                            after_task_id: wake.next_after_task_id,
                            now_ms: wake.now_ms,
                            on_done: WakeFinish::ResumeEmitter {
                                emitting_state,
                                emitted_receipt,
                                wake_budget: remaining_budget,
                                pages_left: pages_left.saturating_sub(1),
                            },
                        },
                        effect,
                    );
                }
                emitting_state.wake_budget_left = remaining_budget;
                self.resume_workflow_ok(*emitting_state, &emitted_receipt)
            }
        }
    }

    fn finish_wake_error(&mut self, on_done: WakeFinish, message: &str) -> StepOutput {
        match on_done {
            WakeFinish::ReturnIngest => StepOutput::Done {
                response: json!({ "ok": false, "error": message }),
            },
            WakeFinish::ResumeEmitter { emitting_state, .. } => {
                self.finish_workflow_infra_error(*emitting_state, message)
            }
        }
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
            _ => return self.finish_wake_error(wake.on_done, "unexpected effect result"),
        }

        let now_ms = wake.now_ms;
        let task_id = task.task_id.clone();
        let expected_version = task.version;
        let consumed_event_id = resume_value
            .get("eventId")
            .and_then(Value::as_str)
            .map(str::to_owned);

        self.restore_and_resume_task(ResumeTaskRequest {
            task,
            snapshot_b64,
            resume_value,
            consumed_event_id,
            recovered,
            now_ms,
            wake_depth: 1,
            mode: ResumeMode::WakeTask { expected_version },
            fail_finish: PersistFinish::WakeContinue {
                task_id,
                failed: true,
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
            recovered,
            now_ms,
            wake_depth,
            mode,
            fail_finish,
            wake,
        } = req;

        let Some((wrapped_source, typescript, current_tag)) = self.workflow_spec(&task.tool_name)
        else {
            return self.fail_claimed_task(
                task,
                now_ms,
                fail_finish,
                wake,
                "task build version expired; restart the tool",
            );
        };
        if current_tag != task.build_tag {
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
            match WorkflowSession::restore(&bytes, &wrapped_source, typescript, &self.limits) {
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

        let turn = match session.resume(true, &resume_value) {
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
                None => {
                    return StepOutput::Done {
                        response: json!({ "ok": false, "error": "missing wake state" }),
                    };
                }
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
            wake_depth,
            wake_budget_left: self.max_wake_batch,
            consumed_event_id,
            recovered,
            side_effects_started: false,
            mode: workflow_mode,
        };
        self.drive_workflow_turn(state, turn)
    }

    fn drive_workflow_turn(&mut self, mut state: WorkflowState, turn: VmTurn) -> StepOutput {
        if state.turns >= self.max_step_turns {
            return self.finish_workflow_infra_error(state, "workflow exceeded step limit");
        }
        state.turns = state.turns.saturating_add(1);

        match turn {
            VmTurn::Done { value } => self.finish_workflow_tool_result(state, value, false),
            VmTurn::Error { message } => self.finish_workflow_tool_result(
                state,
                Value::String(sanitize_error(&message)),
                true,
            ),
            VmTurn::Call { name, args } => {
                if let Err(msg) = self.validate_capability_args(&name, &args, false) {
                    return self.resume_workflow_with_error(state, &msg);
                }
                if state.needs_cancel_fence() {
                    let task_id = state.task_id.clone();
                    return self.park(
                        PendingStep::WorkflowFence {
                            state: Box::new(state),
                            pending: FencedAction::Call { name, args },
                        },
                        Effect::TaskGet { task_id },
                    );
                }
                self.dispatch_workflow_call(state, name, args)
            }
            VmTurn::EmitEvent {
                event_name,
                payload,
            } => {
                let Some(ev) = self.events.get(&event_name) else {
                    return self.resume_workflow_with_error(
                        state,
                        &format!("unknown event type: {event_name}"),
                    );
                };
                if !ev.payload_validator.is_valid(&payload) {
                    return self.resume_workflow_with_error(
                        state,
                        "event payload does not match payloadSchema",
                    );
                }
                if state.needs_cancel_fence() {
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
                }
                self.dispatch_workflow_emit(state, event_name, payload)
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
                    return StepOutput::Done {
                        response: missing_capabilities_error(
                            rpc_id.clone(),
                            !client_caps.tasks,
                            !client_caps.elicitation,
                        ),
                    };
                }
                if message.is_empty() || message.chars().count() > MAX_ELICIT_MESSAGE_CHARS {
                    return self.resume_workflow_with_error(
                        state,
                        "elicitation message must be non-empty and bounded",
                    );
                }
                if !validate_elicit_schema(&requested_schema) {
                    return self.resume_workflow_with_error(
                        state,
                        "elicitation requestedSchema must be a valid flat JSON Schema object",
                    );
                }
                let snapshot_b64 = match state.session.save() {
                    Ok(bytes) => BASE64.encode(bytes),
                    Err(err) => {
                        return self.finish_workflow_infra_error(state, &sanitize_vm_error(&err));
                    }
                };
                let key = format!("req_{}", state.round.saturating_add(1));
                let wait = WaitCondition::InputRequired {
                    key,
                    message: message.clone(),
                    requested_schema,
                };
                self.persist_suspended_workflow(
                    state,
                    TaskStatus::InputRequired,
                    Some(message),
                    wait,
                    snapshot_b64,
                )
            }
            VmTurn::WaitEvent { event_name, filter } => {
                if let WorkflowMode::Fresh {
                    rpc_id,
                    client_caps,
                } = &state.mode
                    && !client_caps.tasks
                {
                    return StepOutput::Done {
                        response: missing_capabilities_error(rpc_id.clone(), true, false),
                    };
                }
                if !self.events.contains_key(&event_name) {
                    return self.resume_workflow_with_error(
                        state,
                        &format!("unknown event type: {event_name}"),
                    );
                }
                let snapshot_b64 = match state.session.save() {
                    Ok(bytes) => BASE64.encode(bytes),
                    Err(err) => {
                        return self.finish_workflow_infra_error(state, &sanitize_vm_error(&err));
                    }
                };
                let status_message = format!("waiting for event {event_name}");
                let wait = WaitCondition::Event { event_name, filter };
                self.persist_suspended_workflow(
                    state,
                    TaskStatus::Working,
                    Some(status_message),
                    wait,
                    snapshot_b64,
                )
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
                WorkflowMode::UpdateTask { rpc_id, .. } => StepOutput::Done {
                    response: json_rpc_error(
                        rpc_id,
                        ERR_INVALID_PARAMS,
                        "task state changed concurrently",
                    ),
                },
                WorkflowMode::WakeTask { wake, .. } => self.advance_wake_loop(*wake),
                WorkflowMode::Fresh { rpc_id, .. } => StepOutput::Done {
                    response: json_rpc_error(rpc_id, ERR_INTERNAL, "unexpected fence state"),
                },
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
            capability: name,
            caller: state.caller.clone(),
            args,
            idempotency_key,
        };
        self.park(
            PendingStep::WorkflowEffect {
                state: Box::new(state),
                expected: ExpectedWorkflowEffect::Capability,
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
        let scope = state.caller.event_scope();
        let timestamp = format_iso8601(state.now_ms);
        let effect = Effect::EventAppend {
            scope: scope.clone(),
            name: event_name.clone(),
            timestamp: timestamp.clone(),
            created_at_ms: state.now_ms,
            data: payload.clone(),
            idempotency_key: Some(idempotency_key),
        };
        self.park(
            PendingStep::WorkflowEffect {
                state: Box::new(state),
                expected: ExpectedWorkflowEffect::EventAppend {
                    scope,
                    name: event_name,
                    timestamp,
                    data: payload,
                },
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
        state: WorkflowState,
        expected: ExpectedWorkflowEffect,
        result: EffectResult,
    ) -> StepOutput {
        match (expected, result) {
            (ExpectedWorkflowEffect::Capability, EffectResult::Capability { ok, value }) => {
                if ok {
                    self.resume_workflow_ok(state, &value)
                } else {
                    self.resume_workflow_with_error(state, &value_to_message(&value))
                }
            }
            (
                ExpectedWorkflowEffect::EventAppend {
                    scope,
                    name,
                    timestamp,
                    data,
                },
                EffectResult::EventAppended {
                    event_id,
                    cursor,
                    timestamp: stored_ts,
                },
            ) => {
                let receipt = json!({ "eventId": event_id, "cursor": cursor });
                let wake_budget = state.wake_budget_left;
                if state.wake_depth == 0 && wake_budget > 0 {
                    let event = EventRecord {
                        event_id,
                        name: name.clone(),
                        timestamp: stored_ts.unwrap_or(timestamp),
                        data,
                    };
                    let now_ms = state.now_ms;
                    let effect = Effect::TaskFindWaiters {
                        event_name: name,
                        scope: scope.clone(),
                        after_task_id: None,
                        limit: wake_budget,
                    };
                    return self.park(
                        PendingStep::IngestFindWaiters {
                            scope,
                            event,
                            cursor,
                            after_task_id: None,
                            now_ms,
                            on_done: WakeFinish::ResumeEmitter {
                                emitting_state: Box::new(state),
                                emitted_receipt: receipt,
                                wake_budget,
                                pages_left: MAX_EMITTER_WAKE_PAGES,
                            },
                        },
                        effect,
                    );
                }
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
                        abort: None,
                    },
                    effect,
                )
            }
            other => {
                let side_effects = state.side_effects_started;
                let recovered = state.recovered;
                let consumed_event_id = state.consumed_event_id;
                self.persist_resumed_task(other, now_iso, false, side_effects, recovered, |task| {
                    task.status = status;
                    task.status_message = status_message;
                    task.wait = Some(wait);
                    task.snapshot_b64 = Some(snapshot_b64);
                    task.claimed_until_ms = None;
                    task.claimed_input = None;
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
        let side_effects = state.side_effects_started;
        let recovered = state.recovered;
        let consumed_event_id = state.consumed_event_id;
        match state.mode {
            WorkflowMode::Fresh { rpc_id, .. } => StepOutput::Done {
                response: json_rpc_result(rpc_id, tool_result),
            },
            other => {
                self.persist_resumed_task(other, now_iso, false, side_effects, recovered, |task| {
                    task.status = TaskStatus::Completed;
                    task.status_message = None;
                    task.wait = None;
                    task.snapshot_b64 = None;
                    task.claimed_until_ms = None;
                    task.claimed_input = None;
                    if let Some(eid) = consumed_event_id {
                        task.last_event_id = Some(eid);
                    }
                    task.result = Some(tool_result);
                })
            }
        }
    }

    fn finish_workflow_infra_error(&mut self, state: WorkflowState, message: &str) -> StepOutput {
        let safe = sanitize_error(message);
        let now_iso = format_iso8601(state.now_ms);
        let side_effects = state.side_effects_started;
        let recovered = state.recovered;
        match state.mode {
            WorkflowMode::Fresh { rpc_id, .. } => StepOutput::Done {
                response: json_rpc_result(rpc_id, call_tool_result(Value::String(safe), true)),
            },
            other => {
                self.persist_resumed_task(other, now_iso, true, side_effects, recovered, |task| {
                    task.status = TaskStatus::Failed;
                    task.status_message = Some(safe.clone());
                    task.wait = None;
                    task.snapshot_b64 = None;
                    task.claimed_until_ms = None;
                    task.claimed_input = None;
                    task.error = Some(error_object(ERR_INTERNAL, safe));
                })
            }
        }
    }

    fn persist_resumed_task(
        &mut self,
        mode: WorkflowMode,
        now_iso: String,
        failed: bool,
        side_effects_started: bool,
        recovered: bool,
        mutate: impl FnOnce(&mut TaskRecord),
    ) -> StepOutput {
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
                let effect = Effect::TaskPutIfVersion {
                    expected_version,
                    task: base_task,
                };
                self.park(
                    PendingStep::WorkflowPersist {
                        finish: PersistFinish::WakeContinue { task_id, failed },
                        created_task: None,
                        wake: Some(wake),
                        abort: Some(Box::new(abort)),
                    },
                    effect,
                )
            }
            WorkflowMode::Fresh { rpc_id, .. } => StepOutput::Done {
                response: json_rpc_error(rpc_id, ERR_INTERNAL, "unexpected workflow persist mode"),
            },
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
                abort: Some(Box::new(abort)),
            },
            effect,
        )
    }

    fn handle_workflow_persisted(
        &mut self,
        finish: PersistFinish,
        created_task: Option<Value>,
        mut wake: Option<WakeLoop>,
        result: EffectResult,
    ) -> StepOutput {
        match finish {
            PersistFinish::CreateTask { rpc_id } => match (result, created_task) {
                (EffectResult::Cas { ok: true }, Some(wire)) => StepOutput::Done {
                    response: json_rpc_result(rpc_id, wire),
                },
                _ => StepOutput::Done {
                    response: json_rpc_error(rpc_id, ERR_INTERNAL, "failed to persist task"),
                },
            },
            PersistFinish::TaskAck { rpc_id } => match result {
                EffectResult::Cas { ok: true } => StepOutput::Done {
                    response: json_rpc_result(rpc_id, task_ack_result()),
                },
                EffectResult::Cas { ok: false } => StepOutput::Done {
                    response: json_rpc_error(
                        rpc_id,
                        ERR_INVALID_PARAMS,
                        "task state changed concurrently",
                    ),
                },
                _ => StepOutput::Done {
                    response: json_rpc_error(rpc_id, ERR_INTERNAL, "unexpected effect result"),
                },
            },
            PersistFinish::WakeContinue { task_id, failed } => {
                if let Some(ref mut w) = wake {
                    if matches!(result, EffectResult::Cas { ok: true }) {
                        if failed {
                            w.failed_ids.push(task_id);
                        } else {
                            w.resumed_ids.push(task_id);
                        }
                    }
                    if let Some(w) = wake.take() {
                        return self.advance_wake_loop(w);
                    }
                }
                StepOutput::Done {
                    response: json!({ "ok": false, "error": "missing wake state" }),
                }
            }
        }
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
                Err(format!("capability not allowed: {capability}"))
            };
        };
        if !for_direct_tool && !cap.workflow_callable {
            return Err(format!("capability not allowed: {capability}"));
        }
        if let Some(validator) = &cap.input_validator
            && !validator.is_valid(args)
        {
            return Err("capability arguments do not match inputSchema".to_owned());
        }
        Ok(())
    }

    fn workflow_spec(&self, tool_name: &str) -> Option<(String, bool, String)> {
        match &self.tools.get(tool_name)?.kind {
            CompiledToolKind::Workflow {
                wrapped_source,
                typescript,
                build_tag,
            } => Some((wrapped_source.clone(), *typescript, build_tag.clone())),
            CompiledToolKind::Direct { .. } => None,
        }
    }

    fn park(&mut self, step: PendingStep, effect: Effect) -> StepOutput {
        if self.pending.len() >= self.max_active_steps {
            return match step.rpc_id() {
                Some(id) => StepOutput::Done {
                    response: json_rpc_error(id, ERR_INTERNAL, "too many active steps"),
                },
                None => StepOutput::Done {
                    response: json!({ "ok": false, "error": "too many active steps" }),
                },
            };
        }
        self.next_step_id = self.next_step_id.saturating_add(1);
        let step_id = self.next_step_id;
        self.pending.insert(step_id, step);
        StepOutput::NeedEffect { step_id, effect }
    }
}

/// Runs a single step-loop to completion against an [`InMemoryStore`] and capability callback.
pub fn run_in_memory(
    engine: &mut Engine,
    mut step: StepOutput,
    store: &InMemoryStore,
    mut call_capability: impl FnMut(&str, &Caller, Value, &str) -> Result<Value, CapabilityError>,
) -> Value {
    let max_turns = engine.max_host_step_turns();
    let mut turns = 0u32;
    while let StepOutput::NeedEffect { step_id, effect } = step {
        turns = turns.saturating_add(1);
        if turns > max_turns {
            let mut abort_step = engine.abort_step(step_id, 0);
            for _ in 0..8 {
                let StepOutput::NeedEffect {
                    step_id: abort_id,
                    effect:
                        Effect::TaskPutIfVersion {
                            expected_version,
                            task,
                        },
                } = abort_step
                else {
                    break;
                };
                let ok = store.task_put_if_version(expected_version, *task);
                abort_step = engine.resume_step(abort_id, EffectResult::Cas { ok });
            }
            return json_rpc_error(Value::Null, ERR_INTERNAL, "host step limit exceeded");
        }
        let result = match effect {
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
                after_task_id,
                limit,
            } => {
                let (tasks, has_more) =
                    store.task_find_waiters(&event_name, &scope, after_task_id.as_deref(), limit);
                EffectResult::Tasks { tasks, has_more }
            }
            Effect::EventAppend {
                scope,
                name,
                timestamp,
                created_at_ms,
                data,
                idempotency_key,
            } => {
                let (event_id, cursor, stored_ts) = store.event_append(
                    scope,
                    name,
                    timestamp,
                    created_at_ms,
                    data,
                    idempotency_key.as_deref(),
                );
                EffectResult::EventAppended {
                    event_id,
                    cursor,
                    timestamp: Some(stored_ts),
                }
            }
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
                    cursor: page.cursor,
                    truncated: page.truncated,
                    has_more: page.has_more,
                    invalid_cursor: page.invalid_cursor,
                }
            }
            Effect::CallCapability {
                capability,
                caller,
                args,
                idempotency_key,
            } => match call_capability(&capability, &caller, args, &idempotency_key) {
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
        };
        step = engine.resume_step(step_id, result);
    }
    match step {
        StepOutput::Done { response } => response,
        StepOutput::NeedEffect { .. } => {
            json_rpc_error(Value::Null, ERR_INTERNAL, "step loop did not finish")
        }
    }
}

enum PendingStep {
    AbortPersist {
        remaining: Vec<ClaimedAbort>,
        now_ms: u64,
    },
    DirectTool {
        rpc_id: Value,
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
    },
    WorkflowFence {
        state: Box<WorkflowState>,
        pending: FencedAction,
    },
    WorkflowEffect {
        state: Box<WorkflowState>,
        expected: ExpectedWorkflowEffect,
    },
    WorkflowPersist {
        finish: PersistFinish,
        created_task: Option<Value>,
        wake: Option<Box<WakeLoop>>,
        abort: Option<Box<ClaimedAbort>>,
    },
    IngestAppend {
        scope: EventScope,
        name: String,
        data: Value,
        timestamp: String,
        now_ms: u64,
    },
    IngestFindWaiters {
        scope: EventScope,
        event: EventRecord,
        cursor: String,
        after_task_id: Option<String>,
        now_ms: u64,
        on_done: WakeFinish,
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
            Self::DirectTool { rpc_id }
            | Self::TaskGet { rpc_id, .. }
            | Self::TaskUpdateLoad { rpc_id, .. }
            | Self::TaskCancelLoad { rpc_id, .. }
            | Self::TaskCancelPersist { rpc_id }
            | Self::EventPoll { rpc_id } => Some(rpc_id.clone()),
            Self::TaskUpdateClaim(c) => Some(c.rpc_id.clone()),
            Self::WorkflowFence { state, .. } | Self::WorkflowEffect { state, .. } => {
                state.rpc_id()
            }
            Self::IngestFindWaiters {
                on_done: WakeFinish::ResumeEmitter { emitting_state, .. },
                ..
            } => emitting_state.rpc_id(),
            Self::WorkflowPersist { finish, .. } => match finish {
                PersistFinish::CreateTask { rpc_id } | PersistFinish::TaskAck { rpc_id } => {
                    Some(rpc_id.clone())
                }
                PersistFinish::WakeContinue { .. } => None,
            },
            Self::AbortPersist { .. }
            | Self::IngestAppend { .. }
            | Self::IngestFindWaiters { .. }
            | Self::IngestClaimWaiter { .. } => None,
        }
    }
}

fn collect_claimed_aborts(step: PendingStep) -> Vec<ClaimedAbort> {
    match step {
        PendingStep::WorkflowEffect { state, .. } | PendingStep::WorkflowFence { state, .. } => {
            state.into_claimed_aborts()
        }
        PendingStep::WorkflowPersist { abort, wake, .. } => {
            let mut out = Vec::new();
            if let Some(a) = abort {
                out.push(*a);
            }
            if let Some(w) = wake {
                out.extend(w.on_done.into_claimed_aborts());
            }
            out
        }
        PendingStep::IngestFindWaiters { on_done, .. } => on_done.into_claimed_aborts(),
        PendingStep::IngestClaimWaiter { wake, .. } => wake.on_done.into_claimed_aborts(),
        PendingStep::AbortPersist { remaining, .. } => remaining,
        PendingStep::TaskUpdateClaim(_)
        | PendingStep::DirectTool { .. }
        | PendingStep::TaskGet { .. }
        | PendingStep::TaskUpdateLoad { .. }
        | PendingStep::TaskCancelLoad { .. }
        | PendingStep::TaskCancelPersist { .. }
        | PendingStep::EventPoll { .. }
        | PendingStep::IngestAppend { .. } => Vec::new(),
    }
}

enum FencedAction {
    Call { name: String, args: Value },
    EmitEvent { event_name: String, payload: Value },
}

enum ExpectedWorkflowEffect {
    Capability,
    EventAppend {
        scope: EventScope,
        name: String,
        timestamp: String,
        data: Value,
    },
}

enum PersistFinish {
    CreateTask { rpc_id: Value },
    TaskAck { rpc_id: Value },
    WakeContinue { task_id: String, failed: bool },
}

enum WakeFinish {
    ReturnIngest,
    ResumeEmitter {
        emitting_state: Box<WorkflowState>,
        emitted_receipt: Value,
        wake_budget: usize,
        pages_left: u8,
    },
}

impl WakeFinish {
    fn into_claimed_aborts(self) -> Vec<ClaimedAbort> {
        match self {
            Self::ReturnIngest => Vec::new(),
            Self::ResumeEmitter { emitting_state, .. } => emitting_state.into_claimed_aborts(),
        }
    }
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
    recovered: bool,
    now_ms: u64,
    wake_depth: u8,
    mode: ResumeMode,
    fail_finish: PersistFinish,
    wake: Option<WakeLoop>,
}

struct WakeLoop {
    scope: EventScope,
    event: EventRecord,
    cursor: String,
    remaining: Vec<TaskRecord>,
    resumed_ids: Vec<String>,
    failed_ids: Vec<String>,
    has_more: bool,
    next_after_task_id: Option<String>,
    now_ms: u64,
    on_done: WakeFinish,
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
    wake_depth: u8,
    wake_budget_left: usize,
    consumed_event_id: Option<String>,
    recovered: bool,
    side_effects_started: bool,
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

    fn into_claimed_aborts(self) -> Vec<ClaimedAbort> {
        let side_effects_started = self.side_effects_started;
        let recovered = self.recovered;
        match self.mode {
            WorkflowMode::UpdateTask {
                expected_version,
                prior_status,
                base_task,
                ..
            } => vec![ClaimedAbort {
                expected_version,
                task: *base_task,
                prior_status,
                recovered,
                side_effects_started,
            }],
            WorkflowMode::WakeTask {
                wake,
                expected_version,
                base_task,
            } => {
                let mut out = vec![ClaimedAbort {
                    expected_version,
                    task: *base_task,
                    prior_status: TaskStatus::Working,
                    recovered,
                    side_effects_started,
                }];
                out.extend(wake.on_done.into_claimed_aborts());
                out
            }
            WorkflowMode::Fresh { .. } => Vec::new(),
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
    jsonschema::validator_for(schema)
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
        VmError::Limit(msg) => msg.clone(),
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
