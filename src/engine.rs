use std::collections::{BTreeMap, HashMap};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use jsonschema::Validator;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::mcp::{
    CallToolParams, CancelTaskParams, ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST,
    ERR_METHOD_NOT_FOUND, ElicitAction, ElicitResponse, EventWire, GetTaskParams, JsonRpcRequest,
    PollEventsParams, TaskStatus, ToolWire, UpdateTaskParams, call_tool_result, discover_result,
    error_object, json_rpc_error, json_rpc_result, task_ack_result,
};
use crate::store::{
    Caller, EventRecord, EventScope, InMemoryStore, TaskRecord, WaitCondition, matches_filter,
};
use crate::time::format_iso8601;
use crate::vm::{VmError, VmLimits, VmTurn, WorkflowSession, build_tag};

const MAX_ERROR_MESSAGE_CHARS: usize = 512;
const MAX_ELICIT_MESSAGE_CHARS: usize = 2_048;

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
    #[serde(default = "default_max_event_poll_limit")]
    pub max_event_poll_limit: usize,
    #[serde(default = "default_max_step_turns")]
    pub max_step_turns: u32,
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

fn default_max_event_poll_limit() -> usize {
    100
}

fn default_max_step_turns() -> u32 {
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
    },
    EventAppend {
        scope: EventScope,
        name: String,
        timestamp: String,
        data: Value,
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
        limit: usize,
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
    },
    EventAppended {
        #[serde(rename = "eventId")]
        event_id: String,
        cursor: String,
    },
    EventsPolled {
        events: Vec<EventRecord>,
        #[serde(rename = "nextCursor", default)]
        next_cursor: Option<String>,
        #[serde(default)]
        truncated: bool,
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
        source: String,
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
}

/// Sans-IO MCP `2026-07-28` + Tasks + Events + Psychoscript state machine.
pub struct Engine {
    name: String,
    version: String,
    instructions: Option<String>,
    limits: VmLimits,
    task_ttl_ms: Option<u64>,
    poll_interval_ms: Option<u64>,
    max_event_poll_limit: usize,
    max_step_turns: u32,
    tools: BTreeMap<String, CompiledTool>,
    capabilities: HashMap<String, CompiledCapability>,
    events: BTreeMap<String, CompiledEvent>,
    next_step_id: u64,
    pending: HashMap<u64, PendingStep>,
}

impl Engine {
    pub fn new(config: ServerConfig) -> Result<Self, ConfigError> {
        if config.max_step_turns == 0 {
            return Err(ConfigError("maxStepTurns must be >= 1".to_owned()));
        }
        if config.max_event_poll_limit == 0 {
            return Err(ConfigError("maxEventPollLimit must be >= 1".to_owned()));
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
            capabilities.insert(cap.name, CompiledCapability { input_validator });
        }

        let mut tools = BTreeMap::new();
        for tool in config.tools {
            if tools.contains_key(&tool.name) {
                return Err(ConfigError(format!("duplicate tool: {}", tool.name)));
            }
            let input_validator =
                compile_schema(&tool.input_schema, &format!("tool {}", tool.name))?;
            let kind = match tool.handler {
                ToolKind::Direct { capability } => {
                    capabilities
                        .entry(capability.clone())
                        .or_insert(CompiledCapability {
                            input_validator: None,
                        });
                    CompiledToolKind::Direct { capability }
                }
                ToolKind::Workflow { source, typescript } => {
                    let tag = build_tag(&source, typescript);
                    CompiledToolKind::Workflow {
                        source,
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
                input_schema: ev.input_schema,
                payload_schema: ev.payload_schema,
                delivery_modes: vec!["poll".to_owned()],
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
            max_event_poll_limit: config.max_event_poll_limit,
            max_step_turns: config.max_step_turns,
            tools,
            capabilities,
            events,
            next_step_id: 0,
            pending: HashMap::new(),
        })
    }

    pub fn active_steps(&self) -> usize {
        self.pending.len()
    }

    pub fn cancel_step(&mut self, step_id: u64) {
        self.pending.remove(&step_id);
    }

    pub fn start_request(&mut self, caller: Caller, request: Value, now_ms: u64) -> StepOutput {
        let req: JsonRpcRequest = match serde_json::from_value(request) {
            Ok(req) => req,
            Err(_) => {
                return StepOutput::Done {
                    response: json_rpc_error(
                        Value::Null,
                        ERR_INVALID_REQUEST,
                        "invalid JSON-RPC request",
                    ),
                };
            }
        };
        if req.jsonrpc != "2.0" {
            return StepOutput::Done {
                response: json_rpc_error(
                    req.id,
                    ERR_INVALID_REQUEST,
                    "jsonrpc version must be 2.0",
                ),
            };
        }

        match req.method.as_str() {
            "ping" => StepOutput::Done {
                response: json_rpc_result(req.id, json!({ "resultType": "complete" })),
            },
            "server/discover" => StepOutput::Done {
                response: json_rpc_result(
                    req.id,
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
                        req.id,
                        json!({
                            "resultType": "complete",
                            "ttlMs": 60_000,
                            "cacheScope": "private",
                            "tools": list,
                        }),
                    ),
                }
            }
            "tools/call" => self.start_tool_call(req.id, caller, req.params, now_ms),
            "tasks/get" => self.start_task_get(req.id, caller, req.params, now_ms),
            "tasks/update" => self.start_task_update(req.id, caller, req.params, now_ms),
            "tasks/cancel" => self.start_task_cancel(req.id, caller, req.params, now_ms),
            "events/list" => {
                let list: Vec<&EventWire> = self.events.values().map(|e| &e.wire).collect();
                StepOutput::Done {
                    response: json_rpc_result(
                        req.id,
                        json!({
                            "resultType": "complete",
                            "events": list,
                        }),
                    ),
                }
            }
            "events/poll" => self.start_event_poll(req.id, caller, req.params),
            _ => StepOutput::Done {
                response: json_rpc_error(req.id, ERR_METHOD_NOT_FOUND, "method not found"),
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
            data: data.clone(),
        };
        self.park(
            PendingStep::IngestAppend {
                scope,
                name,
                data,
                timestamp,
                now_ms,
                turns: 1,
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
                caller,
                now_ms,
            } => match result {
                EffectResult::Task { task: Some(task) }
                    if task.caller == caller && !task.is_expired(now_ms) =>
                {
                    StepOutput::Done {
                        response: json_rpc_result(rpc_id, task.to_get_task_result()),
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
                caller,
                now_ms,
            } => match result {
                EffectResult::Task {
                    task: Some(mut task),
                } if task.caller == caller && !task.is_expired(now_ms) => {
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
                turns,
            } => self.handle_task_update_loaded(rpc_id, caller, params, now_ms, turns, result),

            PendingStep::TaskUpdateClaim(claim) => self.handle_task_update_claimed(*claim, result),

            PendingStep::EventPoll { rpc_id } => match result {
                EffectResult::EventsPolled {
                    events,
                    next_cursor,
                    truncated,
                } => StepOutput::Done {
                    response: json_rpc_result(
                        rpc_id,
                        json!({
                            "resultType": "complete",
                            "events": events,
                            "nextCursor": next_cursor,
                            "truncated": truncated,
                        }),
                    ),
                },
                _ => StepOutput::Done {
                    response: json_rpc_error(rpc_id, ERR_INTERNAL, "unexpected effect result"),
                },
            },

            PendingStep::WorkflowEffect { state, expected } => {
                self.handle_workflow_effect_result(*state, expected, result)
            }

            PendingStep::WorkflowPersist {
                finish,
                created_task,
                wake,
            } => self.handle_workflow_persisted(finish, created_task, wake.map(|w| *w), result),

            PendingStep::IngestAppend {
                scope,
                name,
                data,
                timestamp,
                now_ms,
                turns,
            } => match result {
                EffectResult::EventAppended { event_id, cursor } => {
                    let event = EventRecord {
                        event_id,
                        name: name.clone(),
                        timestamp,
                        data,
                        cursor,
                    };
                    let effect = Effect::TaskFindWaiters {
                        event_name: name,
                        scope,
                    };
                    self.park(
                        PendingStep::IngestFindWaiters {
                            event,
                            now_ms,
                            turns: turns.saturating_add(1),
                        },
                        effect,
                    )
                }
                _ => StepOutput::Done {
                    response: json!({ "ok": false, "error": "unexpected effect result" }),
                },
            },

            PendingStep::IngestFindWaiters {
                event,
                now_ms,
                turns,
            } => match result {
                EffectResult::Tasks { tasks } => {
                    let matching: Vec<TaskRecord> = tasks
                        .into_iter()
                        .filter(|task| {
                            !task.is_expired(now_ms)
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
                        event,
                        remaining: matching,
                        resumed_ids: Vec::new(),
                        now_ms,
                        turns: turns.saturating_add(1),
                    };
                    self.advance_wake_loop(wake)
                }
                _ => StepOutput::Done {
                    response: json!({ "ok": false, "error": "unexpected effect result" }),
                },
            },

            PendingStep::IngestClaimWaiter {
                task,
                snapshot_b64,
                wake,
            } => self.handle_waiter_claimed(*task, snapshot_b64, *wake, result),
        }
    }

    fn start_tool_call(
        &mut self,
        rpc_id: Value,
        caller: Caller,
        params: Option<Value>,
        now_ms: u64,
    ) -> StepOutput {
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
                let effect = Effect::CallCapability {
                    capability: capability.clone(),
                    caller,
                    args,
                    idempotency_key: format!("direct:{}", Uuid::new_v4()),
                };
                self.park(PendingStep::DirectTool { rpc_id }, effect)
            }
            CompiledToolKind::Workflow {
                source,
                typescript,
                build_tag,
            } => {
                let source = source.clone();
                let typescript = *typescript;
                let build_tag = build_tag.clone();
                match WorkflowSession::start(&source, typescript, &args, &self.limits) {
                    Ok((session, turn)) => {
                        let task_id = format!("task_{}", Uuid::new_v4());
                        let state = WorkflowState {
                            session,
                            caller,
                            tool_name: params.name,
                            build_tag,
                            task_id,
                            round: 0,
                            call_seq: 0,
                            now_ms,
                            turns: 1,
                            mode: WorkflowMode::Fresh { rpc_id },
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
        self.park(
            PendingStep::TaskGet {
                rpc_id,
                caller,
                now_ms,
            },
            Effect::TaskGet {
                task_id: params.task_id,
            },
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
                turns: 1,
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
        self.park(
            PendingStep::TaskCancelLoad {
                rpc_id,
                caller,
                now_ms,
            },
            Effect::TaskGet {
                task_id: params.task_id,
            },
        )
    }

    fn start_event_poll(
        &mut self,
        rpc_id: Value,
        caller: Caller,
        params: Option<Value>,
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
        let effect = Effect::EventPoll {
            scope: caller.event_scope(),
            name: params.name,
            arguments: params.arguments,
            after_cursor: params.cursor,
            limit: self.max_event_poll_limit,
        };
        self.park(PendingStep::EventPoll { rpc_id }, effect)
    }

    fn handle_task_update_loaded(
        &mut self,
        rpc_id: Value,
        caller: Caller,
        params: UpdateTaskParams,
        now_ms: u64,
        turns: u32,
        result: EffectResult,
    ) -> StepOutput {
        let task = match result {
            EffectResult::Task { task: Some(task) }
                if task.caller == caller && !task.is_expired(now_ms) =>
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

        if task.status != TaskStatus::InputRequired {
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

        let expected_version = task.version;
        let mut claimed = task;
        claimed.version = claimed.version.saturating_add(1);
        claimed.round = claimed.round.saturating_add(1);
        claimed.status = TaskStatus::Working;
        claimed.status_message = None;
        claimed.last_updated_at = format_iso8601(now_ms);
        claimed.wait = None;
        claimed.snapshot_b64 = None;

        let effect = Effect::TaskPutIfVersion {
            expected_version,
            task: Box::new(claimed.clone()),
        };
        self.park(
            PendingStep::TaskUpdateClaim(Box::new(TaskUpdateClaim {
                rpc_id,
                task: claimed,
                snapshot_b64,
                elicit_response,
                now_ms,
                turns: turns.saturating_add(1),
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
            snapshot_b64,
            elicit_response,
            now_ms,
            turns,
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

        let resume_value = match serde_json::to_value(&elicit_response) {
            Ok(v) => v,
            Err(_) => {
                return self.fail_claimed_task(
                    task,
                    now_ms,
                    PersistFinish::TaskAck { rpc_id },
                    None,
                    "failed to encode elicitation response",
                );
            }
        };

        self.restore_and_resume_task(ResumeTaskRequest {
            task,
            snapshot_b64,
            resume_value,
            now_ms,
            turns,
            mode: WorkflowMode::UpdateTask {
                rpc_id: rpc_id.clone(),
                expected_version: 0,
                base_task: None,
            },
            fail_finish: PersistFinish::TaskAck { rpc_id },
            wake: None,
        })
    }

    fn advance_wake_loop(&mut self, mut wake: WakeLoop) -> StepOutput {
        while let Some(task) = wake.remaining.pop() {
            if wake.turns >= self.max_step_turns {
                break;
            }
            let Some(snapshot_b64) = task.snapshot_b64.clone() else {
                continue;
            };
            let expected_version = task.version;
            let mut claimed = task;
            claimed.version = claimed.version.saturating_add(1);
            claimed.round = claimed.round.saturating_add(1);
            claimed.status = TaskStatus::Working;
            claimed.status_message = None;
            claimed.last_updated_at = format_iso8601(wake.now_ms);
            claimed.wait = None;
            claimed.snapshot_b64 = None;

            let effect = Effect::TaskPutIfVersion {
                expected_version,
                task: Box::new(claimed.clone()),
            };
            wake.turns = wake.turns.saturating_add(1);
            return self.park(
                PendingStep::IngestClaimWaiter {
                    task: Box::new(claimed),
                    snapshot_b64,
                    wake: Box::new(wake),
                },
                effect,
            );
        }

        StepOutput::Done {
            response: json!({
                "ok": true,
                "eventId": wake.event.event_id,
                "cursor": wake.event.cursor,
                "resumedTaskIds": wake.resumed_ids,
            }),
        }
    }

    fn handle_waiter_claimed(
        &mut self,
        task: TaskRecord,
        snapshot_b64: String,
        wake: WakeLoop,
        result: EffectResult,
    ) -> StepOutput {
        match result {
            EffectResult::Cas { ok: true } => {}
            EffectResult::Cas { ok: false } => {
                // Another replica or cancellation already transitioned this task.
                return self.advance_wake_loop(wake);
            }
            _ => {
                return StepOutput::Done {
                    response: json!({ "ok": false, "error": "unexpected effect result" }),
                };
            }
        }

        let event_payload = json!({
            "eventId": wake.event.event_id,
            "name": wake.event.name,
            "timestamp": wake.event.timestamp,
            "data": wake.event.data,
            "cursor": wake.event.cursor,
        });
        let now_ms = wake.now_ms;
        let turns = wake.turns;
        let task_id = task.task_id.clone();

        self.restore_and_resume_task(ResumeTaskRequest {
            task,
            snapshot_b64,
            resume_value: event_payload,
            now_ms,
            turns,
            mode: WorkflowMode::WakeTask {
                wake: None,
                expected_version: 0,
                base_task: None,
            },
            fail_finish: PersistFinish::WakeContinue { task_id },
            wake: Some(wake),
        })
    }

    fn restore_and_resume_task(&mut self, req: ResumeTaskRequest) -> StepOutput {
        let ResumeTaskRequest {
            task,
            snapshot_b64,
            resume_value,
            now_ms,
            turns,
            mode,
            fail_finish,
            wake,
        } = req;
        let current_tag = self.workflow_build_tag(&task.tool_name);
        if current_tag.as_deref() != Some(task.build_tag.as_str()) {
            return self.fail_claimed_task(
                task,
                now_ms,
                fail_finish,
                wake,
                "task build version expired; restart the tool",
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
        let mut session = match WorkflowSession::restore(&bytes, &self.limits) {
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

        let expected_version = task.version;
        let caller = task.caller.clone();
        let tool_name = task.tool_name.clone();
        let build_tag = task.build_tag.clone();
        let task_id = task.task_id.clone();
        let round = task.round;

        let mode = match mode {
            WorkflowMode::UpdateTask { rpc_id, .. } => WorkflowMode::UpdateTask {
                rpc_id,
                expected_version,
                base_task: Some(task),
            },
            WorkflowMode::WakeTask { .. } => WorkflowMode::WakeTask {
                wake,
                expected_version,
                base_task: Some(task),
            },
            WorkflowMode::Fresh { rpc_id } => WorkflowMode::Fresh { rpc_id },
        };

        let state = WorkflowState {
            session,
            caller,
            tool_name,
            build_tag,
            task_id,
            round,
            call_seq: 0,
            now_ms,
            turns: turns.saturating_add(1),
            mode,
        };
        self.drive_workflow_turn(state, turn)
    }

    fn drive_workflow_turn(&mut self, mut state: WorkflowState, turn: VmTurn) -> StepOutput {
        if state.turns >= self.max_step_turns {
            return self.finish_workflow_error(state, "workflow exceeded step limit");
        }
        state.turns = state.turns.saturating_add(1);

        match turn {
            VmTurn::Done { value } => self.finish_workflow_done(state, value),
            VmTurn::Error { message } => {
                self.finish_workflow_error(state, &sanitize_error(&message))
            }
            VmTurn::Call { name, args } => {
                let Some(cap) = self.capabilities.get(&name) else {
                    return self.resume_workflow_with_error(
                        state,
                        &format!("capability not allowed: {name}"),
                    );
                };
                if let Some(validator) = &cap.input_validator
                    && !validator.is_valid(&args)
                {
                    return self.resume_workflow_with_error(
                        state,
                        "capability arguments do not match inputSchema",
                    );
                }
                state.call_seq = state.call_seq.saturating_add(1);
                let idempotency_key =
                    format!("{}:{}:{}", state.task_id, state.round, state.call_seq);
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
                let effect = Effect::EventAppend {
                    scope: state.caller.event_scope(),
                    name: event_name,
                    timestamp: format_iso8601(state.now_ms),
                    data: payload,
                };
                self.park(
                    PendingStep::WorkflowEffect {
                        state: Box::new(state),
                        expected: ExpectedWorkflowEffect::EventAppend,
                    },
                    effect,
                )
            }
            VmTurn::Elicit {
                message,
                requested_schema,
            } => {
                if message.is_empty() || message.chars().count() > MAX_ELICIT_MESSAGE_CHARS {
                    return self.resume_workflow_with_error(
                        state,
                        "elicitation message must be non-empty and bounded",
                    );
                }
                if !requested_schema.is_object()
                    || jsonschema::validator_for(&requested_schema).is_err()
                {
                    return self.resume_workflow_with_error(
                        state,
                        "elicitation requestedSchema must be a valid JSON Schema object",
                    );
                }
                let snapshot_b64 = match state.session.save() {
                    Ok(bytes) => BASE64.encode(bytes),
                    Err(err) => {
                        return self.finish_workflow_error(state, &sanitize_vm_error(&err));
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
                if !self.events.contains_key(&event_name) {
                    return self.resume_workflow_with_error(
                        state,
                        &format!("unknown event type: {event_name}"),
                    );
                }
                let snapshot_b64 = match state.session.save() {
                    Ok(bytes) => BASE64.encode(bytes),
                    Err(err) => {
                        return self.finish_workflow_error(state, &sanitize_vm_error(&err));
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
            Err(err) => self.finish_workflow_error(state, &sanitize_vm_error(&err)),
        }
    }

    fn handle_workflow_effect_result(
        &mut self,
        mut state: WorkflowState,
        expected: ExpectedWorkflowEffect,
        result: EffectResult,
    ) -> StepOutput {
        let resume_res = match (expected, result) {
            (ExpectedWorkflowEffect::Capability, EffectResult::Capability { ok, value }) => {
                let arg = if ok {
                    value
                } else {
                    Value::String(sanitize_error(&value_to_message(&value)))
                };
                state.session.resume(ok, &arg)
            }
            (
                ExpectedWorkflowEffect::EventAppend,
                EffectResult::EventAppended { event_id, cursor },
            ) => state
                .session
                .resume(true, &json!({ "eventId": event_id, "cursor": cursor })),
            _ => {
                return self.finish_workflow_error(state, "unexpected effect result");
            }
        };

        match resume_res {
            Ok(turn) => self.drive_workflow_turn(state, turn),
            Err(err) => self.finish_workflow_error(state, &sanitize_vm_error(&err)),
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
            WorkflowMode::Fresh { rpc_id } => {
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
                    },
                    effect,
                )
            }
            WorkflowMode::UpdateTask {
                rpc_id,
                expected_version,
                base_task: Some(mut task),
            } => {
                task.version = task.version.saturating_add(1);
                task.status = status;
                task.status_message = status_message;
                task.last_updated_at = now_iso;
                task.wait = Some(wait);
                task.snapshot_b64 = Some(snapshot_b64);
                let effect = Effect::TaskPutIfVersion {
                    expected_version,
                    task: Box::new(task),
                };
                self.park(
                    PendingStep::WorkflowPersist {
                        finish: PersistFinish::TaskAck { rpc_id },
                        created_task: None,
                        wake: None,
                    },
                    effect,
                )
            }
            WorkflowMode::WakeTask {
                wake,
                expected_version,
                base_task: Some(mut task),
            } => {
                let task_id = task.task_id.clone();
                task.version = task.version.saturating_add(1);
                task.status = status;
                task.status_message = status_message;
                task.last_updated_at = now_iso;
                task.wait = Some(wait);
                task.snapshot_b64 = Some(snapshot_b64);
                let effect = Effect::TaskPutIfVersion {
                    expected_version,
                    task: Box::new(task),
                };
                self.park(
                    PendingStep::WorkflowPersist {
                        finish: PersistFinish::WakeContinue { task_id },
                        created_task: None,
                        wake: wake.map(Box::new),
                    },
                    effect,
                )
            }
            WorkflowMode::UpdateTask { rpc_id, .. } => StepOutput::Done {
                response: json_rpc_error(rpc_id, ERR_INTERNAL, "missing task state"),
            },
            WorkflowMode::WakeTask { wake, .. } => match wake {
                Some(w) => self.advance_wake_loop(w),
                None => StepOutput::Done {
                    response: json!({ "ok": false, "error": "missing wake state" }),
                },
            },
        }
    }

    fn finish_workflow_done(&mut self, state: WorkflowState, value: Value) -> StepOutput {
        let tool_result = call_tool_result(value, false);
        let now_iso = format_iso8601(state.now_ms);
        match state.mode {
            WorkflowMode::Fresh { rpc_id } => StepOutput::Done {
                response: json_rpc_result(rpc_id, tool_result),
            },
            WorkflowMode::UpdateTask {
                rpc_id,
                expected_version,
                base_task: Some(mut task),
            } => {
                task.version = task.version.saturating_add(1);
                task.status = TaskStatus::Completed;
                task.status_message = None;
                task.last_updated_at = now_iso;
                task.wait = None;
                task.snapshot_b64 = None;
                task.result = Some(tool_result);
                let effect = Effect::TaskPutIfVersion {
                    expected_version,
                    task: Box::new(task),
                };
                self.park(
                    PendingStep::WorkflowPersist {
                        finish: PersistFinish::TaskAck { rpc_id },
                        created_task: None,
                        wake: None,
                    },
                    effect,
                )
            }
            WorkflowMode::WakeTask {
                wake,
                expected_version,
                base_task: Some(mut task),
            } => {
                let task_id = task.task_id.clone();
                task.version = task.version.saturating_add(1);
                task.status = TaskStatus::Completed;
                task.status_message = None;
                task.last_updated_at = now_iso;
                task.wait = None;
                task.snapshot_b64 = None;
                task.result = Some(tool_result);
                let effect = Effect::TaskPutIfVersion {
                    expected_version,
                    task: Box::new(task),
                };
                self.park(
                    PendingStep::WorkflowPersist {
                        finish: PersistFinish::WakeContinue { task_id },
                        created_task: None,
                        wake: wake.map(Box::new),
                    },
                    effect,
                )
            }
            WorkflowMode::UpdateTask { rpc_id, .. } => StepOutput::Done {
                response: json_rpc_error(rpc_id, ERR_INTERNAL, "missing task state"),
            },
            WorkflowMode::WakeTask { wake, .. } => match wake {
                Some(w) => self.advance_wake_loop(w),
                None => StepOutput::Done {
                    response: json!({ "ok": false, "error": "missing wake state" }),
                },
            },
        }
    }

    fn finish_workflow_error(&mut self, state: WorkflowState, message: &str) -> StepOutput {
        let safe = sanitize_error(message);
        let now_iso = format_iso8601(state.now_ms);
        match state.mode {
            WorkflowMode::Fresh { rpc_id } => StepOutput::Done {
                response: json_rpc_result(rpc_id, call_tool_result(Value::String(safe), true)),
            },
            WorkflowMode::UpdateTask {
                rpc_id,
                expected_version,
                base_task: Some(mut task),
            } => {
                task.version = task.version.saturating_add(1);
                task.status = TaskStatus::Failed;
                task.status_message = Some(safe.clone());
                task.last_updated_at = now_iso;
                task.wait = None;
                task.snapshot_b64 = None;
                task.error = Some(error_object(ERR_INTERNAL, safe));
                let effect = Effect::TaskPutIfVersion {
                    expected_version,
                    task: Box::new(task),
                };
                self.park(
                    PendingStep::WorkflowPersist {
                        finish: PersistFinish::TaskAck { rpc_id },
                        created_task: None,
                        wake: None,
                    },
                    effect,
                )
            }
            WorkflowMode::WakeTask {
                wake,
                expected_version,
                base_task: Some(mut task),
            } => {
                let task_id = task.task_id.clone();
                task.version = task.version.saturating_add(1);
                task.status = TaskStatus::Failed;
                task.status_message = Some(safe.clone());
                task.last_updated_at = now_iso;
                task.wait = None;
                task.snapshot_b64 = None;
                task.error = Some(error_object(ERR_INTERNAL, safe));
                let effect = Effect::TaskPutIfVersion {
                    expected_version,
                    task: Box::new(task),
                };
                self.park(
                    PendingStep::WorkflowPersist {
                        finish: PersistFinish::WakeContinue { task_id },
                        created_task: None,
                        wake: wake.map(Box::new),
                    },
                    effect,
                )
            }
            WorkflowMode::UpdateTask { rpc_id, .. } => StepOutput::Done {
                response: json_rpc_error(rpc_id, ERR_INTERNAL, "missing task state"),
            },
            WorkflowMode::WakeTask { wake, .. } => match wake {
                Some(w) => self.advance_wake_loop(w),
                None => StepOutput::Done {
                    response: json!({ "ok": false, "error": "missing wake state" }),
                },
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
        task.version = task.version.saturating_add(1);
        task.status = TaskStatus::Failed;
        task.status_message = Some(safe.clone());
        task.last_updated_at = format_iso8601(now_ms);
        task.wait = None;
        task.snapshot_b64 = None;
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
            PersistFinish::WakeContinue { task_id } => {
                if let Some(ref mut w) = wake {
                    if matches!(result, EffectResult::Cas { ok: true }) {
                        w.resumed_ids.push(task_id);
                    }
                    let w = wake.take();
                    if let Some(w) = w {
                        return self.advance_wake_loop(w);
                    }
                }
                StepOutput::Done {
                    response: json!({ "ok": false, "error": "missing wake state" }),
                }
            }
        }
    }

    fn workflow_build_tag(&self, tool_name: &str) -> Option<String> {
        match &self.tools.get(tool_name)?.kind {
            CompiledToolKind::Workflow { build_tag, .. } => Some(build_tag.clone()),
            CompiledToolKind::Direct { .. } => None,
        }
    }

    fn park(&mut self, step: PendingStep, effect: Effect) -> StepOutput {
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
    mut call_capability: impl FnMut(&str, &Caller, Value, &str) -> Result<Value, String>,
) -> Value {
    let mut turns = 0u32;
    while let StepOutput::NeedEffect { step_id, effect } = step {
        turns = turns.saturating_add(1);
        if turns > 256 {
            engine.cancel_step(step_id);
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
            Effect::TaskFindWaiters { event_name, scope } => EffectResult::Tasks {
                tasks: store.task_find_waiters(&event_name, &scope),
            },
            Effect::EventAppend {
                scope,
                name,
                timestamp,
                data,
            } => {
                let (event_id, cursor) = store.event_append(scope, name, timestamp, data);
                EffectResult::EventAppended { event_id, cursor }
            }
            Effect::EventPoll {
                scope,
                name,
                arguments,
                after_cursor,
                limit,
            } => {
                let (events, next_cursor, truncated) = store.event_poll(
                    &scope,
                    &name,
                    arguments.as_ref(),
                    after_cursor.as_deref(),
                    limit,
                );
                EffectResult::EventsPolled {
                    events,
                    next_cursor,
                    truncated,
                }
            }
            Effect::CallCapability {
                capability,
                caller,
                args,
                idempotency_key,
            } => match call_capability(&capability, &caller, args, &idempotency_key) {
                Ok(value) => EffectResult::Capability { ok: true, value },
                Err(msg) => EffectResult::Capability {
                    ok: false,
                    value: Value::String(msg),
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
    DirectTool {
        rpc_id: Value,
    },
    TaskGet {
        rpc_id: Value,
        caller: Caller,
        now_ms: u64,
    },
    TaskUpdateLoad {
        rpc_id: Value,
        caller: Caller,
        params: UpdateTaskParams,
        now_ms: u64,
        turns: u32,
    },
    TaskUpdateClaim(Box<TaskUpdateClaim>),
    TaskCancelLoad {
        rpc_id: Value,
        caller: Caller,
        now_ms: u64,
    },
    TaskCancelPersist {
        rpc_id: Value,
    },
    EventPoll {
        rpc_id: Value,
    },
    WorkflowEffect {
        state: Box<WorkflowState>,
        expected: ExpectedWorkflowEffect,
    },
    WorkflowPersist {
        finish: PersistFinish,
        created_task: Option<Value>,
        wake: Option<Box<WakeLoop>>,
    },
    IngestAppend {
        scope: EventScope,
        name: String,
        data: Value,
        timestamp: String,
        now_ms: u64,
        turns: u32,
    },
    IngestFindWaiters {
        event: EventRecord,
        now_ms: u64,
        turns: u32,
    },
    IngestClaimWaiter {
        task: Box<TaskRecord>,
        snapshot_b64: String,
        wake: Box<WakeLoop>,
    },
}

enum ExpectedWorkflowEffect {
    Capability,
    EventAppend,
}

enum PersistFinish {
    CreateTask { rpc_id: Value },
    TaskAck { rpc_id: Value },
    WakeContinue { task_id: String },
}

struct TaskUpdateClaim {
    rpc_id: Value,
    task: TaskRecord,
    snapshot_b64: String,
    elicit_response: ElicitResponse,
    now_ms: u64,
    turns: u32,
}

struct ResumeTaskRequest {
    task: TaskRecord,
    snapshot_b64: String,
    resume_value: Value,
    now_ms: u64,
    turns: u32,
    mode: WorkflowMode,
    fail_finish: PersistFinish,
    wake: Option<WakeLoop>,
}

struct WakeLoop {
    event: EventRecord,
    remaining: Vec<TaskRecord>,
    resumed_ids: Vec<String>,
    now_ms: u64,
    turns: u32,
}

struct WorkflowState {
    session: WorkflowSession,
    caller: Caller,
    tool_name: String,
    build_tag: String,
    task_id: String,
    round: u32,
    call_seq: u32,
    now_ms: u64,
    turns: u32,
    mode: WorkflowMode,
}

enum WorkflowMode {
    Fresh {
        rpc_id: Value,
    },
    UpdateTask {
        rpc_id: Value,
        expected_version: u64,
        base_task: Option<TaskRecord>,
    },
    WakeTask {
        wake: Option<WakeLoop>,
        expected_version: u64,
        base_task: Option<TaskRecord>,
    },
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
        VmError::SnapshotTooLarge { .. } => "workflow snapshot exceeded size limit".to_owned(),
        VmError::Snapshot(_) => "workflow snapshot could not be saved or restored".to_owned(),
        VmError::Runtime(msg) => sanitize_error(msg),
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
