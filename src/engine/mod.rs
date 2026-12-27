mod abort;
mod canonical;
mod compile;
mod config;
mod effect;
mod errors;
mod host;
mod requests;
mod steps;
mod wakes;
mod workflow;

pub use config::{CapabilityConfig, ConfigError, EventConfig, ServerConfig, ToolConfig, ToolKind};
pub use effect::{CapabilityError, Effect, EffectResult, StepOutput};
pub use host::{execute_store_effect, run_in_memory};

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use serde_json::{Value, json};

use crate::labels::{EnforceError, LabelPolicy};
use crate::mcp::{
    ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND, EventWire,
    IncomingMessage, TaskStatus, ToolWire, call_tool_result, discover_result, json_rpc_error,
    json_rpc_result, parse_incoming_message, task_ack_result,
};
use crate::store::{
    Caller, EventAppended, StoredEvent, TaskRecord, WaitCondition, WaiterPage, matches_filter,
};
use crate::time::format_iso8601;
use crate::vm::VmLimits;
use compile::{CompiledCapability, CompiledEvent, CompiledTool};
use errors::{rejected, sanitize_error, value_to_message};
use steps::PendingStep;
use wakes::{WakeLoop, WakeOrigin, WakeToken};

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
