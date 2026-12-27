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
mod webhooks;
mod workflow;

pub use config::{
    CapabilityConfig, ConfigError, EventConfig, ServerConfig, ToolConfig, ToolKind, WebhookConfig,
};
pub use effect::{CapabilityError, Effect, EffectResult, StepOutput};
pub use host::{execute_store_effect, execute_subscription_effect, run_in_memory};

pub(crate) fn canonical_json_str(value: &Value) -> String {
    canonical::canonical_json(value)
}

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

use serde_json::{Value, json};

use crate::labels::{EnforceError, LabelPolicy};
use crate::mcp::{
    ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND, ERR_UNSUPPORTED,
    EventWire, IncomingMessage, TaskStatus, ToolWire, call_tool_result, discover_result,
    event_active_notification, event_heartbeat_notification, event_occurrence_notification,
    event_stream_result, event_terminated_notification, json_rpc_error, json_rpc_error_with_data,
    json_rpc_result, parse_incoming_message, task_ack_result,
};
use crate::store::{
    Caller, EventAppended, EventRecord, StoredEvent, TaskRecord, WaitCondition, WaiterPage,
    matches_filter,
};
use crate::time::format_iso8601;
use crate::vm::VmLimits;
use compile::{CompiledCapability, CompiledEvent, CompiledTool, CompiledWebhookConfig};
use errors::{rejected, sanitize_error, value_to_message};
use steps::{PendingStep, StepPool};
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
    default_stream_heartbeat_ms: u64,
    min_stream_heartbeat_ms: u64,
    max_stream_heartbeat_ms: u64,
    webhooks: CompiledWebhookConfig,
    tools: BTreeMap<String, CompiledTool>,
    capabilities: HashMap<String, CompiledCapability>,
    events: BTreeMap<String, CompiledEvent>,
    last_now_ms: u64,
    next_step_id: u64,
    pending: HashMap<u64, PendingStep>,
    verify_rate: BTreeMap<String, VecDeque<u64>>,
    verify_caller_rate: BTreeMap<String, VecDeque<u64>>,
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
            "events/stream" => {
                if self.events.is_empty() {
                    return StepOutput::done(json_rpc_error(
                        rpc_id,
                        ERR_METHOD_NOT_FOUND,
                        "method not found",
                    ));
                }
                StepOutput::done(json_rpc_error_with_data(
                    rpc_id,
                    ERR_UNSUPPORTED,
                    "Unsupported",
                    json!({ "feature": "deliveryMode", "value": "push" }),
                ))
            }
            "events/subscribe" => {
                if self.events.is_empty() {
                    return StepOutput::done(json_rpc_error(
                        rpc_id,
                        ERR_METHOD_NOT_FOUND,
                        "method not found",
                    ));
                }
                self.start_event_subscribe(rpc_id, caller, params, now_ms)
            }
            "events/unsubscribe" => {
                if self.events.is_empty() {
                    return StepOutput::done(json_rpc_error(
                        rpc_id,
                        ERR_METHOD_NOT_FOUND,
                        "method not found",
                    ));
                }
                self.start_event_unsubscribe(rpc_id, caller, params, now_ms)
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
                    events,
                    event_cursors,
                    cursor,
                    truncated,
                    has_more,
                    invalid_cursor,
                } => {
                    if invalid_cursor {
                        return StepOutput::done(json_rpc_error(
                            rpc_id,
                            ERR_INVALID_PARAMS,
                            "invalid poll cursor",
                        ));
                    }
                    let filtered = self.filter_polled_events(
                        &event_name,
                        events,
                        event_cursors,
                        cursor,
                        truncated,
                        has_more,
                    );
                    StepOutput::done(json_rpc_result(
                        rpc_id,
                        json!({
                            "resultType": "complete",
                            "events": filtered.events,
                            "cursor": filtered.cursor,
                            "truncated": filtered.truncated,
                            "hasMore": filtered.has_more,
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

            PendingStep::EventStreamOpen {
                rpc_id,
                scope,
                event_name,
                arguments,
                after_cursor,
                heartbeat_ms,
            } => match result {
                EffectResult::EventsPolled {
                    events,
                    event_cursors,
                    cursor,
                    truncated,
                    has_more,
                    invalid_cursor,
                } => {
                    if invalid_cursor {
                        return StepOutput::done(json!({
                            "ok": false,
                            "error": json_rpc_error(
                                rpc_id,
                                ERR_INVALID_PARAMS,
                                "invalid stream cursor",
                            ),
                        }));
                    }
                    let filtered = self.filter_polled_events(
                        &event_name,
                        events,
                        event_cursors,
                        cursor,
                        truncated,
                        has_more,
                    );
                    let active_cursor = compute_active_cursor(after_cursor.as_deref(), &filtered);
                    let mut frames = Vec::with_capacity(filtered.events.len().saturating_add(1));
                    frames.push(event_active_notification(
                        &rpc_id,
                        Some(&active_cursor),
                        filtered.truncated,
                        heartbeat_ms,
                    ));
                    push_stream_event_frames(
                        &mut frames,
                        &rpc_id,
                        after_cursor.as_deref(),
                        &filtered,
                    );
                    StepOutput::done(json!({
                        "ok": true,
                        "subscriptionId": rpc_id,
                        "scope": scope,
                        "name": event_name,
                        "arguments": arguments,
                        "heartbeatMs": heartbeat_ms,
                        "cursor": filtered.cursor,
                        "hasMore": filtered.has_more,
                        "frames": frames,
                    }))
                }
                _ => StepOutput::done(json!({
                    "ok": false,
                    "error": json_rpc_error(rpc_id, ERR_INTERNAL, "unexpected effect result"),
                })),
            },

            PendingStep::EventStreamPoll {
                subscription_id,
                event_name,
                after_cursor,
                heartbeat_ms,
                emit_heartbeat_if_empty,
            } => match result {
                EffectResult::EventsPolled {
                    events,
                    event_cursors,
                    cursor,
                    truncated,
                    has_more,
                    invalid_cursor,
                } => {
                    if invalid_cursor {
                        let frames = vec![
                            event_terminated_notification(
                                &subscription_id,
                                ERR_INVALID_PARAMS,
                                "InvalidParams",
                                None,
                            ),
                            event_stream_result(&subscription_id),
                        ];
                        return StepOutput::done(json!({
                            "ok": true,
                            "cursor": after_cursor,
                            "hasMore": false,
                            "closed": true,
                            "frames": frames,
                        }));
                    }
                    let filtered = self.filter_polled_events(
                        &event_name,
                        events,
                        event_cursors,
                        cursor,
                        truncated,
                        has_more,
                    );
                    let mut frames = Vec::with_capacity(filtered.events.len().saturating_add(1));
                    if filtered.truncated {
                        let active_cursor = compute_active_cursor(Some(&after_cursor), &filtered);
                        frames.push(event_active_notification(
                            &subscription_id,
                            Some(&active_cursor),
                            true,
                            heartbeat_ms,
                        ));
                    }
                    push_stream_event_frames(
                        &mut frames,
                        &subscription_id,
                        Some(&after_cursor),
                        &filtered,
                    );
                    if frames.is_empty() && emit_heartbeat_if_empty {
                        frames.push(event_heartbeat_notification(
                            &subscription_id,
                            Some(&filtered.cursor),
                        ));
                    }
                    StepOutput::done(json!({
                        "ok": true,
                        "cursor": filtered.cursor,
                        "hasMore": filtered.has_more,
                        "closed": false,
                        "frames": frames,
                    }))
                }
                _ => StepOutput::done(json!({
                    "ok": false,
                    "code": "store_error",
                    "error": "unexpected effect result",
                })),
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

            PendingStep::WebhookSubscribeLoad(state) => {
                self.handle_webhook_subscribe_loaded(*state, result)
            }

            PendingStep::WebhookSubscribeVerifyCheck(state) => {
                self.handle_webhook_subscribe_verify_checked(*state, result)
            }

            PendingStep::WebhookSubscribeQuotaCheck(state) => {
                self.handle_webhook_subscribe_quota_checked(*state, result)
            }

            PendingStep::WebhookSubscribeVerifyPost { state, nonce } => {
                self.handle_webhook_subscribe_verify_posted(*state, nonce, result)
            }

            PendingStep::WebhookSubscribeVerifyStored(state) => {
                self.handle_webhook_subscribe_verify_stored(*state, result)
            }

            PendingStep::WebhookSubscribeInitialPoll(state) => {
                self.handle_webhook_subscribe_initial_polled(*state, result)
            }

            PendingStep::WebhookSubscribeRefreshPoll { state, existing } => {
                self.handle_webhook_subscribe_refresh_polled(*state, *existing, result)
            }

            PendingStep::WebhookSubscribeRefreshResetPoll { state, existing } => {
                self.handle_webhook_subscribe_refresh_reset_polled(*state, *existing, result)
            }

            PendingStep::WebhookSubscribePersist { state, reply } => {
                self.handle_webhook_subscribe_persisted(*state, *reply, result)
            }

            PendingStep::WebhookUnsubscribeLoad {
                rpc_id,
                caller,
                sub_id,
                now_ms,
            } => self.handle_webhook_unsubscribe_loaded(rpc_id, caller, sub_id, now_ms, result),

            PendingStep::WebhookUnsubscribeDelete { rpc_id } => {
                self.handle_webhook_unsubscribe_deleted(rpc_id, result)
            }

            PendingStep::WebhookDispatchEvent {
                scope,
                event_id,
                after_id,
                now_ms,
            } => self.handle_webhook_dispatch_event(scope, event_id, after_id, now_ms, result),

            PendingStep::WebhookDispatchSubs {
                stored,
                sanitized_data,
                after_id,
                limit,
                now_ms,
            } => self.handle_webhook_dispatch_subs(
                stored,
                sanitized_data,
                after_id,
                limit,
                now_ms,
                result,
            ),

            PendingStep::WebhookReplayLoad {
                after_cursor,
                max_age_ms,
                now_ms,
            } => self.handle_webhook_replay_loaded(after_cursor, max_age_ms, now_ms, result),

            PendingStep::WebhookReplayPoll {
                subscription,
                after_cursor,
                now_ms,
            } => self.handle_webhook_replay_polled(*subscription, after_cursor, now_ms, result),

            PendingStep::WebhookReplayResetPoll {
                subscription,
                now_ms,
            } => self.handle_webhook_replay_reset_polled(*subscription, now_ms, result),

            PendingStep::WebhookResignLoad {
                expected_generation,
                webhook_id,
                body,
                now_ms,
            } => self.handle_webhook_resign_loaded(
                expected_generation,
                webhook_id,
                body,
                now_ms,
                result,
            ),

            PendingStep::WebhookOutcomeLoad(state) => {
                self.handle_webhook_outcome_loaded(*state, result)
            }

            PendingStep::WebhookOutcomePersist {
                state,
                retry,
                retry_delay_ms,
                suspended,
            } => self.handle_webhook_outcome_persisted(
                *state,
                retry,
                retry_delay_ms,
                suspended,
                result,
            ),

            PendingStep::WebhookTerminateLoad {
                code,
                message,
                data,
                now_ms,
            } => self.handle_webhook_terminate_loaded(code, message, data, now_ms, result),

            PendingStep::WebhookTerminateDelete { delivery } => {
                self.handle_webhook_terminate_deleted(delivery, result)
            }
        }
    }

    fn park(&mut self, step: PendingStep, effect: Effect) -> StepOutput {
        const MAX_ACTIVE_VERIFY_STEPS: usize = 64;
        const MAX_ACTIVE_VERIFY_PER_CALLER: usize = 16;
        const MAX_ACTIVE_BACKGROUND_STEPS: usize = 4_096;
        let pool = step.pool();
        let cap = match pool {
            StepPool::General => self.max_active_steps,
            StepPool::Verify => MAX_ACTIVE_VERIFY_STEPS,
            StepPool::Background => MAX_ACTIVE_BACKGROUND_STEPS,
        };
        let active_in_pool = self.pending.values().filter(|s| s.pool() == pool).count();
        if active_in_pool >= cap {
            return StepOutput::done(step.busy_response());
        }
        if let Some(caller) = step.verify_caller() {
            let caller_active = self
                .pending
                .values()
                .filter(|s| s.verify_caller() == Some(caller))
                .count();
            if caller_active >= MAX_ACTIVE_VERIFY_PER_CALLER {
                return StepOutput::done(step.busy_response());
            }
        }
        self.next_step_id = self.next_step_id.saturating_add(1);
        let step_id = self.next_step_id;
        self.pending.insert(step_id, step);
        StepOutput::NeedEffect { step_id, effect }
    }

    pub(super) fn filter_polled_events(
        &self,
        event_name: &str,
        events: Vec<EventRecord>,
        event_cursors: Vec<String>,
        mut cursor: String,
        mut truncated: bool,
        mut has_more: bool,
    ) -> FilteredEvents {
        let Some(ev_labels) = self.label_policy.event(event_name) else {
            return FilteredEvents {
                events,
                event_cursors,
                cursor,
                truncated,
                has_more,
            };
        };
        if !ev_labels.has_payload_labels() {
            return FilteredEvents {
                events,
                event_cursors,
                cursor,
                truncated,
                has_more,
            };
        }
        let empty = psychoscript::Labels::default();
        let has_per_event_cursors = event_cursors.len() == events.len();
        let mut filtered = Vec::with_capacity(events.len());
        let mut filtered_cursors = Vec::with_capacity(if has_per_event_cursors {
            events.len()
        } else {
            0
        });
        let mut total_bytes = 0usize;
        let mut last_consumed_cursor: Option<&str> = None;
        for (idx, mut ev) in events.into_iter().enumerate() {
            let ev_cursor = has_per_event_cursors
                .then(|| event_cursors.get(idx).map(String::as_str))
                .flatten();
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
                    if total_bytes.saturating_add(item_bytes) > self.max_event_poll_bytes {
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
                    if let Some(c) = ev_cursor {
                        filtered_cursors.push(c.to_owned());
                    }
                    filtered.push(ev);
                }
                Err(EnforceError::Denied) => {
                    last_consumed_cursor = ev_cursor;
                }
                Err(
                    EnforceError::SizeLimit | EnforceError::DepthLimit | EnforceError::InvalidValue,
                ) => {
                    truncated = true;
                    last_consumed_cursor = ev_cursor;
                }
            }
        }
        FilteredEvents {
            events: filtered,
            event_cursors: filtered_cursors,
            cursor,
            truncated,
            has_more,
        }
    }
}

pub(super) struct FilteredEvents {
    pub(super) events: Vec<EventRecord>,
    pub(super) event_cursors: Vec<String>,
    pub(super) cursor: String,
    pub(super) truncated: bool,
    pub(super) has_more: bool,
}

pub(super) fn compute_active_cursor(
    after_cursor: Option<&str>,
    filtered: &FilteredEvents,
) -> String {
    let Some(req_cursor) = after_cursor else {
        return filtered.cursor.clone();
    };
    if filtered.events.is_empty() {
        return filtered.cursor.clone();
    }
    if filtered.truncated {
        if let Some(first_c) = filtered.event_cursors.first() {
            if let (Ok(first_seq), Ok(req_seq)) =
                (first_c.parse::<u64>(), req_cursor.parse::<u64>())
            {
                if first_seq > 0 && first_seq - 1 > req_seq {
                    return (first_seq - 1).to_string();
                }
                return req_cursor.to_owned();
            }
            return first_c.clone();
        }
        if req_cursor.parse::<u64>().is_err() {
            return filtered.cursor.clone();
        }
    }
    req_cursor.to_owned()
}

fn push_stream_event_frames(
    frames: &mut Vec<Value>,
    subscription_id: &Value,
    after_cursor: Option<&str>,
    filtered: &FilteredEvents,
) {
    let has_per_event = filtered.event_cursors.len() == filtered.events.len();
    let last_idx = filtered.events.len().saturating_sub(1);
    for (idx, ev) in filtered.events.iter().enumerate() {
        let ev_cursor = if has_per_event {
            filtered.event_cursors.get(idx).map(String::as_str)
        } else if idx == last_idx {
            Some(filtered.cursor.as_str())
        } else {
            after_cursor
        };
        frames.push(event_occurrence_notification(
            subscription_id,
            ev,
            ev_cursor,
        ));
    }
}
