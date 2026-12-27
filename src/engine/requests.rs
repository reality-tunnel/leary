use serde_json::{Value, json};
use uuid::Uuid;

use super::canonical::canonical_value_digest;
use super::compile::CompiledToolKind;
use super::errors::sanitize_vm_error;
use super::steps::{PendingStep, PersistFinish, ResumeMode, ResumeTaskRequest, TaskUpdateClaim};
use super::workflow::{WorkflowMode, WorkflowState};
use super::{Effect, EffectResult, Engine, StepOutput};
use crate::mcp::{
    CallToolParams, CancelTaskParams, ClientCapabilities, ERR_INTERNAL, ERR_INVALID_PARAMS,
    ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND, ERR_NOT_FOUND, ERR_UNSUPPORTED, ElicitAction,
    ElicitResponse, GetTaskParams, IncomingMessage, PollEventsParams, StreamEventsParams,
    TaskStatus, UpdateTaskParams, build_validator, call_tool_result, json_rpc_error,
    json_rpc_error_with_data, json_rpc_result, parse_incoming_message,
};
use crate::store::{Caller, WaitCondition};
use crate::time::format_iso8601;
use crate::vm::WorkflowSession;

impl Engine {
    pub(super) fn start_tool_call(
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

    pub(super) fn start_task_get(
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

    pub(super) fn start_task_update(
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

    pub(super) fn start_task_cancel(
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

    pub(super) fn start_event_poll(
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
            return StepOutput::done(json_rpc_error_with_data(
                rpc_id,
                ERR_NOT_FOUND,
                "NotFound",
                json!({ "kind": "event" }),
            ));
        };
        if !event_def.supports_poll {
            return StepOutput::done(json_rpc_error_with_data(
                rpc_id,
                ERR_UNSUPPORTED,
                "Unsupported",
                json!({ "feature": "deliveryMode", "value": "poll" }),
            ));
        }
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
            && !is_valid_cursor(cursor)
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

    /// Validates and bootstraps a push event stream (`events/stream`), returning either
    /// `{ ok: false, error: <JSON-RPC error> }` or `{ ok: true, subscriptionId, scope, name,
    /// arguments, heartbeatMs, cursor, hasMore, frames }`.
    pub fn start_event_stream(
        &mut self,
        caller: Caller,
        request: Value,
        now_ms: u64,
    ) -> StepOutput {
        self.last_now_ms = now_ms;
        if !caller.is_valid() {
            return stream_open_error(json_rpc_error(
                Value::Null,
                ERR_INVALID_REQUEST,
                "caller subject and tenant must be non-empty",
            ));
        }
        let (rpc_id, method, params) = match parse_incoming_message(request) {
            Ok(IncomingMessage::Notification) => {
                return stream_open_error(json_rpc_error(
                    Value::Null,
                    ERR_INVALID_REQUEST,
                    "events/stream requires a request id",
                ));
            }
            Ok(IncomingMessage::Request { id, method, params }) => (id, method, params),
            Err(msg) => {
                return stream_open_error(json_rpc_error(Value::Null, ERR_INVALID_REQUEST, msg));
            }
        };
        if method != "events/stream" {
            return stream_open_error(json_rpc_error(
                rpc_id,
                ERR_INVALID_REQUEST,
                "expected events/stream request",
            ));
        }
        if self.events.is_empty() {
            return stream_open_error(json_rpc_error(
                rpc_id,
                ERR_METHOD_NOT_FOUND,
                "method not found",
            ));
        }
        let params: StreamEventsParams = match params.and_then(|v| serde_json::from_value(v).ok()) {
            Some(p) => p,
            None => {
                return stream_open_error(json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "invalid events/stream params",
                ));
            }
        };
        let Some(event_def) = self.events.get(&params.name) else {
            return stream_open_error(json_rpc_error_with_data(
                rpc_id,
                ERR_NOT_FOUND,
                "NotFound",
                json!({ "kind": "event" }),
            ));
        };
        if !event_def.supports_push {
            return stream_open_error(json_rpc_error_with_data(
                rpc_id,
                ERR_UNSUPPORTED,
                "Unsupported",
                json!({ "feature": "deliveryMode", "value": "push" }),
            ));
        }
        if let Some(args) = &params.arguments
            && !event_def.poll_filter_validator.is_valid(args)
        {
            return stream_open_error(json_rpc_error(
                rpc_id,
                ERR_INVALID_PARAMS,
                "event arguments do not match inputSchema",
            ));
        }
        if let Some(cursor) = &params.cursor
            && !is_valid_cursor(cursor)
        {
            return stream_open_error(json_rpc_error(
                rpc_id,
                ERR_INVALID_PARAMS,
                "invalid stream cursor",
            ));
        }
        if params.heartbeat_ms == Some(0) {
            return stream_open_error(json_rpc_error(
                rpc_id,
                ERR_INVALID_PARAMS,
                "heartbeatMs must be >= 1",
            ));
        }
        let heartbeat_ms = params
            .heartbeat_ms
            .unwrap_or(self.default_stream_heartbeat_ms)
            .clamp(self.min_stream_heartbeat_ms, self.max_stream_heartbeat_ms);
        let scope = caller.event_scope();
        let event_name = params.name;
        let effect = Effect::EventPoll {
            scope: scope.clone(),
            name: event_name.clone(),
            arguments: params.arguments.clone(),
            after_cursor: params.cursor.clone(),
            max_age_ms: params.max_age_ms,
            now_ms,
            limit: self.max_event_poll_limit,
            max_bytes: self.max_event_poll_bytes,
        };
        self.park(
            PendingStep::EventStreamOpen {
                rpc_id,
                scope,
                event_name,
                arguments: params.arguments,
                after_cursor: params.cursor,
                heartbeat_ms,
            },
            effect,
        )
    }

    /// Fetches the next batch of push notifications (and optional heartbeat) for an open stream.
    #[expect(
        clippy::too_many_arguments,
        reason = "stateless stream poll carries the validated subscription descriptor"
    )]
    pub fn start_event_stream_poll(
        &mut self,
        caller: Caller,
        subscription_id: Value,
        name: String,
        arguments: Option<Value>,
        cursor: String,
        max_age_ms: Option<u64>,
        heartbeat_ms: u64,
        emit_heartbeat_if_empty: bool,
        now_ms: u64,
    ) -> StepOutput {
        self.last_now_ms = now_ms;
        if !caller.is_valid() {
            return stream_poll_error(
                "invalid_caller",
                "caller subject and tenant must be non-empty",
            );
        }
        if !matches!(subscription_id, Value::String(_) | Value::Number(_)) {
            return stream_poll_error(
                "invalid_params",
                "subscriptionId must be a string or number",
            );
        }
        let Some(event_def) = self.events.get(&name) else {
            return stream_poll_error("unknown_event", "unknown event type");
        };
        if !event_def.supports_push {
            return stream_poll_error("unsupported", "event does not support push delivery");
        }
        if let Some(args) = &arguments
            && !event_def.poll_filter_validator.is_valid(args)
        {
            return stream_poll_error("invalid_params", "event arguments do not match inputSchema");
        }
        if !is_valid_cursor(&cursor) {
            return stream_poll_error("invalid_params", "invalid stream cursor");
        }
        if heartbeat_ms == 0 {
            return stream_poll_error("invalid_params", "heartbeatMs must be >= 1");
        }
        let clamped_heartbeat =
            heartbeat_ms.clamp(self.min_stream_heartbeat_ms, self.max_stream_heartbeat_ms);
        let effect = Effect::EventPoll {
            scope: caller.event_scope(),
            name: name.clone(),
            arguments,
            after_cursor: Some(cursor.clone()),
            max_age_ms,
            now_ms,
            limit: self.max_event_poll_limit,
            max_bytes: self.max_event_poll_bytes,
        };
        self.park(
            PendingStep::EventStreamPoll {
                subscription_id,
                event_name: name,
                after_cursor: cursor,
                heartbeat_ms: clamped_heartbeat,
                emit_heartbeat_if_empty,
            },
            effect,
        )
    }

    pub(super) fn handle_task_update_loaded(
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

    pub(super) fn handle_task_update_claimed(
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
}

fn is_valid_cursor(cursor: &str) -> bool {
    !cursor.is_empty() && cursor.len() <= 256 && !cursor.chars().any(char::is_control)
}

fn stream_open_error(error: Value) -> StepOutput {
    StepOutput::done(json!({ "ok": false, "error": error }))
}

fn stream_poll_error(code: &str, message: &str) -> StepOutput {
    StepOutput::done(json!({ "ok": false, "code": code, "error": message }))
}
