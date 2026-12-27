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
    ElicitAction, ElicitResponse, GetTaskParams, PollEventsParams, TaskStatus, UpdateTaskParams,
    build_validator, call_tool_result, json_rpc_error, json_rpc_result,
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
