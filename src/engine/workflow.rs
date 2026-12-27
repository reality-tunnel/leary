use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Value, json};

use super::abort::ClaimedAbort;
use super::canonical::canonical_value_digest;
use super::compile::CompiledToolKind;
use super::errors::{
    missing_capabilities_error, rejected, sanitize_error, sanitize_vm_error, value_to_message,
};
use super::steps::{
    ExpectedWorkflowEffect, FencedAction, PendingStep, PersistFinish, PersistFlags, ResumeMode,
    ResumeTaskRequest,
};
use super::wakes::{WakeLoop, WakeToken};
use super::{Effect, EffectResult, Engine, StepOutput};
use crate::mcp::{
    ClientCapabilities, ERR_INTERNAL, ERR_INVALID_PARAMS, TaskStatus, call_tool_result,
    error_object, json_rpc_error, json_rpc_result, task_ack_result, validate_elicit_schema,
};
use crate::store::{
    Caller, EventAppendInput, EventAppended, TaskRecord, WaitCondition, matches_filter,
};
use crate::time::format_iso8601;
use crate::vm::{PreparedWorkflow, VmError, VmTurn, WorkflowSession};

const MAX_ELICIT_MESSAGE_CHARS: usize = 2_048;
const MAX_SYNC_ERROR_RESUMES: u32 = 8;

pub(super) struct WorkflowState {
    pub(super) session: WorkflowSession,
    pub(super) caller: Caller,
    pub(super) tool_name: String,
    pub(super) build_tag: String,
    pub(super) task_id: String,
    pub(super) round: u32,
    pub(super) input_digest: String,
    pub(super) call_seq: u32,
    pub(super) now_ms: u64,
    pub(super) turns: u32,
    pub(super) consumed_event_id: Option<String>,
    pub(super) consumed_event_cursor: Option<String>,
    pub(super) recovered: bool,
    pub(super) side_effects_started: bool,
    pub(super) pending_wakes: Vec<String>,
    pub(super) mode: WorkflowMode,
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

    pub(super) fn rpc_id(&self) -> Option<Value> {
        match &self.mode {
            WorkflowMode::Fresh { rpc_id, .. } | WorkflowMode::UpdateTask { rpc_id, .. } => {
                Some(rpc_id.clone())
            }
            WorkflowMode::WakeTask { .. } => None,
        }
    }

    pub(super) fn into_abort_state(self) -> (Vec<ClaimedAbort>, Vec<String>) {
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

pub(super) enum WorkflowMode {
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

impl Engine {
    pub(super) fn restore_and_resume_task(&mut self, req: ResumeTaskRequest) -> StepOutput {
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

    pub(super) fn drive_workflow_turn(
        &mut self,
        mut state: WorkflowState,
        mut turn: VmTurn,
    ) -> StepOutput {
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

    pub(super) fn handle_workflow_fence(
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

    pub(super) fn handle_workflow_effect_result(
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

    pub(super) fn persist_suspended_workflow(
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

    pub(super) fn finish_workflow_infra_error(
        &mut self,
        state: WorkflowState,
        message: &str,
    ) -> StepOutput {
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

    pub(super) fn handle_workflow_persisted(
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

    pub(super) fn validate_capability_args(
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
}
