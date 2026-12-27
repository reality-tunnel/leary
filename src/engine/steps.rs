use serde_json::Value;

use super::abort::ClaimedAbort;
use super::wakes::{WakeLoop, WakeOrigin, WakeToken};
use super::workflow::WorkflowState;
use crate::mcp::{TaskStatus, UpdateTaskParams, WebhookErrorCategory};
use crate::store::{Caller, EventScope, StoredEvent, TaskRecord, WebhookSubscriptionRecord};

pub(super) enum PendingStep {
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
    EventStreamOpen {
        rpc_id: Value,
        scope: EventScope,
        event_name: String,
        arguments: Option<Value>,
        after_cursor: Option<String>,
        heartbeat_ms: u64,
    },
    EventStreamPoll {
        subscription_id: Value,
        event_name: String,
        after_cursor: String,
        heartbeat_ms: u64,
        emit_heartbeat_if_empty: bool,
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
    WebhookSubscribeLoad(Box<WebhookSubscribeState>),
    WebhookSubscribeVerifyCheck(Box<WebhookSubscribeState>),
    WebhookSubscribeQuotaCheck(Box<WebhookSubscribeState>),
    WebhookSubscribeVerifyPost {
        state: Box<WebhookSubscribeState>,
        nonce: String,
    },
    WebhookSubscribeVerifyStored(Box<WebhookSubscribeState>),
    WebhookSubscribeInitialPoll(Box<WebhookSubscribeState>),
    WebhookSubscribeRefreshPoll {
        state: Box<WebhookSubscribeState>,
        existing: Box<WebhookSubscriptionRecord>,
    },
    WebhookSubscribeRefreshResetPoll {
        state: Box<WebhookSubscribeState>,
        existing: Box<WebhookSubscriptionRecord>,
    },
    WebhookSubscribePersist {
        state: Box<WebhookSubscribeState>,
        reply: Box<WebhookSubscribeReply>,
    },
    WebhookUnsubscribeLoad {
        rpc_id: Value,
        caller: Caller,
        sub_id: String,
        now_ms: u64,
    },
    WebhookUnsubscribeDelete {
        rpc_id: Value,
    },
    WebhookDispatchEvent {
        scope: EventScope,
        event_id: String,
        after_id: Option<String>,
        now_ms: u64,
    },
    WebhookDispatchSubs {
        stored: StoredEvent,
        sanitized_data: Option<Value>,
        after_id: Option<String>,
        limit: usize,
        now_ms: u64,
    },
    WebhookReplayLoad {
        after_cursor: Option<String>,
        max_age_ms: Option<u64>,
        now_ms: u64,
    },
    WebhookReplayPoll {
        subscription: Box<WebhookSubscriptionRecord>,
        after_cursor: String,
        now_ms: u64,
    },
    WebhookReplayResetPoll {
        subscription: Box<WebhookSubscriptionRecord>,
        now_ms: u64,
    },
    WebhookResignLoad {
        expected_generation: Option<u64>,
        webhook_id: String,
        body: String,
        now_ms: u64,
    },
    WebhookOutcomeLoad(Box<WebhookOutcomeState>),
    WebhookOutcomePersist {
        state: Box<WebhookOutcomeState>,
        retry: bool,
        retry_delay_ms: Option<u64>,
        suspended: bool,
    },
    WebhookTerminateLoad {
        code: i64,
        message: String,
        data: Option<Value>,
        now_ms: u64,
    },
    WebhookTerminateDelete {
        delivery: Option<Value>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StepPool {
    General,
    Verify,
    Background,
}

impl PendingStep {
    pub(super) fn pool(&self) -> StepPool {
        match self {
            Self::WebhookSubscribeVerifyPost { .. } => StepPool::Verify,
            Self::EventStreamOpen { .. }
            | Self::EventStreamPoll { .. }
            | Self::WebhookSubscribeLoad(_)
            | Self::WebhookSubscribeVerifyCheck(_)
            | Self::WebhookSubscribeQuotaCheck(_)
            | Self::WebhookSubscribeVerifyStored(_)
            | Self::WebhookSubscribeInitialPoll(_)
            | Self::WebhookSubscribeRefreshPoll { .. }
            | Self::WebhookSubscribeRefreshResetPoll { .. }
            | Self::WebhookSubscribePersist { .. }
            | Self::WebhookDispatchEvent { .. }
            | Self::WebhookDispatchSubs { .. }
            | Self::WebhookReplayLoad { .. }
            | Self::WebhookReplayPoll { .. }
            | Self::WebhookReplayResetPoll { .. }
            | Self::WebhookResignLoad { .. }
            | Self::WebhookOutcomeLoad(_)
            | Self::WebhookOutcomePersist { .. }
            | Self::WebhookTerminateLoad { .. }
            | Self::WebhookTerminateDelete { .. } => StepPool::Background,
            _ => StepPool::General,
        }
    }

    pub(super) fn verify_caller(&self) -> Option<&Caller> {
        match self {
            Self::WebhookSubscribeVerifyPost { state, .. } => Some(&state.caller),
            _ => None,
        }
    }

    pub(super) fn busy_response(&self) -> Value {
        match self {
            Self::DirectTool { rpc_id, .. }
            | Self::TaskGet { rpc_id, .. }
            | Self::TaskUpdateLoad { rpc_id, .. }
            | Self::TaskCancelLoad { rpc_id, .. }
            | Self::TaskCancelPersist { rpc_id }
            | Self::EventPoll { rpc_id, .. }
            | Self::WebhookUnsubscribeLoad { rpc_id, .. }
            | Self::WebhookUnsubscribeDelete { rpc_id } => crate::mcp::json_rpc_error(
                rpc_id.clone(),
                crate::mcp::ERR_INTERNAL,
                "too many active steps",
            ),
            Self::WebhookSubscribePersist { reply, .. } => crate::mcp::json_rpc_error(
                reply.rpc_id.clone(),
                crate::mcp::ERR_INTERNAL,
                "too many active steps",
            ),
            Self::WebhookSubscribeLoad(s)
            | Self::WebhookSubscribeVerifyCheck(s)
            | Self::WebhookSubscribeQuotaCheck(s)
            | Self::WebhookSubscribeVerifyStored(s)
            | Self::WebhookSubscribeInitialPoll(s)
            | Self::WebhookSubscribeVerifyPost { state: s, .. }
            | Self::WebhookSubscribeRefreshPoll { state: s, .. }
            | Self::WebhookSubscribeRefreshResetPoll { state: s, .. } => {
                crate::mcp::json_rpc_error(
                    s.rpc_id.clone(),
                    crate::mcp::ERR_INTERNAL,
                    "too many active steps",
                )
            }
            Self::EventStreamOpen { rpc_id, .. } => serde_json::json!({
                "ok": false,
                "error": crate::mcp::json_rpc_error(
                    rpc_id.clone(),
                    crate::mcp::ERR_INTERNAL,
                    "too many active steps",
                ),
            }),
            Self::EventStreamPoll { .. } => serde_json::json!({
                "ok": false,
                "code": "busy",
                "error": "too many active steps",
            }),
            Self::TaskUpdateClaim(c) => crate::mcp::json_rpc_error(
                c.rpc_id.clone(),
                crate::mcp::ERR_INTERNAL,
                "too many active steps",
            ),
            Self::WorkflowFence { state, .. }
            | Self::WorkflowEffect { state, .. }
            | Self::WorkflowHead { state, .. } => match state.rpc_id() {
                Some(id) => crate::mcp::json_rpc_error(
                    id,
                    crate::mcp::ERR_INTERNAL,
                    "too many active steps",
                ),
                None => serde_json::json!({
                    "ok": false,
                    "code": "busy",
                    "error": "too many active steps",
                }),
            },
            Self::WorkflowPersist { finish, .. } => match finish {
                PersistFinish::CreateTask { rpc_id } | PersistFinish::TaskAck { rpc_id } => {
                    crate::mcp::json_rpc_error(
                        rpc_id.clone(),
                        crate::mcp::ERR_INTERNAL,
                        "too many active steps",
                    )
                }
                PersistFinish::WakeContinue { .. } => serde_json::json!({
                    "ok": false,
                    "code": "busy",
                    "error": "too many active steps",
                }),
            },
            Self::AbortVerifyClaim { .. }
            | Self::AbortPersist { .. }
            | Self::IngestAppend { .. }
            | Self::ContinueGet { .. }
            | Self::IngestFindWaiters { .. }
            | Self::IngestClaimWaiter { .. }
            | Self::WebhookDispatchEvent { .. }
            | Self::WebhookDispatchSubs { .. }
            | Self::WebhookReplayLoad { .. }
            | Self::WebhookReplayPoll { .. }
            | Self::WebhookReplayResetPoll { .. }
            | Self::WebhookResignLoad { .. }
            | Self::WebhookOutcomeLoad(_)
            | Self::WebhookOutcomePersist { .. }
            | Self::WebhookTerminateLoad { .. }
            | Self::WebhookTerminateDelete { .. } => serde_json::json!({
                "ok": false,
                "code": "busy",
                "error": "too many active steps",
            }),
        }
    }
}

pub(super) enum FencedAction {
    Call { name: String, args: Value },
    EmitEvent { event_name: String, payload: Value },
}

pub(super) enum ExpectedWorkflowEffect {
    Capability { capability: String },
    EventAppend,
}

pub(super) enum PersistFinish {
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

pub(super) struct PersistFlags {
    pub(super) failed: bool,
    pub(super) side_effects_started: bool,
    pub(super) recovered: bool,
}

pub(super) struct TaskUpdateClaim {
    pub(super) rpc_id: Value,
    pub(super) task: TaskRecord,
    pub(super) prior_status: TaskStatus,
    pub(super) snapshot_b64: String,
    pub(super) resume_value: Value,
    pub(super) recovered: bool,
    pub(super) now_ms: u64,
}

pub(super) enum ResumeMode {
    UpdateTask {
        rpc_id: Value,
        expected_version: u64,
        prior_status: TaskStatus,
    },
    WakeTask {
        expected_version: u64,
    },
}

pub(super) struct ResumeTaskRequest {
    pub(super) task: TaskRecord,
    pub(super) snapshot_b64: String,
    pub(super) resume_value: Value,
    pub(super) consumed_event_id: Option<String>,
    pub(super) consumed_event_cursor: Option<String>,
    pub(super) recovered: bool,
    pub(super) now_ms: u64,
    pub(super) mode: ResumeMode,
    pub(super) fail_finish: PersistFinish,
    pub(super) wake: Option<WakeLoop>,
}

pub(super) struct WebhookSubscribeState {
    pub(super) rpc_id: Value,
    pub(super) caller: Caller,
    pub(super) event_name: String,
    pub(super) arguments: Option<Value>,
    pub(super) url: String,
    pub(super) url_host: String,
    pub(super) secret: String,
    pub(super) cursor: Option<String>,
    pub(super) max_age_ms: Option<u64>,
    pub(super) expires_at_ms: Option<u64>,
    pub(super) sub_id: String,
    pub(super) verify_key: String,
    pub(super) allowlisted: bool,
    pub(super) prior_version: u64,
    pub(super) cas_retries: u8,
    pub(super) now_ms: u64,
}

pub(super) struct WebhookSubscribeReply {
    pub(super) rpc_id: Value,
    pub(super) sub_id: String,
    pub(super) expires_at_ms: Option<u64>,
    pub(super) cursor: String,
    pub(super) truncated: bool,
    pub(super) delivery_status: Option<Value>,
}

pub(super) struct WebhookOutcomeState {
    pub(super) subscription_id: String,
    pub(super) expected_generation: Option<u64>,
    pub(super) event_cursor: String,
    pub(super) reset_cursor: bool,
    pub(super) status: Option<u16>,
    pub(super) error: Option<WebhookErrorCategory>,
    pub(super) attempt: u32,
    pub(super) cas_retries: u8,
    pub(super) now_ms: u64,
}
