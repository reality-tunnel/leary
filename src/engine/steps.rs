use serde_json::Value;

use super::abort::ClaimedAbort;
use super::wakes::{WakeLoop, WakeOrigin, WakeToken};
use super::workflow::WorkflowState;
use crate::mcp::{TaskStatus, UpdateTaskParams};
use crate::store::{Caller, EventScope, StoredEvent, TaskRecord};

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
    pub(super) fn rpc_id(&self) -> Option<Value> {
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
