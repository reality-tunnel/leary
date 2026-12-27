use serde_json::json;

use super::steps::PendingStep;
use super::{Effect, Engine, StepOutput};
use crate::mcp::{ERR_INTERNAL, TaskStatus, error_object};
use crate::store::TaskRecord;
use crate::time::format_iso8601;

pub(super) struct ClaimedAbort {
    pub(super) expected_version: u64,
    pub(super) task: TaskRecord,
    pub(super) prior_status: TaskStatus,
    pub(super) recovered: bool,
    pub(super) side_effects_started: bool,
}

impl Engine {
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

    pub(super) fn drive_abort_chain(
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
        | PendingStep::EventStreamOpen { .. }
        | PendingStep::EventStreamPoll { .. }
        | PendingStep::IngestAppend { .. }
        | PendingStep::ContinueGet { .. }
        | PendingStep::IngestFindWaiters { .. }
        | PendingStep::WebhookSubscribeLoad(_)
        | PendingStep::WebhookSubscribeVerifyCheck(_)
        | PendingStep::WebhookSubscribeQuotaCheck(_)
        | PendingStep::WebhookSubscribeVerifyPost { .. }
        | PendingStep::WebhookSubscribeVerifyStored(_)
        | PendingStep::WebhookSubscribeInitialPoll(_)
        | PendingStep::WebhookSubscribeRefreshPoll { .. }
        | PendingStep::WebhookSubscribeRefreshResetPoll { .. }
        | PendingStep::WebhookSubscribePersist { .. }
        | PendingStep::WebhookUnsubscribeLoad { .. }
        | PendingStep::WebhookUnsubscribeDelete { .. }
        | PendingStep::WebhookDispatchEvent { .. }
        | PendingStep::WebhookDispatchSubs { .. }
        | PendingStep::WebhookReplayLoad { .. }
        | PendingStep::WebhookReplayPoll { .. }
        | PendingStep::WebhookReplayResetPoll { .. }
        | PendingStep::WebhookResignLoad { .. }
        | PendingStep::WebhookOutcomeLoad(_)
        | PendingStep::WebhookOutcomePersist { .. }
        | PendingStep::WebhookTerminateLoad { .. }
        | PendingStep::WebhookTerminateDelete { .. } => (None, Vec::new(), Vec::new()),
    }
}
