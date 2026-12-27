use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::canonical::canonical_json;
use super::errors::rejected;
use super::steps::{PendingStep, PersistFinish, ResumeMode, ResumeTaskRequest};
use super::{Effect, EffectResult, Engine, StepOutput};
use crate::mcp::TaskStatus;
use crate::store::{EventAppendInput, EventRecord, EventScope, StoredEvent, TaskRecord};
use crate::time::format_iso8601;

const MAX_IDEMPOTENCY_KEY_BYTES: usize = 255;
const MAX_WAKE_TOKEN_CHARS: usize = 4_096;
const MAX_WAITER_PAGE_BYTES: usize = 3 * 1024 * 1024;
const WAITER_RECORD_OVERHEAD_BYTES: usize = 4_096;

pub(super) enum WakeOrigin {
    Ingest { duplicate: bool },
    Continue,
}

pub(super) struct WakeLoop {
    pub(super) event: EventRecord,
    pub(super) cursor: String,
    pub(super) remaining: Vec<TaskRecord>,
    pub(super) resumed_ids: Vec<String>,
    pub(super) failed_ids: Vec<String>,
    pub(super) continuation: Option<String>,
    pub(super) now_ms: u64,
    pub(super) origin: WakeOrigin,
    pub(super) wakes: Vec<String>,
}

/// Opaque, host-side cursor into an event's waiter fan-out (`base64url` JSON).
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct WakeToken {
    v: u8,
    pub(super) scope: EventScope,
    pub(super) event_id: String,
    pub(super) after_task_id: Option<String>,
}

impl WakeToken {
    pub(super) fn new(scope: EventScope, event_id: String, after_task_id: Option<String>) -> Self {
        Self {
            v: 1,
            scope,
            event_id,
            after_task_id,
        }
    }

    pub(super) fn encode(&self) -> String {
        let raw = serde_json::to_string(self).unwrap_or_default();
        BASE64URL.encode(raw)
    }

    fn decode(token: &str) -> Option<Self> {
        if token.is_empty() || token.len() > MAX_WAKE_TOKEN_CHARS {
            return None;
        }
        let bytes = BASE64URL.decode(token).ok()?;
        let parsed: Self = serde_json::from_slice(&bytes).ok()?;
        (parsed.v == 1 && parsed.scope.is_valid() && !parsed.event_id.is_empty()).then_some(parsed)
    }
}

impl Engine {
    /// Host-initiated domain event ingestion: appends to the event store, then wakes one page of
    /// matching waiters (`max_wake`: `Some(0)` appends only; otherwise capped at `maxWakeBatch`).
    ///
    /// With an `idempotency_key` (1..=255 bytes) the first append wins; a duplicate still fans out
    /// using the stored event, so retrying an interrupted ingest resumes any un-claimed waiters
    /// (and recovers crashed in-flight claims once `claimLeaseMs` expires).
    /// The response carries an opaque `continuation` token for [`Engine::start_continue_wake`].
    pub fn start_ingest_event(
        &mut self,
        scope: EventScope,
        name: String,
        data: Value,
        idempotency_key: Option<String>,
        max_wake: Option<usize>,
        now_ms: u64,
    ) -> StepOutput {
        self.last_now_ms = now_ms;
        if !scope.is_valid() {
            return rejected(
                "invalid_scope",
                "event scope must specify exactly one non-empty tenant or subject",
            );
        }
        let Some(event_def) = self.events.get(&name) else {
            return rejected("unknown_event", "unknown event type");
        };
        if !event_def.payload_validator.is_valid(&data) {
            return rejected(
                "invalid_payload",
                "event payload does not match payloadSchema",
            );
        }
        let dedupe_key = match idempotency_key {
            Some(key) if key.is_empty() || key.len() > MAX_IDEMPOTENCY_KEY_BYTES => {
                return rejected("invalid_key", "idempotencyKey must be 1..=255 bytes");
            }
            Some(key) => Some(ingest_dedupe_key(&scope, &name, &key)),
            None => None,
        };
        let effect = Effect::EventAppend(EventAppendInput {
            scope: scope.clone(),
            name,
            timestamp: format_iso8601(now_ms),
            created_at_ms: now_ms,
            data,
            idempotency_key: dedupe_key,
        });
        self.park(
            PendingStep::IngestAppend {
                scope,
                page_limit: self.page_limit(max_wake),
                now_ms,
            },
            effect,
        )
    }

    /// Wakes the next page of waiters for an event named by a continuation token from
    /// `start_ingest_event`, a previous continue, or a `StepOutput::Done.wakes` entry.
    pub fn start_continue_wake(
        &mut self,
        token: &str,
        max_wake: Option<usize>,
        now_ms: u64,
    ) -> StepOutput {
        self.last_now_ms = now_ms;
        let Some(token_data) = WakeToken::decode(token) else {
            return rejected("invalid_token", "invalid wake continuation token");
        };
        if max_wake == Some(0) {
            return StepOutput::done(json!({
                "ok": true,
                "resumedTaskIds": [],
                "failedTaskIds": [],
                "continuation": token,
            }));
        }
        let effect = Effect::EventGet {
            scope: token_data.scope.clone(),
            event_id: token_data.event_id.clone(),
        };
        self.park(
            PendingStep::ContinueGet {
                token: token_data,
                page_limit: self.page_limit(max_wake),
                now_ms,
            },
            effect,
        )
    }

    fn page_limit(&self, max_wake: Option<usize>) -> usize {
        if max_wake == Some(0) {
            return 0;
        }
        let per_waiter = self
            .limits
            .max_snapshot_base64_len()
            .saturating_add(WAITER_RECORD_OVERHEAD_BYTES);
        let safe_max = (MAX_WAITER_PAGE_BYTES / per_waiter).max(1);
        let effective = self.max_wake_batch.min(safe_max);
        max_wake.map_or(effective, |n| n.min(effective))
    }

    pub(super) fn start_wake_page(
        &mut self,
        scope: EventScope,
        stored: StoredEvent,
        after_task_id: Option<String>,
        page_limit: usize,
        now_ms: u64,
        origin: WakeOrigin,
    ) -> StepOutput {
        if page_limit == 0 {
            let continuation =
                WakeToken::new(scope, stored.record.event_id.clone(), after_task_id).encode();
            let wake = WakeLoop {
                event: stored.record,
                cursor: stored.cursor,
                remaining: Vec::new(),
                resumed_ids: Vec::new(),
                failed_ids: Vec::new(),
                continuation: Some(continuation),
                now_ms,
                origin,
                wakes: Vec::new(),
            };
            return self.advance_wake_loop(wake);
        }
        let effect = Effect::TaskFindWaiters {
            event_name: stored.record.name.clone(),
            scope: scope.clone(),
            limit: page_limit,
            after_task_id: after_task_id.clone(),
            event_cursor: Some(stored.cursor.clone()),
        };
        self.park(
            PendingStep::IngestFindWaiters {
                scope,
                stored,
                after_task_id,
                page_limit,
                now_ms,
                origin,
            },
            effect,
        )
    }

    pub(super) fn advance_wake_loop(&mut self, mut wake: WakeLoop) -> StepOutput {
        let incoming_event_payload = json!({
            "eventId": wake.event.event_id,
            "name": wake.event.name,
            "timestamp": wake.event.timestamp,
            "data": wake.event.data,
        });
        let claim_now = self.last_now_ms.max(wake.now_ms);
        while let Some(task) = wake.remaining.pop() {
            if task.is_expired(claim_now) || task.is_claim_active(claim_now) {
                continue;
            }
            let Some(snapshot_b64) = task.snapshot_b64.clone() else {
                continue;
            };
            let expected_version = task.version;
            let recovering = task.claimed_until_ms.is_some();
            let (resume_value, claimed_cursor, reuse_round) = if recovering {
                match task.claimed_input.clone() {
                    Some(accepted) => (accepted, task.claimed_event_cursor.clone(), true),
                    None => (
                        incoming_event_payload.clone(),
                        Some(wake.cursor.clone()),
                        false,
                    ),
                }
            } else {
                (
                    incoming_event_payload.clone(),
                    Some(wake.cursor.clone()),
                    false,
                )
            };
            let mut claimed = task;
            claimed.version = claimed.version.saturating_add(1);
            if !reuse_round {
                claimed.round = claimed.round.saturating_add(1);
            }
            claimed.status = TaskStatus::Working;
            claimed.last_updated_at = format_iso8601(claim_now);
            claimed.claimed_until_ms = Some(claim_now.saturating_add(self.claim_lease_ms));
            claimed.claimed_input = Some(resume_value.clone());
            claimed.claimed_event_cursor = claimed_cursor;
            claimed.claim_token = Some(Uuid::new_v4().to_string());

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

        let mut response = json!({
            "ok": true,
            "resumedTaskIds": wake.resumed_ids,
            "failedTaskIds": wake.failed_ids,
            "continuation": wake.continuation,
        });
        if let WakeOrigin::Ingest { duplicate } = wake.origin {
            response["event"] = json!(wake.event);
            response["cursor"] = json!(wake.cursor);
            response["duplicate"] = json!(duplicate);
        }
        StepOutput::done_with(response, wake.wakes)
    }

    pub(super) fn handle_waiter_claimed(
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
            _ => {
                return StepOutput::done_with(
                    json!({ "ok": false, "code": "store_error", "error": "unexpected effect result" }),
                    wake.wakes,
                );
            }
        }

        let now_ms = self.last_now_ms.max(wake.now_ms);
        let task_id = task.task_id.clone();
        let expected_version = task.version;
        let consumed_event_id = resume_value
            .get("eventId")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let consumed_event_cursor = task.claimed_event_cursor.clone();

        self.restore_and_resume_task(ResumeTaskRequest {
            task,
            snapshot_b64,
            resume_value,
            consumed_event_id,
            consumed_event_cursor,
            recovered,
            now_ms,
            mode: ResumeMode::WakeTask { expected_version },
            fail_finish: PersistFinish::WakeContinue {
                task_id,
                failed: true,
                redeliver_task: None,
            },
            wake: Some(wake),
        })
    }
}

/// Injective store key for host ingest idempotency: JSON-escaping keeps scope, name and key
/// components from colliding regardless of embedded separators.
fn ingest_dedupe_key(scope: &EventScope, name: &str, key: &str) -> String {
    let tuple = json!(["ingest/v1", scope, name, key]);
    hex::encode(Sha256::digest(canonical_json(&tuple).as_bytes()))
}
