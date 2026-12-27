use std::collections::VecDeque;

use serde_json::Value;

use super::{CapabilityError, Effect, EffectResult, Engine, StepOutput};
use crate::mcp::{ERR_INTERNAL, json_rpc_error};
use crate::store::{Caller, EventPollQuery, Store, WebhookSubscriptionStore};

const MAX_INLINE_WAKE_DEPTH: usize = 4;

/// Answers a store [`Effect`] from `store`, handing back capability calls (`Err`) for the caller.
pub fn execute_store_effect(
    store: &impl Store,
    effect: Effect,
) -> Result<EffectResult, Box<Effect>> {
    Ok(match effect {
        Effect::TaskGet { task_id } => EffectResult::Task {
            task: store.task_get(&task_id).map(Box::new),
        },
        Effect::TaskPutIfVersion {
            expected_version,
            task,
        } => EffectResult::Cas {
            ok: store.task_put_if_version(expected_version, *task),
        },
        Effect::TaskFindWaiters {
            event_name,
            scope,
            limit,
            after_task_id,
            event_cursor,
        } => EffectResult::Tasks(store.task_find_waiters(
            &event_name,
            &scope,
            limit,
            after_task_id.as_deref(),
            event_cursor.as_deref(),
        )),
        Effect::EventAppend(input) => EffectResult::EventAppended(store.event_append(input)),
        Effect::EventPoll {
            scope,
            name,
            arguments,
            after_cursor,
            max_age_ms,
            now_ms,
            limit,
            max_bytes,
        } => {
            let page = store.event_poll(&EventPollQuery {
                scope: &scope,
                name: &name,
                arguments: arguments.as_ref(),
                after_cursor: after_cursor.as_deref(),
                max_age_ms,
                now_ms,
                limit,
                max_bytes,
            });
            EffectResult::EventsPolled {
                events: page.events,
                event_cursors: page.event_cursors,
                cursor: page.cursor,
                truncated: page.truncated,
                has_more: page.has_more,
                invalid_cursor: page.invalid_cursor,
            }
        }
        Effect::EventGet { scope, event_id } => EffectResult::Event {
            event: store.event_get(&scope, &event_id),
        },
        other => return Err(Box::new(other)),
    })
}

/// Answers a webhook subscription persistence [`Effect`] from `subscriptions`, handing back
/// non-subscription effects (`Err`) for the caller.
pub fn execute_subscription_effect(
    subscriptions: &impl WebhookSubscriptionStore,
    effect: Effect,
) -> Result<EffectResult, Box<Effect>> {
    Ok(match effect {
        Effect::SubscriptionGet { id } => EffectResult::Subscription {
            subscription: subscriptions.subscription_get(&id).map(Box::new),
        },
        Effect::SubscriptionPutIfVersion {
            expected_version,
            subscription,
            max_per_caller,
            now_ms,
        } => EffectResult::SubscriptionPut {
            status: subscriptions.subscription_put_if_version(
                expected_version,
                *subscription,
                max_per_caller,
                now_ms,
            ),
        },
        Effect::SubscriptionDelete { id } => EffectResult::SubscriptionDeleted {
            deleted: subscriptions.subscription_delete(&id),
        },
        Effect::SubscriptionCount { caller, now_ms } => EffectResult::SubscriptionCount {
            count: subscriptions.subscription_count(&caller, now_ms),
        },
        Effect::SubscriptionFindMatching {
            event_name,
            scope,
            now_ms,
            limit,
            after_id,
        } => EffectResult::Subscriptions(subscriptions.subscription_find_matching(
            &event_name,
            &scope,
            now_ms,
            limit,
            after_id.as_deref(),
        )),
        Effect::VerificationGet { key, now_ms } => EffectResult::Verification {
            verified: subscriptions.verification_get(&key, now_ms),
        },
        Effect::VerificationPut {
            key,
            verified_until_ms,
        } => {
            subscriptions.verification_put(key, verified_until_ms);
            EffectResult::VerificationStored
        }
        other => return Err(Box::new(other)),
    })
}

/// Runs a step-loop to completion against a [`Store`] and capability callback, then drains any
/// emitted-event wakeups (`StepOutput::Done.wakes`) inline in FIFO emission order up to
/// `MAX_INLINE_WAKE_DEPTH` before returning the response.
pub fn run_in_memory(
    engine: &mut Engine,
    step: StepOutput,
    store: &impl Store,
    mut call_capability: impl FnMut(&str, &Caller, Value, &str) -> Result<Value, CapabilityError>,
) -> Value {
    let (response, wakes) = drive_to_done(engine, step, store, &mut call_capability);
    let mut queue: VecDeque<(String, usize)> = wakes.into_iter().map(|t| (t, 0)).collect();
    while let Some((token, depth)) = queue.pop_front() {
        let step = engine.start_continue_wake(&token, None, engine.last_now_ms);
        let (page, more) = drive_to_done(engine, step, store, &mut call_capability);
        if let Some(next) = page["continuation"].as_str() {
            queue.push_front((next.to_owned(), depth));
        }
        if depth + 1 < MAX_INLINE_WAKE_DEPTH {
            for child in more {
                queue.push_back((child, depth + 1));
            }
        }
    }
    response
}

fn drive_to_done(
    engine: &mut Engine,
    mut step: StepOutput,
    store: &impl Store,
    call_capability: &mut impl FnMut(&str, &Caller, Value, &str) -> Result<Value, CapabilityError>,
) -> (Value, Vec<String>) {
    let max_turns = engine.max_host_step_turns();
    let mut turns = 0u32;
    while let StepOutput::NeedEffect { step_id, effect } = step {
        turns = turns.saturating_add(1);
        if turns > max_turns {
            let mut abort_step = engine.abort_step(step_id, 0);
            let mut preserved_wakes = Vec::new();
            for _ in 0..8 {
                match abort_step {
                    StepOutput::NeedEffect {
                        step_id: abort_id,
                        effect: Effect::TaskGet { task_id },
                    } => {
                        let task = store.task_get(&task_id).map(Box::new);
                        abort_step = engine.resume_step(abort_id, EffectResult::Task { task });
                    }
                    StepOutput::NeedEffect {
                        step_id: abort_id,
                        effect:
                            Effect::TaskPutIfVersion {
                                expected_version,
                                task,
                            },
                    } => {
                        let ok = store.task_put_if_version(expected_version, *task);
                        abort_step = engine.resume_step(abort_id, EffectResult::Cas { ok });
                    }
                    StepOutput::Done { wakes, .. } => {
                        preserved_wakes = wakes;
                        abort_step = StepOutput::done(Value::Null);
                        break;
                    }
                    StepOutput::NeedEffect {
                        step_id: rem_id, ..
                    } => {
                        engine.cancel_step(rem_id);
                        abort_step = StepOutput::done(Value::Null);
                        break;
                    }
                }
            }
            if let StepOutput::NeedEffect {
                step_id: rem_id, ..
            } = abort_step
            {
                engine.cancel_step(rem_id);
            } else if let StepOutput::Done { wakes, .. } = abort_step
                && preserved_wakes.is_empty()
            {
                preserved_wakes = wakes;
            }
            return (
                json_rpc_error(Value::Null, ERR_INTERNAL, "host step limit exceeded"),
                preserved_wakes,
            );
        }
        let result = match execute_store_effect(store, effect).map_err(|e| *e) {
            Ok(result) => result,
            Err(Effect::CallCapability {
                capability,
                caller,
                args,
                idempotency_key,
            }) => match call_capability(&capability, &caller, args, &idempotency_key) {
                Ok(value) => EffectResult::Capability { ok: true, value },
                Err(CapabilityError::Public(msg)) => EffectResult::Capability {
                    ok: false,
                    value: Value::String(msg),
                },
                Err(CapabilityError::Internal) => EffectResult::Capability {
                    ok: false,
                    value: Value::String("capability failed".to_owned()),
                },
            },
            Err(_) => EffectResult::Cas { ok: false },
        };
        step = engine.resume_step(step_id, result);
    }
    match step {
        StepOutput::Done { response, wakes } => (response, wakes),
        StepOutput::NeedEffect { .. } => (
            json_rpc_error(Value::Null, ERR_INTERNAL, "step loop did not finish"),
            Vec::new(),
        ),
    }
}
