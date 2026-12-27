use std::collections::{BTreeMap, VecDeque};

use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::canonical_json_str;
use super::compile::CompiledWebhookConfig;
use super::steps::{
    PendingStep, WebhookOutcomeState, WebhookSubscribeReply, WebhookSubscribeState,
};
use super::{Effect, EffectResult, Engine, StepOutput, compute_active_cursor};
use crate::labels::EnforceError;
use crate::mcp::{
    ERR_CALLBACK_ENDPOINT_ERROR, ERR_FORBIDDEN, ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_NOT_FOUND,
    ERR_RESOURCE_EXHAUSTED, ERR_UNSUPPORTED, SubscribeEventsParams, UnsubscribeEventsParams,
    WebhookErrorCategory, json_rpc_error, json_rpc_error_with_data, json_rpc_result,
};
use crate::store::{
    Caller, EventRecord, EventScope, StoredEvent, SubscriptionPutStatus, WebhookSubscriptionPage,
    WebhookSubscriptionRecord, matches_filter,
};
use crate::time::format_iso8601;
use crate::webhook::{
    UrlValidationError, ct_eq, decode_whsec, derive_delivery_webhook_id, derive_subscription_id,
    derive_verification_key, is_valid_webhook_id, parse_https_url, sign_webhook,
    validate_callback_url,
};

const MAX_SUBSCRIPTION_ARGS_BYTES: usize = 16 * 1024;
const MAX_DISPATCH_SUB_PAGE: usize = 128;
const MAX_REPLAY_POLL_BYTES: usize = 1_500_000;
const MAX_CAS_RETRIES: u8 = 3;
const VERIFY_RATE_WINDOW_MS: u64 = 60_000;
const MAX_TRACKED_VERIFY_ENTRIES: usize = 256;

impl Engine {
    pub(super) fn start_event_subscribe(
        &mut self,
        rpc_id: Value,
        caller: Caller,
        params: Option<Value>,
        now_ms: u64,
    ) -> StepOutput {
        let params: SubscribeEventsParams =
            match params.and_then(|v| serde_json::from_value(v).ok()) {
                Some(p) => p,
                None => {
                    return StepOutput::done(json_rpc_error(
                        rpc_id,
                        ERR_INVALID_PARAMS,
                        "invalid events/subscribe params",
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
        if !event_def.supports_webhook {
            return StepOutput::done(json_rpc_error_with_data(
                rpc_id,
                ERR_UNSUPPORTED,
                "Unsupported",
                json!({ "feature": "deliveryMode", "value": "webhook" }),
            ));
        }
        if params.delivery.mode != "webhook" {
            return StepOutput::done(json_rpc_error(
                rpc_id,
                ERR_INVALID_PARAMS,
                "delivery.mode must be webhook",
            ));
        }
        let (parsed_url, allowlisted) = match validate_callback_url(
            &params.delivery.url,
            &self.webhooks.allowed_url_prefixes,
            self.webhooks.require_allowlist,
        ) {
            Ok(ok) => ok,
            Err(UrlValidationError::Invalid) => {
                return StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "invalid or disallowed https callback URL",
                ));
            }
            Err(UrlValidationError::Disallowed) => {
                return StepOutput::done(json_rpc_error(rpc_id, ERR_FORBIDDEN, "Forbidden"));
            }
        };
        if let Err(msg) = decode_whsec(&params.delivery.secret) {
            return StepOutput::done(json_rpc_error(rpc_id, ERR_INVALID_PARAMS, msg));
        }
        if let Some(args) = &params.arguments {
            if serde_json::to_vec(args)
                .map(|b| b.len())
                .unwrap_or(usize::MAX)
                > MAX_SUBSCRIPTION_ARGS_BYTES
            {
                return StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "event arguments exceed size limit",
                ));
            }
            if !event_def.poll_filter_validator.is_valid(args) {
                return StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "event arguments do not match inputSchema",
                ));
            }
        }
        if let Some(cursor) = &params.cursor
            && !is_valid_webhook_cursor(cursor)
        {
            return StepOutput::done(json_rpc_error(
                rpc_id,
                ERR_INVALID_PARAMS,
                "invalid subscribe cursor",
            ));
        }
        if params.ttl_ms == Some(Some(0)) {
            return StepOutput::done(json_rpc_error(
                rpc_id,
                ERR_INVALID_PARAMS,
                "ttlMs must be >= 1 or null",
            ));
        }

        let expires_at_ms = compute_granted_expiry(params.ttl_ms, now_ms, &self.webhooks);
        let sub_id = derive_subscription_id(
            &caller,
            &params.delivery.url,
            &params.name,
            params.arguments.as_ref(),
        );
        let verify_key = derive_verification_key(&caller, &parsed_url);
        let state = WebhookSubscribeState {
            rpc_id,
            caller,
            event_name: params.name,
            arguments: params.arguments,
            url: params.delivery.url,
            url_host: parsed_url.host,
            secret: params.delivery.secret,
            cursor: params.cursor,
            max_age_ms: params.max_age_ms,
            expires_at_ms,
            sub_id: sub_id.clone(),
            verify_key,
            allowlisted,
            prior_version: 0,
            cas_retries: 0,
            now_ms,
        };
        self.park(
            PendingStep::WebhookSubscribeLoad(Box::new(state)),
            Effect::SubscriptionGet { id: sub_id },
        )
    }

    pub(super) fn handle_webhook_subscribe_loaded(
        &mut self,
        mut state: WebhookSubscribeState,
        result: EffectResult,
    ) -> StepOutput {
        let existing = match result {
            EffectResult::Subscription { subscription } => subscription.map(|s| *s),
            _ => {
                return StepOutput::done(json_rpc_error(
                    state.rpc_id,
                    ERR_INTERNAL,
                    "unexpected effect result",
                ));
            }
        };

        if let Some(sub) = existing {
            if sub.caller == state.caller
                && sub.event_name == state.event_name
                && sub.url == state.url
                && canonical_args_eq(sub.arguments.as_ref(), state.arguments.as_ref())
                && !sub.is_expired(state.now_ms)
                && sub.verified
            {
                let effect = Effect::EventPoll {
                    scope: state.caller.event_scope(),
                    name: state.event_name.clone(),
                    arguments: state.arguments.clone(),
                    after_cursor: Some(sub.cursor.clone()),
                    max_age_ms: None,
                    now_ms: state.now_ms,
                    limit: 1,
                    max_bytes: self.max_event_poll_bytes.min(MAX_REPLAY_POLL_BYTES),
                };
                return self.park(
                    PendingStep::WebhookSubscribeRefreshPoll {
                        state: Box::new(state),
                        existing: Box::new(sub),
                    },
                    effect,
                );
            }
            // Expired record: advance version past prior_version so stale outcomes cannot collide.
            state.prior_version = state.prior_version.max(sub.version);
        }

        if state.allowlisted {
            return self.start_subscribe_initial_poll(state);
        }

        let key = state.verify_key.clone();
        let now_ms = state.now_ms;
        self.park(
            PendingStep::WebhookSubscribeVerifyCheck(Box::new(state)),
            Effect::VerificationGet { key, now_ms },
        )
    }

    pub(super) fn handle_webhook_subscribe_verify_checked(
        &mut self,
        state: WebhookSubscribeState,
        result: EffectResult,
    ) -> StepOutput {
        let verified = match result {
            EffectResult::Verification { verified } => verified,
            _ => {
                return StepOutput::done(json_rpc_error(
                    state.rpc_id,
                    ERR_INTERNAL,
                    "unexpected effect result",
                ));
            }
        };
        if verified {
            return self.start_subscribe_initial_poll(state);
        }

        // Check caller subscription quota BEFORE making any outbound verification POST.
        let caller = state.caller.clone();
        let now_ms = state.now_ms;
        self.park(
            PendingStep::WebhookSubscribeQuotaCheck(Box::new(state)),
            Effect::SubscriptionCount { caller, now_ms },
        )
    }

    pub(super) fn handle_webhook_subscribe_quota_checked(
        &mut self,
        state: WebhookSubscribeState,
        result: EffectResult,
    ) -> StepOutput {
        let count = match result {
            EffectResult::SubscriptionCount { count } => count,
            _ => {
                return StepOutput::done(json_rpc_error(
                    state.rpc_id,
                    ERR_INTERNAL,
                    "unexpected effect result",
                ));
            }
        };
        if count >= self.webhooks.max_subscriptions_per_caller {
            return StepOutput::done(json_rpc_error_with_data(
                state.rpc_id,
                ERR_RESOURCE_EXHAUSTED,
                "ResourceExhausted",
                json!({
                    "limit": "subscriptions",
                    "max": self.webhooks.max_subscriptions_per_caller,
                }),
            ));
        }

        if !self.allow_and_record_verify_attempt(&state.caller, &state.url_host, state.now_ms) {
            return StepOutput::done(json_rpc_error_with_data(
                state.rpc_id,
                ERR_RESOURCE_EXHAUSTED,
                "ResourceExhausted",
                json!({
                    "limit": "verifications",
                    "max": self.webhooks.max_verifications_per_host_per_minute,
                }),
            ));
        }

        let nonce = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let webhook_id = format!("msg_verification_{}", Uuid::new_v4().simple());
        let body = serde_json::to_string(&json!({
            "type": "verification",
            "challenge": nonce,
        }))
        .unwrap_or_default();
        let headers = match build_webhook_headers(
            &webhook_id,
            state.now_ms / 1_000,
            body.as_bytes(),
            &[state.secret.as_str()],
            &state.sub_id,
        ) {
            Ok(h) => h,
            Err(_) => {
                return StepOutput::done(json_rpc_error(
                    state.rpc_id,
                    ERR_INTERNAL,
                    "failed to sign verification challenge",
                ));
            }
        };
        let url = state.url.clone();
        self.park(
            PendingStep::WebhookSubscribeVerifyPost {
                state: Box::new(state),
                nonce,
            },
            Effect::WebhookPost { url, headers, body },
        )
    }

    pub(super) fn handle_webhook_subscribe_verify_posted(
        &mut self,
        state: WebhookSubscribeState,
        nonce: String,
        result: EffectResult,
    ) -> StepOutput {
        let (status, body, error) = match result {
            EffectResult::WebhookResponse {
                status,
                body,
                error,
            } => (status, body, error),
            _ => {
                return StepOutput::done(json_rpc_error(
                    state.rpc_id,
                    ERR_INTERNAL,
                    "unexpected effect result",
                ));
            }
        };
        if let Some(cat) = error {
            return StepOutput::done(callback_endpoint_error(state.rpc_id, cat));
        }
        match status {
            Some(200..=299) => {}
            Some(400..=499) => {
                return StepOutput::done(callback_endpoint_error(
                    state.rpc_id,
                    WebhookErrorCategory::Http4xx,
                ));
            }
            Some(500..=599) => {
                return StepOutput::done(callback_endpoint_error(
                    state.rpc_id,
                    WebhookErrorCategory::Http5xx,
                ));
            }
            _ => {
                return StepOutput::done(callback_endpoint_error(
                    state.rpc_id,
                    WebhookErrorCategory::ChallengeFailed,
                ));
            }
        }
        let echoed_ok = body
            .as_deref()
            .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
            .and_then(|val| {
                val.as_object()
                    .and_then(|obj| obj.get("challenge"))
                    .and_then(Value::as_str)
                    .map(|echoed| ct_eq(echoed.as_bytes(), nonce.as_bytes()))
            })
            .unwrap_or(false);
        if !echoed_ok {
            return StepOutput::done(callback_endpoint_error(
                state.rpc_id,
                WebhookErrorCategory::ChallengeFailed,
            ));
        }

        let key = state.verify_key.clone();
        let verified_until_ms = state
            .now_ms
            .saturating_add(self.webhooks.verification_ttl_ms);
        self.park(
            PendingStep::WebhookSubscribeVerifyStored(Box::new(state)),
            Effect::VerificationPut {
                key,
                verified_until_ms,
            },
        )
    }

    pub(super) fn handle_webhook_subscribe_verify_stored(
        &mut self,
        state: WebhookSubscribeState,
        result: EffectResult,
    ) -> StepOutput {
        match result {
            EffectResult::VerificationStored => self.start_subscribe_initial_poll(state),
            _ => StepOutput::done(json_rpc_error(
                state.rpc_id,
                ERR_INTERNAL,
                "unexpected effect result",
            )),
        }
    }

    fn start_subscribe_initial_poll(&mut self, state: WebhookSubscribeState) -> StepOutput {
        let max_age_ms = state.cursor.as_ref().and(state.max_age_ms);
        let effect = Effect::EventPoll {
            scope: state.caller.event_scope(),
            name: state.event_name.clone(),
            arguments: state.arguments.clone(),
            after_cursor: state.cursor.clone(),
            max_age_ms,
            now_ms: state.now_ms,
            limit: 1,
            max_bytes: self.max_event_poll_bytes.min(MAX_REPLAY_POLL_BYTES),
        };
        self.park(
            PendingStep::WebhookSubscribeInitialPoll(Box::new(state)),
            effect,
        )
    }

    pub(super) fn handle_webhook_subscribe_initial_polled(
        &mut self,
        state: WebhookSubscribeState,
        result: EffectResult,
    ) -> StepOutput {
        let (events, event_cursors, cursor, truncated, has_more, invalid_cursor) = match result {
            EffectResult::EventsPolled {
                events,
                event_cursors,
                cursor,
                truncated,
                has_more,
                invalid_cursor,
            } => (
                events,
                event_cursors,
                cursor,
                truncated,
                has_more,
                invalid_cursor,
            ),
            _ => {
                return StepOutput::done(json_rpc_error(
                    state.rpc_id,
                    ERR_INTERNAL,
                    "unexpected effect result",
                ));
            }
        };
        if invalid_cursor {
            return StepOutput::done(json_rpc_error(
                state.rpc_id,
                ERR_INVALID_PARAMS,
                "invalid subscribe cursor",
            ));
        }

        let filtered = self.filter_polled_events(
            &state.event_name,
            events,
            event_cursors,
            cursor,
            truncated,
            has_more,
        );
        let start_cursor = compute_active_cursor(state.cursor.as_deref(), &filtered);
        // Random 48-bit initial version & generation (< 2^53 JS safe int) prevent delete+recreate
        // ABA and cross-generation outcome corruption.
        let base_ver = random_safe_id();
        let new_version = if base_ver == state.prior_version {
            base_ver.saturating_add(1)
        } else {
            base_ver
        };
        let generation = random_safe_id();
        let record = WebhookSubscriptionRecord {
            id: state.sub_id.clone(),
            version: new_version,
            generation,
            caller: state.caller.clone(),
            scope: state.caller.event_scope(),
            event_name: state.event_name.clone(),
            arguments: state.arguments.clone(),
            url: state.url.clone(),
            secret: state.secret.clone(),
            previous_secret: None,
            previous_secret_until_ms: None,
            created_at_ms: state.now_ms,
            updated_at_ms: state.now_ms,
            expires_at_ms: state.expires_at_ms,
            cursor: start_cursor.clone(),
            active: true,
            verified: true,
            last_delivery_at_ms: None,
            last_error: None,
            failed_since_ms: None,
            consecutive_failures: 0,
        };
        let max_per_caller = self.webhooks.max_subscriptions_per_caller;
        let now_ms = state.now_ms;
        let reply = WebhookSubscribeReply {
            rpc_id: state.rpc_id.clone(),
            sub_id: state.sub_id.clone(),
            expires_at_ms: state.expires_at_ms,
            cursor: start_cursor,
            truncated: filtered.truncated,
            delivery_status: None,
        };
        self.park(
            PendingStep::WebhookSubscribePersist {
                state: Box::new(state),
                reply: Box::new(reply),
            },
            Effect::SubscriptionPutIfVersion {
                expected_version: 0,
                subscription: Box::new(record),
                max_per_caller,
                now_ms,
            },
        )
    }

    pub(super) fn handle_webhook_subscribe_refresh_polled(
        &mut self,
        state: WebhookSubscribeState,
        existing: WebhookSubscriptionRecord,
        result: EffectResult,
    ) -> StepOutput {
        let (events, event_cursors, cursor, truncated, has_more, invalid_cursor) = match result {
            EffectResult::EventsPolled {
                events,
                event_cursors,
                cursor,
                truncated,
                has_more,
                invalid_cursor,
            } => (
                events,
                event_cursors,
                cursor,
                truncated,
                has_more,
                invalid_cursor,
            ),
            _ => {
                return StepOutput::done(json_rpc_error(
                    state.rpc_id,
                    ERR_INTERNAL,
                    "unexpected effect result",
                ));
            }
        };

        // Stored cursor became invalid (e.g. event store reset): reset to current head with truncated=true.
        if invalid_cursor {
            let effect = Effect::EventPoll {
                scope: state.caller.event_scope(),
                name: state.event_name.clone(),
                arguments: state.arguments.clone(),
                after_cursor: None,
                max_age_ms: None,
                now_ms: state.now_ms,
                limit: 1,
                max_bytes: self.max_event_poll_bytes.min(MAX_REPLAY_POLL_BYTES),
            };
            return self.park(
                PendingStep::WebhookSubscribeRefreshResetPoll {
                    state: Box::new(state),
                    existing: Box::new(existing),
                },
                effect,
            );
        }

        let filtered = self.filter_polled_events(
            &state.event_name,
            events,
            event_cursors,
            cursor,
            truncated,
            has_more,
        );
        let (safe_cursor, out_truncated) = if filtered.events.is_empty() && !filtered.has_more {
            (filtered.cursor, filtered.truncated)
        } else {
            (
                compute_active_cursor(Some(&existing.cursor), &filtered),
                filtered.truncated,
            )
        };
        self.persist_webhook_refresh(state, existing, safe_cursor, out_truncated, false)
    }

    pub(super) fn handle_webhook_subscribe_refresh_reset_polled(
        &mut self,
        state: WebhookSubscribeState,
        existing: WebhookSubscriptionRecord,
        result: EffectResult,
    ) -> StepOutput {
        let head_cursor = match result {
            EffectResult::EventsPolled { cursor, .. } => cursor,
            _ => {
                return StepOutput::done(json_rpc_error(
                    state.rpc_id,
                    ERR_INTERNAL,
                    "unexpected effect result",
                ));
            }
        };
        self.persist_webhook_refresh(state, existing, head_cursor, true, true)
    }

    fn persist_webhook_refresh(
        &mut self,
        state: WebhookSubscribeState,
        existing: WebhookSubscriptionRecord,
        safe_cursor: String,
        truncated: bool,
        reset_generation: bool,
    ) -> StepOutput {
        let prior_status = build_delivery_status(&existing);
        let secret_changed = !ct_eq(existing.secret.as_bytes(), state.secret.as_bytes());
        let (previous_secret, previous_secret_until_ms) = if secret_changed {
            if self.webhooks.secret_rotation_grace_ms > 0 {
                (
                    Some(existing.secret),
                    Some(
                        state
                            .now_ms
                            .saturating_add(self.webhooks.secret_rotation_grace_ms),
                    ),
                )
            } else {
                (None, None)
            }
        } else if existing
            .previous_secret_until_ms
            .is_some_and(|until| state.now_ms < until)
        {
            (existing.previous_secret, existing.previous_secret_until_ms)
        } else {
            (None, None)
        };

        let expected_version = existing.version;
        let generation = if reset_generation {
            next_distinct_id(existing.generation)
        } else {
            existing.generation
        };
        let updated = WebhookSubscriptionRecord {
            id: existing.id,
            version: expected_version.saturating_add(1),
            generation,
            caller: existing.caller,
            scope: existing.scope,
            event_name: existing.event_name,
            arguments: existing.arguments,
            url: existing.url,
            secret: state.secret.clone(),
            previous_secret,
            previous_secret_until_ms,
            created_at_ms: existing.created_at_ms,
            updated_at_ms: state.now_ms,
            expires_at_ms: state.expires_at_ms,
            cursor: safe_cursor.clone(),
            active: true,
            verified: true,
            last_delivery_at_ms: existing.last_delivery_at_ms,
            last_error: existing.last_error,
            failed_since_ms: existing.failed_since_ms,
            consecutive_failures: 0,
        };
        let max_per_caller = self.webhooks.max_subscriptions_per_caller;
        let now_ms = state.now_ms;
        let reply = WebhookSubscribeReply {
            rpc_id: state.rpc_id.clone(),
            sub_id: state.sub_id.clone(),
            expires_at_ms: state.expires_at_ms,
            cursor: safe_cursor,
            truncated,
            delivery_status: Some(prior_status),
        };
        self.park(
            PendingStep::WebhookSubscribePersist {
                state: Box::new(state),
                reply: Box::new(reply),
            },
            Effect::SubscriptionPutIfVersion {
                expected_version,
                subscription: Box::new(updated),
                max_per_caller,
                now_ms,
            },
        )
    }

    pub(super) fn handle_webhook_subscribe_persisted(
        &mut self,
        mut state: WebhookSubscribeState,
        reply: WebhookSubscribeReply,
        result: EffectResult,
    ) -> StepOutput {
        let WebhookSubscribeReply {
            rpc_id,
            sub_id,
            expires_at_ms,
            cursor,
            truncated,
            delivery_status,
        } = reply;
        match result {
            EffectResult::SubscriptionPut {
                status: SubscriptionPutStatus::Ok,
            } => {
                let mut res = Map::new();
                res.insert("resultType".to_owned(), json!("complete"));
                res.insert("id".to_owned(), json!(sub_id));
                res.insert(
                    "refreshBefore".to_owned(),
                    match expires_at_ms {
                        Some(ms) => json!(format_iso8601(ms)),
                        None => Value::Null,
                    },
                );
                res.insert("cursor".to_owned(), json!(cursor));
                res.insert("truncated".to_owned(), json!(truncated));
                if let Some(status) = delivery_status {
                    res.insert("deliveryStatus".to_owned(), status);
                }
                StepOutput::done(json_rpc_result(rpc_id, Value::Object(res)))
            }
            EffectResult::SubscriptionPut {
                status: SubscriptionPutStatus::QuotaExceeded,
            } => StepOutput::done(json_rpc_error_with_data(
                rpc_id,
                ERR_RESOURCE_EXHAUSTED,
                "ResourceExhausted",
                json!({
                    "limit": "subscriptions",
                    "max": self.webhooks.max_subscriptions_per_caller,
                }),
            )),
            EffectResult::SubscriptionPut {
                status: SubscriptionPutStatus::Conflict,
            } => {
                if state.cas_retries >= MAX_CAS_RETRIES {
                    return StepOutput::done(json_rpc_error(
                        rpc_id,
                        ERR_INTERNAL,
                        "concurrent subscription update conflict",
                    ));
                }
                state.cas_retries = state.cas_retries.saturating_add(1);
                let id = state.sub_id.clone();
                self.park(
                    PendingStep::WebhookSubscribeLoad(Box::new(state)),
                    Effect::SubscriptionGet { id },
                )
            }
            _ => StepOutput::done(json_rpc_error(
                rpc_id,
                ERR_INTERNAL,
                "unexpected effect result",
            )),
        }
    }

    pub(super) fn start_event_unsubscribe(
        &mut self,
        rpc_id: Value,
        caller: Caller,
        params: Option<Value>,
        now_ms: u64,
    ) -> StepOutput {
        let params: UnsubscribeEventsParams =
            match params.and_then(|v| serde_json::from_value(v).ok()) {
                Some(p) => p,
                None => {
                    return StepOutput::done(json_rpc_error(
                        rpc_id,
                        ERR_INVALID_PARAMS,
                        "invalid events/unsubscribe params",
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
        if !event_def.supports_webhook {
            return StepOutput::done(json_rpc_error_with_data(
                rpc_id,
                ERR_UNSUPPORTED,
                "Unsupported",
                json!({ "feature": "deliveryMode", "value": "webhook" }),
            ));
        }
        if parse_https_url(&params.delivery.url).is_err() {
            return StepOutput::done(json_rpc_error(
                rpc_id,
                ERR_INVALID_PARAMS,
                "invalid https callback URL",
            ));
        }
        if let Some(args) = &params.arguments {
            if serde_json::to_vec(args)
                .map(|b| b.len())
                .unwrap_or(usize::MAX)
                > MAX_SUBSCRIPTION_ARGS_BYTES
            {
                return StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "event arguments exceed size limit",
                ));
            }
            if !event_def.poll_filter_validator.is_valid(args) {
                return StepOutput::done(json_rpc_error(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "event arguments do not match inputSchema",
                ));
            }
        }
        let sub_id = derive_subscription_id(
            &caller,
            &params.delivery.url,
            &params.name,
            params.arguments.as_ref(),
        );
        self.park(
            PendingStep::WebhookUnsubscribeLoad {
                rpc_id,
                caller,
                sub_id: sub_id.clone(),
                now_ms,
            },
            Effect::SubscriptionGet { id: sub_id },
        )
    }

    pub(super) fn handle_webhook_unsubscribe_loaded(
        &mut self,
        rpc_id: Value,
        caller: Caller,
        sub_id: String,
        now_ms: u64,
        result: EffectResult,
    ) -> StepOutput {
        match result {
            EffectResult::Subscription {
                subscription: Some(sub),
            } if sub.caller == caller && !sub.is_expired(now_ms) => self.park(
                PendingStep::WebhookUnsubscribeDelete { rpc_id },
                Effect::SubscriptionDelete { id: sub_id },
            ),
            EffectResult::Subscription { .. } => StepOutput::done(json_rpc_error_with_data(
                rpc_id,
                ERR_NOT_FOUND,
                "NotFound",
                json!({ "kind": "subscription" }),
            )),
            _ => StepOutput::done(json_rpc_error(
                rpc_id,
                ERR_INTERNAL,
                "unexpected effect result",
            )),
        }
    }

    pub(super) fn handle_webhook_unsubscribe_deleted(
        &self,
        rpc_id: Value,
        result: EffectResult,
    ) -> StepOutput {
        match result {
            EffectResult::SubscriptionDeleted { deleted: true } => {
                StepOutput::done(json_rpc_result(rpc_id, json!({ "resultType": "complete" })))
            }
            EffectResult::SubscriptionDeleted { deleted: false } => {
                StepOutput::done(json_rpc_error_with_data(
                    rpc_id,
                    ERR_NOT_FOUND,
                    "NotFound",
                    json!({ "kind": "subscription" }),
                ))
            }
            _ => StepOutput::done(json_rpc_error(
                rpc_id,
                ERR_INTERNAL,
                "unexpected effect result",
            )),
        }
    }

    /// Finds one page of matching webhook subscription IDs to wake for a persisted event.
    /// Returns only IDs (never duplicated payload bodies) and bounds subscription page size
    /// under the 4 MiB Wasm ABI limit; each subscription pump delivers strictly in cursor order.
    pub fn start_webhook_dispatch(
        &mut self,
        scope: EventScope,
        event_id: String,
        after_id: Option<String>,
        now_ms: u64,
    ) -> StepOutput {
        self.last_now_ms = now_ms;
        if !scope.is_valid() || event_id.is_empty() {
            return StepOutput::done(json!({
                "ok": false,
                "error": "invalid webhook dispatch scope or eventId",
            }));
        }
        self.park(
            PendingStep::WebhookDispatchEvent {
                scope: scope.clone(),
                event_id: event_id.clone(),
                after_id,
                now_ms,
            },
            Effect::EventGet { scope, event_id },
        )
    }

    pub(super) fn handle_webhook_dispatch_event(
        &mut self,
        scope: EventScope,
        event_id: String,
        after_id: Option<String>,
        now_ms: u64,
        result: EffectResult,
    ) -> StepOutput {
        let stored = match result {
            EffectResult::Event { event: Some(ev) }
                if ev.scope == scope && ev.record.event_id == event_id =>
            {
                ev
            }
            EffectResult::Event { .. } => {
                return StepOutput::done(json!({
                    "ok": true,
                    "subscriptionIds": [],
                    "nextAfterId": null,
                }));
            }
            _ => {
                return StepOutput::done(json!({
                    "ok": false,
                    "error": "unexpected effect result",
                }));
            }
        };
        let Some(event_def) = self.events.get(&stored.record.name) else {
            return StepOutput::done(json!({
                "ok": true,
                "subscriptionIds": [],
                "nextAfterId": null,
            }));
        };
        if !event_def.supports_webhook {
            return StepOutput::done(json!({
                "ok": true,
                "subscriptionIds": [],
                "nextAfterId": null,
            }));
        }

        let sanitized_data =
            match self.sanitize_webhook_event_data(&stored.record.name, &stored.record.data) {
                SanitizedWebhookEvent::Allowed(data) => Some(data),
                SanitizedWebhookEvent::Denied => {
                    return StepOutput::done(json!({
                        "ok": true,
                        "subscriptionIds": [],
                        "nextAfterId": null,
                    }));
                }
                SanitizedWebhookEvent::Gap => None,
            };

        let event_name = stored.record.name.clone();
        // Bound inbound SubscriptionFindMatching page so maxWakeBatch cannot exceed 4 MiB ABI.
        let limit = self.max_wake_batch.min(MAX_DISPATCH_SUB_PAGE);
        self.park(
            PendingStep::WebhookDispatchSubs {
                stored,
                sanitized_data,
                after_id: after_id.clone(),
                limit,
                now_ms,
            },
            Effect::SubscriptionFindMatching {
                event_name,
                scope,
                now_ms,
                limit,
                after_id,
            },
        )
    }

    pub(super) fn handle_webhook_dispatch_subs(
        &self,
        stored: StoredEvent,
        sanitized_data: Option<Value>,
        after_id: Option<String>,
        limit: usize,
        now_ms: u64,
        result: EffectResult,
    ) -> StepOutput {
        let WebhookSubscriptionPage {
            subscriptions,
            has_more,
        } = match result {
            EffectResult::Subscriptions(page) => page,
            _ => {
                return StepOutput::done(json!({
                    "ok": false,
                    "error": "unexpected effect result",
                }));
            }
        };

        let Some(event_def) = self.events.get(&stored.record.name) else {
            return StepOutput::done(json!({
                "ok": true,
                "subscriptionIds": [],
                "nextAfterId": null,
            }));
        };
        if !event_def.supports_webhook {
            return StepOutput::done(json!({
                "ok": true,
                "subscriptionIds": [],
                "nextAfterId": null,
            }));
        }

        let page_truncated = subscriptions.len() > limit;
        let page: Vec<WebhookSubscriptionRecord> = subscriptions.into_iter().take(limit).collect();
        let last_id = page.last().map(|s| s.id.clone());
        let advanced = last_id
            .as_deref()
            .is_some_and(|last| after_id.as_deref().is_none_or(|prev| last > prev));
        let next_after_id = ((has_more || page_truncated) && advanced)
            .then_some(last_id)
            .flatten();

        let match_target = sanitized_data.as_ref().unwrap_or(&stored.record.data);
        let mut subscription_ids = Vec::new();
        for sub in page {
            if !sub.active
                || !sub.verified
                || sub.is_expired(now_ms)
                || sub.scope != stored.scope
                || sub.event_name != stored.record.name
            {
                continue;
            }
            if let Some(filter) = &sub.arguments {
                // Re-validate persisted filter against current label policy / schema.
                if !event_def.poll_filter_validator.is_valid(filter) {
                    continue;
                }
                if !matches_filter(filter, match_target) {
                    continue;
                }
            }
            subscription_ids.push(sub.id);
        }

        StepOutput::done(json!({
            "ok": true,
            "subscriptionIds": subscription_ids,
            "nextAfterId": next_after_id,
        }))
    }

    /// Loads the next single deliverable event (or `gap` envelope) after `subscription.cursor`
    /// (or an explicit `after_cursor` used while skipping denied events), signed fresh with the
    /// subscription's current secret(s) and `now_ms`.
    pub fn start_webhook_replay(
        &mut self,
        subscription_id: String,
        after_cursor: Option<String>,
        max_age_ms: Option<u64>,
        now_ms: u64,
    ) -> StepOutput {
        self.last_now_ms = now_ms;
        if subscription_id.is_empty() {
            return StepOutput::done(json!({ "ok": false, "error": "missing subscriptionId" }));
        }
        if let Some(c) = &after_cursor
            && !is_valid_webhook_cursor(c)
        {
            return StepOutput::done(json!({ "ok": false, "error": "invalid cursor" }));
        }
        self.park(
            PendingStep::WebhookReplayLoad {
                after_cursor,
                max_age_ms,
                now_ms,
            },
            Effect::SubscriptionGet {
                id: subscription_id,
            },
        )
    }

    pub(super) fn handle_webhook_replay_loaded(
        &mut self,
        after_cursor: Option<String>,
        max_age_ms: Option<u64>,
        now_ms: u64,
        result: EffectResult,
    ) -> StepOutput {
        let sub = match result {
            EffectResult::Subscription {
                subscription: Some(sub),
            } if sub.active && sub.verified && !sub.is_expired(now_ms) => *sub,
            EffectResult::Subscription { .. } => {
                return StepOutput::done(json!({
                    "ok": true,
                    "stop": true,
                    "delivery": null,
                    "hasMore": false,
                    "nextCursor": null,
                }));
            }
            _ => {
                return StepOutput::done(json!({
                    "ok": false,
                    "error": "unexpected effect result",
                }));
            }
        };

        // Re-validate current event config & label filter policy on persisted subscriptions.
        let Some(event_def) = self.events.get(&sub.event_name) else {
            return StepOutput::done(json!({
                "ok": true,
                "stop": true,
                "delivery": null,
                "hasMore": false,
                "nextCursor": null,
            }));
        };
        if !event_def.supports_webhook {
            return StepOutput::done(json!({
                "ok": true,
                "stop": true,
                "delivery": null,
                "hasMore": false,
                "nextCursor": null,
            }));
        }
        if let Some(args) = &sub.arguments
            && !event_def.poll_filter_validator.is_valid(args)
        {
            return StepOutput::done(json!({
                "ok": true,
                "stop": true,
                "delivery": null,
                "hasMore": false,
                "nextCursor": null,
            }));
        }

        let poll_cursor = after_cursor.unwrap_or_else(|| sub.cursor.clone());
        let effect = Effect::EventPoll {
            scope: sub.scope.clone(),
            name: sub.event_name.clone(),
            arguments: sub.arguments.clone(),
            after_cursor: Some(poll_cursor.clone()),
            max_age_ms,
            now_ms,
            limit: 1,
            max_bytes: self.max_event_poll_bytes.min(MAX_REPLAY_POLL_BYTES),
        };
        self.park(
            PendingStep::WebhookReplayPoll {
                subscription: Box::new(sub),
                after_cursor: poll_cursor,
                now_ms,
            },
            effect,
        )
    }

    pub(super) fn handle_webhook_replay_polled(
        &mut self,
        sub: WebhookSubscriptionRecord,
        after_cursor: String,
        now_ms: u64,
        result: EffectResult,
    ) -> StepOutput {
        let (events, event_cursors, cursor, truncated, has_more, invalid_cursor) = match result {
            EffectResult::EventsPolled {
                events,
                event_cursors,
                cursor,
                truncated,
                has_more,
                invalid_cursor,
            } => (
                events,
                event_cursors,
                cursor,
                truncated,
                has_more,
                invalid_cursor,
            ),
            _ => {
                return StepOutput::done(json!({
                    "ok": false,
                    "error": "unexpected effect result",
                }));
            }
        };

        // Stored cursor became invalid (e.g. event store reset): fetch fresh head cursor and
        // emit a signed `gap` delivery with `resetCursor: true` so the subscription recovers.
        if invalid_cursor {
            let effect = Effect::EventPoll {
                scope: sub.scope.clone(),
                name: sub.event_name.clone(),
                arguments: sub.arguments.clone(),
                after_cursor: None,
                max_age_ms: None,
                now_ms,
                limit: 1,
                max_bytes: self.max_event_poll_bytes.min(MAX_REPLAY_POLL_BYTES),
            };
            return self.park(
                PendingStep::WebhookReplayResetPoll {
                    subscription: Box::new(sub),
                    now_ms,
                },
                effect,
            );
        }

        let filtered = self.filter_polled_events(
            &sub.event_name,
            events,
            event_cursors,
            cursor,
            truncated,
            has_more,
        );

        if filtered.truncated {
            let mut gap_cursor = compute_active_cursor(Some(&after_cursor), &filtered);
            if gap_cursor == after_cursor {
                gap_cursor = filtered.cursor.clone();
            }
            if gap_cursor == after_cursor {
                return StepOutput::done(json!({
                    "ok": true,
                    "stop": true,
                    "delivery": null,
                    "hasMore": false,
                    "nextCursor": null,
                }));
            }
            let delivery =
                build_prepared_gap_delivery(&sub, &gap_cursor, false, now_ms, &self.webhooks);
            let more_after_gap =
                (!filtered.events.is_empty() && gap_cursor != filtered.cursor) || filtered.has_more;
            return StepOutput::done(json!({
                "ok": true,
                "stop": false,
                "delivery": delivery,
                "hasMore": more_after_gap,
                "nextCursor": gap_cursor,
            }));
        }

        if let Some(ev) = filtered.events.first() {
            let ev_cursor = filtered
                .event_cursors
                .first()
                .map(String::as_str)
                .unwrap_or(&filtered.cursor);
            let delivery = build_prepared_event_delivery(
                &sub,
                ev,
                Some(&ev.data),
                ev_cursor,
                now_ms,
                &self.webhooks,
            );
            return StepOutput::done(json!({
                "ok": true,
                "stop": false,
                "delivery": delivery,
                "hasMore": filtered.has_more || filtered.events.len() > 1,
                "nextCursor": ev_cursor,
            }));
        }

        StepOutput::done(json!({
            "ok": true,
            "stop": false,
            "delivery": null,
            "hasMore": filtered.has_more,
            "nextCursor": filtered.cursor,
        }))
    }

    pub(super) fn handle_webhook_replay_reset_polled(
        &self,
        sub: WebhookSubscriptionRecord,
        now_ms: u64,
        result: EffectResult,
    ) -> StepOutput {
        let head_cursor = match result {
            EffectResult::EventsPolled { cursor, .. } if !cursor.is_empty() => cursor,
            EffectResult::EventsPolled { .. } => {
                return StepOutput::done(json!({
                    "ok": true,
                    "stop": true,
                    "delivery": null,
                    "hasMore": false,
                    "nextCursor": null,
                }));
            }
            _ => {
                return StepOutput::done(json!({
                    "ok": false,
                    "error": "unexpected effect result",
                }));
            }
        };
        let delivery =
            build_prepared_gap_delivery(&sub, &head_cursor, true, now_ms, &self.webhooks);
        StepOutput::done(json!({
            "ok": true,
            "stop": false,
            "delivery": delivery,
            "hasMore": false,
            "nextCursor": head_cursor,
        }))
    }

    /// Re-signs a retry attempt with a fresh timestamp and the subscription's current secret(s),
    /// reusing the original `webhook_id`. Returns `stop: true` if unsubscribed, expired,
    /// suspended, or invalidated by a config/label change.
    pub fn start_webhook_resign(
        &mut self,
        subscription_id: String,
        webhook_id: String,
        body: String,
        now_ms: u64,
    ) -> StepOutput {
        self.start_webhook_resign_with_generation(subscription_id, None, webhook_id, body, now_ms)
    }

    pub fn start_webhook_resign_with_generation(
        &mut self,
        subscription_id: String,
        expected_generation: Option<u64>,
        webhook_id: String,
        body: String,
        now_ms: u64,
    ) -> StepOutput {
        self.last_now_ms = now_ms;
        if subscription_id.is_empty() || !is_valid_webhook_id(&webhook_id) {
            return StepOutput::done(json!({ "ok": false, "error": "invalid resign arguments" }));
        }
        self.park(
            PendingStep::WebhookResignLoad {
                expected_generation,
                webhook_id,
                body,
                now_ms,
            },
            Effect::SubscriptionGet {
                id: subscription_id,
            },
        )
    }

    pub(super) fn handle_webhook_resign_loaded(
        &self,
        expected_generation: Option<u64>,
        webhook_id: String,
        body: String,
        now_ms: u64,
        result: EffectResult,
    ) -> StepOutput {
        let sub = match result {
            EffectResult::Subscription {
                subscription: Some(sub),
            } if sub.active && sub.verified && !sub.is_expired(now_ms) => *sub,
            EffectResult::Subscription { .. } => {
                return StepOutput::done(json!({ "ok": true, "stop": true }));
            }
            _ => {
                return StepOutput::done(
                    json!({ "ok": false, "error": "unexpected effect result" }),
                );
            }
        };
        if expected_generation.is_some_and(|expected| expected != sub.generation) {
            return StepOutput::done(json!({ "ok": true, "stop": true }));
        }
        let Some(event_def) = self.events.get(&sub.event_name) else {
            return StepOutput::done(json!({ "ok": true, "stop": true }));
        };
        if !event_def.supports_webhook {
            return StepOutput::done(json!({ "ok": true, "stop": true }));
        }
        if let Some(args) = &sub.arguments
            && !event_def.poll_filter_validator.is_valid(args)
        {
            return StepOutput::done(json!({ "ok": true, "stop": true }));
        }
        let secrets = active_signing_secrets(&sub, now_ms);
        let Ok(headers) = build_webhook_headers(
            &webhook_id,
            now_ms / 1_000,
            body.as_bytes(),
            &secrets,
            &sub.id,
        ) else {
            return StepOutput::done(json!({ "ok": true, "stop": true }));
        };
        StepOutput::done(json!({
            "ok": true,
            "stop": false,
            "url": sub.url,
            "headers": headers,
        }))
    }

    /// Records the outcome of a webhook delivery attempt using optimistic CAS so concurrent
    /// unsubscribe, termination, or secret/TTL refresh are never overwritten or resurrected.
    pub fn start_webhook_record_outcome(
        &mut self,
        subscription_id: String,
        event_cursor: String,
        status: Option<u16>,
        error: Option<WebhookErrorCategory>,
        attempt: u32,
        now_ms: u64,
    ) -> StepOutput {
        self.start_webhook_record_outcome_with_options(
            subscription_id,
            event_cursor,
            None,
            false,
            status,
            error,
            attempt,
            now_ms,
        )
    }

    #[expect(clippy::too_many_arguments, reason = "sans-IO ABI entry point")]
    pub fn start_webhook_record_outcome_with_options(
        &mut self,
        subscription_id: String,
        event_cursor: String,
        expected_generation: Option<u64>,
        reset_cursor: bool,
        status: Option<u16>,
        error: Option<WebhookErrorCategory>,
        attempt: u32,
        now_ms: u64,
    ) -> StepOutput {
        self.last_now_ms = now_ms;
        if subscription_id.is_empty() {
            return StepOutput::done(json!({ "ok": false, "error": "missing subscriptionId" }));
        }
        let state = WebhookOutcomeState {
            subscription_id: subscription_id.clone(),
            expected_generation,
            event_cursor,
            reset_cursor,
            status,
            error,
            attempt,
            cas_retries: 0,
            now_ms,
        };
        self.park(
            PendingStep::WebhookOutcomeLoad(Box::new(state)),
            Effect::SubscriptionGet {
                id: subscription_id,
            },
        )
    }

    pub(super) fn handle_webhook_outcome_loaded(
        &mut self,
        mut state: WebhookOutcomeState,
        result: EffectResult,
    ) -> StepOutput {
        let mut sub = match result {
            EffectResult::Subscription {
                subscription: Some(sub),
            } if sub.active && sub.verified && !sub.is_expired(state.now_ms) => *sub,
            EffectResult::Subscription { subscription } => {
                let suspended = subscription.as_ref().is_some_and(|s| !s.active);
                return StepOutput::done(json!({
                    "ok": true,
                    "stop": true,
                    "retry": false,
                    "retryDelayMs": null,
                    "suspended": suspended,
                }));
            }
            _ => {
                return StepOutput::done(json!({
                    "ok": false,
                    "error": "unexpected effect result",
                }));
            }
        };

        // Guard against stale outcomes committing onto a newly recreated subscription instance.
        if let Some(expected_gen) = state.expected_generation {
            if sub.generation != expected_gen {
                return StepOutput::done(json!({
                    "ok": true,
                    "stop": true,
                    "retry": false,
                    "retryDelayMs": null,
                    "suspended": false,
                }));
            }
        } else {
            state.expected_generation = Some(sub.generation);
        }

        let expected_version = sub.version;
        let mut retry = false;
        let mut retry_delay_ms: Option<u64> = None;

        let mut watermark_reset = false;
        if state.error.is_none() && state.status.is_some_and(|code| (200..=299).contains(&code)) {
            sub.last_delivery_at_ms = Some(state.now_ms);
            sub.last_error = None;
            sub.failed_since_ms = None;
            sub.consecutive_failures = 0;
            apply_watermark(&mut sub.cursor, &state.event_cursor, state.reset_cursor);
            watermark_reset = state.reset_cursor;
        } else if state.error.is_none() && matches!(state.status, Some(410 | 413)) {
            // 410 Gone and 413 Payload Too Large abandon this single delivery without penalizing
            // or suspending the subscription itself.
            apply_watermark(&mut sub.cursor, &state.event_cursor, state.reset_cursor);
            watermark_reset = state.reset_cursor;
        } else {
            let category = state.error.unwrap_or(match state.status {
                Some(400..=499) => WebhookErrorCategory::Http4xx,
                Some(500..=599) => WebhookErrorCategory::Http5xx,
                _ => WebhookErrorCategory::ConnectionRefused,
            });
            sub.last_error = Some(category);
            if sub.failed_since_ms.is_none() {
                sub.failed_since_ms = Some(state.now_ms);
            }
            sub.consecutive_failures = sub.consecutive_failures.saturating_add(1);
            if sub.consecutive_failures >= self.webhooks.suspend_after_failures {
                sub.active = false;
            } else if state.attempt < self.webhooks.max_delivery_attempts {
                retry = true;
                retry_delay_ms = Some(webhook_retry_delay_ms(state.attempt));
            } else {
                // Retries exhausted: abandon this event for watermark purposes.
                apply_watermark(&mut sub.cursor, &state.event_cursor, state.reset_cursor);
                watermark_reset = state.reset_cursor;
            }
        }
        if watermark_reset {
            // Bump generation on cursor reset so restarted numeric cursors mint fresh webhook-ids
            // and reject any stale outcomes from before the reset.
            sub.generation = next_distinct_id(sub.generation);
        }

        let suspended = !sub.active;
        sub.version = expected_version.saturating_add(1);
        let max_per_caller = self.webhooks.max_subscriptions_per_caller;
        let now_ms = state.now_ms;
        self.park(
            PendingStep::WebhookOutcomePersist {
                state: Box::new(state),
                retry,
                retry_delay_ms,
                suspended,
            },
            Effect::SubscriptionPutIfVersion {
                expected_version,
                subscription: Box::new(sub),
                max_per_caller,
                now_ms,
            },
        )
    }

    pub(super) fn handle_webhook_outcome_persisted(
        &mut self,
        mut state: WebhookOutcomeState,
        retry: bool,
        retry_delay_ms: Option<u64>,
        suspended: bool,
        result: EffectResult,
    ) -> StepOutput {
        match result {
            EffectResult::SubscriptionPut {
                status: SubscriptionPutStatus::Ok,
            } => StepOutput::done(json!({
                "ok": true,
                "stop": suspended,
                "retry": retry,
                "retryDelayMs": retry_delay_ms,
                "suspended": suspended,
            })),
            EffectResult::SubscriptionPut {
                status: SubscriptionPutStatus::Conflict,
            } => {
                if state.cas_retries >= MAX_CAS_RETRIES {
                    return StepOutput::done(json!({
                        "ok": true,
                        "stop": true,
                        "retry": false,
                        "retryDelayMs": null,
                        "suspended": false,
                    }));
                }
                state.cas_retries = state.cas_retries.saturating_add(1);
                let id = state.subscription_id.clone();
                self.park(
                    PendingStep::WebhookOutcomeLoad(Box::new(state)),
                    Effect::SubscriptionGet { id },
                )
            }
            EffectResult::SubscriptionPut {
                status: SubscriptionPutStatus::QuotaExceeded,
            } => StepOutput::done(json!({
                "ok": true,
                "stop": true,
                "retry": false,
                "retryDelayMs": null,
                "suspended": false,
            })),
            _ => StepOutput::done(json!({
                "ok": false,
                "error": "unexpected effect result",
            })),
        }
    }

    /// Terminates a webhook subscription (e.g. access revoked), deletes it from the store, and
    /// returns a signed `{"type":"terminated","error":{...}}` delivery for best-effort POST
    /// (skipping delivery if the subscription was already expired).
    pub fn start_webhook_terminate(
        &mut self,
        subscription_id: String,
        code: i64,
        message: String,
        data: Option<Value>,
        now_ms: u64,
    ) -> StepOutput {
        self.last_now_ms = now_ms;
        if subscription_id.is_empty() {
            return StepOutput::done(json!({ "ok": false, "error": "missing subscriptionId" }));
        }
        self.park(
            PendingStep::WebhookTerminateLoad {
                code,
                message,
                data,
                now_ms,
            },
            Effect::SubscriptionGet {
                id: subscription_id,
            },
        )
    }

    pub(super) fn handle_webhook_terminate_loaded(
        &mut self,
        code: i64,
        message: String,
        data: Option<Value>,
        now_ms: u64,
        result: EffectResult,
    ) -> StepOutput {
        let sub = match result {
            EffectResult::Subscription {
                subscription: Some(sub),
            } => *sub,
            EffectResult::Subscription { subscription: None } => {
                return StepOutput::done(json!({ "ok": true, "delivery": null }));
            }
            _ => {
                return StepOutput::done(
                    json!({ "ok": false, "error": "unexpected effect result" }),
                );
            }
        };
        let delivery = if sub.is_expired(now_ms) {
            None
        } else {
            let mut err = Map::new();
            err.insert("code".to_owned(), json!(code));
            err.insert("message".to_owned(), json!(message));
            if let Some(d) = data {
                err.insert("data".to_owned(), d);
            }
            let body = serde_json::to_string(&json!({
                "type": "terminated",
                "error": Value::Object(err),
            }))
            .unwrap_or_default();
            let webhook_id = format!("msg_terminated_{}", Uuid::new_v4().simple());
            let secrets = active_signing_secrets(&sub, now_ms);
            build_webhook_headers(
                &webhook_id,
                now_ms / 1_000,
                body.as_bytes(),
                &secrets,
                &sub.id,
            )
            .ok()
            .map(|headers| {
                json!({
                    "subscriptionId": sub.id,
                    "url": sub.url,
                    "webhookId": webhook_id,
                    "headers": headers,
                    "body": body,
                })
            })
        };
        let sub_id = sub.id;
        self.park(
            PendingStep::WebhookTerminateDelete { delivery },
            Effect::SubscriptionDelete { id: sub_id },
        )
    }

    pub(super) fn handle_webhook_terminate_deleted(
        &self,
        delivery: Option<Value>,
        result: EffectResult,
    ) -> StepOutput {
        match result {
            EffectResult::SubscriptionDeleted { .. } => StepOutput::done(json!({
                "ok": true,
                "delivery": delivery,
            })),
            _ => StepOutput::done(json!({ "ok": false, "error": "unexpected effect result" })),
        }
    }

    fn allow_and_record_verify_attempt(
        &mut self,
        caller: &Caller,
        host: &str,
        now_ms: u64,
    ) -> bool {
        let cutoff = now_ms.saturating_sub(VERIFY_RATE_WINDOW_MS);
        let host_cap = self.webhooks.max_verifications_per_host_per_minute as usize;
        let caller_cap = host_cap.saturating_mul(2).max(host_cap);
        let caller_key = canonical_json_str(&json!([caller.tenant, caller.subject]));

        if !check_rate_bucket(&mut self.verify_rate, host, cutoff, host_cap) {
            return false;
        }
        if !check_rate_bucket(
            &mut self.verify_caller_rate,
            &caller_key,
            cutoff,
            caller_cap,
        ) {
            return false;
        }
        record_rate_bucket(&mut self.verify_rate, host, now_ms, host_cap);
        record_rate_bucket(
            &mut self.verify_caller_rate,
            &caller_key,
            now_ms,
            caller_cap,
        );
        true
    }

    fn sanitize_webhook_event_data(&self, event_name: &str, data: &Value) -> SanitizedWebhookEvent {
        let Some(ev_labels) = self.label_policy.event(event_name) else {
            return SanitizedWebhookEvent::Allowed(data.clone());
        };
        if !ev_labels.has_payload_labels() {
            return SanitizedWebhookEvent::Allowed(data.clone());
        }
        let empty = psychoscript::Labels::default();
        match self
            .label_policy
            .enforce_json_tool_return(data, &empty, &ev_labels.payload_fields)
        {
            Ok(sanitized) => SanitizedWebhookEvent::Allowed(sanitized),
            Err(EnforceError::Denied) => SanitizedWebhookEvent::Denied,
            Err(
                EnforceError::SizeLimit | EnforceError::DepthLimit | EnforceError::InvalidValue,
            ) => SanitizedWebhookEvent::Gap,
        }
    }
}

enum SanitizedWebhookEvent {
    Allowed(Value),
    Denied,
    Gap,
}

/// Checks whether `key` has capacity under `cap` within the active rate window without ever
/// evicting an active entry (refusing new keys if all 256 active slots are occupied).
fn check_rate_bucket(
    table: &mut BTreeMap<String, VecDeque<u64>>,
    key: &str,
    cutoff: u64,
    cap: usize,
) -> bool {
    if let Some(window) = table.get_mut(key) {
        while window.front().is_some_and(|ts| *ts <= cutoff) {
            window.pop_front();
        }
        return window.len() < cap;
    }
    if table.len() >= MAX_TRACKED_VERIFY_ENTRIES {
        table.retain(|_, w| {
            while w.front().is_some_and(|ts| *ts <= cutoff) {
                w.pop_front();
            }
            !w.is_empty()
        });
        if table.len() >= MAX_TRACKED_VERIFY_ENTRIES {
            return false;
        }
    }
    true
}

fn record_rate_bucket(
    table: &mut BTreeMap<String, VecDeque<u64>>,
    key: &str,
    now_ms: u64,
    cap: usize,
) {
    if let Some(window) = table.get_mut(key) {
        window.push_back(now_ms);
        return;
    }
    let mut window = VecDeque::with_capacity(cap.min(16));
    window.push_back(now_ms);
    table.insert(key.to_owned(), window);
}

fn random_safe_id() -> u64 {
    (Uuid::new_v4().as_u128() as u64 & 0x0000_ffff_ffff_ffff).max(1)
}

fn next_distinct_id(previous: u64) -> u64 {
    let candidate = random_safe_id();
    if candidate == previous {
        if previous == 1 { 2 } else { previous ^ 1 }
    } else {
        candidate
    }
}

fn is_valid_webhook_cursor(cursor: &str) -> bool {
    !cursor.is_empty() && cursor.len() <= 256 && !cursor.chars().any(char::is_control)
}

fn canonical_args_eq(a: Option<&Value>, b: Option<&Value>) -> bool {
    let empty = Value::Object(Map::new());
    canonical_json_str(a.unwrap_or(&empty)) == canonical_json_str(b.unwrap_or(&empty))
}

fn compute_granted_expiry(
    requested: Option<Option<u64>>,
    now_ms: u64,
    cfg: &CompiledWebhookConfig,
) -> Option<u64> {
    match requested {
        None => Some(now_ms.saturating_add(cfg.default_ttl_ms)),
        Some(None) => {
            if cfg.allow_no_expiry {
                None
            } else {
                Some(now_ms.saturating_add(cfg.max_ttl_ms))
            }
        }
        Some(Some(ms)) => Some(now_ms.saturating_add(ms.clamp(cfg.min_ttl_ms, cfg.max_ttl_ms))),
    }
}

fn callback_endpoint_error(rpc_id: Value, reason: WebhookErrorCategory) -> Value {
    json_rpc_error_with_data(
        rpc_id,
        ERR_CALLBACK_ENDPOINT_ERROR,
        "CallbackEndpointError",
        json!({ "reason": reason.as_str() }),
    )
}

fn build_delivery_status(sub: &WebhookSubscriptionRecord) -> Value {
    let mut map = Map::new();
    map.insert("active".to_owned(), json!(sub.active));
    map.insert(
        "lastDeliveryAt".to_owned(),
        match sub.last_delivery_at_ms {
            Some(ms) => json!(format_iso8601(ms)),
            None => Value::Null,
        },
    );
    map.insert(
        "lastError".to_owned(),
        match sub.last_error {
            Some(cat) => json!(cat.as_str()),
            None => Value::Null,
        },
    );
    if let Some(failed_ms) = sub.failed_since_ms {
        map.insert("failedSince".to_owned(), json!(format_iso8601(failed_ms)));
    }
    Value::Object(map)
}

fn active_signing_secrets(sub: &WebhookSubscriptionRecord, now_ms: u64) -> Vec<&str> {
    let mut out = vec![sub.secret.as_str()];
    if let (Some(prev), Some(until)) = (&sub.previous_secret, sub.previous_secret_until_ms)
        && now_ms < until
    {
        out.push(prev.as_str());
    }
    out
}

fn build_webhook_headers(
    webhook_id: &str,
    timestamp_secs: u64,
    raw_body: &[u8],
    secrets: &[&str],
    subscription_id: &str,
) -> Result<BTreeMap<String, String>, &'static str> {
    let sig = sign_webhook(webhook_id, timestamp_secs, raw_body, secrets)?;
    let mut headers = BTreeMap::new();
    headers.insert("Content-Type".to_owned(), "application/json".to_owned());
    headers.insert("webhook-id".to_owned(), webhook_id.to_owned());
    headers.insert("webhook-timestamp".to_owned(), timestamp_secs.to_string());
    headers.insert("webhook-signature".to_owned(), sig);
    headers.insert(
        "X-MCP-Subscription-Id".to_owned(),
        subscription_id.to_owned(),
    );
    Ok(headers)
}

fn build_prepared_event_delivery(
    sub: &WebhookSubscriptionRecord,
    record: &EventRecord,
    sanitized_data: Option<&Value>,
    event_cursor: &str,
    now_ms: u64,
    cfg: &CompiledWebhookConfig,
) -> Option<Value> {
    let body = sanitized_data.and_then(|data| {
        serde_json::to_string(&json!({
            "eventId": record.event_id,
            "name": record.name,
            "timestamp": record.timestamp,
            "data": data,
            "cursor": event_cursor,
        }))
        .ok()
        .filter(|b| b.len() <= cfg.max_body_bytes)
    });
    let Some(body) = body else {
        return build_prepared_gap_delivery(sub, event_cursor, false, now_ms, cfg);
    };
    let webhook_id =
        derive_delivery_webhook_id(&sub.id, sub.generation, event_cursor, false, false);
    let secrets = active_signing_secrets(sub, now_ms);
    let headers = build_webhook_headers(
        &webhook_id,
        now_ms / 1_000,
        body.as_bytes(),
        &secrets,
        &sub.id,
    )
    .ok()?;
    Some(json!({
        "subscriptionId": sub.id,
        "generation": sub.generation,
        "fairKey": sub.scope.tenant.as_deref().or(sub.scope.subject.as_deref()).unwrap_or(&sub.id),
        "url": sub.url,
        "webhookId": webhook_id,
        "eventCursor": event_cursor,
        "resetCursor": false,
        "headers": headers,
        "body": body,
        "isGap": false,
        "maxAttempts": cfg.max_delivery_attempts,
    }))
}

fn build_prepared_gap_delivery(
    sub: &WebhookSubscriptionRecord,
    gap_cursor: &str,
    reset_cursor: bool,
    now_ms: u64,
    cfg: &CompiledWebhookConfig,
) -> Option<Value> {
    let body = serde_json::to_string(&json!({
        "type": "gap",
        "cursor": gap_cursor,
    }))
    .ok()?;
    let webhook_id =
        derive_delivery_webhook_id(&sub.id, sub.generation, gap_cursor, true, reset_cursor);
    let secrets = active_signing_secrets(sub, now_ms);
    let headers = build_webhook_headers(
        &webhook_id,
        now_ms / 1_000,
        body.as_bytes(),
        &secrets,
        &sub.id,
    )
    .ok()?;
    Some(json!({
        "subscriptionId": sub.id,
        "generation": sub.generation,
        "fairKey": sub.scope.tenant.as_deref().or(sub.scope.subject.as_deref()).unwrap_or(&sub.id),
        "url": sub.url,
        "webhookId": webhook_id,
        "eventCursor": gap_cursor,
        "resetCursor": reset_cursor,
        "headers": headers,
        "body": body,
        "isGap": true,
        "maxAttempts": cfg.max_delivery_attempts,
    }))
}

fn apply_watermark(current: &mut String, candidate: &str, reset_cursor: bool) {
    if candidate.is_empty() {
        return;
    }
    if reset_cursor {
        *current = candidate.to_owned();
        return;
    }
    match (current.parse::<u64>(), candidate.parse::<u64>()) {
        (Ok(cur), Ok(cand)) => {
            if cand > cur {
                *current = candidate.to_owned();
            }
        }
        _ => {
            *current = candidate.to_owned();
        }
    }
}

fn webhook_retry_delay_ms(attempt: u32) -> u64 {
    let shift = attempt.saturating_sub(1).min(6);
    1_000u64.saturating_mul(1u64 << shift).min(60_000)
}
