use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::canonical_json_str;
use super::compile::CompiledWebhookConfig;
use super::steps::{PendingStep, WebhookSubscribeReply, WebhookSubscribeState};
use super::{Effect, EffectResult, Engine, StepOutput, compute_active_cursor};
use crate::labels::EnforceError;
use crate::mcp::{
    ERR_CALLBACK_ENDPOINT_ERROR, ERR_FORBIDDEN, ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_NOT_FOUND,
    ERR_RESOURCE_EXHAUSTED, ERR_UNSUPPORTED, SubscribeEventsParams, UnsubscribeEventsParams,
    WebhookErrorCategory, json_rpc_error, json_rpc_error_with_data, json_rpc_result,
};
use crate::store::{
    Caller, EventRecord, EventScope, StoredEvent, WebhookSubscriptionPage,
    WebhookSubscriptionRecord, matches_filter,
};
use crate::time::format_iso8601;
use crate::webhook::{
    UrlValidationError, ct_eq, decode_whsec, derive_subscription_id, derive_verification_key,
    parse_https_url, sign_webhook, validate_callback_url,
};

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
        let allowlisted = match validate_callback_url(
            &params.delivery.url,
            &self.webhooks.allowed_url_prefixes,
            self.webhooks.require_allowlist,
        ) {
            Ok((_, allowlisted)) => allowlisted,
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
        let verify_key = derive_verification_key(&caller, &params.delivery.url);
        let state = WebhookSubscribeState {
            rpc_id,
            caller,
            event_name: params.name,
            arguments: params.arguments,
            url: params.delivery.url,
            secret: params.delivery.secret,
            cursor: params.cursor,
            max_age_ms: params.max_age_ms,
            expires_at_ms,
            sub_id: sub_id.clone(),
            verify_key,
            allowlisted,
            now_ms,
        };
        self.park(
            PendingStep::WebhookSubscribeLoad(Box::new(state)),
            Effect::SubscriptionGet { id: sub_id },
        )
    }

    pub(super) fn handle_webhook_subscribe_loaded(
        &mut self,
        state: WebhookSubscribeState,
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

        if let Some(sub) = existing
            && sub.caller == state.caller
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
                max_bytes: self.max_event_poll_bytes,
            };
            return self.park(
                PendingStep::WebhookSubscribeRefreshPoll {
                    state: Box::new(state),
                    existing: Box::new(sub),
                },
                effect,
            );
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
            max_bytes: self.max_event_poll_bytes,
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
        let record = WebhookSubscriptionRecord {
            id: state.sub_id.clone(),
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
        self.park(
            PendingStep::WebhookSubscribePersist(Box::new(WebhookSubscribeReply {
                rpc_id: state.rpc_id,
                sub_id: state.sub_id,
                expires_at_ms: state.expires_at_ms,
                cursor: start_cursor,
                truncated: filtered.truncated,
                delivery_status: None,
            })),
            Effect::SubscriptionPut {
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
        let (safe_cursor, truncated) = match result {
            EffectResult::EventsPolled {
                events,
                event_cursors,
                cursor,
                truncated,
                has_more,
                invalid_cursor,
            } => {
                if invalid_cursor {
                    (existing.cursor.clone(), false)
                } else {
                    let filtered = self.filter_polled_events(
                        &state.event_name,
                        events,
                        event_cursors,
                        cursor,
                        truncated,
                        has_more,
                    );
                    if filtered.events.is_empty() && !filtered.has_more {
                        (filtered.cursor, filtered.truncated)
                    } else {
                        (
                            compute_active_cursor(Some(&existing.cursor), &filtered),
                            filtered.truncated,
                        )
                    }
                }
            }
            _ => {
                return StepOutput::done(json_rpc_error(
                    state.rpc_id,
                    ERR_INTERNAL,
                    "unexpected effect result",
                ));
            }
        };

        let prior_status = build_delivery_status(&existing);
        let (previous_secret, previous_secret_until_ms) = if existing.secret != state.secret {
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

        let updated = WebhookSubscriptionRecord {
            id: existing.id,
            caller: existing.caller,
            scope: existing.scope,
            event_name: existing.event_name,
            arguments: existing.arguments,
            url: existing.url,
            secret: state.secret,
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
        self.park(
            PendingStep::WebhookSubscribePersist(Box::new(WebhookSubscribeReply {
                rpc_id: state.rpc_id,
                sub_id: state.sub_id,
                expires_at_ms: state.expires_at_ms,
                cursor: safe_cursor,
                truncated,
                delivery_status: Some(prior_status),
            })),
            Effect::SubscriptionPut {
                subscription: Box::new(updated),
                max_per_caller,
                now_ms,
            },
        )
    }

    pub(super) fn handle_webhook_subscribe_persisted(
        &self,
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
            EffectResult::SubscriptionPut { ok: true } => {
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
            EffectResult::SubscriptionPut { ok: false } => {
                StepOutput::done(json_rpc_error_with_data(
                    rpc_id,
                    ERR_RESOURCE_EXHAUSTED,
                    "ResourceExhausted",
                    json!({
                        "limit": "subscriptions",
                        "max": self.webhooks.max_subscriptions_per_caller,
                    }),
                ))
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
        if let Some(args) = &params.arguments
            && !event_def.poll_filter_validator.is_valid(args)
        {
            return StepOutput::done(json_rpc_error(
                rpc_id,
                ERR_INVALID_PARAMS,
                "event arguments do not match inputSchema",
            ));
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

    /// Loads one page of matching webhook subscriptions for a persisted event and builds signed
    /// Standard Webhooks deliveries (enforcing confidentiality labels before serialization).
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
                    "deliveries": [],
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
                "deliveries": [],
                "nextAfterId": null,
            }));
        };
        if !event_def.supports_webhook {
            return StepOutput::done(json!({
                "ok": true,
                "deliveries": [],
                "nextAfterId": null,
            }));
        }

        let sanitized_data =
            match self.sanitize_webhook_event_data(&stored.record.name, &stored.record.data) {
                SanitizedWebhookEvent::Allowed(data) => Some(data),
                SanitizedWebhookEvent::Denied => {
                    return StepOutput::done(json!({
                        "ok": true,
                        "deliveries": [],
                        "nextAfterId": null,
                    }));
                }
                SanitizedWebhookEvent::Gap => None,
            };

        let event_name = stored.record.name.clone();
        let limit = self.max_wake_batch;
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

        let page_truncated = subscriptions.len() > limit;
        let page: Vec<WebhookSubscriptionRecord> = subscriptions.into_iter().take(limit).collect();
        let last_id = page.last().map(|s| s.id.clone());
        let advanced = last_id
            .as_deref()
            .is_some_and(|last| after_id.as_deref().is_none_or(|prev| last > prev));
        let next_after_id = ((has_more || page_truncated) && advanced)
            .then_some(last_id)
            .flatten();

        let mut deliveries = Vec::new();
        for sub in page {
            if !sub.active
                || !sub.verified
                || sub.is_expired(now_ms)
                || sub.scope != stored.scope
                || sub.event_name != stored.record.name
            {
                continue;
            }
            if !cursor_is_newer(&sub.cursor, &stored.cursor) {
                continue;
            }
            if let Some(filter) = &sub.arguments
                && !matches_filter(filter, &stored.record.data)
            {
                continue;
            }
            if let Some(delivery) = build_prepared_event_delivery(
                &sub,
                &stored.record,
                sanitized_data.as_ref(),
                &stored.cursor,
                now_ms,
                &self.webhooks,
            ) {
                deliveries.push(delivery);
            }
        }

        StepOutput::done(json!({
            "ok": true,
            "deliveries": deliveries,
            "nextAfterId": next_after_id,
        }))
    }

    /// Replays events after `subscription.cursor` (or optional explicit `after_cursor`) for a
    /// live webhook subscription, returning signed deliveries and pagination cursor.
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
                    "deliveries": [],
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
        let poll_cursor = after_cursor.unwrap_or_else(|| sub.cursor.clone());
        let effect = Effect::EventPoll {
            scope: sub.scope.clone(),
            name: sub.event_name.clone(),
            arguments: sub.arguments.clone(),
            after_cursor: Some(poll_cursor.clone()),
            max_age_ms,
            now_ms,
            limit: self.max_event_poll_limit,
            max_bytes: self.max_event_poll_bytes,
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
        &self,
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
        if invalid_cursor {
            return StepOutput::done(json!({
                "ok": true,
                "deliveries": [],
                "hasMore": false,
                "nextCursor": null,
            }));
        }

        let filtered = self.filter_polled_events(
            &sub.event_name,
            events,
            event_cursors,
            cursor,
            truncated,
            has_more,
        );
        let mut deliveries = Vec::new();
        if filtered.truncated {
            let gap_cursor = compute_active_cursor(Some(&after_cursor), &filtered);
            if let Some(gap) =
                build_prepared_gap_delivery(&sub, &gap_cursor, now_ms, &self.webhooks)
            {
                deliveries.push(gap);
            }
        }
        let has_per_event = filtered.event_cursors.len() == filtered.events.len();
        let last_idx = filtered.events.len().saturating_sub(1);
        for (idx, ev) in filtered.events.iter().enumerate() {
            let ev_cursor = if has_per_event {
                filtered
                    .event_cursors
                    .get(idx)
                    .map(String::as_str)
                    .unwrap_or(&filtered.cursor)
            } else if idx == last_idx {
                &filtered.cursor
            } else {
                &after_cursor
            };
            if let Some(delivery) = build_prepared_event_delivery(
                &sub,
                ev,
                Some(&ev.data),
                ev_cursor,
                now_ms,
                &self.webhooks,
            ) {
                deliveries.push(delivery);
            }
        }
        StepOutput::done(json!({
            "ok": true,
            "deliveries": deliveries,
            "hasMore": filtered.has_more,
            "nextCursor": filtered.cursor,
        }))
    }

    /// Re-signs a retry attempt with a fresh timestamp and the subscription's current secret(s),
    /// reusing the original `webhook_id`. Returns `stop: true` if unsubscribed, expired, or suspended.
    pub fn start_webhook_resign(
        &mut self,
        subscription_id: String,
        webhook_id: String,
        body: String,
        now_ms: u64,
    ) -> StepOutput {
        self.last_now_ms = now_ms;
        if subscription_id.is_empty() || webhook_id.is_empty() {
            return StepOutput::done(json!({ "ok": false, "error": "invalid resign arguments" }));
        }
        self.park(
            PendingStep::WebhookResignLoad {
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

    /// Records the outcome of a webhook delivery attempt, updating `deliveryStatus`, advancing
    /// the safe cursor watermark, handling `410`/`413` non-retryable abandonment, and deciding
    /// whether to retry or suspend the subscription.
    pub fn start_webhook_record_outcome(
        &mut self,
        subscription_id: String,
        event_cursor: String,
        status: Option<u16>,
        error: Option<WebhookErrorCategory>,
        attempt: u32,
        now_ms: u64,
    ) -> StepOutput {
        self.last_now_ms = now_ms;
        if subscription_id.is_empty() {
            return StepOutput::done(json!({ "ok": false, "error": "missing subscriptionId" }));
        }
        self.park(
            PendingStep::WebhookOutcomeLoad {
                event_cursor,
                status,
                error,
                attempt,
                now_ms,
            },
            Effect::SubscriptionGet {
                id: subscription_id,
            },
        )
    }

    pub(super) fn handle_webhook_outcome_loaded(
        &mut self,
        event_cursor: String,
        status: Option<u16>,
        error: Option<WebhookErrorCategory>,
        attempt: u32,
        now_ms: u64,
        result: EffectResult,
    ) -> StepOutput {
        let mut sub = match result {
            EffectResult::Subscription {
                subscription: Some(sub),
            } if !sub.is_expired(now_ms) => *sub,
            EffectResult::Subscription { .. } => {
                return StepOutput::done(json!({
                    "ok": true,
                    "retry": false,
                    "retryDelayMs": null,
                    "suspended": false,
                }));
            }
            _ => {
                return StepOutput::done(json!({
                    "ok": false,
                    "error": "unexpected effect result",
                }));
            }
        };

        let mut retry = false;
        let mut retry_delay_ms: Option<u64> = None;

        if error.is_none() && status.is_some_and(|code| (200..=299).contains(&code)) {
            sub.last_delivery_at_ms = Some(now_ms);
            sub.last_error = None;
            sub.failed_since_ms = None;
            sub.consecutive_failures = 0;
            advance_watermark(&mut sub.cursor, &event_cursor);
        } else if error.is_none() && matches!(status, Some(410 | 413)) {
            // 410 Gone and 413 Payload Too Large abandon this single delivery without penalizing
            // or suspending the subscription itself.
            advance_watermark(&mut sub.cursor, &event_cursor);
        } else {
            let category = error.unwrap_or(match status {
                Some(400..=499) => WebhookErrorCategory::Http4xx,
                Some(500..=599) => WebhookErrorCategory::Http5xx,
                _ => WebhookErrorCategory::ConnectionRefused,
            });
            sub.last_error = Some(category);
            if sub.failed_since_ms.is_none() {
                sub.failed_since_ms = Some(now_ms);
            }
            sub.consecutive_failures = sub.consecutive_failures.saturating_add(1);
            if sub.consecutive_failures >= self.webhooks.suspend_after_failures {
                sub.active = false;
            } else if attempt < self.webhooks.max_delivery_attempts {
                retry = true;
                retry_delay_ms = Some(webhook_retry_delay_ms(attempt));
            } else {
                // Retries exhausted: abandon this event for watermark purposes.
                advance_watermark(&mut sub.cursor, &event_cursor);
            }
        }

        let suspended = !sub.active;
        let max_per_caller = self.webhooks.max_subscriptions_per_caller;
        self.park(
            PendingStep::WebhookOutcomePersist {
                retry,
                retry_delay_ms,
                suspended,
            },
            Effect::SubscriptionPut {
                subscription: Box::new(sub),
                max_per_caller,
                now_ms,
            },
        )
    }

    pub(super) fn handle_webhook_outcome_persisted(
        &self,
        retry: bool,
        retry_delay_ms: Option<u64>,
        suspended: bool,
        result: EffectResult,
    ) -> StepOutput {
        match result {
            EffectResult::SubscriptionPut { .. } => StepOutput::done(json!({
                "ok": true,
                "retry": retry,
                "retryDelayMs": retry_delay_ms,
                "suspended": suspended,
            })),
            _ => StepOutput::done(json!({
                "ok": false,
                "error": "unexpected effect result",
            })),
        }
    }

    /// Terminates a webhook subscription (e.g. access revoked), deletes it from the store, and
    /// returns a signed `{"type":"terminated","error":{...}}` delivery for best-effort POST.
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
        let delivery = build_webhook_headers(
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
        });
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
        return build_prepared_gap_delivery(sub, event_cursor, now_ms, cfg);
    };
    let webhook_id = format!("msg_{}", Uuid::new_v4().simple());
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
        "url": sub.url,
        "webhookId": webhook_id,
        "eventCursor": event_cursor,
        "headers": headers,
        "body": body,
        "isGap": false,
        "maxAttempts": cfg.max_delivery_attempts,
    }))
}

fn build_prepared_gap_delivery(
    sub: &WebhookSubscriptionRecord,
    gap_cursor: &str,
    now_ms: u64,
    cfg: &CompiledWebhookConfig,
) -> Option<Value> {
    let body = serde_json::to_string(&json!({
        "type": "gap",
        "cursor": gap_cursor,
    }))
    .ok()?;
    let webhook_id = format!("msg_gap_{}", Uuid::new_v4().simple());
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
        "url": sub.url,
        "webhookId": webhook_id,
        "eventCursor": gap_cursor,
        "headers": headers,
        "body": body,
        "isGap": true,
        "maxAttempts": cfg.max_delivery_attempts,
    }))
}

fn cursor_is_newer(sub_cursor: &str, event_cursor: &str) -> bool {
    match (sub_cursor.parse::<u64>(), event_cursor.parse::<u64>()) {
        (Ok(cur), Ok(ev)) => ev > cur,
        _ => true,
    }
}

fn advance_watermark(current: &mut String, candidate: &str) {
    if candidate.is_empty() {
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
