use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use serde_json::{Value, json};

use super::config::default_object_schema;
use super::{ConfigError, Engine, ServerConfig, ToolKind};
use crate::labels::LabelPolicy;
use crate::mcp::{EventDeliveryMode, EventWire, ToolWire, build_validator};
use crate::schema::Validator;
use crate::vm::{PreparedWorkflow, prepare_workflow};
use crate::webhook::{ParsedHttpsUrl, parse_https_url};

const MAX_STEP_TURNS_LIMIT: u32 = 256;
const MAX_STREAM_HEARTBEAT_CAP_MS: u64 = 86_400_000;

pub(super) struct CompiledTool {
    pub(super) wire: ToolWire,
    pub(super) input_validator: Validator,
    pub(super) kind: CompiledToolKind,
}

pub(super) enum CompiledToolKind {
    Direct { capability: String },
    Workflow(PreparedWorkflow),
}

pub(super) struct CompiledEvent {
    pub(super) wire: EventWire,
    pub(super) supports_poll: bool,
    pub(super) supports_push: bool,
    pub(super) supports_webhook: bool,
    pub(super) filter_validator: Validator,
    pub(super) poll_filter_validator: Validator,
    pub(super) payload_validator: Validator,
}

pub(super) struct CompiledWebhookConfig {
    pub(super) default_ttl_ms: u64,
    pub(super) min_ttl_ms: u64,
    pub(super) max_ttl_ms: u64,
    pub(super) allow_no_expiry: bool,
    pub(super) max_subscriptions_per_caller: usize,
    pub(super) verification_ttl_ms: u64,
    pub(super) secret_rotation_grace_ms: u64,
    pub(super) allowed_url_prefixes: Vec<ParsedHttpsUrl>,
    pub(super) require_allowlist: bool,
    pub(super) max_delivery_attempts: u32,
    pub(super) suspend_after_failures: u32,
    pub(super) max_body_bytes: usize,
    pub(super) max_verifications_per_host_per_minute: u32,
}

pub(super) struct CompiledCapability {
    input_schema: Option<Value>,
    pub(super) input_validator: Option<Validator>,
    pub(super) workflow_callable: bool,
}

impl Engine {
    pub fn new(config: ServerConfig) -> Result<Self, ConfigError> {
        config.limits.validate().map_err(ConfigError)?;
        if config.max_step_turns == 0 || config.max_step_turns > MAX_STEP_TURNS_LIMIT {
            return Err(ConfigError(format!(
                "maxStepTurns must be in 1..={MAX_STEP_TURNS_LIMIT}"
            )));
        }
        if config.max_event_poll_limit == 0 {
            return Err(ConfigError("maxEventPollLimit must be >= 1".to_owned()));
        }
        if config.max_event_poll_bytes == 0 {
            return Err(ConfigError("maxEventPollBytes must be >= 1".to_owned()));
        }
        if config.claim_lease_ms == 0 {
            return Err(ConfigError("claimLeaseMs must be >= 1".to_owned()));
        }
        if config.max_wake_batch == 0 {
            return Err(ConfigError("maxWakeBatch must be >= 1".to_owned()));
        }
        if config.max_active_steps == 0 {
            return Err(ConfigError("maxActiveSteps must be >= 1".to_owned()));
        }
        if config.min_stream_heartbeat_ms == 0 {
            return Err(ConfigError("minStreamHeartbeatMs must be >= 1".to_owned()));
        }
        if config.max_stream_heartbeat_ms > MAX_STREAM_HEARTBEAT_CAP_MS {
            return Err(ConfigError(format!(
                "maxStreamHeartbeatMs must be <= {MAX_STREAM_HEARTBEAT_CAP_MS}"
            )));
        }
        if config.default_stream_heartbeat_ms < config.min_stream_heartbeat_ms
            || config.default_stream_heartbeat_ms > config.max_stream_heartbeat_ms
        {
            return Err(ConfigError(
                "defaultStreamHeartbeatMs must lie within minStreamHeartbeatMs..=maxStreamHeartbeatMs"
                    .to_owned(),
            ));
        }

        let wh = &config.webhooks;
        if wh.min_ttl_ms == 0 {
            return Err(ConfigError("webhooks.minTtlMs must be >= 1".to_owned()));
        }
        if wh.default_ttl_ms < wh.min_ttl_ms || wh.default_ttl_ms > wh.max_ttl_ms {
            return Err(ConfigError(
                "webhooks.defaultTtlMs must lie within webhooks.minTtlMs..=webhooks.maxTtlMs"
                    .to_owned(),
            ));
        }
        if wh.max_subscriptions_per_caller == 0 {
            return Err(ConfigError(
                "webhooks.maxSubscriptionsPerCaller must be >= 1".to_owned(),
            ));
        }
        if wh.verification_ttl_ms == 0 {
            return Err(ConfigError(
                "webhooks.verificationTtlMs must be >= 1".to_owned(),
            ));
        }
        if wh.max_delivery_attempts == 0 || wh.max_delivery_attempts > 16 {
            return Err(ConfigError(
                "webhooks.maxDeliveryAttempts must be in 1..=16".to_owned(),
            ));
        }
        if wh.suspend_after_failures == 0 {
            return Err(ConfigError(
                "webhooks.suspendAfterFailures must be >= 1".to_owned(),
            ));
        }
        if wh.max_body_bytes < 1_024 || wh.max_body_bytes > 1_048_576 {
            return Err(ConfigError(
                "webhooks.maxBodyBytes must be in 1024..=1048576".to_owned(),
            ));
        }
        if wh.max_verifications_per_host_per_minute == 0
            || wh.max_verifications_per_host_per_minute > 1_000
        {
            return Err(ConfigError(
                "webhooks.maxVerificationsPerHostPerMinute must be in 1..=1000".to_owned(),
            ));
        }
        let mut allowed_url_prefixes = Vec::with_capacity(wh.allowed_url_prefixes.len());
        for raw_prefix in &wh.allowed_url_prefixes {
            if raw_prefix.contains('?') {
                return Err(ConfigError(format!(
                    "invalid webhooks.allowedUrlPrefixes entry `{raw_prefix}`: query strings are not permitted"
                )));
            }
            let parsed = parse_https_url(raw_prefix).map_err(|err| {
                ConfigError(format!(
                    "invalid webhooks.allowedUrlPrefixes entry `{raw_prefix}`: {err}"
                ))
            })?;
            allowed_url_prefixes.push(parsed);
        }
        if wh.require_allowlist && allowed_url_prefixes.is_empty() {
            return Err(ConfigError(
                "webhooks.requireAllowlist requires at least one webhooks.allowedUrlPrefixes entry"
                    .to_owned(),
            ));
        }
        let compiled_webhooks = CompiledWebhookConfig {
            default_ttl_ms: wh.default_ttl_ms,
            min_ttl_ms: wh.min_ttl_ms,
            max_ttl_ms: wh.max_ttl_ms,
            allow_no_expiry: wh.allow_no_expiry,
            max_subscriptions_per_caller: wh.max_subscriptions_per_caller,
            verification_ttl_ms: wh.verification_ttl_ms,
            secret_rotation_grace_ms: wh.secret_rotation_grace_ms,
            allowed_url_prefixes,
            require_allowlist: wh.require_allowlist,
            max_delivery_attempts: wh.max_delivery_attempts,
            suspend_after_failures: wh.suspend_after_failures,
            max_body_bytes: wh.max_body_bytes,
            max_verifications_per_host_per_minute: wh.max_verifications_per_host_per_minute,
        };

        let label_policy = Arc::new(
            LabelPolicy::compile(&config.labels, &config.capabilities, &config.events)
                .map_err(ConfigError)?,
        );

        let mut capabilities = HashMap::new();
        for cap in config.capabilities {
            if capabilities.contains_key(&cap.name) {
                return Err(ConfigError(format!("duplicate capability: {}", cap.name)));
            }
            let input_validator = match &cap.input_schema {
                Some(schema) => Some(compile_schema(schema, &format!("capability {}", cap.name))?),
                None => None,
            };
            capabilities.insert(
                cap.name,
                CompiledCapability {
                    input_schema: cap.input_schema,
                    input_validator,
                    workflow_callable: cap.workflow_callable,
                },
            );
        }

        let mut tools = BTreeMap::new();
        for tool in config.tools {
            if tools.contains_key(&tool.name) {
                return Err(ConfigError(format!("duplicate tool: {}", tool.name)));
            }
            let (input_schema, kind) = match tool.handler {
                ToolKind::Direct { capability } => {
                    if tool.input_schema.is_some() {
                        return Err(ConfigError(format!(
                            "direct tool {} inherits inputSchema from capability {capability}; remove the explicit inputSchema",
                            tool.name
                        )));
                    }
                    let Some(cap) = capabilities.get(&capability) else {
                        return Err(ConfigError(format!(
                            "direct tool {} references unknown capability {capability}",
                            tool.name
                        )));
                    };
                    (
                        cap.input_schema
                            .clone()
                            .unwrap_or_else(default_object_schema),
                        CompiledToolKind::Direct { capability },
                    )
                }
                ToolKind::Workflow { source, typescript } => (
                    tool.input_schema.unwrap_or_else(default_object_schema),
                    CompiledToolKind::Workflow(
                        prepare_workflow(
                            &tool.name,
                            &source,
                            typescript,
                            &config.limits,
                            &label_policy,
                        )
                        .map_err(ConfigError)?,
                    ),
                ),
            };
            let input_validator = compile_schema(&input_schema, &format!("tool {}", tool.name))?;
            let wire = ToolWire {
                name: tool.name.clone(),
                description: tool.description,
                input_schema,
            };
            tools.insert(
                tool.name,
                CompiledTool {
                    wire,
                    input_validator,
                    kind,
                },
            );
        }

        let mut events = BTreeMap::new();
        for ev in config.events {
            if events.contains_key(&ev.name) {
                return Err(ConfigError(format!("duplicate event: {}", ev.name)));
            }
            let payload_validator =
                compile_schema(&ev.payload_schema, &format!("event {} payload", ev.name))?;
            let filter_schema =
                derive_filter_schema(&ev.name, &ev.payload_schema, ev.filterable.as_deref())?;
            let restricted_poll = label_policy.restricted_poll_fields(&ev.name);
            if let Some(explicit) = ev.filterable.as_deref() {
                match &restricted_poll {
                    None if !explicit.is_empty() => {
                        return Err(ConfigError(format!(
                            "event {} cannot expose filterable properties when labels restrict all payload fields",
                            ev.name
                        )));
                    }
                    Some(set) => {
                        for prop in explicit {
                            if set.contains(prop) {
                                return Err(ConfigError(format!(
                                    "event {} filterable property {prop} is restricted by payloadFieldLabels",
                                    ev.name
                                )));
                            }
                        }
                    }
                    None => {}
                }
            }
            let poll_filter_schema =
                strip_restricted_filter_properties(&filter_schema, restricted_poll.as_ref());
            let restricted_wait = label_policy.restricted_wait_filter_fields(&ev.name);
            let wait_filter_schema =
                strip_restricted_filter_properties(&filter_schema, restricted_wait.as_ref());
            let filter_validator =
                compile_schema(&wait_filter_schema, &format!("event {} filter", ev.name))?;
            let poll_filter_validator = compile_schema(
                &poll_filter_schema,
                &format!("event {} poll filter", ev.name),
            )?;
            let delivery = ev.delivery.unwrap_or_else(|| vec![EventDeliveryMode::Poll]);
            if delivery.is_empty() {
                return Err(ConfigError(format!(
                    "event {} delivery must include at least one mode",
                    ev.name
                )));
            }
            let mut seen_modes = BTreeSet::new();
            for mode in &delivery {
                if !seen_modes.insert(*mode) {
                    return Err(ConfigError(format!(
                        "event {} delivery contains duplicate mode",
                        ev.name
                    )));
                }
            }
            let supports_poll = seen_modes.contains(&EventDeliveryMode::Poll);
            let supports_push = seen_modes.contains(&EventDeliveryMode::Push);
            let supports_webhook = seen_modes.contains(&EventDeliveryMode::Webhook);
            let wire = EventWire {
                name: ev.name.clone(),
                title: ev.title,
                description: ev.description.unwrap_or_default(),
                delivery,
                input_schema: poll_filter_schema,
                payload_schema: ev.payload_schema,
            };
            events.insert(
                ev.name,
                CompiledEvent {
                    wire,
                    supports_poll,
                    supports_push,
                    supports_webhook,
                    filter_validator,
                    poll_filter_validator,
                    payload_validator,
                },
            );
        }

        Ok(Self {
            name: config.name,
            version: config.version,
            instructions: config.instructions,
            limits: config.limits,
            label_policy,
            task_ttl_ms: config.task_ttl_ms,
            poll_interval_ms: config.poll_interval_ms,
            claim_lease_ms: config.claim_lease_ms,
            max_event_poll_limit: config.max_event_poll_limit,
            max_event_poll_bytes: config.max_event_poll_bytes,
            max_step_turns: config.max_step_turns,
            max_wake_batch: config.max_wake_batch,
            max_active_steps: config.max_active_steps,
            default_stream_heartbeat_ms: config.default_stream_heartbeat_ms,
            min_stream_heartbeat_ms: config.min_stream_heartbeat_ms,
            max_stream_heartbeat_ms: config.max_stream_heartbeat_ms,
            webhooks: compiled_webhooks,
            tools,
            capabilities,
            events,
            last_now_ms: 0,
            next_step_id: 0,
            pending: HashMap::new(),
            verify_rate: BTreeMap::new(),
            verify_caller_rate: BTreeMap::new(),
        })
    }
}

/// `events/poll` arguments and `waitEvent` filters may only name (filterable) payload properties.
fn derive_filter_schema(
    event: &str,
    payload_schema: &Value,
    filterable: Option<&[String]>,
) -> Result<Value, ConfigError> {
    let properties = payload_schema
        .get("properties")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let selected = match filterable {
        None => properties,
        Some(names) => {
            let mut out = serde_json::Map::new();
            for name in names {
                let Some(schema) = properties.get(name) else {
                    return Err(ConfigError(format!(
                        "event {event} filterable property {name} is not in payloadSchema.properties"
                    )));
                };
                out.insert(name.clone(), schema.clone());
            }
            out
        }
    };
    let mut schema = serde_json::Map::new();
    if let Some(meta) = payload_schema.get("$schema") {
        schema.insert("$schema".to_owned(), meta.clone());
    }
    if let Some(defs) = payload_schema.get("$defs") {
        schema.insert("$defs".to_owned(), defs.clone());
    }
    if let Some(defs) = payload_schema.get("definitions") {
        schema.insert("definitions".to_owned(), defs.clone());
    }
    schema.insert("type".to_owned(), json!("object"));
    schema.insert("properties".to_owned(), Value::Object(selected));
    schema.insert("additionalProperties".to_owned(), json!(false));
    Ok(Value::Object(schema))
}

fn strip_restricted_filter_properties(
    filter_schema: &Value,
    restricted: Option<&BTreeSet<String>>,
) -> Value {
    if restricted.is_some_and(BTreeSet::is_empty) {
        return filter_schema.clone();
    }
    let mut cloned = filter_schema.clone();
    if let Some(props) = cloned.get_mut("properties").and_then(Value::as_object_mut) {
        match restricted {
            None => props.clear(),
            Some(set) => {
                props.retain(|k, _| !set.contains(k));
            }
        }
    }
    cloned
}

fn compile_schema(schema: &Value, context: &str) -> Result<Validator, ConfigError> {
    build_validator(schema)
        .map_err(|err| ConfigError(format!("invalid JSON schema for {context}: {err}")))
}
