use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::labels::LabelConfig;
use crate::mcp::EventDeliveryMode;
use crate::vm::VmLimits;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ToolKind {
    Direct {
        capability: String,
    },
    /// `source` is either one async function expression or a `.workflow.ts` module
    /// (`import type` + `export default async function`); modules always compile as TypeScript.
    Workflow {
        source: String,
        #[serde(default)]
        typescript: bool,
    },
}

pub(super) fn de_some<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

pub(super) fn unwrap_non_null_default<T: Default, E: serde::de::Error>(
    field: Option<Option<T>>,
    name: &'static str,
) -> Result<T, E> {
    match field {
        None => Ok(T::default()),
        Some(Some(v)) => Ok(v),
        Some(None) => Err(E::custom(format!("expected non-null `{name}`"))),
    }
}

impl<'de> Deserialize<'de> for ToolKind {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct RawToolKind {
            kind: String,
            #[serde(default)]
            capability: Option<String>,
            #[serde(default)]
            source: Option<String>,
            #[serde(default, deserialize_with = "de_some")]
            typescript: Option<Option<bool>>,
        }

        let raw = RawToolKind::deserialize(deserializer)?;
        match raw.kind.as_str() {
            "direct" => Ok(Self::Direct {
                capability: raw
                    .capability
                    .ok_or_else(|| serde::de::Error::missing_field("capability"))?,
            }),
            "workflow" => Ok(Self::Workflow {
                source: raw
                    .source
                    .ok_or_else(|| serde::de::Error::missing_field("source"))?,
                typescript: unwrap_non_null_default(raw.typescript, "typescript")?,
            }),
            other => Err(serde::de::Error::unknown_variant(
                other,
                &["direct", "workflow"],
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolConfig {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Workflow tools only; direct tools inherit their capability's `inputSchema`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<Value>,
    pub handler: ToolKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityConfig {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<Value>,
    #[serde(default = "default_true")]
    pub workflow_callable: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub returns_labels: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub return_field_labels: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepts_labels: Vec<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventConfig {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Supported delivery modes (default: `["poll"]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<Vec<EventDeliveryMode>>,
    #[serde(default = "default_object_schema")]
    pub payload_schema: Value,
    /// Payload properties usable in event subscription arguments and `waitEvent` filters (default: all).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filterable: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub payload_field_labels: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepts_labels: Vec<String>,
}

/// Policy and bounds for SEP-3415 webhook delivery (`events/subscribe`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookConfig {
    #[serde(default = "default_webhook_ttl_ms")]
    pub default_ttl_ms: u64,
    #[serde(default = "default_min_webhook_ttl_ms")]
    pub min_ttl_ms: u64,
    #[serde(default = "default_max_webhook_ttl_ms")]
    pub max_ttl_ms: u64,
    #[serde(default)]
    pub allow_no_expiry: bool,
    #[serde(default = "default_max_subscriptions_per_caller")]
    pub max_subscriptions_per_caller: usize,
    #[serde(default = "default_verification_ttl_ms")]
    pub verification_ttl_ms: u64,
    #[serde(default = "default_secret_rotation_grace_ms")]
    pub secret_rotation_grace_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_url_prefixes: Vec<String>,
    #[serde(default)]
    pub require_allowlist: bool,
    #[serde(default = "default_webhook_max_attempts")]
    pub max_delivery_attempts: u32,
    #[serde(default = "default_webhook_suspend_after_failures")]
    pub suspend_after_failures: u32,
    #[serde(default = "default_webhook_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default = "default_webhook_max_verifications_per_host_per_minute")]
    pub max_verifications_per_host_per_minute: u32,
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            default_ttl_ms: default_webhook_ttl_ms(),
            min_ttl_ms: default_min_webhook_ttl_ms(),
            max_ttl_ms: default_max_webhook_ttl_ms(),
            allow_no_expiry: false,
            max_subscriptions_per_caller: default_max_subscriptions_per_caller(),
            verification_ttl_ms: default_verification_ttl_ms(),
            secret_rotation_grace_ms: default_secret_rotation_grace_ms(),
            allowed_url_prefixes: Vec::new(),
            require_allowlist: false,
            max_delivery_attempts: default_webhook_max_attempts(),
            suspend_after_failures: default_webhook_suspend_after_failures(),
            max_body_bytes: default_webhook_max_body_bytes(),
            max_verifications_per_host_per_minute:
                default_webhook_max_verifications_per_host_per_minute(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerConfig {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, LabelConfig>,
    #[serde(default)]
    pub tools: Vec<ToolConfig>,
    #[serde(default)]
    pub capabilities: Vec<CapabilityConfig>,
    #[serde(default)]
    pub events: Vec<EventConfig>,
    #[serde(default)]
    pub limits: VmLimits,
    #[serde(default = "default_task_ttl_ms")]
    pub task_ttl_ms: Option<u64>,
    #[serde(default = "default_poll_interval_ms")]
    pub poll_interval_ms: Option<u64>,
    #[serde(default = "default_claim_lease_ms")]
    pub claim_lease_ms: u64,
    #[serde(default = "default_max_event_poll_limit")]
    pub max_event_poll_limit: usize,
    #[serde(default = "default_max_event_poll_bytes")]
    pub max_event_poll_bytes: usize,
    #[serde(default = "default_max_step_turns")]
    pub max_step_turns: u32,
    #[serde(default = "default_max_wake_batch")]
    pub max_wake_batch: usize,
    #[serde(default = "default_max_active_steps")]
    pub max_active_steps: usize,
    #[serde(default = "default_stream_heartbeat_ms")]
    pub default_stream_heartbeat_ms: u64,
    #[serde(default = "default_min_stream_heartbeat_ms")]
    pub min_stream_heartbeat_ms: u64,
    #[serde(default = "default_max_stream_heartbeat_ms")]
    pub max_stream_heartbeat_ms: u64,
    #[serde(default)]
    pub webhooks: WebhookConfig,
}

pub(super) fn default_object_schema() -> Value {
    json!({ "type": "object", "properties": {} })
}

fn default_task_ttl_ms() -> Option<u64> {
    Some(3_600_000)
}

fn default_poll_interval_ms() -> Option<u64> {
    Some(1_000)
}

fn default_claim_lease_ms() -> u64 {
    30_000
}

fn default_max_event_poll_limit() -> usize {
    100
}

fn default_max_event_poll_bytes() -> usize {
    1024 * 1024
}

fn default_max_step_turns() -> u32 {
    64
}

fn default_max_wake_batch() -> usize {
    16
}

fn default_max_active_steps() -> usize {
    64
}

fn default_stream_heartbeat_ms() -> u64 {
    30_000
}

fn default_min_stream_heartbeat_ms() -> u64 {
    1_000
}

fn default_max_stream_heartbeat_ms() -> u64 {
    60_000
}

fn default_webhook_ttl_ms() -> u64 {
    3_600_000
}

fn default_min_webhook_ttl_ms() -> u64 {
    60_000
}

fn default_max_webhook_ttl_ms() -> u64 {
    86_400_000
}

fn default_max_subscriptions_per_caller() -> usize {
    64
}

fn default_verification_ttl_ms() -> u64 {
    86_400_000
}

fn default_secret_rotation_grace_ms() -> u64 {
    300_000
}

fn default_webhook_max_attempts() -> u32 {
    4
}

fn default_webhook_suspend_after_failures() -> u32 {
    10
}

fn default_webhook_max_body_bytes() -> usize {
    256 * 1024
}

fn default_webhook_max_verifications_per_host_per_minute() -> u32 {
    10
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}
