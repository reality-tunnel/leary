use std::collections::{BTreeMap, BTreeSet};

use psychoscript::{Decision, DecisionKind, Failure, HostValue, Labels, Verdict};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::engine::{CapabilityConfig, EventConfig};

pub(crate) const REDACTED: &str = "[REDACTED]";
pub(crate) const LABEL_VIOLATION_KIND: &str = "LabelViolation";
pub(crate) const LABEL_OUTPUT_VIOLATION_KIND: &str = "LabelOutputViolation";

const MAX_LABEL_NAME_BYTES: usize = 64;
const MAX_FIELD_PATH_SEGMENTS: usize = 32;
const MAX_WALK_DEPTH: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlFlowPolicy {
    #[default]
    Deny,
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputLabelAction {
    #[default]
    Deny,
    Redact,
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkLabelAction {
    #[default]
    Deny,
    Allow,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LabelConfig {
    #[serde(default)]
    pub control_flow: ControlFlowPolicy,
    #[serde(default)]
    pub on_tool_return: OutputLabelAction,
    #[serde(default)]
    pub on_elicit: OutputLabelAction,
    #[serde(default)]
    pub on_emit_event: SinkLabelAction,
    #[serde(default)]
    pub on_capability_call: SinkLabelAction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PathSegment {
    Key(String),
    Wildcard,
}

#[derive(Debug, Clone)]
pub(crate) struct FieldPathRule {
    segments: Vec<PathSegment>,
    labels: Labels,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct CapabilityLabelPolicy {
    pub(crate) returns: Labels,
    pub(crate) return_fields: Vec<FieldPathRule>,
    pub(crate) accepts: BTreeSet<String>,
}

impl CapabilityLabelPolicy {
    pub(crate) fn has_return_labels(&self) -> bool {
        !self.returns.is_empty() || !self.return_fields.is_empty()
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct EventLabelPolicy {
    pub(crate) payload_fields: Vec<FieldPathRule>,
    pub(crate) accepts: BTreeSet<String>,
}

impl EventLabelPolicy {
    pub(crate) fn has_payload_labels(&self) -> bool {
        !self.payload_fields.is_empty()
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct LabelPolicy {
    labels: BTreeMap<String, LabelConfig>,
    capabilities: BTreeMap<String, CapabilityLabelPolicy>,
    events: BTreeMap<String, EventLabelPolicy>,
    policy_hash: String,
    empty_accepts: BTreeSet<String>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum SinkMode<'a> {
    ToolReturn,
    ElicitMessage,
    ElicitSchema,
    CapabilityCall { accepts: &'a BTreeSet<String> },
    EmitEvent { accepts: &'a BTreeSet<String> },
    WaitEventFilter { accepts: &'a BTreeSet<String> },
    WaitEventName,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EnforceError {
    Denied,
    SizeLimit,
    DepthLimit,
}

impl LabelPolicy {
    pub(crate) fn compile(
        labels: &BTreeMap<String, LabelConfig>,
        capabilities: &[CapabilityConfig],
        events: &[EventConfig],
    ) -> Result<Self, String> {
        for name in labels.keys() {
            validate_label_name(name)?;
        }

        let mut compiled_caps = BTreeMap::new();
        for cap in capabilities {
            validate_label_refs(
                labels,
                &cap.returns_labels,
                &format!("capability {} returnsLabels", cap.name),
            )?;
            validate_label_refs(
                labels,
                &cap.accepts_labels,
                &format!("capability {} acceptsLabels", cap.name),
            )?;
            let return_fields = compile_field_rules(
                labels,
                &cap.return_field_labels,
                &format!("capability {} returnFieldLabels", cap.name),
            )?;
            let returns = Labels::new(cap.returns_labels.iter().map(String::as_str));
            let accepts: BTreeSet<String> = cap.accepts_labels.iter().cloned().collect();
            if !returns.is_empty() || !return_fields.is_empty() || !accepts.is_empty() {
                compiled_caps.insert(
                    cap.name.clone(),
                    CapabilityLabelPolicy {
                        returns,
                        return_fields,
                        accepts,
                    },
                );
            }
        }

        let mut compiled_events = BTreeMap::new();
        for ev in events {
            validate_label_refs(
                labels,
                &ev.accepts_labels,
                &format!("event {} acceptsLabels", ev.name),
            )?;
            let payload_fields = compile_field_rules(
                labels,
                &ev.payload_field_labels,
                &format!("event {} payloadFieldLabels", ev.name),
            )?;
            let accepts: BTreeSet<String> = ev.accepts_labels.iter().cloned().collect();
            if !payload_fields.is_empty() || !accepts.is_empty() {
                compiled_events.insert(
                    ev.name.clone(),
                    EventLabelPolicy {
                        payload_fields,
                        accepts,
                    },
                );
            }
        }

        let policy_hash = if labels.is_empty() {
            String::new()
        } else {
            compute_policy_hash(labels, &compiled_caps, &compiled_events)
        };

        Ok(Self {
            labels: labels.clone(),
            capabilities: compiled_caps,
            events: compiled_events,
            policy_hash,
            empty_accepts: BTreeSet::new(),
        })
    }

    pub(crate) fn is_enabled(&self) -> bool {
        !self.labels.is_empty()
    }

    pub(crate) fn policy_hash(&self) -> &str {
        &self.policy_hash
    }

    pub(crate) fn capability(&self, name: &str) -> Option<&CapabilityLabelPolicy> {
        self.capabilities.get(name)
    }

    pub(crate) fn event(&self, name: &str) -> Option<&EventLabelPolicy> {
        self.events.get(name)
    }

    pub(crate) fn capability_accepts(&self, name: &str) -> &BTreeSet<String> {
        self.capabilities
            .get(name)
            .map_or(&self.empty_accepts, |c| &c.accepts)
    }

    pub(crate) fn event_accepts(&self, name: &str) -> &BTreeSet<String> {
        self.events
            .get(name)
            .map_or(&self.empty_accepts, |e| &e.accepts)
    }

    pub(crate) fn empty_accepts(&self) -> &BTreeSet<String> {
        &self.empty_accepts
    }

    /// Top-level payload fields of `event_name` whose labels disallow plain `events/poll` exposure.
    /// Returns `None` when a root wildcard restricts every top-level field.
    pub(crate) fn restricted_poll_fields(&self, event_name: &str) -> Option<BTreeSet<String>> {
        let mut restricted = BTreeSet::new();
        let Some(ev) = self.events.get(event_name) else {
            return Some(restricted);
        };
        for rule in &ev.payload_fields {
            if self.action_for_labels(&rule.labels, SinkMode::ToolReturn)
                == OutputLabelAction::Allow
            {
                continue;
            }
            match rule.segments.first() {
                Some(PathSegment::Wildcard) => return None,
                Some(PathSegment::Key(key)) => {
                    restricted.insert(key.clone());
                }
                None => {}
            }
        }
        Some(restricted)
    }

    /// Runtime hook for Psychoscript control-flow and label-dropping decisions.
    pub(crate) fn check_decision(&self, decision: &Decision<'_>) -> Result<Verdict, Failure> {
        if decision.kind == DecisionKind::Result {
            return Ok(Verdict::Abort(Failure::new(
                LABEL_OUTPUT_VIOLATION_KIND,
                "workflow output blocked by label policy",
            )));
        }
        for label in decision.labels {
            let allowed = self
                .labels
                .get(label.as_str())
                .is_some_and(|cfg| cfg.control_flow == ControlFlowPolicy::Allow);
            if !allowed {
                return Ok(Verdict::Abort(Failure::new(
                    LABEL_VIOLATION_KIND,
                    "workflow blocked by label policy",
                )));
            }
        }
        Ok(Verdict::Allow)
    }

    pub(crate) fn label_capability_return(
        &self,
        capability: &str,
        value: &Value,
    ) -> Result<HostValue, String> {
        match self.capabilities.get(capability) {
            Some(cap) if cap.has_return_labels() => {
                json_to_labeled_host(value, &cap.returns, &cap.return_fields)
            }
            _ => json_to_labeled_host(value, &Labels::default(), &[]),
        }
    }

    pub(crate) fn label_event_record(
        &self,
        event_name: &str,
        record_json: &Value,
    ) -> Result<HostValue, String> {
        let Some(ev) = self.events.get(event_name) else {
            return json_to_labeled_host(record_json, &Labels::default(), &[]);
        };
        if !ev.has_payload_labels() {
            return json_to_labeled_host(record_json, &Labels::default(), &[]);
        }
        let Some(obj) = record_json.as_object() else {
            return json_to_labeled_host(record_json, &Labels::default(), &[]);
        };
        let mut fields = Vec::with_capacity(obj.len());
        for (k, v) in obj {
            let hv = if k == "data" {
                json_to_labeled_host(v, &Labels::default(), &ev.payload_fields)?
            } else {
                json_to_labeled_host(v, &Labels::default(), &[])?
            };
            fields.push((k.as_str().into(), hv));
        }
        Ok(HostValue::Object(fields))
    }

    pub(crate) fn enforce_host_value(
        &self,
        value: &HostValue,
        mode: SinkMode<'_>,
        max_bytes: usize,
    ) -> Result<Value, EnforceError> {
        let mut budget = ByteBudget::new(max_bytes);
        let converted = self
            .convert_host_node(value, mode, 0, &mut budget)?
            .unwrap_or(Value::Null);
        let encoded_len = serde_json::to_vec(&converted)
            .map(|v| v.len())
            .unwrap_or(usize::MAX);
        if encoded_len > max_bytes {
            return Err(EnforceError::SizeLimit);
        }
        Ok(converted)
    }

    /// Applies `ToolReturn` label enforcement to a plain JSON payload (used by direct tools and
    /// `events/poll` where values do not enter the Psychoscript VM).
    pub(crate) fn enforce_json_tool_return(
        &self,
        value: &Value,
        whole_labels: &Labels,
        field_rules: &[FieldPathRule],
        max_bytes: usize,
    ) -> Result<Value, EnforceError> {
        let host_val = json_to_labeled_host(value, whole_labels, field_rules)
            .map_err(|_| EnforceError::DepthLimit)?;
        self.enforce_host_value(&host_val, SinkMode::ToolReturn, max_bytes)
    }

    fn action_for_label(&self, label: &str, mode: SinkMode<'_>) -> OutputLabelAction {
        let Some(cfg) = self.labels.get(label) else {
            return OutputLabelAction::Deny;
        };
        match mode {
            SinkMode::ToolReturn => cfg.on_tool_return,
            SinkMode::ElicitMessage => cfg.on_elicit,
            SinkMode::ElicitSchema => OutputLabelAction::Deny,
            SinkMode::CapabilityCall { accepts } => {
                if cfg.on_capability_call == SinkLabelAction::Allow || accepts.contains(label) {
                    OutputLabelAction::Allow
                } else {
                    OutputLabelAction::Deny
                }
            }
            SinkMode::EmitEvent { accepts } => {
                if cfg.on_emit_event == SinkLabelAction::Allow || accepts.contains(label) {
                    OutputLabelAction::Allow
                } else {
                    OutputLabelAction::Deny
                }
            }
            SinkMode::WaitEventFilter { accepts } => {
                if cfg.control_flow == ControlFlowPolicy::Allow
                    && (cfg.on_emit_event == SinkLabelAction::Allow || accepts.contains(label))
                {
                    OutputLabelAction::Allow
                } else {
                    OutputLabelAction::Deny
                }
            }
            SinkMode::WaitEventName => {
                if cfg.on_tool_return == OutputLabelAction::Allow
                    && cfg.on_emit_event == SinkLabelAction::Allow
                {
                    OutputLabelAction::Allow
                } else {
                    OutputLabelAction::Deny
                }
            }
        }
    }

    fn action_for_labels(&self, labels: &Labels, mode: SinkMode<'_>) -> OutputLabelAction {
        let mut strictest = OutputLabelAction::Allow;
        for label in labels {
            match self.action_for_label(label.as_str(), mode) {
                OutputLabelAction::Deny => return OutputLabelAction::Deny,
                OutputLabelAction::Redact => strictest = OutputLabelAction::Redact,
                OutputLabelAction::Allow => {}
            }
        }
        strictest
    }

    fn convert_host_node(
        &self,
        value: &HostValue,
        mode: SinkMode<'_>,
        depth: usize,
        budget: &mut ByteBudget,
    ) -> Result<Option<Value>, EnforceError> {
        if depth > MAX_WALK_DEPTH {
            return Err(EnforceError::DepthLimit);
        }
        match value {
            HostValue::Labeled(lv) => {
                let all = value.all_labels();
                if self.action_for_labels(&all, mode) == OutputLabelAction::Deny {
                    return Err(EnforceError::Denied);
                }
                match self.action_for_labels(lv.labels(), mode) {
                    OutputLabelAction::Deny => Err(EnforceError::Denied),
                    OutputLabelAction::Allow => {
                        self.convert_host_node(lv.value(), mode, depth + 1, budget)
                    }
                    OutputLabelAction::Redact => {
                        if matches!(lv.value(), HostValue::String(_))
                            && let Some(pieces) = lv.pieces()
                        {
                            let mut covered = Labels::default();
                            for (_, opt_labels) in &pieces {
                                if let Some(lbls) = opt_labels {
                                    covered = covered.union(lbls);
                                }
                            }
                            let all_redact_covered = lv.labels().iter().all(|l| {
                                self.action_for_label(l.as_str(), mode) != OutputLabelAction::Redact
                                    || covered.contains(l.as_str())
                            });
                            if all_redact_covered {
                                let mut out = String::new();
                                for (text, opt_labels) in pieces {
                                    match opt_labels.map_or(OutputLabelAction::Allow, |lbls| {
                                        self.action_for_labels(lbls, mode)
                                    }) {
                                        OutputLabelAction::Deny => {
                                            return Err(EnforceError::Denied);
                                        }
                                        OutputLabelAction::Redact => {
                                            budget.charge(REDACTED.len())?;
                                            out.push_str(REDACTED);
                                        }
                                        OutputLabelAction::Allow => {
                                            let slice = text.to_string_lossy();
                                            budget.charge(slice.len())?;
                                            out.push_str(&slice);
                                        }
                                    }
                                }
                                budget.charge(2)?;
                                return Ok(Some(Value::String(out)));
                            }
                        }
                        budget.charge(REDACTED.len() + 2)?;
                        Ok(Some(Value::String(REDACTED.to_owned())))
                    }
                }
            }
            HostValue::Undefined
            | HostValue::Function(_)
            | HostValue::Durable(_)
            | HostValue::Namespace(_)
            | HostValue::FunctionMarker
            | HostValue::Interrupt => Ok(None),
            HostValue::Null => {
                budget.charge(4)?;
                Ok(Some(Value::Null))
            }
            HostValue::Bool(b) => {
                budget.charge(if *b { 4 } else { 5 })?;
                Ok(Some(Value::Bool(*b)))
            }
            HostValue::Number(n) => {
                budget.charge(1)?;
                let v = if n.fract() == 0.0 && n.abs() < 9.0e15 {
                    Value::from(*n as i64)
                } else {
                    serde_json::Number::from_f64(*n).map_or(Value::Null, Value::Number)
                };
                Ok(Some(v))
            }
            HostValue::String(s) => {
                let owned = s.to_string_lossy().into_owned();
                budget.charge(owned.len() + 2)?;
                Ok(Some(Value::String(owned)))
            }
            HostValue::Array(items) => {
                budget.charge(2)?;
                let mut out = Vec::with_capacity(items.len());
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        budget.charge(1)?;
                    }
                    let v = match item {
                        Some(elem) => self
                            .convert_host_node(elem, mode, depth + 1, budget)?
                            .unwrap_or(Value::Null),
                        None => {
                            budget.charge(4)?;
                            Value::Null
                        }
                    };
                    out.push(v);
                }
                Ok(Some(Value::Array(out)))
            }
            HostValue::Set(items) => {
                budget.charge(2)?;
                let mut out = Vec::with_capacity(items.len());
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        budget.charge(1)?;
                    }
                    let v = self
                        .convert_host_node(item, mode, depth + 1, budget)?
                        .unwrap_or(Value::Null);
                    out.push(v);
                }
                Ok(Some(Value::Array(out)))
            }
            HostValue::Object(fields) => {
                budget.charge(2)?;
                let mut out = Map::new();
                for (k, v) in fields {
                    if let Some(json_v) = self.convert_host_node(v, mode, depth + 1, budget)? {
                        let key = k.to_string_lossy().into_owned();
                        budget.charge(key.len() + 3)?;
                        out.insert(key, json_v);
                    }
                }
                Ok(Some(Value::Object(out)))
            }
            HostValue::Map(entries) => {
                for (k, v) in entries {
                    self.check_no_deny(k, mode)?;
                    self.check_no_deny(v, mode)?;
                }
                budget.charge(2)?;
                Ok(Some(json!({})))
            }
            HostValue::Error(e) | HostValue::Located(e) => {
                if let Some(cause) = &e.cause {
                    self.check_no_deny(cause, mode)?;
                }
                for (_, v) in &e.fields {
                    self.check_no_deny(v, mode)?;
                }
                let name = e.name.to_string_lossy().into_owned();
                let message = e.message.to_string_lossy().into_owned();
                budget.charge(name.len() + message.len() + 24)?;
                Ok(Some(json!({ "name": name, "message": message })))
            }
            other => {
                self.check_no_deny(other, mode)?;
                let Some(json_val) = other.to_json() else {
                    return Err(EnforceError::Denied);
                };
                let len = serde_json::to_vec(&json_val)
                    .map(|b| b.len())
                    .unwrap_or(usize::MAX);
                budget.charge(len)?;
                Ok(Some(json_val))
            }
        }
    }

    fn check_no_deny(&self, value: &HostValue, mode: SinkMode<'_>) -> Result<(), EnforceError> {
        let all = value.all_labels();
        if self.action_for_labels(&all, mode) == OutputLabelAction::Deny {
            return Err(EnforceError::Denied);
        }
        Ok(())
    }
}

struct ByteBudget {
    used: usize,
    limit: usize,
}

impl ByteBudget {
    fn new(limit: usize) -> Self {
        Self { used: 0, limit }
    }

    fn charge(&mut self, bytes: usize) -> Result<(), EnforceError> {
        self.used = self.used.saturating_add(bytes);
        if self.used > self.limit {
            return Err(EnforceError::SizeLimit);
        }
        Ok(())
    }
}

fn validate_label_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_LABEL_NAME_BYTES {
        return Err(format!(
            "label name must be 1..={MAX_LABEL_NAME_BYTES} bytes"
        ));
    }
    if name.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!(
            "label name `{name}` must not contain control characters or whitespace"
        ));
    }
    Ok(())
}

fn validate_label_refs(
    declared: &BTreeMap<String, LabelConfig>,
    refs: &[String],
    context: &str,
) -> Result<(), String> {
    for name in refs {
        if !declared.contains_key(name) {
            return Err(format!("{context} references undeclared label `{name}`"));
        }
    }
    Ok(())
}

fn compile_field_rules(
    declared: &BTreeMap<String, LabelConfig>,
    raw: &BTreeMap<String, Vec<String>>,
    context: &str,
) -> Result<Vec<FieldPathRule>, String> {
    let mut rules = Vec::with_capacity(raw.len());
    for (path, label_names) in raw {
        if label_names.is_empty() {
            return Err(format!(
                "{context} path `{path}` must specify at least one label"
            ));
        }
        validate_label_refs(declared, label_names, &format!("{context} path `{path}`"))?;
        let segments = parse_field_path(path, context)?;
        rules.push(FieldPathRule {
            segments,
            labels: Labels::new(label_names.iter().map(String::as_str)),
        });
    }
    Ok(rules)
}

fn parse_field_path(path: &str, context: &str) -> Result<Vec<PathSegment>, String> {
    if path.is_empty() {
        return Err(format!("{context} path must not be empty"));
    }
    let mut segments = Vec::new();
    for raw in path.split('.') {
        if raw.is_empty() {
            return Err(format!("{context} path `{path}` contains an empty segment"));
        }
        if raw == "*" {
            segments.push(PathSegment::Wildcard);
        } else {
            segments.push(PathSegment::Key(raw.to_owned()));
        }
    }
    if segments.len() > MAX_FIELD_PATH_SEGMENTS {
        return Err(format!(
            "{context} path `{path}` exceeds max depth {MAX_FIELD_PATH_SEGMENTS}"
        ));
    }
    Ok(segments)
}

fn compute_policy_hash(
    labels: &BTreeMap<String, LabelConfig>,
    capabilities: &BTreeMap<String, CapabilityLabelPolicy>,
    events: &BTreeMap<String, EventLabelPolicy>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"leary:labels:v1:");
    for (name, cfg) in labels {
        hasher.update(name.len().to_le_bytes());
        hasher.update(name.as_bytes());
        hasher.update(serde_json::to_vec(cfg).unwrap_or_default().as_slice());
    }
    hasher.update(b":caps:");
    for (name, cap) in capabilities {
        hasher.update(name.len().to_le_bytes());
        hasher.update(name.as_bytes());
        hash_labels(&mut hasher, &cap.returns);
        hash_field_rules(&mut hasher, &cap.return_fields);
        hasher.update(cap.accepts.len().to_le_bytes());
        for a in &cap.accepts {
            hasher.update(a.len().to_le_bytes());
            hasher.update(a.as_bytes());
        }
    }
    hasher.update(b":events:");
    for (name, ev) in events {
        hasher.update(name.len().to_le_bytes());
        hasher.update(name.as_bytes());
        hash_field_rules(&mut hasher, &ev.payload_fields);
        hasher.update(ev.accepts.len().to_le_bytes());
        for a in &ev.accepts {
            hasher.update(a.len().to_le_bytes());
            hasher.update(a.as_bytes());
        }
    }
    hex::encode(hasher.finalize())
}

fn hash_labels(hasher: &mut Sha256, labels: &Labels) {
    hasher.update(labels.len().to_le_bytes());
    for l in labels {
        let s = l.as_str();
        hasher.update(s.len().to_le_bytes());
        hasher.update(s.as_bytes());
    }
}

fn hash_field_rules(hasher: &mut Sha256, rules: &[FieldPathRule]) {
    hasher.update(rules.len().to_le_bytes());
    for rule in rules {
        hasher.update(rule.segments.len().to_le_bytes());
        for seg in &rule.segments {
            match seg {
                PathSegment::Wildcard => hasher.update([0u8]),
                PathSegment::Key(k) => {
                    hasher.update([1u8]);
                    hasher.update(k.len().to_le_bytes());
                    hasher.update(k.as_bytes());
                }
            }
        }
        hash_labels(hasher, &rule.labels);
    }
}

fn json_to_labeled_host(
    value: &Value,
    whole_labels: &Labels,
    field_rules: &[FieldPathRule],
) -> Result<HostValue, String> {
    let active: Vec<(&[PathSegment], &Labels)> = field_rules
        .iter()
        .map(|r| (r.segments.as_slice(), &r.labels))
        .collect();
    let hv = json_node_to_host(value, &active, 0)?;
    Ok(hv.labeled(whole_labels.clone()))
}

fn json_node_to_host(
    value: &Value,
    active: &[(&[PathSegment], &Labels)],
    depth: usize,
) -> Result<HostValue, String> {
    if depth > MAX_WALK_DEPTH {
        return Err("value exceeded maximum nesting depth".to_owned());
    }
    let mut matched = Labels::default();
    for (segs, lbls) in active {
        if segs.is_empty() {
            matched = matched.union(lbls);
        }
    }

    let raw = match value {
        Value::Null => HostValue::Null,
        Value::Bool(b) => HostValue::Bool(*b),
        Value::Number(n) => HostValue::Number(n.as_f64().unwrap_or(f64::NAN)),
        Value::String(s) => HostValue::String(s.as_str().into()),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let idx_str = idx.to_string();
                let next: Vec<(&[PathSegment], &Labels)> = active
                    .iter()
                    .filter_map(|(segs, lbls)| match segs.split_first() {
                        Some((PathSegment::Wildcard, rest)) => Some((rest, *lbls)),
                        Some((PathSegment::Key(k), rest)) if k == &idx_str => Some((rest, *lbls)),
                        _ => None,
                    })
                    .collect();
                out.push(Some(json_node_to_host(item, &next, depth + 1)?));
            }
            HostValue::Array(out)
        }
        Value::Object(map) => {
            let mut fields = Vec::with_capacity(map.len());
            for (k, v) in map {
                let next: Vec<(&[PathSegment], &Labels)> = active
                    .iter()
                    .filter_map(|(segs, lbls)| match segs.split_first() {
                        Some((PathSegment::Wildcard, rest)) => Some((rest, *lbls)),
                        Some((PathSegment::Key(seg), rest)) if seg == k => Some((rest, *lbls)),
                        _ => None,
                    })
                    .collect();
                fields.push((k.as_str().into(), json_node_to_host(v, &next, depth + 1)?));
            }
            HostValue::Object(fields)
        }
    };
    Ok(raw.labeled(matched))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_labels() -> BTreeMap<String, LabelConfig> {
        let mut labels = BTreeMap::new();
        labels.insert("secret".to_owned(), LabelConfig::default());
        labels.insert(
            "pii".to_owned(),
            LabelConfig {
                control_flow: ControlFlowPolicy::Allow,
                on_tool_return: OutputLabelAction::Redact,
                on_elicit: OutputLabelAction::Redact,
                on_emit_event: SinkLabelAction::Deny,
                on_capability_call: SinkLabelAction::Deny,
            },
        );
        labels
    }

    #[test]
    fn validates_label_names_references_and_field_paths() {
        let mut bad_name = BTreeMap::new();
        bad_name.insert("bad label".to_owned(), LabelConfig::default());
        assert!(LabelPolicy::compile(&bad_name, &[], &[]).is_err());

        let labels = sample_labels();
        let bad_cap = CapabilityConfig {
            name: "fetch".to_owned(),
            input_schema: None,
            workflow_callable: true,
            returns_labels: vec!["typo".to_owned()],
            return_field_labels: BTreeMap::new(),
            accepts_labels: Vec::new(),
        };
        assert!(
            LabelPolicy::compile(&labels, &[bad_cap], &[])
                .err()
                .is_some_and(|e| e.contains("undeclared label `typo`"))
        );

        for bad_path in ["", ".email", "email.", "a..b"] {
            let mut fields = BTreeMap::new();
            fields.insert(bad_path.to_owned(), vec!["pii".to_owned()]);
            let cap = CapabilityConfig {
                name: "fetch".to_owned(),
                input_schema: None,
                workflow_callable: true,
                returns_labels: Vec::new(),
                return_field_labels: fields,
                accepts_labels: Vec::new(),
            };
            assert!(
                LabelPolicy::compile(&labels, &[cap], &[]).is_err(),
                "expected `{bad_path}` to fail"
            );
        }
    }

    #[test]
    fn enforces_field_wildcards_redaction_and_strictest_precedence() -> Result<(), String> {
        let labels = sample_labels();
        let mut fields = BTreeMap::new();
        fields.insert("email".to_owned(), vec!["pii".to_owned()]);
        fields.insert("contacts.*.phone".to_owned(), vec!["pii".to_owned()]);
        fields.insert("nested.token".to_owned(), vec!["secret".to_owned()]);
        let cap = CapabilityConfig {
            name: "get_customer".to_owned(),
            input_schema: None,
            workflow_callable: true,
            returns_labels: Vec::new(),
            return_field_labels: fields,
            accepts_labels: Vec::new(),
        };
        let policy = LabelPolicy::compile(&labels, &[cap], &[])?;

        let raw = json!({
            "id": "cust_1",
            "email": "alice@example.com",
            "contacts": [{ "phone": "555-0100", "kind": "work" }],
        });
        let hv = policy.label_capability_return("get_customer", &raw)?;
        let redacted = policy.enforce_host_value(&hv, SinkMode::ToolReturn, 4096);
        assert_eq!(
            redacted,
            Ok(json!({
                "id": "cust_1",
                "email": "[REDACTED]",
                "contacts": [{ "phone": "[REDACTED]", "kind": "work" }],
            }))
        );

        let with_secret = json!({
            "email": "alice@example.com",
            "nested": { "token": "sk_live_123" },
        });
        let hv_secret = policy.label_capability_return("get_customer", &with_secret)?;
        assert_eq!(
            policy.enforce_host_value(&hv_secret, SinkMode::ToolReturn, 4096),
            Err(EnforceError::Denied)
        );
        Ok(())
    }
}
