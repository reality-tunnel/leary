use std::sync::{Arc, Mutex};

use psychoscript::{
    Compiled, Data, DiagnosticKind, HostValue, Limits, ProgramOptions, Runtime, Session,
    from_bytes, to_bytes,
};
use serde_json::{Value, json};

use super::labels::{
    LabelBridge, arm_bridge, finish_labeled_call, make_labeled_runtime, new_label_bridge,
};
use super::{PreparedWorkflow, VmError, VmLimits, VmTurn};
use crate::labels::{LABEL_OUTPUT_VIOLATION_KIND, LABEL_VIOLATION_KIND, LabelPolicy};

pub(super) const SNAPSHOT_FORMAT_PLAIN: u64 = 4;
pub(super) const SNAPSHOT_FORMAT_LABELED: u64 = 8;

pub(crate) struct WorkflowSession {
    pub(super) session: Session,
    max_snapshot_bytes: usize,
    bridge: Option<Arc<Mutex<LabelBridge>>>,
}

impl WorkflowSession {
    pub(crate) fn start(
        prepared: &PreparedWorkflow,
        input: &Value,
        limits: &VmLimits,
        policy: &Arc<LabelPolicy>,
    ) -> Result<(Self, VmTurn), VmError> {
        if prepared.labels_enabled != policy.is_enabled() {
            return Err(VmError::Compile("workflow label mode mismatch".to_owned()));
        }
        if policy.is_enabled() {
            let bridge = new_label_bridge();
            let rt = make_labeled_runtime(limits, Arc::clone(policy), Arc::clone(&bridge));
            let (mut session, boot) = rt.session(&prepared.compiled, &ProgramOptions::new());
            if let Err(diag) = boot.json() {
                return Err(classify_diagnostic(&diag, true));
            }
            arm_bridge(&bridge, None)?;
            let outcome = session.call("start", &[Data::from_json(input)]);
            let turn = finish_labeled_call(&bridge, outcome)?;
            return Ok((
                Self {
                    session,
                    max_snapshot_bytes: limits.max_snapshot_bytes,
                    bridge: Some(bridge),
                },
                turn,
            ));
        }

        let rt = make_runtime(limits);
        let (mut session, boot) = rt.session(&prepared.compiled, &ProgramOptions::new());
        if let Err(diag) = boot.json() {
            return Err(classify_diagnostic(&diag, true));
        }
        let outcome = session.call("start", &[Data::from_json(input)]);
        let turn = parse_turn(outcome)?;
        Ok((
            Self {
                session,
                max_snapshot_bytes: limits.max_snapshot_bytes,
                bridge: None,
            },
            turn,
        ))
    }

    pub(crate) fn resume(&mut self, ok: bool, value: &Value) -> Result<VmTurn, VmError> {
        if self.bridge.is_some() {
            return self.resume_host(ok, HostValue::from_json(value));
        }
        let outcome = self
            .session
            .call("resume", &[Data::Bool(ok), Data::from_json(value)]);
        parse_turn(outcome)
    }

    pub(crate) fn resume_host(&mut self, ok: bool, value: HostValue) -> Result<VmTurn, VmError> {
        let Some(bridge) = self.bridge.as_ref().map(Arc::clone) else {
            let json_val = value
                .to_json()
                .ok_or_else(|| VmError::Runtime("unexpected labeled value".to_owned()))?;
            return self.resume(ok, &json_val);
        };
        arm_bridge(&bridge, Some(value))?;
        let outcome = self.session.call("resume", &[Data::Bool(ok)]);
        finish_labeled_call(&bridge, outcome)
    }

    pub(crate) fn save(&self) -> Result<Vec<u8>, VmError> {
        let snapshot = self
            .session
            .save()
            .map_err(|err| VmError::Snapshot(err.to_string()))?;
        let bytes = to_bytes(&snapshot);
        if bytes.len() > self.max_snapshot_bytes {
            return Err(VmError::SnapshotTooLarge {
                bytes: bytes.len(),
                max: self.max_snapshot_bytes,
            });
        }
        Ok(bytes)
    }

    pub(crate) fn restore(
        bytes: &[u8],
        prepared: &PreparedWorkflow,
        limits: &VmLimits,
        policy: &Arc<LabelPolicy>,
    ) -> Result<Self, VmError> {
        if prepared.labels_enabled != policy.is_enabled() {
            return Err(VmError::Snapshot(
                "snapshot label mode does not match workflow".to_owned(),
            ));
        }
        if bytes.len() > limits.max_snapshot_bytes {
            return Err(VmError::SnapshotTooLarge {
                bytes: bytes.len(),
                max: limits.max_snapshot_bytes,
            });
        }
        let mut snapshot = from_bytes(bytes).map_err(|err| VmError::Snapshot(err.message))?;
        verify_and_harden_snapshot(&mut snapshot.0, &prepared.compiled, limits, policy)?;
        if policy.is_enabled() {
            let bridge = new_label_bridge();
            let rt = make_labeled_runtime(limits, Arc::clone(policy), Arc::clone(&bridge));
            let session = rt
                .restore_session(&snapshot)
                .map_err(|err| VmError::Snapshot(err.message))?;
            return Ok(Self {
                session,
                max_snapshot_bytes: limits.max_snapshot_bytes,
                bridge: Some(bridge),
            });
        }
        let rt = make_runtime(limits);
        let session = rt
            .restore_session(&snapshot)
            .map_err(|err| VmError::Snapshot(err.message))?;
        Ok(Self {
            session,
            max_snapshot_bytes: limits.max_snapshot_bytes,
            bridge: None,
        })
    }
}

pub(super) fn make_runtime(limits: &VmLimits) -> Runtime {
    Runtime::make().limits(Limits {
        timeout_ms: Some(limits.timeout_ms),
        max_output_bytes: Some(limits.max_output_bytes),
        max_result_bytes: Some(limits.max_output_bytes),
        max_heap_bytes: Some(limits.max_heap_bytes),
        max_steps: Some(limits.max_steps),
        ..Limits::default()
    })
}

fn verify_and_harden_snapshot(
    root: &mut Value,
    expected: &Compiled,
    limits: &VmLimits,
    policy: &LabelPolicy,
) -> Result<(), VmError> {
    let format = root.get("format").and_then(Value::as_u64);
    let state = root.get("state").and_then(Value::as_object);
    if state.and_then(|s| s.get("modules")).is_some() {
        return Err(VmError::Snapshot(
            "snapshot must not contain injected modules".to_owned(),
        ));
    }
    let labels_state = state.and_then(|s| s.get("labels"));
    let has_labels_state = labels_state.is_some();
    if policy.is_enabled() {
        let valid_format = (!has_labels_state && format == Some(SNAPSHOT_FORMAT_PLAIN))
            || (has_labels_state && format == Some(SNAPSHOT_FORMAT_LABELED));
        if !valid_format {
            return Err(VmError::Snapshot("snapshot format is invalid".to_owned()));
        }
        if let Some(labels_val) = labels_state {
            let Some(labels_obj) = labels_val.as_object() else {
                return Err(VmError::Snapshot(
                    "snapshot labels state must be an object".to_owned(),
                ));
            };
            let Some(sets) = labels_obj.get("sets").and_then(Value::as_array) else {
                return Err(VmError::Snapshot(
                    "snapshot labels sets must be an array".to_owned(),
                ));
            };
            for entry in sets {
                let Some(arr) = entry.as_array() else {
                    return Err(VmError::Snapshot(
                        "snapshot label set is invalid".to_owned(),
                    ));
                };
                let is_union_pair = arr.len() == 2 && arr.iter().all(Value::is_u64);
                if !is_union_pair {
                    for item in arr {
                        let Some(name) = item.as_str() else {
                            return Err(VmError::Snapshot(
                                "snapshot label name must be a string".to_owned(),
                            ));
                        };
                        if !policy.is_declared(name) {
                            return Err(VmError::Snapshot(
                                "snapshot contains undeclared label".to_owned(),
                            ));
                        }
                    }
                }
            }
        }
    } else if format != Some(SNAPSHOT_FORMAT_PLAIN) || has_labels_state {
        return Err(VmError::Snapshot(
            "snapshot labels are not enabled for this workflow".to_owned(),
        ));
    }
    let header = root
        .get_mut("header")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| VmError::Snapshot("snapshot missing header".to_owned()))?;
    let source = header
        .get("source")
        .and_then(Value::as_object)
        .ok_or_else(|| VmError::Snapshot("snapshot missing source header".to_owned()))?;
    let code = source
        .get("code")
        .and_then(Value::as_str)
        .ok_or_else(|| VmError::Snapshot("snapshot missing source code".to_owned()))?;
    let ts = match source.get("typescript") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(VmError::Snapshot(
                "snapshot typescript header must be boolean".to_owned(),
            ));
        }
    };
    let line_offset = source.get("lineOffset").and_then(Value::as_u64);
    if code != expected.code()
        || ts != expected.is_typescript()
        || line_offset != Some(u64::from(expected.line_offset()))
        || source.contains_key("positions")
    {
        return Err(VmError::Snapshot(
            "snapshot source does not match workflow".to_owned(),
        ));
    }

    if !header.get("limits").is_some_and(Value::is_object) {
        return Err(VmError::Snapshot(
            "snapshot missing limits header".to_owned(),
        ));
    }
    header.insert(
        "limits".to_owned(),
        json!({
            "timeoutMs": limits.timeout_ms,
            "maxOutputBytes": limits.max_output_bytes,
            "maxResultBytes": limits.max_output_bytes,
            "maxHeapBytes": limits.max_heap_bytes,
            "maxSteps": limits.max_steps,
        }),
    );
    Ok(())
}

pub(super) fn classify_diagnostic(diag: &psychoscript::Diagnostic, on_boot: bool) -> VmError {
    match &diag.kind {
        DiagnosticKind::StepExceeded => VmError::Limit("workflow exceeded step limit".to_owned()),
        DiagnosticKind::MemoryLimitExceeded
        | DiagnosticKind::ObjectLimitExceeded
        | DiagnosticKind::StringLimitExceeded => {
            VmError::Limit("workflow exceeded memory limit".to_owned())
        }
        DiagnosticKind::ResultLimitExceeded => {
            VmError::Limit("workflow output exceeded size limit".to_owned())
        }
        DiagnosticKind::TimeoutExceeded | DiagnosticKind::SliceExceeded => {
            VmError::Limit("workflow timed out".to_owned())
        }
        DiagnosticKind::Host(kind) if &**kind == LABEL_VIOLATION_KIND => {
            VmError::LabelPolicy("workflow blocked by label policy".to_owned())
        }
        DiagnosticKind::Host(kind) if &**kind == LABEL_OUTPUT_VIOLATION_KIND => {
            VmError::LabelPolicy("workflow output blocked by label policy".to_owned())
        }
        _ if on_boot => VmError::Compile(diag.message.to_string()),
        _ => VmError::Runtime(diag.message.to_string()),
    }
}

fn parse_turn(outcome: psychoscript::Outcome) -> Result<VmTurn, VmError> {
    if outcome.truncated {
        return Err(VmError::Limit(
            "workflow output exceeded size limit".to_owned(),
        ));
    }
    let json = outcome
        .json()
        .map_err(|diag| classify_diagnostic(&diag, false))?;
    VmTurn::from_value(json)
        .map_err(|err| VmError::Runtime(format!("invalid workflow yield payload: {err}")))
}
