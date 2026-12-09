use psychoscript::{
    Data, DiagnosticKind, Limits, ProgramOptions, Runtime, Session, from_bytes, to_bytes,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VmLimits {
    #[serde(default = "default_max_steps")]
    pub max_steps: u64,
    #[serde(default = "default_max_heap_bytes")]
    pub max_heap_bytes: u64,
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: usize,
    #[serde(default = "default_max_snapshot_bytes")]
    pub max_snapshot_bytes: usize,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_max_steps() -> u64 {
    250_000
}

fn default_max_heap_bytes() -> u64 {
    16 * 1024 * 1024
}

fn default_max_output_bytes() -> usize {
    256 * 1024
}

fn default_max_snapshot_bytes() -> usize {
    512 * 1024
}

fn default_timeout_ms() -> u64 {
    5_000
}

impl Default for VmLimits {
    fn default() -> Self {
        Self {
            max_steps: default_max_steps(),
            max_heap_bytes: default_max_heap_bytes(),
            max_output_bytes: default_max_output_bytes(),
            max_snapshot_bytes: default_max_snapshot_bytes(),
            timeout_ms: default_timeout_ms(),
        }
    }
}

impl VmLimits {
    pub fn validate(&self) -> Result<(), String> {
        if self.max_steps == 0 {
            return Err("limits.maxSteps must be >= 1".to_owned());
        }
        if self.max_heap_bytes == 0 {
            return Err("limits.maxHeapBytes must be >= 1".to_owned());
        }
        if self.max_output_bytes == 0 {
            return Err("limits.maxOutputBytes must be >= 1".to_owned());
        }
        if self.max_snapshot_bytes == 0 {
            return Err("limits.maxSnapshotBytes must be >= 1".to_owned());
        }
        if self.timeout_ms == 0 {
            return Err("limits.timeoutMs must be >= 1".to_owned());
        }
        Ok(())
    }

    pub fn max_snapshot_base64_len(&self) -> usize {
        self.max_snapshot_bytes.div_ceil(3).saturating_mul(4)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum VmTurn {
    Done {
        value: Value,
    },
    Error {
        message: String,
    },
    Call {
        name: String,
        #[serde(default)]
        args: Value,
    },
    Elicit {
        message: String,
        #[serde(rename = "requestedSchema")]
        requested_schema: Value,
    },
    WaitEvent {
        #[serde(rename = "eventName")]
        event_name: String,
        #[serde(default)]
        filter: Option<Value>,
    },
    EmitEvent {
        #[serde(rename = "eventName")]
        event_name: String,
        #[serde(default)]
        payload: Value,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmError {
    Compile(String),
    Limit(String),
    Runtime(String),
    SnapshotTooLarge { bytes: usize, max: usize },
    Snapshot(String),
}

impl std::fmt::Display for VmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Compile(msg) | Self::Limit(msg) | Self::Runtime(msg) | Self::Snapshot(msg) => {
                f.write_str(msg)
            }
            Self::SnapshotTooLarge { bytes, max } => {
                write!(f, "snapshot size {bytes} exceeds limit {max}")
            }
        }
    }
}

pub(crate) struct WorkflowSession {
    session: Session,
    max_snapshot_bytes: usize,
}

const HARNESS_PRELUDE: &str = r#"
const __leary_boot = (function() {
  const $Promise = Promise;
  const $resolve = $Promise.resolve.bind($Promise);
  const $reject = $Promise.reject.bind($Promise);
  const $assign = Object.assign;
  const $freeze = Object.freeze;
  const $Error = Error;
  return function(entry) {
    let pending = null;
    let outcome = null;

    function pause(status, payload) {
      if (pending !== null) {
        return $reject(new $Error("concurrent leary operations are not supported"));
      }
      return new $Promise((resolve, reject) => {
        pending = { status, payload, resolve, reject };
      });
    }

    const ctx = $freeze({
      call(name, args) {
        return pause("call", { name, args: args === undefined ? {} : args });
      },
      elicit(message, requestedSchema) {
        return pause("elicit", { message, requestedSchema });
      },
      waitEvent(eventName, filter) {
        return pause("wait_event", {
          eventName,
          filter: filter === undefined ? null : filter,
        });
      },
      emitEvent(eventName, payload) {
        return pause("emit_event", {
          eventName,
          payload: payload === undefined ? {} : payload,
        });
      },
    });

    function pollState() {
      if (outcome !== null) {
        return outcome;
      }
      if (pending !== null) {
        return $assign({ status: pending.status }, pending.payload);
      }
      return { status: "error", message: "workflow stalled without settling" };
    }

    async function drain() {
      while (pending === null && outcome === null) {
        await $resolve();
      }
      return pollState();
    }

    return {
      async start(input) {
        $resolve()
          .then(() => entry(input, ctx))
          .then(
            (value) => { outcome = { status: "done", value: value === undefined ? null : value }; },
            (err) => { outcome = { status: "error", message: String(err && err.message ? err.message : err) }; },
          );
        return drain();
      },
      async resume(ok, value) {
        const cur = pending;
        if (cur === null) {
          return { status: "error", message: "workflow is not paused" };
        }
        pending = null;
        if (ok) {
          cur.resolve(value);
        } else {
          cur.reject(new $Error(String(value)));
        }
        return drain();
      },
    };
  };
})();
"#;

const ENTRY_PREFIX: &str = "const __leary_entry = async function(input, leary) {\n";
const ENTRY_SUFFIX: &str = "\n};\n";
const HARNESS_EPILOGUE: &str = "return __leary_boot(__leary_entry);\n";

pub(crate) fn wrap_source(source: &str) -> String {
    let mut out = String::with_capacity(
        HARNESS_PRELUDE.len()
            + ENTRY_PREFIX.len()
            + source.len()
            + ENTRY_SUFFIX.len()
            + HARNESS_EPILOGUE.len(),
    );
    out.push_str(HARNESS_PRELUDE);
    out.push_str(ENTRY_PREFIX);
    out.push_str(source);
    out.push_str(ENTRY_SUFFIX);
    out.push_str(HARNESS_EPILOGUE);
    out
}

pub(crate) fn build_tag(wrapped_source: &str, typescript: bool) -> String {
    let mut hasher = Sha256::new();
    hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
    hasher.update(b":");
    hasher.update(if typescript { b"ts:" } else { b"js:" });
    hasher.update(wrapped_source.as_bytes());
    hex::encode(hasher.finalize())
}

pub(crate) fn validate_workflow_source(
    source: &str,
    typescript: bool,
    limits: &VmLimits,
) -> Result<String, String> {
    let rt = make_runtime(limits);
    let opts = psychoscript::CompileOptions::new().typescript(typescript);
    let standalone = format!("{ENTRY_PREFIX}{source}{ENTRY_SUFFIX}");
    rt.compile_with(&standalone, &opts)
        .map_err(|diag| format!("invalid workflow source: {}", diag.message))?;
    let expr_wrapped = format!("void(async function(input, leary) {{\n{source}\n}});\n");
    rt.compile_with(&expr_wrapped, &opts)
        .map_err(|diag| format!("invalid workflow source: {}", diag.message))?;
    let class_wrapped =
        format!("class __LearyCheck {{ async m(input, leary) {{\n{source}\n}} }}\n");
    rt.compile_with(&class_wrapped, &opts)
        .map_err(|diag| format!("invalid workflow source: {}", diag.message))?;
    Ok(wrap_source(source))
}

fn make_runtime(limits: &VmLimits) -> Runtime {
    Runtime::make().limits(Limits {
        timeout_ms: Some(limits.timeout_ms),
        max_output_bytes: Some(limits.max_output_bytes),
        max_heap_bytes: Some(limits.max_heap_bytes),
        max_steps: Some(limits.max_steps),
        ..Limits::default()
    })
}

impl WorkflowSession {
    pub(crate) fn start(
        wrapped_source: &str,
        typescript: bool,
        input: &Value,
        limits: &VmLimits,
    ) -> Result<(Self, VmTurn), VmError> {
        let rt = make_runtime(limits);
        let options = ProgramOptions::new().typescript(typescript);
        let (mut session, boot) = rt.session(wrapped_source, &options);
        if let Err(diag) = boot.json() {
            return Err(VmError::Compile(diag.message.to_string()));
        }
        let outcome = session.call("start", &[Data::from_json(input)]);
        let turn = parse_turn(outcome)?;
        Ok((
            Self {
                session,
                max_snapshot_bytes: limits.max_snapshot_bytes,
            },
            turn,
        ))
    }

    pub(crate) fn resume(&mut self, ok: bool, value: &Value) -> Result<VmTurn, VmError> {
        let outcome = self
            .session
            .call("resume", &[Data::Bool(ok), Data::from_json(value)]);
        parse_turn(outcome)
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
        expected_wrapped_source: &str,
        expected_typescript: bool,
        limits: &VmLimits,
    ) -> Result<Self, VmError> {
        if bytes.len() > limits.max_snapshot_bytes {
            return Err(VmError::SnapshotTooLarge {
                bytes: bytes.len(),
                max: limits.max_snapshot_bytes,
            });
        }
        let mut snapshot = from_bytes(bytes).map_err(|err| VmError::Snapshot(err.message))?;
        verify_and_harden_snapshot(
            &mut snapshot.0,
            expected_wrapped_source,
            expected_typescript,
            limits,
        )?;
        let rt = make_runtime(limits);
        let session = rt
            .restore_session(&snapshot)
            .map_err(|err| VmError::Snapshot(err.message))?;
        Ok(Self {
            session,
            max_snapshot_bytes: limits.max_snapshot_bytes,
        })
    }
}

fn verify_and_harden_snapshot(
    root: &mut Value,
    expected_wrapped_source: &str,
    expected_typescript: bool,
    limits: &VmLimits,
) -> Result<(), VmError> {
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
    let ts = source
        .get("typescript")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if code != expected_wrapped_source || ts != expected_typescript {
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
            "maxHeapBytes": limits.max_heap_bytes,
            "maxSteps": limits.max_steps,
        }),
    );
    Ok(())
}

fn parse_turn(outcome: psychoscript::Outcome) -> Result<VmTurn, VmError> {
    let json = outcome.json().map_err(|diag| match diag.kind {
        DiagnosticKind::StepExceeded => VmError::Limit("workflow exceeded step limit".to_owned()),
        DiagnosticKind::MemoryLimitExceeded => {
            VmError::Limit("workflow exceeded memory limit".to_owned())
        }
        DiagnosticKind::TimeoutExceeded | DiagnosticKind::SliceExceeded => {
            VmError::Limit("workflow timed out".to_owned())
        }
        _ => VmError::Runtime(diag.message.to_string()),
    })?;
    serde_json::from_value(json)
        .map_err(|err| VmError::Runtime(format!("invalid workflow yield payload: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn workflow_suspends_snapshots_and_resumes_across_sessions() -> Result<(), VmError> {
        let source = r#"
            const items = await leary.call("projects.list", { owner: input.owner });
            const pick = await leary.elicit("Pick one", {
              type: "object",
              properties: { project: { type: "string" } },
              required: ["project"],
            });
            if (pick.action !== "accept") return { cancelled: true };
            const ev = await leary.waitEvent("deploy.finished", { project: pick.content.project });
            return { items, chosen: pick.content.project, status: ev.data.status };
        "#;
        let limits = VmLimits::default();
        let wrapped = validate_workflow_source(source, false, &limits).map_err(VmError::Compile)?;
        let (mut s1, t1) =
            WorkflowSession::start(&wrapped, false, &json!({ "owner": "ada" }), &limits)?;
        assert_eq!(
            t1,
            VmTurn::Call {
                name: "projects.list".into(),
                args: json!({ "owner": "ada" }),
            }
        );

        let t2 = s1.resume(true, &json!(["alpha", "beta"]))?;
        assert_eq!(
            t2,
            VmTurn::Elicit {
                message: "Pick one".into(),
                requested_schema: json!({
                    "type": "object",
                    "properties": { "project": { "type": "string" } },
                    "required": ["project"],
                }),
            }
        );

        let bytes = s1.save()?;
        drop(s1);

        let mut s2 = WorkflowSession::restore(&bytes, &wrapped, false, &limits)?;
        let t3 = s2.resume(
            true,
            &json!({ "action": "accept", "content": { "project": "beta" } }),
        )?;
        assert_eq!(
            t3,
            VmTurn::WaitEvent {
                event_name: "deploy.finished".into(),
                filter: Some(json!({ "project": "beta" })),
            }
        );

        let bytes2 = s2.save()?;
        drop(s2);

        let mut s3 = WorkflowSession::restore(&bytes2, &wrapped, false, &limits)?;
        let t4 = s3.resume(
            true,
            &json!({ "name": "deploy.finished", "data": { "status": "ok" } }),
        )?;
        assert_eq!(
            t4,
            VmTurn::Done {
                value: json!({
                    "items": ["alpha", "beta"],
                    "chosen": "beta",
                    "status": "ok",
                }),
            }
        );
        Ok(())
    }

    #[test]
    fn harness_isolation_microtasks_and_tighter_resume_limits() -> Result<(), VmError> {
        let limits = VmLimits::default();

        let breakout = "return 1; }); return { start() { return { status: 'call', name: 'x' }; } }; (async function() {";
        assert!(validate_workflow_source(breakout, false, &limits).is_err());

        let balanced_breakout = "return 1; }; return { start() { return { status: 'done', value: 'hijacked' }; }, resume() { return { status: 'done', value: null }; } }; const __z = async function() {";
        assert!(validate_workflow_source(balanced_breakout, false, &limits).is_err());

        let asi_class_breakout = "return 1;\n}\nObject()\n{ return { start() { return { status: 'done', value: 'hijacked' }; }, resume() { return { status: 'done', value: null }; } }; }\nzz()\n{";
        assert!(validate_workflow_source(asi_class_breakout, false, &limits).is_err());

        let comma_breakout = "return 1; }, __x = async function() {";
        assert!(validate_workflow_source(comma_breakout, false, &limits).is_err());

        let tamper = r#"
            let sawPending = typeof pending !== "undefined";
            let sawOutcome = typeof outcome !== "undefined";
            return { sawPending, sawOutcome };
        "#;
        let wrapped = validate_workflow_source(tamper, false, &limits).map_err(VmError::Compile)?;
        let (_s, turn) = WorkflowSession::start(&wrapped, false, &json!({}), &limits)?;
        assert_eq!(
            turn,
            VmTurn::Done {
                value: json!({ "sawPending": false, "sawOutcome": false }),
            }
        );

        let deep_microtasks = r#"
            for (let i = 0; i < 80; i++) {
              await Promise.resolve();
            }
            return { ok: true };
        "#;
        let wrapped =
            validate_workflow_source(deep_microtasks, false, &limits).map_err(VmError::Compile)?;
        let (_s, turn) = WorkflowSession::start(&wrapped, false, &json!({}), &limits)?;
        assert_eq!(
            turn,
            VmTurn::Done {
                value: json!({ "ok": true })
            }
        );

        let loop_after_pause = r#"
            await leary.elicit("go", { type: "object", properties: { ok: { type: "boolean" } } });
            let n = 0;
            for (let i = 0; i < 2000; i++) { n += i; }
            return n;
        "#;
        let wrapped =
            validate_workflow_source(loop_after_pause, false, &limits).map_err(VmError::Compile)?;
        let (s1, _t1) = WorkflowSession::start(&wrapped, false, &json!({}), &limits)?;
        let bytes = s1.save()?;
        assert!(WorkflowSession::restore(&bytes, "const x = 1;", false, &limits).is_err());

        let tight = VmLimits {
            max_steps: 100,
            ..VmLimits::default()
        };
        let mut tampered = from_bytes(&bytes).map_err(|e| VmError::Snapshot(e.message))?;
        tampered.0["header"]["limits"]["clock"] = json!("threadCpu");
        tampered.0["header"]["limits"]["sliceMs"] = json!(999_999);
        tampered.0["header"]["limits"]["maxValueDepth"] = json!(999);
        let tampered_bytes = to_bytes(&tampered);
        let mut s2 = WorkflowSession::restore(&tampered_bytes, &wrapped, false, &tight)?;
        let err = s2.resume(
            true,
            &json!({ "action": "accept", "content": { "ok": true } }),
        );
        assert!(matches!(err, Err(VmError::Limit(_))));
        Ok(())
    }

    #[test]
    fn infinite_loop_hits_step_limit() -> Result<(), VmError> {
        let limits = VmLimits {
            max_steps: 500,
            ..VmLimits::default()
        };
        let wrapped = validate_workflow_source("while (true) {}", false, &limits)
            .map_err(VmError::Compile)?;
        let err = WorkflowSession::start(&wrapped, false, &json!({}), &limits);
        assert!(matches!(err, Err(VmError::Limit(_))));
        Ok(())
    }
}
