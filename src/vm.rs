use psychoscript::{Data, Limits, ProgramOptions, Runtime, Session, from_bytes, to_bytes};
use serde::{Deserialize, Serialize};
use serde_json::Value;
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum VmTurn {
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
    Runtime(String),
    SnapshotTooLarge { bytes: usize, max: usize },
    Snapshot(String),
}

impl std::fmt::Display for VmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Compile(msg) | Self::Runtime(msg) | Self::Snapshot(msg) => f.write_str(msg),
            Self::SnapshotTooLarge { bytes, max } => {
                write!(f, "snapshot size {bytes} exceeds limit {max}")
            }
        }
    }
}

pub struct WorkflowSession {
    session: Session,
    max_snapshot_bytes: usize,
}

const HARNESS_PREFIX: &str = r#"
let __leary_pending = null;
let __leary_outcome = null;

function __leary_pause(status, payload) {
  if (__leary_pending !== null) {
    return Promise.reject(new Error("concurrent leary operations are not supported"));
  }
  return new Promise((resolve, reject) => {
    __leary_pending = { status, payload, resolve, reject };
  });
}

const __leary_ctx = Object.freeze({
  call(name, args) {
    return __leary_pause("call", { name, args: args === undefined ? {} : args });
  },
  elicit(message, requestedSchema) {
    return __leary_pause("elicit", { message, requestedSchema });
  },
  waitEvent(eventName, filter) {
    return __leary_pause("wait_event", {
      eventName,
      filter: filter === undefined ? null : filter,
    });
  },
  emitEvent(eventName, payload) {
    return __leary_pause("emit_event", {
      eventName,
      payload: payload === undefined ? {} : payload,
    });
  },
});

function __leary_poll_state() {
  if (__leary_outcome !== null) {
    return __leary_outcome;
  }
  if (__leary_pending !== null) {
    return Object.assign({ status: __leary_pending.status }, __leary_pending.payload);
  }
  return { status: "error", message: "workflow stalled without settling" };
}

async function __leary_drain() {
  for (let i = 0; i < 64 && __leary_pending === null && __leary_outcome === null; i++) {
    await Promise.resolve();
  }
  return __leary_poll_state();
}

const __leary_entry = (async function(input, leary) {
"#;

const HARNESS_SUFFIX: &str = r#"
});

return {
  async start(input) {
    Promise.resolve()
      .then(() => __leary_entry(input, __leary_ctx))
      .then(
        (value) => { __leary_outcome = { status: "done", value: value === undefined ? null : value }; },
        (err) => { __leary_outcome = { status: "error", message: String(err && err.message ? err.message : err) }; },
      );
    return __leary_drain();
  },
  async resume(ok, value) {
    const cur = __leary_pending;
    if (cur === null) {
      return { status: "error", message: "workflow is not paused" };
    }
    __leary_pending = null;
    if (ok) {
      cur.resolve(value);
    } else {
      cur.reject(new Error(String(value)));
    }
    return __leary_drain();
  },
};
"#;

pub fn build_tag(source: &str, typescript: bool) -> String {
    let mut hasher = Sha256::new();
    hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
    hasher.update(b":");
    hasher.update(if typescript { b"ts:" } else { b"js:" });
    hasher.update(HARNESS_PREFIX.as_bytes());
    hasher.update(source.as_bytes());
    hasher.update(HARNESS_SUFFIX.as_bytes());
    hex::encode(hasher.finalize())
}

fn wrap_source(source: &str) -> String {
    let mut out = String::with_capacity(HARNESS_PREFIX.len() + source.len() + HARNESS_SUFFIX.len());
    out.push_str(HARNESS_PREFIX);
    out.push_str(source);
    out.push_str(HARNESS_SUFFIX);
    out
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
    pub fn start(
        source: &str,
        typescript: bool,
        input: &Value,
        limits: &VmLimits,
    ) -> Result<(Self, VmTurn), VmError> {
        let rt = make_runtime(limits);
        let wrapped = wrap_source(source);
        let options = ProgramOptions::new().typescript(typescript);
        let (mut session, boot) = rt.session(wrapped.as_str(), &options);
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

    pub fn resume(&mut self, ok: bool, value: &Value) -> Result<VmTurn, VmError> {
        let outcome = self
            .session
            .call("resume", &[Data::Bool(ok), Data::from_json(value)]);
        parse_turn(outcome)
    }

    pub fn save(&self) -> Result<Vec<u8>, VmError> {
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

    pub fn restore(bytes: &[u8], limits: &VmLimits) -> Result<Self, VmError> {
        if bytes.len() > limits.max_snapshot_bytes {
            return Err(VmError::SnapshotTooLarge {
                bytes: bytes.len(),
                max: limits.max_snapshot_bytes,
            });
        }
        let rt = make_runtime(limits);
        let snapshot = from_bytes(bytes).map_err(|err| VmError::Snapshot(err.message))?;
        let session = rt
            .restore_session(&snapshot)
            .map_err(|err| VmError::Snapshot(err.message))?;
        Ok(Self {
            session,
            max_snapshot_bytes: limits.max_snapshot_bytes,
        })
    }
}

fn parse_turn(outcome: psychoscript::Outcome) -> Result<VmTurn, VmError> {
    let json = outcome
        .json()
        .map_err(|diag| VmError::Runtime(diag.message.to_string()))?;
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
        let (mut s1, t1) =
            WorkflowSession::start(source, false, &json!({ "owner": "ada" }), &limits)?;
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

        let mut s2 = WorkflowSession::restore(&bytes, &limits)?;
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

        let mut s3 = WorkflowSession::restore(&bytes2, &limits)?;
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
    fn infinite_loop_hits_step_limit() {
        let limits = VmLimits {
            max_steps: 500,
            ..VmLimits::default()
        };
        let err = WorkflowSession::start("while (true) {}", false, &json!({}), &limits);
        assert!(matches!(err, Err(VmError::Runtime(_))));
    }
}
