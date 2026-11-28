//! Runs a tool bundle inside psychoscript, to its end or to the first elicitation it waits on.
//!
//! A tool reaches the host through exactly two globals, both used only by the SDK's driver:
//! `__leary_call(path, args)` (a capability, see `caps.rs`) and `__leary_elicit(request)`.
//! When `__leary_elicit` has no answer yet it parks forever and asks the driver here to suspend the run; the
//! snapshot becomes the MRTR `requestState`. On resume the same call (same `call.key`) finds its answer and returns.
//! Completed host calls are never run again: their results are in the snapshot's heap.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use anyhow::{Context as _, Result, anyhow, bail};
use psychoscript::{
    Clock, HostFunction, HostValue, Json, Limits, Outcome, Program, ProgramOptions, RunOutcome, Runtime,
};
use serde_json::json;
use tokio::sync::Notify;

use crate::caps::Caps;

/// The largest snapshot a run may save. Tokens carry it, so keep it small.
pub const MAX_SNAPSHOT_BYTES: usize = 256 * 1024;

/// How a run stopped.
#[derive(Debug)]
pub enum Step {
    /// The tool finished: its value, or its typed failure / defect as a tool error.
    Done(std::result::Result<Json, ToolError>),
    /// The tool waits on an elicitation. `key` is the call key, stable across resumes.
    NeedsInput {
        key: String,
        request: Json,
        snapshot: Vec<u8>,
    },
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ToolError {
    /// The failure's `_tag` for a typed failure; the VM's diagnostic kind for a defect.
    pub tag: String,
    pub message: String,
    /// Everything the typed failure carried.
    pub detail: Json,
}

fn limits() -> Limits {
    Limits {
        // CPU time across all rounds of one tool call, not counting time spent waiting on the host or the user.
        timeout_ms: Some(10_000),
        clock: Clock::ThreadCpu,
        // Longest stretch of pure compute between host calls.
        slice_ms: Some(2_000),
        max_heap_bytes: Some(64 * 1024 * 1024),
        max_output_bytes: Some(1024 * 1024),
        ..Limits::default()
    }
}

/// Per-round host state: answers the client sent, and the elicitation the run is waiting on.
#[derive(Default)]
struct Round {
    answers: Mutex<HashMap<String, Json>>,
    pending: Mutex<Option<(String, Json)>>,
    parked: Notify,
}

fn runtime(round: Arc<Round>, caps: Arc<Caps>) -> Runtime {
    Runtime::make().limits(limits()).globals(move |_run| {
        let r = round.clone();
        let elicit = HostFunction::new_async(move |args, call| {
            let r = r.clone();
            async move {
                let key = call.key();
                if let Some(answer) = r.answers.lock().unwrap().remove(&key) {
                    return Ok(HostValue::from_json(&answer));
                }
                let request = args.first().and_then(HostValue::to_json).unwrap_or(Json::Null);
                {
                    let mut pending = r.pending.lock().unwrap();
                    if pending.is_some() {
                        // The SDK driver never does this; only code that bypasses it could.
                        return Err(HostValue::from_json(&json!(
                            "Only one elicitation may be pending at a time."
                        )));
                    }
                    *pending = Some((key, request));
                }
                r.parked.notify_one();
                std::future::pending::<psychoscript::HostResult>().await
            }
        })
        // Idempotent so the run may suspend while this call is parked; on resume it runs again with the same key
        // and returns the answer.
        .idempotent();

        let c = caps.clone();
        // Not idempotent: a suspend is refused while a capability call is in flight, so none is ever re-run.
        let call = HostFunction::new_async(move |args, call| {
            let c = c.clone();
            async move { c.invoke(args, &call).await }
        });

        [
            ("__leary_elicit", HostValue::Function(elicit)),
            ("__leary_call", HostValue::Function(call)),
        ]
    })
}

/// Runs a tool's `__describe()` and returns its metadata.
pub fn describe(bundle: &str) -> Result<Json> {
    let rt = Runtime::make().limits(Limits {
        timeout_ms: Some(2_000),
        ..Limits::default()
    });
    let code = format!("{bundle}\n;return __leary_tool.default.__describe()");
    let outcome = rt.execute(code.as_str());
    outcome
        .json()
        .map_err(|d| anyhow!("{}: {}", d.kind.name(), d.message_lossy()))
}

/// Starts a tool call.
pub async fn start(bundle: Arc<str>, input: Json, run_id: String, caps: Arc<Caps>) -> Result<Step> {
    on_blocking_thread(move || async move {
        let round = Arc::new(Round::default());
        let rt = runtime(round.clone(), caps);
        let code = format!("{bundle}\n;return await __leary_tool.default.__run(input)");
        let options = ProgramOptions::new()
            .run_id(run_id)
            .bindings([("input", psychoscript::Data::from(input))]);
        let program = rt.program(code.as_str(), &options);
        drive(program, &round).await
    })
    .await
}

/// Resumes a suspended tool call with the answer to the elicitation it waits on.
pub async fn resume(snapshot: Vec<u8>, key: String, answer: Json, caps: Arc<Caps>) -> Result<Step> {
    on_blocking_thread(move || async move {
        let round = Arc::new(Round::default());
        round.answers.lock().unwrap().insert(key, answer);
        let rt = runtime(round.clone(), caps);
        let program = rt
            .resume_bytes(&snapshot)
            .map_err(|e| anyhow!("snapshot refused: {e}"))?;
        drive(program, &round).await
    })
    .await
}

/// A run's future isn't `Send`, so each run gets a blocking thread that drives it on the tokio runtime.
async fn on_blocking_thread<F, Fut>(f: F) -> Result<Step>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = Result<Step>>,
{
    let handle = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || handle.block_on(f()))
        .await
        .context("tool run panicked")?
}

async fn drive(program: Program<'_>, round: &Round) -> Result<Step> {
    let suspender = program.suspender();
    let run = program.run_resumable_async();
    tokio::pin!(run);
    let mut suspending: Option<tokio::task::JoinHandle<std::result::Result<RunOutcome, psychoscript::SuspendError>>> =
        None;
    let mut suspend_answered = false;

    let outcome = loop {
        tokio::select! {
            outcome = &mut run => break outcome.map_err(|e| anyhow!("{e}"))?,
            () = round.parked.notified(), if suspending.is_none() => {
                let s = suspender.clone();
                suspending = Some(tokio::task::spawn_blocking(move || s.suspend(Some(MAX_SNAPSHOT_BYTES))));
            }
            refused = async { suspending.as_mut().unwrap().await }, if suspending.is_some() && !suspend_answered => {
                suspend_answered = true;
                if let Err(e) = refused.context("suspend panicked")? {
                    // Dropping `run` interrupts the program and its host calls.
                    bail!("the tool can't pause here: {e}");
                }
            }
        }
    };

    match outcome {
        RunOutcome::Done(outcome) => Ok(Step::Done(exit(&outcome))),
        RunOutcome::Suspended(s) => {
            let (key, request) = round
                .pending
                .lock()
                .unwrap()
                .take()
                .context("suspended without a pending elicitation")?;
            Ok(Step::NeedsInput {
                key,
                request,
                snapshot: psychoscript::to_bytes(&s.state),
            })
        }
    }
}

/// The SDK driver returns `{ _tag: "Success", value }` or `{ _tag: "Failure", error }`; anything else is a defect.
fn exit(outcome: &Outcome) -> std::result::Result<Json, ToolError> {
    match outcome.json() {
        Ok(v) if v["_tag"] == "Success" => Ok(v["value"].clone()),
        Ok(v) if v["_tag"] == "Failure" => {
            let e = &v["error"];
            Err(ToolError {
                tag: e["_tag"].as_str().unwrap_or("Error").to_string(),
                message: e["message"].as_str().unwrap_or_default().to_string(),
                detail: e.clone(),
            })
        }
        Ok(v) => Err(ToolError {
            tag: "Defect".into(),
            message: "the tool returned an unexpected value".into(),
            detail: v,
        }),
        Err(d) => Err(ToolError {
            tag: d.kind.name().to_string(),
            message: d.message_lossy(),
            detail: json!({ "location": d.location }),
        }),
    }
}
