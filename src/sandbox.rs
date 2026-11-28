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
use psychoscript::{Clock, HostFunction, HostValue, Json, Limits, Outcome, Program, ProgramOptions, RunOutcome};
use serde_json::json;
use tokio::sync::Notify;

use crate::auth::Principal;
use crate::caps::Caps;
use crate::state::OpenedSnapshot;

/// The tool VM. The type is banned everywhere else (clippy.toml); this alias is its one use. It must stay private:
/// clippy doesn't see through aliases, and `Vm::default()` would build a VM with no limits (`just lint` checks).
#[expect(
    clippy::disallowed_types,
    reason = "this module owns the VM: every one is built here with limits"
)]
type Vm = psychoscript::Runtime;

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

/// Shows nothing: `answers` holds the user's elicitation answers (S5).
impl std::fmt::Debug for Round {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Round").finish_non_exhaustive()
    }
}

fn runtime(round: Arc<Round>, caps: Arc<Caps>, principal: Principal) -> Vm {
    #[expect(clippy::disallowed_methods, reason = "the tool VM, built with its limits")]
    let rt = Vm::make();
    rt.limits(limits()).globals(move |_run| {
        let r = Arc::clone(&round);
        let elicit = HostFunction::new_async(move |args, call| {
            let r = Arc::clone(&r);
            async move {
                let key = call.key();
                if let Some(answer) = crate::lock(&r.answers).remove(&key) {
                    return Ok(HostValue::from_json(&answer));
                }
                let request = args.first().and_then(HostValue::to_json).unwrap_or(Json::Null);
                {
                    let mut pending = crate::lock(&r.pending);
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

        let c = Arc::clone(&caps);
        let principal = principal.clone();
        // Not idempotent: a suspend is refused while a capability call is in flight, so none is ever re-run.
        let call = HostFunction::new_async(move |args, call| {
            let c = Arc::clone(&c);
            let principal = principal.clone();
            async move { c.invoke(&principal, &args, &call) }
        });

        [
            ("__leary_elicit", HostValue::Function(elicit)),
            ("__leary_call", HostValue::Function(call)),
        ]
    })
}

/// Runs a tool's `__describe()` and returns its metadata.
pub fn describe(bundle: &str) -> Result<Json> {
    #[expect(clippy::disallowed_methods, reason = "the describe VM, with its own short limits")]
    let rt = Vm::make().limits(Limits {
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
pub async fn start(
    bundle: Arc<str>,
    input: Json,
    run_id: String,
    caps: Arc<Caps>,
    principal: Principal,
) -> Result<Step> {
    on_blocking_thread(move || async move {
        let round = Arc::new(Round::default());
        let rt = runtime(Arc::clone(&round), caps, principal);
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
pub async fn resume(
    snapshot: OpenedSnapshot,
    key: String,
    answer: Json,
    caps: Arc<Caps>,
    principal: Principal,
) -> Result<Step> {
    on_blocking_thread(move || async move {
        let round = Arc::new(Round::default());
        crate::lock(&round.answers).insert(key, answer);
        let rt = runtime(Arc::clone(&round), caps, principal);
        #[expect(
            clippy::disallowed_methods,
            reason = "the one resume point; OpenedSnapshot can only come from Codec::open"
        )]
        let program = rt
            .resume_bytes(snapshot.as_bytes())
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
            refused = async { match suspending.as_mut() { Some(s) => s.await, None => std::future::pending().await } }, if suspending.is_some() && !suspend_answered => {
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
            let (key, request) = crate::lock(&round.pending)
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
        Ok(v) if v.get("_tag").and_then(Json::as_str) == Some("Success") => {
            Ok(v.get("value").cloned().unwrap_or(Json::Null))
        }
        Ok(v) if v.get("_tag").and_then(Json::as_str) == Some("Failure") => {
            let e = v.get("error").cloned().unwrap_or(Json::Null);
            Err(ToolError {
                tag: e.get("_tag").and_then(Json::as_str).unwrap_or("Error").to_owned(),
                message: e.get("message").and_then(Json::as_str).unwrap_or_default().to_owned(),
                detail: e.clone(),
            })
        }
        Ok(v) => Err(ToolError {
            tag: "Defect".into(),
            message: "the tool returned an unexpected value".into(),
            detail: v,
        }),
        Err(d) => Err(ToolError {
            tag: d.kind.name().to_owned(),
            message: d.message_lossy(),
            detail: json!({ "location": d.location }),
        }),
    }
}
