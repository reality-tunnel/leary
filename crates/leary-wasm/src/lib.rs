#![cfg(target_arch = "wasm32")]

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::cell::RefCell;
use std::collections::HashMap;

use leary::{Caller, EffectResult, Engine, EventScope, ServerConfig, StepOutput};
use serde::Deserialize;
use serde_json::{Value, json};

const MAX_ABI_BYTES: usize = 4 * 1024 * 1024;

thread_local! {
    static ENGINE: RefCell<Option<Engine>> = const { RefCell::new(None) };
    static ALLOCS: RefCell<HashMap<u32, usize>> = RefCell::new(HashMap::new());
}

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum Command {
    Init {
        config: ServerConfig,
    },
    StartRequest {
        caller: Caller,
        request: Value,
        #[serde(rename = "nowMs")]
        now_ms: u64,
    },
    StartIngestEvent {
        scope: EventScope,
        name: String,
        data: Value,
        #[serde(rename = "idempotencyKey", default)]
        idempotency_key: Option<String>,
        #[serde(rename = "maxWake", default)]
        max_wake: Option<usize>,
        #[serde(rename = "nowMs")]
        now_ms: u64,
    },
    StartContinueWake {
        token: String,
        #[serde(rename = "maxWake", default)]
        max_wake: Option<usize>,
        #[serde(rename = "nowMs")]
        now_ms: u64,
    },
    ResumeStep {
        #[serde(rename = "stepId")]
        step_id: u64,
        result: EffectResult,
        #[serde(rename = "nowMs", default)]
        now_ms: Option<u64>,
    },
    AbortStep {
        #[serde(rename = "stepId")]
        step_id: u64,
        #[serde(rename = "nowMs")]
        now_ms: u64,
    },
    CancelStep {
        #[serde(rename = "stepId")]
        step_id: u64,
    },
    ActiveSteps,
}

#[expect(unsafe_code, reason = "Wasm ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn leary_abi_version() -> u32 {
    2
}

#[expect(unsafe_code, reason = "Wasm linear memory allocator")]
#[unsafe(no_mangle)]
pub extern "C" fn leary_alloc(len: u32) -> u32 {
    let size = len as usize;
    if size == 0 || size > MAX_ABI_BYTES {
        return 0;
    }
    let Ok(layout) = Layout::from_size_align(size, 1) else {
        return 0;
    };
    let ptr = unsafe { alloc_zeroed(layout) } as usize as u32;
    if ptr != 0 {
        ALLOCS.with(|map| {
            map.borrow_mut().insert(ptr, size);
        });
    }
    ptr
}

#[expect(unsafe_code, reason = "Wasm linear memory deallocator")]
#[unsafe(no_mangle)]
pub extern "C" fn leary_dealloc(ptr: u32, len: u32) {
    let size = len as usize;
    if ptr == 0 || size == 0 {
        return;
    }
    let owned = ALLOCS.with(|map| {
        let mut map = map.borrow_mut();
        if map.get(&ptr).copied() == Some(size) {
            map.remove(&ptr);
            true
        } else {
            false
        }
    });
    if !owned {
        return;
    }
    let Ok(layout) = Layout::from_size_align(size, 1) else {
        return;
    };
    unsafe { dealloc(ptr as usize as *mut u8, layout) };
}

struct DispatchReply {
    value: Value,
    parked_step_id: Option<u64>,
    done_wakes: Vec<String>,
}

impl DispatchReply {
    fn plain(value: Value) -> Self {
        Self {
            value,
            parked_step_id: None,
            done_wakes: Vec::new(),
        }
    }
}

#[expect(unsafe_code, reason = "Wasm ABI JSON command bridge")]
#[unsafe(no_mangle)]
pub extern "C" fn leary_call(ptr: u32, len: u32) -> u64 {
    let size = len as usize;
    let owned = ALLOCS.with(|map| map.borrow().get(&ptr).copied() == Some(size));
    let reply = if !owned || size == 0 || size > MAX_ABI_BYTES {
        DispatchReply::plain(json!({ "ok": false, "error": "invalid ABI input buffer" }))
    } else {
        let bytes = unsafe { std::slice::from_raw_parts(ptr as usize as *const u8, size) };
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dispatch_bytes(bytes))) {
            Ok(res) => res,
            Err(_) => DispatchReply::plain(json!({ "ok": false, "error": "internal wasm panic" })),
        }
    };
    write_response(reply)
}

fn dispatch_bytes(bytes: &[u8]) -> DispatchReply {
    if bytes.len() > MAX_ABI_BYTES {
        return DispatchReply::plain(
            json!({ "ok": false, "error": "ABI payload exceeds size limit" }),
        );
    }
    let cmd: Command = match serde_json::from_slice(bytes) {
        Ok(cmd) => cmd,
        Err(err) => {
            return DispatchReply::plain(
                json!({ "ok": false, "error": format!("invalid command JSON: {err}") }),
            );
        }
    };

    match cmd {
        Command::Init { config } => match Engine::new(config) {
            Ok(engine) => {
                let max_turns = engine.max_host_step_turns();
                ENGINE.with(|slot| *slot.borrow_mut() = Some(engine));
                DispatchReply::plain(json!({ "ok": true, "maxHostStepTurns": max_turns }))
            }
            Err(err) => DispatchReply::plain(json!({ "ok": false, "error": err.to_string() })),
        },
        Command::StartRequest {
            caller,
            request,
            now_ms,
        } => with_engine_step(|engine| engine.start_request(caller, request, now_ms)),
        Command::StartIngestEvent {
            scope,
            name,
            data,
            idempotency_key,
            max_wake,
            now_ms,
        } => with_engine_step(|engine| {
            engine.start_ingest_event(scope, name, data, idempotency_key, max_wake, now_ms)
        }),
        Command::StartContinueWake {
            token,
            max_wake,
            now_ms,
        } => with_engine_step(|engine| engine.start_continue_wake(&token, max_wake, now_ms)),
        Command::ResumeStep {
            step_id,
            result,
            now_ms,
        } => with_engine_step(|engine| {
            if let Some(t) = now_ms {
                engine.update_clock(t);
            }
            engine.resume_step(step_id, result)
        }),
        Command::AbortStep { step_id, now_ms } => {
            with_engine_step(|engine| engine.abort_step(step_id, now_ms))
        }
        Command::CancelStep { step_id } => with_engine(|engine| {
            engine.cancel_step(step_id);
            json!({ "ok": true })
        }),
        Command::ActiveSteps => {
            with_engine(|engine| json!({ "ok": true, "count": engine.active_steps() }))
        }
    }
}

fn with_engine(f: impl FnOnce(&mut Engine) -> Value) -> DispatchReply {
    let val = ENGINE.with(|slot| match slot.borrow_mut().as_mut() {
        Some(engine) => f(engine),
        None => json!({ "ok": false, "error": "engine not initialized; call init first" }),
    });
    DispatchReply::plain(val)
}

fn with_engine_step(f: impl FnOnce(&mut Engine) -> StepOutput) -> DispatchReply {
    ENGINE.with(|slot| match slot.borrow_mut().as_mut() {
        Some(engine) => {
            let output = f(engine);
            let (parked_step_id, done_wakes) = match &output {
                StepOutput::NeedEffect { step_id, .. } => (Some(*step_id), Vec::new()),
                StepOutput::Done { wakes, .. } => (None, wakes.clone()),
            };
            DispatchReply {
                value: json!({ "ok": true, "output": output }),
                parked_step_id,
                done_wakes,
            }
        }
        None => DispatchReply::plain(
            json!({ "ok": false, "error": "engine not initialized; call init first" }),
        ),
    })
}

fn cancel_parked(parked_step_id: Option<u64>) {
    if let Some(step_id) = parked_step_id {
        ENGINE.with(|slot| {
            if let Some(engine) = slot.borrow_mut().as_mut() {
                engine.cancel_step(step_id);
            }
        });
    }
}

fn encode_oversize_fallback(parked_step_id: Option<u64>, done_wakes: &[String]) -> Vec<u8> {
    let mut obj = json!({
        "ok": false,
        "error": "ABI response exceeded size limit",
    });
    if let Some(step_id) = parked_step_id {
        obj["abortStepId"] = json!(step_id);
    }
    if !done_wakes.is_empty() {
        obj["wakes"] = json!(done_wakes);
    }
    if let Ok(bytes) = serde_json::to_vec(&obj)
        && bytes.len() <= MAX_ABI_BYTES
    {
        return bytes;
    }
    if let Some(step_id) = parked_step_id
        && let Ok(bytes) = serde_json::to_vec(&json!({
            "ok": false,
            "error": "ABI response exceeded size limit",
            "abortStepId": step_id,
        }))
    {
        return bytes;
    }
    br#"{"ok":false,"error":"ABI response exceeded size limit"}"#.to_vec()
}

#[expect(
    unsafe_code,
    reason = "Copy serialized JSON response into Wasm linear memory"
)]
fn write_response(reply: DispatchReply) -> u64 {
    let encoded = serde_json::to_vec(&reply.value)
        .ok()
        .filter(|b| b.len() <= MAX_ABI_BYTES);
    let bytes = match encoded {
        Some(b) => b,
        None => encode_oversize_fallback(reply.parked_step_id, &reply.done_wakes),
    };
    let Ok(len) = u32::try_from(bytes.len()) else {
        cancel_parked(reply.parked_step_id);
        return 0;
    };
    let ptr = leary_alloc(len);
    if ptr == 0 {
        cancel_parked(reply.parked_step_id);
        return 0;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr as usize as *mut u8, bytes.len());
    }
    ((u64::from(ptr)) << 32) | u64::from(len)
}
