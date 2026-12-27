#![cfg(target_arch = "wasm32")]

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::cell::RefCell;
use std::collections::HashMap;

use leary::{Caller, EffectResult, Engine, EventScope, ServerConfig, StepOutput};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

const MAX_ABI_BYTES: usize = 4 * 1024 * 1024;

thread_local! {
    static ENGINE: RefCell<Option<Engine>> = const { RefCell::new(None) };
    static ALLOCS: RefCell<HashMap<u32, usize>> = RefCell::new(HashMap::new());
}

#[derive(Serialize)]
struct ErrorReply<'a> {
    ok: bool,
    error: &'a str,
}

#[derive(Serialize)]
struct OkReply {
    ok: bool,
}

#[derive(Serialize)]
struct InitReply {
    ok: bool,
    #[serde(rename = "maxHostStepTurns")]
    max_host_step_turns: u32,
}

#[derive(Serialize)]
struct ActiveStepsReply {
    ok: bool,
    count: usize,
}

#[derive(Serialize)]
struct StepReply<'a> {
    ok: bool,
    output: &'a StepOutput,
}

#[derive(Serialize)]
struct OversizeFallback<'a> {
    ok: bool,
    error: &'static str,
    #[serde(rename = "abortStepId", skip_serializing_if = "Option::is_none")]
    abort_step_id: Option<u64>,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    wakes: &'a [String],
}

fn take_req<T: DeserializeOwned>(obj: &mut Map<String, Value>, key: &str) -> Result<T, String> {
    let val = obj
        .remove(key)
        .ok_or_else(|| format!("missing field `{key}`"))?;
    serde_json::from_value(val).map_err(|err| format!("invalid field `{key}`: {err}"))
}

fn take_req_val(obj: &mut Map<String, Value>, key: &str) -> Result<Value, String> {
    obj.remove(key)
        .ok_or_else(|| format!("missing field `{key}`"))
}

fn take_opt<T: DeserializeOwned>(
    obj: &mut Map<String, Value>,
    key: &str,
) -> Result<Option<T>, String> {
    match obj.remove(key) {
        None | Some(Value::Null) => Ok(None),
        Some(val) => serde_json::from_value(val)
            .map(Some)
            .map_err(|err| format!("invalid field `{key}`: {err}")),
    }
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
    bytes: Option<Vec<u8>>,
    parked_step_id: Option<u64>,
    done_wakes: Vec<String>,
}

impl DispatchReply {
    fn from_serializable<T: Serialize>(value: &T) -> Self {
        let bytes = serde_json::to_vec(value)
            .ok()
            .filter(|b| b.len() <= MAX_ABI_BYTES);
        Self {
            bytes,
            parked_step_id: None,
            done_wakes: Vec::new(),
        }
    }

    fn err(error: &str) -> Self {
        Self::from_serializable(&ErrorReply { ok: false, error })
    }
}

#[expect(unsafe_code, reason = "Wasm ABI JSON command bridge")]
#[unsafe(no_mangle)]
pub extern "C" fn leary_call(ptr: u32, len: u32) -> u64 {
    let size = len as usize;
    let owned = ALLOCS.with(|map| map.borrow().get(&ptr).copied() == Some(size));
    let reply = if !owned || size == 0 || size > MAX_ABI_BYTES {
        DispatchReply::err("invalid ABI input buffer")
    } else {
        let bytes = unsafe { std::slice::from_raw_parts(ptr as usize as *const u8, size) };
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dispatch_bytes(bytes))) {
            Ok(res) => res,
            Err(_) => DispatchReply::err("internal wasm panic"),
        }
    };
    write_response(reply)
}

fn dispatch_bytes(bytes: &[u8]) -> DispatchReply {
    if bytes.len() > MAX_ABI_BYTES {
        return DispatchReply::err("ABI payload exceeds size limit");
    }
    let Value::Object(mut obj) = (match serde_json::from_slice::<Value>(bytes) {
        Ok(val) => val,
        Err(err) => {
            return DispatchReply::err(&format!("invalid command JSON: {err}"));
        }
    }) else {
        return DispatchReply::err("invalid command JSON: expected object");
    };
    let Some(Value::String(cmd)) = obj.remove("cmd") else {
        return DispatchReply::err("invalid command JSON: missing string `cmd`");
    };

    let parse_err = |msg: String| DispatchReply::err(&format!("invalid command JSON: {msg}"));

    match cmd.as_str() {
        "init" => {
            let config: ServerConfig = match take_req(&mut obj, "config") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            match Engine::new(config) {
                Ok(engine) => {
                    let max_host_step_turns = engine.max_host_step_turns();
                    ENGINE.with(|slot| *slot.borrow_mut() = Some(engine));
                    DispatchReply::from_serializable(&InitReply {
                        ok: true,
                        max_host_step_turns,
                    })
                }
                Err(err) => DispatchReply::err(&err.to_string()),
            }
        }
        "start_request" => {
            let caller: Caller = match take_req(&mut obj, "caller") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let request = match take_req_val(&mut obj, "request") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let now_ms: u64 = match take_req(&mut obj, "nowMs") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            with_engine_step(|engine| engine.start_request(caller, request, now_ms))
        }
        "start_ingest_event" => {
            let scope: EventScope = match take_req(&mut obj, "scope") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let name: String = match take_req(&mut obj, "name") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let data = match take_req_val(&mut obj, "data") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let idempotency_key: Option<String> = match take_opt(&mut obj, "idempotencyKey") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let max_wake: Option<usize> = match take_opt(&mut obj, "maxWake") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let now_ms: u64 = match take_req(&mut obj, "nowMs") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            with_engine_step(|engine| {
                engine.start_ingest_event(scope, name, data, idempotency_key, max_wake, now_ms)
            })
        }
        "start_continue_wake" => {
            let token: String = match take_req(&mut obj, "token") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let max_wake: Option<usize> = match take_opt(&mut obj, "maxWake") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let now_ms: u64 = match take_req(&mut obj, "nowMs") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            with_engine_step(|engine| engine.start_continue_wake(&token, max_wake, now_ms))
        }
        "resume_step" => {
            let step_id: u64 = match take_req(&mut obj, "stepId") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let result: EffectResult = match take_req(&mut obj, "result") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let now_ms: Option<u64> = match take_opt(&mut obj, "nowMs") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            with_engine_step(|engine| {
                if let Some(t) = now_ms {
                    engine.update_clock(t);
                }
                engine.resume_step(step_id, result)
            })
        }
        "abort_step" => {
            let step_id: u64 = match take_req(&mut obj, "stepId") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let now_ms: u64 = match take_req(&mut obj, "nowMs") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            with_engine_step(|engine| engine.abort_step(step_id, now_ms))
        }
        "cancel_step" => {
            let step_id: u64 = match take_req(&mut obj, "stepId") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            with_engine(|engine| {
                engine.cancel_step(step_id);
                DispatchReply::from_serializable(&OkReply { ok: true })
            })
        }
        "active_steps" => with_engine(|engine| {
            DispatchReply::from_serializable(&ActiveStepsReply {
                ok: true,
                count: engine.active_steps(),
            })
        }),
        other => DispatchReply::err(&format!("invalid command JSON: unknown cmd `{other}`")),
    }
}

fn with_engine(f: impl FnOnce(&mut Engine) -> DispatchReply) -> DispatchReply {
    ENGINE.with(|slot| match slot.borrow_mut().as_mut() {
        Some(engine) => f(engine),
        None => DispatchReply::err("engine not initialized; call init first"),
    })
}

fn with_engine_step(f: impl FnOnce(&mut Engine) -> StepOutput) -> DispatchReply {
    ENGINE.with(|slot| match slot.borrow_mut().as_mut() {
        Some(engine) => {
            let output = f(engine);
            let (parked_step_id, done_wakes) = match &output {
                StepOutput::NeedEffect { step_id, .. } => (Some(*step_id), Vec::new()),
                StepOutput::Done { wakes, .. } => (None, wakes.clone()),
            };
            let bytes = serde_json::to_vec(&StepReply {
                ok: true,
                output: &output,
            })
            .ok()
            .filter(|b| b.len() <= MAX_ABI_BYTES);
            DispatchReply {
                bytes,
                parked_step_id,
                done_wakes,
            }
        }
        None => DispatchReply::err("engine not initialized; call init first"),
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
    let full = OversizeFallback {
        ok: false,
        error: "ABI response exceeded size limit",
        abort_step_id: parked_step_id,
        wakes: done_wakes,
    };
    if let Ok(bytes) = serde_json::to_vec(&full)
        && bytes.len() <= MAX_ABI_BYTES
    {
        return bytes;
    }
    if let Some(step_id) = parked_step_id
        && let Ok(bytes) = serde_json::to_vec(&OversizeFallback {
            ok: false,
            error: "ABI response exceeded size limit",
            abort_step_id: Some(step_id),
            wakes: &[],
        })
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
    let bytes = match reply.bytes {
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
