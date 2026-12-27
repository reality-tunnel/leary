#![cfg(target_arch = "wasm32")]

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::cell::RefCell;
use std::collections::HashMap;

use leary::{
    Caller, EffectResult, Engine, EventScope, ServerConfig, StepOutput, WebhookErrorCategory,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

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

fn de_some<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCommand {
    cmd: String,
    #[serde(default)]
    config: Option<ServerConfig>,
    #[serde(default)]
    caller: Option<Caller>,
    #[serde(default, deserialize_with = "de_some")]
    request: Option<Value>,
    #[serde(default)]
    now_ms: Option<u64>,
    #[serde(default)]
    scope: Option<EventScope>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, deserialize_with = "de_some")]
    data: Option<Value>,
    #[serde(default)]
    idempotency_key: Option<String>,
    #[serde(default)]
    max_wake: Option<usize>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    step_id: Option<u64>,
    #[serde(default)]
    result: Option<EffectResult>,
    #[serde(default, deserialize_with = "de_some")]
    subscription_id: Option<Value>,
    #[serde(default)]
    arguments: Option<Value>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    max_age_ms: Option<u64>,
    #[serde(default)]
    heartbeat_ms: Option<u64>,
    #[serde(default)]
    emit_heartbeat_if_empty: Option<bool>,
    #[serde(default)]
    event_id: Option<String>,
    #[serde(default)]
    after_id: Option<String>,
    #[serde(default)]
    webhook_id: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    event_cursor: Option<String>,
    #[serde(default)]
    expected_generation: Option<u64>,
    #[serde(default)]
    reset_cursor: Option<bool>,
    #[serde(default)]
    status: Option<u16>,
    #[serde(default)]
    error: Option<WebhookErrorCategory>,
    #[serde(default)]
    attempt: Option<u32>,
    #[serde(default)]
    code: Option<i64>,
    #[serde(default)]
    message: Option<String>,
}

fn req_field<T>(opt: Option<T>, key: &str) -> Result<T, String> {
    opt.ok_or_else(|| format!("missing field `{key}`"))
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
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return DispatchReply::err("invalid command JSON: expected object");
    }
    let raw: RawCommand = match serde_json::from_slice(bytes) {
        Ok(val) => val,
        Err(err) => {
            return DispatchReply::err(&format!("invalid command JSON: {err}"));
        }
    };

    let parse_err = |msg: String| DispatchReply::err(&format!("invalid command JSON: {msg}"));

    match raw.cmd.as_str() {
        "init" => {
            let config = match req_field(raw.config, "config") {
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
            let caller = match req_field(raw.caller, "caller") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let request = match req_field(raw.request, "request") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let now_ms = match req_field(raw.now_ms, "nowMs") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            with_engine_step(|engine| engine.start_request(caller, request, now_ms))
        }
        "start_event_stream" => {
            let caller = match req_field(raw.caller, "caller") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let request = match req_field(raw.request, "request") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let now_ms = match req_field(raw.now_ms, "nowMs") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            with_engine_step(|engine| engine.start_event_stream(caller, request, now_ms))
        }
        "start_event_stream_poll" => {
            let caller = match req_field(raw.caller, "caller") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let subscription_id = match req_field(raw.subscription_id, "subscriptionId") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let name = match req_field(raw.name, "name") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let cursor = match req_field(raw.cursor, "cursor") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let heartbeat_ms = match req_field(raw.heartbeat_ms, "heartbeatMs") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let now_ms = match req_field(raw.now_ms, "nowMs") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let emit_heartbeat_if_empty = raw.emit_heartbeat_if_empty.unwrap_or(false);
            with_engine_step(|engine| {
                engine.start_event_stream_poll(
                    caller,
                    subscription_id,
                    name,
                    raw.arguments,
                    cursor,
                    raw.max_age_ms,
                    heartbeat_ms,
                    emit_heartbeat_if_empty,
                    now_ms,
                )
            })
        }
        "start_webhook_dispatch" => {
            let scope = match req_field(raw.scope, "scope") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let event_id = match req_field(raw.event_id, "eventId") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let now_ms = match req_field(raw.now_ms, "nowMs") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            with_engine_step(|engine| {
                engine.start_webhook_dispatch(scope, event_id, raw.after_id, now_ms)
            })
        }
        "start_webhook_replay" => {
            let sub_id = match req_field(
                raw.subscription_id
                    .and_then(|v| v.as_str().map(str::to_owned)),
                "subscriptionId",
            ) {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let now_ms = match req_field(raw.now_ms, "nowMs") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            with_engine_step(|engine| {
                engine.start_webhook_replay(sub_id, raw.cursor, raw.max_age_ms, now_ms)
            })
        }
        "start_webhook_resign" => {
            let sub_id = match req_field(
                raw.subscription_id
                    .and_then(|v| v.as_str().map(str::to_owned)),
                "subscriptionId",
            ) {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let webhook_id = match req_field(raw.webhook_id, "webhookId") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let body = match req_field(raw.body, "body") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let now_ms = match req_field(raw.now_ms, "nowMs") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            with_engine_step(|engine| {
                engine.start_webhook_resign_with_generation(
                    sub_id,
                    raw.expected_generation,
                    webhook_id,
                    body,
                    now_ms,
                )
            })
        }
        "start_webhook_record_outcome" => {
            let sub_id = match req_field(
                raw.subscription_id
                    .and_then(|v| v.as_str().map(str::to_owned)),
                "subscriptionId",
            ) {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let event_cursor = match req_field(raw.event_cursor, "eventCursor") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let attempt = match req_field(raw.attempt, "attempt") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let now_ms = match req_field(raw.now_ms, "nowMs") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            with_engine_step(|engine| {
                engine.start_webhook_record_outcome_with_options(
                    sub_id,
                    event_cursor,
                    raw.expected_generation,
                    raw.reset_cursor.unwrap_or(false),
                    raw.status,
                    raw.error,
                    attempt,
                    now_ms,
                )
            })
        }
        "start_webhook_terminate" => {
            let sub_id = match req_field(
                raw.subscription_id
                    .and_then(|v| v.as_str().map(str::to_owned)),
                "subscriptionId",
            ) {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let code = match req_field(raw.code, "code") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let message = match req_field(raw.message, "message") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let now_ms = match req_field(raw.now_ms, "nowMs") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            with_engine_step(|engine| {
                engine.start_webhook_terminate(sub_id, code, message, raw.data, now_ms)
            })
        }
        "start_ingest_event" => {
            let scope = match req_field(raw.scope, "scope") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let name = match req_field(raw.name, "name") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let data = match req_field(raw.data, "data") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let now_ms = match req_field(raw.now_ms, "nowMs") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            with_engine_step(|engine| {
                engine.start_ingest_event(
                    scope,
                    name,
                    data,
                    raw.idempotency_key,
                    raw.max_wake,
                    now_ms,
                )
            })
        }
        "start_continue_wake" => {
            let token = match req_field(raw.token, "token") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let now_ms = match req_field(raw.now_ms, "nowMs") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            with_engine_step(|engine| engine.start_continue_wake(&token, raw.max_wake, now_ms))
        }
        "resume_step" => {
            let step_id = match req_field(raw.step_id, "stepId") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let result = match req_field(raw.result, "result") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let now_ms = raw.now_ms;
            with_engine_step(|engine| {
                if let Some(t) = now_ms {
                    engine.update_clock(t);
                }
                engine.resume_step(step_id, result)
            })
        }
        "abort_step" => {
            let step_id = match req_field(raw.step_id, "stepId") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            let now_ms = match req_field(raw.now_ms, "nowMs") {
                Ok(v) => v,
                Err(e) => return parse_err(e),
            };
            with_engine_step(|engine| engine.abort_step(step_id, now_ms))
        }
        "cancel_step" => {
            let step_id = match req_field(raw.step_id, "stepId") {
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
