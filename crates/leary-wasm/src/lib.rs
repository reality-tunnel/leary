use std::alloc::{Layout, alloc, dealloc};
use std::cell::RefCell;

use leary::{Caller, EffectResult, Engine, EventScope, ServerConfig};
use serde::Deserialize;
use serde_json::{Value, json};

const MAX_ABI_BYTES: usize = 4 * 1024 * 1024;

thread_local! {
    static ENGINE: RefCell<Option<Engine>> = const { RefCell::new(None) };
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
        #[serde(rename = "nowMs")]
        now_ms: u64,
    },
    ResumeStep {
        #[serde(rename = "stepId")]
        step_id: u64,
        result: EffectResult,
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
    1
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
    let ptr = unsafe { alloc(layout) };
    ptr as usize as u32
}

#[expect(unsafe_code, reason = "Wasm linear memory deallocator")]
#[unsafe(no_mangle)]
pub extern "C" fn leary_dealloc(ptr: u32, len: u32) {
    let size = len as usize;
    if ptr == 0 || size == 0 || size > MAX_ABI_BYTES {
        return;
    }
    let Ok(layout) = Layout::from_size_align(size, 1) else {
        return;
    };
    unsafe { dealloc(ptr as usize as *mut u8, layout) };
}

#[expect(unsafe_code, reason = "Wasm ABI JSON command bridge")]
#[unsafe(no_mangle)]
pub extern "C" fn leary_call(ptr: u32, len: u32) -> u64 {
    let size = len as usize;
    let response = if ptr == 0 || size == 0 || size > MAX_ABI_BYTES {
        json!({ "ok": false, "error": "invalid ABI input slice" })
    } else {
        let bytes = unsafe { std::slice::from_raw_parts(ptr as usize as *const u8, size) };
        dispatch_bytes(bytes)
    };
    write_response(&response)
}

fn dispatch_bytes(bytes: &[u8]) -> Value {
    let cmd: Command = match serde_json::from_slice(bytes) {
        Ok(cmd) => cmd,
        Err(err) => return json!({ "ok": false, "error": format!("invalid command JSON: {err}") }),
    };

    match cmd {
        Command::Init { config } => match Engine::new(config) {
            Ok(engine) => {
                ENGINE.with(|slot| *slot.borrow_mut() = Some(engine));
                json!({ "ok": true })
            }
            Err(err) => json!({ "ok": false, "error": err.to_string() }),
        },
        Command::StartRequest {
            caller,
            request,
            now_ms,
        } => with_engine(|engine| {
            let output = engine.start_request(caller, request, now_ms);
            json!({ "ok": true, "output": output })
        }),
        Command::StartIngestEvent {
            scope,
            name,
            data,
            now_ms,
        } => with_engine(|engine| {
            let output = engine.start_ingest_event(scope, name, data, now_ms);
            json!({ "ok": true, "output": output })
        }),
        Command::ResumeStep { step_id, result } => with_engine(|engine| {
            let output = engine.resume_step(step_id, result);
            json!({ "ok": true, "output": output })
        }),
        Command::CancelStep { step_id } => with_engine(|engine| {
            engine.cancel_step(step_id);
            json!({ "ok": true })
        }),
        Command::ActiveSteps => {
            with_engine(|engine| json!({ "ok": true, "count": engine.active_steps() }))
        }
    }
}

fn with_engine(f: impl FnOnce(&mut Engine) -> Value) -> Value {
    ENGINE.with(|slot| match slot.borrow_mut().as_mut() {
        Some(engine) => f(engine),
        None => json!({ "ok": false, "error": "engine not initialized; call init first" }),
    })
}

#[expect(
    unsafe_code,
    reason = "Copy serialized JSON response into Wasm linear memory"
)]
fn write_response(value: &Value) -> u64 {
    let bytes = serde_json::to_vec(value)
        .unwrap_or_else(|_| br#"{"ok":false,"error":"serialization failed"}"#.to_vec());
    let Ok(len) = u32::try_from(bytes.len()) else {
        return 0;
    };
    let ptr = leary_alloc(len);
    if ptr == 0 {
        return 0;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr as usize as *mut u8, bytes.len());
    }
    ((u64::from(ptr)) << 32) | u64::from(len)
}
