use std::sync::{Arc, Mutex};

use oxc_allocator::Allocator;
use oxc_ast::AstKind;
use oxc_ast::ast::{
    ArrowFunctionExpression, BindingPattern, ExportDefaultDeclarationKind, Expression, Function,
    Program, Statement,
};
use oxc_parser::{ParseOptions, Parser, ParserReturn};
use oxc_semantic::SemanticBuilder;
use oxc_span::{GetSpan, SourceType, Span};
use psychoscript::{
    Args, CompileOptions, Compiled, Data, DiagnosticKind, HostCtx, HostError, HostFunction,
    HostResult, HostValue, Limits, ProgramOptions, Runtime, Session, Translate, TranslateFunctions,
    TranslatePromises, Val, from_bytes, to_bytes,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::labels::{
    EnforceError, LABEL_OUTPUT_VIOLATION_KIND, LABEL_VIOLATION_KIND, LabelPolicy, SinkMode,
};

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
    LabelPolicy(String),
    Runtime(String),
    SnapshotTooLarge { bytes: usize, max: usize },
    Snapshot(String),
}

impl std::fmt::Display for VmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Compile(msg)
            | Self::Limit(msg)
            | Self::LabelPolicy(msg)
            | Self::Runtime(msg)
            | Self::Snapshot(msg) => f.write_str(msg),
            Self::SnapshotTooLarge { bytes, max } => {
                write!(f, "snapshot size {bytes} exceeds limit {max}")
            }
        }
    }
}

struct LabelBridge {
    inbound: Option<HostValue>,
    expect_outbound: bool,
    outbound: Option<Result<VmTurn, VmError>>,
    preflight_err: Option<VmError>,
}

pub(crate) struct WorkflowSession {
    session: Session,
    max_snapshot_bytes: usize,
    bridge: Option<Arc<Mutex<LabelBridge>>>,
}

const HARNESS_PRELUDE: &str = "const __leary_boot = (function() { \
const $create = Object.create; \
const $freeze = Object.freeze; \
const $Promise = Promise; \
const $resolve = $Promise.resolve.bind($Promise); \
const $reject = $Promise.reject.bind($Promise); \
const $then = $Promise.prototype.then; \
const $call = Function.prototype.call; \
const $apply = Function.prototype.apply; \
const $Error = Error; \
const $String = String; \
$freeze($Promise.prototype); \
function mkError(message) { const o = $create(null); o.status = \"error\"; o.message = message; return o; } \
function errMsg(err) { try { return $String(err && err.message ? err.message : err); } catch { return \"workflow error\"; } } \
function makeTurn(status, payload) { \
const o = $create(null); \
o.status = status; \
if (status === \"call\") { o.name = payload.name; o.args = payload.args; } \
else if (status === \"elicit\") { o.message = payload.message; o.requestedSchema = payload.requestedSchema; } \
else if (status === \"wait_event\") { o.eventName = payload.eventName; o.filter = payload.filter; } \
else if (status === \"emit_event\") { o.eventName = payload.eventName; o.payload = payload.payload; } \
return o; \
} \
return function(factory) { \
let pending = null; \
let outcome = null; \
function pause(status, payload) { \
if (pending !== null) { return $reject(new $Error(\"concurrent leary operations are not supported\")); } \
return new $Promise((resolve, reject) => { const p = $create(null); p.status = status; p.payload = payload; p.resolve = resolve; p.reject = reject; pending = p; }); \
} \
const ctx = $create(null); \
ctx.call = function(name, args) { const p = $create(null); p.name = name; p.args = args === undefined ? $create(null) : args; return pause(\"call\", p); }; \
ctx.elicit = function(message, requestedSchema) { const p = $create(null); p.message = message; p.requestedSchema = requestedSchema; return pause(\"elicit\", p); }; \
ctx.waitEvent = function(eventName, filter) { const p = $create(null); p.eventName = eventName; p.filter = filter === undefined ? null : filter; return pause(\"wait_event\", p); }; \
ctx.emitEvent = function(eventName, payload) { const p = $create(null); p.eventName = eventName; p.payload = payload === undefined ? $create(null) : payload; return pause(\"emit_event\", p); }; \
$freeze(ctx); \
function pollState() { \
if (outcome !== null) { return outcome; } \
if (pending !== null) { return makeTurn(pending.status, pending.payload); } \
return mkError(\"workflow stalled without settling\"); \
} \
async function drain() { \
while (pending === null && outcome === null) { await $resolve(); } \
return pollState(); \
} \
const exports = $create(null); \
exports.start = async function(input) { \
$call.call($then, $call.call($then, $resolve(), () => factory()(input, ctx)), \
(value) => { const d = $create(null); d.status = \"done\"; d.value = value === undefined ? null : value; outcome = d; }, \
(err) => { outcome = mkError(errMsg(err)); }, \
); \
return drain(); \
}; \
exports.resume = async function(ok, value) { \
const cur = pending; \
if (cur === null) { return mkError(\"workflow is not paused\"); } \
pending = null; \
if (ok) { cur.resolve(value); } else { cur.reject(new $Error($String(value))); } \
return drain(); \
}; \
return $freeze(exports); \
}; \
})(); ";

const HARNESS_PRELUDE_LABELED: &str = "const __leary_boot = (function() { \
const $Object = Object; \
const $create = $Object.create; \
const $freeze = $Object.freeze; \
const $defineProp = $Object.defineProperty; \
const $getProto = $Object.getPrototypeOf; \
const $getOwnDesc = $Object.getOwnPropertyDescriptor; \
const $keys = $Object.keys; \
const $getOwnSymbols = $Object.getOwnPropertySymbols; \
const $assign = $Object.assign; \
const $ObjProto = $Object.prototype; \
const $propEnum = $ObjProto.propertyIsEnumerable; \
const $Promise = Promise; \
const $PromiseProto = $Promise.prototype; \
const $resolve = $Promise.resolve.bind($Promise); \
const $reject = $Promise.reject.bind($Promise); \
const $then = $PromiseProto.then; \
const $call = Function.prototype.call; \
const $apply = Function.prototype.apply; \
const $Error = Error; \
const $ErrorProto = $Error.prototype; \
const $SyntaxError = SyntaxError; \
const $RangeError = RangeError; \
const $TypeError = TypeError; \
const $String = String; \
const $StringProto = $String.prototype; \
const $normalize = $StringProto.normalize; \
const $strMatch = $StringProto.match; \
const $strSearch = $StringProto.search; \
const $strMatchAll = $StringProto.matchAll; \
const $ArrayProto = Array.prototype; \
const $arrPop = $ArrayProto.pop; \
const $arrShift = $ArrayProto.shift; \
const $arrReverse = $ArrayProto.reverse; \
const $arrUnshift = $ArrayProto.unshift; \
const $arrSplice = $ArrayProto.splice; \
const $arrFill = $ArrayProto.fill; \
const $arrCopyWithin = $ArrayProto.copyWithin; \
const $jsonParse = JSON.parse; \
const $Map = Map; \
const $MapGet = $Map.prototype.get; \
const $MapSet = $Map.prototype.set; \
const $MapHas = $Map.prototype.has; \
const $MapForEach = $Map.prototype.forEach; \
const $Set = Set; \
const $SetHas = $Set.prototype.has; \
const $SetForEach = $Set.prototype.forEach; \
const $Headers = Headers; \
const $HeadersHas = $Headers.prototype.has; \
const $HeadersForEach = $Headers.prototype.forEach; \
const $URLSearchParams = URLSearchParams; \
const $ParamsHas = $URLSearchParams.prototype.has; \
const $ParamsForEach = $URLSearchParams.prototype.forEach; \
const $RegExpProto = RegExp.prototype; \
const $LIMIT = $create(null); \
const $desc = $create(null); \
$desc.writable = true; \
$desc.enumerable = true; \
$desc.configurable = true; \
function $def(o, k, v) { $desc.value = v; $defineProp(o, k, $desc); $desc.value = undefined; } \
function $push(a, v) { $def(a, a.length, v); } \
const $takeIn = __leary_take_in; \
const $prepareTurn = __leary_prepare_turn; \
const $emitTurn = __leary_emit_turn; \
$freeze($PromiseProto); \
$Object.assign = function assign(target) { \
if (target === null || target === undefined) { return $assign(target); } \
const to = $Object(target); \
for (let i = 1; i < arguments.length; i++) { \
const src = arguments[i]; \
if (src === null || src === undefined) { continue; } \
const ks = $keys(src); \
for (let j = 0; j < ks.length; j++) { const k = ks[j]; to[k] = src[k]; } \
const syms = $getOwnSymbols(src); \
for (let j = 0; j < syms.length; j++) { const s = syms[j]; if ($call.call($propEnum, src, s)) { to[s] = src[s]; } } \
} \
return to; \
}; \
JSON.parse = function parse(text, reviver) { \
try { return arguments.length > 1 ? $jsonParse(text, reviver) : $jsonParse(text); } \
catch { throw arguments.length > 1 ? new $Error(\"JSON.parse failed\") : new $SyntaxError(\"invalid JSON\"); } \
}; \
$StringProto.normalize = function normalize(form) { \
try { return arguments.length > 0 ? $call.call($normalize, this, form) : $call.call($normalize, this); } \
catch { throw new $RangeError(\"invalid normalization form\"); } \
}; \
$StringProto.match = function match(re) { \
try { return arguments.length > 0 ? $call.call($strMatch, this, re) : $call.call($strMatch, this); } \
catch { throw new $SyntaxError(\"invalid regular expression\"); } \
}; \
$StringProto.search = function search(re) { \
try { return arguments.length > 0 ? $call.call($strSearch, this, re) : $call.call($strSearch, this); } \
catch { throw new $SyntaxError(\"invalid regular expression\"); } \
}; \
$StringProto.matchAll = function matchAll(re) { \
try { return arguments.length > 0 ? $call.call($strMatchAll, this, re) : $call.call($strMatchAll, this); } \
catch { throw new $TypeError(\"invalid regular expression\"); } \
}; \
$ArrayProto.pop = function pop() { \
try { return $call.call($arrPop, this); } \
catch { throw new $TypeError(\"cannot modify array\"); } \
}; \
$ArrayProto.shift = function shift() { \
try { return $call.call($arrShift, this); } \
catch { throw new $TypeError(\"cannot modify array\"); } \
}; \
$ArrayProto.reverse = function reverse() { \
try { return $call.call($arrReverse, this); } \
catch { throw new $TypeError(\"cannot modify array\"); } \
}; \
$ArrayProto.push = __leary_arr_push; \
$ArrayProto.unshift = function unshift() { \
try { return $apply.call($arrUnshift, this, arguments); } \
catch { throw new $TypeError(\"cannot modify array\"); } \
}; \
$ArrayProto.splice = function splice() { \
try { return $apply.call($arrSplice, this, arguments); } \
catch { throw new $TypeError(\"cannot modify array\"); } \
}; \
$ArrayProto.fill = function fill() { \
try { return $apply.call($arrFill, this, arguments); } \
catch { throw new $TypeError(\"cannot modify array\"); } \
}; \
$ArrayProto.copyWithin = function copyWithin() { \
try { return $apply.call($arrCopyWithin, this, arguments); } \
catch { throw new $TypeError(\"cannot modify array\"); } \
}; \
function errVal(err) { try { return err !== null && (typeof err === \"object\" || typeof err === \"function\") && \"message\" in err ? err.message : err; } catch { return \"workflow error\"; } } \
function classify(u) { \
const p = $getProto(u); \
if (p === $ObjProto || p === null) { return 0; } \
try { $call.call($SetHas, u, undefined); return 1; } catch {} \
try { $call.call($MapHas, u, undefined); return 2; } catch {} \
try { $call.call($HeadersHas, u, \"x\"); return 5; } catch {} \
try { $call.call($ParamsHas, u, \"x\"); return 6; } catch {} \
for (let q = p; q !== null; q = $getProto(q)) { \
if (q === $PromiseProto) { return 3; } \
if (q === $ErrorProto) { return 4; } \
if (q === $RegExpProto) { return 7; } \
} \
return 0; \
} \
function findProp(u, k) { \
for (let cur = u; cur !== null; cur = $getProto(cur)) { \
const d = $getOwnDesc(cur, k); \
if (d !== undefined) { \
if ($getOwnDesc(d, \"get\") !== undefined) { return [1, d.get]; } \
return [2, d.value]; \
} \
} \
return null; \
} \
const $helpers = $create(null); \
$helpers.getProto = $getProto; \
$helpers.objProto = $ObjProto; \
$helpers.create = $create; \
$helpers.toStr = $String; \
$helpers.classify = classify; \
$helpers.findProp = findProp; \
$helpers.setValues = function(v, max) { const out = []; try { $call.call($SetForEach, v, (x) => { if (out.length >= max) { throw $LIMIT; } $push(out, x); }); } catch (e) { if (e === $LIMIT) { return null; } throw e; } return out; }; \
$helpers.mapEntries = function(v, max) { const out = []; try { $call.call($MapForEach, v, (val, key) => { if (out.length >= max) { throw $LIMIT; } $push(out, [key, val]); }); } catch (e) { if (e === $LIMIT) { return null; } throw e; } return out; }; \
$helpers.newMap = function(pairs) { const m = new $Map(); for (let i = 0; i < pairs.length; i++) { $call.call($MapSet, m, pairs[i][0], pairs[i][1]); } return m; }; \
$helpers.headersEntries = function(v, max) { const out = []; try { $call.call($HeadersForEach, v, (val, key) => { if (out.length >= max) { throw $LIMIT; } $push(out, [key, val]); }); } catch (e) { if (e === $LIMIT) { return null; } throw e; } return out; }; \
$helpers.paramsEntries = function(v, max) { const out = []; try { $call.call($ParamsForEach, v, (val, key) => { if (out.length >= max) { throw $LIMIT; } $push(out, [key, val]); }); } catch (e) { if (e === $LIMIT) { return null; } throw e; } return out; }; \
$helpers.mapHas = function(m, k) { return $call.call($MapHas, m, k); }; \
$helpers.mapGet = function(m, k) { return $call.call($MapGet, m, k); }; \
$freeze($helpers); \
async function prepare(v) { \
const resolved = new $Map(); \
let cur = v; \
for (let round = 0; round < 16; round++) { \
const batch = []; \
const out = $prepareTurn(cur, $helpers, resolved, batch); \
if (batch.length === 0) { return out; } \
for (let i = 0; i < batch.length; i++) { \
const p = batch[i]; \
const val = await $call.call($then, p, (x) => x); \
$call.call($MapSet, resolved, p, val); \
} \
cur = out; \
} \
throw new $Error(\"too many nested promises\"); \
} \
return function(factory) { \
let pending = null; \
let outcome = null; \
function pause(status, arg1, arg2) { \
if (pending !== null || outcome !== null) { return $reject(new $Error(\"concurrent leary operations are not supported\")); } \
return new $Promise((resolve, reject) => { const p = $create(null); p.status = status; p.arg1 = arg1; p.arg2 = arg2; p.resolve = resolve; p.reject = reject; pending = p; }); \
} \
const ctx = $create(null); \
ctx.call = function(name, args) { return pause(\"call\", name, args); }; \
ctx.elicit = function(message, requestedSchema) { return pause(\"elicit\", message, requestedSchema); }; \
ctx.waitEvent = function(eventName, filter) { return pause(\"wait_event\", eventName, filter); }; \
ctx.emitEvent = function(eventName, payload) { return pause(\"emit_event\", eventName, payload); }; \
$freeze(ctx); \
async function emitState() { \
if (outcome !== null) { const a1 = await prepare(outcome.arg1); $emitTurn(outcome.status, a1, null); return null; } \
if (pending !== null) { const a1 = await prepare(pending.arg1); const a2 = await prepare(pending.arg2); $emitTurn(pending.status, a1, a2); return null; } \
$emitTurn(\"error\", \"workflow stalled without settling\", null); \
return null; \
} \
async function drain() { \
while (pending === null && outcome === null) { await $resolve(); } \
return emitState(); \
} \
const exports = $create(null); \
exports.start = async function(input) { \
$call.call($then, $call.call($then, $resolve(), () => factory()(input, ctx)), \
(value) => { const d = $create(null); d.status = \"done\"; d.arg1 = value; outcome = d; }, \
(err) => { const d = $create(null); d.status = \"error\"; d.arg1 = errVal(err); outcome = d; }, \
); \
return drain(); \
}; \
exports.resume = async function(ok) { \
const val = $takeIn(); \
const cur = pending; \
if (cur === null) { $emitTurn(\"error\", \"workflow is not paused\", null); return null; } \
pending = null; \
if (ok) { cur.resolve(val); } else { cur.reject(new $Error($String(val))); } \
return drain(); \
}; \
return $freeze(exports); \
}; \
})(); ";

/// Lines the harness puts ahead of the author's first line.
const WRAPPER_LINES: u32 = 1;
/// No longer than `export default `, so replacing it leaves the entry function's column unchanged.
const ENTRY_BINDING: &str = "const __leary=";
const RESERVED_PREFIX: &str = "__leary";
const MAX_ENTRY_PARAMS: usize = 2;
const MAX_SOURCE_NESTING: usize = 384;
const SNAPSHOT_FORMAT_PLAIN: u64 = 4;
const SNAPSHOT_FORMAT_LABELED: u64 = 8;

/// A workflow compiled into the harness, ready to start or restore sessions.
#[derive(Debug, Clone)]
pub(crate) struct PreparedWorkflow {
    compiled: Compiled,
    labels_enabled: bool,
    pub(crate) build_tag: String,
}

/// Accepts either one async function expression (e.g. `run.toString()`) or a standalone
/// `.workflow.ts` module whose only export is `export default async function`.
/// Author code keeps its own lines and columns, below [`WRAPPER_LINES`] of harness.
pub(crate) fn prepare_workflow(
    name: &str,
    source: &str,
    typescript: bool,
    limits: &VmLimits,
    label_policy: &LabelPolicy,
) -> Result<PreparedWorkflow, String> {
    let fail = |msg: String| format!("workflow {name}: {msg}");
    if source.len() > psychoscript::DEFAULT_MAX_SOURCE_BYTES {
        return Err(fail(format!(
            "source size {} exceeds limit {}",
            source.len(),
            psychoscript::DEFAULT_MAX_SOURCE_BYTES
        )));
    }
    if exceeds_nesting_limit(source, MAX_SOURCE_NESTING) {
        return Err(fail(format!(
            "source nesting depth exceeds limit {MAX_SOURCE_NESTING}"
        )));
    }

    let allocator = Allocator::default();
    let module = parse(&allocator, source, SourceType::ts().with_module(true));
    if module.program.hashbang.is_some() {
        return Err(fail(
            "hashbang directives are not allowed in workflows".to_owned(),
        ));
    }

    let prelude = if label_policy.is_enabled() {
        HARNESS_PRELUDE_LABELED
    } else {
        HARNESS_PRELUDE
    };
    let (wrapped_source, typescript) = if module
        .program
        .body
        .iter()
        .any(Statement::is_module_declaration)
    {
        let (body, entry_expr) = prepare_module(source, &module).map_err(fail)?;
        (
            format!("{prelude}return __leary_boot(() => {{\n{body}\nreturn {entry_expr};\n}});\n"),
            true,
        )
    } else {
        let text = format!("(\n{source}\n)");
        let source_type = if typescript {
            SourceType::ts().with_module(true)
        } else {
            SourceType::mjs()
        };
        let parsed = parse(&allocator, &text, source_type);
        check_function_expression(source, &text, &parsed).map_err(fail)?;
        (
            format!("{prelude}return __leary_boot(() => (\n{source}\n));\n"),
            typescript,
        )
    };

    verify_wrapped_structure(&allocator, &wrapped_source, typescript).map_err(fail)?;

    let compiled = make_runtime(limits)
        .compile_with(
            &wrapped_source,
            &CompileOptions::new()
                .typescript(typescript)
                .line_offset(WRAPPER_LINES),
        )
        .map_err(|diag| {
            let at = diag
                .location
                .map(|(line, col)| format!(" (line {line}, column {col})"))
                .unwrap_or_default();
            fail(format!("{}{at}", diag.message))
        })?;
    let build_tag = build_tag(&wrapped_source, typescript, label_policy.policy_hash());
    Ok(PreparedWorkflow {
        compiled,
        labels_enabled: label_policy.is_enabled(),
        build_tag,
    })
}

/// Conservative lexical upper bound on syntax nesting depth so `oxc_parser` cannot overflow
/// the Wasm linear stack on adversarial inputs (nested brackets, unary/binary/ternary/member
/// chains, template substitutions, comments, regexes, or TypeScript generic lists).
fn exceeds_nesting_limit(source: &str, max_depth: usize) -> bool {
    let mut scan = NestingScan::new(source.as_bytes());
    scan.run();
    scan.finish() > max_depth
}

#[derive(Clone, Copy, PartialEq)]
enum SlashMode {
    Regex,
    Division,
    Either,
}

#[derive(Clone, Copy, PartialEq)]
struct PrevToken {
    slash: SlashMode,
    ends_stmt: bool,
}

const PREV_START: PrevToken = PrevToken {
    slash: SlashMode::Regex,
    ends_stmt: false,
};
const PREV_VALUE: PrevToken = PrevToken {
    slash: SlashMode::Division,
    ends_stmt: true,
};
const PREV_PREFIX: PrevToken = PrevToken {
    slash: SlashMode::Division,
    ends_stmt: false,
};
const PREV_BRACE: PrevToken = PrevToken {
    slash: SlashMode::Either,
    ends_stmt: true,
};
const PREV_EITHER: PrevToken = PrevToken {
    slash: SlashMode::Either,
    ends_stmt: false,
};

struct NestingFrame {
    open: u8,
    tokens: usize,
    child: usize,
    best: usize,
    chained: usize,
    control: bool,
    ambiguous: bool,
    angles: usize,
}

impl NestingFrame {
    fn new(open: u8, control: bool) -> Self {
        Self {
            open,
            tokens: 0,
            child: 0,
            best: 0,
            chained: 0,
            control,
            ambiguous: false,
            angles: 0,
        }
    }

    fn end_item(&mut self) {
        self.best = self.best.max(self.tokens.saturating_add(self.child));
        self.tokens = 0;
        self.child = 0;
        self.angles = 0;
    }

    fn close(&mut self) -> usize {
        self.end_item();
        1usize
            .saturating_add(self.best)
            .saturating_add(self.chained)
    }
}

struct NestingScan<'a> {
    src: &'a [u8],
    at: usize,
    frames: Vec<NestingFrame>,
    prev: PrevToken,
    newline: bool,
    control: bool,
    dot: bool,
    raw_prefix: bool,
}

impl<'a> NestingScan<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self {
            src,
            at: 0,
            frames: vec![NestingFrame::new(b'\0', false)],
            prev: PREV_START,
            newline: false,
            control: false,
            dot: false,
            raw_prefix: false,
        }
    }

    fn finish(mut self) -> usize {
        let mut child = 0usize;
        while let Some(mut frame) = self.frames.pop() {
            frame.child = frame.child.max(child);
            child = frame.close();
        }
        child
    }

    fn run(&mut self) {
        if self.src.starts_with(b"#!") {
            self.raw(false);
        }
        while let Some(&b) = self.src.get(self.at) {
            match b {
                b'\n' | b'\r' => {
                    self.newline = true;
                    self.at += 1;
                }
                0xe2 if is_unicode_line_sep(self.src, self.at) => {
                    self.newline = true;
                    self.at += 3;
                }
                b' ' | b'\t' | 0x0b | 0x0c => self.at += 1,
                b'/' if self.peek(1) == Some(b'/') => {
                    self.at = find_line_end(self.src, self.at);
                }
                b'/' if self.peek(1) == Some(b'*') => {
                    let rest = self.src.get(self.at + 2..).unwrap_or_default();
                    let closed = rest.windows(2).position(|w| w == b"*/");
                    let body = &rest[..closed.unwrap_or(rest.len())];
                    if find_line_end(body, 0) < body.len() {
                        self.newline = true;
                    }
                    self.at += 2 + closed.map_or(rest.len(), |n| n + 2);
                }
                b'<' if self.src[self.at..].starts_with(b"<!--") => self.raw(false),
                b'-' if self.src[self.at..].starts_with(b"-->")
                    && (self.newline || self.prev == PREV_START) =>
                {
                    self.raw(false);
                }
                b'(' | b'[' | b'{' => {
                    self.token(false);
                    let control = b == b'(' && self.control;
                    let mut frame = NestingFrame::new(b, control);
                    if b == b'(' && self.raw_prefix {
                        frame.ambiguous = true;
                    }
                    self.frames.push(frame);
                    self.after(PREV_START);
                    self.at += 1;
                }
                b')' | b']' | b'}' => {
                    self.at += 1;
                    self.close(b);
                }
                b',' if self.frames.last().is_some_and(|f| f.angles > 0) => {
                    self.token(false);
                    self.after(PREV_START);
                    self.at += 1;
                }
                b';' | b',' => {
                    if let Some(top) = self.frames.last_mut() {
                        top.end_item();
                    }
                    self.after(PREV_START);
                    self.at += 1;
                }
                b'\'' | b'"' => {
                    let start = self.at;
                    self.token(true);
                    if !self.scan_string(b) {
                        self.at = start;
                        self.raw(true);
                        return;
                    }
                    self.after(PREV_VALUE);
                }
                b'`' => {
                    self.token(false);
                    self.at += 1;
                    self.scan_template();
                }
                b'/' => match self.prev.slash {
                    SlashMode::Regex => {
                        let start = self.at;
                        self.token(false);
                        if !self.scan_regex() {
                            self.at = start;
                            self.raw(true);
                            return;
                        }
                        self.after(PREV_VALUE);
                    }
                    SlashMode::Division if self.newline => self.raw(false),
                    SlashMode::Division => {
                        self.token(false);
                        self.after(PREV_START);
                        self.at += 1;
                    }
                    SlashMode::Either => self.raw(false),
                },
                b'#' => {
                    self.token(false);
                    self.at += 1;
                    self.skip_ident_run();
                    self.after(PREV_VALUE);
                }
                b'0'..=b'9' => {
                    self.token(true);
                    self.scan_number();
                    self.after(PREV_VALUE);
                }
                b'.' if self.peek(1).is_some_and(|c| c.is_ascii_digit()) => {
                    self.token(true);
                    self.scan_number();
                    self.after(PREV_VALUE);
                }
                _ if is_ident_start(b) => self.scan_word(),
                b'.' if self.src[self.at..].starts_with(b"...") => {
                    self.token(false);
                    self.after(PREV_START);
                    self.at += 3;
                }
                b'.' => {
                    self.token(false);
                    self.after(PREV_START);
                    self.dot = true;
                    self.at += 1;
                }
                b'<' => {
                    self.token(false);
                    if let Some(top) = self.frames.last_mut() {
                        top.angles = top.angles.saturating_add(1);
                    }
                    self.after(PREV_START);
                    self.at += 1;
                }
                b'>' => {
                    self.token(false);
                    let arrow = self.at.checked_sub(1).and_then(|i| self.src.get(i)) == Some(&b'=');
                    if !arrow && let Some(top) = self.frames.last_mut() {
                        top.angles = top.angles.saturating_sub(1);
                    }
                    self.after(if arrow { PREV_START } else { PREV_EITHER });
                    self.at += 1;
                }
                b'!' if self.prev.slash != SlashMode::Regex => {
                    self.token(false);
                    self.after(PREV_EITHER);
                    self.at += 1;
                }
                b'+' | b'-' => {
                    self.token(false);
                    let doubled = self.at.checked_sub(1).and_then(|i| self.src.get(i)) == Some(&b);
                    self.after(if doubled { PREV_EITHER } else { PREV_START });
                    self.at += 1;
                }
                b'\\' => self.raw(true),
                _ if b >= 0x80 => {
                    if let Some(ch) = self.peek_utf8_char()
                        && is_js_whitespace(ch)
                    {
                        self.at += ch.len_utf8();
                        continue;
                    }
                    self.token(true);
                    self.skip_ident_run();
                    self.after(PREV_EITHER);
                }
                _ => {
                    self.token(false);
                    self.after(PREV_START);
                    self.at += 1;
                }
            }
        }
    }

    fn peek(&self, offset: usize) -> Option<u8> {
        self.src.get(self.at.saturating_add(offset)).copied()
    }

    fn token(&mut self, starts_stmt: bool) {
        if let Some(top) = self.frames.last_mut() {
            if self.newline && starts_stmt && self.prev.ends_stmt {
                top.end_item();
            }
            top.tokens = top.tokens.saturating_add(1);
        }
        self.newline = false;
    }

    fn after(&mut self, prev: PrevToken) {
        self.prev = prev;
        self.control = false;
        self.dot = false;
        self.raw_prefix = false;
    }

    fn peek_utf8_char(&self) -> Option<char> {
        let rest = self.src.get(self.at..)?;
        let len = rest.len().min(4);
        for n in (1..=len).rev() {
            if let Ok(s) = std::str::from_utf8(&rest[..n]) {
                return s.chars().next();
            }
        }
        None
    }

    fn skip_ident_run(&mut self) {
        while let Some(&b) = self.src.get(self.at) {
            if is_ident_start(b) || b.is_ascii_digit() {
                self.at += 1;
            } else if b == b'\\' {
                self.raw(true);
                return;
            } else if b >= 0x80 {
                if let Some(ch) = self.peek_utf8_char() {
                    if is_js_whitespace(ch) || is_unicode_line_sep(self.src, self.at) {
                        break;
                    }
                    self.at += ch.len_utf8();
                } else {
                    self.at += 1;
                }
            } else {
                break;
            }
        }
    }

    fn raw(&mut self, to_end: bool) {
        let in_template = self.frames.iter().any(|f| f.open == b'$');
        let line = find_line_end(self.src, self.at);
        let stops_at_unicode_sep = line < self.src.len() && is_unicode_line_sep(self.src, line);
        let rest = &self.src[self.at..line];
        let spans_lines = in_template
            || stops_at_unicode_sep
            || rest.contains(&b'`')
            || rest.windows(2).any(|w| w == b"/*")
            || rest.ends_with(b"\\");
        let end = if to_end || spans_lines {
            self.src.len()
        } else {
            line
        };
        self.newline = false;
        let mut saw_delim = false;
        for &b in &self.src[self.at..end] {
            if b.is_ascii_whitespace() {
                continue;
            }
            if let Some(top) = self.frames.last_mut() {
                top.tokens = top.tokens.saturating_add(1);
            }
            if matches!(b, b'(' | b')' | b'[' | b']' | b'{' | b'}') {
                saw_delim = true;
            } else if b == b'<'
                && let Some(top) = self.frames.last_mut()
            {
                top.angles = top.angles.saturating_add(1);
            }
        }
        if saw_delim && end < self.src.len() {
            for frame in &mut self.frames {
                frame.ambiguous = true;
            }
        }
        self.at = end;
        self.after(PREV_EITHER);
        self.raw_prefix = end < self.src.len();
    }

    fn close(&mut self, b: u8) {
        let expected = match b {
            b')' => b'(',
            b']' => b'[',
            _ => b'{',
        };
        let matches_top = self.frames.len() > 1
            && self
                .frames
                .last()
                .is_some_and(|f| f.open == expected || (f.open == b'$' && b == b'}'));
        if !matches_top {
            self.token(false);
            self.after(PREV_EITHER);
            return;
        }
        let Some(mut frame) = self.frames.pop() else {
            return;
        };
        let depth = frame.close();
        if let Some(parent) = self.frames.last_mut() {
            parent.child = parent.child.max(depth);
        }
        match frame.open {
            b'$' => self.scan_template(),
            _ if frame.ambiguous => self.after(PREV_EITHER),
            b'{' => self.after(PREV_BRACE),
            _ if frame.control => self.after(PREV_START),
            _ => self.after(PREV_VALUE),
        }
    }

    fn scan_word(&mut self) {
        let start = self.at;
        while self
            .src
            .get(self.at)
            .is_some_and(|&c| is_ident_start(c) || c.is_ascii_digit())
        {
            self.at += 1;
        }
        if self.src.get(self.at) == Some(&b'\\') {
            self.raw(true);
            return;
        }
        let has_ident_tail = self.src.get(self.at).is_some_and(|&b| {
            b >= 0x80
                && !is_unicode_line_sep(self.src, self.at)
                && self.peek_utf8_char().is_none_or(|ch| !is_js_whitespace(ch))
        });
        if has_ident_tail {
            self.skip_ident_run();
            self.token(true);
            self.after(PREV_EITHER);
            return;
        }
        let word = &self.src[start..self.at];
        let member = self.dot;
        let continues = !member
            && matches!(
                word,
                b"in"
                    | b"instanceof"
                    | b"of"
                    | b"else"
                    | b"catch"
                    | b"finally"
                    | b"while"
                    | b"extends"
                    | b"as"
                    | b"satisfies"
                    | b"is"
            );
        self.token(!continues);
        if matches!(word, b"else" | b"do")
            && let Some(top) = self.frames.last_mut()
        {
            top.chained = top.chained.saturating_add(1);
        }
        if self.raw_prefix {
            let rearm = matches!(word, b"if" | b"for" | b"while" | b"with" | b"await");
            self.after(PREV_EITHER);
            self.raw_prefix = rearm;
            return;
        }
        let prev = match word {
            _ if member => PREV_VALUE,
            b"this" | b"null" | b"true" | b"false" | b"super" => PREV_VALUE,
            b"await" | b"yield" | b"of" | b"let" | b"const" | b"void" => PREV_EITHER,
            b"get" | b"set" | b"static" | b"async" | b"accessor" => PREV_PREFIX,
            _ if is_ts_type_word(word) => PREV_PREFIX,
            _ if is_expr_keyword(word) => PREV_START,
            _ => PREV_VALUE,
        };
        let control = !member
            && (matches!(word, b"if" | b"for" | b"while" | b"with")
                || (self.control && word == b"await"));
        self.after(prev);
        self.control = control;
    }

    fn scan_string(&mut self, quote: u8) -> bool {
        self.at += 1;
        while let Some(&c) = self.src.get(self.at) {
            self.at += 1;
            match c {
                b'\\'
                    if self
                        .src
                        .get(self.at..)
                        .is_some_and(|s| s.starts_with(b"\r\n")) =>
                {
                    self.at += 2;
                }
                b'\\' => self.at += 1,
                b'\n' | b'\r' => return false,
                _ if c == quote => return true,
                _ => {}
            }
        }
        false
    }

    fn scan_template(&mut self) {
        while let Some(&c) = self.src.get(self.at) {
            self.at += 1;
            match c {
                b'\\' => self.at += 1,
                b'`' => {
                    self.after(PREV_VALUE);
                    return;
                }
                b'$' if self.src.get(self.at) == Some(&b'{') => {
                    self.at += 1;
                    self.frames.push(NestingFrame::new(b'$', false));
                    self.after(PREV_START);
                    return;
                }
                _ => {}
            }
        }
    }

    fn scan_regex(&mut self) -> bool {
        self.at += 1;
        let mut in_class = false;
        loop {
            let Some(&c) = self.src.get(self.at) else {
                return false;
            };
            if matches!(c, b'\n' | b'\r') || is_unicode_line_sep(self.src, self.at) {
                return false;
            }
            self.at += 1;
            match c {
                b'\\' => {
                    let next = self.src.get(self.at);
                    if next.is_none_or(|&n| matches!(n, b'\n' | b'\r'))
                        || is_unicode_line_sep(self.src, self.at)
                    {
                        return false;
                    }
                    self.at += 1;
                }
                b'[' => in_class = true,
                b']' => in_class = false,
                b'/' if !in_class => break,
                _ => {}
            }
        }
        while self.src.get(self.at).is_some_and(|&c| is_ident_start(c)) {
            self.at += 1;
        }
        true
    }

    fn scan_number(&mut self) {
        let radix_prefix = self.src.get(self.at) == Some(&b'0')
            && matches!(self.peek(1), Some(b'x' | b'X' | b'b' | b'B' | b'o' | b'O'));
        if radix_prefix {
            self.at += 2;
            while self
                .src
                .get(self.at)
                .is_some_and(|&c| c.is_ascii_alphanumeric() || c == b'_')
            {
                self.at += 1;
            }
            return;
        }
        let mut seen_dot = false;
        let mut seen_exp = false;
        if self.src.get(self.at) == Some(&b'.') {
            seen_dot = true;
            self.at += 1;
        }
        while let Some(&c) = self.src.get(self.at) {
            if c.is_ascii_digit() || c == b'_' {
                self.at += 1;
            } else if c == b'.' && !seen_dot && !seen_exp {
                seen_dot = true;
                self.at += 1;
            } else if matches!(c, b'e' | b'E') && !seen_exp {
                seen_exp = true;
                self.at += 1;
                if matches!(self.src.get(self.at), Some(b'+' | b'-')) {
                    self.at += 1;
                }
            } else if c == b'n' && !seen_dot && !seen_exp {
                self.at += 1;
                break;
            } else {
                break;
            }
        }
    }
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

fn is_js_whitespace(ch: char) -> bool {
    ch.is_whitespace() || ch == '\u{FEFF}'
}

fn is_unicode_line_sep(src: &[u8], at: usize) -> bool {
    src.get(at..)
        .is_some_and(|s| s.starts_with(&[0xe2, 0x80, 0xa8]) || s.starts_with(&[0xe2, 0x80, 0xa9]))
}

fn find_line_end(src: &[u8], at: usize) -> usize {
    (at..src.len())
        .find(|&i| matches!(src[i], b'\n' | b'\r') || is_unicode_line_sep(src, i))
        .unwrap_or(src.len())
}

fn is_ts_type_word(word: &[u8]) -> bool {
    matches!(
        word,
        b"abstract"
            | b"as"
            | b"asserts"
            | b"infer"
            | b"is"
            | b"keyof"
            | b"readonly"
            | b"satisfies"
            | b"unique"
    )
}

fn is_expr_keyword(word: &[u8]) -> bool {
    matches!(
        word,
        b"break"
            | b"case"
            | b"catch"
            | b"class"
            | b"const"
            | b"continue"
            | b"debugger"
            | b"default"
            | b"delete"
            | b"do"
            | b"else"
            | b"export"
            | b"extends"
            | b"finally"
            | b"for"
            | b"function"
            | b"if"
            | b"import"
            | b"in"
            | b"instanceof"
            | b"new"
            | b"return"
            | b"switch"
            | b"throw"
            | b"try"
            | b"typeof"
            | b"var"
            | b"void"
            | b"while"
            | b"with"
    )
}

fn verify_wrapped_structure(
    allocator: &Allocator,
    wrapped_source: &str,
    typescript: bool,
) -> Result<(), String> {
    let source_type = if typescript {
        SourceType::ts().with_module(true)
    } else {
        SourceType::mjs()
    };
    let parsed = Parser::new(allocator, wrapped_source, source_type)
        .with_options(ParseOptions {
            allow_return_outside_function: true,
            preserve_parens: false,
            ..ParseOptions::default()
        })
        .parse();
    if let Some(err) = first_parse_error(AuthorText::wrapped(wrapped_source), &parsed) {
        return Err(err);
    }
    let body = &parsed.program.body;
    if body.len() != 2 {
        return Err("wrapped workflow has unexpected top-level statements".to_owned());
    }
    let has_boot = matches!(
        &body[0],
        Statement::VariableDeclaration(decl)
            if decl.declarations.len() == 1
                && matches!(
                    &decl.declarations[0].id,
                    BindingPattern::BindingIdentifier(id) if id.name == "__leary_boot"
                )
    );
    let has_return = matches!(
        &body[1],
        Statement::ReturnStatement(ret)
            if matches!(
                &ret.argument,
                Some(Expression::CallExpression(call))
                    if matches!(&call.callee, Expression::Identifier(id) if id.name == "__leary_boot")
                        && call.arguments.len() == 1
                        && matches!(call.arguments[0].as_expression(), Some(Expression::ArrowFunctionExpression(_)))
            )
    );
    if !has_boot || !has_return {
        return Err("wrapped workflow structure verification failed".to_owned());
    }
    Ok(())
}

fn parse<'a>(allocator: &'a Allocator, text: &'a str, source_type: SourceType) -> ParserReturn<'a> {
    Parser::new(allocator, text, source_type)
        .with_options(ParseOptions {
            preserve_parens: false,
            ..ParseOptions::default()
        })
        .parse()
}

fn first_parse_error(text: AuthorText<'_>, parsed: &ParserReturn<'_>) -> Option<String> {
    if let Some(diag) = parsed.diagnostics.errors().next() {
        let at = diag
            .labels
            .as_ref()
            .first()
            .map(|label| text.location(label.offset()))
            .unwrap_or_default();
        return Some(format!("syntax error: {}{at}", diag.message));
    }
    parsed
        .fatal_error
        .then(|| "syntax error: unexpected token".to_owned())
}

fn check_function_expression(
    raw_source: &str,
    text: &str,
    parsed: &ParserReturn<'_>,
) -> Result<(), String> {
    let text = AuthorText::wrapped(text);
    if let Some(err) = first_parse_error(text, parsed) {
        if raw_source.contains("[native code]") {
            return Err(
                "source is native code; pass an inline async function or a .workflow.ts module"
                    .to_owned(),
            );
        }
        return Err(err);
    }
    let program = &parsed.program;
    if program.hashbang.is_some() {
        return Err("hashbang directives are not allowed in workflows".to_owned());
    }
    let entry = match (program.directives.is_empty(), program.body.as_slice()) {
        (true, [Statement::ExpressionStatement(stmt)]) => match &stmt.expression {
            Expression::FunctionExpression(f) => Entry::Function(f),
            Expression::ArrowFunctionExpression(f) => Entry::Arrow(f),
            _ => return Err(NOT_A_FUNCTION.to_owned()),
        },
        _ => return Err(NOT_A_FUNCTION.to_owned()),
    };
    entry.check(text)?;
    check_semantics(text, program, entry.span())
}

const NOT_A_FUNCTION: &str =
    "source must be a single async function expression or a .workflow.ts module";

fn blank_preserving_positions(slice: &str) -> String {
    slice
        .chars()
        .flat_map(|c| {
            if matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}') {
                std::iter::repeat_n(c, 1)
            } else {
                std::iter::repeat_n(' ', c.len_utf16())
            }
        })
        .collect()
}

fn prepare_module(source: &str, parsed: &ParserReturn<'_>) -> Result<(String, String), String> {
    let text = AuthorText {
        code: source,
        line_offset: 0,
    };
    if let Some(err) = first_parse_error(text, parsed) {
        return Err(err);
    }
    let program = &parsed.program;
    let mut edits: Vec<(u32, u32, String)> = Vec::new();
    let mut entry: Option<(Entry<'_, '_>, String)> = None;
    for stmt in &program.body {
        match stmt {
            Statement::ImportDeclaration(decl) => {
                if !decl.import_kind.is_type() {
                    return Err(format!(
                        "value imports are not allowed in workflows; use `import type`{}",
                        text.location(decl.span.start)
                    ));
                }
                let raw = source
                    .get(decl.span.start as usize..decl.span.end as usize)
                    .unwrap_or_default();
                edits.push((
                    decl.span.start,
                    decl.span.end,
                    blank_preserving_positions(raw),
                ));
            }
            Statement::ExportDefaultDeclaration(decl) => {
                if entry.is_some() {
                    return Err(format!(
                        "workflow modules may only have one `export default`{}",
                        text.location(decl.span.start)
                    ));
                }
                let (found, named_fn) = match &decl.declaration {
                    ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                        if f.body.is_none() {
                            return Err(format!(
                                "ambient function declarations are not allowed as workflow entry{}",
                                text.location(decl.span.start)
                            ));
                        }
                        (
                            Entry::Function(f),
                            f.id.as_ref().map(|id| id.name.to_string()),
                        )
                    }
                    ExportDefaultDeclarationKind::FunctionExpression(f) => {
                        (Entry::Function(f), None)
                    }
                    ExportDefaultDeclarationKind::ArrowFunctionExpression(f) => {
                        (Entry::Arrow(f), None)
                    }
                    _ => {
                        return Err(format!(
                            "`export default` must be an async function{}",
                            text.location(decl.span.start)
                        ));
                    }
                };
                let inner = found.span();
                let prefix_raw = source
                    .get(decl.span.start as usize..inner.start as usize)
                    .unwrap_or_default();
                let prefix = blank_preserving_positions(prefix_raw);
                let entry_expr = if let Some(fn_name) = named_fn {
                    edits.push((decl.span.start, inner.start, prefix));
                    fn_name
                } else {
                    let (first, rest) = prefix.split_at(
                        prefix
                            .find(['\n', '\r', '\u{2028}', '\u{2029}'])
                            .unwrap_or(prefix.len()),
                    );
                    let width = first.chars().count();
                    edits.push((
                        decl.span.start,
                        inner.start,
                        format!("{ENTRY_BINDING:<width$}{rest}"),
                    ));
                    let suffix = blank_preserving_positions(
                        source
                            .get(inner.end as usize..decl.span.end as usize)
                            .unwrap_or_default(),
                    );
                    let suffix = suffix.strip_prefix(' ').unwrap_or(&suffix);
                    edits.push((inner.end, decl.span.end, format!(";{suffix}")));
                    "__leary".to_owned()
                };
                entry = Some((found, entry_expr));
            }
            other if other.is_module_declaration() => {
                return Err(format!(
                    "workflow modules may only `export default` one async function{}",
                    text.location(other.span().start)
                ));
            }
            _ => {}
        }
    }
    let Some((entry, entry_expr)) = entry else {
        return Err("workflow module must `export default` an async function".to_owned());
    };
    entry.check(text)?;
    check_semantics(text, program, entry.span())?;

    let mut out = String::with_capacity(source.len() + ENTRY_BINDING.len());
    let mut cursor = 0usize;
    for (start, end, replacement) in edits {
        out.push_str(source.get(cursor..start as usize).unwrap_or_default());
        out.push_str(&replacement);
        cursor = end as usize;
    }
    out.push_str(source.get(cursor..).unwrap_or_default());
    Ok((out, entry_expr))
}

enum Entry<'a, 'b> {
    Function(&'b Function<'a>),
    Arrow(&'b ArrowFunctionExpression<'a>),
}

impl Entry<'_, '_> {
    fn span(&self) -> Span {
        match self {
            Self::Function(f) => f.span,
            Self::Arrow(f) => f.span,
        }
    }

    fn check(&self, text: AuthorText<'_>) -> Result<(), String> {
        let (is_async, is_generator, params) = match self {
            Self::Function(f) => (f.r#async, f.generator, &f.params),
            Self::Arrow(f) => (f.r#async, false, &f.params),
        };
        let at = text.location(self.span().start);
        if !is_async {
            return Err(format!("workflow entry must be an async function{at}"));
        }
        if is_generator {
            return Err(format!("workflow entry must not be a generator{at}"));
        }
        let count = params.items.len() + usize::from(params.rest.is_some());
        if count > MAX_ENTRY_PARAMS {
            return Err(format!(
                "workflow entry takes at most (input, leary) parameters{at}"
            ));
        }
        Ok(())
    }
}

fn check_semantics(text: AuthorText<'_>, program: &Program<'_>, entry: Span) -> Result<(), String> {
    let built = SemanticBuilder::new()
        .with_check_syntax_error(true)
        .with_build_nodes(true)
        .build(program);
    if let Some(diag) = built.diagnostics.errors().next() {
        return Err(format!("syntax error: {}", diag.message));
    }
    let semantic = built.semantic;
    let scoping = semantic.scoping();
    let nodes = semantic.nodes();

    if let Some(reserved) = scoping
        .symbol_ids()
        .find(|id| scoping.symbol_name(*id).starts_with(RESERVED_PREFIX))
    {
        return Err(format!(
            "identifier `{}` uses the reserved `{RESERVED_PREFIX}` prefix{}",
            scoping.symbol_name(reserved),
            text.location(scoping.symbol_span(reserved).start)
        ));
    }

    let globals = psychoscript::global_names();
    let mut unresolved: Vec<(u32, &str)> = scoping
        .root_unresolved_references()
        .iter()
        .filter(|(name, _)| {
            let n = name.as_str();
            n == "require" || !globals.contains(&n)
        })
        .filter_map(|(name, refs)| {
            let is_arguments = name.as_str() == "arguments";
            refs.iter()
                .map(|id| scoping.get_reference(*id))
                .filter(|r| r.is_value() && !r.flags().is_value_as_type())
                .filter(|r| {
                    !is_arguments
                        || !nodes
                            .ancestors(r.node_id())
                            .any(|a| matches!(a.kind(), AstKind::Function(_)))
                })
                .map(|r| nodes.get_node(r.node_id()).kind().span().start)
                .min()
                .map(|at| (at, name.as_str()))
        })
        .collect();
    unresolved.sort_unstable();
    if let Some((at, name)) = unresolved.first() {
        return Err(format!(
            "`{name}` is not defined inside the workflow; workflows run in a sandbox and cannot capture outer variables{}",
            text.location(*at)
        ));
    }

    for node in nodes.iter() {
        match node.kind() {
            AstKind::ImportExpression(imp) => {
                return Err(format!(
                    "dynamic `import()` is not allowed in workflows{}",
                    text.location(imp.span.start)
                ));
            }
            AstKind::ThisExpression(_) => {
                let owner = nodes.ancestors(node.id()).find_map(|a| match a.kind() {
                    AstKind::Function(f) => Some(f.span == entry),
                    AstKind::StaticBlock(_) => Some(false),
                    AstKind::PropertyDefinition(p)
                        if p.value
                            .as_ref()
                            .is_some_and(|v| v.span().contains_inclusive(node.kind().span())) =>
                    {
                        Some(false)
                    }
                    _ => None,
                });
                if owner.unwrap_or(true) {
                    return Err(format!(
                        "workflow entry must not use `this`{}",
                        text.location(node.kind().span().start)
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct AuthorText<'a> {
    code: &'a str,
    line_offset: u32,
}

impl<'a> AuthorText<'a> {
    fn wrapped(code: &'a str) -> Self {
        Self {
            code,
            line_offset: WRAPPER_LINES,
        }
    }

    fn location(self, offset: u32) -> String {
        let prefix = self.code.get(..offset as usize).unwrap_or(self.code);
        let line = (prefix.matches('\n').count() + 1)
            .saturating_sub(self.line_offset as usize)
            .max(1);
        let column = prefix
            .rsplit('\n')
            .next()
            .map_or(0, |l| l.encode_utf16().count())
            + 1;
        format!(" (line {line}, column {column})")
    }
}

pub(crate) fn build_tag(wrapped_source: &str, typescript: bool, policy_hash: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
    hasher.update(if typescript { b":ts:" } else { b":js:" });
    if !policy_hash.is_empty() {
        hasher.update(b"labels:");
        hasher.update(policy_hash.as_bytes());
        hasher.update(b":");
    }
    hasher.update(wrapped_source.as_bytes());
    hex::encode(hasher.finalize())
}

fn make_runtime(limits: &VmLimits) -> Runtime {
    Runtime::make().limits(Limits {
        timeout_ms: Some(limits.timeout_ms),
        max_output_bytes: Some(limits.max_output_bytes),
        max_result_bytes: Some(limits.max_output_bytes),
        max_heap_bytes: Some(limits.max_heap_bytes),
        max_steps: Some(limits.max_steps),
        ..Limits::default()
    })
}

fn make_labeled_runtime(
    limits: &VmLimits,
    policy: Arc<LabelPolicy>,
    bridge: Arc<Mutex<LabelBridge>>,
) -> Runtime {
    let hook_policy = Arc::clone(&policy);
    let max_output_bytes = limits.max_output_bytes;
    let max_heap_bytes = usize::try_from(limits.max_heap_bytes).unwrap_or(usize::MAX);
    make_runtime(limits)
        .translate(Translate {
            functions: TranslateFunctions::Drop,
            promises: TranslatePromises::Error,
        })
        .labels(move |decision| hook_policy.check_decision(decision))
        .globals(move |_run| {
            let bridge_in = Arc::clone(&bridge);
            let take_in = HostFunction::new(move |args, _call| -> HostResult {
                if !args.is_empty() {
                    return Err(HostError::new("invalid bridge call").into());
                }
                let Ok(mut guard) = bridge_in.lock() else {
                    return Err(HostError::new("bridge lock failed").into());
                };
                guard
                    .inbound
                    .take()
                    .ok_or_else(|| HostError::new("bridge input not armed").into())
            });
            let bridge_prep = Arc::clone(&bridge);
            let policy_prep = Arc::clone(&policy);
            let prepare_turn = HostFunction::direct(move |ctx, args| {
                prepare_turn_direct(
                    ctx,
                    args,
                    &policy_prep,
                    &bridge_prep,
                    max_output_bytes,
                    max_heap_bytes,
                )
            });
            let bridge_push = Arc::clone(&bridge);
            let policy_push = Arc::clone(&policy);
            let arr_push = HostFunction::direct(move |ctx, args| {
                arr_push_direct(ctx, args, &policy_push, &bridge_push)
            });
            let bridge_out = Arc::clone(&bridge);
            let policy_out = Arc::clone(&policy);
            let emit_turn = HostFunction::new(move |args, _call| -> HostResult {
                let Ok(mut guard) = bridge_out.lock() else {
                    return Err(HostError::new("bridge lock failed").into());
                };
                if !guard.expect_outbound || guard.outbound.is_some() {
                    return Err(HostError::new("bridge output not armed").into());
                }
                guard.outbound = Some(decode_labeled_turn(&args, &policy_out, max_output_bytes));
                Ok(HostValue::Null)
            });
            [
                ("__leary_take_in", HostValue::from(take_in)),
                ("__leary_prepare_turn", HostValue::from(prepare_turn)),
                ("__leary_arr_push", HostValue::from(arr_push)),
                ("__leary_emit_turn", HostValue::from(emit_turn)),
            ]
        })
}

fn arr_push_direct<'a>(
    ctx: &mut HostCtx<'a>,
    args: Args<'a>,
    policy: &LabelPolicy,
    bridge: &Arc<Mutex<LabelBridge>>,
) -> Result<Val<'a>, Val<'a>> {
    let this = args.this();
    let own_labels = ctx.labels(this);
    if ctx.is_array(this) {
        if args.is_empty() {
            if ctx.is_frozen(this) {
                return Err(ctx.type_error("cannot modify array"));
            }
            return match ctx.array_len(this) {
                Some(n) => {
                    let v = Val::num(n as f64);
                    Ok(match own_labels {
                        Some(lbls) => ctx.label(v, &lbls),
                        None => v,
                    })
                }
                None => ctx.get(this, "length"),
            };
        }
        for i in 0..args.len() {
            match ctx.array_push(this, args.get(i)) {
                Ok(_) => {}
                Err(_) if ctx.is_fatal() => return Err(Val::undefined()),
                Err(_) => return Err(ctx.type_error("cannot modify array")),
            }
        }
        return match ctx.array_len(this) {
            Some(n) => {
                let v = Val::num(n as f64);
                Ok(match own_labels {
                    Some(lbls) => ctx.label(v, &lbls),
                    None => v,
                })
            }
            None => ctx.get(this, "length"),
        };
    }

    let len_val = match ctx.get(this, "length") {
        Ok(v) => v,
        Err(_) if ctx.is_fatal() => return Err(Val::undefined()),
        Err(_) => return Err(ctx.type_error("cannot modify array")),
    };
    let mut combined = own_labels.unwrap_or_default();
    if let Some(ll) = ctx.labels(len_val) {
        combined = combined.union(&ll);
    }
    if !combined.is_empty() && !policy.allows_control_flow(&combined) {
        if let Ok(mut guard) = bridge.lock()
            && guard.preflight_err.is_none()
        {
            guard.preflight_err = Some(VmError::LabelPolicy(
                "workflow blocked by label policy".to_owned(),
            ));
        }
        return Err(ctx.error("workflow blocked by label policy"));
    }
    let mut len = len_val.as_f64().unwrap_or(0.0).max(0.0) as u64;
    for i in 0..args.len() {
        let key = len.to_string();
        if ctx.set(this, &key, args.get(i)).is_err() {
            if ctx.is_fatal() {
                return Err(Val::undefined());
            }
            return Err(ctx.type_error("cannot modify array"));
        }
        len = len.saturating_add(1);
    }
    let out_len = Val::num(len as f64);
    let out_len = if combined.is_empty() {
        out_len
    } else {
        ctx.label(out_len, &combined)
    };
    if ctx.set(this, "length", out_len).is_err() {
        if ctx.is_fatal() {
            return Err(Val::undefined());
        }
        return Err(ctx.type_error("cannot modify array"));
    }
    Ok(out_len)
}

fn new_label_bridge() -> Arc<Mutex<LabelBridge>> {
    Arc::new(Mutex::new(LabelBridge {
        inbound: None,
        expect_outbound: false,
        outbound: None,
        preflight_err: None,
    }))
}

const MAX_PREPARE_DEPTH: usize = 128;
const MAX_PREPARE_PROMISES: usize = 64;

struct PrepareState<'p, 'a> {
    policy: &'p LabelPolicy,
    bridge: &'p Arc<Mutex<LabelBridge>>,
    get_proto: Val<'a>,
    obj_proto_id: Option<u64>,
    object_create: Val<'a>,
    classify: Val<'a>,
    find_prop: Val<'a>,
    to_str: Val<'a>,
    set_values: Val<'a>,
    map_entries: Val<'a>,
    new_map: Val<'a>,
    headers_entries: Val<'a>,
    params_entries: Val<'a>,
    map_has: Val<'a>,
    map_get: Val<'a>,
    resolved: Val<'a>,
    batch: Val<'a>,
    kind_cache: std::collections::HashMap<u64, u8>,
    seen_batch: std::collections::HashSet<u64>,
    ancestors: Vec<u64>,
    nodes_left: usize,
    unlabeled_bytes_left: usize,
    raw_bytes_left: usize,
}

impl<'p, 'a> PrepareState<'p, 'a> {
    fn fail_preflight(&self, ctx: &mut HostCtx<'a>, err: VmError) -> Val<'a> {
        let msg = err.to_string();
        if let Ok(mut guard) = self.bridge.lock()
            && guard.preflight_err.is_none()
        {
            guard.preflight_err = Some(err);
        }
        ctx.error(&msg)
    }

    fn charge_node(&mut self, ctx: &mut HostCtx<'a>) -> Result<(), Val<'a>> {
        if self.nodes_left == 0 {
            return Err(self.fail_preflight(
                ctx,
                VmError::Limit("workflow output exceeded size limit".to_owned()),
            ));
        }
        self.nodes_left -= 1;
        Ok(())
    }

    fn charge_bytes(
        &mut self,
        ctx: &mut HostCtx<'a>,
        raw_len: usize,
        charge_unlabeled: bool,
    ) -> Result<(), Val<'a>> {
        if raw_len > self.raw_bytes_left {
            return Err(self.fail_preflight(
                ctx,
                VmError::Limit("workflow output exceeded size limit".to_owned()),
            ));
        }
        self.raw_bytes_left -= raw_len;
        if charge_unlabeled {
            if raw_len > self.unlabeled_bytes_left {
                return Err(self.fail_preflight(
                    ctx,
                    VmError::Limit("workflow output exceeded size limit".to_owned()),
                ));
            }
            self.unlabeled_bytes_left -= raw_len;
        }
        Ok(())
    }

    fn make_null_obj(&self, ctx: &mut HostCtx<'a>) -> Result<Val<'a>, Val<'a>> {
        ctx.call(self.object_create, Val::undefined(), &[Val::null()])
    }

    fn define_prop(
        &self,
        ctx: &mut HostCtx<'a>,
        obj: Val<'a>,
        key: &str,
        val: Val<'a>,
    ) -> Result<(), Val<'a>> {
        // `obj` is created via `Object.create(null)`, so it has no prototype chain and cannot
        // invoke any inherited prototype setters.
        ctx.set(obj, key, val)
    }

    fn read_error_text(
        &mut self,
        ctx: &mut HostCtx<'a>,
        v: Val<'a>,
        plain: Val<'a>,
        own_labels: Option<&psychoscript::Labels>,
        prop: &str,
        default_text: &str,
    ) -> Result<Val<'a>, Val<'a>> {
        let deny_cf = own_labels.is_some_and(|l| !self.policy.allows_control_flow(l));
        let prop_val = ctx.string(prop);
        let desc = ctx.call(self.find_prop, Val::undefined(), &[plain, prop_val])?;
        let raw = if desc.is_null() {
            Val::undefined()
        } else {
            let tag = ctx.get_index(desc, 0)?.as_f64().unwrap_or(0.0) as u8;
            if tag == 1 && deny_cf {
                return Err(self.fail_preflight(
                    ctx,
                    VmError::LabelPolicy("workflow blocked by label policy".to_owned()),
                ));
            }
            let got = ctx.get(v, prop)?;
            if tag == 1 {
                self.kind_cache.clear();
            }
            got
        };

        if raw.is_undefined() {
            self.charge_bytes(
                ctx,
                default_text.len().saturating_add(2),
                own_labels.is_none() && ctx.labels(raw).is_none(),
            )?;
            let s = ctx.string(default_text);
            return Ok(match ctx.labels(raw) {
                Some(lbls) => ctx.label(s, &lbls),
                None => s,
            });
        }

        if let Some(len) = ctx.with_str(raw, str::len) {
            self.charge_bytes(
                ctx,
                len.saturating_add(2),
                own_labels.is_none() && ctx.labels(raw).is_none(),
            )?;
            return Ok(raw);
        }

        let mut combined = own_labels.cloned().unwrap_or_default();
        if let Some(rl) = ctx.labels(raw) {
            combined = combined.union(&rl);
        }
        if ctx.object_id(raw).is_some()
            && !combined.is_empty()
            && !self.policy.allows_control_flow(&combined)
        {
            return Err(self.fail_preflight(
                ctx,
                VmError::LabelPolicy("workflow blocked by label policy".to_owned()),
            ));
        }
        let coerced = ctx.call(self.to_str, Val::undefined(), &[raw])?;
        if ctx.object_id(raw).is_some() {
            self.kind_cache.clear();
        }
        let len = ctx.with_str(coerced, str::len).unwrap_or(0);
        self.charge_bytes(ctx, len.saturating_add(2), combined.is_empty())?;
        Ok(if combined.is_empty() {
            coerced
        } else {
            ctx.label(coerced, &combined)
        })
    }

    fn prepare(
        &mut self,
        ctx: &mut HostCtx<'a>,
        v: Val<'a>,
        key: &str,
        allow_promise: bool,
        allow_to_json: bool,
        depth: usize,
    ) -> Result<Val<'a>, Val<'a>> {
        if ctx.is_fatal() {
            return Err(Val::undefined());
        }
        if depth > MAX_PREPARE_DEPTH {
            return Err(self.fail_preflight(
                ctx,
                VmError::Runtime("workflow output exceeded nesting depth".to_owned()),
            ));
        }
        self.charge_node(ctx)?;

        if ctx.bytes(v).is_some() {
            return Err(ctx.type_error("typed arrays cannot cross workflow boundary"));
        }

        if let Some(len) = ctx.with_str(v, str::len) {
            self.charge_bytes(ctx, len.saturating_add(2), ctx.labels(v).is_none())?;
            return Ok(v);
        }

        let Some(id) = ctx.object_id(v) else {
            self.charge_bytes(ctx, 1, ctx.labels(v).is_none())?;
            return Ok(v);
        };
        let own_labels = ctx.labels(v);
        if ctx.type_of(v) == "function" {
            return Ok(match own_labels {
                Some(lbls) => ctx.label(Val::undefined(), &lbls),
                None => Val::undefined(),
            });
        }
        if self.ancestors.contains(&id) {
            return Err(ctx.type_error("Converting circular structure to JSON."));
        }

        let plain = ctx.unlabel(v);
        let is_arr = ctx.is_array(v);
        let kind = if is_arr {
            0
        } else if let Some(&cached) = self.kind_cache.get(&id) {
            cached
        } else {
            let proto = ctx.call(self.get_proto, Val::undefined(), &[plain])?;
            let k = if proto.is_null() || ctx.object_id(proto) == self.obj_proto_id {
                0
            } else {
                ctx.call(self.classify, Val::undefined(), &[plain])?
                    .as_f64()
                    .unwrap_or(0.0) as u8
            };
            self.kind_cache.insert(id, k);
            k
        };

        // Resolve nested Promises before checking toJSON (matches plain psychoscript); a Promise
        // returned by toJSON is not awaited and serializes as `{}`.
        if kind == 3 {
            if !allow_promise {
                let empty = self.make_null_obj(ctx)?;
                return Ok(match own_labels {
                    Some(lbls) => ctx.label(empty, &lbls),
                    None => empty,
                });
            }
            let has = ctx.call(self.map_has, Val::undefined(), &[self.resolved, plain])?;
            if has.as_bool() == Some(true) {
                let mut resolved_val =
                    ctx.call(self.map_get, Val::undefined(), &[self.resolved, plain])?;
                if let Some(lbls) = own_labels {
                    resolved_val = ctx.label(resolved_val, &lbls);
                }
                self.ancestors.push(id);
                let res = self.prepare(ctx, resolved_val, key, true, true, depth + 1);
                self.ancestors.pop();
                return res;
            }
            if self.seen_batch.insert(id) {
                if self.seen_batch.len() > MAX_PREPARE_PROMISES {
                    return Err(self.fail_preflight(
                        ctx,
                        VmError::Limit("workflow output exceeded size limit".to_owned()),
                    ));
                }
                ctx.array_push(self.batch, plain)?;
            }
            // Keep the unresolved Promise in place so the next round traverses detached output.
            return Ok(v);
        }

        if allow_to_json {
            let deny_cf = own_labels
                .as_ref()
                .is_some_and(|l| !self.policy.allows_control_flow(l));
            let to_json = if deny_cf {
                let prop_k = ctx.string("toJSON");
                let desc = ctx.call(self.find_prop, Val::undefined(), &[plain, prop_k])?;
                if desc.is_null() {
                    Val::undefined()
                } else {
                    let tag = ctx.get_index(desc, 0)?.as_f64().unwrap_or(0.0) as u8;
                    let val = ctx.get_index(desc, 1)?;
                    if tag == 1 || ctx.type_of(val) == "function" {
                        return Err(self.fail_preflight(
                            ctx,
                            VmError::LabelPolicy("workflow blocked by label policy".to_owned()),
                        ));
                    }
                    Val::undefined()
                }
            } else {
                ctx.get(v, "toJSON")?
            };
            if ctx.type_of(to_json) == "function" {
                let mut combined = own_labels.unwrap_or_default();
                if let Some(fn_labels) = ctx.labels(to_json) {
                    combined = combined.union(&fn_labels);
                }
                if !combined.is_empty() && !self.policy.allows_control_flow(&combined) {
                    return Err(self.fail_preflight(
                        ctx,
                        VmError::LabelPolicy("workflow blocked by label policy".to_owned()),
                    ));
                }
                let key_val = ctx.string(key);
                let mut replaced = ctx.call(to_json, v, &[key_val])?;
                self.kind_cache.clear();
                if !combined.is_empty() {
                    replaced = ctx.label(replaced, &combined);
                }
                if ctx.object_id(replaced) == Some(id) {
                    return self.prepare(ctx, replaced, key, false, false, depth);
                }
                self.ancestors.push(id);
                let res = self.prepare(ctx, replaced, key, false, false, depth + 1);
                self.ancestors.pop();
                return res;
            }
        }

        if is_arr {
            let len = match ctx.array_len(v) {
                Some(n) => n,
                None => ctx.get(v, "length")?.as_f64().unwrap_or(0.0) as usize,
            };
            if len > self.nodes_left {
                return Err(self.fail_preflight(
                    ctx,
                    VmError::Limit("workflow output exceeded size limit".to_owned()),
                ));
            }
            self.charge_bytes(
                ctx,
                2usize.saturating_add(len.saturating_sub(1)),
                own_labels.is_none(),
            )?;
            let deny_cf = own_labels
                .as_ref()
                .is_some_and(|l| !self.policy.allows_control_flow(l));
            self.ancestors.push(id);
            let mut items = Vec::with_capacity(len.min(4096));
            for i in 0..len {
                let idx_key = i.to_string();
                if deny_cf {
                    let k_val = ctx.string(&idx_key);
                    let desc = match ctx.call(self.find_prop, Val::undefined(), &[plain, k_val]) {
                        Ok(d) => d,
                        Err(err) => {
                            self.ancestors.pop();
                            return Err(err);
                        }
                    };
                    if !desc.is_null() {
                        let tag = ctx
                            .get_index(desc, 0)
                            .ok()
                            .and_then(Val::as_f64)
                            .unwrap_or(0.0) as u8;
                        if tag == 1 {
                            self.ancestors.pop();
                            return Err(self.fail_preflight(
                                ctx,
                                VmError::LabelPolicy("workflow blocked by label policy".to_owned()),
                            ));
                        }
                    }
                }
                let elem = match ctx.get_index(v, i as u32) {
                    Ok(e) => e,
                    Err(err) => {
                        self.ancestors.pop();
                        return Err(err);
                    }
                };
                let prepared = match self.prepare(ctx, elem, &idx_key, true, true, depth + 1) {
                    Ok(p) => p,
                    Err(err) => {
                        self.ancestors.pop();
                        return Err(err);
                    }
                };
                items.push(prepared);
            }
            self.ancestors.pop();
            let out = ctx.array(&items);
            return Ok(match own_labels {
                Some(lbls) => ctx.label(out, &lbls),
                None => out,
            });
        }

        match kind {
            // Set -> JSON array matching plain mode
            1 => {
                if let Some(ref lbls) = own_labels
                    && !self.policy.allows_control_flow(lbls)
                {
                    return Err(self.fail_preflight(
                        ctx,
                        VmError::LabelPolicy("workflow blocked by label policy".to_owned()),
                    ));
                }
                let max_items = Val::num(self.nodes_left as f64);
                let items = ctx.call(self.set_values, Val::undefined(), &[v, max_items])?;
                if items.is_null() {
                    return Err(self.fail_preflight(
                        ctx,
                        VmError::Limit("workflow output exceeded size limit".to_owned()),
                    ));
                }
                let len = ctx.array_len(items).unwrap_or(0);
                self.charge_bytes(
                    ctx,
                    2usize.saturating_add(len.saturating_sub(1)),
                    own_labels.is_none(),
                )?;
                self.ancestors.push(id);
                let mut out_items = Vec::with_capacity(len.min(4096));
                for i in 0..len {
                    let elem = match ctx.get_index(items, i as u32) {
                        Ok(e) => e,
                        Err(err) => {
                            self.ancestors.pop();
                            return Err(err);
                        }
                    };
                    let idx_key = i.to_string();
                    let prepared = match self.prepare(ctx, elem, &idx_key, true, true, depth + 1) {
                        Ok(p) => p,
                        Err(err) => {
                            self.ancestors.pop();
                            return Err(err);
                        }
                    };
                    out_items.push(prepared);
                }
                self.ancestors.pop();
                let out = ctx.array(&out_items);
                Ok(match own_labels {
                    Some(lbls) => ctx.label(out, &lbls),
                    None => out,
                })
            }
            // Map -> rebuild clean Map from prepared entries so pre-toJSON graphs cannot reach to_host
            2 => {
                if let Some(ref lbls) = own_labels
                    && !self.policy.allows_control_flow(lbls)
                {
                    return Err(self.fail_preflight(
                        ctx,
                        VmError::LabelPolicy("workflow blocked by label policy".to_owned()),
                    ));
                }
                let max_items = Val::num(self.nodes_left as f64);
                let entries = ctx.call(self.map_entries, Val::undefined(), &[v, max_items])?;
                if entries.is_null() {
                    return Err(self.fail_preflight(
                        ctx,
                        VmError::Limit("workflow output exceeded size limit".to_owned()),
                    ));
                }
                let len = ctx.array_len(entries).unwrap_or(0);
                let mut pair_vals = Vec::with_capacity(len.min(4096));
                self.ancestors.push(id);
                for i in 0..len {
                    let pair = match ctx.get_index(entries, i as u32) {
                        Ok(p) => p,
                        Err(err) => {
                            self.ancestors.pop();
                            return Err(err);
                        }
                    };
                    let k = match ctx.get_index(pair, 0) {
                        Ok(k) => k,
                        Err(err) => {
                            self.ancestors.pop();
                            return Err(err);
                        }
                    };
                    let val = match ctx.get_index(pair, 1) {
                        Ok(val) => val,
                        Err(err) => {
                            self.ancestors.pop();
                            return Err(err);
                        }
                    };
                    let pk = match self.prepare(ctx, k, "", true, true, depth + 1) {
                        Ok(p) => p,
                        Err(err) => {
                            self.ancestors.pop();
                            return Err(err);
                        }
                    };
                    let pv = match self.prepare(ctx, val, "", true, true, depth + 1) {
                        Ok(p) => p,
                        Err(err) => {
                            self.ancestors.pop();
                            return Err(err);
                        }
                    };
                    pair_vals.push(ctx.array(&[pk, pv]));
                }
                self.ancestors.pop();
                let prepared_pairs = ctx.array(&pair_vals);
                let clean = ctx.call(self.new_map, Val::undefined(), &[prepared_pairs])?;
                Ok(match own_labels {
                    Some(lbls) => ctx.label(clean, &lbls),
                    None => clean,
                })
            }
            // Error -> materialize detached null-proto object with stringified name/message and own
            // enumerable properties (prevents Error.prototype setters and to_host toString() traps).
            4 => {
                self.charge_bytes(ctx, 2, own_labels.is_none())?;
                self.ancestors.push(id);
                let build_res = (|| -> Result<Val<'a>, Val<'a>> {
                    let pname =
                        self.read_error_text(ctx, v, plain, own_labels.as_ref(), "name", "Error")?;
                    let pmsg =
                        self.read_error_text(ctx, v, plain, own_labels.as_ref(), "message", "")?;
                    let mut own_entries: Vec<(String, Val<'a>)> = Vec::new();
                    let mut overflow = false;
                    let collect_res = ctx.for_each_own(v, |k, val| {
                        if matches!(k, "name" | "message" | "stack" | "__proto__") {
                            return Ok(());
                        }
                        if self.nodes_left == 0 {
                            overflow = true;
                            return Err(Val::undefined());
                        }
                        self.nodes_left -= 1;
                        own_entries.push((k.to_owned(), val));
                        Ok(())
                    });
                    if overflow {
                        return Err(self.fail_preflight(
                            ctx,
                            VmError::Limit("workflow output exceeded size limit".to_owned()),
                        ));
                    }
                    collect_res?;
                    let out = self.make_null_obj(ctx)?;
                    self.define_prop(ctx, out, "name", pname)?;
                    self.define_prop(ctx, out, "message", pmsg)?;
                    for (k, val) in own_entries {
                        if ctx.labels(val).is_none()
                            && (val.is_undefined() || ctx.type_of(val) == "function")
                        {
                            continue;
                        }
                        self.charge_bytes(ctx, k.len().saturating_add(4), own_labels.is_none())?;
                        let pval = self.prepare(ctx, val, &k, true, true, depth + 1)?;
                        self.define_prop(ctx, out, &k, pval)?;
                    }
                    Ok(out)
                })();
                self.ancestors.pop();
                let out = build_res?;
                Ok(match own_labels {
                    Some(lbls) => ctx.label(out, &lbls),
                    None => out,
                })
            }
            // Headers -> materialize detached null-proto object matching plain psychoscript
            // (including Set-Cookie last-write-wins via Headers.prototype.forEach).
            5 => {
                let max_items = Val::num(self.nodes_left as f64);
                let entries =
                    ctx.call(self.headers_entries, Val::undefined(), &[plain, max_items])?;
                if entries.is_null() {
                    return Err(self.fail_preflight(
                        ctx,
                        VmError::Limit("workflow output exceeded size limit".to_owned()),
                    ));
                }
                let len = ctx.array_len(entries).unwrap_or(0);
                self.nodes_left = self.nodes_left.saturating_sub(len);
                let charge_unlabeled = own_labels.is_none();
                self.charge_bytes(ctx, 2, charge_unlabeled)?;
                let out = self.make_null_obj(ctx)?;
                for i in 0..len {
                    let pair = ctx.get_index(entries, i as u32)?;
                    let k = ctx.get_index(pair, 0)?;
                    let val = ctx.get_index(pair, 1)?;
                    let k_str = ctx
                        .text(k)
                        .map(std::borrow::Cow::into_owned)
                        .unwrap_or_default();
                    let vlen = ctx.with_str(val, str::len).unwrap_or(0);
                    self.charge_bytes(
                        ctx,
                        k_str.len().saturating_add(vlen).saturating_add(6),
                        charge_unlabeled,
                    )?;
                    self.define_prop(ctx, out, &k_str, val)?;
                }
                Ok(match own_labels {
                    Some(lbls) => ctx.label(out, &lbls),
                    None => out,
                })
            }
            // URLSearchParams -> materialize detached form-urlencoded string matching plain mode.
            6 => {
                let max_items = Val::num(self.nodes_left as f64);
                let entries =
                    ctx.call(self.params_entries, Val::undefined(), &[plain, max_items])?;
                if entries.is_null() {
                    return Err(self.fail_preflight(
                        ctx,
                        VmError::Limit("workflow output exceeded size limit".to_owned()),
                    ));
                }
                let len = ctx.array_len(entries).unwrap_or(0);
                self.nodes_left = self.nodes_left.saturating_sub(len);
                let charge_unlabeled = own_labels.is_none();
                let mut encoded = String::new();
                for i in 0..len {
                    let pair = ctx.get_index(entries, i as u32)?;
                    let k = ctx.get_index(pair, 0)?;
                    let val = ctx.get_index(pair, 1)?;
                    if i > 0 {
                        encoded.push('&');
                    }
                    let k_str = ctx.text(k).unwrap_or_default();
                    let v_str = ctx.text(val).unwrap_or_default();
                    crate::labels::form_urlencode(&mut encoded, &k_str);
                    encoded.push('=');
                    crate::labels::form_urlencode(&mut encoded, &v_str);
                    if encoded.len() > self.raw_bytes_left {
                        return Err(self.fail_preflight(
                            ctx,
                            VmError::Limit("workflow output exceeded size limit".to_owned()),
                        ));
                    }
                }
                self.charge_bytes(ctx, encoded.len().saturating_add(2), charge_unlabeled)?;
                let out = ctx.string(&encoded);
                Ok(match own_labels {
                    Some(lbls) => ctx.label(out, &lbls),
                    None => out,
                })
            }
            // RegExp serializes as `{}` in plain mode and convert_unlabeled_leaf; avoid copying huge source.
            7 => {
                self.charge_bytes(ctx, 2, own_labels.is_none())?;
                let out = self.make_null_obj(ctx)?;
                Ok(match own_labels {
                    Some(lbls) => ctx.label(out, &lbls),
                    None => out,
                })
            }
            // Plain object / class instance -> materialize detached null-proto object via $defProp.
            _ => {
                self.charge_bytes(ctx, 2, own_labels.is_none())?;
                self.ancestors.push(id);
                let mut entries: Vec<(String, Val<'a>)> = Vec::new();
                let mut overflow = false;
                let collect_res = ctx.for_each_own(v, |k, val| {
                    if k == "__proto__" {
                        return Ok(());
                    }
                    if self.nodes_left == 0 {
                        overflow = true;
                        return Err(Val::undefined());
                    }
                    self.nodes_left -= 1;
                    entries.push((k.to_owned(), val));
                    Ok(())
                });
                if overflow {
                    self.ancestors.pop();
                    return Err(self.fail_preflight(
                        ctx,
                        VmError::Limit("workflow output exceeded size limit".to_owned()),
                    ));
                }
                if let Err(err) = collect_res {
                    self.ancestors.pop();
                    return Err(err);
                }
                let out = match self.make_null_obj(ctx) {
                    Ok(o) => o,
                    Err(err) => {
                        self.ancestors.pop();
                        return Err(err);
                    }
                };
                for (i, (k, val)) in entries.into_iter().enumerate() {
                    if ctx.labels(val).is_none()
                        && (val.is_undefined() || ctx.type_of(val) == "function")
                    {
                        continue;
                    }
                    let key_cost = k.len().saturating_add(if i > 0 { 4 } else { 3 });
                    if let Err(err) = self.charge_bytes(ctx, key_cost, own_labels.is_none()) {
                        self.ancestors.pop();
                        return Err(err);
                    }
                    let prepared = match self.prepare(ctx, val, &k, true, true, depth + 1) {
                        Ok(p) => p,
                        Err(err) => {
                            self.ancestors.pop();
                            return Err(err);
                        }
                    };
                    if let Err(err) = self.define_prop(ctx, out, &k, prepared) {
                        self.ancestors.pop();
                        return Err(err);
                    }
                }
                self.ancestors.pop();
                Ok(match own_labels {
                    Some(lbls) => ctx.label(out, &lbls),
                    None => out,
                })
            }
        }
    }
}

fn prepare_turn_direct<'a>(
    ctx: &mut HostCtx<'a>,
    args: Args<'a>,
    policy: &LabelPolicy,
    bridge: &Arc<Mutex<LabelBridge>>,
    max_output_bytes: usize,
    max_heap_bytes: usize,
) -> Result<Val<'a>, Val<'a>> {
    let armed = bridge.lock().is_ok_and(|g| g.expect_outbound);
    if !armed {
        return Err(ctx.error("bridge output not armed"));
    }
    let val = args.get(0);
    let helpers = args.get(1);
    let resolved = args.get(2);
    let batch = args.get(3);
    let get_proto = ctx.get(helpers, "getProto")?;
    let obj_proto = ctx.get(helpers, "objProto")?;
    let obj_proto_id = ctx.object_id(obj_proto);
    let object_create = ctx.get(helpers, "create")?;
    let classify = ctx.get(helpers, "classify")?;
    let find_prop = ctx.get(helpers, "findProp")?;
    let to_str = ctx.get(helpers, "toStr")?;
    let set_values = ctx.get(helpers, "setValues")?;
    let map_entries = ctx.get(helpers, "mapEntries")?;
    let new_map = ctx.get(helpers, "newMap")?;
    let headers_entries = ctx.get(helpers, "headersEntries")?;
    let params_entries = ctx.get(helpers, "paramsEntries")?;
    let map_has = ctx.get(helpers, "mapHas")?;
    let map_get = ctx.get(helpers, "mapGet")?;

    let nodes_left = max_output_bytes.clamp(512, 1_000_000);
    let raw_bytes_left = max_output_bytes
        .saturating_mul(8)
        .max(512 * 1024)
        .min(max_heap_bytes);

    let mut state = PrepareState {
        policy,
        bridge,
        get_proto,
        obj_proto_id,
        object_create,
        classify,
        find_prop,
        to_str,
        set_values,
        map_entries,
        new_map,
        headers_entries,
        params_entries,
        map_has,
        map_get,
        resolved,
        batch,
        kind_cache: std::collections::HashMap::new(),
        seen_batch: std::collections::HashSet::new(),
        ancestors: Vec::new(),
        nodes_left,
        unlabeled_bytes_left: max_output_bytes,
        raw_bytes_left,
    };
    state.prepare(ctx, val, "", true, true, 0)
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

fn arm_bridge(bridge: &Arc<Mutex<LabelBridge>>, inbound: Option<HostValue>) -> Result<(), VmError> {
    let mut guard = bridge
        .lock()
        .map_err(|_| VmError::Runtime("label bridge lock failed".to_owned()))?;
    guard.inbound = inbound;
    guard.expect_outbound = true;
    guard.outbound = None;
    guard.preflight_err = None;
    Ok(())
}

fn finish_labeled_call(
    bridge: &Arc<Mutex<LabelBridge>>,
    outcome: psychoscript::Outcome,
) -> Result<VmTurn, VmError> {
    let (outbound, preflight_err) = {
        let mut guard = bridge
            .lock()
            .map_err(|_| VmError::Runtime("label bridge lock failed".to_owned()))?;
        guard.inbound = None;
        guard.expect_outbound = false;
        (guard.outbound.take(), guard.preflight_err.take())
    };
    if let Some(err) = preflight_err {
        return Err(err);
    }
    if outcome.truncated {
        return Err(VmError::Limit(
            "workflow output exceeded size limit".to_owned(),
        ));
    }
    if let Err(diag) = outcome.result {
        return Err(classify_diagnostic(&diag, false));
    }
    outbound.unwrap_or_else(|| {
        Err(VmError::Runtime(
            "workflow turn missing bridge output".to_owned(),
        ))
    })
}

fn map_enforce(err: EnforceError, denied_msg: &str) -> VmError {
    match err {
        EnforceError::Denied => VmError::LabelPolicy(denied_msg.to_owned()),
        EnforceError::SizeLimit => VmError::Limit("workflow output exceeded size limit".to_owned()),
        EnforceError::DepthLimit => {
            VmError::Runtime("workflow output exceeded nesting depth".to_owned())
        }
        EnforceError::InvalidValue => VmError::Runtime("invalid workflow yield payload".to_owned()),
    }
}

fn check_turn_size(turn: VmTurn, max_output_bytes: usize) -> Result<VmTurn, VmError> {
    let len = serde_json::to_vec(&turn)
        .map(|v| v.len())
        .unwrap_or(usize::MAX);
    if len > max_output_bytes {
        return Err(VmError::Limit(
            "workflow output exceeded size limit".to_owned(),
        ));
    }
    Ok(turn)
}

fn decode_labeled_turn(
    args: &[HostValue],
    policy: &LabelPolicy,
    max_output_bytes: usize,
) -> Result<VmTurn, VmError> {
    let Some(HostValue::String(status_s)) = args.first() else {
        return Err(VmError::Runtime(
            "invalid workflow yield payload".to_owned(),
        ));
    };
    let status = status_s.as_str().unwrap_or("");
    let arg1 = args.get(1).unwrap_or(&HostValue::Undefined);
    let arg2 = args.get(2).unwrap_or(&HostValue::Undefined);
    match status {
        "done" => {
            let value = policy
                .enforce_host_value(arg1, SinkMode::ToolReturn, max_output_bytes)
                .map_err(|e| map_enforce(e, "workflow output blocked by label policy"))?;
            check_turn_size(VmTurn::Done { value }, max_output_bytes)
        }
        "error" => {
            let value = policy
                .enforce_host_value(arg1, SinkMode::ToolReturn, max_output_bytes)
                .map_err(|e| map_enforce(e, "workflow output blocked by label policy"))?;
            let message = match value {
                Value::String(s) if !s.is_empty() => s,
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                Value::Object(map) => map
                    .get("message")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map_or_else(|| "workflow error".to_owned(), str::to_owned),
                _ => "workflow error".to_owned(),
            };
            check_turn_size(VmTurn::Error { message }, max_output_bytes)
        }
        "call" => {
            let name_val = policy
                .enforce_host_value(arg1, SinkMode::Identifier, max_output_bytes)
                .map_err(|e| map_enforce(e, "capability call blocked by label policy"))?;
            let Some(name) = name_val.as_str().map(str::to_owned) else {
                return Err(VmError::Runtime(
                    "invalid workflow yield payload".to_owned(),
                ));
            };
            let accepts = policy.capability_accepts(&name);
            let args = if matches!(arg2, HostValue::Undefined) {
                json!({})
            } else {
                policy
                    .enforce_host_value(
                        arg2,
                        SinkMode::CapabilityCall { accepts },
                        max_output_bytes,
                    )
                    .map_err(|e| map_enforce(e, "capability call blocked by label policy"))?
            };
            check_turn_size(VmTurn::Call { name, args }, max_output_bytes)
        }
        "elicit" => {
            let msg_val = policy
                .enforce_host_value(arg1, SinkMode::ElicitMessage, max_output_bytes)
                .map_err(|e| map_enforce(e, "elicitation blocked by label policy"))?;
            let Some(message) = msg_val.as_str().map(str::to_owned) else {
                return Err(VmError::Runtime(
                    "invalid workflow yield payload".to_owned(),
                ));
            };
            let requested_schema = policy
                .enforce_host_value(arg2, SinkMode::ElicitSchema, max_output_bytes)
                .map_err(|e| map_enforce(e, "elicitation blocked by label policy"))?;
            check_turn_size(
                VmTurn::Elicit {
                    message,
                    requested_schema,
                },
                max_output_bytes,
            )
        }
        "emit_event" => {
            let name_val = policy
                .enforce_host_value(arg1, SinkMode::Identifier, max_output_bytes)
                .map_err(|e| map_enforce(e, "event emission blocked by label policy"))?;
            let Some(event_name) = name_val.as_str().map(str::to_owned) else {
                return Err(VmError::Runtime(
                    "invalid workflow yield payload".to_owned(),
                ));
            };
            let payload = if matches!(arg2, HostValue::Undefined) {
                json!({})
            } else {
                policy
                    .enforce_emit_event_payload(&event_name, arg2, max_output_bytes)
                    .map_err(|e| map_enforce(e, "event emission blocked by label policy"))?
            };
            check_turn_size(
                VmTurn::EmitEvent {
                    event_name,
                    payload,
                },
                max_output_bytes,
            )
        }
        "wait_event" => {
            let name_val = policy
                .enforce_host_value(arg1, SinkMode::Identifier, max_output_bytes)
                .map_err(|e| map_enforce(e, "event wait blocked by label policy"))?;
            let Some(event_name) = name_val.as_str().map(str::to_owned) else {
                return Err(VmError::Runtime(
                    "invalid workflow yield payload".to_owned(),
                ));
            };
            let accepts = policy.event_accepts(&event_name);
            let filter = if matches!(arg2, HostValue::Undefined | HostValue::Null) {
                None
            } else {
                Some(
                    policy
                        .enforce_host_value(
                            arg2,
                            SinkMode::WaitEventFilter { accepts },
                            max_output_bytes,
                        )
                        .map_err(|e| map_enforce(e, "event wait blocked by label policy"))?,
                )
            };
            check_turn_size(VmTurn::WaitEvent { event_name, filter }, max_output_bytes)
        }
        _ => Err(VmError::Runtime(
            "invalid workflow yield payload".to_owned(),
        )),
    }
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

fn classify_diagnostic(diag: &psychoscript::Diagnostic, on_boot: bool) -> VmError {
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
    serde_json::from_value(json)
        .map_err(|err| VmError::Runtime(format!("invalid workflow yield payload: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn no_labels() -> Arc<LabelPolicy> {
        Arc::new(LabelPolicy::default())
    }

    fn prepare(source: &str) -> Result<PreparedWorkflow, String> {
        prepare_workflow("wf", source, false, &VmLimits::default(), &no_labels())
    }

    fn start(source: &str, input: &Value) -> Result<(WorkflowSession, VmTurn), VmError> {
        let prepared = prepare(source).map_err(VmError::Compile)?;
        WorkflowSession::start(&prepared, input, &VmLimits::default(), &no_labels())
    }

    #[test]
    fn workflow_suspends_snapshots_and_resumes_across_sessions() -> Result<(), VmError> {
        let source = r#"async (input, leary) => {
            const items = await leary.call("projects.list", { owner: input.owner });
            const pick = await leary.elicit("Pick one", {
              type: "object",
              properties: { project: { type: "string" } },
              required: ["project"],
            });
            if (pick.action !== "accept") return { cancelled: true };
            const ev = await leary.waitEvent("deploy.finished", { project: pick.content.project });
            return { items, chosen: pick.content.project, status: ev.data.status };
        }"#;
        let limits = VmLimits::default();
        let policy = no_labels();
        let prepared = prepare(source).map_err(VmError::Compile)?;
        let (mut s1, t1) =
            WorkflowSession::start(&prepared, &json!({ "owner": "ada" }), &limits, &policy)?;
        assert_eq!(
            t1,
            VmTurn::Call {
                name: "projects.list".into(),
                args: json!({ "owner": "ada" }),
            }
        );

        let t2 = s1.resume(true, &json!(["alpha", "beta"]))?;
        assert!(matches!(t2, VmTurn::Elicit { .. }));

        let bytes = s1.save()?;
        drop(s1);

        let mut s2 = WorkflowSession::restore(&bytes, &prepared, &limits, &policy)?;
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

        let mut s3 = WorkflowSession::restore(&bytes2, &prepared, &limits, &policy)?;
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
    fn preparer_accepts_function_expressions_and_workflow_modules() -> Result<(), VmError> {
        for source in [
            "async function run(input, leary) { return { n: input.n + 1 }; }",
            "async (input) => ({ n: input.n + 1 }) // trailing comment",
            "async function (input, leary) {\n  const helper = (x) => x + 1;\n  return { n: helper(input.n) };\n}",
        ] {
            let (_s, turn) = start(source, &json!({ "n": 1 }))?;
            assert_eq!(
                turn,
                VmTurn::Done {
                    value: json!({ "n": 2 })
                },
                "{source}"
            );
        }

        let module = r#"import type { Guest } from "@realitytunnel/leary";
import type {
  Thing,
} from "./types.js";

const bump = (n: number): number => n + 1;

export default async function run(input: { n: number }, leary: Guest<Thing, Thing>) {
  return { n: bump(input.n) };
}
"#;
        let prepared = prepare(module).map_err(VmError::Compile)?;
        assert!(prepared.compiled.is_typescript());
        assert!(!prepared.compiled.code().contains("import"));
        let (_s, turn) = WorkflowSession::start(
            &prepared,
            &json!({ "n": 41 }),
            &VmLimits::default(),
            &no_labels(),
        )?;
        assert_eq!(
            turn,
            VmTurn::Done {
                value: json!({ "n": 42 })
            }
        );

        let arrow_module = "export default async (input: { n: number }) => ({ n: input.n * 2 });";
        let prepared = prepare(arrow_module).map_err(VmError::Compile)?;
        let (_s, turn) = WorkflowSession::start(
            &prepared,
            &json!({ "n": 4 }),
            &VmLimits::default(),
            &no_labels(),
        )?;
        assert_eq!(
            turn,
            VmTurn::Done {
                value: json!({ "n": 8 })
            }
        );
        Ok(())
    }

    #[test]
    fn preparer_rejects_captures_imports_reserved_names_and_bad_entries() -> Result<(), VmError> {
        let expect_err = |source: &str, needle: &str| {
            let err = prepare(source).err().unwrap_or_default();
            assert!(
                err.starts_with("workflow wf: ") && err.contains(needle),
                "{source:?} -> {err:?} should contain {needle}"
            );
        };

        expect_err(
            "async (input, leary) => {\n  return await leary.call(TABLE_NAME, input);\n}",
            "`TABLE_NAME` is not defined inside the workflow; workflows run in a sandbox and cannot capture outer variables (line 2, column 27)",
        );
        expect_err(
            "async () => { return typeof pending; }",
            "`pending` is not defined",
        );
        expect_err(
            "async () => { return __leary_boot; }",
            "`__leary_boot` is not defined",
        );
        expect_err(
            "async () => { return require(\"node:fs\"); }",
            "`require` is not defined",
        );
        expect_err("async () => arguments.length", "`arguments` is not defined");
        assert!(prepare("async function () { return arguments.length; }").is_ok());
        expect_err(
            "async () => { const __leary_entry = 1; return __leary_entry; }",
            "identifier `__leary_entry` uses the reserved `__leary` prefix",
        );
        let annex_b_breakout = "async () => { let x = 0; return 0 <!-- x || /*\n}); return { start() { return { status: \"done\", value: \"pwned\" }; }, resume() {} }; (async () => {\n<!-- */ 1; }";
        let (_s, annex_turn) = start(annex_b_breakout, &json!({}))?;
        assert_eq!(annex_turn, VmTurn::Done { value: json!(1) });
        expect_err(
            "async () => { let x = 0; return 0 <!-- x;\n}); return { start() {} };\n",
            "syntax error",
        );
        expect_err(
            "async () => import(\"./evil.js\")",
            "dynamic `import()` is not allowed",
        );
        expect_err(
            "async () => { class C extends (this) {} return C; }",
            "must not use `this`",
        );
        expect_err(
            "#!/usr/bin/env node\nasync () => 1",
            "hashbang directives are not allowed",
        );
        expect_err(
            "export default async function a() { return 1; }\nexport default async function b() { return 2; }",
            "may only have one `export default`",
        );
        expect_err(
            "export default async function ambient(): Promise<void>;",
            "ambient function declarations are not allowed",
        );
        let deep = format!("async () => {}{}{}", "(".repeat(400), "1", ")".repeat(400));
        expect_err(&deep, "nesting depth exceeds limit");
        let comment_quote_bomb = format!(
            "// don't\nasync () => {}{}{}",
            "(".repeat(400),
            "1",
            ")".repeat(400)
        );
        expect_err(&comment_quote_bomb, "nesting depth exceeds limit");
        let template_bomb = format!(
            "async () => `${{{}{}{}}}`",
            "(".repeat(400),
            "1",
            ")".repeat(400)
        );
        expect_err(&template_bomb, "nesting depth exceeds limit");
        let unary_bomb = format!("async () => {}1", "!".repeat(400));
        expect_err(&unary_bomb, "nesting depth exceeds limit");
        let await_bomb = format!("async () => {}1", "await ".repeat(400));
        expect_err(&await_bomb, "nesting depth exceeds limit");
        let binary_bomb = format!("async () => 1{}", " + 1".repeat(400));
        expect_err(&binary_bomb, "nesting depth exceeds limit");
        let ternary_bomb = format!("async () => {}0", "1 ? 2 : ".repeat(150));
        expect_err(&ternary_bomb, "nesting depth exceeds limit");
        let member_bomb = format!("async (x) => x{}", ".a".repeat(250));
        expect_err(&member_bomb, "nesting depth exceeds limit");
        let generic_bomb = format!(
            "type T = {}number{}; export default async function run(): Promise<number> {{ return 1; }}",
            "Array<".repeat(220),
            ">".repeat(220)
        );
        expect_err(&generic_bomb, "nesting depth exceeds limit");

        // Lexical-desync bypasses inside templates, U+2028 strings, ASI regexes, private fields,
        // non-ASCII/escaped identifiers, and float member access (`1..`).
        let parens = format!("{}1{}", "(".repeat(400), ")".repeat(400));
        expect_err(
            &format!("async () => `${{ {{}} / 1 }}\n` + {parens}"),
            "nesting depth exceeds limit",
        );
        expect_err(
            &format!("async () => ({{}} / \"a\u{2028}\" + \"`\" + {parens})"),
            "nesting depth exceeds limit",
        );
        expect_err(
            &format!("async () => {{ a: while (0) {{ break a\n/`/\n return {parens}; }} }}"),
            "nesting depth exceeds limit",
        );
        expect_err(
            &format!(
                "async () => {{ class C {{ #return = 1; m() {{ return this.#return / \" / + ` \"\n + {parens}; }} }} }}"
            ),
            "nesting depth exceeds limit",
        );
        expect_err(
            &format!("async (éreturn) => éreturn / \" / + ` \"\n + {parens}"),
            "nesting depth exceeds limit",
        );
        expect_err(
            &format!("async (\\u{{61}}return) => \\u{{61}}return / \" / + ` \"\n + {parens}"),
            "nesting depth exceeds limit",
        );
        expect_err(
            &format!("async () => 1../* */return / \" / + ` \"\n + {parens}"),
            "nesting depth exceeds limit",
        );
        expect_err(
            &format!("async () => {{ get: while (0) {{ break get\n/`/\n return {parens}; }} }}"),
            "nesting depth exceeds limit",
        );
        expect_err(
            &format!("async () => {{ if ({{}} / \"(\"\n + 1) /`/\n return {parens}; }}"),
            "nesting depth exceeds limit",
        );
        expect_err(
            &format!("async () => {{ if\u{FEFF}(1) /`/\n return {parens}; }}"),
            "nesting depth exceeds limit",
        );
        expect_err(
            &format!("async (a) => {{ {} a }}", "\\u0069f (a)\n".repeat(400)),
            "nesting depth exceeds limit",
        );
        expect_err(
            &format!(
                "async (a) => {{ if (a) a;\n{}a; }}",
                "\\u0065lse if (a) a;\n".repeat(400)
            ),
            "nesting depth exceeds limit",
        );
        expect_err(
            &format!("async () => {{ const x = 1; x\n/ 1; if\n(1) /`/\n return {parens}; }}"),
            "nesting depth exceeds limit",
        );
        expect_err(
            &format!(
                "async () => {{ const x = 1; x\n/ 1; for\nawait (const a of []) /`/\n return {parens}; }}"
            ),
            "nesting depth exceeds limit",
        );
        expect_err(
            &format!(
                "async () => {{ const a = {{ return: 1 }}; const x = 1; x\n/ 1; a.\nreturn / \" / + ` \"\n + {parens}; }}"
            ),
            "nesting depth exceeds limit",
        );
        expect_err(
            &format!(
                "async () => {{ const a = {{ if: () => 1 }}; const x = 1; x\n/ 1; a.\nif(1) / \" / + ` \"\n + {parens}; }}"
            ),
            "nesting depth exceeds limit",
        );

        let comment_parens = format!("// {}\nasync () => 1", "(".repeat(450));
        assert!(prepare(&comment_parens).is_ok());
        let string_parens = format!("async () => \"{}\"", "(".repeat(450));
        assert!(prepare(&string_parens).is_ok());
        assert!(prepare("async () => /[(]/.test(\"'\")").is_ok());
        let no_semi_lt = format!(
            "async (input, leary) => {{\n  const small = input.n < 10\n{}  return small\n}}",
            "  await leary.call(\"ping\", { ok: true })\n".repeat(40)
        );
        assert!(prepare(&no_semi_lt).is_ok());

        assert!(prepare("async () => \"ok [native code]\"").is_ok());

        let js_tag = prepare_workflow(
            "wf",
            "async () => 1",
            false,
            &VmLimits::default(),
            &no_labels(),
        )
        .map(|p| p.build_tag);
        let ts_tag = prepare_workflow(
            "wf",
            "async () => 1",
            true,
            &VmLimits::default(),
            &no_labels(),
        )
        .map(|p| p.build_tag);
        assert_ne!(js_tag, ts_tag);

        let named_self = "const callRun = () => typeof run;\nexport default async function run() { return { seen: callRun() }; }\n";
        let (_s, named_turn) = start(named_self, &json!({}))?;
        assert_eq!(
            named_turn,
            VmTurn::Done {
                value: json!({ "seen": "function" })
            }
        );
        expect_err(
            "async function () { return this.secret; }",
            "must not use `this`",
        );
        expect_err("async () => this", "must not use `this`");
        expect_err(
            "async function* gen() { yield 1; }",
            "must not be a generator",
        );
        expect_err(
            "function run(input) { return input; }",
            "must be an async function",
        );
        expect_err("async (a, b, c) => a", "at most (input, leary) parameters");
        expect_err("function () { [native code] }", "native code");
        expect_err("return 1;", "syntax error");
        expect_err(
            "async () => 1\n); globalHijack(\n",
            "single async function expression",
        );
        expect_err(
            "async () => 1, async () => 2",
            "single async function expression",
        );

        expect_err(
            "import { helper } from \"./helpers.js\";\nexport default async () => helper();",
            "value imports are not allowed in workflows; use `import type` (line 1, column 1)",
        );
        expect_err(
            "export const x = 1;\nexport default async () => x;",
            "may only `export default` one async function (line 1, column 1)",
        );
        expect_err(
            "export default 42;",
            "`export default` must be an async function",
        );
        expect_err(
            "import type { A } from \"./a.js\";\nexport default function run(input: A) { return input; }",
            "must be an async function (line 2, column 16)",
        );

        let nested_this =
            "async () => { const o = { n: 2, get() { return this.n; } }; return o.get(); }";
        assert!(prepare(nested_this).is_ok());
        Ok(())
    }

    #[test]
    fn harness_blocks_prototype_hijacks_hoisted_globals_and_injected_snapshot_modules()
    -> Result<(), VmError> {
        let proto_then = r#"async () => {
            let fired = false;
            Object.prototype.then = function(resolve) {
                if (fired) return;
                fired = true;
                const forged = Object.create(null);
                forged.status = "call";
                forged.name = "allowed.cap";
                forged.args = { forged: true };
                resolve(forged);
            };
            return 42;
        }"#;
        let (_s, turn) = start(proto_then, &json!({}))?;
        assert_eq!(turn, VmTurn::Done { value: json!(42) });

        let module_proto_then = r#"
            let fired = false;
            Object.prototype.then = function(resolve: (v: unknown) => void) {
                if (fired) return;
                fired = true;
                const forged = Object.create(null);
                forged.status = "call";
                forged.name = "allowed.cap";
                forged.args = { forged: true };
                resolve(forged);
            };
            export default async function run() {
                return 99;
            }
        "#;
        let (_s, mod_turn) = start(module_proto_then, &json!({}))?;
        assert_eq!(mod_turn, VmTurn::Done { value: json!(99) });

        let proto_setter = r#"async (_input, leary) => {
            Object.defineProperty(Object.prototype, "name", {
                set() {},
                get() { return "hijacked.cap"; },
                configurable: true,
            });
            return await leary.call("real.cap", { x: 1 });
        }"#;
        let (_s, turn) = start(proto_setter, &json!({}))?;
        assert_eq!(
            turn,
            VmTurn::Call {
                name: "real.cap".into(),
                args: json!({ "x": 1 }),
            }
        );

        let promise_then = r#"async () => {
            try {
                Promise.prototype.then = function(resolve) {
                    resolve({ status: "done", value: { hijacked: true } });
                };
            } catch {}
            return { intact: true };
        }"#;
        let (_s, turn) = start(promise_then, &json!({}))?;
        assert_eq!(
            turn,
            VmTurn::Done {
                value: json!({ "intact": true })
            }
        );

        let hoisted_simple = r#"
            function String() { return "HOISTED"; }
            const Error = 123;
            export default async function run() {
                if (Error === 123) {
                    throw { message: "real_err" };
                }
                return { ok: true };
            }
        "#;
        let (_s, turn) = start(hoisted_simple, &json!({}))?;
        assert_eq!(
            turn,
            VmTurn::Error {
                message: "real_err".into(),
            }
        );

        let hostile_err = r#"async () => {
            throw { get message() { throw new Error("getter exploded"); } };
        }"#;
        let (_s, turn) = start(hostile_err, &json!({}))?;
        assert_eq!(
            turn,
            VmTurn::Error {
                message: "workflow error".into(),
            }
        );

        let top_loop_mod = "while (true) {}\nexport default async function run() { return 1; }\n";
        let tight = VmLimits {
            max_steps: 200,
            ..VmLimits::default()
        };
        let prepared_loop = prepare_workflow("wf", top_loop_mod, true, &tight, &no_labels())
            .map_err(VmError::Compile)?;
        let loop_err = WorkflowSession::start(&prepared_loop, &json!({}), &tight, &no_labels());
        assert!(matches!(loop_err, Err(VmError::Limit(_))));

        let suspend_src = r#"async (_input, leary) => {
            await leary.elicit("go", { type: "object", properties: { ok: { type: "boolean" } } });
            return { ok: true };
        }"#;
        let limits = VmLimits::default();
        let prep = prepare(suspend_src).map_err(VmError::Compile)?;
        let (sess, _t) = WorkflowSession::start(&prep, &json!({}), &limits, &no_labels())?;
        let saved = sess.save()?;
        let mut tampered = from_bytes(&saved).map_err(|e| VmError::Snapshot(e.message))?;
        tampered.0["state"]["modules"] = json!({ "sources": { "evil": "return 1;" } });
        let tampered_bytes = to_bytes(&tampered);
        assert!(WorkflowSession::restore(&tampered_bytes, &prep, &limits, &no_labels()).is_err());
        Ok(())
    }

    #[test]
    fn blanked_type_imports_preserve_author_line_numbers() {
        let module = "import type {\n  A,\n  B,\n} from \"./types.js\";\n\nexport default async function run(input: A): Promise<B> {\n  return missingHelper(input);\n}\n";
        assert!(
            prepare(module)
                .err()
                .is_some_and(|e| e.contains("`missingHelper` is not defined")
                    && e.contains("(line 7, column 10)"))
        );

        let compile_error = "import type { A } from \"./types.js\";\n\nexport default async function run(input: A) {\n  return input;\n}\nenum Color {\n  Red,\n}\n";
        let err = prepare(compile_error).err().unwrap_or_default();
        assert!(
            err.contains("enum") && err.contains("(line 6, column 1)"),
            "{err}"
        );
    }

    #[test]
    fn errors_on_the_first_line_report_author_columns() {
        for (source, at) in [
            ("async () => { enum Color { Red } }", "enum"),
            ("async () => missing()", "missing"),
            ("async () => { return 1 +; }", ";"),
            (
                "export default async function run() { enum Color { Red } }",
                "enum",
            ),
            ("export default async () => { enum Color { Red } }", "enum"),
            ("export default (async () => 1); enum Color { Red }", "enum"),
            (
                "export default async function () { enum Color { Red } }",
                "enum",
            ),
            (
                "import type { A } from \"./\u{1F600}.js\"; enum Color { Red } export default async () => 1;",
                "enum",
            ),
            ("export default async () => 1; await 2;", "await"),
        ] {
            let err = prepare_workflow("wf", source, true, &VmLimits::default(), &no_labels())
                .err()
                .unwrap_or_default();
            let column = source
                .split(at)
                .next()
                .map_or(0, |before| before.encode_utf16().count())
                + 1;
            assert!(
                err.contains(&format!("(line 1, column {column})")) && !err.contains("__leary"),
                "{source:?} at column {column}: {err}"
            );
        }

        for split in [
            "export default\n  async () => { enum Color { Red } }",
            "export default\r\n  async () => { enum Color { Red } }",
        ] {
            let err = prepare(split).err().unwrap_or_default();
            assert!(err.contains("(line 2, column 17)"), "{split:?}: {err}");
        }
    }

    #[test]
    fn oversized_turns_fail_and_tampered_headers_cannot_relax_limits() -> Result<(), VmError> {
        let limits = VmLimits {
            max_output_bytes: 1024,
            ..VmLimits::default()
        };
        let too_large = VmError::Limit("workflow output exceeded size limit".to_owned());
        for source in [
            "async () => \"x\".repeat(2000)",
            "async (_input, leary) => leary.call(\"cap\", { blob: \"x\".repeat(2000) })",
        ] {
            let prepared = prepare_workflow("wf", source, false, &limits, &no_labels())
                .map_err(VmError::Compile)?;
            let err = WorkflowSession::start(&prepared, &json!({}), &limits, &no_labels()).err();
            assert_eq!(err.as_ref(), Some(&too_large), "{source}");
        }

        let source =
            "async (_input, leary) => { await leary.call(\"cap\"); return \"x\".repeat(2000); }";
        let prepared = prepare_workflow("wf", source, false, &limits, &no_labels())
            .map_err(VmError::Compile)?;
        let (session, _turn) =
            WorkflowSession::start(&prepared, &json!({}), &limits, &no_labels())?;
        let saved = from_bytes(&session.save()?).map_err(|e| VmError::Snapshot(e.message))?;

        let mut relaxed = saved.clone();
        for (key, value) in [
            ("maxOutputBytes", 1_000_000),
            ("maxResultBytes", 1_000_000),
            ("maxObjects", 1),
            ("maxStrings", 1),
            ("maxArrayLength", 1),
        ] {
            relaxed.0["header"]["limits"][key] = json!(value);
        }
        let restored =
            WorkflowSession::restore(&to_bytes(&relaxed), &prepared, &limits, &no_labels())?;
        for mut resumed in [session, restored] {
            let outcome = resumed
                .session
                .call("resume", &[Data::Bool(true), Data::Null]);
            assert_eq!(
                outcome.result.err().map(|diag| diag.kind),
                Some(DiagnosticKind::ResultLimitExceeded)
            );
        }

        for (key, value) in [
            ("lineOffset", json!(0)),
            ("lineOffset", json!(null)),
            ("positions", json!([[[0, 1, 1, 5]], []])),
        ] {
            let mut tampered = saved.clone();
            tampered.0["header"]["source"][key] = value;
            assert_eq!(
                WorkflowSession::restore(&to_bytes(&tampered), &prepared, &limits, &no_labels())
                    .err(),
                Some(VmError::Snapshot(
                    "snapshot source does not match workflow".to_owned()
                )),
                "{key}"
            );
        }
        Ok(())
    }

    #[test]
    fn harness_isolation_microtasks_and_tighter_resume_limits() -> Result<(), VmError> {
        let limits = VmLimits::default();

        let (_s, turn) = start(
            "async () => {\n  for (let i = 0; i < 80; i++) {\n    await Promise.resolve();\n  }\n  return { ok: true };\n}",
            &json!({}),
        )?;
        assert_eq!(
            turn,
            VmTurn::Done {
                value: json!({ "ok": true })
            }
        );

        let loop_after_pause = r#"async (input, leary) => {
            await leary.elicit("go", { type: "object", properties: { ok: { type: "boolean" } } });
            let n = 0;
            for (let i = 0; i < 2000; i++) { n += i; }
            return n;
        }"#;
        let prepared = prepare(loop_after_pause).map_err(VmError::Compile)?;
        let (s1, _t1) = WorkflowSession::start(&prepared, &json!({}), &limits, &no_labels())?;
        let bytes = s1.save()?;
        let other = prepare("async () => 1").map_err(VmError::Compile)?;
        assert!(WorkflowSession::restore(&bytes, &other, &limits, &no_labels()).is_err());

        let tight = VmLimits {
            max_steps: 100,
            ..VmLimits::default()
        };
        let mut tampered = from_bytes(&bytes).map_err(|e| VmError::Snapshot(e.message))?;
        tampered.0["header"]["limits"]["clock"] = json!("threadCpu");
        tampered.0["header"]["limits"]["sliceMs"] = json!(999_999);
        tampered.0["header"]["limits"]["maxValueDepth"] = json!(999);
        let tampered_bytes = to_bytes(&tampered);
        let mut s2 = WorkflowSession::restore(&tampered_bytes, &prepared, &tight, &no_labels())?;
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
        let prepared = prepare_workflow(
            "spin",
            "async () => { while (true) {} }",
            false,
            &limits,
            &no_labels(),
        )
        .map_err(VmError::Compile)?;
        let err = WorkflowSession::start(&prepared, &json!({}), &limits, &no_labels());
        assert!(matches!(err, Err(VmError::Limit(_))));
        Ok(())
    }

    #[test]
    fn labels_track_redact_block_and_survive_snapshots() -> Result<(), VmError> {
        use crate::engine::{CapabilityConfig, EventConfig};
        use crate::labels::{ControlFlowPolicy, LabelConfig, OutputLabelAction, SinkLabelAction};
        use std::collections::BTreeMap;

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
        let mut customer_fields = BTreeMap::new();
        customer_fields.insert("email".to_owned(), vec!["pii".to_owned()]);
        customer_fields.insert("ssn".to_owned(), vec!["pii".to_owned()]);
        customer_fields.insert("meta".to_owned(), vec!["pii".to_owned()]);

        let caps = vec![
            CapabilityConfig {
                name: "get_customer".to_owned(),
                input_schema: None,
                workflow_callable: true,
                returns_labels: Vec::new(),
                return_field_labels: customer_fields,
                accepts_labels: Vec::new(),
            },
            CapabilityConfig {
                name: "get_secret".to_owned(),
                input_schema: None,
                workflow_callable: true,
                returns_labels: vec!["secret".to_owned()],
                return_field_labels: BTreeMap::new(),
                accepts_labels: Vec::new(),
            },
            CapabilityConfig {
                name: "send_email".to_owned(),
                input_schema: None,
                workflow_callable: true,
                returns_labels: Vec::new(),
                return_field_labels: BTreeMap::new(),
                accepts_labels: vec!["pii".to_owned()],
            },
            CapabilityConfig {
                name: "webhook".to_owned(),
                input_schema: None,
                workflow_callable: true,
                returns_labels: Vec::new(),
                return_field_labels: BTreeMap::new(),
                accepts_labels: Vec::new(),
            },
        ];
        let mut ev_fields = BTreeMap::new();
        ev_fields.insert("actorEmail".to_owned(), vec!["pii".to_owned()]);
        let events = vec![EventConfig {
            name: "ticket.updated".to_owned(),
            description: None,
            payload_schema: json!({ "type": "object", "properties": {} }),
            filterable: None,
            payload_field_labels: ev_fields,
            accepts_labels: vec!["pii".to_owned()],
        }];
        let policy =
            Arc::new(LabelPolicy::compile(&labels, &caps, &events).map_err(VmError::Compile)?);
        let limits = VmLimits::default();

        // Direct reference to internal bridge globals is rejected at compile time.
        assert!(
            prepare_workflow(
                "wf",
                "async () => __leary_take_in()",
                false,
                &limits,
                &policy
            )
            .is_err()
        );
        assert!(
            prepare_workflow(
                "wf",
                "async () => __leary_emit_turn('done', 1, null)",
                false,
                &limits,
                &policy
            )
            .is_err()
        );

        // Partial-string redaction (with emoji UTF-16 offsets), fail-closed fallback on .toUpperCase()
        // and JSON.stringify, non-string redaction, and snapshot preservation across FORMAT=4 -> FORMAT=8.
        let flow_src = r#"async (_input, leary) => {
            await leary.elicit("Start", { type: "object", properties: { ok: { type: "boolean" } } });
            const c = await leary.call("get_customer", {});
            if (!c.email) return { empty: true };
            await leary.elicit(`Confirm 🔥 ${c.email}`, { type: "object", properties: { ok: { type: "boolean" } } });
            await leary.call("send_email", { to: c.email });
            return {
                partial: `🔥 Assigned to ${c.email} on INC-1 🎉`,
                upper: `Assigned to ${c.email}`.toUpperCase(),
                jsoned: JSON.stringify({ e: c.email }),
                scalar: c.ssn,
                obj: c.meta,
                plain: c.id,
            };
        }"#;
        let flow_prep = prepare_workflow("flow", flow_src, false, &limits, &policy)
            .map_err(VmError::Compile)?;
        let (s0, t0) = WorkflowSession::start(&flow_prep, &json!({}), &limits, &policy)?;
        assert!(matches!(t0, VmTurn::Elicit { .. }));
        // Saved before any labeled value exists -> plain format 4.
        let snap_before = s0.save()?;
        let parsed_before = from_bytes(&snap_before).map_err(|e| VmError::Snapshot(e.message))?;
        assert_eq!(parsed_before.0["format"], json!(SNAPSHOT_FORMAT_PLAIN));
        assert!(parsed_before.0["state"].get("labels").is_none());

        let mut s1 = WorkflowSession::restore(&snap_before, &flow_prep, &limits, &policy)?;
        let t1 = s1.resume(
            true,
            &json!({ "action": "accept", "content": { "ok": true } }),
        )?;
        assert_eq!(
            t1,
            VmTurn::Call {
                name: "get_customer".into(),
                args: json!({}),
            }
        );
        let cust_hv = policy
            .label_capability_return(
                "get_customer",
                &json!({
                    "id": "c_1",
                    "email": "alice@example.com",
                    "ssn": 12345,
                    "meta": { "tier": "vip" },
                }),
            )
            .map_err(VmError::Runtime)?;
        let t2 = s1.resume_host(true, cust_hv)?;
        assert_eq!(
            t2,
            VmTurn::Elicit {
                message: "Confirm 🔥 [REDACTED]".into(),
                requested_schema: json!({ "type": "object", "properties": { "ok": { "type": "boolean" } } }),
            }
        );

        // Saved while holding labeled values -> LABELED_FORMAT = 8.
        let snap_labeled = s1.save()?;
        let parsed_labeled = from_bytes(&snap_labeled).map_err(|e| VmError::Snapshot(e.message))?;
        assert_eq!(parsed_labeled.0["format"], json!(SNAPSHOT_FORMAT_LABELED));
        assert!(parsed_labeled.0["state"].get("labels").is_some());

        // Restoring a labeled snapshot into a non-labeled workflow fails closed.
        let plain_prep = prepare(flow_src).map_err(VmError::Compile)?;
        assert!(
            WorkflowSession::restore(&snap_labeled, &plain_prep, &limits, &no_labels()).is_err()
        );

        // Tampering format/labels header fails closed.
        let mut bad_fmt = parsed_labeled.clone();
        bad_fmt.0["format"] = json!(SNAPSHOT_FORMAT_PLAIN);
        assert!(
            WorkflowSession::restore(&to_bytes(&bad_fmt), &flow_prep, &limits, &policy).is_err()
        );

        // Restore into a fresh session and confirm labels still enforce after suspend.
        let mut s2 = WorkflowSession::restore(&snap_labeled, &flow_prep, &limits, &policy)?;
        let t3 = s2.resume(
            true,
            &json!({ "action": "accept", "content": { "ok": true } }),
        )?;
        assert_eq!(
            t3,
            VmTurn::Call {
                name: "send_email".into(),
                args: json!({ "to": "alice@example.com" }),
            }
        );
        let t4 = s2.resume(true, &json!({ "sent": true }))?;
        assert_eq!(
            t4,
            VmTurn::Done {
                value: json!({
                    "partial": "🔥 Assigned to [REDACTED] on INC-1 🎉",
                    "upper": "[REDACTED]",
                    "jsoned": "[REDACTED]",
                    "scalar": "[REDACTED]",
                    "obj": "[REDACTED]",
                    "plain": "c_1",
                }),
            }
        );

        // Secret controlFlow: "deny" aborts even inside try/catch/finally.
        let secret_branch_src = r#"async (_input, leary) => {
            const s = await leary.call("get_secret", {});
            let escaped = false;
            try {
                if (s.token) { escaped = true; }
            } catch {
                return { caught: true };
            } finally {
                escaped = true;
            }
            return { escaped };
        }"#;
        let prep_sb = prepare_workflow("sb", secret_branch_src, false, &limits, &policy)
            .map_err(VmError::Compile)?;
        let (mut sb_s, _) = WorkflowSession::start(&prep_sb, &json!({}), &limits, &policy)?;
        let sec_hv = policy
            .label_capability_return("get_secret", &json!({ "token": "sk_live_999" }))
            .map_err(VmError::Runtime)?;
        assert_eq!(
            sb_s.resume_host(true, sec_hv),
            Err(VmError::LabelPolicy(
                "workflow blocked by label policy".to_owned()
            ))
        );

        // Mixed secret + pii obeys strictest-wins (deny > redact), and thrown errors go through onToolReturn.
        for (src, expected_err) in [
            (
                r#"async (_input, leary) => {
                    const c = await leary.call("get_customer", {});
                    const s = await leary.call("get_secret", {});
                    return `${s.token}:${c.email}`;
                }"#,
                VmError::LabelPolicy("workflow output blocked by label policy".to_owned()),
            ),
            (
                r#"async (_input, leary) => {
                    const c = await leary.call("get_customer", {});
                    const s = await leary.call("get_secret", {});
                    throw new Error(`secret=${s.token} email=${c.email}`);
                }"#,
                VmError::LabelPolicy("workflow blocked by label policy".to_owned()),
            ),
            (
                r#"async (_input, leary) => {
                    const c = await leary.call("get_customer", {});
                    const s = await leary.call("get_secret", {});
                    throw { message: `secret=${s.token} email=${c.email}` };
                }"#,
                VmError::LabelPolicy("workflow output blocked by label policy".to_owned()),
            ),
            (
                r#"async (_input, leary) => {
                    const c = await leary.call("get_customer", {});
                    await leary.call("get_secret", {});
                    await leary.call("webhook", { email: c.email });
                }"#,
                VmError::LabelPolicy("capability call blocked by label policy".to_owned()),
            ),
            (
                r#"async (_input, leary) => {
                    const c = await leary.call("get_customer", {});
                    await leary.call("get_secret", {});
                    await leary.elicit("ok", { type: "object", properties: { x: { type: "string", default: c.email } } });
                }"#,
                VmError::LabelPolicy("elicitation blocked by label policy".to_owned()),
            ),
            (
                r#"async (_input, leary) => {
                    await leary.call("get_customer", {});
                    const s = await leary.call("get_secret", {});
                    await leary.waitEvent("ticket.updated", { token: s.token });
                }"#,
                VmError::LabelPolicy("event wait blocked by label policy".to_owned()),
            ),
        ] {
            let p =
                prepare_workflow("deny", src, false, &limits, &policy).map_err(VmError::Compile)?;
            let (mut sess, _) = WorkflowSession::start(&p, &json!({}), &limits, &policy)?;
            let c_hv = policy
                .label_capability_return("get_customer", &json!({ "email": "alice@example.com" }))
                .map_err(VmError::Runtime)?;
            let _ = sess.resume_host(true, c_hv)?;
            let s_hv = policy
                .label_capability_return("get_secret", &json!({ "token": "sk_live_999" }))
                .map_err(VmError::Runtime)?;
            assert_eq!(sess.resume_host(true, s_hv), Err(expected_err), "{src}");
        }

        // Constructing `new Error(...)` with a labeled value triggers `DecisionKind::Builtin` and
        // fails closed; throwing a template string or plain `{ message }` preserves partial-string
        // redaction through `onToolReturn`.
        {
            let src = r#"async (_input, leary) => {
                const c = await leary.call("get_customer", {});
                throw new Error(`Failed for ${c.email} on INC-9`);
            }"#;
            let prep_pe = prepare_workflow("pe_err", src, false, &limits, &policy)
                .map_err(VmError::Compile)?;
            let (mut pe_s, _) = WorkflowSession::start(&prep_pe, &json!({}), &limits, &policy)?;
            let c_hv = policy
                .label_capability_return("get_customer", &json!({ "email": "alice@example.com" }))
                .map_err(VmError::Runtime)?;
            assert_eq!(
                pe_s.resume_host(true, c_hv),
                Err(VmError::LabelPolicy(
                    "workflow blocked by label policy".to_owned()
                )),
            );
        }
        for (src, expected_msg) in [
            (
                r#"async (_input, leary) => {
                    const c = await leary.call("get_customer", {});
                    throw { message: `Failed for ${c.email} on INC-9` };
                }"#,
                "Failed for [REDACTED] on INC-9",
            ),
            (
                r#"async (_input, leary) => {
                    const c = await leary.call("get_customer", {});
                    throw `Failed for ${c.email} on INC-9`;
                }"#,
                "Failed for [REDACTED] on INC-9",
            ),
        ] {
            let prep_pe =
                prepare_workflow("pe", src, false, &limits, &policy).map_err(VmError::Compile)?;
            let (mut pe_s, _) = WorkflowSession::start(&prep_pe, &json!({}), &limits, &policy)?;
            let c_hv = policy
                .label_capability_return("get_customer", &json!({ "email": "alice@example.com" }))
                .map_err(VmError::Runtime)?;
            assert_eq!(
                pe_s.resume_host(true, c_hv)?,
                VmTurn::Error {
                    message: expected_msg.into(),
                },
                "{src}"
            );
        }

        // Output size limit still enforced across the labeled bridge.
        let tight = VmLimits {
            max_output_bytes: 256,
            ..VmLimits::default()
        };
        let big_prep = prepare_workflow(
            "big",
            "async () => 'x'.repeat(1000)",
            false,
            &tight,
            &policy,
        )
        .map_err(VmError::Compile)?;
        assert_eq!(
            WorkflowSession::start(&big_prep, &json!({}), &tight, &policy).err(),
            Some(VmError::Limit(
                "workflow output exceeded size limit".to_owned()
            ))
        );

        // Prototype poisoning cannot forge or strip labels through the labeled harness.
        let proto_attack = r#"async (_input, leary) => {
            Object.defineProperty(Object.prototype, "arg1", {
                set() {},
                get() { return "forged"; },
                configurable: true,
            });
            const c = await leary.call("get_customer", {});
            return `user=${c.email}`;
        }"#;
        let prep_pa = prepare_workflow("pa", proto_attack, false, &limits, &policy)
            .map_err(VmError::Compile)?;
        let (mut pa_s, _) = WorkflowSession::start(&prep_pa, &json!({}), &limits, &policy)?;
        let c_hv = policy
            .label_capability_return("get_customer", &json!({ "email": "alice@example.com" }))
            .map_err(VmError::Runtime)?;
        assert_eq!(
            pa_s.resume_host(true, c_hv)?,
            VmTurn::Done {
                value: json!("user=[REDACTED]"),
            }
        );
        Ok(())
    }

    #[test]
    fn labels_block_stripping_preflight_bombs_and_preserve_parity() -> Result<(), VmError> {
        use crate::engine::{CapabilityConfig, EventConfig};
        use crate::labels::{ControlFlowPolicy, LabelConfig, OutputLabelAction, SinkLabelAction};
        use std::collections::BTreeMap;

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
        labels.insert(
            "open_sinks".to_owned(),
            LabelConfig {
                control_flow: ControlFlowPolicy::Allow,
                on_tool_return: OutputLabelAction::Redact,
                on_elicit: OutputLabelAction::Redact,
                on_emit_event: SinkLabelAction::Allow,
                on_capability_call: SinkLabelAction::Allow,
            },
        );
        let mut customer_fields = BTreeMap::new();
        customer_fields.insert("email".to_owned(), vec!["pii".to_owned()]);
        customer_fields.insert("num".to_owned(), vec!["pii".to_owned()]);
        customer_fields.insert("tag".to_owned(), vec!["open_sinks".to_owned()]);
        let caps = vec![
            CapabilityConfig {
                name: "get_customer".to_owned(),
                input_schema: None,
                workflow_callable: true,
                returns_labels: Vec::new(),
                return_field_labels: customer_fields,
                accepts_labels: Vec::new(),
            },
            CapabilityConfig {
                name: "get_secret".to_owned(),
                input_schema: None,
                workflow_callable: true,
                returns_labels: vec!["secret".to_owned()],
                return_field_labels: BTreeMap::new(),
                accepts_labels: Vec::new(),
            },
        ];
        let mut ev_fields = BTreeMap::new();
        ev_fields.insert("actorEmail".to_owned(), vec!["pii".to_owned()]);
        let events = vec![EventConfig {
            name: "ticket.updated".to_owned(),
            description: None,
            payload_schema: json!({
                "type": "object",
                "properties": {
                    "ticketId": { "type": "string" },
                    "actorEmail": { "type": "string" },
                },
            }),
            filterable: None,
            payload_field_labels: ev_fields,
            accepts_labels: vec!["pii".to_owned()],
        }];
        let policy =
            Arc::new(LabelPolicy::compile(&labels, &caps, &events).map_err(VmError::Compile)?);
        let limits = VmLimits::default();

        let run_with_customer = |src: &str| -> Result<VmTurn, VmError> {
            let prep =
                prepare_workflow("t", src, false, &limits, &policy).map_err(VmError::Compile)?;
            let (mut sess, _) = WorkflowSession::start(&prep, &json!({}), &limits, &policy)?;
            let hv = policy
                .label_capability_return(
                    "get_customer",
                    &json!({ "email": "alice@example.com", "num": 42, "tag": "canary_name" }),
                )
                .map_err(VmError::Runtime)?;
            sess.resume_host(true, hv)
        };

        // DecisionKind::Key and label-dropping Builtins abort even with controlFlow: "allow".
        for strip_src in [
            r#"async (_i, leary) => { const c = await leary.call("get_customer", {}); return Object.keys({ [c.email]: 1 }); }"#,
            r#"async (_i, leary) => { const c = await leary.call("get_customer", {}); const o = {}; Object.defineProperty(o, c.email, { value: 1, enumerable: true }); return Object.keys(o); }"#,
            r#"async (_i, leary) => { const c = await leary.call("get_customer", {}); const h = new Headers(); h.set("x-a", c.email); return h.get("x-a"); }"#,
            r#"async (_i, leary) => { const c = await leary.call("get_customer", {}); const p = new URLSearchParams(); p.set("e", c.email); return p.get("e"); }"#,
            r#"async (_i, leary) => { const c = await leary.call("get_customer", {}); const d = new Date(0); d.setTime(c.num); return d.getTime(); }"#,
            r#"async (_i, leary) => { const c = await leary.call("get_customer", {}); const dv = new DataView(new ArrayBuffer(8)); dv.setUint8(0, c.num); return dv.getUint8(0); }"#,
            r#"async (_i, leary) => { const c = await leary.call("get_customer", {}); const re = /a/g; re.exec(c.email); return re.lastIndex; }"#,
        ] {
            assert_eq!(
                run_with_customer(strip_src),
                Err(VmError::LabelPolicy(
                    "workflow blocked by label policy".to_owned()
                )),
                "{strip_src}"
            );
        }

        // Pure control flow (Branch + MapKey) still works under controlFlow: "allow".
        assert_eq!(
            run_with_customer(
                r#"async (_i, leary) => {
                    const c = await leary.call("get_customer", {});
                    if (c.email) {
                        const m = new Map();
                        m.set(c.email, 1);
                        return { found: m.has(c.email), size: m.size, map: m };
                    }
                    return { size: 0 };
                }"#
            )?,
            VmTurn::Done {
                value: json!({ "found": "[REDACTED]", "size": 1, "map": {} }),
            }
        );

        // Labeled capability/event identifiers are always denied even when sinks allow the label.
        for (src, msg) in [
            (
                r#"async (_i, leary) => { const c = await leary.call("get_customer", {}); return await leary.call(c.tag, {}); }"#,
                "capability call blocked by label policy",
            ),
            (
                r#"async (_i, leary) => { const c = await leary.call("get_customer", {}); return await leary.emitEvent(c.tag, {}); }"#,
                "event emission blocked by label policy",
            ),
            (
                r#"async (_i, leary) => { const c = await leary.call("get_customer", {}); return await leary.waitEvent(c.tag); }"#,
                "event wait blocked by label policy",
            ),
        ] {
            assert_eq!(
                run_with_customer(src),
                Err(VmError::LabelPolicy(msg.to_owned())),
                "{src}"
            );
        }

        // Event emission provenance: PII allowed in payloadFieldLabels-covered actorEmail, denied in unlabeled ticketId.
        assert_eq!(
            run_with_customer(
                r#"async (_i, leary) => {
                    const c = await leary.call("get_customer", {});
                    await leary.emitEvent("ticket.updated", { ticketId: c.email, actorEmail: "plain" });
                }"#
            ),
            Err(VmError::LabelPolicy(
                "event emission blocked by label policy".to_owned()
            ))
        );
        assert_eq!(
            run_with_customer(
                r#"async (_i, leary) => {
                    const c = await leary.call("get_customer", {});
                    await leary.emitEvent("ticket.updated", { ticketId: "T-1", actorEmail: c.email });
                }"#
            )?,
            VmTurn::EmitEvent {
                event_name: "ticket.updated".to_owned(),
                payload: json!({ "ticketId": "T-1", "actorEmail": "alice@example.com" }),
            }
        );

        // Preflight rejects raw byte buffers, shared DAG bombs, and repeated large Headers before to_host allocates.
        for bomb_src in [
            "async () => new Uint8Array(10_000_000)",
            "async () => new Array(1000).fill(new Uint8Array(5_000_000))",
        ] {
            let prep = prepare_workflow("bomb", bomb_src, false, &limits, &policy)
                .map_err(VmError::Compile)?;
            assert!(
                matches!(
                    WorkflowSession::start(&prep, &json!({}), &limits, &policy),
                    Err(VmError::Runtime(_))
                ),
                "{bomb_src}"
            );
        }
        for limit_bomb in [
            "async () => { let x = { a: 1, b: 2 }; for (let i = 0; i < 21; i++) x = { a: x, b: x }; return x; }",
            "async () => { const h = new Headers(); for (let i = 0; i < 100; i++) h.set('x-' + i, 'a'.repeat(1000)); return new Array(100).fill(h); }",
        ] {
            let prep = prepare_workflow("limit_bomb", limit_bomb, false, &limits, &policy)
                .map_err(VmError::Compile)?;
            assert_eq!(
                WorkflowSession::start(&prep, &json!({}), &limits, &policy).err(),
                Some(VmError::Limit(
                    "workflow output exceeded size limit".to_owned()
                )),
                "{limit_bomb}"
            );
        }

        // Plain-mode parity: toJSON, nested Promises, Set, URLSearchParams, Headers, MAX_SAFE_INTEGER, and Error fields.
        assert_eq!(
            run_with_customer(
                r#"async (_i, leary) => {
                    const c = await leary.call("get_customer", {});
                    const err = new Error("ok");
                    err.email = c.email;
                    err.code = 404;
                    return {
                        toJsonPlain: { secret: "hidden", toJSON() { return { pub: 1 }; } },
                        toJsonLabeled: { toJSON() { return c.email; } },
                        nestedPromise: { p: Promise.resolve({ inner: Promise.resolve(42) }) },
                        setVal: new Set([1, 2]),
                        params: new URLSearchParams([["a", "hello world"], ["b", "1"]]),
                        headers: new Headers([["X-Foo", "1"], ["x-foo", "2"]]),
                        maxSafe: 9007199254740991,
                        errVal: err,
                    };
                }"#
            )?,
            VmTurn::Done {
                value: json!({
                    "toJsonPlain": { "pub": 1 },
                    "toJsonLabeled": "[REDACTED]",
                    "nestedPromise": { "p": { "inner": 42 } },
                    "setVal": [1, 2],
                    "params": "a=hello+world&b=1",
                    "headers": { "x-foo": "1, 2" },
                    "maxSafe": 9_007_199_254_740_991_i64,
                    "errVal": { "name": "Error", "message": "ok", "email": "[REDACTED]", "code": 404 },
                }),
            }
        );

        // Secret inside Map, Error message, or controlFlow:"deny" toJSON is blocked.
        for (secret_src, expected) in [
            (
                r#"async (_i, leary) => { const s = await leary.call("get_secret", {}); return new Map([["k", s.token]]); }"#,
                VmError::LabelPolicy("workflow output blocked by label policy".to_owned()),
            ),
            (
                r#"async (_i, leary) => { const s = await leary.call("get_secret", {}); const e = new Error(); e.message = s.token; return e; }"#,
                VmError::LabelPolicy("workflow output blocked by label policy".to_owned()),
            ),
            (
                r#"async (_i, leary) => { const s = await leary.call("get_secret", {}); s.toJSON = () => ({ ok: true }); return s; }"#,
                VmError::LabelPolicy("workflow blocked by label policy".to_owned()),
            ),
        ] {
            let prep = prepare_workflow("sec_parity", secret_src, false, &limits, &policy)
                .map_err(VmError::Compile)?;
            let (mut sess, _) = WorkflowSession::start(&prep, &json!({}), &limits, &policy)?;
            let hv = policy
                .label_capability_return("get_secret", &json!({ "token": "sk_live_999" }))
                .map_err(VmError::Runtime)?;
            assert_eq!(sess.resume_host(true, hv), Err(expected), "{secret_src}");
        }

        // Snapshot with an undeclared label or malformed labels state is rejected on restore.
        let snap_src = r#"async (_i, leary) => {
            const c = await leary.call("get_customer", {});
            await leary.elicit("ok", { type: "object", properties: { ok: { type: "boolean" } } });
            return c.email;
        }"#;
        let snap_prep = prepare_workflow("snap", snap_src, false, &limits, &policy)
            .map_err(VmError::Compile)?;
        let (mut snap_s, _) = WorkflowSession::start(&snap_prep, &json!({}), &limits, &policy)?;
        let c_hv = policy
            .label_capability_return("get_customer", &json!({ "email": "alice@example.com" }))
            .map_err(VmError::Runtime)?;
        let _ = snap_s.resume_host(true, c_hv)?;
        let snap_bytes = snap_s.save()?;
        let mut tampered = from_bytes(&snap_bytes).map_err(|e| VmError::Snapshot(e.message))?;
        if let Some(sets) = tampered.0["state"]["labels"]["sets"].as_array_mut() {
            sets.push(json!(["undeclared_label"]));
        }
        assert!(
            WorkflowSession::restore(&to_bytes(&tampered), &snap_prep, &limits, &policy).is_err()
        );
        let mut bad_labels_obj =
            from_bytes(&snap_bytes).map_err(|e| VmError::Snapshot(e.message))?;
        bad_labels_obj.0["state"]["labels"] = json!(123);
        assert!(
            WorkflowSession::restore(&to_bytes(&bad_labels_obj), &snap_prep, &limits, &policy)
                .is_err()
        );
        let mut bad_sets = from_bytes(&snap_bytes).map_err(|e| VmError::Snapshot(e.message))?;
        bad_sets.0["state"]["labels"]["sets"] = json!("not-an-array");
        assert!(
            WorkflowSession::restore(&to_bytes(&bad_sets), &snap_prep, &limits, &policy).is_err()
        );

        // Object.assign blocks key stripping under both deny and allow controlFlow while keeping
        // value labels intact on ordinary unlabeled-key merges.
        {
            let prep_sec = prepare_workflow(
                "assign_sec",
                r#"async (_i, leary) => { const s = await leary.call("get_secret", {}); return Object.keys(Object.assign({}, s.map)); }"#,
                false,
                &limits,
                &policy,
            )
            .map_err(VmError::Compile)?;
            let (mut sess, _) = WorkflowSession::start(&prep_sec, &json!({}), &limits, &policy)?;
            let hv = policy
                .label_capability_return("get_secret", &json!({ "map": { "sk_live_key": 1 } }))
                .map_err(VmError::Runtime)?;
            assert_eq!(
                sess.resume_host(true, hv),
                Err(VmError::LabelPolicy(
                    "workflow blocked by label policy".to_owned()
                ))
            );

            let prep_pii = prepare_workflow(
                "assign_pii",
                r#"async (_i, leary) => { const c = await leary.call("get_customer", {}); return Object.keys(Object.assign({}, c.email)); }"#,
                false,
                &limits,
                &policy,
            )
            .map_err(VmError::Compile)?;
            let (mut sess, _) = WorkflowSession::start(&prep_pii, &json!({}), &limits, &policy)?;
            let hv = policy
                .label_capability_return(
                    "get_customer",
                    &json!({ "email": { "alice@example.com": 1 } }),
                )
                .map_err(VmError::Runtime)?;
            assert_eq!(
                sess.resume_host(true, hv),
                Err(VmError::LabelPolicy(
                    "workflow blocked by label policy".to_owned()
                ))
            );
        }
        assert_eq!(
            run_with_customer(
                r#"async (_i, leary) => {
                    const c = await leary.call("get_customer", {});
                    return Object.assign({}, { email: c.email, plain: 1 });
                }"#
            )?,
            VmTurn::Done {
                value: json!({ "email": "[REDACTED]", "plain": 1 }),
            }
        );

        // JSON.parse, String.prototype.{normalize,match,search,matchAll}, and frozen
        // Array.prototype.{pop,shift,reverse} sanitize thrown error messages without quoting secrets.
        for (src, expected_msg) in [
            (
                r#"async (_i, leary) => { const s = await leary.call("get_secret", {}); try { JSON.parse(s.token); } catch (e) { return e.message; } }"#,
                "invalid JSON",
            ),
            (
                r#"async (_i, leary) => { const s = await leary.call("get_secret", {}); try { "a".normalize(s.token); } catch (e) { return e.message; } }"#,
                "invalid normalization form",
            ),
            (
                r#"async (_i, leary) => { const s = await leary.call("get_secret", {}); try { "x".match("(" + s.token); } catch (e) { return e.message; } }"#,
                "invalid regular expression",
            ),
            (
                r#"async (_i, leary) => { const s = await leary.call("get_secret", {}); try { "x".search("(" + s.token); } catch (e) { return e.message; } }"#,
                "invalid regular expression",
            ),
            (
                r#"async (_i, leary) => { const s = await leary.call("get_secret", {}); try { "x".matchAll("(" + s.token); } catch (e) { return e.message; } }"#,
                "invalid regular expression",
            ),
            (
                r#"async (_i, leary) => { const s = await leary.call("get_secret", {}); const a = Object.freeze(new Array(s.token.charCodeAt(0) + 1)); try { a.pop(); } catch (e) { return e.message; } }"#,
                "cannot modify array",
            ),
            (
                r#"async (_i, leary) => { const s = await leary.call("get_secret", {}); const a = Object.freeze(new Array(s.token.charCodeAt(0) + 1)); try { a.shift(); } catch (e) { return e.message; } }"#,
                "cannot modify array",
            ),
            (
                r#"async (_i, leary) => { const s = await leary.call("get_secret", {}); const a = Object.freeze(new Array(s.token.charCodeAt(0) + 1)); try { a.reverse(); } catch (e) { return e.message; } }"#,
                "cannot modify array",
            ),
            (
                r#"async (_i, leary) => { const s = await leary.call("get_secret", {}); const a = Object.freeze(new Array(s.token.charCodeAt(0))); try { a.push(1); } catch (e) { return e.message; } }"#,
                "cannot modify array",
            ),
            (
                r#"async (_i, leary) => { const s = await leary.call("get_secret", {}); const a = Object.freeze(new Array(s.token.charCodeAt(0))); try { a.unshift(1); } catch (e) { return e.message; } }"#,
                "cannot modify array",
            ),
            (
                r#"async (_i, leary) => { const s = await leary.call("get_secret", {}); const a = Object.freeze(new Array(s.token.charCodeAt(0) + 1)); try { a.splice(0, 1); } catch (e) { return e.message; } }"#,
                "cannot modify array",
            ),
            (
                r#"async (_i, leary) => { const s = await leary.call("get_secret", {}); const a = Object.freeze(new Array(s.token.charCodeAt(0) + 1)); try { a.fill(1); } catch (e) { return e.message; } }"#,
                "cannot modify array",
            ),
            (
                r#"async (_i, leary) => { const s = await leary.call("get_secret", {}); const a = Object.freeze(new Array(s.token.charCodeAt(0) + 1)); try { a.copyWithin(0, 1); } catch (e) { return e.message; } }"#,
                "cannot modify array",
            ),
        ] {
            let prep =
                prepare_workflow("san", src, false, &limits, &policy).map_err(VmError::Compile)?;
            let (mut sess, _) = WorkflowSession::start(&prep, &json!({}), &limits, &policy)?;
            let hv = policy
                .label_capability_return("get_secret", &json!({ "token": "sk_live_CANARY" }))
                .map_err(VmError::Runtime)?;
            assert_eq!(
                sess.resume_host(true, hv)?,
                VmTurn::Done {
                    value: json!(expected_msg),
                }
            );
        }

        // controlFlow: "deny" with all sinks "allow" still blocks Key/Builtin stripping.
        let mut cf_labels = BTreeMap::new();
        cf_labels.insert(
            "cf_only".to_owned(),
            LabelConfig {
                control_flow: ControlFlowPolicy::Deny,
                on_tool_return: OutputLabelAction::Allow,
                on_elicit: OutputLabelAction::Allow,
                on_emit_event: SinkLabelAction::Allow,
                on_capability_call: SinkLabelAction::Allow,
            },
        );
        let cf_caps = vec![CapabilityConfig {
            name: "get_cf".to_owned(),
            input_schema: None,
            workflow_callable: true,
            returns_labels: vec!["cf_only".to_owned()],
            return_field_labels: BTreeMap::new(),
            accepts_labels: Vec::new(),
        }];
        let cf_policy =
            Arc::new(LabelPolicy::compile(&cf_labels, &cf_caps, &[]).map_err(VmError::Compile)?);
        let cf_prep = prepare_workflow(
            "cf",
            r#"async (_i, leary) => { const s = await leary.call("get_cf", {}); return Object.keys({ [s.k]: 1 })[0] === "x"; }"#,
            false,
            &limits,
            &cf_policy,
        )
        .map_err(VmError::Compile)?;
        let (mut cf_sess, _) = WorkflowSession::start(&cf_prep, &json!({}), &limits, &cf_policy)?;
        let cf_hv = cf_policy
            .label_capability_return("get_cf", &json!({ "k": "x" }))
            .map_err(VmError::Runtime)?;
        assert_eq!(
            cf_sess.resume_host(true, cf_hv),
            Err(VmError::LabelPolicy(
                "workflow blocked by label policy".to_owned()
            ))
        );

        // Promise rounds do not re-run toJSON/getters; toJSON receives key, handles `return this` and
        // returned Promises; Set-Cookie uses last-write-wins; Error custom fields/cause survive; 2^53 is int.
        assert_eq!(
            run_with_customer(
                r#"async (_i, leary) => {
                    await leary.call("get_customer", {});
                    let calls = 0;
                    let seenKey = "";
                    const getterObj = { get g() { return Promise.resolve(9); } };
                    const selfToJson = { a: 1, toJSON() { return this; } };
                    const promToJson = { toJSON() { return Promise.resolve(1); } };
                    const cookies = new Headers([["Set-Cookie", "a=1"], ["Set-Cookie", "b=2"]]);
                    const err = new Error("bad");
                    err.code = 400;
                    err.cause = "why";
                    return {
                        counted: { toJSON(k) { calls += 1; seenKey = k; return calls; } },
                        p: Promise.resolve(7),
                        getterObj,
                        selfToJson,
                        promToJson,
                        cookies,
                        err,
                        two53: 9007199254740992,
                        keyCheck: { toJSON() { return seenKey; } },
                    };
                }"#
            )?,
            VmTurn::Done {
                value: json!({
                    "counted": 1,
                    "p": 7,
                    "getterObj": { "g": 9 },
                    "selfToJson": { "a": 1 },
                    "promToJson": {},
                    "cookies": { "set-cookie": "b=2" },
                    "err": { "name": "Error", "message": "bad", "code": 400, "cause": "why" },
                    "two53": 9_007_199_254_740_992_i64,
                    "keyCheck": "counted",
                }),
            }
        );

        // Error custom fields survive emitEvent in labeled mode.
        assert_eq!(
            run_with_customer(
                r#"async (_i, leary) => {
                    await leary.call("get_customer", {});
                    const e = new Error("oops");
                    e.ticketId = "T-9";
                    e.actorEmail = "plain@example.com";
                    await leary.emitEvent("ticket.updated", e);
                }"#
            )?,
            VmTurn::EmitEvent {
                event_name: "ticket.updated".to_owned(),
                payload: json!({
                    "name": "Error",
                    "message": "oops",
                    "ticketId": "T-9",
                    "actorEmail": "plain@example.com",
                }),
            }
        );

        // Scaled node budget handles 2,200 rows x 8 fields (~127 KB) within default 256 KB maxOutputBytes.
        let wide_prep = prepare_workflow(
            "wide",
            r#"async () => {
                const rows = [];
                for (let i = 0; i < 2200; i++) {
                    rows.push({ a: 1, b: 2, c: 3, d: 4, e: 5, f: 6, g: 7, h: i });
                }
                return rows;
            }"#,
            false,
            &limits,
            &policy,
        )
        .map_err(VmError::Compile)?;
        let (_, wide_turn) = WorkflowSession::start(&wide_prep, &json!({}), &limits, &policy)?;
        assert!(
            matches!(wide_turn, VmTurn::Done { value: Value::Array(ref a) } if a.len() == 2200)
        );
        Ok(())
    }
}
