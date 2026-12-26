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
    CompileOptions, Compiled, Data, DiagnosticKind, Limits, ProgramOptions, Runtime, Session,
    from_bytes, to_bytes,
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

const HARNESS_PRELUDE: &str = "const __leary_boot = (function() { \
const $create = Object.create; \
const $freeze = Object.freeze; \
const $Promise = Promise; \
const $resolve = $Promise.resolve.bind($Promise); \
const $reject = $Promise.reject.bind($Promise); \
const $then = $Promise.prototype.then; \
const $call = Function.prototype.call; \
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

/// Lines the harness puts ahead of the author's first line.
const WRAPPER_LINES: u32 = 1;
/// No longer than `export default `, so replacing it leaves the entry function's column unchanged.
const ENTRY_BINDING: &str = "const __leary=";
const RESERVED_PREFIX: &str = "__leary";
const MAX_ENTRY_PARAMS: usize = 2;
const MAX_SOURCE_NESTING: usize = 384;

/// A workflow compiled into the harness, ready to start or restore sessions.
#[derive(Debug, Clone)]
pub(crate) struct PreparedWorkflow {
    compiled: Compiled,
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

    let (wrapped_source, typescript) = if module
        .program
        .body
        .iter()
        .any(Statement::is_module_declaration)
    {
        let (body, entry_expr) = prepare_module(source, &module).map_err(fail)?;
        (
            format!(
                "{HARNESS_PRELUDE}return __leary_boot(() => {{\n{body}\nreturn {entry_expr};\n}});\n"
            ),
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
            format!("{HARNESS_PRELUDE}return __leary_boot(() => (\n{source}\n));\n"),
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
    let build_tag = build_tag(&wrapped_source, typescript);
    Ok(PreparedWorkflow {
        compiled,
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

pub(crate) fn build_tag(wrapped_source: &str, typescript: bool) -> String {
    let mut hasher = Sha256::new();
    hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
    hasher.update(if typescript { b":ts:" } else { b":js:" });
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

impl WorkflowSession {
    pub(crate) fn start(
        prepared: &PreparedWorkflow,
        input: &Value,
        limits: &VmLimits,
    ) -> Result<(Self, VmTurn), VmError> {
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
        prepared: &PreparedWorkflow,
        limits: &VmLimits,
    ) -> Result<Self, VmError> {
        if bytes.len() > limits.max_snapshot_bytes {
            return Err(VmError::SnapshotTooLarge {
                bytes: bytes.len(),
                max: limits.max_snapshot_bytes,
            });
        }
        let mut snapshot = from_bytes(bytes).map_err(|err| VmError::Snapshot(err.message))?;
        verify_and_harden_snapshot(&mut snapshot.0, &prepared.compiled, limits)?;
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
    expected: &Compiled,
    limits: &VmLimits,
) -> Result<(), VmError> {
    if root
        .get("state")
        .and_then(Value::as_object)
        .and_then(|s| s.get("modules"))
        .is_some()
    {
        return Err(VmError::Snapshot(
            "snapshot must not contain injected modules".to_owned(),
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
    match diag.kind {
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

    fn prepare(source: &str) -> Result<PreparedWorkflow, String> {
        prepare_workflow("wf", source, false, &VmLimits::default())
    }

    fn start(source: &str, input: &Value) -> Result<(WorkflowSession, VmTurn), VmError> {
        let prepared = prepare(source).map_err(VmError::Compile)?;
        WorkflowSession::start(&prepared, input, &VmLimits::default())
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
        let prepared = prepare(source).map_err(VmError::Compile)?;
        let (mut s1, t1) = WorkflowSession::start(&prepared, &json!({ "owner": "ada" }), &limits)?;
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

        let mut s2 = WorkflowSession::restore(&bytes, &prepared, &limits)?;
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

        let mut s3 = WorkflowSession::restore(&bytes2, &prepared, &limits)?;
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
        let (_s, turn) =
            WorkflowSession::start(&prepared, &json!({ "n": 41 }), &VmLimits::default())?;
        assert_eq!(
            turn,
            VmTurn::Done {
                value: json!({ "n": 42 })
            }
        );

        let arrow_module = "export default async (input: { n: number }) => ({ n: input.n * 2 });";
        let prepared = prepare(arrow_module).map_err(VmError::Compile)?;
        let (_s, turn) =
            WorkflowSession::start(&prepared, &json!({ "n": 4 }), &VmLimits::default())?;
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

        let js_tag = prepare_workflow("wf", "async () => 1", false, &VmLimits::default())
            .map(|p| p.build_tag);
        let ts_tag = prepare_workflow("wf", "async () => 1", true, &VmLimits::default())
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
        let prepared_loop =
            prepare_workflow("wf", top_loop_mod, true, &tight).map_err(VmError::Compile)?;
        let loop_err = WorkflowSession::start(&prepared_loop, &json!({}), &tight);
        assert!(matches!(loop_err, Err(VmError::Limit(_))));

        let suspend_src = r#"async (_input, leary) => {
            await leary.elicit("go", { type: "object", properties: { ok: { type: "boolean" } } });
            return { ok: true };
        }"#;
        let limits = VmLimits::default();
        let prep = prepare(suspend_src).map_err(VmError::Compile)?;
        let (sess, _t) = WorkflowSession::start(&prep, &json!({}), &limits)?;
        let saved = sess.save()?;
        let mut tampered = from_bytes(&saved).map_err(|e| VmError::Snapshot(e.message))?;
        tampered.0["state"]["modules"] = json!({ "sources": { "evil": "return 1;" } });
        let tampered_bytes = to_bytes(&tampered);
        assert!(WorkflowSession::restore(&tampered_bytes, &prep, &limits).is_err());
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
            let err = prepare_workflow("wf", source, true, &VmLimits::default())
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
            let prepared =
                prepare_workflow("wf", source, false, &limits).map_err(VmError::Compile)?;
            let err = WorkflowSession::start(&prepared, &json!({}), &limits).err();
            assert_eq!(err.as_ref(), Some(&too_large), "{source}");
        }

        let source =
            "async (_input, leary) => { await leary.call(\"cap\"); return \"x\".repeat(2000); }";
        let prepared = prepare_workflow("wf", source, false, &limits).map_err(VmError::Compile)?;
        let (session, _turn) = WorkflowSession::start(&prepared, &json!({}), &limits)?;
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
        let restored = WorkflowSession::restore(&to_bytes(&relaxed), &prepared, &limits)?;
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
                WorkflowSession::restore(&to_bytes(&tampered), &prepared, &limits).err(),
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
        let (s1, _t1) = WorkflowSession::start(&prepared, &json!({}), &limits)?;
        let bytes = s1.save()?;
        let other = prepare("async () => 1").map_err(VmError::Compile)?;
        assert!(WorkflowSession::restore(&bytes, &other, &limits).is_err());

        let tight = VmLimits {
            max_steps: 100,
            ..VmLimits::default()
        };
        let mut tampered = from_bytes(&bytes).map_err(|e| VmError::Snapshot(e.message))?;
        tampered.0["header"]["limits"]["clock"] = json!("threadCpu");
        tampered.0["header"]["limits"]["sliceMs"] = json!(999_999);
        tampered.0["header"]["limits"]["maxValueDepth"] = json!(999);
        let tampered_bytes = to_bytes(&tampered);
        let mut s2 = WorkflowSession::restore(&tampered_bytes, &prepared, &tight)?;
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
        let prepared = prepare_workflow("spin", "async () => { while (true) {} }", false, &limits)
            .map_err(VmError::Compile)?;
        let err = WorkflowSession::start(&prepared, &json!({}), &limits);
        assert!(matches!(err, Err(VmError::Limit(_))));
        Ok(())
    }
}
