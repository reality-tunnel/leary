use oxc_allocator::Allocator;
use oxc_ast::AstKind;
use oxc_ast::ast::{
    ArrowFunctionExpression, ExportDefaultDeclarationKind, Expression, Function, Program, Statement,
};
use oxc_parser::{ParseOptions, Parser, ParserReturn};
use oxc_semantic::SemanticBuilder;
use oxc_span::{GetSpan, SourceType, Span};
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

const HARNESS_PRELUDE: &str = "const __leary_boot = (function() { \
const $Promise = Promise; \
const $resolve = $Promise.resolve.bind($Promise); \
const $reject = $Promise.reject.bind($Promise); \
const $assign = Object.assign; \
const $freeze = Object.freeze; \
const $Error = Error; \
return function(entry) { \
let pending = null; \
let outcome = null; \
function pause(status, payload) { \
if (pending !== null) { return $reject(new $Error(\"concurrent leary operations are not supported\")); } \
return new $Promise((resolve, reject) => { pending = { status, payload, resolve, reject }; }); \
} \
const ctx = $freeze({ \
call(name, args) { return pause(\"call\", { name, args: args === undefined ? {} : args }); }, \
elicit(message, requestedSchema) { return pause(\"elicit\", { message, requestedSchema }); }, \
waitEvent(eventName, filter) { return pause(\"wait_event\", { eventName, filter: filter === undefined ? null : filter }); }, \
emitEvent(eventName, payload) { return pause(\"emit_event\", { eventName, payload: payload === undefined ? {} : payload }); }, \
}); \
function pollState() { \
if (outcome !== null) { return outcome; } \
if (pending !== null) { return $assign({ status: pending.status }, pending.payload); } \
return { status: \"error\", message: \"workflow stalled without settling\" }; \
} \
async function drain() { \
while (pending === null && outcome === null) { await $resolve(); } \
return pollState(); \
} \
return { \
async start(input) { \
$resolve().then(() => entry(input, ctx)).then( \
(value) => { outcome = { status: \"done\", value: value === undefined ? null : value }; }, \
(err) => { outcome = { status: \"error\", message: String(err && err.message ? err.message : err) }; }, \
); \
return drain(); \
}, \
async resume(ok, value) { \
const cur = pending; \
if (cur === null) { return { status: \"error\", message: \"workflow is not paused\" }; } \
pending = null; \
if (ok) { cur.resolve(value); } else { cur.reject(new $Error(String(value))); } \
return drain(); \
}, \
}; \
}; \
})(); ";

const ENTRY_BINDING: &str = "const __leary_entry = ";
const HARNESS_EPILOGUE: &str = "return __leary_boot(__leary_entry);\n";
const RESERVED_PREFIX: &str = "__leary";
const MAX_ENTRY_PARAMS: usize = 2;

/// A workflow compiled into the harness, ready to start or restore sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreparedWorkflow {
    pub(crate) wrapped_source: String,
    pub(crate) typescript: bool,
    pub(crate) build_tag: String,
}

/// Accepts either one async function expression (e.g. `run.toString()`) or a standalone
/// `.workflow.ts` module whose only export is `export default async function`.
/// The harness prelude occupies the first line so author line numbers are preserved.
pub(crate) fn prepare_workflow(
    name: &str,
    source: &str,
    typescript: bool,
    limits: &VmLimits,
) -> Result<PreparedWorkflow, String> {
    let fail = |msg: String| format!("workflow {name}: {msg}");
    if source.contains("[native code]") {
        return Err(fail(
            "source is native code; pass an inline async function or a .workflow.ts module"
                .to_owned(),
        ));
    }
    let allocator = Allocator::default();
    let module = parse(&allocator, source, SourceType::ts().with_module(true));
    let (body, typescript) = if module
        .program
        .body
        .iter()
        .any(Statement::is_module_declaration)
    {
        (prepare_module(source, &module).map_err(fail)?, true)
    } else {
        let text = format!("({source}\n)");
        let source_type = if typescript {
            SourceType::ts().with_script(true)
        } else {
            SourceType::script()
        };
        let parsed = parse(&allocator, &text, source_type);
        check_function_expression(&text, &parsed).map_err(fail)?;
        (format!("{ENTRY_BINDING}{text};"), typescript)
    };

    let wrapped_source = format!("{HARNESS_PRELUDE}{body}\n{HARNESS_EPILOGUE}");
    make_runtime(limits)
        .compile_with(
            &wrapped_source,
            &psychoscript::CompileOptions::new().typescript(typescript),
        )
        .map_err(|diag| {
            let at = diag
                .location
                .map(|(line, col)| format!(" (line {line}, column {col})"))
                .unwrap_or_default();
            fail(format!("{}{at}", diag.message))
        })?;
    let build_tag = build_tag(&wrapped_source);
    Ok(PreparedWorkflow {
        wrapped_source,
        typescript,
        build_tag,
    })
}

fn parse<'a>(allocator: &'a Allocator, text: &'a str, source_type: SourceType) -> ParserReturn<'a> {
    Parser::new(allocator, text, source_type)
        .with_options(ParseOptions {
            preserve_parens: false,
            ..ParseOptions::default()
        })
        .parse()
}

fn first_parse_error(text: &str, parsed: &ParserReturn<'_>) -> Option<String> {
    if let Some(diag) = parsed.diagnostics.errors().next() {
        let at = diag
            .labels
            .as_ref()
            .first()
            .map(|label| location(text, label.offset()))
            .unwrap_or_default();
        return Some(format!("syntax error: {}{at}", diag.message));
    }
    parsed
        .fatal_error
        .then(|| "syntax error: unexpected token".to_owned())
}

fn check_function_expression(text: &str, parsed: &ParserReturn<'_>) -> Result<(), String> {
    if let Some(err) = first_parse_error(text, parsed) {
        return Err(err);
    }
    let program = &parsed.program;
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

fn prepare_module(source: &str, parsed: &ParserReturn<'_>) -> Result<String, String> {
    if let Some(err) = first_parse_error(source, parsed) {
        return Err(err);
    }
    let program = &parsed.program;
    let mut edits: Vec<(u32, u32, String)> = Vec::new();
    let mut entry = None;
    for stmt in &program.body {
        match stmt {
            Statement::ImportDeclaration(decl) => {
                if !decl.import_kind.is_type() {
                    return Err(format!(
                        "value imports are not allowed in workflows; use `import type`{}",
                        location(source, decl.span.start)
                    ));
                }
                let blank = source
                    .get(decl.span.start as usize..decl.span.end as usize)
                    .unwrap_or_default()
                    .chars()
                    .map(|c| if c == '\n' { '\n' } else { ' ' })
                    .collect();
                edits.push((decl.span.start, decl.span.end, blank));
            }
            Statement::ExportDefaultDeclaration(decl) => {
                let found = match &decl.declaration {
                    ExportDefaultDeclarationKind::FunctionDeclaration(f) => Entry::Function(f),
                    ExportDefaultDeclarationKind::FunctionExpression(f) => Entry::Function(f),
                    ExportDefaultDeclarationKind::ArrowFunctionExpression(f) => Entry::Arrow(f),
                    _ => {
                        return Err(format!(
                            "`export default` must be an async function{}",
                            location(source, decl.span.start)
                        ));
                    }
                };
                let inner = found.span();
                edits.push((decl.span.start, inner.start, ENTRY_BINDING.to_owned()));
                edits.push((inner.end, decl.span.end, ";".to_owned()));
                entry = Some(found);
            }
            other if other.is_module_declaration() => {
                return Err(format!(
                    "workflow modules may only `export default` one async function{}",
                    location(source, other.span().start)
                ));
            }
            _ => {}
        }
    }
    let Some(entry) = entry else {
        return Err("workflow module must `export default` an async function".to_owned());
    };
    entry.check(source)?;
    check_semantics(source, program, entry.span())?;

    let mut out = String::with_capacity(source.len() + ENTRY_BINDING.len());
    let mut cursor = 0usize;
    for (start, end, replacement) in edits {
        out.push_str(source.get(cursor..start as usize).unwrap_or_default());
        out.push_str(&replacement);
        cursor = end as usize;
    }
    out.push_str(source.get(cursor..).unwrap_or_default());
    Ok(out)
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

    fn check(&self, text: &str) -> Result<(), String> {
        let (is_async, is_generator, params) = match self {
            Self::Function(f) => (f.r#async, f.generator, &f.params),
            Self::Arrow(f) => (f.r#async, false, &f.params),
        };
        let at = location(text, self.span().start);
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

fn check_semantics(text: &str, program: &Program<'_>, entry: Span) -> Result<(), String> {
    let built = SemanticBuilder::new().with_build_nodes(true).build(program);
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
            location(text, scoping.symbol_span(reserved).start)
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
            location(text, *at)
        ));
    }

    for node in nodes.iter() {
        if !matches!(node.kind(), AstKind::ThisExpression(_)) {
            continue;
        }
        let owner = nodes.ancestors(node.id()).find_map(|a| match a.kind() {
            AstKind::Function(f) => Some(f.span == entry),
            AstKind::Class(_) => Some(false),
            _ => None,
        });
        if owner.unwrap_or(true) {
            return Err(format!(
                "workflow entry must not use `this`{}",
                location(text, node.kind().span().start)
            ));
        }
    }
    Ok(())
}

fn location(text: &str, offset: u32) -> String {
    let prefix = text.get(..offset as usize).unwrap_or(text);
    let line = prefix.matches('\n').count() + 1;
    let column = prefix.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
    format!(" (line {line}, column {column})")
}

pub(crate) fn build_tag(wrapped_source: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
    hasher.update(b":");
    hasher.update(wrapped_source.as_bytes());
    hex::encode(hasher.finalize())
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

    fn prepare(source: &str) -> Result<PreparedWorkflow, String> {
        prepare_workflow("wf", source, false, &VmLimits::default())
    }

    fn start(source: &str, input: &Value) -> Result<(WorkflowSession, VmTurn), VmError> {
        let prepared = prepare(source).map_err(VmError::Compile)?;
        WorkflowSession::start(
            &prepared.wrapped_source,
            prepared.typescript,
            input,
            &VmLimits::default(),
        )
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
        let wrapped = &prepared.wrapped_source;
        let (mut s1, t1) =
            WorkflowSession::start(wrapped, false, &json!({ "owner": "ada" }), &limits)?;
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

        let mut s2 = WorkflowSession::restore(&bytes, wrapped, false, &limits)?;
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

        let mut s3 = WorkflowSession::restore(&bytes2, wrapped, false, &limits)?;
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
        assert!(prepared.typescript);
        assert!(!prepared.wrapped_source.contains("import"));
        let (_s, turn) = WorkflowSession::start(
            &prepared.wrapped_source,
            true,
            &json!({ "n": 41 }),
            &VmLimits::default(),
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
            &prepared.wrapped_source,
            true,
            &json!({ "n": 4 }),
            &VmLimits::default(),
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
    fn preparer_rejects_captures_imports_reserved_names_and_bad_entries() {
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
        let wrapped = prepared.wrapped_source;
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
        let prepared = prepare_workflow("spin", "async () => { while (true) {} }", false, &limits)
            .map_err(VmError::Compile)?;
        let err = WorkflowSession::start(&prepared.wrapped_source, false, &json!({}), &limits);
        assert!(matches!(err, Err(VmError::Limit(_))));
        Ok(())
    }
}
