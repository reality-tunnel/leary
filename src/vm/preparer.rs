use oxc_allocator::Allocator;
use oxc_ast::AstKind;
use oxc_ast::ast::{
    ArrowFunctionExpression, BindingPattern, ExportDefaultDeclarationKind, Expression, Function,
    Program, Statement,
};
use oxc_parser::{ParseOptions, Parser, ParserReturn};
use oxc_semantic::SemanticBuilder;
use oxc_span::{GetSpan, SourceType, Span};
use psychoscript::{CompileOptions, Compiled};
use sha2::{Digest, Sha256};

use super::VmLimits;
use super::nesting::exceeds_nesting_limit;
use super::prelude::{HARNESS_PRELUDE, HARNESS_PRELUDE_LABELED};
use super::session::make_runtime;
use crate::labels::LabelPolicy;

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
    pub(super) compiled: Compiled,
    pub(super) labels_enabled: bool,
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

pub(super) fn parse<'a>(
    allocator: &'a Allocator,
    text: &'a str,
    source_type: SourceType,
) -> ParserReturn<'a> {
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

fn build_tag(wrapped_source: &str, typescript: bool, policy_hash: &str) -> String {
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
