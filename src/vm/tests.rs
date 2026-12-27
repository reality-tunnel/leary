use std::sync::Arc;

use psychoscript::{Data, DiagnosticKind, from_bytes, to_bytes};
use serde_json::{Value, json};

use super::session::{SNAPSHOT_FORMAT_LABELED, SNAPSHOT_FORMAT_PLAIN};
use super::{PreparedWorkflow, VmError, VmLimits, VmTurn, WorkflowSession, prepare_workflow};
use crate::labels::LabelPolicy;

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
    assert!(prepare(module).err().is_some_and(
        |e| e.contains("`missingHelper` is not defined") && e.contains("(line 7, column 10)")
    ));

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
    let prepared =
        prepare_workflow("wf", source, false, &limits, &no_labels()).map_err(VmError::Compile)?;
    let (session, _turn) = WorkflowSession::start(&prepared, &json!({}), &limits, &no_labels())?;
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
    let restored = WorkflowSession::restore(&to_bytes(&relaxed), &prepared, &limits, &no_labels())?;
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
            WorkflowSession::restore(&to_bytes(&tampered), &prepared, &limits, &no_labels()).err(),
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
        title: None,
        description: None,
        delivery: None,
        payload_schema: json!({ "type": "object", "properties": {} }),
        filterable: None,
        payload_field_labels: ev_fields,
        accepts_labels: vec!["pii".to_owned()],
    }];
    let policy = Arc::new(LabelPolicy::compile(&labels, &caps, &events).map_err(VmError::Compile)?);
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
    let flow_prep =
        prepare_workflow("flow", flow_src, false, &limits, &policy).map_err(VmError::Compile)?;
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
    assert!(WorkflowSession::restore(&snap_labeled, &plain_prep, &limits, &no_labels()).is_err());

    // Tampering format/labels header fails closed.
    let mut bad_fmt = parsed_labeled.clone();
    bad_fmt.0["format"] = json!(SNAPSHOT_FORMAT_PLAIN);
    assert!(WorkflowSession::restore(&to_bytes(&bad_fmt), &flow_prep, &limits, &policy).is_err());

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
        let p = prepare_workflow("deny", src, false, &limits, &policy).map_err(VmError::Compile)?;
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
        let prep_pe =
            prepare_workflow("pe_err", src, false, &limits, &policy).map_err(VmError::Compile)?;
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
    let prep_pa =
        prepare_workflow("pa", proto_attack, false, &limits, &policy).map_err(VmError::Compile)?;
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
        title: None,
        description: None,
        delivery: None,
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
    let policy = Arc::new(LabelPolicy::compile(&labels, &caps, &events).map_err(VmError::Compile)?);
    let limits = VmLimits::default();

    let run_with_customer = |src: &str| -> Result<VmTurn, VmError> {
        let prep = prepare_workflow("t", src, false, &limits, &policy).map_err(VmError::Compile)?;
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
    let snap_prep =
        prepare_workflow("snap", snap_src, false, &limits, &policy).map_err(VmError::Compile)?;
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
    assert!(WorkflowSession::restore(&to_bytes(&tampered), &snap_prep, &limits, &policy).is_err());
    let mut bad_labels_obj = from_bytes(&snap_bytes).map_err(|e| VmError::Snapshot(e.message))?;
    bad_labels_obj.0["state"]["labels"] = json!(123);
    assert!(
        WorkflowSession::restore(&to_bytes(&bad_labels_obj), &snap_prep, &limits, &policy).is_err()
    );
    let mut bad_sets = from_bytes(&snap_bytes).map_err(|e| VmError::Snapshot(e.message))?;
    bad_sets.0["state"]["labels"]["sets"] = json!("not-an-array");
    assert!(WorkflowSession::restore(&to_bytes(&bad_sets), &snap_prep, &limits, &policy).is_err());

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
    assert!(matches!(wide_turn, VmTurn::Done { value: Value::Array(ref a) } if a.len() == 2200));
    Ok(())
}
