use serde_json::{Value, json};

use super::{MAX_COMPILE_DEPTH, MAX_NODES, MAX_REGEXES_PER_SCHEMA, Validator};

#[test]
fn validates_core_keywords_refs_and_safety_bounds() {
    let schema = json!({
        "type": "object",
        "properties": {
            "email": { "type": "string", "pattern": "^[a-z]+@[a-z]+\\.[a-z]+$" },
            "count": { "type": "integer", "minimum": 1, "multipleOf": 0.5 },
            "tags": { "type": "array", "items": { "type": "string" }, "uniqueItems": true },
            "node": { "$ref": "#/$defs/node" }
        },
        "required": ["email"],
        "additionalProperties": false,
        "$defs": {
            "node": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "minLength": 1 },
                    "child": { "$ref": "#/$defs/node" }
                },
                "required": ["name"]
            }
        }
    });
    let validator = Validator::compile(&schema);
    assert!(validator.is_ok());
    let Ok(v) = validator else { return };
    assert!(v.is_valid(&json!({
        "email": "a@b.co",
        "count": 2,
        "tags": ["x", "y"],
        "node": { "name": "root", "child": { "name": "leaf" } }
    })));
    assert!(!v.is_valid(&json!({ "email": "bad" })));
    assert!(!v.is_valid(&json!({ "email": "a@b.co", "extra": 1 })));
    assert!(!v.is_valid(&json!({ "email": "a@b.co", "tags": ["a", "a"] })));
    assert!(!v.is_valid(&json!({ "email": "a@b.co", "node": { "name": "" } })));

    // Reject backtracking patterns, excessive/leading-zero quantifiers, Rust inline flags, and remote $ref.
    assert!(Validator::compile(&json!({ "pattern": "(a+)+\\1" })).is_err());
    assert!(Validator::compile(&json!({ "pattern": "[a-z]{1,4000}z" })).is_err());
    assert!(Validator::compile(&json!({ "pattern": "a{000000000000257}" })).is_err());
    assert!(Validator::compile(&json!({ "pattern": "([a-z]{1,30}){1,30}" })).is_err());
    assert!(Validator::compile(&json!({ "pattern": "(?x).*a[ab]{ 1 , 3000 }c" })).is_err());
    assert!(Validator::compile(&json!({ "pattern": "(?i)abc" })).is_err());
    assert!(Validator::compile(&json!({ "$ref": "https://example.com/a.json" })).is_err());

    // Handle recursive root $ref without stack overflow.
    let rec = Validator::compile(&json!({
        "type": "object",
        "properties": { "next": { "$ref": "#" } }
    }));
    assert!(rec.is_ok());
    assert!(
        rec.as_ref()
            .is_ok_and(|v| v.is_valid(&json!({ "next": {} })))
    );
    assert!(
        rec.as_ref()
            .is_ok_and(|v| !v.is_valid(&json!({ "next": 42 })))
    );

    // Reject unsupported referencing and embedded resource keywords fail-closed.
    assert!(Validator::compile(&json!({ "$dynamicRef": "#node" })).is_err());
    assert!(Validator::compile(&json!({ "$recursiveRef": "#" })).is_err());
    assert!(Validator::compile(&json!({ "$anchor": "x" })).is_err());
    assert!(Validator::compile(&json!({ "$vocabulary": {} })).is_err());
    assert!(
        Validator::compile(&json!({
            "$id": "https://example.org/root",
            "$defs": { "x": true },
            "properties": {
                "a": { "$id": "child", "$defs": { "x": false }, "$ref": "#/$defs/x" }
            }
        }))
        .is_err()
    );
    // Root $id permits empty fragment per Draft 2020-12 §8.2.1 and rejects malformed URIs.
    assert!(Validator::compile(&json!({ "$id": "https://example.org/root#" })).is_ok());
    assert!(Validator::compile(&json!({ "$id": "https://[::1]:8080/schema" })).is_ok());
    assert!(Validator::compile(&json!({ "$id": "https://[v1.a]/schema" })).is_ok());
    assert!(Validator::compile(&json!({ "$id": "https://example.org/%GG" })).is_err());
    assert!(Validator::compile(&json!({ "$id": "http://[broken" })).is_err());
    assert!(Validator::compile(&json!({ "$id": "https://[not-an-ip]/schema" })).is_err());
    assert!(Validator::compile(&json!({ "$id": "https://[1:2]/schema" })).is_err());
    assert!(Validator::compile(&json!({ "$id": "https://[:::]/schema" })).is_err());
    assert!(Validator::compile(&json!({ "$id": "http://a@b@c/" })).is_err());
    assert!(Validator::compile(&json!({ "$id": "http://bad[auth@example.org/schema" })).is_err());
    assert!(Validator::compile(&json!({ "$id": "http://foo:badport/" })).is_err());
    assert!(Validator::compile(&json!({ "$id": "1invalid:abc" })).is_err());
    // Reject malformed trailing ### on $schema and mismatched subschema $schema.
    assert!(
        Validator::compile(&json!({ "$schema": "http://json-schema.org/draft-07/schema###" }))
            .is_err()
    );
    assert!(
        Validator::compile(&json!({
            "properties": {
                "a": { "$schema": "http://json-schema.org/draft-07/schema#" }
            }
        }))
        .is_err()
    );

    // Exact integer vs float equality and bounds above 2^53.
    let eq_v = Validator::compile(&json!({ "const": 9_007_199_254_740_993_i64 })).ok();
    assert!(
        eq_v.as_ref()
            .is_some_and(|v| v.is_valid(&json!(9_007_199_254_740_993_i64)))
    );
    assert!(
        eq_v.as_ref()
            .is_some_and(|v| !v.is_valid(&json!(9_007_199_254_740_992.0)))
    );
    let one_v = Validator::compile(&json!({ "enum": [1] })).ok();
    assert!(one_v.as_ref().is_some_and(|v| v.is_valid(&json!(1.0))));

    let min_v = Validator::compile(&json!({ "minimum": 9_007_199_254_740_993_i64 })).ok();
    assert!(
        min_v
            .as_ref()
            .is_some_and(|v| !v.is_valid(&json!(9_007_199_254_740_992_i64)))
    );
    let max_v = Validator::compile(&json!({ "maximum": 9_007_199_254_740_992_i64 })).ok();
    assert!(
        max_v
            .as_ref()
            .is_some_and(|v| !v.is_valid(&json!(9_007_199_254_740_993_i64)))
    );
    let ex_min = Validator::compile(&json!({ "exclusiveMinimum": 9_007_199_254_740_992_i64 })).ok();
    assert!(
        ex_min
            .as_ref()
            .is_some_and(|v| v.is_valid(&json!(9_007_199_254_740_993_i64)))
    );

    // Exact multipleOf without f64 tolerance bugs.
    let mult1 = Validator::compile(&json!({ "multipleOf": 1 })).ok();
    assert!(mult1.as_ref().is_some_and(|v| !v.is_valid(&json!(1e-50))));
    let mult3 = Validator::compile(&json!({ "multipleOf": 3 })).ok();
    assert!(mult3.as_ref().is_some_and(|v| !v.is_valid(&json!(1e50))));
    let mult_tiny = Validator::compile(&json!({ "multipleOf": 1e-300 })).ok();
    assert!(
        mult_tiny
            .as_ref()
            .is_some_and(|v| v.is_valid(&json!(1e100)))
    );

    // Common bounded ECMA-262 regexes compile cleanly and preserve ECMAScript semantics.
    for pat in [
        r"^\w{3,20}$",
        r"^\w{1,64}$",
        r"^[\w.-]{1,64}$",
        r"^\S{1,128}$",
        r"^.{1,255}$",
        r"^[^[\]]+$",
        r"^\u{3000}$",
        r"^[a-z]{1,128}(?:\.[a-z]{1,128}){0,2}$",
        r"^[\s-z]$",
        r"^[a-\s]$",
    ] {
        assert!(
            Validator::compile(&json!({ "type": "string", "pattern": pat })).is_ok(),
            "expected pattern `{pat}` to compile"
        );
    }
    // ECMAScript `.` and `\s`/`\S` semantics.
    let dot_v = Validator::compile(&json!({ "type": "string", "pattern": "^.$" })).ok();
    assert!(dot_v.as_ref().is_some_and(|v| !v.is_valid(&json!("\r"))));
    assert!(
        dot_v
            .as_ref()
            .is_some_and(|v| !v.is_valid(&json!("\u{2028}")))
    );
    let non_sp = Validator::compile(&json!({ "type": "string", "pattern": r"^\S+$" })).ok();
    assert!(
        non_sp
            .as_ref()
            .is_some_and(|v| !v.is_valid(&json!("\u{FEFF}")))
    );
    let sp_v = Validator::compile(&json!({ "type": "string", "pattern": r"^\s$" })).ok();
    assert!(
        sp_v.as_ref()
            .is_some_and(|v| !v.is_valid(&json!("\u{0085}")))
    );
    // Hyphen ranges and empty classes match ECMAScript.
    let hyph_range = Validator::compile(&json!({ "type": "string", "pattern": r"^[--z]$" })).ok();
    assert!(hyph_range.as_ref().is_some_and(|v| v.is_valid(&json!("a"))));
    assert!(hyph_range.as_ref().is_some_and(|v| v.is_valid(&json!("@"))));
    let neg_hyph = Validator::compile(&json!({ "type": "string", "pattern": r"^[^--z]$" })).ok();
    assert!(neg_hyph.as_ref().is_some_and(|v| !v.is_valid(&json!("a"))));
    let az_hyph = Validator::compile(&json!({ "type": "string", "pattern": r"^[a-z--c]$" })).ok();
    assert!(az_hyph.as_ref().is_some_and(|v| v.is_valid(&json!("0"))));
    let empty_neg = Validator::compile(&json!({ "type": "string", "pattern": r"^[^]a]$" })).ok();
    assert!(
        empty_neg
            .as_ref()
            .is_some_and(|v| v.is_valid(&json!("xa]")))
    );
    assert!(
        empty_neg
            .as_ref()
            .is_some_and(|v| v.is_valid(&json!("\na]")))
    );
    assert!(empty_neg.as_ref().is_some_and(|v| !v.is_valid(&json!("x"))));
    let empty_pos = Validator::compile(&json!({ "type": "string", "pattern": r"^[]a]$" })).ok();
    assert!(empty_pos.as_ref().is_some_and(|v| !v.is_valid(&json!("a"))));

    let date_v =
        Validator::compile(&json!({ "type": "string", "pattern": r"^\d{4}-\d{2}-\d{2}$" })).ok();
    assert!(
        date_v
            .as_ref()
            .is_some_and(|v| v.is_valid(&json!("2024-01-02")))
    );
    assert!(
        date_v
            .as_ref()
            .is_some_and(|v| !v.is_valid(&json!("٢٠٢٤-٠١-٠٢")))
    );
    let wz_v = Validator::compile(&json!({ "type": "string", "pattern": r"^[\w-z]$" })).ok();
    assert!(wz_v.as_ref().is_some_and(|v| v.is_valid(&json!("-"))));
    assert!(wz_v.as_ref().is_some_and(|v| !v.is_valid(&json!("`"))));
    let sp_d_v = Validator::compile(&json!({ "type": "string", "pattern": r"^[ -\d]$" })).ok();
    assert!(sp_d_v.as_ref().is_some_and(|v| !v.is_valid(&json!("!"))));
    assert!(sp_d_v.as_ref().is_some_and(|v| v.is_valid(&json!("-"))));
    let amp_v = Validator::compile(&json!({ "type": "string", "pattern": r"^[a-z&&[^b]]$" })).ok();
    assert!(amp_v.as_ref().is_some_and(|v| !v.is_valid(&json!("a"))));
    // Fixed-width hex/unicode escape range endpoints and shorthand Annex B ranges match JS.
    let u_esc =
        Validator::compile(&json!({ "type": "string", "pattern": r"^[^a-\u007A--c]$" })).ok();
    assert!(u_esc.as_ref().is_some_and(|v| !v.is_valid(&json!("0"))));
    let x_esc = Validator::compile(&json!({ "type": "string", "pattern": r"^[a-\x65--z]$" })).ok();
    assert!(x_esc.as_ref().is_some_and(|v| v.is_valid(&json!("0"))));
    let d_az = Validator::compile(&json!({ "type": "string", "pattern": r"^[\d-a-z]$" })).ok();
    assert!(d_az.as_ref().is_some_and(|v| !v.is_valid(&json!("m"))));
    let d_dash_z = Validator::compile(&json!({ "type": "string", "pattern": r"^[\d--z]$" })).ok();
    assert!(d_dash_z.as_ref().is_some_and(|v| !v.is_valid(&json!("a"))));
    let a_d_az = Validator::compile(&json!({ "type": "string", "pattern": r"^[a-\d-a-z]$" })).ok();
    assert!(a_d_az.as_ref().is_some_and(|v| v.is_valid(&json!("m"))));
    let neg_a_d_az =
        Validator::compile(&json!({ "type": "string", "pattern": r"^[^a-\d-a-z]$" })).ok();
    assert!(
        neg_a_d_az
            .as_ref()
            .is_some_and(|v| !v.is_valid(&json!("m")))
    );
    assert!(Validator::compile(&json!({ "pattern": r"\x{3000}" })).is_err());
    assert!(Validator::compile(&json!({ "pattern": r"^\U00000041$" })).is_err());
    assert!(Validator::compile(&json!({ "pattern": r"^\pL$" })).is_err());
    assert!(Validator::compile(&json!({ "pattern": r"^\a$" })).is_err());
    assert!(Validator::compile(&json!({ "pattern": r"\Afoo\z" })).is_err());
    assert!(Validator::compile(&json!({ "pattern": r"^\<b\>$" })).is_err());
    assert!(Validator::compile(&json!({ "pattern": r"\B" })).is_err());
    assert!(Validator::compile(&json!({ "pattern": r"^{0}abc" })).is_err());
    assert!(Validator::compile(&json!({ "pattern": r"^?abc" })).is_err());
    // Standard ECMA-262 escapes (\0, \cA, surrogate pairs) and Unicode property classes.
    let nul_v = Validator::compile(&json!({ "type": "string", "pattern": r"^[^\0]*$" })).ok();
    assert!(nul_v.as_ref().is_some_and(|v| v.is_valid(&json!("ok"))));
    assert!(nul_v.as_ref().is_some_and(|v| !v.is_valid(&json!("a\0b"))));
    let ctrl_v = Validator::compile(&json!({ "type": "string", "pattern": r"^\cA$" })).ok();
    assert!(ctrl_v.as_ref().is_some_and(|v| v.is_valid(&json!("\x01"))));
    let surr_v =
        Validator::compile(&json!({ "type": "string", "pattern": r"^\uD83D\uDE00$" })).ok();
    assert!(surr_v.as_ref().is_some_and(|v| v.is_valid(&json!("😀"))));
    assert!(Validator::compile(&json!({ "pattern": r"^\p{Nd}{1,20}$" })).is_ok());
    // Aggregate NFA byte cap rejects schemas stacking many large multi-byte UTF-8 classes.
    let big_utf8_class: String = (0x0800u32..0x0800 + 600 * 65)
        .step_by(65)
        .filter_map(char::from_u32)
        .collect();
    let many_big_nfa: Vec<Value> = (0..10)
        .map(|i| json!({ "pattern": format!("^{i}[{big_utf8_class}]{{32}}$") }))
        .collect();
    assert!(Validator::compile(&json!({ "allOf": many_big_nfa })).is_err());
    // Valid 1 MB base64 data URI and large short-string batches pass cleanly.
    let data_uri_v = Validator::compile(&json!({
        "type": "string",
        "pattern": r"^data:image/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/]+={0,2}$"
    }))
    .ok();
    let data_uri = format!("data:image/png;base64,{}", "A".repeat(1_000_000));
    assert!(
        data_uri_v
            .as_ref()
            .is_some_and(|v| v.is_valid(&json!(data_uri)))
    );
    let opus_email_v = Validator::compile(&json!({
        "type": "array",
        "items": { "type": "string", "pattern": r"^[\w.+-]+@[\w.-]{1,253}\.[a-z]{2,63}$" }
    }))
    .ok();
    let opus_emails: Vec<Value> = (0..5_000)
        .map(|i| json!(format!("user{i}@example.com")))
        .collect();
    assert!(
        opus_email_v
            .as_ref()
            .is_some_and(|v| v.is_valid(&Value::Array(opus_emails)))
    );
    // Lazy-DFA thrashing patterns (both flat and group-wrapped) fail closed fast without
    // unbounded PikeVM fallback.
    let thrash_pat = format!("^(?:[01]|1{})*2$", "(?:[01]{0,20})".repeat(12));
    let thrash_v = Validator::compile(&json!({ "type": "string", "pattern": thrash_pat })).ok();
    let mut x: u32 = 1;
    let thrash_input: String = (0..100_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            if x & 1 != 0 { '1' } else { '0' }
        })
        .collect();
    assert!(
        thrash_v
            .as_ref()
            .is_some_and(|v| !v.is_valid(&json!(thrash_input)))
    );
    // Spaced-thrash padding cannot keep the lazy DFA alive past the cache-clear bound.
    let spaced_pat = r"^(?:[01]|-)*1(?:-*[01!#%')+/3579;=?ACEGIKMOQSUWY_acegikmoqsuwy{}]){20}(?:-*[01!#%')+/3579;=?ACEGIKMOQSUWY_acegikmoqsuwy{}]?){220}2$";
    let spaced_v = Validator::compile(&json!({ "type": "string", "pattern": spaced_pat })).ok();
    let mut sx: u32 = 7;
    let mut spaced_input = String::with_capacity(200_000);
    for _ in 0..10_000 {
        sx ^= sx << 13;
        sx ^= sx >> 17;
        sx ^= sx << 5;
        spaced_input.push_str("-----------------");
        spaced_input.push(if sx & 1 != 0 { '1' } else { '0' });
    }
    assert!(
        spaced_v
            .as_ref()
            .is_some_and(|v| !v.is_valid(&json!(spaced_input)))
    );
    // Many distinct normal patterns across large row batches stay warm in the live-byte
    // DFA cache pool without thrashing LRU eviction.
    let mut forty_props = serde_json::Map::new();
    for i in 0..40 {
        forty_props.insert(
            format!("f{i}"),
            json!({ "type": "string", "pattern": format!("^p{i}-[a-z0-9]{{4,12}}$") }),
        );
    }
    let forty_v = Validator::compile(&json!({
        "type": "array",
        "items": { "type": "object", "properties": forty_props }
    }))
    .ok();
    let forty_rows: Vec<Value> = (0..1_000)
        .map(|row| {
            let mut obj = serde_json::Map::new();
            for i in 0..40 {
                obj.insert(format!("f{i}"), json!(format!("p{i}-val{row}")));
            }
            Value::Object(obj)
        })
        .collect();
    assert!(
        forty_v
            .as_ref()
            .is_some_and(|v| v.is_valid(&Value::Array(forty_rows)))
    );
    // Multi-byte UTF-8 prose validates cleanly across repeated `^.{1,200}$` fields.
    let jp_v = Validator::compile(&json!({
        "type": "object",
        "properties": {
            "title": { "type": "string", "pattern": "^.{1,200}$" },
            "summary": { "type": "string", "pattern": "^.{1,200}$" }
        }
    }))
    .ok();
    let jp_title = "日本語のテスト文字列です。".repeat(10);
    let jp_summary = "別の日本語の要約テキストです。".repeat(8);
    assert!(
        jp_v.as_ref()
            .is_some_and(|v| { v.is_valid(&json!({ "title": jp_title, "summary": jp_summary })) })
    );
    // Repeated identical patterns (e.g. 50 UUID fields) deduplicate cleanly.
    let mut uuid_props = serde_json::Map::new();
    for i in 0..50 {
        uuid_props.insert(
                format!("id{i}"),
                json!({
                    "type": "string",
                    "pattern": r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
                }),
            );
    }
    assert!(Validator::compile(&json!({ "type": "object", "properties": uuid_props })).is_ok());
    // Spaces inside `{...}` are literal text, not Rust repetition quantifiers.
    let sp_q = Validator::compile(&json!({ "type": "string", "pattern": r"^a{257 }$" })).ok();
    assert!(
        sp_q.as_ref()
            .is_some_and(|v| !v.is_valid(&json!("a".repeat(257))))
    );
    assert!(sp_q.as_ref().is_some_and(|v| v.is_valid(&json!("a{257 }"))));

    // Large batches of real-world short regex matches pass comfortably under the 2M budget.
    let html5_email = r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$";
    let email_batch_v = Validator::compile(&json!({
        "type": "array",
        "items": { "type": "string", "pattern": html5_email }
    }))
    .ok();
    let emails: Vec<Value> = (0..5_000)
        .map(|i| json!(format!("user{i}@example.com")))
        .collect();
    assert!(
        email_batch_v
            .as_ref()
            .is_some_and(|v| v.is_valid(&Value::Array(emails)))
    );
    let az64_v = Validator::compile(&json!({
        "type": "array",
        "items": { "type": "string", "pattern": "[A-Z]{64}" }
    }))
    .ok();
    let az64_rows: Vec<Value> = (0..1_000).map(|_| json!("A".repeat(64))).collect();
    assert!(
        az64_v
            .as_ref()
            .is_some_and(|v| v.is_valid(&Value::Array(az64_rows)))
    );

    // Aggregate regex count and dependentRequired outer map size are bounded.
    let many_regexes: Vec<Value> = (0..=MAX_REGEXES_PER_SCHEMA)
        .map(|i| json!({ "pattern": format!("^a{i}$") }))
        .collect();
    assert!(Validator::compile(&json!({ "allOf": many_regexes })).is_err());
    let mut huge_dep_req = serde_json::Map::new();
    for i in 0..=MAX_NODES {
        huge_dep_req.insert(format!("k{i}"), json!(["a"]));
    }
    assert!(Validator::compile(&json!({ "dependentRequired": huge_dep_req })).is_err());
    let wb_v = Validator::compile(&json!({ "type": "string", "pattern": r"\b\w+\b" })).ok();
    assert!(wb_v.as_ref().is_some_and(|v| v.is_valid(&json!("éabcé"))));

    // Draft-specific keyword and annotation gating (including Draft-06 ignoring if/then/else).
    let d06_if = Validator::compile(&json!({
        "$schema": "http://json-schema.org/draft-06/schema#",
        "if": { "type": "integer" },
        "then": { "minimum": 10 }
    }))
    .ok();
    assert!(d06_if.as_ref().is_some_and(|v| v.is_valid(&json!(1))));
    let d07_contains = Validator::compile(&json!({
        "$schema": "http://json-schema.org/draft-07/schema#",
        "contains": false,
        "minContains": 0
    }))
    .ok();
    assert!(
        d07_contains
            .as_ref()
            .is_some_and(|v| !v.is_valid(&json!([])))
    );
    let d07_dep = Validator::compile(&json!({
        "$schema": "http://json-schema.org/draft-07/schema#",
        "dependentRequired": { "a": ["b"] },
        "$defs": 42
    }))
    .ok();
    assert!(
        d07_dep
            .as_ref()
            .is_some_and(|v| v.is_valid(&json!({ "a": 1 })))
    );
    let d20_deps = Validator::compile(&json!({
        "dependencies": { "x": ["y"] }
    }))
    .ok();
    assert!(
        d20_deps
            .as_ref()
            .is_some_and(|v| !v.is_valid(&json!({ "x": 1 })))
    );
    assert!(
        d20_deps
            .as_ref()
            .is_some_and(|v| v.is_valid(&json!({ "x": 1, "y": 2 })))
    );
    let d19_contains = Validator::compile(&json!({
        "$schema": "https://json-schema.org/draft/2019-09/schema",
        "contains": { "type": "integer" },
        "unevaluatedItems": false
    }))
    .ok();
    assert!(
        d19_contains
            .as_ref()
            .is_some_and(|v| !v.is_valid(&json!([1])))
    );
    assert!(
        Validator::compile(&json!({
            "$schema": "http://json-schema.org/draft-07/schema#",
            "items": [],
            "additionalItems": false
        }))
        .is_err()
    );

    // Large valid payloads: 180-enum x 3k, 130k array, and 20-variant oneOf x 2k rows.
    let currencies: Vec<Value> = (0..180).map(|i| json!(format!("C{i:03}"))).collect();
    let enum_schema = Validator::compile(&json!({
        "type": "array",
        "items": { "enum": currencies }
    }))
    .ok();
    let rows: Vec<Value> = (0..3_000)
        .map(|i| json!(format!("C{:03}", i % 180)))
        .collect();
    assert!(
        enum_schema
            .as_ref()
            .is_some_and(|v| v.is_valid(&Value::Array(rows)))
    );
    let big_nums: Vec<Value> = (0..130_000).map(|i| json!(i)).collect();
    let num_arr_v = Validator::compile(&json!({
        "type": "array",
        "items": { "type": "number" }
    }))
    .ok();
    assert!(
        num_arr_v
            .as_ref()
            .is_some_and(|v| v.is_valid(&Value::Array(big_nums)))
    );
    let variants: Vec<Value> = (0..20)
            .map(|i| {
                json!({
                    "type": "object",
                    "properties": { "kind": { "const": format!("v{i}") }, "val": { "type": "integer" } },
                    "required": ["kind", "val"]
                })
            })
            .collect();
    let union_arr_v = Validator::compile(&json!({
        "type": "array",
        "items": { "oneOf": variants }
    }))
    .ok();
    let union_rows: Vec<Value> = (0..2_000)
        .map(|i| json!({ "kind": format!("v{}", i % 20), "val": i }))
        .collect();
    assert!(
        union_arr_v
            .as_ref()
            .is_some_and(|v| v.is_valid(&Value::Array(union_rows)))
    );

    // Oversized enum fails closed at compile time to prevent memory amplification.
    let huge_enum: Vec<Value> = (0..=MAX_NODES).map(|i| json!(i)).collect();
    assert!(Validator::compile(&json!({ "enum": huge_enum })).is_err());

    // Acyclic 97-hop alias chains in allOf flatten cleanly instead of failing at eval time.
    let mut alias_chain = vec![json!(true)];
    for i in 0..97 {
        alias_chain.push(json!({ "$ref": format!("#/allOf/{i}") }));
    }
    let chain_v = Validator::compile(&json!({ "allOf": alias_chain })).ok();
    assert!(chain_v.as_ref().is_some_and(|v| v.is_valid(&json!(1))));

    // RFC 6901 URI fragment decoding: percent-decode before splitting on '/'.
    let ptr_v = Validator::compile(&json!({
        "$defs": {
            "a/properties/b": true,
            "a": { "properties": { "b": false } }
        },
        "$ref": "#/$defs/a%2Fproperties%2Fb"
    }))
    .ok();
    assert!(ptr_v.as_ref().is_some_and(|v| !v.is_valid(&json!(1))));

    // Depth exhaustion never inverts under `not`, and 40+ level recursive lists validate cleanly.
    let rec_list = Validator::compile(&json!({
        "$defs": {
            "node": {
                "type": "object",
                "properties": { "next": { "$ref": "#/$defs/node" } }
            }
        },
        "$ref": "#/$defs/node"
    }))
    .ok();
    let not_rec = Validator::compile(&json!({
        "$defs": {
            "node": {
                "type": "object",
                "properties": { "next": { "$ref": "#/$defs/node" } }
            }
        },
        "not": { "$ref": "#/$defs/node" }
    }))
    .ok();
    let mut mid = json!({});
    for _ in 0..50 {
        mid = json!({ "next": mid });
    }
    assert!(rec_list.as_ref().is_some_and(|v| v.is_valid(&mid)));
    assert!(not_rec.as_ref().is_some_and(|v| !v.is_valid(&mid)));
    let mut deep = json!({});
    for _ in 0..140 {
        deep = json!({ "next": deep });
    }
    assert!(not_rec.as_ref().is_some_and(|v| !v.is_valid(&deep)));

    // Cyclic $ref terminates immediately and fails closed; recursive unions memoize in linear time.
    let cyclic = Validator::compile(&json!({ "anyOf": [{ "$ref": "#" }, { "$ref": "#" }] })).ok();
    assert!(cyclic.as_ref().is_some_and(|v| !v.is_valid(&json!({}))));

    let union_v = Validator::compile(&json!({
            "$defs": {
                "e": {
                    "anyOf": [
                        { "type": "object", "properties": { "kind": { "const": "and" }, "child": { "$ref": "#/$defs/e" } }, "required": ["kind"], "additionalProperties": false },
                        { "type": "object", "properties": { "kind": { "const": "or" }, "child": { "$ref": "#/$defs/e" } }, "required": ["kind"], "additionalProperties": false },
                        { "type": "object", "properties": { "kind": { "const": "not" }, "child": { "$ref": "#/$defs/e" } }, "required": ["kind"], "additionalProperties": false }
                    ]
                }
            },
            "$ref": "#/$defs/e"
        }))
        .ok();
    let mut expr = json!({ "kind": "not" });
    for _ in 0..20 {
        expr = json!({ "child": expr, "kind": "not" });
    }
    assert!(union_v.as_ref().is_some_and(|v| v.is_valid(&expr)));

    // Platform-independent u64 lengths (exceeds u32::MAX on wasm32).
    assert!(Validator::compile(&json!({ "maxLength": 4_294_967_296_u64 })).is_ok());

    // Bound total compiled node count and chained $ref depth.
    let mut huge_props = serde_json::Map::new();
    for i in 0..=MAX_NODES {
        huge_props.insert(format!("p{i}"), json!({ "type": "string" }));
    }
    assert!(Validator::compile(&json!({ "type": "object", "properties": huge_props })).is_err());

    let mut ref_defs = serde_json::Map::new();
    for i in 0..=(MAX_COMPILE_DEPTH + 2) {
        ref_defs.insert(
            format!("r{i}"),
            json!({ "$ref": format!("#/$defs/r{}", i + 1) }),
        );
    }
    ref_defs.insert(
        format!("r{}", MAX_COMPILE_DEPTH + 3),
        json!({ "type": "string" }),
    );
    assert!(Validator::compile(&json!({ "$ref": "#/$defs/r0", "$defs": ref_defs })).is_err());

    // propertyNames with $ref must validate every key independently (no stale stack-addr memo).
    let pn_ref = Validator::compile(&json!({
        "$defs": { "short": { "type": "string", "maxLength": 2 } },
        "propertyNames": { "$ref": "#/$defs/short" }
    }))
    .ok();
    assert!(
        pn_ref
            .as_ref()
            .is_some_and(|v| !v.is_valid(&json!({ "ok": 1, "too_long": 2 })))
    );

    // $defs referenced once does not double-count against MAX_NODES.
    let mut big_def_props = serde_json::Map::new();
    for i in 0..2_050 {
        big_def_props.insert(format!("p{i}"), json!({ "type": "string" }));
    }
    assert!(
        Validator::compile(&json!({
            "$defs": { "big": { "type": "object", "properties": big_def_props } },
            "$ref": "#/$defs/big"
        }))
        .is_ok()
    );
}
