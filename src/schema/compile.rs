use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use serde_json::{Map, Value};

use super::decimal::{Decimal, parse_decimal};
use super::equality::CompiledEnum;
use super::reference::{resolve_pointer, validate_id};
use super::regex::{CompiledRegex, compile_regex};
use super::{
    Draft, MAX_COMPILE_DEPTH, MAX_NODES, MAX_REGEXES_PER_SCHEMA, Node, ObjectNode, SchemaError,
    TYPE_ARRAY, TYPE_BOOL, TYPE_INTEGER, TYPE_NULL, TYPE_NUMBER, TYPE_OBJECT, TYPE_STRING,
    Validator,
};

const MAX_REGEX_NFA_BYTES: usize = 512 * 1024;
const MAX_TOTAL_REGEX_NFA_BYTES: usize = 2 * 1024 * 1024;

impl Validator {
    pub(crate) fn compile(schema: &Value) -> Result<Self, SchemaError> {
        let draft = match schema.as_object().and_then(|o| o.get("$schema")) {
            None => Draft::Draft202012,
            Some(Value::String(uri)) => parse_draft(uri)?,
            Some(_) => return Err(SchemaError("$schema must be a string".to_owned())),
        };
        let mut compiler = Compiler {
            root_doc: schema,
            draft,
            nodes: Vec::new(),
            refs: HashMap::new(),
            regex_cache: HashMap::new(),
            regex_count: 0,
            regex_nfa_bytes_total: 0,
        };
        let root = compiler.compile_node(schema, 0)?;
        flatten_ref_chains(&mut compiler.nodes);
        Ok(Self {
            nodes: compiler.nodes,
            root,
            draft,
        })
    }
}

struct Compiler<'a> {
    root_doc: &'a Value,
    draft: Draft,
    nodes: Vec<Node>,
    /// Memoizes compiled subschemas by `&Value` address inside `root_doc` so `$ref` and
    /// `$defs` validation share the exact same node id without double-counting `MAX_NODES`.
    refs: HashMap<usize, usize>,
    /// Deduplicates identical pattern strings within one schema so repeated field patterns
    /// (e.g. UUIDs) share a single compiled `Regex` and count once against regex caps.
    regex_cache: HashMap<&'a str, Arc<CompiledRegex>>,
    regex_count: usize,
    regex_nfa_bytes_total: usize,
}

impl<'a> Compiler<'a> {
    fn compile_schema_regex(
        &mut self,
        pattern: &'a str,
    ) -> Result<Arc<CompiledRegex>, SchemaError> {
        if let Some(cached) = self.regex_cache.get(pattern) {
            return Ok(Arc::clone(cached));
        }
        if self.regex_count >= MAX_REGEXES_PER_SCHEMA {
            return Err(SchemaError(
                "schema exceeds maximum compiled regex count".to_owned(),
            ));
        }
        let remaining_nfa = MAX_TOTAL_REGEX_NFA_BYTES.saturating_sub(self.regex_nfa_bytes_total);
        if remaining_nfa == 0 {
            return Err(SchemaError(
                "schema exceeds maximum aggregate regex NFA memory".to_owned(),
            ));
        }
        let per_regex_limit = MAX_REGEX_NFA_BYTES.min(remaining_nfa);
        let compiled = Arc::new(compile_regex(pattern, self.regex_count, per_regex_limit)?);
        let next_total = self
            .regex_nfa_bytes_total
            .saturating_add(compiled.nfa_bytes);
        if next_total > MAX_TOTAL_REGEX_NFA_BYTES {
            return Err(SchemaError(
                "schema exceeds maximum aggregate regex NFA memory".to_owned(),
            ));
        }
        self.regex_count += 1;
        self.regex_nfa_bytes_total = next_total;
        self.regex_cache.insert(pattern, Arc::clone(&compiled));
        Ok(compiled)
    }
    fn alloc(&mut self, node: Node) -> Result<usize, SchemaError> {
        if self.nodes.len() >= MAX_NODES {
            return Err(SchemaError(
                "schema exceeds maximum compiled node count".to_owned(),
            ));
        }
        let id = self.nodes.len();
        self.nodes.push(node);
        Ok(id)
    }

    fn compile_node(&mut self, schema: &'a Value, depth: usize) -> Result<usize, SchemaError> {
        let addr = std::ptr::from_ref(schema) as usize;
        if let Some(&id) = self.refs.get(&addr) {
            return Ok(id);
        }
        if depth > MAX_COMPILE_DEPTH {
            return Err(SchemaError(
                "schema nesting exceeds maximum depth".to_owned(),
            ));
        }
        match schema {
            Value::Bool(b) => {
                let id = self.alloc(Node::Bool(*b))?;
                self.refs.insert(addr, id);
                Ok(id)
            }
            Value::Object(map) => {
                let id = self.alloc(Node::Bool(true))?;
                self.refs.insert(addr, id);
                let compiled = self.compile_object(map, depth)?;
                if let Some(slot) = self.nodes.get_mut(id) {
                    *slot = compiled;
                }
                Ok(id)
            }
            _ => Err(SchemaError("schema must be a boolean or object".to_owned())),
        }
    }

    fn compile_ref(&mut self, ptr: &str, depth: usize) -> Result<usize, SchemaError> {
        let target = resolve_pointer(self.root_doc, ptr)?;
        self.compile_node(target, depth + 1)
    }

    fn compile_object(
        &mut self,
        map: &'a Map<String, Value>,
        depth: usize,
    ) -> Result<Node, SchemaError> {
        let mut out = Box::<ObjectNode>::default();
        if let Some(meta) = map.get("$schema") {
            let Some(uri) = meta.as_str() else {
                return Err(SchemaError("$schema must be a string".to_owned()));
            };
            let sub_draft = parse_draft(uri)?;
            if depth > 0 && sub_draft != self.draft {
                return Err(SchemaError(
                    "embedded subschema dialect switching via `$schema` is not supported"
                        .to_owned(),
                ));
            }
        }
        if let Some(id_val) = map.get("$id") {
            validate_id(id_val, depth == 0)?;
        }
        for unsupported in [
            "$dynamicRef",
            "$dynamicAnchor",
            "$recursiveRef",
            "$recursiveAnchor",
            "$anchor",
            "$vocabulary",
        ] {
            if map.contains_key(unsupported) {
                return Err(SchemaError(format!(
                    "unsupported JSON Schema keyword `{unsupported}`"
                )));
            }
        }
        for annotation in ["title", "description", "format"] {
            if let Some(val) = map.get(annotation)
                && !val.is_string()
            {
                return Err(SchemaError(format!("{annotation} must be a string")));
            }
        }
        if let Some(ref_val) = map.get("$ref") {
            let Some(ptr) = ref_val.as_str() else {
                return Err(SchemaError("$ref must be a string".to_owned()));
            };
            let target = self.compile_ref(ptr, depth)?;
            if map.len() == 1 {
                return Ok(Node::Ref(target));
            }
            if self.draft.is_legacy_ref() {
                self.compile_defs(map, depth)?;
                return Ok(Node::Ref(target));
            }
            out.ref_target = Some(target);
        }
        if let Some(ty) = map.get("type") {
            out.types = parse_type_mask(ty)?;
        }
        if let Some(en) = map.get("enum") {
            let Some(arr) = en.as_array() else {
                return Err(SchemaError("enum must be an array".to_owned()));
            };
            if arr.len() > MAX_NODES {
                return Err(SchemaError("enum exceeds maximum element count".to_owned()));
            }
            out.enum_values = Some(CompiledEnum::from_values(arr.clone()));
        }
        if let Some(c) = map.get("const") {
            out.const_value = Some(c.clone());
        }
        if let Some(v) = map.get("minLength") {
            out.min_length = Some(parse_non_neg_u64(v, "minLength")?);
        }
        if let Some(v) = map.get("maxLength") {
            out.max_length = Some(parse_non_neg_u64(v, "maxLength")?);
        }
        if let Some(v) = map.get("pattern") {
            let Some(pat) = v.as_str() else {
                return Err(SchemaError("pattern must be a string".to_owned()));
            };
            out.pattern = Some(self.compile_schema_regex(pat)?);
        }
        if let Some(v) = map.get("minimum") {
            out.minimum = Some(parse_finite_decimal(v, "minimum")?);
        }
        if let Some(v) = map.get("maximum") {
            out.maximum = Some(parse_finite_decimal(v, "maximum")?);
        }
        if let Some(v) = map.get("exclusiveMinimum") {
            out.exclusive_minimum = Some(parse_finite_decimal(v, "exclusiveMinimum")?);
        }
        if let Some(v) = map.get("exclusiveMaximum") {
            out.exclusive_maximum = Some(parse_finite_decimal(v, "exclusiveMaximum")?);
        }
        if let Some(v) = map.get("multipleOf") {
            let dec = parse_finite_decimal(v, "multipleOf")?;
            if dec.mantissa <= 0 {
                return Err(SchemaError("multipleOf must be > 0".to_owned()));
            }
            out.multiple_of = Some(dec);
        }
        if let Some(v) = map.get("properties") {
            let Some(props) = v.as_object() else {
                return Err(SchemaError("properties must be an object".to_owned()));
            };
            if props.len() > MAX_NODES {
                return Err(SchemaError(
                    "schema exceeds maximum compiled node count".to_owned(),
                ));
            }
            for (k, sub) in props {
                out.properties
                    .insert(k.clone(), self.compile_node(sub, depth + 1)?);
            }
        }
        if let Some(v) = map.get("patternProperties") {
            let Some(props) = v.as_object() else {
                return Err(SchemaError(
                    "patternProperties must be an object".to_owned(),
                ));
            };
            if props.len() > MAX_NODES {
                return Err(SchemaError(
                    "schema exceeds maximum compiled node count".to_owned(),
                ));
            }
            for (pat, sub) in props {
                let re = self.compile_schema_regex(pat)?;
                out.pattern_properties
                    .push((re, self.compile_node(sub, depth + 1)?));
            }
        }
        if let Some(v) = map.get("additionalProperties") {
            out.additional_properties = Some(self.compile_node(v, depth + 1)?);
        }
        if let Some(v) = map.get("required") {
            out.required = parse_unique_string_array(v, "required")?;
        }
        if let Some(v) = map.get("propertyNames") {
            out.property_names = Some(self.compile_node(v, depth + 1)?);
        }
        if let Some(v) = map.get("minProperties") {
            out.min_properties = Some(parse_non_neg_u64(v, "minProperties")?);
        }
        if let Some(v) = map.get("maxProperties") {
            out.max_properties = Some(parse_non_neg_u64(v, "maxProperties")?);
        }
        if !self.draft.is_legacy_ref() {
            if let Some(v) = map.get("dependentRequired") {
                let Some(obj) = v.as_object() else {
                    return Err(SchemaError(
                        "dependentRequired must be an object".to_owned(),
                    ));
                };
                if obj.len() > MAX_NODES {
                    return Err(SchemaError(
                        "dependentRequired exceeds maximum entry count".to_owned(),
                    ));
                }
                for (k, reqs) in obj {
                    out.dependent_required.push((
                        k.clone(),
                        parse_unique_string_array(reqs, "dependentRequired")?,
                    ));
                }
            }
            if let Some(v) = map.get("dependentSchemas") {
                let Some(obj) = v.as_object() else {
                    return Err(SchemaError("dependentSchemas must be an object".to_owned()));
                };
                if obj.len() > MAX_NODES {
                    return Err(SchemaError(
                        "dependentSchemas exceeds maximum entry count".to_owned(),
                    ));
                }
                for (k, sub) in obj {
                    out.dependent_schemas
                        .push((k.clone(), self.compile_node(sub, depth + 1)?));
                }
            }
        }
        if let Some(v) = map.get("dependencies") {
            let Some(obj) = v.as_object() else {
                return Err(SchemaError("dependencies must be an object".to_owned()));
            };
            if obj.len() > MAX_NODES {
                return Err(SchemaError(
                    "dependencies exceeds maximum entry count".to_owned(),
                ));
            }
            for (k, dep) in obj {
                if dep.is_array() {
                    out.dependent_required
                        .push((k.clone(), parse_unique_string_array(dep, "dependencies")?));
                } else {
                    out.dependent_schemas
                        .push((k.clone(), self.compile_node(dep, depth + 1)?));
                }
            }
        }
        if self.draft == Draft::Draft202012
            && let Some(v) = map.get("prefixItems")
        {
            out.prefix_items = self.compile_schema_array(v, "prefixItems", depth)?;
        }
        let mut had_tuple_items = false;
        if let Some(v) = map.get("items") {
            if v.is_array() {
                if self.draft == Draft::Draft202012 {
                    return Err(SchemaError(
                        "items must be a schema in Draft 2020-12".to_owned(),
                    ));
                }
                had_tuple_items = true;
                out.prefix_items = self.compile_schema_array(v, "items", depth)?;
            } else {
                out.items = Some(self.compile_node(v, depth + 1)?);
            }
        }
        if self.draft != Draft::Draft202012
            && let Some(v) = map.get("additionalItems")
        {
            let compiled = self.compile_node(v, depth + 1)?;
            if had_tuple_items {
                out.additional_items = Some(compiled);
            }
        }
        if let Some(v) = map.get("contains") {
            out.contains = Some(self.compile_node(v, depth + 1)?);
        }
        if !self.draft.is_legacy_ref() {
            if let Some(v) = map.get("minContains") {
                out.min_contains = Some(parse_non_neg_u64(v, "minContains")?);
            }
            if let Some(v) = map.get("maxContains") {
                out.max_contains = Some(parse_non_neg_u64(v, "maxContains")?);
            }
        }
        if let Some(v) = map.get("minItems") {
            out.min_items = Some(parse_non_neg_u64(v, "minItems")?);
        }
        if let Some(v) = map.get("maxItems") {
            out.max_items = Some(parse_non_neg_u64(v, "maxItems")?);
        }
        if let Some(v) = map.get("uniqueItems") {
            let Some(b) = v.as_bool() else {
                return Err(SchemaError("uniqueItems must be a boolean".to_owned()));
            };
            out.unique_items = b;
        }
        if let Some(v) = map.get("allOf") {
            out.all_of = self.compile_schema_array(v, "allOf", depth)?;
        }
        if let Some(v) = map.get("anyOf") {
            out.any_of = self.compile_schema_array(v, "anyOf", depth)?;
        }
        if let Some(v) = map.get("oneOf") {
            out.one_of = self.compile_schema_array(v, "oneOf", depth)?;
        }
        if let Some(v) = map.get("not") {
            out.not = Some(self.compile_node(v, depth + 1)?);
        }
        if self.draft != Draft::Draft06 {
            if let Some(v) = map.get("if") {
                out.if_schema = Some(self.compile_node(v, depth + 1)?);
            }
            if let Some(v) = map.get("then") {
                out.then_schema = Some(self.compile_node(v, depth + 1)?);
            }
            if let Some(v) = map.get("else") {
                out.else_schema = Some(self.compile_node(v, depth + 1)?);
            }
        }
        if !self.draft.is_legacy_ref() {
            if let Some(v) = map.get("unevaluatedProperties") {
                out.unevaluated_properties = Some(self.compile_node(v, depth + 1)?);
            }
            if let Some(v) = map.get("unevaluatedItems") {
                out.unevaluated_items = Some(self.compile_node(v, depth + 1)?);
            }
        }
        self.compile_defs(map, depth)?;
        Ok(Node::Object(out))
    }

    fn compile_defs(
        &mut self,
        map: &'a Map<String, Value>,
        depth: usize,
    ) -> Result<(), SchemaError> {
        let keys: &[&str] = if self.draft.is_legacy_ref() {
            &["definitions"]
        } else {
            &["$defs", "definitions"]
        };
        for &defs_key in keys {
            if let Some(defs) = map.get(defs_key) {
                let Some(defs_obj) = defs.as_object() else {
                    return Err(SchemaError(format!("{defs_key} must be an object")));
                };
                if defs_obj.len() > MAX_NODES {
                    return Err(SchemaError(
                        "schema exceeds maximum compiled node count".to_owned(),
                    ));
                }
                for sub in defs_obj.values() {
                    let _ = self.compile_node(sub, depth + 1)?;
                }
            }
        }
        Ok(())
    }

    fn compile_schema_array(
        &mut self,
        val: &'a Value,
        name: &str,
        depth: usize,
    ) -> Result<Vec<usize>, SchemaError> {
        let Some(arr) = val.as_array() else {
            return Err(SchemaError(format!("{name} must be an array")));
        };
        if arr.is_empty() {
            return Err(SchemaError(format!("{name} must be non-empty")));
        }
        if arr.len() > MAX_NODES {
            return Err(SchemaError(
                "schema exceeds maximum compiled node count".to_owned(),
            ));
        }
        let mut ids = Vec::with_capacity(arr.len());
        for sub in arr {
            ids.push(self.compile_node(sub, depth + 1)?);
        }
        Ok(ids)
    }
}

fn flatten_ref_chains(nodes: &mut [Node]) {
    let len = nodes.len();
    // 0 = unvisited, 1 = on current path, 2 = resolved (acyclic or marked cycle)
    let mut state = vec![0u8; len];
    let mut path = Vec::new();
    for start in 0..len {
        if state[start] != 0 || !matches!(nodes[start], Node::Ref(_)) {
            continue;
        }
        path.clear();
        let mut cur = start;
        let resolved = loop {
            if state[cur] == 1 {
                // Pure cycle; point all nodes on path to themselves so eval fails closed in O(1).
                break None;
            }
            if let Node::Ref(next) = nodes[cur] {
                if state[cur] == 2 {
                    break if next == cur { None } else { Some(next) };
                }
                state[cur] = 1;
                path.push(cur);
                cur = next;
            } else {
                break Some(cur);
            }
        };
        for &idx in &path {
            state[idx] = 2;
            nodes[idx] = Node::Ref(resolved.unwrap_or(idx));
        }
    }
}

fn parse_draft(uri: &str) -> Result<Draft, SchemaError> {
    match uri.strip_suffix('#').unwrap_or(uri) {
        "https://json-schema.org/draft/2020-12/schema"
        | "http://json-schema.org/draft/2020-12/schema" => Ok(Draft::Draft202012),
        "https://json-schema.org/draft/2019-09/schema"
        | "http://json-schema.org/draft/2019-09/schema" => Ok(Draft::Draft201909),
        "http://json-schema.org/draft-07/schema" | "https://json-schema.org/draft-07/schema" => {
            Ok(Draft::Draft07)
        }
        "http://json-schema.org/draft-06/schema" | "https://json-schema.org/draft-06/schema" => {
            Ok(Draft::Draft06)
        }
        other => Err(SchemaError(format!("unsupported $schema `{other}`"))),
    }
}

fn parse_type_bit(s: &str) -> Result<u8, SchemaError> {
    match s {
        "null" => Ok(TYPE_NULL),
        "boolean" => Ok(TYPE_BOOL),
        "object" => Ok(TYPE_OBJECT),
        "array" => Ok(TYPE_ARRAY),
        "number" => Ok(TYPE_NUMBER),
        "integer" => Ok(TYPE_INTEGER),
        "string" => Ok(TYPE_STRING),
        other => Err(SchemaError(format!("unknown JSON Schema type `{other}`"))),
    }
}

fn parse_type_mask(val: &Value) -> Result<u8, SchemaError> {
    match val {
        Value::String(s) => parse_type_bit(s),
        Value::Array(arr) => {
            if arr.is_empty() {
                return Err(SchemaError("type array must be non-empty".to_owned()));
            }
            let mut mask = 0u8;
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err(SchemaError(
                        "type array elements must be strings".to_owned(),
                    ));
                };
                let bit = parse_type_bit(s)?;
                if mask & bit != 0 {
                    return Err(SchemaError(format!("duplicate type `{s}` in type array")));
                }
                mask |= bit;
            }
            Ok(mask)
        }
        _ => Err(SchemaError("type must be a string or array".to_owned())),
    }
}

fn parse_non_neg_u64(val: &Value, name: &str) -> Result<u64, SchemaError> {
    if let Some(u) = val.as_u64() {
        return Ok(u);
    }
    let Some(num) = val.as_number() else {
        return Err(SchemaError(format!(
            "{name} must be a non-negative integer"
        )));
    };
    let Some(dec) = parse_decimal(num) else {
        return Err(SchemaError(format!(
            "{name} must be a non-negative integer"
        )));
    };
    if dec.mantissa < 0 || dec.scale < 0 {
        return Err(SchemaError(format!(
            "{name} must be a non-negative integer"
        )));
    }
    if dec.mantissa == 0 {
        return Ok(0);
    }
    let exp =
        u32::try_from(dec.scale).map_err(|_| SchemaError(format!("{name} exceeds u64 range")))?;
    let pow = 10u128
        .checked_pow(exp)
        .ok_or_else(|| SchemaError(format!("{name} exceeds u64 range")))?;
    let scaled = dec
        .mantissa
        .unsigned_abs()
        .checked_mul(pow)
        .ok_or_else(|| SchemaError(format!("{name} exceeds u64 range")))?;
    u64::try_from(scaled).map_err(|_| SchemaError(format!("{name} exceeds u64 range")))
}

fn parse_finite_decimal(val: &Value, name: &str) -> Result<Decimal, SchemaError> {
    let Some(num) = val.as_number() else {
        return Err(SchemaError(format!("{name} must be a finite number")));
    };
    if !num.as_f64().is_some_and(f64::is_finite) {
        return Err(SchemaError(format!("{name} must be a finite number")));
    }
    parse_decimal(num).ok_or_else(|| SchemaError(format!("{name} must be a finite number")))
}

fn parse_unique_string_array(val: &Value, name: &str) -> Result<Vec<String>, SchemaError> {
    let Some(arr) = val.as_array() else {
        return Err(SchemaError(format!("{name} must be an array of strings")));
    };
    if arr.len() > MAX_NODES {
        return Err(SchemaError(format!("{name} exceeds maximum entry count")));
    }
    let mut out = Vec::with_capacity(arr.len());
    let mut seen = HashSet::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(SchemaError(format!("{name} elements must be strings")));
        };
        if !seen.insert(s) {
            return Err(SchemaError(format!("duplicate entry `{s}` in {name}")));
        }
        out.push(s.to_owned());
    }
    Ok(out)
}
