use std::collections::{HashMap, HashSet};
use std::fmt;

use regex::{Regex, RegexBuilder};
use serde_json::{Map, Number, Value};

const MAX_REGEX_BYTES: usize = 64 * 1024;
const MAX_DEPTH: usize = 64;
const MAX_NODES: usize = 4_096;

const TYPE_NULL: u8 = 1 << 0;
const TYPE_BOOL: u8 = 1 << 1;
const TYPE_OBJECT: u8 = 1 << 2;
const TYPE_ARRAY: u8 = 1 << 3;
const TYPE_NUMBER: u8 = 1 << 4;
const TYPE_INTEGER: u8 = 1 << 5;
const TYPE_STRING: u8 = 1 << 6;

#[derive(Debug, Clone)]
pub(crate) struct SchemaError(String);

impl fmt::Display for SchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Draft {
    Draft07,
    Draft201909,
    Draft202012,
}

pub(crate) struct Validator {
    nodes: Vec<Node>,
    root: usize,
}

enum Node {
    Bool(bool),
    Object(Box<ObjectNode>),
}

#[derive(Default)]
struct ObjectNode {
    ref_target: Option<usize>,
    types: u8,
    enum_values: Option<Vec<Value>>,
    const_value: Option<Value>,
    min_length: Option<usize>,
    max_length: Option<usize>,
    pattern: Option<Regex>,
    minimum: Option<f64>,
    maximum: Option<f64>,
    exclusive_minimum: Option<f64>,
    exclusive_maximum: Option<f64>,
    multiple_of: Option<Decimal>,
    properties: Vec<(String, usize)>,
    pattern_properties: Vec<(Regex, usize)>,
    additional_properties: Option<usize>,
    required: Vec<String>,
    property_names: Option<usize>,
    min_properties: Option<usize>,
    max_properties: Option<usize>,
    dependent_required: Vec<(String, Vec<String>)>,
    dependent_schemas: Vec<(String, usize)>,
    prefix_items: Vec<usize>,
    items: Option<usize>,
    additional_items: Option<usize>,
    contains: Option<usize>,
    min_contains: Option<usize>,
    max_contains: Option<usize>,
    min_items: Option<usize>,
    max_items: Option<usize>,
    unique_items: bool,
    all_of: Vec<usize>,
    any_of: Vec<usize>,
    one_of: Vec<usize>,
    not: Option<usize>,
    if_schema: Option<usize>,
    then_schema: Option<usize>,
    else_schema: Option<usize>,
    unevaluated_properties: Option<usize>,
    unevaluated_items: Option<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Decimal {
    mantissa: i128,
    scale: i32,
}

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
        };
        let root = compiler.compile_node(schema, 0)?;
        Ok(Self {
            nodes: compiler.nodes,
            root,
        })
    }

    pub(crate) fn is_valid(&self, instance: &Value) -> bool {
        self.eval(self.root, instance, 0, None)
    }

    fn eval<'a>(
        &self,
        id: usize,
        instance: &'a Value,
        depth: usize,
        tracker: Option<&mut EvalTracker<'a>>,
    ) -> bool {
        if depth > MAX_DEPTH {
            return false;
        }
        let Some(node) = self.nodes.get(id) else {
            return false;
        };
        let obj = match node {
            Node::Bool(b) => return *b,
            Node::Object(obj) => obj,
        };

        let need_local = tracker.is_some()
            || obj.unevaluated_properties.is_some()
            || obj.unevaluated_items.is_some();
        let mut local = EvalTracker::default();
        let mut sub_tracker = need_local.then_some(&mut local);

        if let Some(target) = obj.ref_target
            && !self.eval(target, instance, depth + 1, sub_tracker.as_deref_mut())
        {
            return false;
        }
        if obj.types != 0 && !matches_type(obj.types, instance) {
            return false;
        }
        if let Some(allowed) = &obj.enum_values
            && !allowed.iter().any(|v| json_eq(v, instance))
        {
            return false;
        }
        if let Some(expected) = &obj.const_value
            && !json_eq(expected, instance)
        {
            return false;
        }

        match instance {
            Value::String(s) => {
                if obj.min_length.is_some() || obj.max_length.is_some() {
                    let len = s.chars().count();
                    if obj.min_length.is_some_and(|m| len < m)
                        || obj.max_length.is_some_and(|m| len > m)
                    {
                        return false;
                    }
                }
                if let Some(re) = &obj.pattern
                    && !re.is_match(s)
                {
                    return false;
                }
            }
            Value::Number(n) => {
                let Some(v) = n.as_f64() else {
                    return false;
                };
                if !v.is_finite() {
                    return false;
                }
                if obj.minimum.is_some_and(|m| v < m)
                    || obj.maximum.is_some_and(|m| v > m)
                    || obj.exclusive_minimum.is_some_and(|m| v <= m)
                    || obj.exclusive_maximum.is_some_and(|m| v >= m)
                {
                    return false;
                }
                if let Some(divisor) = obj.multiple_of
                    && !is_multiple_of(n, divisor)
                {
                    return false;
                }
            }
            Value::Object(map) => {
                if !self.eval_object(obj, instance, map, depth, sub_tracker.as_deref_mut()) {
                    return false;
                }
            }
            Value::Array(arr) => {
                if !self.eval_array(obj, arr, depth, sub_tracker.as_deref_mut()) {
                    return false;
                }
            }
            Value::Null | Value::Bool(_) => {}
        }

        for &sub in &obj.all_of {
            if !self.eval(sub, instance, depth + 1, sub_tracker.as_deref_mut()) {
                return false;
            }
        }
        if !obj.any_of.is_empty() {
            let mut matched = false;
            for &sub in &obj.any_of {
                let mut branch = EvalTracker::default();
                let ok = self.eval(
                    sub,
                    instance,
                    depth + 1,
                    sub_tracker.is_some().then_some(&mut branch),
                );
                if ok {
                    matched = true;
                    if let Some(st) = sub_tracker.as_deref_mut() {
                        st.merge(branch);
                    } else {
                        break;
                    }
                }
            }
            if !matched {
                return false;
            }
        }
        if !obj.one_of.is_empty() {
            let mut matches = 0usize;
            let mut winning = EvalTracker::default();
            for &sub in &obj.one_of {
                let mut branch = EvalTracker::default();
                let ok = self.eval(
                    sub,
                    instance,
                    depth + 1,
                    sub_tracker.is_some().then_some(&mut branch),
                );
                if ok {
                    matches += 1;
                    if matches > 1 {
                        return false;
                    }
                    winning = branch;
                }
            }
            if matches != 1 {
                return false;
            }
            if let Some(st) = sub_tracker.as_deref_mut() {
                st.merge(winning);
            }
        }
        if let Some(not_id) = obj.not
            && self.eval(not_id, instance, depth + 1, None)
        {
            return false;
        }
        if let Some(if_id) = obj.if_schema {
            let mut if_branch = EvalTracker::default();
            let cond = self.eval(
                if_id,
                instance,
                depth + 1,
                sub_tracker.is_some().then_some(&mut if_branch),
            );
            if cond {
                if let Some(st) = sub_tracker.as_deref_mut() {
                    st.merge(if_branch);
                }
                if let Some(then_id) = obj.then_schema
                    && !self.eval(then_id, instance, depth + 1, sub_tracker.as_deref_mut())
                {
                    return false;
                }
            } else if let Some(else_id) = obj.else_schema
                && !self.eval(else_id, instance, depth + 1, sub_tracker)
            {
                return false;
            }
        }

        if let Some(up_id) = obj.unevaluated_properties
            && let Value::Object(map) = instance
        {
            let mut extra_eval = Vec::new();
            for (k, v) in map {
                let already = local.eval_all_props || local.props.contains(k.as_str());
                if !already {
                    if !self.eval(up_id, v, depth + 1, None) {
                        return false;
                    }
                    extra_eval.push(k.as_str());
                }
            }
            local.props.extend(extra_eval);
        }
        if let Some(ui_id) = obj.unevaluated_items
            && let Value::Array(arr) = instance
            && !local.eval_all_items
        {
            for (idx, item) in arr.iter().enumerate() {
                if idx < local.max_item_prefix || local.items.contains(&idx) {
                    continue;
                }
                if !self.eval(ui_id, item, depth + 1, None) {
                    return false;
                }
            }
            local.eval_all_items = true;
        }

        if let Some(parent) = tracker {
            parent.merge(local);
        }
        true
    }

    fn eval_object<'a>(
        &self,
        obj: &ObjectNode,
        instance: &'a Value,
        map: &'a Map<String, Value>,
        depth: usize,
        mut tracker: Option<&mut EvalTracker<'a>>,
    ) -> bool {
        if obj.min_properties.is_some_and(|m| map.len() < m)
            || obj.max_properties.is_some_and(|m| map.len() > m)
        {
            return false;
        }
        for req in &obj.required {
            if !map.contains_key(req) {
                return false;
            }
        }
        if let Some(pn_id) = obj.property_names {
            for k in map.keys() {
                if !self.eval(pn_id, &Value::String(k.clone()), depth + 1, None) {
                    return false;
                }
            }
        }
        for (prop, reqs) in &obj.dependent_required {
            if map.contains_key(prop) && reqs.iter().any(|r| !map.contains_key(r)) {
                return false;
            }
        }
        for (prop, sub_id) in &obj.dependent_schemas {
            if map.contains_key(prop)
                && !self.eval(*sub_id, instance, depth + 1, tracker.as_deref_mut())
            {
                return false;
            }
        }
        let has_ap = obj.additional_properties.is_some();
        let has_pp = !obj.pattern_properties.is_empty();
        let track = tracker.is_some();
        if !obj.properties.is_empty() || has_pp || has_ap {
            for (k, v) in map {
                let mut matched_known = false;
                for (prop_name, sub_id) in &obj.properties {
                    if prop_name == k {
                        matched_known = true;
                        if !self.eval(*sub_id, v, depth + 1, None) {
                            return false;
                        }
                        if track && let Some(t) = tracker.as_deref_mut() {
                            t.props.insert(k.as_str());
                        }
                    }
                }
                for (re, sub_id) in &obj.pattern_properties {
                    if re.is_match(k) {
                        matched_known = true;
                        if !self.eval(*sub_id, v, depth + 1, None) {
                            return false;
                        }
                        if track && let Some(t) = tracker.as_deref_mut() {
                            t.props.insert(k.as_str());
                        }
                    }
                }
                if !matched_known && let Some(ap_id) = obj.additional_properties {
                    if !self.eval(ap_id, v, depth + 1, None) {
                        return false;
                    }
                    if track && let Some(t) = tracker.as_deref_mut() {
                        t.props.insert(k.as_str());
                    }
                }
            }
        }
        true
    }

    fn eval_array(
        &self,
        obj: &ObjectNode,
        arr: &[Value],
        depth: usize,
        mut tracker: Option<&mut EvalTracker<'_>>,
    ) -> bool {
        if obj.min_items.is_some_and(|m| arr.len() < m)
            || obj.max_items.is_some_and(|m| arr.len() > m)
        {
            return false;
        }
        if obj.unique_items {
            for (i, a) in arr.iter().enumerate() {
                if arr[i + 1..].iter().any(|b| json_eq(a, b)) {
                    return false;
                }
            }
        }
        for (idx, (&sub_id, item)) in obj.prefix_items.iter().zip(arr.iter()).enumerate() {
            if !self.eval(sub_id, item, depth + 1, None) {
                return false;
            }
            if let Some(t) = tracker.as_deref_mut() {
                t.max_item_prefix = t.max_item_prefix.max(idx + 1);
            }
        }
        let rest_start = obj.prefix_items.len();
        let rest_schema = obj.items.or(obj.additional_items);
        if let Some(sub_id) = rest_schema {
            for item in arr.iter().skip(rest_start) {
                if !self.eval(sub_id, item, depth + 1, None) {
                    return false;
                }
            }
            if let Some(t) = tracker.as_deref_mut() {
                t.eval_all_items = true;
            }
        }
        if let Some(contains_id) = obj.contains {
            let mut count = 0usize;
            for (idx, item) in arr.iter().enumerate() {
                if self.eval(contains_id, item, depth + 1, None) {
                    count += 1;
                    if let Some(t) = tracker.as_deref_mut() {
                        t.items.insert(idx);
                    }
                }
            }
            let min_c = obj.min_contains.unwrap_or(1);
            if count < min_c || obj.max_contains.is_some_and(|max_c| count > max_c) {
                return false;
            }
        }
        true
    }
}

#[derive(Default)]
struct EvalTracker<'a> {
    props: HashSet<&'a str>,
    eval_all_props: bool,
    items: HashSet<usize>,
    max_item_prefix: usize,
    eval_all_items: bool,
}

impl<'a> EvalTracker<'a> {
    fn merge(&mut self, other: Self) {
        self.eval_all_props |= other.eval_all_props;
        self.props.extend(other.props);
        self.eval_all_items |= other.eval_all_items;
        self.max_item_prefix = self.max_item_prefix.max(other.max_item_prefix);
        self.items.extend(other.items);
    }
}

struct Compiler<'a> {
    root_doc: &'a Value,
    draft: Draft,
    nodes: Vec<Node>,
    refs: HashMap<String, usize>,
}

impl<'a> Compiler<'a> {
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
        if depth > MAX_DEPTH {
            return Err(SchemaError(
                "schema nesting exceeds maximum depth".to_owned(),
            ));
        }
        match schema {
            Value::Bool(b) => self.alloc(Node::Bool(*b)),
            Value::Object(map) => {
                let id = self.alloc(Node::Bool(true))?;
                if depth == 0 {
                    self.refs.insert("#".to_owned(), id);
                }
                let compiled = self.compile_object(map, depth)?;
                if let Some(slot) = self.nodes.get_mut(id) {
                    *slot = Node::Object(Box::new(compiled));
                }
                Ok(id)
            }
            _ => Err(SchemaError("schema must be a boolean or object".to_owned())),
        }
    }

    fn compile_ref(&mut self, ptr: &str, depth: usize) -> Result<usize, SchemaError> {
        if depth > MAX_DEPTH {
            return Err(SchemaError(
                "schema nesting exceeds maximum depth".to_owned(),
            ));
        }
        if let Some(&id) = self.refs.get(ptr) {
            return Ok(id);
        }
        let target = resolve_pointer(self.root_doc, ptr)?;
        let id = self.alloc(Node::Bool(true))?;
        self.refs.insert(ptr.to_owned(), id);
        let node = match target {
            Value::Bool(b) => Node::Bool(*b),
            Value::Object(map) => Node::Object(Box::new(self.compile_object(map, depth + 1)?)),
            _ => return Err(SchemaError(format!("$ref target `{ptr}` is not a schema"))),
        };
        if let Some(slot) = self.nodes.get_mut(id) {
            *slot = node;
        }
        Ok(id)
    }

    fn compile_object(
        &mut self,
        map: &'a Map<String, Value>,
        depth: usize,
    ) -> Result<ObjectNode, SchemaError> {
        let mut out = ObjectNode::default();
        if let Some(meta) = map.get("$schema") {
            let Some(uri) = meta.as_str() else {
                return Err(SchemaError("$schema must be a string".to_owned()));
            };
            parse_draft(uri)?;
        }
        for unsupported in [
            "$dynamicRef",
            "$dynamicAnchor",
            "$recursiveRef",
            "$recursiveAnchor",
        ] {
            if map.contains_key(unsupported) {
                return Err(SchemaError(format!(
                    "unsupported JSON Schema keyword `{unsupported}`"
                )));
            }
        }
        if let Some(ref_val) = map.get("$ref") {
            let Some(ptr) = ref_val.as_str() else {
                return Err(SchemaError("$ref must be a string".to_owned()));
            };
            out.ref_target = Some(self.compile_ref(ptr, depth)?);
            if self.draft == Draft::Draft07 {
                return Ok(out);
            }
        }
        if let Some(ty) = map.get("type") {
            out.types = parse_type_mask(ty)?;
        }
        if let Some(en) = map.get("enum") {
            let Some(arr) = en.as_array() else {
                return Err(SchemaError("enum must be an array".to_owned()));
            };
            out.enum_values = Some(arr.clone());
        }
        if let Some(c) = map.get("const") {
            out.const_value = Some(c.clone());
        }
        if let Some(v) = map.get("minLength") {
            out.min_length = Some(parse_non_neg_usize(v, "minLength")?);
        }
        if let Some(v) = map.get("maxLength") {
            out.max_length = Some(parse_non_neg_usize(v, "maxLength")?);
        }
        if let Some(v) = map.get("pattern") {
            let Some(pat) = v.as_str() else {
                return Err(SchemaError("pattern must be a string".to_owned()));
            };
            out.pattern = Some(compile_regex(pat)?);
        }
        if let Some(v) = map.get("minimum") {
            out.minimum = Some(parse_finite_f64(v, "minimum")?);
        }
        if let Some(v) = map.get("maximum") {
            out.maximum = Some(parse_finite_f64(v, "maximum")?);
        }
        if let Some(v) = map.get("exclusiveMinimum") {
            out.exclusive_minimum = Some(parse_finite_f64(v, "exclusiveMinimum")?);
        }
        if let Some(v) = map.get("exclusiveMaximum") {
            out.exclusive_maximum = Some(parse_finite_f64(v, "exclusiveMaximum")?);
        }
        if let Some(v) = map.get("multipleOf") {
            let n = parse_finite_f64(v, "multipleOf")?;
            if n <= 0.0 {
                return Err(SchemaError("multipleOf must be > 0".to_owned()));
            }
            let Some(num) = v.as_number() else {
                return Err(SchemaError("multipleOf must be a number".to_owned()));
            };
            out.multiple_of = Some(
                parse_decimal(num)
                    .ok_or_else(|| SchemaError("multipleOf must be finite".to_owned()))?,
            );
        }
        if let Some(v) = map.get("properties") {
            let Some(props) = v.as_object() else {
                return Err(SchemaError("properties must be an object".to_owned()));
            };
            for (k, sub) in props {
                out.properties
                    .push((k.clone(), self.compile_node(sub, depth + 1)?));
            }
        }
        if let Some(v) = map.get("patternProperties") {
            let Some(props) = v.as_object() else {
                return Err(SchemaError(
                    "patternProperties must be an object".to_owned(),
                ));
            };
            for (pat, sub) in props {
                let re = compile_regex(pat)?;
                out.pattern_properties
                    .push((re, self.compile_node(sub, depth + 1)?));
            }
        }
        if let Some(v) = map.get("additionalProperties") {
            out.additional_properties = Some(self.compile_node(v, depth + 1)?);
        }
        if let Some(v) = map.get("required") {
            out.required = parse_string_array(v, "required")?;
        }
        if let Some(v) = map.get("propertyNames") {
            out.property_names = Some(self.compile_node(v, depth + 1)?);
        }
        if let Some(v) = map.get("minProperties") {
            out.min_properties = Some(parse_non_neg_usize(v, "minProperties")?);
        }
        if let Some(v) = map.get("maxProperties") {
            out.max_properties = Some(parse_non_neg_usize(v, "maxProperties")?);
        }
        if let Some(v) = map.get("dependentRequired") {
            let Some(obj) = v.as_object() else {
                return Err(SchemaError(
                    "dependentRequired must be an object".to_owned(),
                ));
            };
            for (k, reqs) in obj {
                out.dependent_required
                    .push((k.clone(), parse_string_array(reqs, "dependentRequired")?));
            }
        }
        if let Some(v) = map.get("dependentSchemas") {
            let Some(obj) = v.as_object() else {
                return Err(SchemaError("dependentSchemas must be an object".to_owned()));
            };
            for (k, sub) in obj {
                out.dependent_schemas
                    .push((k.clone(), self.compile_node(sub, depth + 1)?));
            }
        }
        if let Some(v) = map.get("dependencies") {
            let Some(obj) = v.as_object() else {
                return Err(SchemaError("dependencies must be an object".to_owned()));
            };
            for (k, dep) in obj {
                if dep.is_array() {
                    out.dependent_required
                        .push((k.clone(), parse_string_array(dep, "dependencies")?));
                } else {
                    out.dependent_schemas
                        .push((k.clone(), self.compile_node(dep, depth + 1)?));
                }
            }
        }
        if let Some(v) = map.get("prefixItems") {
            let Some(arr) = v.as_array() else {
                return Err(SchemaError("prefixItems must be an array".to_owned()));
            };
            if arr.is_empty() {
                return Err(SchemaError("prefixItems must be non-empty".to_owned()));
            }
            for sub in arr {
                out.prefix_items.push(self.compile_node(sub, depth + 1)?);
            }
        }
        if let Some(v) = map.get("items") {
            if let Some(arr) = v.as_array() {
                if self.draft == Draft::Draft202012 {
                    return Err(SchemaError(
                        "items must be a schema in Draft 2020-12".to_owned(),
                    ));
                }
                for sub in arr {
                    out.prefix_items.push(self.compile_node(sub, depth + 1)?);
                }
            } else {
                out.items = Some(self.compile_node(v, depth + 1)?);
            }
        }
        if self.draft != Draft::Draft202012
            && let Some(v) = map.get("additionalItems")
            && !out.prefix_items.is_empty()
            && out.items.is_none()
        {
            out.additional_items = Some(self.compile_node(v, depth + 1)?);
        }
        if let Some(v) = map.get("contains") {
            out.contains = Some(self.compile_node(v, depth + 1)?);
        }
        if let Some(v) = map.get("minContains") {
            out.min_contains = Some(parse_non_neg_usize(v, "minContains")?);
        }
        if let Some(v) = map.get("maxContains") {
            out.max_contains = Some(parse_non_neg_usize(v, "maxContains")?);
        }
        if let Some(v) = map.get("minItems") {
            out.min_items = Some(parse_non_neg_usize(v, "minItems")?);
        }
        if let Some(v) = map.get("maxItems") {
            out.max_items = Some(parse_non_neg_usize(v, "maxItems")?);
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
        if let Some(v) = map.get("if") {
            out.if_schema = Some(self.compile_node(v, depth + 1)?);
        }
        if let Some(v) = map.get("then") {
            out.then_schema = Some(self.compile_node(v, depth + 1)?);
        }
        if let Some(v) = map.get("else") {
            out.else_schema = Some(self.compile_node(v, depth + 1)?);
        }
        if let Some(v) = map.get("unevaluatedProperties") {
            out.unevaluated_properties = Some(self.compile_node(v, depth + 1)?);
        }
        if let Some(v) = map.get("unevaluatedItems") {
            out.unevaluated_items = Some(self.compile_node(v, depth + 1)?);
        }
        for defs_key in ["$defs", "definitions"] {
            if let Some(defs) = map.get(defs_key) {
                let Some(defs_obj) = defs.as_object() else {
                    return Err(SchemaError(format!("{defs_key} must be an object")));
                };
                for sub in defs_obj.values() {
                    let _ = self.compile_node(sub, depth + 1)?;
                }
            }
        }
        Ok(out)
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
        let mut ids = Vec::with_capacity(arr.len());
        for sub in arr {
            ids.push(self.compile_node(sub, depth + 1)?);
        }
        Ok(ids)
    }
}

fn parse_draft(uri: &str) -> Result<Draft, SchemaError> {
    match uri.trim_end_matches('#') {
        "https://json-schema.org/draft/2020-12/schema"
        | "http://json-schema.org/draft/2020-12/schema" => Ok(Draft::Draft202012),
        "https://json-schema.org/draft/2019-09/schema"
        | "http://json-schema.org/draft/2019-09/schema" => Ok(Draft::Draft201909),
        "http://json-schema.org/draft-07/schema"
        | "https://json-schema.org/draft-07/schema"
        | "http://json-schema.org/draft-06/schema"
        | "https://json-schema.org/draft-06/schema" => Ok(Draft::Draft07),
        other => Err(SchemaError(format!("unsupported $schema `{other}`"))),
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_owned())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn resolve_pointer<'a>(root: &'a Value, ptr: &str) -> Result<&'a Value, SchemaError> {
    if ptr == "#" {
        return Ok(root);
    }
    let Some(rest) = ptr.strip_prefix("#/") else {
        return Err(SchemaError(format!(
            "only local JSON Pointer $ref is supported: `{ptr}`"
        )));
    };
    let mut cur = root;
    for raw_seg in rest.split('/') {
        let decoded = percent_decode(raw_seg);
        let seg = decoded.replace("~1", "/").replace("~0", "~");
        cur = match cur {
            Value::Object(map) => map.get(&seg),
            Value::Array(arr) => seg.parse::<usize>().ok().and_then(|i| arr.get(i)),
            _ => None,
        }
        .ok_or_else(|| SchemaError(format!("unresolved $ref `{ptr}`")))?;
    }
    Ok(cur)
}

fn compile_regex(pattern: &str) -> Result<Regex, SchemaError> {
    RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_BYTES)
        .dfa_size_limit(MAX_REGEX_BYTES)
        .build()
        .map_err(|err| SchemaError(format!("invalid or oversized regex pattern: {err}")))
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
                mask |= parse_type_bit(s)?;
            }
            Ok(mask)
        }
        _ => Err(SchemaError("type must be a string or array".to_owned())),
    }
}

fn matches_type(mask: u8, value: &Value) -> bool {
    match value {
        Value::Null => mask & TYPE_NULL != 0,
        Value::Bool(_) => mask & TYPE_BOOL != 0,
        Value::Object(_) => mask & TYPE_OBJECT != 0,
        Value::Array(_) => mask & TYPE_ARRAY != 0,
        Value::String(_) => mask & TYPE_STRING != 0,
        Value::Number(n) => {
            if mask & TYPE_NUMBER != 0 {
                true
            } else if mask & TYPE_INTEGER != 0 {
                is_json_integer(n)
            } else {
                false
            }
        }
    }
}

fn is_json_integer(n: &Number) -> bool {
    n.is_i64()
        || n.is_u64()
        || n.as_f64()
            .is_some_and(|f| f.is_finite() && f.fract() == 0.0)
}

fn parse_non_neg_usize(val: &Value, name: &str) -> Result<usize, SchemaError> {
    if let Some(u) = val.as_u64() {
        return usize::try_from(u)
            .map_err(|_| SchemaError(format!("{name} exceeds platform integer range")));
    }
    if let Some(f) = val.as_f64()
        && f.is_finite()
        && f >= 0.0
        && f.fract() == 0.0
        && f <= (usize::MAX as f64)
    {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        return Ok(f as usize);
    }
    Err(SchemaError(format!(
        "{name} must be a non-negative integer"
    )))
}

fn parse_finite_f64(val: &Value, name: &str) -> Result<f64, SchemaError> {
    val.as_f64()
        .filter(|f| f.is_finite())
        .ok_or_else(|| SchemaError(format!("{name} must be a finite number")))
}

fn parse_string_array(val: &Value, name: &str) -> Result<Vec<String>, SchemaError> {
    let Some(arr) = val.as_array() else {
        return Err(SchemaError(format!("{name} must be an array of strings")));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(SchemaError(format!("{name} elements must be strings")));
        };
        out.push(s.to_owned());
    }
    Ok(out)
}

fn json_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Number(x), Value::Number(y)) => {
            if let (Some(xi), Some(yi)) = (x.as_i64(), y.as_i64()) {
                xi == yi
            } else if let (Some(xu), Some(yu)) = (x.as_u64(), y.as_u64()) {
                xu == yu
            } else if let (Some(dx), Some(dy)) = (parse_decimal(x), parse_decimal(y)) {
                dx == dy
            } else {
                x.as_f64() == y.as_f64()
            }
        }
        (Value::Array(xa), Value::Array(ya)) => {
            xa.len() == ya.len() && xa.iter().zip(ya.iter()).all(|(x, y)| json_eq(x, y))
        }
        (Value::Object(xm), Value::Object(ym)) => {
            xm.len() == ym.len()
                && xm
                    .iter()
                    .all(|(k, xv)| ym.get(k).is_some_and(|yv| json_eq(xv, yv)))
        }
        _ => false,
    }
}

fn parse_decimal(num: &Number) -> Option<Decimal> {
    let s = num.to_string();
    let (mant_str, exp_part) = match s.find(['e', 'E']) {
        Some(i) => (&s[..i], s[i + 1..].parse::<i32>().ok()?),
        None => (s.as_str(), 0),
    };
    let (neg, unsigned) = match mant_str.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, mant_str),
    };
    let (int_part, frac_part) = match unsigned.split_once('.') {
        Some((i, f)) => (i, f),
        None => (unsigned, ""),
    };
    let digits = format!("{int_part}{frac_part}");
    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() {
        return Some(Decimal {
            mantissa: 0,
            scale: 0,
        });
    }
    let stripped = trimmed.trim_end_matches('0');
    let trailing = i32::try_from(trimmed.len().saturating_sub(stripped.len())).ok()?;
    let mut mantissa = stripped.parse::<i128>().ok()?;
    if neg {
        mantissa = mantissa.checked_neg()?;
    }
    let frac_len = i32::try_from(frac_part.len()).ok()?;
    let scale = exp_part.checked_sub(frac_len)?.checked_add(trailing)?;
    Some(Decimal { mantissa, scale })
}

fn is_multiple_of(num: &Number, divisor: Decimal) -> bool {
    if divisor.mantissa == 0 {
        return false;
    }
    if let Some(val) = parse_decimal(num) {
        if val.mantissa == 0 {
            return true;
        }
        let diff = val.scale.saturating_sub(divisor.scale);
        if diff >= 0 {
            if let Ok(p) = u32::try_from(diff)
                && let Some(pow) = 10i128.checked_pow(p)
                && let Some(scaled) = val.mantissa.checked_mul(pow)
            {
                return scaled % divisor.mantissa == 0;
            }
        } else if let Ok(p) = u32::try_from(-diff)
            && let Some(pow) = 10i128.checked_pow(p)
            && let Some(scaled_div) = divisor.mantissa.checked_mul(pow)
        {
            return val.mantissa % scaled_div == 0;
        }
    }
    let (Some(v), Some(d)) = (num.as_f64(), f64_from_decimal(divisor)) else {
        return false;
    };
    if !v.is_finite() || !d.is_finite() || d == 0.0 {
        return false;
    }
    let q = v / d;
    q.is_finite() && (q - q.round()).abs() <= 1e-12 * q.abs().max(1.0)
}

fn f64_from_decimal(d: Decimal) -> Option<f64> {
    let val = (d.mantissa as f64) * 10f64.powi(d.scale);
    val.is_finite().then_some(val)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validates_core_keywords_refs_and_safety_bounds() {
        let s = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$defs": {
                "posInt": { "type": "integer", "minimum": 1, "multipleOf": 2 }
            },
            "type": "object",
            "properties": {
                "n": { "$ref": "#/$defs/posInt" },
                "s": { "type": "string", "minLength": 2, "pattern": "^[a-z]+$" },
                "tags": { "type": "array", "items": { "type": "string" }, "uniqueItems": true }
            },
            "required": ["n"],
            "additionalProperties": false
        });
        let v = Validator::compile(&s).ok();
        assert!(v.is_some());
        if let Some(v) = v {
            assert!(v.is_valid(&json!({ "n": 4, "s": "abc", "tags": ["a", "b"] })));
            assert!(v.is_valid(&json!({ "n": 4.0 })));
            assert!(!v.is_valid(&json!({ "n": 3 })));
            assert!(!v.is_valid(&json!({ "n": 2, "extra": 1 })));
            assert!(!v.is_valid(&json!({ "n": 2, "tags": ["a", "a"] })));
        }

        // Exact decimal multipleOf
        let dec = Validator::compile(&json!({ "type": "number", "multipleOf": 0.1 })).ok();
        assert!(dec.as_ref().is_some_and(|v| v.is_valid(&json!(0.3))));
        assert!(dec.as_ref().is_some_and(|v| !v.is_valid(&json!(0.35))));

        // Reject Draft-04, backtracking regexes, oversized regexes
        assert!(
            Validator::compile(&json!({ "$schema": "http://json-schema.org/draft-04/schema#" }))
                .is_err()
        );
        assert!(
            Validator::compile(&json!({ "type": "number", "exclusiveMinimum": true })).is_err()
        );
        assert!(
            Validator::compile(&json!({ "type": "string", "pattern": "^(?:(a|a?)+\\1!|.*)$" }))
                .is_err()
        );
        assert!(
            Validator::compile(&json!({ "type": "string", "pattern": "x_\\p{L}{450}" })).is_err()
        );

        // unevaluatedProperties through $ref + combinators
        let up = Validator::compile(&json!({
            "$defs": { "base": { "properties": { "a": { "type": "string" } } } },
            "$ref": "#/$defs/base",
            "unevaluatedProperties": false
        }))
        .ok();
        assert!(
            up.as_ref()
                .is_some_and(|v| v.is_valid(&json!({ "a": "ok" })))
        );
        assert!(
            up.as_ref()
                .is_some_and(|v| !v.is_valid(&json!({ "a": "ok", "b": 1 })))
        );

        // Recursive $ref with depth bound
        let rec = Validator::compile(&json!({
            "$defs": {
                "node": {
                    "type": "object",
                    "properties": { "next": { "$ref": "#/$defs/node" } }
                }
            },
            "$ref": "#/$defs/node"
        }))
        .ok();
        assert!(
            rec.as_ref()
                .is_some_and(|v| v.is_valid(&json!({ "next": { "next": {} } })))
        );
        assert!(
            rec.as_ref()
                .is_some_and(|v| !v.is_valid(&json!({ "next": 42 })))
        );

        // Reject unsupported dynamic referencing keywords fail-closed.
        assert!(Validator::compile(&json!({ "$dynamicRef": "#node" })).is_err());
        assert!(Validator::compile(&json!({ "$recursiveRef": "#" })).is_err());

        // Exact integer vs float equality in const/enum (1 == 1.0, 2^53+1 != 2^53).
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

        // Bound total compiled node count to prevent huge-schema DoS.
        let mut huge_props = serde_json::Map::new();
        for i in 0..=MAX_NODES {
            huge_props.insert(format!("p{i}"), json!({ "type": "string" }));
        }
        assert!(
            Validator::compile(&json!({ "type": "object", "properties": huge_props })).is_err()
        );

        // Bound chained $ref compile recursion depth.
        let mut ref_defs = serde_json::Map::new();
        for i in 0..=(MAX_DEPTH + 2) {
            ref_defs.insert(
                format!("r{i}"),
                json!({ "$ref": format!("#/$defs/r{}", i + 1) }),
            );
        }
        ref_defs.insert(format!("r{}", MAX_DEPTH + 3), json!({ "type": "string" }));
        assert!(Validator::compile(&json!({ "$ref": "#/$defs/r0", "$defs": ref_defs })).is_err());
    }
}
