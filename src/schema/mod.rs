mod budget;
mod compile;
mod decimal;
mod ecma;
mod equality;
mod eval;
mod reference;
mod regex;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use serde_json::Value;

use decimal::Decimal;
use equality::CompiledEnum;
use regex::CompiledRegex;

const MAX_REGEXES_PER_SCHEMA: usize = 128;
const MAX_COMPILE_DEPTH: usize = 96;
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
    Draft06,
    Draft07,
    Draft201909,
    Draft202012,
}

impl Draft {
    fn is_legacy_ref(self) -> bool {
        matches!(self, Self::Draft06 | Self::Draft07)
    }
}

pub(crate) struct Validator {
    nodes: Vec<Node>,
    root: usize,
    draft: Draft,
}

enum Node {
    Bool(bool),
    Ref(usize),
    Object(Box<ObjectNode>),
}

#[derive(Default)]
struct ObjectNode {
    ref_target: Option<usize>,
    types: u8,
    enum_values: Option<CompiledEnum>,
    const_value: Option<Value>,
    min_length: Option<u64>,
    max_length: Option<u64>,
    pattern: Option<Arc<CompiledRegex>>,
    minimum: Option<Decimal>,
    maximum: Option<Decimal>,
    exclusive_minimum: Option<Decimal>,
    exclusive_maximum: Option<Decimal>,
    multiple_of: Option<Decimal>,
    /// BTreeMap keeps lookup O(log P) while preserving deterministic traversal order across builds.
    properties: BTreeMap<String, usize>,
    pattern_properties: Vec<(Arc<CompiledRegex>, usize)>,
    additional_properties: Option<usize>,
    required: Vec<String>,
    property_names: Option<usize>,
    min_properties: Option<u64>,
    max_properties: Option<u64>,
    dependent_required: Vec<(String, Vec<String>)>,
    dependent_schemas: Vec<(String, usize)>,
    prefix_items: Vec<usize>,
    items: Option<usize>,
    additional_items: Option<usize>,
    contains: Option<usize>,
    min_contains: Option<u64>,
    max_contains: Option<u64>,
    min_items: Option<u64>,
    max_items: Option<u64>,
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
