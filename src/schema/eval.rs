use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use serde_json::{Map, Number, Value};

use super::budget::{EvalLimit, MAX_EVAL_STEPS, charge, map_lookup_cost, string_cost, tick};
use super::decimal::{is_multiple_of, parse_decimal};
use super::equality::{canonical_hash, json_eq};
use super::regex::RegexCaches;
use super::{
    Draft, MAX_COMPILE_DEPTH, Node, ObjectNode, TYPE_ARRAY, TYPE_BOOL, TYPE_INTEGER, TYPE_NULL,
    TYPE_NUMBER, TYPE_OBJECT, TYPE_STRING, Validator,
};

const MAX_EVAL_DEPTH: usize = 128;

#[derive(Clone)]
enum MemoEntry {
    Visiting,
    Untracked(bool),
    Tracked(bool, Option<Rc<EvalTracker>>),
}

pub(super) struct EvalCtx {
    pub(super) budget: usize,
    memo: HashMap<(usize, usize), MemoEntry>,
    hash_builder: RandomState,
    pub(super) regex_caches: RegexCaches,
}

impl EvalCtx {
    fn new() -> Self {
        Self {
            budget: MAX_EVAL_STEPS,
            memo: HashMap::new(),
            hash_builder: RandomState::new(),
            regex_caches: RegexCaches::default(),
        }
    }
}

fn key_ptr_id(key: &String) -> usize {
    std::ptr::from_ref(key) as usize
}

#[derive(Default)]
struct EvalTracker {
    /// Identity-keyed by `&String` entry address inside the current `serde_json::Map` so merging
    /// tracks evaluated properties in O(1) per key without re-hashing key bytes.
    props: HashSet<usize>,
    items: HashSet<usize>,
    max_item_prefix: usize,
    eval_all_items: bool,
}

impl EvalTracker {
    fn merge(&mut self, mut other: Self, budget: &mut usize) -> Result<(), EvalLimit> {
        if other.props.len() > self.props.len() {
            std::mem::swap(&mut self.props, &mut other.props);
        }
        charge(budget, other.props.len())?;
        self.props.extend(other.props);

        if other.items.len() > self.items.len() {
            std::mem::swap(&mut self.items, &mut other.items);
        }
        charge(budget, other.items.len())?;
        self.items.extend(other.items);

        self.eval_all_items |= other.eval_all_items;
        self.max_item_prefix = self.max_item_prefix.max(other.max_item_prefix);
        Ok(())
    }
    fn merge_ref(&mut self, other: &Self, budget: &mut usize) -> Result<(), EvalLimit> {
        charge(budget, other.props.len().saturating_add(other.items.len()))?;
        self.props.extend(other.props.iter().copied());
        self.items.extend(other.items.iter().copied());
        self.eval_all_items |= other.eval_all_items;
        self.max_item_prefix = self.max_item_prefix.max(other.max_item_prefix);
        Ok(())
    }
}

impl Validator {
    pub(crate) fn is_valid(&self, instance: &Value) -> bool {
        let mut ctx = EvalCtx::new();
        matches!(
            self.eval(self.root, instance, 0, true, None, &mut ctx),
            Ok(true)
        )
    }

    fn eval(
        &self,
        mut id: usize,
        instance: &Value,
        depth: usize,
        cacheable: bool,
        tracker: Option<&mut EvalTracker>,
        ctx: &mut EvalCtx,
    ) -> Result<bool, EvalLimit> {
        tick(&mut ctx.budget)?;
        if depth > MAX_EVAL_DEPTH {
            return Err(EvalLimit);
        }
        let mut ref_hops = 0usize;
        let obj = loop {
            let Some(node) = self.nodes.get(id) else {
                return Ok(false);
            };
            match node {
                Node::Bool(b) => return Ok(*b),
                Node::Ref(target) => {
                    tick(&mut ctx.budget)?;
                    ref_hops += 1;
                    if *target == id || ref_hops > MAX_COMPILE_DEPTH {
                        return Err(EvalLimit);
                    }
                    id = *target;
                }
                Node::Object(obj) => break obj,
            }
        };

        let need_local = tracker.is_some()
            || obj.unevaluated_properties.is_some()
            || obj.unevaluated_items.is_some();
        let key = (id, std::ptr::from_ref(instance) as usize);

        if let Some(entry) = ctx.memo.get(&key).cloned() {
            match entry {
                MemoEntry::Visiting => return Err(EvalLimit),
                MemoEntry::Untracked(res) if cacheable && tracker.is_none() => return Ok(res),
                MemoEntry::Tracked(res, cached_tracker) if cacheable => {
                    if res && let (Some(parent), Some(ct)) = (tracker, cached_tracker) {
                        parent.merge_ref(&ct, &mut ctx.budget)?;
                    }
                    return Ok(res);
                }
                MemoEntry::Untracked(_) | MemoEntry::Tracked(_, _) => {}
            }
        }

        let prev = ctx.memo.insert(key, MemoEntry::Visiting);
        let (result, local_out) =
            self.eval_object_node(obj, instance, depth, cacheable, need_local, ctx)?;
        if cacheable {
            if tracker.is_some() {
                let cached = if result {
                    local_out.map(|b| Rc::new(*b))
                } else {
                    None
                };
                if result && let (Some(parent), Some(ct)) = (tracker, &cached) {
                    parent.merge_ref(ct, &mut ctx.budget)?;
                }
                ctx.memo.insert(key, MemoEntry::Tracked(result, cached));
            } else if matches!(prev, Some(MemoEntry::Tracked(_, _))) {
                if let Some(old) = prev {
                    ctx.memo.insert(key, old);
                }
            } else {
                ctx.memo.insert(key, MemoEntry::Untracked(result));
            }
        } else {
            if result && let (Some(parent), Some(st)) = (tracker, local_out) {
                parent.merge(*st, &mut ctx.budget)?;
            }
            if let Some(old) = prev {
                ctx.memo.insert(key, old);
            } else {
                ctx.memo.remove(&key);
            }
        }
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_object_node(
        &self,
        obj: &ObjectNode,
        instance: &Value,
        depth: usize,
        cacheable: bool,
        need_local: bool,
        ctx: &mut EvalCtx,
    ) -> Result<(bool, Option<Box<EvalTracker>>), EvalLimit> {
        let mut local = need_local.then(|| Box::new(EvalTracker::default()));

        if let Some(target) = obj.ref_target
            && !self.eval(
                target,
                instance,
                depth + 1,
                cacheable,
                local.as_deref_mut(),
                ctx,
            )?
        {
            return Ok((false, None));
        }
        if obj.types != 0 && !matches_type(obj.types, instance) {
            return Ok((false, None));
        }
        if let Some(allowed) = &obj.enum_values
            && !allowed.contains(instance, &mut ctx.budget)?
        {
            return Ok((false, None));
        }
        if let Some(expected) = &obj.const_value
            && !json_eq(expected, instance, &mut ctx.budget)?
        {
            return Ok((false, None));
        }

        match instance {
            Value::String(s) => {
                if obj.min_length.is_some() || obj.max_length.is_some() {
                    charge(&mut ctx.budget, string_cost(s.len()))?;
                    let len = s.chars().count() as u64;
                    if obj.min_length.is_some_and(|m| len < m)
                        || obj.max_length.is_some_and(|m| len > m)
                    {
                        return Ok((false, None));
                    }
                }
                if let Some(re) = &obj.pattern
                    && !re.is_match(s, ctx)?
                {
                    return Ok((false, None));
                }
            }
            Value::Number(n) => {
                if obj.minimum.is_some()
                    || obj.maximum.is_some()
                    || obj.exclusive_minimum.is_some()
                    || obj.exclusive_maximum.is_some()
                    || obj.multiple_of.is_some()
                {
                    let Some(val) = parse_decimal(n) else {
                        return Ok((false, None));
                    };
                    if obj.minimum.is_some_and(|m| val < m)
                        || obj.maximum.is_some_and(|m| val > m)
                        || obj.exclusive_minimum.is_some_and(|m| val <= m)
                        || obj.exclusive_maximum.is_some_and(|m| val >= m)
                    {
                        return Ok((false, None));
                    }
                    if let Some(divisor) = obj.multiple_of
                        && !is_multiple_of(val, divisor)
                    {
                        return Ok((false, None));
                    }
                }
            }
            Value::Object(map) => {
                if !self.eval_object(obj, instance, map, depth, local.as_deref_mut(), ctx)? {
                    return Ok((false, None));
                }
            }
            Value::Array(arr) => {
                if !self.eval_array(obj, arr, depth, local.as_deref_mut(), ctx)? {
                    return Ok((false, None));
                }
            }
            Value::Null | Value::Bool(_) => {}
        }

        for &sub in &obj.all_of {
            if !self.eval(
                sub,
                instance,
                depth + 1,
                cacheable,
                local.as_deref_mut(),
                ctx,
            )? {
                return Ok((false, None));
            }
        }
        if !obj.any_of.is_empty() {
            let mut matched = false;
            for &sub in &obj.any_of {
                let mut branch = local.is_some().then(|| Box::new(EvalTracker::default()));
                let ok = self.eval(
                    sub,
                    instance,
                    depth + 1,
                    cacheable,
                    branch.as_deref_mut(),
                    ctx,
                )?;
                if ok {
                    matched = true;
                    if let (Some(st), Some(br)) = (local.as_deref_mut(), branch) {
                        st.merge(*br, &mut ctx.budget)?;
                    } else {
                        break;
                    }
                }
            }
            if !matched {
                return Ok((false, None));
            }
        }
        if !obj.one_of.is_empty() {
            let mut matches = 0usize;
            let mut winning: Option<Box<EvalTracker>> = None;
            for &sub in &obj.one_of {
                let mut branch = local.is_some().then(|| Box::new(EvalTracker::default()));
                let ok = self.eval(
                    sub,
                    instance,
                    depth + 1,
                    cacheable,
                    branch.as_deref_mut(),
                    ctx,
                )?;
                if ok {
                    matches += 1;
                    if matches > 1 {
                        return Ok((false, None));
                    }
                    winning = branch;
                }
            }
            if matches != 1 {
                return Ok((false, None));
            }
            if let (Some(st), Some(win)) = (local.as_deref_mut(), winning) {
                st.merge(*win, &mut ctx.budget)?;
            }
        }
        if let Some(not_id) = obj.not
            && self.eval(not_id, instance, depth + 1, cacheable, None, ctx)?
        {
            return Ok((false, None));
        }
        if let Some(if_id) = obj.if_schema {
            let mut if_branch = local.is_some().then(|| Box::new(EvalTracker::default()));
            let cond = self.eval(
                if_id,
                instance,
                depth + 1,
                cacheable,
                if_branch.as_deref_mut(),
                ctx,
            )?;
            if cond {
                if let (Some(st), Some(br)) = (local.as_deref_mut(), if_branch) {
                    st.merge(*br, &mut ctx.budget)?;
                }
                if let Some(then_id) = obj.then_schema
                    && !self.eval(
                        then_id,
                        instance,
                        depth + 1,
                        cacheable,
                        local.as_deref_mut(),
                        ctx,
                    )?
                {
                    return Ok((false, None));
                }
            } else if let Some(else_id) = obj.else_schema
                && !self.eval(
                    else_id,
                    instance,
                    depth + 1,
                    cacheable,
                    local.as_deref_mut(),
                    ctx,
                )?
            {
                return Ok((false, None));
            }
        }

        if let Some(up_id) = obj.unevaluated_properties
            && let Value::Object(map) = instance
            && let Some(st) = local.as_deref_mut()
        {
            let mut extra_eval = Vec::new();
            for (k, v) in map {
                tick(&mut ctx.budget)?;
                let key_id = key_ptr_id(k);
                if !st.props.contains(&key_id) {
                    if !self.eval(up_id, v, depth + 1, true, None, ctx)? {
                        return Ok((false, None));
                    }
                    extra_eval.push(key_id);
                }
            }
            st.props.extend(extra_eval);
        }
        if let Some(ui_id) = obj.unevaluated_items
            && let Value::Array(arr) = instance
            && let Some(st) = local.as_deref_mut()
            && !st.eval_all_items
        {
            for (idx, item) in arr.iter().enumerate() {
                tick(&mut ctx.budget)?;
                if idx < st.max_item_prefix || st.items.contains(&idx) {
                    continue;
                }
                if !self.eval(ui_id, item, depth + 1, true, None, ctx)? {
                    return Ok((false, None));
                }
            }
            st.eval_all_items = true;
        }

        Ok((true, local))
    }

    fn eval_object(
        &self,
        obj: &ObjectNode,
        instance: &Value,
        map: &Map<String, Value>,
        depth: usize,
        mut tracker: Option<&mut EvalTracker>,
        ctx: &mut EvalCtx,
    ) -> Result<bool, EvalLimit> {
        let len = map.len() as u64;
        if obj.min_properties.is_some_and(|m| len < m)
            || obj.max_properties.is_some_and(|m| len > m)
        {
            return Ok(false);
        }
        for req in &obj.required {
            charge(&mut ctx.budget, map_lookup_cost(req.len(), map.len()))?;
            if !map.contains_key(req) {
                return Ok(false);
            }
        }
        if let Some(pn_id) = obj.property_names {
            for k in map.keys() {
                charge(&mut ctx.budget, string_cost(k.len()))?;
                // Transient stack Value: disable memo caching to avoid address reuse across keys.
                let key_val = Value::String(k.clone());
                if !self.eval(pn_id, &key_val, depth + 1, false, None, ctx)? {
                    return Ok(false);
                }
            }
        }
        for (prop, reqs) in &obj.dependent_required {
            charge(&mut ctx.budget, map_lookup_cost(prop.len(), map.len()))?;
            if map.contains_key(prop) {
                for r in reqs {
                    charge(&mut ctx.budget, map_lookup_cost(r.len(), map.len()))?;
                    if !map.contains_key(r) {
                        return Ok(false);
                    }
                }
            }
        }
        for (prop, sub_id) in &obj.dependent_schemas {
            charge(&mut ctx.budget, map_lookup_cost(prop.len(), map.len()))?;
            if map.contains_key(prop)
                && !self.eval(
                    *sub_id,
                    instance,
                    depth + 1,
                    true,
                    tracker.as_deref_mut(),
                    ctx,
                )?
            {
                return Ok(false);
            }
        }
        let has_ap = obj.additional_properties.is_some();
        let has_pp = !obj.pattern_properties.is_empty();
        if !has_pp && !has_ap {
            if !obj.properties.is_empty() {
                if obj.properties.len() <= map.len() {
                    for (prop_name, &sub_id) in &obj.properties {
                        charge(&mut ctx.budget, map_lookup_cost(prop_name.len(), map.len()))?;
                        if let Some((k, v)) = map.get_key_value(prop_name) {
                            if !self.eval(sub_id, v, depth + 1, true, None, ctx)? {
                                return Ok(false);
                            }
                            if let Some(t) = tracker.as_deref_mut() {
                                t.props.insert(key_ptr_id(k));
                            }
                        }
                    }
                } else {
                    for (k, v) in map {
                        charge(
                            &mut ctx.budget,
                            map_lookup_cost(k.len(), obj.properties.len()),
                        )?;
                        if let Some(&sub_id) = obj.properties.get(k) {
                            if !self.eval(sub_id, v, depth + 1, true, None, ctx)? {
                                return Ok(false);
                            }
                            if let Some(t) = tracker.as_deref_mut() {
                                t.props.insert(key_ptr_id(k));
                            }
                        }
                    }
                }
            }
        } else {
            for (k, v) in map {
                charge(
                    &mut ctx.budget,
                    map_lookup_cost(k.len(), obj.properties.len().max(1)),
                )?;
                let mut matched_known = false;
                if let Some(&sub_id) = obj.properties.get(k) {
                    matched_known = true;
                    if !self.eval(sub_id, v, depth + 1, true, None, ctx)? {
                        return Ok(false);
                    }
                    if let Some(t) = tracker.as_deref_mut() {
                        t.props.insert(key_ptr_id(k));
                    }
                }
                for (re, sub_id) in &obj.pattern_properties {
                    if re.is_match(k, ctx)? {
                        matched_known = true;
                        if !self.eval(*sub_id, v, depth + 1, true, None, ctx)? {
                            return Ok(false);
                        }
                        if let Some(t) = tracker.as_deref_mut() {
                            t.props.insert(key_ptr_id(k));
                        }
                    }
                }
                if !matched_known && let Some(ap_id) = obj.additional_properties {
                    if !self.eval(ap_id, v, depth + 1, true, None, ctx)? {
                        return Ok(false);
                    }
                    if let Some(t) = tracker.as_deref_mut() {
                        t.props.insert(key_ptr_id(k));
                    }
                }
            }
        }
        Ok(true)
    }

    fn eval_array(
        &self,
        obj: &ObjectNode,
        arr: &[Value],
        depth: usize,
        mut tracker: Option<&mut EvalTracker>,
        ctx: &mut EvalCtx,
    ) -> Result<bool, EvalLimit> {
        let len = arr.len() as u64;
        if obj.min_items.is_some_and(|m| len < m) || obj.max_items.is_some_and(|m| len > m) {
            return Ok(false);
        }
        for (idx, (&sub_id, item)) in obj.prefix_items.iter().zip(arr.iter()).enumerate() {
            tick(&mut ctx.budget)?;
            if !self.eval(sub_id, item, depth + 1, true, None, ctx)? {
                return Ok(false);
            }
            if let Some(t) = tracker.as_deref_mut() {
                t.max_item_prefix = t.max_item_prefix.max(idx + 1);
            }
        }
        let rest_start = obj.prefix_items.len();
        let rest_schema = obj.items.or(obj.additional_items);
        if let Some(sub_id) = rest_schema {
            for item in arr.iter().skip(rest_start) {
                tick(&mut ctx.budget)?;
                if !self.eval(sub_id, item, depth + 1, true, None, ctx)? {
                    return Ok(false);
                }
            }
            if let Some(t) = tracker.as_deref_mut() {
                t.eval_all_items = true;
            }
        }
        if let Some(contains_id) = obj.contains {
            let mut count = 0u64;
            let record_contains = self.draft == Draft::Draft202012;
            for (idx, item) in arr.iter().enumerate() {
                tick(&mut ctx.budget)?;
                if self.eval(contains_id, item, depth + 1, true, None, ctx)? {
                    count += 1;
                    if record_contains && let Some(t) = tracker.as_deref_mut() {
                        t.items.insert(idx);
                    }
                }
            }
            let min_c = obj.min_contains.unwrap_or(1);
            if count < min_c || obj.max_contains.is_some_and(|max_c| count > max_c) {
                return Ok(false);
            }
        }
        if obj.unique_items && arr.len() > 1 {
            let mut buckets: HashMap<u64, Vec<usize>> = HashMap::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let hash = canonical_hash(item, &ctx.hash_builder, &mut ctx.budget)?;
                let bucket = buckets.entry(hash).or_default();
                for &prev in bucket.iter() {
                    if json_eq(&arr[prev], item, &mut ctx.budget)? {
                        return Ok(false);
                    }
                }
                bucket.push(idx);
            }
        }
        Ok(true)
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
