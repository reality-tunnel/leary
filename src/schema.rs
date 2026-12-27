use std::cmp::Ordering;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::hash::{BuildHasher, Hash, Hasher};
use std::rc::Rc;
use std::sync::Arc;

use regex_automata::{
    Input,
    hybrid::dfa::{self as hybrid_dfa, DFA as HybridDfa},
    nfa::thompson::{
        self, WhichCaptures,
        pikevm::{self, PikeVM},
    },
    util::syntax,
};
use serde_json::{Map, Number, Value};

const MAX_REGEX_PATTERN_BYTES: usize = 2_048;
const MAX_REGEX_REPEAT: u64 = 256;
const MAX_REGEX_COMPLEXITY: u64 = 512;
const MAX_REGEXES_PER_SCHEMA: usize = 128;
const MAX_REGEX_NFA_BYTES: usize = 512 * 1024;
const MAX_TOTAL_REGEX_NFA_BYTES: usize = 2 * 1024 * 1024;
const MAX_REGEX_DFA_BYTES: usize = 256 * 1024;
const MAX_TOTAL_EVAL_DFA_BYTES: usize = 1024 * 1024;
const MAX_COMPILE_DEPTH: usize = 96;
const MAX_EVAL_DEPTH: usize = 128;
const MAX_NODES: usize = 4_096;
const MAX_EVAL_STEPS: usize = 2_000_000;
const ENUM_HASH_THRESHOLD: usize = 8;

const ECMA_SPACE_CLASS: &str = r"[\t\n\x0B\f\r \u{00A0}\u{1680}\u{2000}-\u{200A}\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}\u{FEFF}]";
const ECMA_NON_SPACE_CLASS: &str = r"[^\t\n\x0B\f\r \u{00A0}\u{1680}\u{2000}-\u{200A}\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}\u{FEFF}]";
const ECMA_DOT_CLASS: &str = r"[^\n\r\u{2028}\u{2029}]";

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

struct CompiledRegex {
    id: usize,
    dfa: Option<HybridDfa>,
    dfa_capacity: usize,
    stride: usize,
    pikevm: PikeVM,
    nfa_bytes: usize,
    nfa_states: usize,
}

impl CompiledRegex {
    fn is_match(&self, text: &str, ctx: &mut EvalCtx) -> Result<bool, EvalLimit> {
        charge(&mut ctx.budget, string_cost(text.len()))?;

        if let Some(dfa) = &self.dfa
            && !ctx.regex_caches.gave_up_ids.contains(&self.id)
        {
            let cache = ctx.regex_caches.get_or_create_dfa(
                self.id,
                dfa,
                self.nfa_states,
                &mut ctx.budget,
            )?;
            let mem_before = cache.memory_usage();
            let clears_before = cache.clear_count();
            let input = Input::new(text).earliest(true);
            let res = dfa.try_search_fwd(cache, &input);
            let mem_after = cache.memory_usage();
            let clears_after = cache.clear_count();

            let new_clears = clears_after.saturating_sub(clears_before);
            let dfa_alloc_bytes = if new_clears == 0 {
                mem_after.saturating_sub(mem_before)
            } else {
                self.dfa_capacity
                    .saturating_sub(mem_before)
                    .saturating_add(
                        new_clears
                            .saturating_sub(1)
                            .saturating_mul(self.dfa_capacity),
                    )
                    .saturating_add(mem_after)
            };
            if dfa_alloc_bytes > 0 {
                let state_bytes_floor = self.stride.saturating_mul(4).saturating_add(32);
                let approx_states = dfa_alloc_bytes.div_ceil(state_bytes_floor);
                let per_state_cost = (self.nfa_states.max(self.stride) / 2).max(16);
                charge(
                    &mut ctx.budget,
                    approx_states.saturating_mul(per_state_cost),
                )?;
            }

            match res {
                Ok(matched) => {
                    // `clear_cache()` resets `memory_usage()` while retaining backing buffers,
                    // so bill a cleared cache at its full capacity until dropped.
                    let retained_mem = if new_clears > 0 {
                        self.dfa_capacity.max(mem_after)
                    } else {
                        mem_after
                    };
                    ctx.regex_caches.update_dfa_mem(self.id, retained_mem);
                    return Ok(matched.is_some());
                }
                Err(_) => {
                    ctx.regex_caches.retire_dfa(self.id);
                }
            }
        }

        // PikeVM fallback: charge O(len * nfa_states) before executing.
        let pike_cost = 1usize.saturating_add(
            text.len()
                .max(1)
                .saturating_mul(self.nfa_states.max(32))
                .saturating_mul(2),
        );
        charge(&mut ctx.budget, pike_cost)?;
        let cache = ctx.regex_caches.get_or_reset_pikevm(self.id, &self.pikevm);
        Ok(self.pikevm.is_match(cache, text))
    }
}

struct DfaCacheSlot {
    cache: hybrid_dfa::Cache,
    live_bytes: usize,
    last_used: u64,
}

#[derive(Default)]
struct RegexCaches {
    /// Indexed directly by dense `CompiledRegex::id` (`0..MAX_REGEXES_PER_SCHEMA`).
    dfa_slots: Vec<Option<DfaCacheSlot>>,
    total_live_dfa_bytes: usize,
    use_clock: u64,
    gave_up_ids: HashSet<usize>,
    pikevm_cache: Option<(usize, pikevm::Cache)>,
}

impl RegexCaches {
    fn evict_until_within(&mut self, target_max: usize, keep_id: Option<usize>) {
        while self.total_live_dfa_bytes > target_max {
            let mut lru: Option<(usize, u64)> = None;
            for (idx, maybe_slot) in self.dfa_slots.iter().enumerate() {
                if keep_id == Some(idx) {
                    continue;
                }
                if let Some(slot) = maybe_slot
                    && lru.is_none_or(|(_, ts)| slot.last_used < ts)
                {
                    lru = Some((idx, slot.last_used));
                }
            }
            let Some((victim, _)) = lru else {
                break;
            };
            if let Some(evicted) = self.dfa_slots[victim].take() {
                self.total_live_dfa_bytes =
                    self.total_live_dfa_bytes.saturating_sub(evicted.live_bytes);
            }
        }
    }

    fn get_or_create_dfa(
        &mut self,
        regex_id: usize,
        dfa: &HybridDfa,
        nfa_states: usize,
        budget: &mut usize,
    ) -> Result<&mut hybrid_dfa::Cache, EvalLimit> {
        self.use_clock = self.use_clock.wrapping_add(1);
        let now = self.use_clock;
        if self.dfa_slots.get(regex_id).is_none_or(Option::is_none) {
            charge(budget, (nfa_states / 2).max(128))?;
            let cache = hybrid_dfa::Cache::new(dfa);
            let init_bytes = cache.memory_usage();
            self.evict_until_within(MAX_TOTAL_EVAL_DFA_BYTES.saturating_sub(init_bytes), None);
            if self.dfa_slots.len() <= regex_id {
                self.dfa_slots.resize_with(regex_id + 1, || None);
            }
            self.total_live_dfa_bytes = self.total_live_dfa_bytes.saturating_add(init_bytes);
            self.dfa_slots[regex_id] = Some(DfaCacheSlot {
                cache,
                live_bytes: init_bytes,
                last_used: now,
            });
        }
        let slot = self.dfa_slots[regex_id].get_or_insert_with(|| DfaCacheSlot {
            cache: hybrid_dfa::Cache::new(dfa),
            live_bytes: 0,
            last_used: now,
        });
        slot.last_used = now;
        Ok(&mut slot.cache)
    }

    fn update_dfa_mem(&mut self, regex_id: usize, mem_after: usize) {
        if let Some(Some(slot)) = self.dfa_slots.get_mut(regex_id) {
            // `hybrid_dfa::Cache` never shrinks backing buffers until dropped, so track
            // high-water live bytes per slot.
            let next = slot.live_bytes.max(mem_after);
            let delta = next.saturating_sub(slot.live_bytes);
            slot.live_bytes = next;
            self.total_live_dfa_bytes = self.total_live_dfa_bytes.saturating_add(delta);
        }
        self.evict_until_within(MAX_TOTAL_EVAL_DFA_BYTES, Some(regex_id));
    }

    fn retire_dfa(&mut self, regex_id: usize) {
        self.gave_up_ids.insert(regex_id);
        if let Some(removed) = self.dfa_slots.get_mut(regex_id).and_then(Option::take) {
            self.total_live_dfa_bytes =
                self.total_live_dfa_bytes.saturating_sub(removed.live_bytes);
        }
    }

    fn get_or_reset_pikevm(&mut self, regex_id: usize, vm: &PikeVM) -> &mut pikevm::Cache {
        match &mut self.pikevm_cache {
            Some((cached_id, cache)) => {
                if *cached_id != regex_id {
                    cache.reset(vm);
                    *cached_id = regex_id;
                }
                cache
            }
            slot @ None => &mut slot.insert((regex_id, vm.create_cache())).1,
        }
    }
}

enum CompiledEnum {
    Small(Vec<Value>),
    Hashed {
        hash_builder: RandomState,
        buckets: HashMap<u64, Vec<Value>>,
    },
}

impl CompiledEnum {
    fn from_values(values: Vec<Value>) -> Self {
        if values.len() <= ENUM_HASH_THRESHOLD {
            return Self::Small(values);
        }
        let hash_builder = RandomState::new();
        let mut buckets: HashMap<u64, Vec<Value>> = HashMap::with_capacity(values.len());
        let mut dummy = usize::MAX;
        for value in values {
            let hash = canonical_hash_unbounded(&value, &hash_builder);
            let bucket = buckets.entry(hash).or_default();
            if !bucket
                .iter()
                .any(|existing| json_eq(existing, &value, &mut dummy).unwrap_or(false))
            {
                bucket.push(value);
            }
        }
        Self::Hashed {
            hash_builder,
            buckets,
        }
    }

    fn contains(&self, instance: &Value, budget: &mut usize) -> Result<bool, EvalLimit> {
        match self {
            Self::Small(allowed) => {
                for v in allowed {
                    if json_eq(v, instance, budget)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Self::Hashed {
                hash_builder,
                buckets,
            } => {
                let hash = canonical_hash(instance, hash_builder, budget)?;
                let Some(bucket) = buckets.get(&hash) else {
                    return Ok(false);
                };
                for v in bucket {
                    if json_eq(v, instance, budget)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
        }
    }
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

/// Canonical decimal value `mantissa * 10^scale` for represented `serde_json::Number` values.
/// Zero is uniquely represented as `(0, 0)`; non-zero values strip trailing zeros so `10 ∤ mantissa`.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Decimal {
    mantissa: i128,
    scale: i32,
}

impl PartialOrd for Decimal {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Decimal {
    fn cmp(&self, other: &Self) -> Ordering {
        let sa = self.mantissa.signum();
        let sb = other.mantissa.signum();
        if sa != sb {
            return sa.cmp(&sb);
        }
        if sa == 0 {
            return Ordering::Equal;
        }
        let am = self.mantissa.unsigned_abs();
        let bm = other.mantissa.unsigned_abs();
        let mut a_buf = [0u8; 40];
        let mut b_buf = [0u8; 40];
        let a_digits = format_u128_digits(am, &mut a_buf);
        let b_digits = format_u128_digits(bm, &mut b_buf);
        let a_ord = i64::try_from(a_digits.len()).unwrap_or(40) + i64::from(self.scale);
        let b_ord = i64::try_from(b_digits.len()).unwrap_or(40) + i64::from(other.scale);
        let mag = if a_ord != b_ord {
            a_ord.cmp(&b_ord)
        } else {
            // Canonical positive decimals at the same order of magnitude align at their
            // most significant digit, so lexicographical digit order equals numeric order.
            a_digits.cmp(b_digits)
        };
        if sa < 0 { mag.reverse() } else { mag }
    }
}

fn format_u128_digits(mut n: u128, buf: &mut [u8; 40]) -> &[u8] {
    let mut idx = buf.len();
    loop {
        idx -= 1;
        buf[idx] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    &buf[idx..]
}

struct EvalLimit;

#[derive(Clone)]
enum MemoEntry {
    Visiting,
    Untracked(bool),
    Tracked(bool, Option<Rc<EvalTracker>>),
}

struct EvalCtx {
    budget: usize,
    memo: HashMap<(usize, usize), MemoEntry>,
    hash_builder: RandomState,
    regex_caches: RegexCaches,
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

fn charge(budget: &mut usize, cost: usize) -> Result<(), EvalLimit> {
    if *budget < cost {
        *budget = 0;
        return Err(EvalLimit);
    }
    *budget -= cost;
    Ok(())
}

fn tick(budget: &mut usize) -> Result<(), EvalLimit> {
    charge(budget, 1)
}

fn string_cost(len: usize) -> usize {
    1 + len / 64
}

fn map_lookup_cost(key_len: usize, map_len: usize) -> usize {
    let height = (usize::BITS - map_len.max(1).leading_zeros()) as usize;
    string_cost(key_len).saturating_mul(height.max(1))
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

fn validate_id(val: &Value, is_root: bool) -> Result<(), SchemaError> {
    let Some(s) = val.as_str() else {
        return Err(SchemaError("$id must be a string".to_owned()));
    };
    if s.is_empty()
        || s.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c, '<' | '>' | '"' | '{' | '}' | '|' | '\\' | '^' | '`')
        })
    {
        return Err(SchemaError(format!("invalid $id `{s}`")));
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || hex_nibble(bytes[i + 1]).is_none()
                || hex_nibble(bytes[i + 2]).is_none()
            {
                return Err(SchemaError(format!(
                    "invalid percent-encoding in $id `{s}`"
                )));
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    let base = if let Some((before, frag)) = s.split_once('#') {
        if !frag.is_empty() {
            return Err(SchemaError(format!(
                "$id with non-empty fragment `{s}` is not supported"
            )));
        }
        before
    } else {
        s
    };
    // Validate RFC 3986 scheme and authority (host/IP-literal/port) when present.
    let first_delim = base.find([':', '/', '?']);
    let after_scheme = if let Some(colon) = first_delim
        && base.as_bytes()[colon] == b':'
    {
        let scheme = &base[..colon];
        let mut sb = scheme.bytes();
        let valid_scheme = sb.next().is_some_and(|b| b.is_ascii_alphabetic())
            && sb.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        if !valid_scheme {
            return Err(SchemaError(format!("invalid $id `{s}`")));
        }
        &base[colon + 1..]
    } else {
        base
    };
    if let Some(rest) = after_scheme.strip_prefix("//") {
        let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        let hostport = if let Some((userinfo, hp)) = authority.split_once('@') {
            if userinfo.contains(['[', ']']) || hp.contains('@') {
                return Err(SchemaError(format!("invalid $id `{s}`")));
            }
            hp
        } else {
            authority
        };
        if let Some(ip_rest) = hostport.strip_prefix('[') {
            let Some((ip, after_ip)) = ip_rest.split_once(']') else {
                return Err(SchemaError(format!("invalid $id `{s}`")));
            };
            let is_ipv_future = ip
                .strip_prefix(['v', 'V'])
                .and_then(|r| r.split_once('.'))
                .is_some_and(|(ver, addr)| {
                    !ver.is_empty()
                        && ver.bytes().all(|b| b.is_ascii_hexdigit())
                        && !addr.is_empty()
                        && addr.bytes().all(|b| {
                            b.is_ascii_alphanumeric()
                                || matches!(
                                    b,
                                    b'-' | b'.'
                                        | b'_'
                                        | b'~'
                                        | b'!'
                                        | b'$'
                                        | b'&'
                                        | b'\''
                                        | b'('
                                        | b')'
                                        | b'*'
                                        | b'+'
                                        | b','
                                        | b';'
                                        | b'='
                                        | b':'
                                )
                        })
                });
            if !is_ipv_future && ip.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(SchemaError(format!("invalid $id `{s}`")));
            }
            if !after_ip.is_empty() {
                let Some(port) = after_ip.strip_prefix(':') else {
                    return Err(SchemaError(format!("invalid $id `{s}`")));
                };
                if !port.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(SchemaError(format!("invalid $id `{s}`")));
                }
            }
        } else {
            if hostport.contains(['[', ']']) {
                return Err(SchemaError(format!("invalid $id `{s}`")));
            }
            if let Some((_, port)) = hostport.split_once(':')
                && !port.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(SchemaError(format!("invalid $id `{s}`")));
            }
        }
        if rest[auth_end..].contains(['[', ']']) {
            return Err(SchemaError(format!("invalid $id `{s}`")));
        }
    } else if after_scheme.contains(['[', ']']) {
        return Err(SchemaError(format!("invalid $id `{s}`")));
    }
    if !is_root {
        return Err(SchemaError(
            "embedded schema resource `$id` is not supported".to_owned(),
        ));
    }
    Ok(())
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

fn percent_decode(input: &str) -> Result<String, SchemaError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(SchemaError(format!(
                    "invalid percent-encoding in $ref `{input}`"
                )));
            }
            let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) else {
                return Err(SchemaError(format!(
                    "invalid percent-encoding in $ref `{input}`"
                )));
            };
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).map_err(|_| SchemaError(format!("invalid UTF-8 in $ref `{input}`")))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn unescape_pointer_token(token: &str, ptr: &str) -> Result<String, SchemaError> {
    let mut out = String::with_capacity(token.len());
    let mut chars = token.chars();
    while let Some(c) = chars.next() {
        if c == '~' {
            match chars.next() {
                Some('0') => out.push('~'),
                Some('1') => out.push('/'),
                _ => {
                    return Err(SchemaError(format!(
                        "invalid JSON Pointer escape in $ref `{ptr}`"
                    )));
                }
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn parse_pointer_index(seg: &str) -> Option<usize> {
    if seg == "0" {
        return Some(0);
    }
    let first = seg.as_bytes().first().copied()?;
    if !(b'1'..=b'9').contains(&first) || !seg.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    seg.parse::<usize>().ok()
}

fn resolve_pointer<'a>(root: &'a Value, ptr: &str) -> Result<&'a Value, SchemaError> {
    if ptr == "#" {
        return Ok(root);
    }
    let Some(fragment) = ptr.strip_prefix('#') else {
        return Err(SchemaError(format!(
            "only local JSON Pointer $ref is supported: `{ptr}`"
        )));
    };
    let decoded = percent_decode(fragment)?;
    let Some(rest) = decoded.strip_prefix('/') else {
        return Err(SchemaError(format!(
            "only local JSON Pointer $ref is supported: `{ptr}`"
        )));
    };
    let mut cur = root;
    for raw_seg in rest.split('/') {
        let seg = unescape_pointer_token(raw_seg, ptr)?;
        cur = match cur {
            Value::Object(map) => map.get(&seg),
            Value::Array(arr) => parse_pointer_index(&seg).and_then(|i| arr.get(i)),
            _ => None,
        }
        .ok_or_else(|| SchemaError(format!("unresolved $ref `{ptr}`")))?;
    }
    Ok(cur)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClassState {
    Start,
    Atom,
    RangeDash,
    AfterRange,
    Shorthand,
}

fn peek_is_class_shorthand(chars: &std::iter::Peekable<std::str::Chars<'_>>) -> bool {
    let mut ahead = chars.clone();
    ahead.next() == Some('\\')
        && matches!(
            ahead.next(),
            Some('d' | 'D' | 'w' | 'W' | 's' | 'S' | 'p' | 'P')
        )
}

fn try_consume_quantifier(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
) -> Option<(u64, Option<u64>, String)> {
    let mut ahead = chars.clone();
    let mut raw = String::new();
    let mut min_val: u64 = 0;
    let mut max_val: u64 = 0;
    let mut has_min = false;
    let mut has_max = false;
    let mut saw_comma = false;
    for (idx, c) in ahead.by_ref().enumerate() {
        raw.push(c);
        if c == '}' {
            if !has_min {
                return None;
            }
            for _ in 0..=idx {
                let _ = chars.next();
            }
            let max = if saw_comma {
                has_max.then_some(max_val)
            } else {
                Some(min_val)
            };
            return Some((min_val, max, raw));
        }
        if c == ',' && !saw_comma {
            saw_comma = true;
            continue;
        }
        let d = c.to_digit(10)?;
        if saw_comma {
            has_max = true;
            max_val = max_val.saturating_mul(10).saturating_add(u64::from(d));
        } else {
            has_min = true;
            min_val = min_val.saturating_mul(10).saturating_add(u64::from(d));
        }
    }
    None
}

fn copy_braced_escape(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, out: &mut String) {
    if chars.peek() == Some(&'{') {
        for ch in chars.by_ref() {
            out.push(ch);
            if ch == '}' {
                break;
            }
        }
    }
}

fn take_hex_u16(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    count: usize,
) -> Option<(u16, [char; 4])> {
    let mut ahead = chars.clone();
    let mut raw = ['\0'; 4];
    let mut val: u16 = 0;
    for slot in raw.iter_mut().take(count) {
        let ch = ahead.next()?;
        let d = ch.to_digit(16)?;
        *slot = ch;
        val = (val << 4) | (d as u16);
    }
    for _ in 0..count {
        let _ = chars.next();
    }
    Some((val, raw))
}

/// Translates ECMA-262 regex constructs (`.`, `\d`/`\D`/`\w`/`\W`/`\s`/`\S`/`\b`, `\0`,
/// `\cX`, UTF-16 surrogate pairs, empty classes `[]`/`[^]`, character-class range hyphens, and
/// Rust-only class operators) while rejecting `\B` and Rust-only inline flags/escapes and
/// bounding quantifier/pattern complexity.
fn translate_ecma_pattern(pattern: &str) -> Result<String, SchemaError> {
    if pattern.len() > MAX_REGEX_PATTERN_BYTES {
        return Err(SchemaError(
            "regex pattern exceeds maximum byte length".to_owned(),
        ));
    }
    let mut out = String::with_capacity(pattern.len());
    let mut chars = pattern.chars().peekable();
    let mut in_class = false;
    let mut class_state = ClassState::Start;
    let mut group_weights: Vec<u64> = Vec::new();
    let mut last_atom_weight: u64 = 1;
    let mut last_was_assertion = false;
    let mut total_complexity: u64 = 0;

    let bump_weight =
        |total: &mut u64, groups: &mut [u64], weight: u64| -> Result<(), SchemaError> {
            *total = total.saturating_add(weight);
            if *total > MAX_REGEX_COMPLEXITY {
                return Err(SchemaError(
                    "regex complexity exceeds safety budget".to_owned(),
                ));
            }
            if let Some(top) = groups.last_mut() {
                *top = top.saturating_add(weight);
            }
            Ok(())
        };

    while let Some(c) = chars.next() {
        if c == '\\' {
            let mut is_assertion = false;
            match chars.next() {
                Some('d') => {
                    out.push_str("[0-9]");
                    class_state = if class_state == ClassState::RangeDash {
                        ClassState::AfterRange
                    } else {
                        ClassState::Shorthand
                    };
                }
                Some('D') => {
                    out.push_str("[^0-9]");
                    class_state = if class_state == ClassState::RangeDash {
                        ClassState::AfterRange
                    } else {
                        ClassState::Shorthand
                    };
                }
                Some('w') => {
                    out.push_str("[A-Za-z0-9_]");
                    class_state = if class_state == ClassState::RangeDash {
                        ClassState::AfterRange
                    } else {
                        ClassState::Shorthand
                    };
                }
                Some('W') => {
                    out.push_str("[^A-Za-z0-9_]");
                    class_state = if class_state == ClassState::RangeDash {
                        ClassState::AfterRange
                    } else {
                        ClassState::Shorthand
                    };
                }
                Some('s') => {
                    out.push_str(ECMA_SPACE_CLASS);
                    class_state = if class_state == ClassState::RangeDash {
                        ClassState::AfterRange
                    } else {
                        ClassState::Shorthand
                    };
                }
                Some('S') => {
                    out.push_str(ECMA_NON_SPACE_CLASS);
                    class_state = if class_state == ClassState::RangeDash {
                        ClassState::AfterRange
                    } else {
                        ClassState::Shorthand
                    };
                }
                Some('b') => {
                    out.push_str(if in_class { r"\x08" } else { r"(?-u:\b)" });
                    is_assertion = !in_class;
                    class_state = if class_state == ClassState::RangeDash {
                        ClassState::AfterRange
                    } else {
                        ClassState::Atom
                    };
                }
                Some('B') => {
                    return Err(SchemaError("unsupported regex escape `\\B`".to_owned()));
                }
                Some('0') if !chars.peek().is_some_and(char::is_ascii_digit) => {
                    out.push_str(r"\x00");
                    class_state = if class_state == ClassState::RangeDash {
                        ClassState::AfterRange
                    } else {
                        ClassState::Atom
                    };
                }
                Some('c') => {
                    let Some(ctrl) = chars.next() else {
                        return Err(SchemaError("invalid regex control escape `\\c`".to_owned()));
                    };
                    if !ctrl.is_ascii_alphabetic() {
                        return Err(SchemaError("invalid regex control escape `\\c`".to_owned()));
                    }
                    let byte = (ctrl as u8) & 0x1F;
                    let _ = fmt::Write::write_fmt(&mut out, format_args!(r"\x{byte:02X}"));
                    class_state = if class_state == ClassState::RangeDash {
                        ClassState::AfterRange
                    } else {
                        ClassState::Atom
                    };
                }
                Some(esc @ ('a' | 'A' | 'z' | '<' | '>')) => {
                    return Err(SchemaError(format!("unsupported regex escape `\\{esc}`")));
                }
                Some('x') => {
                    if chars.peek() == Some(&'{') {
                        return Err(SchemaError(
                            "unsupported regex escape `\\x{...}`".to_owned(),
                        ));
                    }
                    out.push_str(r"\x");
                    if let Some((_, raw)) = take_hex_u16(&mut chars, 2) {
                        for &ch in raw.iter().take(2) {
                            out.push(ch);
                        }
                    }
                    class_state = if class_state == ClassState::RangeDash {
                        ClassState::AfterRange
                    } else {
                        ClassState::Atom
                    };
                }
                Some('u') => {
                    if chars.peek() == Some(&'{') {
                        out.push_str(r"\u");
                        copy_braced_escape(&mut chars, &mut out);
                    } else if let Some((hi, hi_raw)) = take_hex_u16(&mut chars, 4) {
                        let mut combined = None;
                        if (0xD800..=0xDBFF).contains(&hi) {
                            let mut ahead = chars.clone();
                            if ahead.next() == Some('\\')
                                && ahead.next() == Some('u')
                                && let Some((lo, _)) = take_hex_u16(&mut ahead, 4)
                                && (0xDC00..=0xDFFF).contains(&lo)
                            {
                                chars = ahead;
                                let cp = 0x10000
                                    + (u32::from(hi - 0xD800) << 10)
                                    + u32::from(lo - 0xDC00);
                                combined = Some(cp);
                            }
                        }
                        if let Some(cp) = combined {
                            let _ = fmt::Write::write_fmt(&mut out, format_args!(r"\u{{{cp:X}}}"));
                        } else {
                            out.push_str(r"\u");
                            for ch in hi_raw {
                                out.push(ch);
                            }
                        }
                    } else {
                        out.push_str(r"\u");
                    }
                    class_state = if class_state == ClassState::RangeDash {
                        ClassState::AfterRange
                    } else {
                        ClassState::Atom
                    };
                }
                Some('U') => {
                    return Err(SchemaError("unsupported regex escape `\\U`".to_owned()));
                }
                Some(esc @ ('p' | 'P')) => {
                    if chars.peek() != Some(&'{') {
                        return Err(SchemaError(
                            "unicode property escape must use `{...}`".to_owned(),
                        ));
                    }
                    out.push('\\');
                    out.push(esc);
                    copy_braced_escape(&mut chars, &mut out);
                    class_state = if class_state == ClassState::RangeDash {
                        ClassState::AfterRange
                    } else {
                        ClassState::Shorthand
                    };
                }
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                    class_state = if class_state == ClassState::RangeDash {
                        ClassState::AfterRange
                    } else {
                        ClassState::Atom
                    };
                }
                None => {
                    out.push('\\');
                    class_state = ClassState::Atom;
                }
            }
            if !in_class {
                last_was_assertion = is_assertion;
                last_atom_weight = 1;
                bump_weight(&mut total_complexity, &mut group_weights, 1)?;
            }
            continue;
        }

        if in_class {
            if c == ']' {
                in_class = false;
                class_state = ClassState::Start;
                last_was_assertion = false;
                last_atom_weight = 1;
                bump_weight(&mut total_complexity, &mut group_weights, 1)?;
                out.push(']');
                continue;
            }
            match c {
                '[' => {
                    out.push_str(r"\[");
                    class_state = if class_state == ClassState::RangeDash {
                        ClassState::AfterRange
                    } else {
                        ClassState::Atom
                    };
                }
                '&' | '~' => {
                    out.push('\\');
                    out.push(c);
                    class_state = if class_state == ClassState::RangeDash {
                        ClassState::AfterRange
                    } else {
                        ClassState::Atom
                    };
                }
                '-' => {
                    let next_is_shorthand = peek_is_class_shorthand(&chars);
                    let can_be_range = class_state == ClassState::Atom
                        && chars.peek().is_some_and(|&next| next != ']')
                        && !next_is_shorthand;
                    if can_be_range {
                        out.push('-');
                        class_state = ClassState::RangeDash;
                    } else {
                        out.push_str(r"\-");
                        class_state = match class_state {
                            ClassState::Atom if next_is_shorthand => ClassState::RangeDash,
                            ClassState::RangeDash => ClassState::AfterRange,
                            ClassState::Shorthand => ClassState::RangeDash,
                            _ => ClassState::Atom,
                        };
                    }
                }
                _ => {
                    out.push(c);
                    class_state = if class_state == ClassState::RangeDash {
                        ClassState::AfterRange
                    } else {
                        ClassState::Atom
                    };
                }
            }
            continue;
        }

        match c {
            '[' => {
                let negated = chars.peek() == Some(&'^');
                if negated {
                    let _ = chars.next();
                }
                if chars.peek() == Some(&']') {
                    let _ = chars.next();
                    // Empty ECMA-262 character class: `[]` matches nothing, `[^]` matches any char.
                    out.push_str(if negated {
                        r"[\x00-\u{10FFFF}]"
                    } else {
                        r"[\x00&&\x01]"
                    });
                    last_was_assertion = false;
                    last_atom_weight = 1;
                    bump_weight(&mut total_complexity, &mut group_weights, 1)?;
                } else {
                    in_class = true;
                    class_state = ClassState::Start;
                    out.push('[');
                    if negated {
                        out.push('^');
                    }
                }
            }
            '.' => {
                out.push_str(ECMA_DOT_CLASS);
                last_was_assertion = false;
                last_atom_weight = 1;
                bump_weight(&mut total_complexity, &mut group_weights, 1)?;
            }
            '(' => {
                group_weights.push(0);
                last_was_assertion = false;
                last_atom_weight = 1;
                out.push('(');
                if chars.peek() == Some(&'?') {
                    let _ = chars.next();
                    match chars.peek().copied() {
                        Some(':') => {
                            let _ = chars.next();
                            out.push_str("?:");
                        }
                        Some('<') => {
                            let _ = chars.next();
                            if chars
                                .peek()
                                .is_some_and(|ch| ch.is_ascii_alphabetic() || *ch == '_')
                            {
                                out.push_str("?<");
                                for ch in chars.by_ref() {
                                    out.push(ch);
                                    if ch == '>' {
                                        break;
                                    }
                                    if !(ch.is_ascii_alphanumeric() || ch == '_') {
                                        return Err(SchemaError(
                                            "unsupported regex group syntax".to_owned(),
                                        ));
                                    }
                                }
                            } else {
                                return Err(SchemaError(
                                    "unsupported regex group syntax".to_owned(),
                                ));
                            }
                        }
                        _ => {
                            return Err(SchemaError(
                                "unsupported regex inline flags or group syntax".to_owned(),
                            ));
                        }
                    }
                }
            }
            ')' => {
                let inner = group_weights.pop().unwrap_or(1).max(1);
                last_was_assertion = false;
                last_atom_weight = inner;
                if let Some(top) = group_weights.last_mut() {
                    *top = top.saturating_add(inner);
                }
                out.push(')');
            }
            '{' => {
                if let Some((min, max_opt, raw)) = try_consume_quantifier(&mut chars) {
                    if last_was_assertion {
                        return Err(SchemaError(
                            "regex quantifier cannot follow assertion".to_owned(),
                        ));
                    }
                    let upper = max_opt.unwrap_or(min);
                    if min > MAX_REGEX_REPEAT || upper > MAX_REGEX_REPEAT {
                        return Err(SchemaError(
                            "regex quantifier exceeds maximum repeat bound".to_owned(),
                        ));
                    }
                    let expanded = last_atom_weight.saturating_mul(upper.max(1));
                    let delta = expanded.saturating_sub(last_atom_weight);
                    total_complexity = total_complexity.saturating_add(delta);
                    if expanded > MAX_REGEX_COMPLEXITY || total_complexity > MAX_REGEX_COMPLEXITY {
                        return Err(SchemaError(
                            "regex quantifier expansion exceeds safety budget".to_owned(),
                        ));
                    }
                    if let Some(top) = group_weights.last_mut() {
                        *top = top.saturating_add(delta);
                    }
                    last_atom_weight = expanded;
                    out.push('{');
                    out.push_str(&raw);
                } else {
                    last_was_assertion = false;
                    last_atom_weight = 1;
                    bump_weight(&mut total_complexity, &mut group_weights, 1)?;
                    // Escape literal `{` so Rust regex never interprets spaces like `a{257 }`
                    // or `a{ 2 }` as repetition quantifiers.
                    out.push_str(r"\{");
                }
            }
            '*' | '+' | '?' => {
                if last_was_assertion {
                    return Err(SchemaError(
                        "regex quantifier cannot follow assertion".to_owned(),
                    ));
                }
                out.push(c);
            }
            '^' | '$' => {
                last_was_assertion = true;
                last_atom_weight = 1;
                out.push(c);
            }
            '|' => {
                last_was_assertion = false;
                last_atom_weight = 1;
                out.push(c);
            }
            _ => {
                last_was_assertion = false;
                last_atom_weight = 1;
                bump_weight(&mut total_complexity, &mut group_weights, 1)?;
                out.push(c);
            }
        }
    }
    Ok(out)
}

fn compile_regex(
    pattern: &str,
    id: usize,
    max_nfa_bytes: usize,
) -> Result<CompiledRegex, SchemaError> {
    let translated = translate_ecma_pattern(pattern)?;
    let nfa = thompson::NFA::compiler()
        .configure(
            thompson::Config::new()
                .nfa_size_limit(Some(max_nfa_bytes))
                .which_captures(WhichCaptures::None),
        )
        .syntax(syntax::Config::new().nest_limit(128))
        .build(&translated)
        .map_err(|err| SchemaError(format!("invalid or oversized regex pattern: {err}")))?;
    let nfa_bytes = nfa.memory_usage();
    let nfa_states = nfa.states().len();
    let base_dfa_cfg = hybrid_dfa::Config::new()
        .skip_cache_capacity_check(false)
        .minimum_cache_clear_count(Some(1))
        .minimum_bytes_per_state(None);
    let min_cache = base_dfa_cfg
        .get_minimum_cache_capacity(&nfa)
        .unwrap_or(usize::MAX);
    let (dfa, dfa_capacity, stride) = if min_cache <= MAX_REGEX_DFA_BYTES {
        let cap = MAX_REGEX_DFA_BYTES;
        match HybridDfa::builder()
            .configure(base_dfa_cfg.cache_capacity(cap))
            .build_from_nfa(nfa.clone())
        {
            Ok(built) => {
                let s = 1usize << built.byte_classes().stride2();
                (Some(built), cap, s)
            }
            Err(_) => (None, 0, 0),
        }
    } else {
        (None, 0, 0)
    };
    let pikevm = PikeVM::new_from_nfa(nfa)
        .map_err(|err| SchemaError(format!("invalid or oversized regex pattern: {err}")))?;
    Ok(CompiledRegex {
        id,
        dfa,
        dfa_capacity,
        stride,
        pikevm,
        nfa_bytes,
        nfa_states,
    })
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

fn canonical_hash_unbounded(v: &Value, hash_builder: &RandomState) -> u64 {
    let mut dummy = usize::MAX;
    canonical_hash(v, hash_builder, &mut dummy).unwrap_or(0)
}

fn canonical_hash(
    v: &Value,
    hash_builder: &RandomState,
    budget: &mut usize,
) -> Result<u64, EvalLimit> {
    let mut h = hash_builder.build_hasher();
    match v {
        Value::Null => {
            tick(budget)?;
            0u8.hash(&mut h);
        }
        Value::Bool(b) => {
            tick(budget)?;
            1u8.hash(&mut h);
            b.hash(&mut h);
        }
        Value::String(s) => {
            charge(budget, string_cost(s.len()))?;
            2u8.hash(&mut h);
            s.hash(&mut h);
        }
        Value::Number(n) => {
            tick(budget)?;
            3u8.hash(&mut h);
            if let Some(d) = parse_decimal(n) {
                d.mantissa.hash(&mut h);
                d.scale.hash(&mut h);
            } else if let Some(f) = n.as_f64() {
                let bits = if f == 0.0 {
                    0.0f64.to_bits()
                } else {
                    f.to_bits()
                };
                bits.hash(&mut h);
            }
        }
        Value::Array(arr) => {
            tick(budget)?;
            4u8.hash(&mut h);
            arr.len().hash(&mut h);
            for item in arr {
                canonical_hash(item, hash_builder, budget)?.hash(&mut h);
            }
        }
        Value::Object(map) => {
            tick(budget)?;
            5u8.hash(&mut h);
            map.len().hash(&mut h);
            let mut xor_acc = 0u64;
            let mut sum_acc = 0u64;
            for (k, val) in map {
                charge(budget, string_cost(k.len()))?;
                let mut eh = hash_builder.build_hasher();
                k.hash(&mut eh);
                canonical_hash(val, hash_builder, budget)?.hash(&mut eh);
                let entry_hash = eh.finish();
                xor_acc ^= entry_hash;
                sum_acc = sum_acc.wrapping_add(entry_hash);
            }
            xor_acc.hash(&mut h);
            sum_acc.hash(&mut h);
        }
    }
    Ok(h.finish())
}

fn json_eq(a: &Value, b: &Value, budget: &mut usize) -> Result<bool, EvalLimit> {
    match (a, b) {
        (Value::Null, Value::Null) => {
            tick(budget)?;
            Ok(true)
        }
        (Value::Bool(x), Value::Bool(y)) => {
            tick(budget)?;
            Ok(x == y)
        }
        (Value::String(x), Value::String(y)) => {
            charge(budget, string_cost(x.len().min(y.len())))?;
            Ok(x == y)
        }
        (Value::Number(x), Value::Number(y)) => {
            tick(budget)?;
            if let (Some(xi), Some(yi)) = (x.as_i64(), y.as_i64()) {
                Ok(xi == yi)
            } else if let (Some(xu), Some(yu)) = (x.as_u64(), y.as_u64()) {
                Ok(xu == yu)
            } else if let (Some(dx), Some(dy)) = (parse_decimal(x), parse_decimal(y)) {
                Ok(dx == dy)
            } else {
                Ok(x.as_f64() == y.as_f64())
            }
        }
        (Value::Array(xa), Value::Array(ya)) => {
            tick(budget)?;
            if xa.len() != ya.len() {
                return Ok(false);
            }
            for (x, y) in xa.iter().zip(ya.iter()) {
                if !json_eq(x, y, budget)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        (Value::Object(xm), Value::Object(ym)) => {
            tick(budget)?;
            if xm.len() != ym.len() {
                return Ok(false);
            }
            for (k, xv) in xm {
                charge(budget, map_lookup_cost(k.len(), ym.len()))?;
                let Some(yv) = ym.get(k) else {
                    return Ok(false);
                };
                if !json_eq(xv, yv, budget)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        _ => {
            tick(budget)?;
            Ok(false)
        }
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

fn add_mod_u128(a: u128, b: u128, m: u128) -> u128 {
    if a >= m - b { a - (m - b) } else { a + b }
}

fn mul_mod_u128(mut a: u128, mut b: u128, m: u128) -> u128 {
    a %= m;
    b %= m;
    let mut res = 0u128;
    while b > 0 {
        if b & 1 == 1 {
            res = add_mod_u128(res, a, m);
        }
        a = add_mod_u128(a, a, m);
        b >>= 1;
    }
    res
}

fn pow_mod_u128(mut base: u128, mut exp: u64, m: u128) -> u128 {
    if m == 1 {
        return 0;
    }
    let mut res = 1u128 % m;
    base %= m;
    while exp > 0 {
        if exp & 1 == 1 {
            res = mul_mod_u128(res, base, m);
        }
        base = mul_mod_u128(base, base, m);
        exp >>= 1;
    }
    res
}

fn is_multiple_of(val: Decimal, divisor: Decimal) -> bool {
    if divisor.mantissa <= 0 {
        return false;
    }
    if val.mantissa == 0 {
        return true;
    }
    if val.scale < divisor.scale {
        return false;
    }
    let exp = u64::try_from(i64::from(val.scale) - i64::from(divisor.scale)).unwrap_or(0);
    let d = divisor.mantissa.unsigned_abs();
    let v = val.mantissa.unsigned_abs() % d;
    if v == 0 {
        return true;
    }
    let pow = pow_mod_u128(10, exp, d);
    mul_mod_u128(v, pow, d) == 0
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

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
        assert!(
            Validator::compile(&json!({ "$id": "http://bad[auth@example.org/schema" })).is_err()
        );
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
        let ex_min =
            Validator::compile(&json!({ "exclusiveMinimum": 9_007_199_254_740_992_i64 })).ok();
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
        let hyph_range =
            Validator::compile(&json!({ "type": "string", "pattern": r"^[--z]$" })).ok();
        assert!(hyph_range.as_ref().is_some_and(|v| v.is_valid(&json!("a"))));
        assert!(hyph_range.as_ref().is_some_and(|v| v.is_valid(&json!("@"))));
        let neg_hyph =
            Validator::compile(&json!({ "type": "string", "pattern": r"^[^--z]$" })).ok();
        assert!(neg_hyph.as_ref().is_some_and(|v| !v.is_valid(&json!("a"))));
        let az_hyph =
            Validator::compile(&json!({ "type": "string", "pattern": r"^[a-z--c]$" })).ok();
        assert!(az_hyph.as_ref().is_some_and(|v| v.is_valid(&json!("0"))));
        let empty_neg =
            Validator::compile(&json!({ "type": "string", "pattern": r"^[^]a]$" })).ok();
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
            Validator::compile(&json!({ "type": "string", "pattern": r"^\d{4}-\d{2}-\d{2}$" }))
                .ok();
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
        let amp_v =
            Validator::compile(&json!({ "type": "string", "pattern": r"^[a-z&&[^b]]$" })).ok();
        assert!(amp_v.as_ref().is_some_and(|v| !v.is_valid(&json!("a"))));
        // Fixed-width hex/unicode escape range endpoints and shorthand Annex B ranges match JS.
        let u_esc =
            Validator::compile(&json!({ "type": "string", "pattern": r"^[^a-\u007A--c]$" })).ok();
        assert!(u_esc.as_ref().is_some_and(|v| !v.is_valid(&json!("0"))));
        let x_esc =
            Validator::compile(&json!({ "type": "string", "pattern": r"^[a-\x65--z]$" })).ok();
        assert!(x_esc.as_ref().is_some_and(|v| v.is_valid(&json!("0"))));
        let d_az = Validator::compile(&json!({ "type": "string", "pattern": r"^[\d-a-z]$" })).ok();
        assert!(d_az.as_ref().is_some_and(|v| !v.is_valid(&json!("m"))));
        let d_dash_z =
            Validator::compile(&json!({ "type": "string", "pattern": r"^[\d--z]$" })).ok();
        assert!(d_dash_z.as_ref().is_some_and(|v| !v.is_valid(&json!("a"))));
        let a_d_az =
            Validator::compile(&json!({ "type": "string", "pattern": r"^[a-\d-a-z]$" })).ok();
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
            jp_v.as_ref().is_some_and(|v| {
                v.is_valid(&json!({ "title": jp_title, "summary": jp_summary }))
            })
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
        let cyclic =
            Validator::compile(&json!({ "anyOf": [{ "$ref": "#" }, { "$ref": "#" }] })).ok();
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
        assert!(
            Validator::compile(&json!({ "type": "object", "properties": huge_props })).is_err()
        );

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
}
