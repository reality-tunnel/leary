use std::collections::HashSet;

use regex_automata::Input;
use regex_automata::hybrid::dfa::{self as hybrid_dfa, DFA as HybridDfa};
use regex_automata::nfa::thompson::pikevm::{self, PikeVM};
use regex_automata::nfa::thompson::{self, WhichCaptures};
use regex_automata::util::syntax;

use super::SchemaError;
use super::budget::{EvalLimit, charge, string_cost};
use super::ecma::translate_ecma_pattern;
use super::eval::EvalCtx;

const MAX_REGEX_DFA_BYTES: usize = 256 * 1024;
const MAX_TOTAL_EVAL_DFA_BYTES: usize = 1024 * 1024;

pub(super) struct CompiledRegex {
    id: usize,
    dfa: Option<HybridDfa>,
    dfa_capacity: usize,
    stride: usize,
    pikevm: PikeVM,
    pub(super) nfa_bytes: usize,
    nfa_states: usize,
}

impl CompiledRegex {
    pub(super) fn is_match(&self, text: &str, ctx: &mut EvalCtx) -> Result<bool, EvalLimit> {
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
pub(super) struct RegexCaches {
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

pub(super) fn compile_regex(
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
