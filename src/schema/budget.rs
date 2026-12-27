pub(super) const MAX_EVAL_STEPS: usize = 2_000_000;

pub(super) struct EvalLimit;

pub(super) fn charge(budget: &mut usize, cost: usize) -> Result<(), EvalLimit> {
    if *budget < cost {
        *budget = 0;
        return Err(EvalLimit);
    }
    *budget -= cost;
    Ok(())
}

pub(super) fn tick(budget: &mut usize) -> Result<(), EvalLimit> {
    charge(budget, 1)
}

pub(super) fn string_cost(len: usize) -> usize {
    1 + len / 64
}

pub(super) fn map_lookup_cost(key_len: usize, map_len: usize) -> usize {
    let height = (usize::BITS - map_len.max(1).leading_zeros()) as usize;
    string_cost(key_len).saturating_mul(height.max(1))
}
