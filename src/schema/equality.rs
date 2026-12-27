use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash, Hasher};

use serde_json::Value;

use super::budget::{EvalLimit, charge, map_lookup_cost, string_cost, tick};
use super::decimal::parse_decimal;

const ENUM_HASH_THRESHOLD: usize = 8;

pub(super) enum CompiledEnum {
    Small(Vec<Value>),
    Hashed {
        hash_builder: RandomState,
        buckets: HashMap<u64, Vec<Value>>,
    },
}

impl CompiledEnum {
    pub(super) fn from_values(values: Vec<Value>) -> Self {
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

    pub(super) fn contains(&self, instance: &Value, budget: &mut usize) -> Result<bool, EvalLimit> {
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

fn canonical_hash_unbounded(v: &Value, hash_builder: &RandomState) -> u64 {
    let mut dummy = usize::MAX;
    canonical_hash(v, hash_builder, &mut dummy).unwrap_or(0)
}

pub(super) fn canonical_hash(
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

pub(super) fn json_eq(a: &Value, b: &Value, budget: &mut usize) -> Result<bool, EvalLimit> {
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
