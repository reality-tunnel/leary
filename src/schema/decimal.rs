use std::cmp::Ordering;

use serde_json::Number;

/// Canonical decimal value `mantissa * 10^scale` for represented `serde_json::Number` values.
/// Zero is uniquely represented as `(0, 0)`; non-zero values strip trailing zeros so `10 ∤ mantissa`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Decimal {
    pub(super) mantissa: i128,
    pub(super) scale: i32,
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

pub(super) fn parse_decimal(num: &Number) -> Option<Decimal> {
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

pub(super) fn is_multiple_of(val: Decimal, divisor: Decimal) -> bool {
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
