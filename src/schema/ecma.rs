use std::fmt;

use super::SchemaError;

const MAX_REGEX_PATTERN_BYTES: usize = 2_048;
const MAX_REGEX_REPEAT: u64 = 256;
const MAX_REGEX_COMPLEXITY: u64 = 512;
const ECMA_SPACE_CLASS: &str = r"[\t\n\x0B\f\r \u{00A0}\u{1680}\u{2000}-\u{200A}\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}\u{FEFF}]";
const ECMA_NON_SPACE_CLASS: &str = r"[^\t\n\x0B\f\r \u{00A0}\u{1680}\u{2000}-\u{200A}\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}\u{FEFF}]";
const ECMA_DOT_CLASS: &str = r"[^\n\r\u{2028}\u{2029}]";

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
pub(super) fn translate_ecma_pattern(pattern: &str) -> Result<String, SchemaError> {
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
