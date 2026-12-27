use serde_json::Value;

use super::SchemaError;

pub(super) fn validate_id(val: &Value, is_root: bool) -> Result<(), SchemaError> {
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

pub(super) fn resolve_pointer<'a>(root: &'a Value, ptr: &str) -> Result<&'a Value, SchemaError> {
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
