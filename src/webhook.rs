use std::net::{Ipv4Addr, Ipv6Addr};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::engine::canonical_json_str;
use crate::store::Caller;

const WHSEC_PREFIX: &str = "whsec_";
const MIN_SECRET_BYTES: usize = 24;
const MAX_SECRET_BYTES: usize = 64;
const MAX_WEBHOOK_URL_BYTES: usize = 2_048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedHttpsUrl {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) path: String,
    pub(crate) query: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UrlValidationError {
    Invalid,
    Disallowed,
}

/// Pure RFC 2104 HMAC-SHA256 over `msg` with `key`.
pub(crate) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let digest = outer.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Constant-time equality comparison for challenge nonces and secrets.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Validates and decodes a Standard Webhooks `whsec_` symmetric secret (24..=64 random bytes).
pub(crate) fn decode_whsec(raw: &str) -> Result<Vec<u8>, &'static str> {
    let Some(b64) = raw.strip_prefix(WHSEC_PREFIX) else {
        return Err("delivery.secret must start with whsec_");
    };
    if b64.is_empty() || b64.len() > 128 {
        return Err("delivery.secret must be whsec_ followed by base64 of 24 to 64 bytes");
    }
    if !b64
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
    {
        return Err("delivery.secret contains invalid base64 characters");
    }
    let bytes = BASE64_STD
        .decode(b64)
        .map_err(|_| "delivery.secret is not valid standard base64")?;
    if !(MIN_SECRET_BYTES..=MAX_SECRET_BYTES).contains(&bytes.len()) {
        return Err("delivery.secret must decode to 24..=64 bytes");
    }
    Ok(bytes)
}

/// Computes the Standard Webhooks `webhook-signature` header (`v1,<b64>` space-delimited).
pub(crate) fn sign_webhook(
    webhook_id: &str,
    timestamp_secs: u64,
    raw_body: &[u8],
    secrets: &[&str],
) -> Result<String, &'static str> {
    let prefix = format!("{webhook_id}.{timestamp_secs}.");
    let mut msg = Vec::with_capacity(prefix.len().saturating_add(raw_body.len()));
    msg.extend_from_slice(prefix.as_bytes());
    msg.extend_from_slice(raw_body);

    let mut sigs = Vec::with_capacity(secrets.len());
    for secret in secrets {
        let key = decode_whsec(secret)?;
        let mac = hmac_sha256(&key, &msg);
        sigs.push(format!("v1,{}", BASE64_STD.encode(mac)));
    }
    Ok(sigs.join(" "))
}

/// Parses and validates an `https://` URL for webhook delivery or allowlist configuration.
/// Rejects non-https schemes, credentials/userinfo, fragments, control chars, dot-segment path
/// traversal, and ambiguous numeric IPv4 host encodings.
pub(crate) fn parse_https_url(raw: &str) -> Result<ParsedHttpsUrl, &'static str> {
    if raw.len() > MAX_WEBHOOK_URL_BYTES
        || raw
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'#')
    {
        return Err("invalid https webhook URL");
    }
    let Some(rest) = raw.strip_prefix("https://") else {
        return Err("webhook URL must use https://");
    };
    let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if authority.is_empty() || authority.contains('@') {
        return Err("webhook URL authority must be a host without credentials");
    }
    let tail = &rest[auth_end..];
    let (raw_path, query) = match tail.find('?') {
        Some(idx) => (&tail[..idx], Some(tail[idx + 1..].to_owned())),
        None => (tail, None),
    };
    let path = if raw_path.is_empty() {
        "/".to_owned()
    } else if !raw_path.starts_with('/') {
        return Err("webhook URL path must start with /");
    } else {
        raw_path.to_owned()
    };
    if has_path_traversal(&path) {
        return Err("webhook URL path must not contain dot segments or encoded slashes");
    }

    let (host, port) = parse_authority(authority)?;
    Ok(ParsedHttpsUrl {
        host,
        port,
        path,
        query,
    })
}

/// Validates a client-supplied callback URL against syntax, static IP/localhost SSRF checks,
/// and the optional allowlist. Returns `(parsed, allowlisted)`.
pub(crate) fn validate_callback_url(
    raw: &str,
    allowed_prefixes: &[ParsedHttpsUrl],
    require_allowlist: bool,
) -> Result<(ParsedHttpsUrl, bool), UrlValidationError> {
    let parsed = parse_https_url(raw).map_err(|_| UrlValidationError::Invalid)?;
    let allowlisted = allowed_prefixes
        .iter()
        .any(|prefix| url_matches_prefix(&parsed, prefix));
    if require_allowlist && !allowlisted {
        return Err(UrlValidationError::Disallowed);
    }
    if !allowlisted && !is_statically_allowed_host(&parsed.host) {
        return Err(UrlValidationError::Invalid);
    }
    Ok((parsed, allowlisted))
}

pub(crate) fn url_matches_prefix(url: &ParsedHttpsUrl, prefix: &ParsedHttpsUrl) -> bool {
    if url.host != prefix.host || url.port != prefix.port {
        return false;
    }
    if prefix.path == "/" {
        return true;
    }
    if prefix.path.ends_with('/') {
        url.path.starts_with(&prefix.path)
    } else {
        url.path == prefix.path
            || url
                .path
                .strip_prefix(&prefix.path)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// Deterministic subscription id over `(principal, url, name, canonical_args)`.
pub(crate) fn derive_subscription_id(
    caller: &Caller,
    url: &str,
    event_name: &str,
    arguments: Option<&Value>,
) -> String {
    let norm_args = match arguments {
        Some(v) => v.clone(),
        None => Value::Object(serde_json::Map::new()),
    };
    let key = serde_json::json!([
        "mcp-sub/v1",
        caller.tenant,
        caller.subject,
        url,
        event_name,
        norm_args
    ]);
    let digest = hex::encode(Sha256::digest(canonical_json_str(&key).as_bytes()));
    format!("sub_{}", &digest[..32])
}

/// Deterministic verification cache key over `(principal, canonical_host, port, path, query)`.
pub(crate) fn derive_verification_key(caller: &Caller, parsed: &ParsedHttpsUrl) -> String {
    let key = serde_json::json!([
        "mcp-vfy/v1",
        caller.tenant,
        caller.subject,
        parsed.host,
        parsed.port,
        parsed.path,
        parsed.query
    ]);
    let digest = hex::encode(Sha256::digest(canonical_json_str(&key).as_bytes()));
    format!("vfy_{}", &digest[..32])
}

/// Deterministic `webhook-id` for an event or gap delivery so receivers can deduplicate
/// across retries, re-polls, and restarts.
pub(crate) fn derive_delivery_webhook_id(
    subscription_id: &str,
    generation: u64,
    event_cursor: &str,
    is_gap: bool,
    reset_cursor: bool,
) -> String {
    let key = serde_json::json!([
        "mcp-msg/v1",
        subscription_id,
        generation,
        event_cursor,
        is_gap,
        reset_cursor
    ]);
    let digest = hex::encode(Sha256::digest(canonical_json_str(&key).as_bytes()));
    if is_gap {
        format!("msg_gap_{}", &digest[..32])
    } else {
        format!("msg_{}", &digest[..32])
    }
}

/// Validates a Standard Webhooks `webhook-id` (ASCII letters, digits, `_`, `-`; no `.` or CTL).
pub(crate) fn is_valid_webhook_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn parse_authority(authority: &str) -> Result<(String, u16), &'static str> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err("unclosed IPv6 host literal");
        };
        let ip_str = &rest[..end];
        let ip: Ipv6Addr = ip_str.parse().map_err(|_| "invalid IPv6 host literal")?;
        let after = &rest[end + 1..];
        let port = parse_optional_port(after)?;
        return Ok((format!("[{ip}]"), port));
    }
    let (raw_host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            if h.contains(':') {
                return Err("unbracketed IPv6 literal");
            }
            let port = parse_port(p)?;
            (h, port)
        }
        None => (authority, 443),
    };
    if raw_host.is_empty() || raw_host.len() > 253 {
        return Err("invalid host length");
    }
    let lower = raw_host.to_ascii_lowercase();
    if let Ok(v4) = lower.parse::<Ipv4Addr>() {
        return Ok((v4.to_string(), port));
    }
    if looks_like_obfuscated_ipv4(&lower) {
        return Err("non-canonical numeric IPv4 host is rejected");
    }
    if !is_valid_dns_hostname(&lower) {
        return Err("invalid DNS hostname");
    }
    Ok((lower, port))
}

fn parse_optional_port(after: &str) -> Result<u16, &'static str> {
    if after.is_empty() {
        return Ok(443);
    }
    let Some(p) = after.strip_prefix(':') else {
        return Err("unexpected characters after host");
    };
    parse_port(p)
}

fn parse_port(raw: &str) -> Result<u16, &'static str> {
    if raw.is_empty() || raw.len() > 5 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid port");
    }
    let port: u16 = raw.parse().map_err(|_| "invalid port")?;
    if port == 0 {
        return Err("port must be >= 1");
    }
    Ok(port)
}

fn has_path_traversal(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") {
        return true;
    }
    path.split('/').any(|seg| seg == "." || seg == "..")
}

fn is_valid_dns_hostname(host: &str) -> bool {
    if host.is_empty() || host.ends_with('.') {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
    }
    true
}

/// Rejects hex/octal/integer-encoded IPv4 literals (including WHATWG bare `0x` labels such as
/// `127.0x.0x.1`, `0x`, `0177.0x.1`) and hostnames with a numeric/hex final TLD label.
fn looks_like_obfuscated_ipv4(host: &str) -> bool {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.is_empty() {
        return false;
    }
    if parts
        .last()
        .is_some_and(|last| is_numeric_or_hex_label(last))
    {
        return true;
    }
    parts.len() <= 4 && parts.iter().all(|p| is_numeric_or_hex_label(p))
}

fn is_numeric_or_hex_label(label: &str) -> bool {
    if let Some(hex) = label.strip_prefix("0x") {
        hex.bytes().all(|b| b.is_ascii_hexdigit())
    } else {
        !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit())
    }
}

fn is_statically_allowed_host(host: &str) -> bool {
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner.parse::<Ipv6Addr>().is_ok_and(is_globally_routable_v6);
    }
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        return is_globally_routable_v4(v4);
    }
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if !trimmed.contains('.') {
        return false;
    }
    !(trimmed == "localhost" || trimmed.ends_with(".localhost"))
}

pub(crate) fn is_globally_routable_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    // IANA IPv4 Special-Purpose Address Registry non-globally-routable ranges.
    if a == 0
        || a == 10
        || a == 127
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 168)
        || (a == 198 && (18..=19).contains(&b))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224
    {
        return false;
    }
    true
}

pub(crate) fn is_globally_routable_v6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    // Require Global Unicast (2000::/3) minus special-purpose sub-allocations.
    if (segs[0] & 0xe000) != 0x2000 {
        return false;
    }
    // 2001::/23 (IETF protocol assignments, Teredo 2001::/32, benchmarking 2001:2::/48, etc.)
    if segs[0] == 0x2001 && segs[1] < 0x0200 {
        return false;
    }
    // 2001:db8::/32 (Documentation)
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return false;
    }
    // 2002::/16 (6to4 can embed private IPv4)
    if segs[0] == 0x2002 {
        return false;
    }
    // 3fff::/20 (RFC 9637 Documentation)
    if segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000 {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc4231_and_standard_webhooks() -> Result<(), &'static str> {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // Standard Webhooks signing format check + dual-sign rotation
        let s1 = format!("whsec_{}", BASE64_STD.encode([0x42u8; 32]));
        let s2 = format!("whsec_{}", BASE64_STD.encode([0x99u8; 32]));
        let body =
            br#"{"eventId":"evt_1","name":"test","timestamp":"2026-01-01T00:00:00Z","data":{}}"#;
        let header = sign_webhook("msg_abc", 1_700_000_000, body, &[&s1, &s2])?;
        let parts: Vec<&str> = header.split(' ').collect();
        assert_eq!(parts.len(), 2);
        assert!(parts[0].starts_with("v1,"));
        assert!(parts[1].starts_with("v1,"));
        assert_ne!(parts[0], parts[1]);

        assert!(ct_eq(b"nonce-123", b"nonce-123"));
        assert!(!ct_eq(b"nonce-123", b"nonce-124"));
        assert!(!ct_eq(b"nonce-123", b"nonce-12"));
        Ok(())
    }

    #[test]
    fn validates_whsec_and_ssrf_urls() {
        // Too short (23 bytes) and too long (65 bytes) secrets fail
        assert!(decode_whsec(&format!("whsec_{}", BASE64_STD.encode([1u8; 23]))).is_err());
        assert!(decode_whsec(&format!("whsec_{}", BASE64_STD.encode([1u8; 24]))).is_ok());
        assert!(decode_whsec(&format!("whsec_{}", BASE64_STD.encode([1u8; 64]))).is_ok());
        assert!(decode_whsec(&format!("whsec_{}", BASE64_STD.encode([1u8; 65]))).is_err());
        assert!(decode_whsec("not_whsec_abc").is_err());

        // URL & static SSRF checks
        assert!(validate_callback_url("http://hooks.example.com/a", &[], false).is_err());
        assert!(
            validate_callback_url("https://user:pass@hooks.example.com/a", &[], false).is_err()
        );
        assert!(validate_callback_url("https://127.0.0.1/hook", &[], false).is_err());
        assert!(validate_callback_url("https://169.254.169.254/latest", &[], false).is_err());
        assert!(validate_callback_url("https://[::1]/hook", &[], false).is_err());
        assert!(validate_callback_url("https://[::ffff:127.0.0.1]/hook", &[], false).is_err());
        assert!(validate_callback_url("https://2130706433/hook", &[], false).is_err());
        assert!(validate_callback_url("https://0x7f000001/hook", &[], false).is_err());
        assert!(validate_callback_url("https://127.0x.0x.1/hook", &[], false).is_err());
        assert!(validate_callback_url("https://127.0X.0X.1/hook", &[], false).is_err());
        assert!(validate_callback_url("https://0x/hook", &[], false).is_err());
        assert!(validate_callback_url("https://169.254.0x.1/hook", &[], false).is_err());
        assert!(validate_callback_url("https://metadata/computeMetadata/v1/", &[], false).is_err());
        assert!(validate_callback_url("https://kubernetes/api", &[], false).is_err());
        assert!(validate_callback_url("https://localhost/hook", &[], false).is_err());
        assert!(validate_callback_url("https://sub.localhost./hook", &[], false).is_err());
        assert!(validate_callback_url("https://hooks.example.com/../secret", &[], false).is_err());
        assert!(validate_callback_url("https://hooks.example.com/hooks/a", &[], false).is_ok());
        assert!(validate_callback_url("https://93.184.216.34/hooks/a", &[], false).is_ok());
        assert!(is_valid_webhook_id("msg_abc-123"));
        assert!(!is_valid_webhook_id("msg_1.injected"));
        assert!(!is_valid_webhook_id("msg_1\r\nX-Evil: 1"));

        // Allowlist prefix matching does not suffer host-prefix confusion
        let allow =
            vec![
                parse_https_url("https://hooks.example.com/mcp").unwrap_or(ParsedHttpsUrl {
                    host: String::new(),
                    port: 443,
                    path: "/".to_owned(),
                    query: None,
                }),
            ];
        assert_eq!(
            validate_callback_url("https://hooks.example.com/mcp/v1", &allow, true).map(|(_, a)| a),
            Ok(true)
        );
        assert!(validate_callback_url("https://hooks.example.com/mcp2", &allow, true).is_err());
        assert!(
            validate_callback_url("https://hooks.example.com.evil.com/mcp", &allow, true).is_err()
        );
    }
}
