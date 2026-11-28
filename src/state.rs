//! The MRTR `requestState`: a suspended tool run, sealed so a client can carry it but not read, change or reuse it.
//!
//! ```text
//! token     = "lry1." base64url( kid:1 | exec_digest:32 | nonce:24 | ciphertext )
//! aad       = DOMAIN | kid | exec_digest | nonce | len-prefixed(audience, principal, tool)
//! plaintext = header_len:u32be | header (JSON) | psychoscript snapshot
//! ```
//!
//! Opening checks, in order, before any VM code sees a byte: size cap, format, key id, execution digest (a token from
//! another build is refused outright: no draining, no replay), AEAD with the caller's binding, expiry, policy epoch.
//! Single use across replicas is the replay guard's job (`guard.rs`), not this module's.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, Generate, Key, KeyInit, Payload};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

/// The continuation cipher. The type is banned everywhere else (clippy.toml); this alias is its one use. It must stay
/// private: clippy doesn't see through aliases, so a wider alias would bypass the ban (`just lint` checks).
#[expect(clippy::disallowed_types, reason = "this module owns continuation crypto")]
type Cipher = chacha20poly1305::XChaCha20Poly1305;

const PREFIX: &str = "lry1.";
const DOMAIN: &[u8] = b"leary/request-state/v1\0";
const NONCE_LEN: usize = 24;
const DIGEST_LEN: usize = 32;
/// A sealed 256 KiB snapshot is about 342 KiB of base64; anything larger is refused before decoding.
pub const MAX_TOKEN_LEN: usize = 360 * 1024;
/// A continuation lives this long from the first suspension; later rounds don't extend it.
pub const CONTINUATION_TTL: Duration = Duration::from_mins(15);

/// Who and what a token is for. Checked as AEAD associated data, never stored in the token.
#[derive(Debug)]
pub struct Binding<'a> {
    /// This server's identity, so a token from another deployment that shares a key is refused.
    pub audience: &'a str,
    /// The authenticated caller (tenant + user). `"local"` for stdio, which has no auth.
    pub principal: &'a str,
    pub tool: &'a str,
}

impl Binding<'_> {
    fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for part in [self.audience, self.principal, self.tool] {
            // Parts are short identifiers; saturating can't make two real bindings collide.
            out.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
            out.extend_from_slice(part.as_bytes());
        }
        out
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Header {
    pub run_id: String,
    /// 1 for the first suspension, then +1 per resume.
    pub round: u32,
    /// The call key of the parked `elicit`, which is also the MRTR inputRequests key.
    pub pending_key: String,
    /// The elicitation as sent, so its answer can be validated against `requestedSchema`.
    pub pending_request: Json,
    /// SHA-256 of the canonical tool arguments; a retry must send the same arguments.
    pub args_digest: String,
    pub expires_at_ms: u64,
    pub policy_epoch: u64,
}

/// Not `Debug`: the snapshot is the tool's heap and may hold user data.
#[expect(
    missing_debug_implementations,
    reason = "holds a decrypted snapshot; never format it"
)]
pub struct Sealed {
    pub header: Header,
    pub snapshot: OpenedSnapshot,
}

/// A VM snapshot that came out of `Codec::open`. The field is private, so nothing else can make one, and
/// `sandbox::resume` accepts only this type: an unauthenticated snapshot can't reach the VM (S3, C5).
#[expect(
    missing_debug_implementations,
    reason = "holds a decrypted snapshot; never format it"
)]
pub struct OpenedSnapshot(Vec<u8>);

impl OpenedSnapshot {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error("requestState is malformed")]
    Malformed,
    #[error("requestState was sealed with a key this server doesn't hold")]
    UnknownKey,
    #[error("requestState was made by a different server build")]
    OtherBuild,
    #[error("requestState failed verification")]
    Integrity,
    #[error("requestState has expired")]
    Expired,
    #[error("requestState was revoked")]
    Revoked,
}

pub struct Codec {
    /// The first key seals; all open. Keep a retired key until its tokens have expired (15 minutes).
    keys: Vec<(u8, Cipher)>,
    /// Tokens sealed under an older epoch are refused: bump it to revoke every continuation at once.
    pub policy_epoch: u64,
}

impl std::fmt::Debug for Codec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kids: Vec<u8> = self.keys.iter().map(|(kid, _)| *kid).collect();
        f.debug_struct("Codec")
            .field("key_ids", &kids)
            .field("policy_epoch", &self.policy_epoch)
            .finish_non_exhaustive()
    }
}

/// Milliseconds since the Unix epoch: the only clock the server reads.
#[must_use]
pub fn now_ms() -> u64 {
    #[expect(clippy::disallowed_methods, reason = "the single source of wall-clock time")]
    let now = SystemTime::now();
    let ms = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_millis();
    u64::try_from(ms).unwrap_or(u64::MAX)
}

impl Codec {
    /// Keys from `LEARY_STATE_KEYS` (`kid:hex32bytes,kid:hex32bytes`, sealing key first), or a random key that
    /// dies with the process. Epoch from `LEARY_POLICY_EPOCH`.
    pub fn from_env() -> Result<Self> {
        #[expect(clippy::disallowed_methods, reason = "configuration is read only at startup")]
        let epoch_var = std::env::var("LEARY_POLICY_EPOCH");
        #[expect(clippy::disallowed_methods, reason = "configuration is read only at startup")]
        let keys_var = std::env::var("LEARY_STATE_KEYS");
        let policy_epoch = match present(epoch_var, "LEARY_POLICY_EPOCH")? {
            Some(v) => v.parse().context("LEARY_POLICY_EPOCH must be an integer")?,
            None => 0,
        };
        let keys = if let Some(spec) = present(keys_var, "LEARY_STATE_KEYS")? {
            parse_keys(&spec)?
        } else {
            tracing::warn!("LEARY_STATE_KEYS unset: using a random key, so continuations die with this process");
            vec![(0, Cipher::new(&Key::<Cipher>::generate()))]
        };
        Ok(Self { keys, policy_epoch })
    }

    #[cfg(test)]
    #[must_use]
    pub fn for_tests() -> Self {
        Self {
            keys: vec![(7, Cipher::new(&Key::<Cipher>::generate()))],
            policy_epoch: 0,
        }
    }

    pub fn seal(
        &self,
        exec_digest: &[u8; DIGEST_LEN],
        binding: &Binding<'_>,
        header: &Header,
        snapshot: &[u8],
    ) -> Result<String> {
        let header_json = serde_json::to_vec(header)?;
        let header_len = u32::try_from(header_json.len()).context("continuation header too large")?;
        let mut plaintext = Vec::with_capacity(4 + header_json.len() + snapshot.len());
        plaintext.extend_from_slice(&header_len.to_be_bytes());
        plaintext.extend_from_slice(&header_json);
        plaintext.extend_from_slice(snapshot);
        self.seal_plaintext(exec_digest, binding, &plaintext)
    }

    /// Encrypts an already-framed plaintext. Separate from `seal` so tests can seal malformed frames.
    fn seal_plaintext(
        &self,
        exec_digest: &[u8; DIGEST_LEN],
        binding: &Binding<'_>,
        plaintext: &[u8],
    ) -> Result<String> {
        let (kid, cipher) = self.keys.first().context("no sealing key")?;
        let nonce = chacha20poly1305::XNonce::generate();

        let mut prefix = Vec::with_capacity(1 + DIGEST_LEN + NONCE_LEN);
        prefix.push(*kid);
        prefix.extend_from_slice(exec_digest);
        prefix.extend_from_slice(&nonce);

        let aad = aad(&prefix, binding);
        #[expect(clippy::disallowed_methods, reason = "this is the one sealing point")]
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("sealing failed"))?;
        let mut token = prefix;
        token.extend_from_slice(&ciphertext);
        let token = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(token));
        if token.len() > MAX_TOKEN_LEN {
            bail!("the tool's saved state is too large to hand to the client");
        }
        Ok(token)
    }

    pub fn open(
        &self,
        token: &str,
        exec_digest: &[u8; DIGEST_LEN],
        binding: &Binding<'_>,
    ) -> Result<Sealed, OpenError> {
        if token.len() > MAX_TOKEN_LEN {
            return Err(OpenError::Malformed);
        }
        let raw = token.strip_prefix(PREFIX).ok_or(OpenError::Malformed)?;
        let raw = URL_SAFE_NO_PAD.decode(raw).map_err(|_| OpenError::Malformed)?;
        if raw.len() < 1 + DIGEST_LEN + NONCE_LEN + 16 {
            return Err(OpenError::Malformed);
        }
        let (prefix, ciphertext) = raw.split_at(1 + DIGEST_LEN + NONCE_LEN);
        let (&kid, rest) = prefix.split_first().ok_or(OpenError::Malformed)?;
        let (digest, nonce) = rest.split_at(DIGEST_LEN);
        let cipher = self
            .keys
            .iter()
            .find(|(k, _)| *k == kid)
            .map(|(_, c)| c)
            .ok_or(OpenError::UnknownKey)?;
        // The digest is authenticated as part of the AAD below; checking it first only gives a clearer error.
        if digest != exec_digest {
            return Err(OpenError::OtherBuild);
        }
        let nonce = chacha20poly1305::XNonce::try_from(nonce).map_err(|_| OpenError::Malformed)?;
        #[expect(clippy::disallowed_methods, reason = "this is the one opening point")]
        let plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: &aad(prefix, binding),
                },
            )
            .map_err(|_| OpenError::Integrity)?;

        // Authenticated from here on.
        let (len, rest) = plaintext.split_first_chunk::<4>().ok_or(OpenError::Malformed)?;
        let header_len = usize::try_from(u32::from_be_bytes(*len)).map_err(|_| OpenError::Malformed)?;
        let (header, snapshot) = rest.split_at_checked(header_len).ok_or(OpenError::Malformed)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "the header is parsed only after AEAD authenticated it"
        )]
        let header: Header = serde_json::from_slice(header).map_err(|_| OpenError::Malformed)?;
        if now_ms() >= header.expires_at_ms {
            return Err(OpenError::Expired);
        }
        if header.policy_epoch < self.policy_epoch {
            return Err(OpenError::Revoked);
        }
        Ok(Sealed {
            header,
            snapshot: OpenedSnapshot(snapshot.to_vec()),
        })
    }
}

/// `Some` if set, `None` if absent, an error if set but unreadable: only absence may fall back to a default (S4).
fn present(var: Result<String, std::env::VarError>, name: &str) -> Result<Option<String>> {
    match var {
        Ok(v) => Ok(Some(v)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        // Never format the VarError: `NotUnicode` carries the raw value, which here is key material (S5).
        Err(std::env::VarError::NotUnicode(_)) => bail!("{name} must be valid UTF-8"),
    }
}

/// `kid:hex32bytes,kid:hex32bytes`, sealing key first. Each key id appears once: `open` picks the key by id, so a
/// repeated id would silently shadow the second key.
fn parse_keys(spec: &str) -> Result<Vec<(u8, Cipher)>> {
    let mut keys = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for entry in spec.split(',') {
        let (kid, hex_key) = entry.trim().split_once(':').context("key entries are kid:hex")?;
        let kid: u8 = kid.parse().context("kid must be 0-255")?;
        if !seen.insert(kid) {
            bail!("LEARY_STATE_KEYS has key id {kid} more than once");
        }
        let bytes = hex::decode(hex_key).context("key must be hex")?;
        let key = Key::<Cipher>::try_from(bytes.as_slice()).map_err(|_| anyhow!("key {kid} must be 32 bytes"))?;
        keys.push((kid, Cipher::new(&key)));
    }
    Ok(keys)
}

fn aad(prefix: &[u8], binding: &Binding<'_>) -> Vec<u8> {
    let mut out = DOMAIN.to_vec();
    out.extend_from_slice(prefix);
    out.extend_from_slice(&binding.bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> Header {
        Header {
            run_id: "r".into(),
            round: 1,
            pending_key: "r:1".into(),
            pending_request: Json::Null,
            args_digest: "d".into(),
            expires_at_ms: now_ms() + 60_000,
            policy_epoch: 0,
        }
    }
    const B: Binding<'static> = Binding {
        audience: "aud",
        principal: "alice",
        tool: "t",
    };

    #[test]
    fn round_trips_and_rejects_tampering() {
        let c = Codec::for_tests();
        let d = [1u8; 32];
        let t = c.seal(&d, &B, &header(), b"snap").unwrap();
        let s = c.open(&t, &d, &B).unwrap();
        assert_eq!(s.snapshot.as_bytes(), b"snap");

        // Another principal, tool or build.
        let bob = Binding { principal: "bob", ..B };
        assert!(matches!(c.open(&t, &d, &bob), Err(OpenError::Integrity)));
        assert!(matches!(c.open(&t, &[2u8; 32], &B), Err(OpenError::OtherBuild)));

        // A flipped byte in the ciphertext.
        let mut raw = URL_SAFE_NO_PAD.decode(t.strip_prefix(PREFIX).unwrap()).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 1;
        let forged = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(raw));
        assert!(matches!(c.open(&forged, &d, &B), Err(OpenError::Integrity)));

        // Revocation by epoch.
        let mut c2 = Codec {
            keys: c.keys,
            policy_epoch: 1,
        };
        assert!(matches!(c2.open(&t, &d, &B), Err(OpenError::Revoked)));
        c2.policy_epoch = 0;
        assert!(c2.open(&t, &d, &B).is_ok());
    }

    #[test]
    fn rejects_authenticated_but_malformed_frames() {
        let c = Codec::for_tests();
        let d = [1u8; 32];
        let header_says_100_bytes = [&100u32.to_be_bytes()[..], b"{}"].concat();
        for frame in [&b""[..], b"\0\0", &header_says_100_bytes, b"\0\0\0\x02{x"] {
            let t = c.seal_plaintext(&d, &B, frame).unwrap();
            assert!(matches!(c.open(&t, &d, &B), Err(OpenError::Malformed)), "{frame:?}");
        }
    }

    #[test]
    #[cfg(unix)]
    fn unreadable_env_errors_without_echoing_the_value() {
        use std::os::unix::ffi::OsStringExt as _;
        let raw = std::ffi::OsString::from_vec(b"7:SECRETMARKER\xff".to_vec());
        let err = present(Err(std::env::VarError::NotUnicode(raw)), "LEARY_STATE_KEYS").unwrap_err();
        assert_eq!(format!("{err:#}"), "LEARY_STATE_KEYS must be valid UTF-8");
    }

    #[test]
    fn key_ids_are_unique() {
        let (k1, k2) = ("11".repeat(32), "22".repeat(32));
        let kids = |spec: &str| parse_keys(spec).map(|keys| keys.iter().map(|(kid, _)| *kid).collect::<Vec<_>>());
        assert_eq!(kids(&format!("2:{k2}, 1:{k1}")).unwrap(), [2, 1]);
        assert_eq!(
            kids(&format!("1:{k1},1:{k2}")).unwrap_err().to_string(),
            "LEARY_STATE_KEYS has key id 1 more than once"
        );
    }

    #[test]
    fn rejects_expired() {
        let c = Codec::for_tests();
        let d = [1u8; 32];
        let t = c
            .seal(
                &d,
                &B,
                &Header {
                    expires_at_ms: now_ms() - 1,
                    ..header()
                },
                b"",
            )
            .unwrap();
        assert!(matches!(c.open(&t, &d, &B), Err(OpenError::Expired)));
    }
}
