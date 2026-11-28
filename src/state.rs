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
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, Generate, Key, KeyInit, Payload};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

const PREFIX: &str = "lry1.";
const DOMAIN: &[u8] = b"leary/request-state/v1\0";
const NONCE_LEN: usize = 24;
const DIGEST_LEN: usize = 32;
/// A sealed 256 KiB snapshot is about 342 KiB of base64; anything larger is refused before decoding.
pub const MAX_TOKEN_LEN: usize = 360 * 1024;
/// A continuation lives this long from the first suspension; later rounds don't extend it.
pub const CONTINUATION_TTL: Duration = Duration::from_secs(15 * 60);

/// Who and what a token is for. Checked as AEAD associated data, never stored in the token.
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
            out.extend_from_slice(&(part.len() as u32).to_be_bytes());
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

pub struct Sealed {
    pub header: Header,
    pub snapshot: Vec<u8>,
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
    keys: Vec<(u8, XChaCha20Poly1305)>,
    /// Tokens sealed under an older epoch are refused: bump it to revoke every continuation at once.
    pub policy_epoch: u64,
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

impl Codec {
    /// Keys from `LEARY_STATE_KEYS` (`kid:hex32bytes,kid:hex32bytes`, sealing key first), or a random key that
    /// dies with the process. Epoch from `LEARY_POLICY_EPOCH`.
    pub fn from_env() -> Result<Self> {
        let policy_epoch = match std::env::var("LEARY_POLICY_EPOCH") {
            Ok(v) => v.parse().context("LEARY_POLICY_EPOCH must be an integer")?,
            Err(_) => 0,
        };
        let keys = match std::env::var("LEARY_STATE_KEYS") {
            Ok(spec) => spec
                .split(',')
                .map(|entry| {
                    let (kid, hex_key) = entry.trim().split_once(':').context("key entries are kid:hex")?;
                    let kid: u8 = kid.parse().context("kid must be 0-255")?;
                    let bytes = hex::decode(hex_key).context("key must be hex")?;
                    let key = Key::<XChaCha20Poly1305>::try_from(bytes.as_slice())
                        .map_err(|_| anyhow!("key {kid} must be 32 bytes"))?;
                    Ok((kid, XChaCha20Poly1305::new(&key)))
                })
                .collect::<Result<Vec<_>>>()?,
            Err(_) => {
                tracing::warn!("LEARY_STATE_KEYS unset: using a random key, so continuations die with this process");
                vec![(0, XChaCha20Poly1305::new(&Key::<XChaCha20Poly1305>::generate()))]
            }
        };
        if keys.is_empty() {
            bail!("LEARY_STATE_KEYS is empty");
        }
        Ok(Self { keys, policy_epoch })
    }

    #[cfg(test)]
    pub fn for_tests() -> Self {
        Self {
            keys: vec![(7, XChaCha20Poly1305::new(&Key::<XChaCha20Poly1305>::generate()))],
            policy_epoch: 0,
        }
    }

    pub fn seal(
        &self,
        exec_digest: &[u8; DIGEST_LEN],
        binding: &Binding,
        header: &Header,
        snapshot: &[u8],
    ) -> Result<String> {
        let (kid, cipher) = &self.keys[0];
        let nonce = chacha20poly1305::XNonce::generate();

        let mut prefix = Vec::with_capacity(1 + DIGEST_LEN + NONCE_LEN);
        prefix.push(*kid);
        prefix.extend_from_slice(exec_digest);
        prefix.extend_from_slice(&nonce);

        let header_json = serde_json::to_vec(header)?;
        let mut plaintext = Vec::with_capacity(4 + header_json.len() + snapshot.len());
        plaintext.extend_from_slice(&(header_json.len() as u32).to_be_bytes());
        plaintext.extend_from_slice(&header_json);
        plaintext.extend_from_slice(snapshot);

        let aad = aad(&prefix, binding);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &plaintext,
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

    pub fn open(&self, token: &str, exec_digest: &[u8; DIGEST_LEN], binding: &Binding) -> Result<Sealed, OpenError> {
        if token.len() > MAX_TOKEN_LEN {
            return Err(OpenError::Malformed);
        }
        let raw = token.strip_prefix(PREFIX).ok_or(OpenError::Malformed)?;
        let raw = URL_SAFE_NO_PAD.decode(raw).map_err(|_| OpenError::Malformed)?;
        if raw.len() < 1 + DIGEST_LEN + NONCE_LEN + 16 {
            return Err(OpenError::Malformed);
        }
        let (prefix, ciphertext) = raw.split_at(1 + DIGEST_LEN + NONCE_LEN);
        let kid = prefix[0];
        let cipher = self
            .keys
            .iter()
            .find(|(k, _)| *k == kid)
            .map(|(_, c)| c)
            .ok_or(OpenError::UnknownKey)?;
        // The digest is authenticated as part of the AAD below; checking it first only gives a clearer error.
        if &prefix[1..1 + DIGEST_LEN] != exec_digest {
            return Err(OpenError::OtherBuild);
        }
        let nonce = chacha20poly1305::XNonce::try_from(&prefix[1 + DIGEST_LEN..]).map_err(|_| OpenError::Malformed)?;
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
        let header_len = u32::from_be_bytes(plaintext[..4].try_into().map_err(|_| OpenError::Malformed)?) as usize;
        let header_end = 4usize
            .checked_add(header_len)
            .filter(|e| *e <= plaintext.len())
            .ok_or(OpenError::Malformed)?;
        let header: Header = serde_json::from_slice(&plaintext[4..header_end]).map_err(|_| OpenError::Malformed)?;
        if now_ms() >= header.expires_at_ms {
            return Err(OpenError::Expired);
        }
        if header.policy_epoch < self.policy_epoch {
            return Err(OpenError::Revoked);
        }
        Ok(Sealed {
            header,
            snapshot: plaintext[header_end..].to_vec(),
        })
    }
}

fn aad(prefix: &[u8], binding: &Binding) -> Vec<u8> {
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
    const B: Binding = Binding {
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
        assert_eq!(s.snapshot, b"snap");

        // Another principal, tool or build.
        let bob = Binding { principal: "bob", ..B };
        assert!(matches!(c.open(&t, &d, &bob), Err(OpenError::Integrity)));
        assert!(matches!(c.open(&t, &[2u8; 32], &B), Err(OpenError::OtherBuild)));

        // A flipped byte in the ciphertext.
        let mut raw = URL_SAFE_NO_PAD.decode(&t[PREFIX.len()..]).unwrap();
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
