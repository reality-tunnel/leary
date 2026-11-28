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
//! Single use across replicas is the replay guard's job (`guard`), not this module's.

use std::io::{self, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, Generate, Key, KeyInit, Payload};
use hmac::{Hmac, Mac};
use rmcp::model::{CallToolResponse, CallToolResult, CreateTaskResult, InputRequiredResult};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use sha2::Sha256;

use crate::guard::{GuardError, RoundKey};

/// The cipher for continuations and cached replay responses. This alias must stay private to preserve the Clippy
/// type ban (`just lint` checks).
#[expect(
    clippy::disallowed_types,
    reason = "this module owns continuation and replay response crypto"
)]
type Cipher = chacha20poly1305::XChaCha20Poly1305;

const PREFIX: &str = "lry1.";
const DOMAIN: &[u8] = b"leary/request-state/v1\0";
const REPLAY_DOMAIN: &[u8] = b"leary/replay-guard/v1\0";
// A response may include another requestState plus the next question.
const MAX_RESPONSE: usize = 512 * 1024;
const REPLAY_PREFIX_LEN: usize = 1 + NONCE_LEN;
pub(crate) const MAX_SEALED_RESPONSE: usize = MAX_RESPONSE + REPLAY_PREFIX_LEN + 16;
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
    replay_mac: Hmac<Sha256>,
}

impl Sealed {
    // Use the key that opened this continuation so a retry still matches after the active key rotates.
    pub(crate) fn answer_digest(&self, key: &RoundKey, canonical_answer: &[u8]) -> String {
        let mut mac = self.replay_mac.clone();
        mac.update(&round_binding(key));
        mac.update(canonical_answer);
        hex::encode(mac.finalize().into_bytes())
    }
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

struct StateKey {
    id: u8,
    cipher: Cipher,
    replay_mac: Hmac<Sha256>,
}

impl StateKey {
    fn new(id: u8, key: &Key<Cipher>) -> Result<Self> {
        let mut derivation = Hmac::<Sha256>::new_from_slice(key.as_slice()).context("invalid state key")?;
        derivation.update(b"leary/replay-answer-key/v1");
        let replay_mac =
            Hmac::<Sha256>::new_from_slice(&derivation.finalize().into_bytes()).context("invalid replay key")?;
        Ok(Self {
            id,
            cipher: Cipher::new(key),
            replay_mac,
        })
    }
}

pub struct Codec {
    /// The first key seals; all open. Keep a retired key until its tokens have expired (15 minutes).
    keys: Vec<StateKey>,
    /// Tokens sealed under an older epoch are refused: bump it to revoke every continuation at once.
    pub policy_epoch: u64,
}

impl std::fmt::Debug for Codec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kids: Vec<u8> = self.keys.iter().map(|key| key.id).collect();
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
            spec.split(',')
                .map(|entry| {
                    let (kid, hex_key) = entry.trim().split_once(':').context("key entries are kid:hex")?;
                    let kid: u8 = kid.parse().context("kid must be 0-255")?;
                    let bytes = hex::decode(hex_key).context("key must be hex")?;
                    let key =
                        Key::<Cipher>::try_from(bytes.as_slice()).map_err(|_| anyhow!("key {kid} must be 32 bytes"))?;
                    StateKey::new(kid, &key)
                })
                .collect::<Result<Vec<_>>>()?
        } else {
            tracing::warn!("LEARY_STATE_KEYS unset: using a random key, so continuations die with this process");
            vec![StateKey::new(0, &Key::<Cipher>::generate())?]
        };
        if keys.is_empty() {
            bail!("LEARY_STATE_KEYS is empty");
        }
        Ok(Self { keys, policy_epoch })
    }

    #[cfg(test)]
    #[must_use]
    pub fn for_tests() -> Self {
        Self {
            keys: vec![StateKey::new(7, &Key::<Cipher>::generate()).unwrap()],
            policy_epoch: 0,
        }
    }

    pub(crate) fn seal_response(
        &self,
        key: &RoundKey,
        answer_digest: &str,
        response: &CallToolResponse,
    ) -> Result<Option<Vec<u8>>, GuardError> {
        let Some(plaintext) = encode_response(response)? else {
            return Ok(None);
        };
        let StateKey { id, cipher, .. } = self.keys.first().ok_or(GuardError::Response)?;
        let nonce = chacha20poly1305::XNonce::generate();
        let mut sealed = vec![*id];
        sealed.extend_from_slice(&nonce);
        #[expect(clippy::disallowed_methods, reason = "replay responses are sealed only by the codec")]
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &plaintext,
                    aad: &replay_aad(&sealed, key, answer_digest),
                },
            )
            .map_err(|_| GuardError::Response)?;
        sealed.extend_from_slice(&ciphertext);
        Ok(Some(sealed))
    }

    pub(crate) fn open_response(
        &self,
        key: &RoundKey,
        answer_digest: &str,
        sealed: &[u8],
    ) -> Result<CallToolResponse, GuardError> {
        if sealed.len() > MAX_SEALED_RESPONSE {
            return Err(GuardError::Response);
        }
        let (prefix, ciphertext) = sealed.split_at_checked(REPLAY_PREFIX_LEN).ok_or(GuardError::Response)?;
        let (&kid, nonce) = prefix.split_first().ok_or(GuardError::Response)?;
        let nonce = chacha20poly1305::XNonce::try_from(nonce).map_err(|_| GuardError::Response)?;
        let StateKey { cipher, .. } = self.keys.iter().find(|key| key.id == kid).ok_or(GuardError::Response)?;
        #[expect(clippy::disallowed_methods, reason = "replay responses are opened only by the codec")]
        let plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: &replay_aad(prefix, key, answer_digest),
                },
            )
            .map_err(|_| GuardError::Response)?;
        decode_response(&plaintext)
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
        let StateKey { id, cipher, .. } = self.keys.first().context("no sealing key")?;
        let nonce = chacha20poly1305::XNonce::generate();

        let mut prefix = Vec::with_capacity(1 + DIGEST_LEN + NONCE_LEN);
        prefix.push(*id);
        prefix.extend_from_slice(exec_digest);
        prefix.extend_from_slice(&nonce);

        let aad = aad(&prefix, binding);
        #[expect(clippy::disallowed_methods, reason = "the codec seals continuation frames here")]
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
        let StateKey { cipher, replay_mac, .. } = self
            .keys
            .iter()
            .find(|key| key.id == kid)
            .ok_or(OpenError::UnknownKey)?;
        // The digest is authenticated as part of the AAD below; checking it first only gives a clearer error.
        if digest != exec_digest {
            return Err(OpenError::OtherBuild);
        }
        let nonce = chacha20poly1305::XNonce::try_from(nonce).map_err(|_| OpenError::Malformed)?;
        #[expect(clippy::disallowed_methods, reason = "the codec verifies continuation frames here")]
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
            replay_mac: replay_mac.clone(),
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

fn aad(prefix: &[u8], binding: &Binding<'_>) -> Vec<u8> {
    let mut out = DOMAIN.to_vec();
    out.extend_from_slice(prefix);
    out.extend_from_slice(&binding.bytes());
    out
}

fn round_binding(key: &RoundKey) -> Vec<u8> {
    let mut out = key.round.to_be_bytes().to_vec();
    for part in [key.audience.as_str(), &key.run_id] {
        out.extend_from_slice(&u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
        out.extend_from_slice(part.as_bytes());
    }
    out
}

fn replay_aad(prefix: &[u8], key: &RoundKey, answer_digest: &str) -> Vec<u8> {
    let mut out = REPLAY_DOMAIN.to_vec();
    out.extend_from_slice(prefix);
    out.extend_from_slice(&round_binding(key));
    out.extend_from_slice(answer_digest.as_bytes());
    out
}

// Write directly into a capped buffer so sizing the response cannot allocate another large copy (S6).
struct ResponseBuffer {
    bytes: Vec<u8>,
    overflow: bool,
}

impl Write for ResponseBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_RESPONSE - self.bytes.len() {
            self.overflow = true;
            return Err(io::Error::other("replay response exceeds cache limit"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn encode_response(response: &CallToolResponse) -> Result<Option<Vec<u8>>, GuardError> {
    // rmcp's CallToolResponse is not Serde-enabled. Keep an explicit discriminator for the wire payload.
    fn serialize(tag: u8, value: &impl Serialize) -> (ResponseBuffer, serde_json::Result<()>) {
        let mut out = ResponseBuffer {
            bytes: vec![tag],
            overflow: false,
        };
        let result = serde_json::to_writer(&mut out, value);
        (out, result)
    }
    let (out, result) = match response {
        CallToolResponse::Complete(result) => serialize(0, result),
        CallToolResponse::InputRequired(result) => serialize(1, result),
        CallToolResponse::Task(result) => serialize(2, result),
        _ => return Err(GuardError::Response),
    };
    if out.overflow {
        return Ok(None);
    }
    result.map_err(|_| GuardError::Response)?;
    Ok(Some(out.bytes))
}

pub(crate) fn decode_response(bytes: &[u8]) -> Result<CallToolResponse, GuardError> {
    let (&tag, json) = bytes.split_first().ok_or(GuardError::Response)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "decode only locally encoded or AEAD-verified replay responses"
    )]
    match tag {
        0 => serde_json::from_slice::<CallToolResult>(json).map(CallToolResponse::Complete),
        1 => serde_json::from_slice::<InputRequiredResult>(json).map(CallToolResponse::InputRequired),
        2 => serde_json::from_slice::<CreateTaskResult>(json).map(CallToolResponse::Task),
        _ => return Err(GuardError::Response),
    }
    .map_err(|_| GuardError::Response)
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
    fn replay_answer_digest_uses_the_continuation_key_across_rotation() {
        let mut codec = Codec::for_tests();
        let header = header();
        let token = codec.seal(&[1; 32], &B, &header, b"snap").unwrap();
        let opened = codec.open(&token, &[1; 32], &B).unwrap();
        let key = RoundKey {
            audience: B.audience.into(),
            run_id: header.run_id,
            round: header.round,
        };
        let answer = b"true";
        let digest = opened.answer_digest(&key, answer);

        codec
            .keys
            .insert(0, StateKey::new(8, &Key::<Cipher>::generate()).unwrap());
        let retried = codec.open(&token, &[1; 32], &B).unwrap();
        assert_eq!(retried.answer_digest(&key, answer), digest);
        assert_ne!(retried.answer_digest(&key, b"false"), digest);
        assert_ne!(retried.answer_digest(&RoundKey { round: 2, ..key }, answer), digest);
        assert_ne!(hex::encode(<Sha256 as sha2::Digest>::digest(answer)), digest);
    }

    #[test]
    fn replay_response_is_bound_to_its_round_and_answer() {
        let codec = Codec::for_tests();
        let key = RoundKey {
            audience: "a".into(),
            run_id: "id".into(),
            round: 1,
        };
        let response = CallToolResult::success(vec![]).into();
        let sealed = codec.seal_response(&key, "answer", &response).unwrap().unwrap();
        assert!(matches!(
            codec.open_response(&key, "answer", &sealed),
            Ok(CallToolResponse::Complete(_))
        ));
        assert!(matches!(
            codec.open_response(&key, "other", &sealed),
            Err(GuardError::Response)
        ));
        for changed in [
            RoundKey {
                audience: "b".into(),
                ..key.clone()
            },
            RoundKey {
                run_id: "other".into(),
                ..key.clone()
            },
            RoundKey { round: 2, ..key },
        ] {
            assert!(matches!(
                codec.open_response(&changed, "answer", &sealed),
                Err(GuardError::Response)
            ));
        }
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
