//! Constructs caller identities at the two transport trust boundaries.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Public};
use openssl::rsa::{Padding, Rsa};
use openssl::sign::Verifier;
use rmcp::model::{ClientJsonRpcMessage, GetExtensions, ServerJsonRpcMessage};
use rmcp::transport::{IntoTransport, Transport};
use rmcp::{RoleServer, ServiceExt};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::watch;
use url::Url;

use crate::server::Server;
use crate::state::now_ms;

const MAX_ID_BYTES: usize = 256;
const MAX_BEARER_BYTES: usize = 8 * 1024;
const MAX_JWKS_BYTES: usize = 64 * 1024;
const JWKS_TIMEOUT: Duration = Duration::from_secs(5);
const REFRESH_INTERVAL: Duration = Duration::from_mins(1);
const MAX_KEY_AGE: Duration = Duration::from_hours(1);
const SOFT_KEY_AGE: Duration = Duration::from_mins(4);
const LEEWAY_SECS: u64 = 60;

#[derive(Clone, Debug)]
pub struct Principal(Identity);

#[derive(Clone, Debug)]
enum Identity {
    Local,
    Oauth { iss: String, tenant: String, sub: String },
}

impl Principal {
    fn local() -> Self {
        Self(Identity::Local)
    }

    #[must_use]
    pub(crate) fn oauth_fields(&self) -> Option<(&str, &str, &str)> {
        match &self.0 {
            Identity::Local => None,
            Identity::Oauth { iss, tenant, sub } => Some((iss, tenant, sub)),
        }
    }
}

struct LocalTransport<T>(T);

impl<T: Transport<RoleServer>> Transport<RoleServer> for LocalTransport<T> {
    type Error = T::Error;

    fn send(&mut self, item: ServerJsonRpcMessage) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        self.0.send(item)
    }

    async fn receive(&mut self) -> Option<ClientJsonRpcMessage> {
        let mut message = self.0.receive().await?;
        if let ClientJsonRpcMessage::Request(request) = &mut message {
            let (mut parts, ()) = http::Request::new(()).into_parts();
            #[expect(clippy::disallowed_methods, reason = "stdio is the one production source of Local")]
            parts.extensions.insert(Principal::local());
            request.request.extensions_mut().insert(parts);
        }
        Some(message)
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.0.close()
    }
}

/// Serves the process's standard input and output with the local caller identity.
///
/// Arbitrary transports cannot acquire that identity through this entry point.
///
/// ```compile_fail
/// fn use_duplex(server: leary::server::Server, stream: tokio::io::DuplexStream) {
///     drop(leary::auth::serve_stdio(server, stream));
/// }
/// ```
pub async fn serve_stdio(server: Server) -> Result<()> {
    serve_local(server, rmcp::transport::stdio()).await
}

#[cfg(test)]
pub(crate) async fn serve_test_stdio(server: Server, stream: tokio::io::DuplexStream) -> Result<()> {
    serve_local(server, stream).await
}

async fn serve_local<T, E, A>(server: Server, transport: T) -> Result<()>
where
    T: IntoTransport<RoleServer, E, A>,
    E: std::error::Error + Send + Sync + 'static,
{
    server
        .serve(LocalTransport(transport.into_transport()))
        .await?
        .waiting()
        .await?;
    Ok(())
}

#[derive(Debug, Clone)]
pub(crate) struct Policy {
    pub(crate) resource: Url,
    pub(crate) issuer: String,
    pub(crate) tenant_claim: String,
    pub(crate) scopes: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AuthError {
    Invalid,
    InsufficientScope,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
enum Algorithm {
    #[serde(rename = "RS256")]
    Rsa,
    #[serde(rename = "ES256")]
    P256,
    #[serde(rename = "EdDSA")]
    Ed25519,
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: Algorithm,
    kid: String,
    typ: String,
    #[serde(flatten)]
    extensions: HashMap<String, Value>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    fn matches(&self, resource: &str) -> bool {
        match self {
            Self::One(audience) => audience == resource,
            Self::Many(audiences) => audiences.as_slice() == [resource],
        }
    }
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: Audience,
    exp: u64,
    #[serde(default, deserialize_with = "numeric_date")]
    nbf: Option<u64>,
    #[serde(rename = "iat")]
    _iat: u64,
    jti: String,
    client_id: String,
    scope: Option<String>,
    #[serde(flatten)]
    extra: HashMap<String, Value>,
}

impl Claims {
    fn string_claim(&self, name: &str) -> Option<&str> {
        match name {
            "iss" => Some(&self.iss),
            "sub" => Some(&self.sub),
            "jti" => Some(&self.jti),
            "client_id" => Some(&self.client_id),
            "scope" => self.scope.as_deref(),
            name => self.extra.get(name).and_then(Value::as_str),
        }
    }
}

fn numeric_date<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<u64>, D::Error> {
    u64::deserialize(deserializer).map(Some)
}

fn valid_id(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= MAX_ID_BYTES && !value.chars().any(char::is_control)
}

pub(crate) fn valid_scope(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| matches!(b, b'!' | b'#'..=b'[' | b']'..=b'~'))
}

#[derive(Debug, Clone)]
struct Key {
    algorithm: Algorithm,
    public: PKey<Public>,
}

impl Key {
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<bool> {
        let verified = match self.algorithm {
            Algorithm::Rsa => {
                let mut verifier = Verifier::new(MessageDigest::sha256(), &self.public)?;
                verifier.set_rsa_padding(Padding::PKCS1)?;
                verifier.verify_oneshot(signature, message)?
            }
            Algorithm::P256 => {
                ensure!(signature.len() == 64, "invalid ES256 signature");
                let (r, s) = signature.split_at_checked(32).context("invalid ES256 signature")?;
                // JWS encodes the two coordinates directly, while OpenSSL expects DER.
                let der =
                    EcdsaSig::from_private_components(BigNum::from_slice(r)?, BigNum::from_slice(s)?)?.to_der()?;
                Verifier::new(MessageDigest::sha256(), &self.public)?.verify_oneshot(&der, message)?
            }
            Algorithm::Ed25519 => Verifier::new_without_digest(&self.public)?.verify_oneshot(signature, message)?,
        };
        Ok(verified)
    }
}

#[derive(Deserialize)]
struct Jwk {
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    key_ops: Option<Vec<String>>,
    kty: String,
    crv: Option<String>,
    n: Option<String>,
    e: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

impl Jwk {
    fn public_key(&self) -> Result<Option<Key>> {
        if self.usage.as_deref().is_some_and(|usage| usage != "sig")
            || self.key_ops.as_ref().is_some_and(|ops| ops.as_slice() != ["verify"])
        {
            return Ok(None);
        }
        let (algorithm, name) = match (self.kty.as_str(), self.crv.as_deref()) {
            ("RSA", None) => (Algorithm::Rsa, "RS256"),
            ("EC", Some("P-256")) => (Algorithm::P256, "ES256"),
            ("OKP", Some("Ed25519")) => (Algorithm::Ed25519, "EdDSA"),
            _ => return Ok(None),
        };
        if self.alg.as_deref().is_some_and(|alg| alg != name) {
            return Ok(None);
        }
        let public = match algorithm {
            Algorithm::Rsa => {
                let n = BigNum::from_slice(&jwk_bytes(self.n.as_deref())?)?;
                let e = BigNum::from_slice(&jwk_bytes(self.e.as_deref())?)?;
                ensure!(
                    (2048..=8192).contains(&n.num_bits())
                        && n.is_odd()
                        && (17..=32).contains(&e.num_bits())
                        && e.is_odd(),
                    "invalid RSA key"
                );
                PKey::from_rsa(Rsa::from_public_components(n, e)?)?
            }
            Algorithm::P256 => {
                let x = jwk_bytes(self.x.as_deref())?;
                let y = jwk_bytes(self.y.as_deref())?;
                ensure!(x.len() == 32 && y.len() == 32, "invalid P-256 key");
                let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
                let mut encoded = vec![4];
                encoded.extend(x);
                encoded.extend(y);
                let mut context = BigNumContext::new()?;
                let point = EcPoint::from_bytes(&group, &encoded, &mut context)?;
                let key = EcKey::from_public_key(&group, &point)?;
                key.check_key()?;
                PKey::from_ec_key(key)?
            }
            Algorithm::Ed25519 => PKey::public_key_from_raw_bytes(&jwk_bytes(self.x.as_deref())?, Id::ED25519)?,
        };
        Ok(Some(Key { algorithm, public }))
    }
}

fn jwk_bytes(value: Option<&str>) -> Result<Vec<u8>> {
    Ok(URL_SAFE_NO_PAD.decode(value.context("missing key component")?)?)
}

type Keys = HashMap<String, Key>;

fn parse_keys(bytes: &[u8]) -> Result<Keys> {
    #[derive(Deserialize)]
    struct Jwks {
        keys: Vec<Value>,
    }

    ensure!(bytes.len() <= MAX_JWKS_BYTES, "JWKS too large");
    #[expect(
        clippy::disallowed_methods,
        reason = "this is the bounded JWKS parser for the pinned key source"
    )]
    let jwks: Jwks = serde_json::from_slice(bytes)?;
    let mut seen = HashSet::new();
    let mut keys = HashMap::new();
    for entry in jwks.keys {
        if let Some(kid) = entry.get("kid").and_then(Value::as_str).filter(|kid| valid_id(kid)) {
            let kid = kid.to_owned();
            ensure!(seen.insert(kid.clone()), "duplicate JWKS key ID");
            if let Ok(jwk) = serde_json::from_value::<Jwk>(entry)
                && let Ok(Some(key)) = jwk.public_key()
            {
                keys.insert(kid, key);
            }
        }
    }
    ensure!(!keys.is_empty(), "JWKS has no usable signing key");
    Ok(keys)
}

pub(crate) trait KeySource: Send + Sync + 'static {
    fn fetch(&self) -> impl Future<Output = Result<Vec<u8>>> + Send;
}

#[derive(Debug)]
pub(crate) struct RemoteKeys {
    uri: Url,
    client: reqwest::Client,
}

impl RemoteKeys {
    pub(crate) fn new(uri: Url) -> Result<Self> {
        let client = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(JWKS_TIMEOUT)
            .build()?;
        Ok(Self { uri, client })
    }
}

impl KeySource for RemoteKeys {
    async fn fetch(&self) -> Result<Vec<u8>> {
        let mut response = self.client.get(self.uri.clone()).send().await?;
        ensure!(response.status().is_success(), "JWKS endpoint rejected request");
        ensure!(
            response
                .content_length()
                .is_none_or(|n| n <= u64::try_from(MAX_JWKS_BYTES).unwrap_or(u64::MAX)),
            "JWKS too large"
        );

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(body.len() + chunk.len() <= MAX_JWKS_BYTES, "JWKS too large");
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}

#[derive(Debug)]
struct KeyCache {
    keys: Keys,
    loaded_at: Instant,
    last_refresh: Option<Instant>,
    refreshing: Option<watch::Receiver<()>>,
}

#[derive(Debug)]
pub(crate) struct Auth<S> {
    policy: Policy,
    source: S,
    cache: Mutex<KeyCache>,
}

impl<S: KeySource> Auth<S> {
    pub(crate) async fn new(policy: Policy, source: S) -> Result<Self> {
        let keys = parse_keys(&source.fetch().await?).context("invalid initial JWKS")?;
        let cache = Mutex::new(KeyCache {
            keys,
            loaded_at: Instant::now(),
            last_refresh: None,
            refreshing: None,
        });
        Ok(Self { policy, source, cache })
    }

    #[cfg(test)]
    pub(crate) fn source(&self) -> &S {
        &self.source
    }

    #[cfg(test)]
    pub(crate) fn age_keys(&self, age: Duration) {
        crate::lock(&self.cache).loaded_at = Instant::now().checked_sub(age).unwrap();
    }

    #[cfg(test)]
    pub(crate) fn age_refresh(&self) {
        crate::lock(&self.cache).last_refresh = Instant::now().checked_sub(REFRESH_INTERVAL);
    }

    async fn key(self: &Arc<Self>, kid: &str) -> Option<Key> {
        let mut refreshing = {
            let mut cache = crate::lock(&self.cache);
            if cache.loaded_at.elapsed() < MAX_KEY_AGE
                && let Some(key) = cache.keys.get(kid).cloned()
            {
                if cache.loaded_at.elapsed() >= SOFT_KEY_AGE {
                    self.refresh_if_due(&mut cache);
                }
                return Some(key);
            }
            self.refresh_if_due(&mut cache);
            cache.refreshing.clone()?
        };
        // The refresh runs through its own deadline even if the initiating client disconnects.
        // The sender closes once the cache has been updated or the fetch fails.
        let _closed = refreshing.changed().await;
        let cache = crate::lock(&self.cache);
        (cache.loaded_at.elapsed() < MAX_KEY_AGE)
            .then(|| cache.keys.get(kid).cloned())
            .flatten()
    }

    fn refresh_if_due(self: &Arc<Self>, cache: &mut KeyCache) {
        // The sender also closes if the spawned task unwinds before updating the cache.
        if cache.refreshing.as_ref().is_some_and(|done| done.has_changed().is_ok())
            || cache.last_refresh.is_some_and(|last| last.elapsed() < REFRESH_INTERVAL)
        {
            return;
        }
        let (done, receiver) = watch::channel(());
        cache.refreshing = Some(receiver);
        cache.last_refresh = Some(Instant::now());
        let auth = Arc::clone(self);
        tokio::spawn(async move {
            auth.refresh().await;
            drop(done);
        });
    }

    async fn refresh(&self) {
        let Ok(bytes) = self.source.fetch().await else {
            tracing::warn!("JWKS refresh fetch failed");
            return;
        };
        let Ok(keys) = parse_keys(&bytes) else {
            tracing::warn!("JWKS refresh parse failed");
            return;
        };
        let mut cache = crate::lock(&self.cache);
        cache.keys = keys;
        cache.loaded_at = Instant::now();
    }

    pub(crate) async fn authenticate(self: &Arc<Self>, authorization: &str) -> Result<Principal, AuthError> {
        let (scheme, token) = authorization.split_once(' ').ok_or(AuthError::Invalid)?;
        let token = token.trim_start_matches(' ');
        if !scheme.eq_ignore_ascii_case("Bearer") || token.len() > MAX_BEARER_BYTES {
            return Err(AuthError::Invalid);
        }
        let (signed, signature) = token.rsplit_once('.').ok_or(AuthError::Invalid)?;
        let (header, payload) = signed.split_once('.').ok_or(AuthError::Invalid)?;
        let header: JwtHeader = decode_json(header)?;
        if !["at+jwt", "application/at+jwt"]
            .iter()
            .any(|typ| header.typ.eq_ignore_ascii_case(typ))
            || !valid_id(&header.kid)
            || header.extensions.contains_key("crit")
            || header.extensions.contains_key("b64")
        {
            return Err(AuthError::Invalid);
        }
        let signature = URL_SAFE_NO_PAD.decode(signature).map_err(|_| AuthError::Invalid)?;
        let key = self.key(&header.kid).await.ok_or(AuthError::Invalid)?;
        if key.algorithm != header.alg || !key.verify(signed.as_bytes(), &signature).unwrap_or(false) {
            return Err(AuthError::Invalid);
        }

        let claims: Claims = decode_json(payload)?;
        let now = now_ms() / 1000;
        if claims.iss != self.policy.issuer
            || !claims.aud.matches(self.policy.resource.as_str())
            || now >= claims.exp.saturating_add(LEEWAY_SECS)
            || claims.nbf.is_some_and(|nbf| nbf > now.saturating_add(LEEWAY_SECS))
            || !valid_id(&claims.sub)
            || !valid_id(&claims.jti)
            || !valid_id(&claims.client_id)
        {
            return Err(AuthError::Invalid);
        }
        let tenant = claims
            .string_claim(&self.policy.tenant_claim)
            .filter(|tenant| valid_id(tenant))
            .ok_or(AuthError::Invalid)?
            .to_owned();
        let mut scopes = HashSet::new();
        if let Some(scope) = claims.scope.as_deref().filter(|scope| !scope.is_empty()) {
            for scope in scope.split(' ') {
                if !valid_scope(scope) {
                    return Err(AuthError::Invalid);
                }
                scopes.insert(scope);
            }
        }
        if !self.policy.scopes.iter().all(|scope| scopes.contains(scope.as_str())) {
            return Err(AuthError::InsufficientScope);
        }
        Ok(Principal(Identity::Oauth {
            iss: claims.iss,
            tenant,
            sub: claims.sub,
        }))
    }
}

fn decode_json<T: serde::de::DeserializeOwned>(part: &str) -> Result<T, AuthError> {
    let bytes = URL_SAFE_NO_PAD.decode(part).map_err(|_| AuthError::Invalid)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "this is the bounded JWT header and claims parser"
    )]
    serde_json::from_slice(&bytes).map_err(|_| AuthError::Invalid)
}

#[cfg(test)]
pub(crate) const TEST_LOCAL: Principal = Principal(Identity::Local);
