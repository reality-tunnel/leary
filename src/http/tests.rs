use std::io::{self, Write};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use openssl::ec::{EcGroup, EcKey, PointConversionForm};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::sign::Signer;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Notify;

use super::*;
use crate::state::{Codec, now_ms};

const RESOURCE: &str = "https://leary.example/mcp";
const ISSUER: &str = "https://issuer.example";
const STATE_KEYS: &str = "7:0101010101010101010101010101010101010101010101010101010101010101";
const ENV: [(&str, &str); 8] = [
    ("LEARY_STATE_KEYS", STATE_KEYS),
    ("LEARY_RESOURCE_URL", RESOURCE),
    ("LEARY_OAUTH_ISSUER", ISSUER),
    ("LEARY_JWKS_URI", "https://issuer.example/keys"),
    ("LEARY_TENANT_CLAIM", "tenant"),
    ("LEARY_REQUIRED_SCOPES", "mcp:read mcp:tools"),
    ("LEARY_HTTP_BIND", "127.0.0.1:8080"),
    ("LEARY_ALLOWED_ORIGINS", "https://client.example,https://[::1]"),
];

fn env(name: &str) -> Option<String> {
    ENV.iter()
        .find_map(|(key, value)| (*key == name).then(|| (*value).to_owned()))
}

fn tools_dir() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/dist/tools"))
}

#[derive(Debug)]
struct InjectedKeys {
    jwks: Vec<u8>,
    fetches: AtomicUsize,
    gate: Option<RefreshGate>,
}

#[derive(Debug, Default)]
struct RefreshGate {
    started: Notify,
    release: Notify,
    next: Mutex<RefreshOutcome>,
}

#[derive(Debug, Default)]
enum RefreshOutcome {
    #[default]
    Keys,
    Panic,
    FetchFailure,
    ParseFailure,
}

#[derive(Debug, Default)]
struct LogBytes(Mutex<Vec<u8>>);

impl Write for &LogBytes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        crate::lock(&self.0).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl KeySource for InjectedKeys {
    async fn fetch(&self) -> Result<Vec<u8>> {
        if self.fetches.fetch_add(1, Ordering::Relaxed) > 0
            && let Some(gate) = &self.gate
        {
            gate.started.notify_one();
            gate.release.notified().await;
            match std::mem::take(&mut *crate::lock(&gate.next)) {
                RefreshOutcome::Keys => {}
                RefreshOutcome::Panic => panic!("simulated refresh panic"),
                RefreshOutcome::FetchFailure => anyhow::bail!("test-only fetch detail"),
                RefreshOutcome::ParseFailure => return Ok(b"test-only invalid response body".to_vec()),
            }
        }
        Ok(self.jwks.clone())
    }
}

struct SigningKey {
    private: PKey<Private>,
    jwk: Value,
    alg: &'static str,
    kid: &'static str,
}

impl SigningKey {
    fn ed25519() -> Self {
        let private = PKey::generate_ed25519().unwrap();
        let public = URL_SAFE_NO_PAD.encode(private.raw_public_key().unwrap());
        let jwk = json!({ "kty": "OKP", "crv": "Ed25519", "x": public, "kid": "ed", "alg": "EdDSA" });
        Self {
            private,
            jwk,
            alg: "EdDSA",
            kid: "ed",
        }
    }

    fn rsa() -> Self {
        let rsa = Rsa::generate(2048).unwrap();
        let n = URL_SAFE_NO_PAD.encode(rsa.n().to_vec());
        let e = URL_SAFE_NO_PAD.encode(rsa.e().to_vec());
        let private = PKey::from_rsa(rsa).unwrap();
        let jwk = json!({ "kty": "RSA", "n": n, "e": e, "kid": "rsa", "alg": "RS256", "use": "sig" });
        Self {
            private,
            jwk,
            alg: "RS256",
            kid: "rsa",
        }
    }

    fn p256() -> Self {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = EcKey::generate(&group).unwrap();
        let point = ec
            .public_key()
            .to_bytes(
                &group,
                PointConversionForm::UNCOMPRESSED,
                &mut openssl::bn::BigNumContext::new().unwrap(),
            )
            .unwrap();
        let jwk = json!({
            "kty": "EC", "crv": "P-256", "kid": "ec", "alg": "ES256",
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]), "y": URL_SAFE_NO_PAD.encode(&point[33..]),
        });
        Self {
            private: PKey::from_ec_key(ec).unwrap(),
            jwk,
            alg: "ES256",
            kid: "ec",
        }
    }

    fn token(&self, claims: &Value) -> String {
        self.sign(&json!({ "alg": self.alg, "kid": self.kid, "typ": "at+jwt" }), claims)
    }

    fn sign(&self, header: &Value, claims: &Value) -> String {
        let payload = signing_input(header, claims);
        let sig = if self.alg == "EdDSA" {
            Signer::new_without_digest(&self.private)
                .unwrap()
                .sign_oneshot_to_vec(payload.as_bytes())
                .unwrap()
        } else {
            let mut signer = Signer::new(MessageDigest::sha256(), &self.private).unwrap();
            signer.sign_oneshot_to_vec(payload.as_bytes()).unwrap()
        };
        let sig = if self.alg == "ES256" {
            let parts = EcdsaSig::from_der(&sig).unwrap();
            [
                parts.r().to_vec_padded(32).unwrap(),
                parts.s().to_vec_padded(32).unwrap(),
            ]
            .concat()
        } else {
            sig
        };
        format!("{payload}.{}", URL_SAFE_NO_PAD.encode(sig))
    }
}

fn signing_input(header: &Value, claims: &Value) -> String {
    format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    )
}

fn claims(tenant: &str, sub: &str) -> Value {
    let now = now_ms() / 1000;
    json!({
        "iss": ISSUER, "aud": RESOURCE,
        "exp": now + 600, "iat": now, "jti": "access-1", "client_id": "test-client",
        "tenant": tenant, "sub": sub, "scope": "mcp:tools mcp:read",
    })
}

async fn setup(keys: &[&SigningKey]) -> Http<InjectedKeys> {
    setup_with_env(keys, |name| Ok(env(name))).await
}

async fn setup_with_env(keys: &[&SigningKey], get: impl Fn(&str) -> Result<Option<String>>) -> Http<InjectedKeys> {
    let (config, keys_spec) = Config::load(get).unwrap();
    let source = InjectedKeys {
        jwks: serde_json::to_vec(&json!({ "keys": keys.iter().map(|key| &key.jwk).collect::<Vec<_>>() })).unwrap(),
        fetches: AtomicUsize::new(0),
        gate: None,
    };
    Http::new(
        &config,
        Codec::from_required_keys(keys_spec).unwrap(),
        tools_dir(),
        source,
    )
    .await
    .unwrap()
}

fn list_message() -> Value {
    json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/list",
        "params": {"_meta": request_meta()}
    })
}

fn request_meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "leary-http-test", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {"elicitation": {"form": {}}}
    })
}

fn post(token: Option<&str>, message: &Value) -> Request<Full<Bytes>> {
    let method = message["method"].as_str().unwrap();
    let mut req = Request::post("/mcp")
        .header(HOST, "leary.example")
        .header(ORIGIN, "https://client.example")
        .header(CONTENT_TYPE, "application/json")
        .header("Accept", "application/json, text/event-stream")
        .header("Mcp-Protocol-Version", "2026-07-28")
        .header("Mcp-Method", method);
    if let Some(name) = message["params"]["name"].as_str() {
        req = req.header("Mcp-Name", name);
    }
    if let Some(token) = token {
        req = req.header(AUTHORIZATION, format!("Bearer {token}"));
    }
    req.body(Full::new(message.to_string().into())).unwrap()
}

async fn checked(http: &Http<InjectedKeys>, request: Request<Full<Bytes>>, status: StatusCode) -> HttpResponse {
    let response = http.handle(request).await;
    assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");
    if response.status() != status {
        let actual = response.status();
        let body = body(response).await;
        panic!("expected {status}, got {actual}: {}", String::from_utf8_lossy(&body));
    }
    response
}

fn decode_response(bytes: &[u8]) -> Value {
    #[expect(
        clippy::disallowed_methods,
        reason = "tests decode responses from the real transport"
    )]
    serde_json::from_slice(bytes).unwrap()
}

async fn body(response: HttpResponse) -> Bytes {
    response.into_body().collect().await.unwrap().to_bytes()
}

async fn unauthorized(http: &Http<InjectedKeys>, token: Option<&str>) {
    let response = checked(http, post(token, &list_message()), StatusCode::UNAUTHORIZED).await;
    let expected = "Bearer resource_metadata=\"https://leary.example/.well-known/oauth-protected-resource/mcp\"";
    let suffix = token.map_or("", |_| ", error=\"invalid_token\"");
    assert_eq!(
        response.headers().get(WWW_AUTHENTICATE).unwrap(),
        format!("{expected}{suffix}").as_str()
    );
    assert_eq!(body(response).await, "Unauthorized");
}

#[tokio::test]
async fn validates_bearer_signature_claims_and_scope() {
    let ed = SigningKey::ed25519();
    let rsa = SigningKey::rsa();
    let ec = SigningKey::p256();
    let http = setup(&[&ed, &rsa, &ec]).await;

    for key in [&ed, &rsa, &ec] {
        let token = key.token(&claims("demo", "ada"));
        let response = checked(&http, post(Some(&token), &list_message()), StatusCode::OK).await;
        let json: Value = decode_response(&body(response).await);
        assert_eq!(json["result"]["tools"][0]["name"], "delete_project");
    }
    let mut singleton_audience = claims("demo", "ada");
    singleton_audience["aud"] = json!([RESOURCE]);
    let media_type = ed.sign(
        &json!({ "alg": "EdDSA", "kid": "ed", "typ": "at+JWT" }),
        &singleton_audience,
    );
    drop(checked(&http, post(Some(&media_type), &list_message()), StatusCode::OK).await);

    unauthorized(&http, None).await;
    unauthorized(&http, Some("garbage")).await;
    unauthorized(&http, Some(&"a".repeat(8 * 1024 + 1))).await;

    let now = now_ms() / 1000;
    for (claim, invalid) in [
        ("iss", json!("https://another-issuer.example")),
        ("aud", json!(["https://leary.example/mcp/"])),
        ("aud", json!([RESOURCE, "https://other.example/mcp"])),
        ("exp", json!(now - 61)),
        ("nbf", json!(now + 120)),
        ("nbf", json!("tomorrow")),
        ("tenant", json!("")),
        ("tenant", json!("t".repeat(257))),
    ] {
        let mut invalid_claims = claims("demo", "ada");
        invalid_claims[claim] = invalid;
        unauthorized(&http, Some(&ed.token(&invalid_claims))).await;
    }
    for missing in ["exp", "tenant"] {
        let mut invalid_claims = claims("demo", "ada");
        invalid_claims.as_object_mut().unwrap().remove(missing);
        unauthorized(&http, Some(&ed.token(&invalid_claims))).await;
    }
    let wrong_typ = ed.sign(
        &json!({ "alg": "EdDSA", "kid": "ed", "typ": "JWT" }),
        &claims("demo", "ada"),
    );
    unauthorized(&http, Some(&wrong_typ)).await;

    let unsigned = signing_input(
        &json!({ "alg": "none", "kid": "ed", "typ": "at+jwt" }),
        &claims("demo", "ada"),
    );
    unauthorized(&http, Some(&format!("{unsigned}."))).await;

    let symmetric_key = PKey::hmac(b"test-only symmetric signing key").unwrap();
    let confusing = signing_input(
        &json!({ "alg": "HS256", "kid": "rsa", "typ": "at+jwt" }),
        &claims("demo", "ada"),
    );
    let sig = Signer::new(MessageDigest::sha256(), &symmetric_key)
        .unwrap()
        .sign_oneshot_to_vec(confusing.as_bytes())
        .unwrap();
    unauthorized(&http, Some(&format!("{confusing}.{}", URL_SAFE_NO_PAD.encode(sig)))).await;

    let mislabelled = ed.sign(
        &json!({ "alg": "RS256", "kid": "ed", "typ": "at+jwt" }),
        &claims("demo", "ada"),
    );
    unauthorized(&http, Some(&mislabelled)).await;

    let mut scope = claims("demo", "ada");
    scope["scope"] = json!("mcp:read");
    let response = checked(
        &http,
        post(Some(&ed.token(&scope)), &list_message()),
        StatusCode::FORBIDDEN,
    )
    .await;
    assert!(
        response
            .headers()
            .get(WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("error=\"insufficient_scope\"")
    );
    assert_eq!(body(response).await, "Forbidden");
}

#[tokio::test]
async fn configured_jwt_claim_must_be_a_string() {
    let key = SigningKey::ed25519();
    let mut singleton_audience = claims("ignored", "demo");
    singleton_audience["aud"] = json!([RESOURCE]);
    for (claim, expected) in [("sub", "demo"), ("aud", RESOURCE)] {
        let custom_tenant = setup_with_env(&[&key], |name| {
            if name == "LEARY_TENANT_CLAIM" {
                Ok(Some(claim.to_owned()))
            } else {
                Ok(env(name))
            }
        })
        .await;
        let token = key.token(&claims("ignored", "demo"));
        let principal = custom_tenant
            .auth
            .authenticate(&format!("Bearer {token}"))
            .await
            .unwrap();
        assert_eq!(principal.oauth_fields(), Some((ISSUER, expected, "demo")));
        if claim == "aud" {
            unauthorized(&custom_tenant, Some(&key.token(&singleton_audience))).await;
        }
    }
}

#[tokio::test]
async fn unknown_kids_share_one_refresh_per_minute() {
    let key = SigningKey::ed25519();
    let http = setup(&[&key]).await;
    for kid in ["rotated-one", "rotated-two", "rotated-three"] {
        let token = key.sign(
            &json!({ "alg": "EdDSA", "kid": kid, "typ": "at+jwt" }),
            &claims("demo", "ada"),
        );
        unauthorized(&http, Some(&token)).await;
    }
    assert_eq!(
        http.auth.source().fetches.load(Ordering::Relaxed),
        2,
        "initial load plus one refresh"
    );
}

#[tokio::test(start_paused = true)]
async fn concurrent_callers_share_key_refresh_after_expiry() {
    let key = SigningKey::ed25519();
    let (config, _) = Config::load(|name| Ok(env(name))).unwrap();
    let source = InjectedKeys {
        jwks: serde_json::to_vec(&json!({"keys": [key.jwk]})).unwrap(),
        fetches: AtomicUsize::new(0),
        gate: Some(RefreshGate::default()),
    };
    let auth = Arc::new(Auth::new(config.policy, source).await.unwrap());
    let barrier = auth.source().gate.as_ref().unwrap();
    let token = format!("Bearer {}", key.token(&claims("demo", "ada")));

    tokio::time::advance(Duration::from_mins(6)).await;
    *crate::lock(&barrier.next) = RefreshOutcome::Panic;
    let mut known_key = std::pin::pin!(auth.authenticate(&token));
    std::future::poll_fn(|cx| {
        assert!(matches!(known_key.as_mut().poll(cx), Poll::Ready(Ok(_))));
        Poll::Ready(())
    })
    .await;
    barrier.started.notified().await;

    tokio::time::advance(Duration::from_mins(54)).await;
    barrier.release.notify_one();
    assert_eq!(auth.authenticate(&token).await.unwrap_err(), AuthError::Invalid);
    assert_eq!(auth.source().fetches.load(Ordering::Relaxed), 2);

    let mut first = Box::pin(auth.authenticate(&token));
    let mut second = std::pin::pin!(auth.authenticate(&token));
    std::future::poll_fn(|cx| {
        assert!(first.as_mut().poll(cx).is_pending());
        assert!(second.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    barrier.started.notified().await;
    drop(first);
    barrier.release.notify_one();

    assert!(second.await.is_ok());
    assert!(auth.authenticate(&token).await.is_ok());
    assert_eq!(auth.source().fetches.load(Ordering::Relaxed), 3);

    let logs = Arc::new(LogBytes::default());
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_writer(Arc::clone(&logs))
        .finish();
    let _subscriber = tracing::subscriber::set_default(subscriber);
    tokio::time::advance(Duration::from_hours(1)).await;
    for failure in [RefreshOutcome::FetchFailure, RefreshOutcome::ParseFailure] {
        *crate::lock(&barrier.next) = failure;
        barrier.release.notify_one();
        assert_eq!(auth.authenticate(&token).await.unwrap_err(), AuthError::Invalid);
        tokio::time::advance(Duration::from_mins(1)).await;
    }
    let logs = crate::lock(&logs.0);
    let logs = std::str::from_utf8(&logs).unwrap();
    assert!(logs.contains("JWKS refresh fetch failed"));
    assert!(logs.contains("JWKS refresh parse failed"));
    assert!(!logs.contains("test-only"));
}

#[tokio::test]
async fn malformed_key_does_not_block_a_valid_sibling() {
    let key = SigningKey::ed25519();
    let (config, _) = Config::load(|name| Ok(env(name))).unwrap();
    let source = InjectedKeys {
        jwks: serde_json::to_vec(&json!({"keys": [{"kid": "malformed"}, key.jwk]})).unwrap(),
        fetches: AtomicUsize::new(0),
        gate: None,
    };
    let auth = Arc::new(Auth::new(config.policy, source).await.unwrap());
    let token = format!("Bearer {}", key.token(&claims("demo", "ada")));
    assert!(auth.authenticate(&token).await.is_ok());
}

#[tokio::test]
async fn initial_jwks_rejects_invalid_rsa_exponents() {
    let key = SigningKey::rsa();
    let (config, _) = Config::load(|name| Ok(env(name))).unwrap();
    for invalid in ["AA", "AQ", "Ag"] {
        let mut jwk = key.jwk.clone();
        jwk["e"] = json!(invalid);
        let source = InjectedKeys {
            jwks: serde_json::to_vec(&json!({"keys": [jwk]})).unwrap(),
            fetches: AtomicUsize::new(0),
            gate: None,
        };
        assert_eq!(
            Auth::new(config.policy.clone(), source).await.unwrap_err().to_string(),
            "invalid initial JWKS"
        );
    }
}

#[tokio::test]
async fn metadata_and_http_limits() {
    let key = SigningKey::ed25519();
    let http = setup(&[&key]).await;
    for path in [METADATA_ROOT, "/.well-known/oauth-protected-resource/mcp"] {
        let request = Request::get(path)
            .header(HOST, "leary.example")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let response = checked(&http, request, StatusCode::OK).await;
        let metadata: Value = decode_response(&body(response).await);
        assert_eq!(metadata["resource"], RESOURCE);
        assert_eq!(metadata["authorization_servers"], json!([ISSUER]));
        for (host, origin) in [
            ("evil.example", "https://client.example"),
            ("leary.example", "https://evil.example"),
        ] {
            let request = Request::get(path)
                .header(HOST, host)
                .header(ORIGIN, origin)
                .body(Full::new(Bytes::new()))
                .unwrap();
            drop(checked(&http, request, StatusCode::FORBIDDEN).await);
        }
    }
    let unknown_key = key.sign(
        &json!({ "alg": "EdDSA", "kid": "rotated", "typ": "at+jwt" }),
        &claims("demo", "ada"),
    );
    for (name, value) in [
        (HOST, "evil.example"),
        (HOST, "leary.example:444"),
        (ORIGIN, "https://evil.example"),
        (ORIGIN, "https://client.example:444"),
        (ORIGIN, "https://client.example/path"),
    ] {
        let mut request = post(Some(&unknown_key), &list_message());
        request.headers_mut().insert(name, HeaderValue::from_static(value));
        drop(checked(&http, request, StatusCode::FORBIDDEN).await);
        assert_eq!(http.auth.source().fetches.load(Ordering::Relaxed), 1);
    }
    let token = key.token(&claims("demo", "ada"));
    let mut malformed_host = post(Some(&token), &list_message());
    malformed_host
        .headers_mut()
        .insert(HOST, HeaderValue::from_static("user@leary.example:443"));
    drop(checked(&http, malformed_host, StatusCode::BAD_REQUEST).await);
    let mut ipv6_origin = post(Some(&token), &list_message());
    ipv6_origin
        .headers_mut()
        .insert(ORIGIN, HeaderValue::from_static("https://[::1]"));
    drop(checked(&http, ipv6_origin, StatusCode::OK).await);
    let (parts, _) = post(Some(&token), &list_message()).into_parts();
    let oversized = Request::from_parts(parts, Full::new(Bytes::from(vec![b' '; BODY_LIMIT + 1])));
    drop(checked(&http, oversized, StatusCode::PAYLOAD_TOO_LARGE).await);
}

#[tokio::test]
async fn optional_empty_origin_allowlist_allows_native_requests() {
    let key = SigningKey::ed25519();
    let token = key.token(&claims("demo", "ada"));
    for origins in [None, Some("")] {
        let http = setup_with_env(&[&key], |name| {
            if name == "LEARY_ALLOWED_ORIGINS" {
                Ok(origins.map(str::to_owned))
            } else {
                Ok(env(name))
            }
        })
        .await;
        let mut request = post(Some(&token), &list_message());
        drop(checked(&http, request.clone(), StatusCode::FORBIDDEN).await);
        request.headers_mut().remove(ORIGIN);
        drop(checked(&http, request, StatusCode::OK).await);
    }
}

#[tokio::test]
async fn idle_listener_keeps_connection_permits_available() {
    let key = SigningKey::ed25519();
    let http = Arc::new(setup(&[&key]).await);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let connections = Arc::new(Semaphore::new(1));
    let mut server = std::pin::pin!(http.serve_listener(listener, &connections));
    std::future::poll_fn(|cx| {
        assert!(server.as_mut().poll(cx).is_pending());
        assert_eq!(connections.available_permits(), 1);
        Poll::Ready(())
    })
    .await;
}

#[test]
fn validates_startup_configuration() {
    for (missing, _) in ENV.into_iter().filter(|(name, _)| *name != "LEARY_ALLOWED_ORIGINS") {
        let Err(error) = Config::load(|name| if name == missing { Ok(None) } else { Ok(env(name)) }) else {
            panic!("accepted missing {missing}");
        };
        assert!(error.to_string().starts_with(missing));
    }
    for (name, invalid) in [
        ("LEARY_ALLOWED_ORIGINS", "https://client.example,"),
        ("LEARY_ALLOWED_ORIGINS", "https://client.example/path"),
        ("LEARY_ALLOWED_ORIGINS", "https://client.example/app/.."),
        ("LEARY_TENANT_CLAIM", "tenant name"),
    ] {
        let Err(error) = Config::load(|key| {
            if key == name {
                Ok(Some(invalid.to_owned()))
            } else {
                Ok(env(key))
            }
        }) else {
            panic!("accepted malformed {name}");
        };
        assert!(error.to_string().starts_with(name));
    }
    let (config, _) = Config::load(|key| {
        if key == "LEARY_TENANT_CLAIM" {
            Ok(Some("profile".to_owned()))
        } else {
            Ok(env(key))
        }
    })
    .unwrap();
    assert_eq!(config.policy.tenant_claim, "profile");
}

fn tool_message(owner: &str) -> Value {
    json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "delete_project", "arguments": {"owner": owner}, "_meta": request_meta()}
    })
}

fn retry_message(previous: &Value, answer: &Value) -> Value {
    let (key, _) = previous["result"]["inputRequests"]
        .as_object()
        .unwrap()
        .iter()
        .next()
        .unwrap();
    let mut message = tool_message("ada");
    message["params"]["requestState"] = previous["result"]["requestState"].clone();
    message["params"]["inputResponses"] = json!({ (key): {"action": "accept", "content": answer} });
    message
}

async fn rpc(http: &Http<InjectedKeys>, token: &str, request: &Value) -> Value {
    let response = checked(http, post(Some(token), request), StatusCode::OK).await;
    decode_response(&body(response).await)
}

#[tokio::test]
async fn mrtr_binds_every_round_to_the_verified_caller() {
    let key = SigningKey::ed25519();
    let http = setup(&[&key]).await;
    let token = key.token(&claims("demo", "ada"));
    let first = rpc(&http, &token, &tool_message("ada")).await;
    let pick = retry_message(&first, &json!({"project": "gemini"}));

    for (tenant, subject) in [("different", "ada"), ("demo", "grace")] {
        let other_token = key.token(&claims(tenant, subject));
        let rejected = rpc(&http, &other_token, &pick).await;
        assert_eq!(rejected["error"]["message"], "invalid requestState");
    }

    let other_owner = key.token(&claims("demo", "grace"));
    let forbidden = rpc(&http, &other_owner, &tool_message("ada")).await;
    assert_eq!(forbidden["result"]["isError"], true);
    assert!(forbidden["result"].get("inputRequests").is_none());
    let other_tenant = key.token(&claims("different", "ada"));
    let forbidden = rpc(&http, &other_tenant, &tool_message("ada")).await;
    assert_eq!(forbidden["result"]["isError"], true);
    assert!(forbidden["result"].get("inputRequests").is_none());

    let caps = Arc::new(crate::caps::Caps::demo());
    let direct_delete = r#"
        const __leary_tool = {default: {__run: async () => ({
            _tag: "Success", value: await __leary_call("projects.delete", ["ada", "gemini"])
        })}};
    "#;
    let mut run_direct_delete = Vec::new();
    for caller in [&token, &other_owner] {
        let principal = http.auth.authenticate(&format!("Bearer {caller}")).await.unwrap();
        run_direct_delete.push(
            crate::sandbox::start(
                direct_delete.into(),
                Value::Null,
                "direct-delete".into(),
                Arc::clone(&caps),
                principal,
            )
            .await
            .unwrap(),
        );
    }
    assert!(matches!(
        run_direct_delete.first(),
        Some(crate::sandbox::Step::Done(Ok(_)))
    ));
    let Some(crate::sandbox::Step::Done(Err(error))) = run_direct_delete.get(1) else {
        panic!("capability returned a cached delete to another owner");
    };
    assert!(error.message.contains("project access denied"));
    assert_eq!(caps.projects_of("ada"), ["apollo", "mercury"]);

    let local = crate::server_with_binding(
        tools_dir(),
        Codec::from_required_keys(STATE_KEYS.to_owned()).unwrap(),
        RESOURCE.into(),
    )
    .unwrap();
    let (input, transport) = tokio::io::duplex(512 * 1024);
    let local = tokio::spawn(crate::auth::serve_test_stdio(local, transport));
    let mut input = BufReader::new(input);
    let discover = json!({
        "jsonrpc": "2.0", "id": 0, "method": "server/discover", "params": {"_meta": request_meta()}
    });
    input.write_all(format!("{discover}\n").as_bytes()).await.unwrap();
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(5), input.read_line(&mut line))
        .await
        .expect("stdio response arrived")
        .unwrap();
    let discovered: Value = decode_response(line.as_bytes());
    assert_eq!(discovered["result"]["supportedVersions"], json!(["2026-07-28"]));
    line.clear();

    input
        .write_all(format!("{}\n", tool_message("ada")).as_bytes())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), input.read_line(&mut line))
        .await
        .expect("stdio response arrived")
        .unwrap();
    let stdio: Value = decode_response(line.as_bytes());
    assert!(stdio["result"]["requestState"].is_string(), "{stdio}");
    let rejected = rpc(&http, &token, &retry_message(&stdio, &json!({"project": "gemini"}))).await;
    assert_eq!(rejected["error"]["message"], "invalid requestState");
    drop(input);
    tokio::time::timeout(Duration::from_secs(5), local)
        .await
        .expect("stdio closed after EOF")
        .unwrap()
        .unwrap();

    let second = rpc(&http, &token, &pick).await;
    let confirm = retry_message(&second, &json!({"confirm": true}));
    let done = rpc(&http, &token, &confirm).await;
    assert_eq!(
        done["result"]["structuredContent"],
        json!({"deleted": "gemini", "owner": "ada"})
    );
    assert_eq!(rpc(&http, &token, &confirm).await, done);
}
