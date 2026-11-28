//! The stateless Streamable HTTP resource server.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HOST, ORIGIN, WWW_AUTHENTICATE};
use http::uri::Authority;
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Bytes};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::{StreamableHttpServerConfig, StreamableHttpService};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use url::{Position, Url};

use crate::auth::{Auth, AuthError, KeySource, Policy, valid_scope};
use crate::server::Server;

const METADATA_ROOT: &str = "/.well-known/oauth-protected-resource";
const HEADER_LIMIT: usize = 16 * 1024;
const BODY_LIMIT: usize = 512 * 1024;
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONNECTIONS: usize = 128;
const MAX_REQUESTS: usize = 32;

pub(crate) type Admission = Arc<OwnedSemaphorePermit>;

type HttpResponse = Response<BoxBody<Bytes, Infallible>>;

pub(crate) struct Config {
    pub(crate) policy: Policy,
    pub(crate) jwks_uri: Url,
    pub(crate) bind_addr: SocketAddr,
    origins: Vec<String>,
}

impl Config {
    pub(crate) fn load(get: impl Fn(&str) -> Result<Option<String>>) -> Result<(Self, String)> {
        let required = |name: &str| {
            get(name)?
                .filter(|value| !value.trim().is_empty())
                .with_context(|| format!("{name} is required for serve-http"))
        };
        let state_keys = required("LEARY_STATE_KEYS")?;
        let raw_resource = required("LEARY_RESOURCE_URL")?;
        let resource = https_url(&raw_resource, "LEARY_RESOURCE_URL")?;
        ensure!(
            resource.as_str() == raw_resource
                && resource.query().is_none()
                && !resource.path().starts_with(METADATA_ROOT),
            "LEARY_RESOURCE_URL must be a canonical HTTPS MCP endpoint without a query"
        );
        let issuer = required("LEARY_OAUTH_ISSUER")?;
        ensure!(
            https_url(&issuer, "LEARY_OAUTH_ISSUER")?.query().is_none(),
            "LEARY_OAUTH_ISSUER must not contain a query"
        );
        let jwks_uri = https_url(&required("LEARY_JWKS_URI")?, "LEARY_JWKS_URI")?;
        let tenant_claim = required("LEARY_TENANT_CLAIM")?;
        ensure!(
            tenant_claim.len() <= 256 && !tenant_claim.chars().any(|c| c.is_whitespace() || c.is_control()),
            "LEARY_TENANT_CLAIM must be a claim name without whitespace or control characters"
        );

        let scopes: Vec<_> = required("LEARY_REQUIRED_SCOPES")?
            .split_ascii_whitespace()
            .map(str::to_owned)
            .collect();
        ensure!(
            !scopes.is_empty() && scopes.iter().all(|scope| valid_scope(scope)),
            "LEARY_REQUIRED_SCOPES must contain OAuth scope tokens"
        );
        let bind_addr = required("LEARY_HTTP_BIND")?
            .parse()
            .context("LEARY_HTTP_BIND must be a socket address")?;
        let origins = get("LEARY_ALLOWED_ORIGINS")?.filter(|value| !value.trim().is_empty());
        let origins = origins
            .iter()
            .flat_map(|value| value.split(','))
            .map(|origin| exact_origin(origin.trim()))
            .collect::<Result<Vec<_>>>()?;
        let policy = Policy {
            resource,
            issuer,
            tenant_claim,
            scopes,
        };
        Ok((
            Self {
                policy,
                jwks_uri,
                bind_addr,
                origins,
            },
            state_keys,
        ))
    }
}

fn https_url(value: &str, name: &str) -> Result<Url> {
    let url = Url::parse(value).with_context(|| format!("{name} must be an HTTPS URL"))?;
    ensure!(
        url.scheme() == "https"
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "{name} must be an HTTPS URL without credentials or a fragment"
    );
    Ok(url)
}

fn exact_origin(value: &str) -> Result<String> {
    let (scheme, authority) = value
        .split_once("://")
        .context("LEARY_ALLOWED_ORIGINS must contain HTTP(S) origins")?;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    // Check the supplied spelling before URL normalization can discard path segments.
    ensure!(
        (scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http"))
            && !authority.contains(['/', '\\', '@', '?', '#'])
            && !authority.ends_with(':')
            && !authority.chars().any(|c| c.is_whitespace() || c.is_control()),
        "LEARY_ALLOWED_ORIGINS must contain HTTP(S) origins"
    );
    let url = Url::parse(value).context("LEARY_ALLOWED_ORIGINS must contain comma-separated origins")?;
    let host = &url[Position::BeforeHost..Position::AfterHost];
    let port = url.port_or_known_default().context("origin requires a port")?;
    Ok(format!("{}://{host}:{port}", url.scheme()))
}

fn authority_port(authority: &Authority, default: u16) -> Option<u16> {
    if authority.as_str().contains(['@', '/', '\\', '?', '#']) {
        return None;
    }
    if authority.as_str() == authority.host() {
        Some(default)
    } else {
        authority.port_u16()
    }
}

fn origin_is_allowed(value: &HeaderValue, allowed: &[String]) -> bool {
    let Some((scheme, host)) = value.to_str().ok().and_then(|origin| origin.split_once("://")) else {
        return false;
    };
    let default = if scheme.eq_ignore_ascii_case("https") {
        443
    } else if scheme.eq_ignore_ascii_case("http") {
        80
    } else {
        return false;
    };
    // Parse only an authority so a path, userinfo (@), or query (?) accepted by rmcp's URI parser is rejected.
    let Ok(authority) = Authority::try_from(host) else {
        return false;
    };
    let Some(port) = authority_port(&authority, default) else {
        return false;
    };
    let origin = format!("{scheme}://{}:{port}", authority.host());
    allowed.iter().any(|allowed| allowed.eq_ignore_ascii_case(&origin))
}

pub(crate) struct Http<S> {
    auth: Arc<Auth<S>>,
    mcp: StreamableHttpService<Server, NeverSessionManager>,
    resource_path: String,
    resource_host: String,
    origins: Vec<String>,
    resource_port: u16,
    metadata_path: String,
    metadata: Bytes,
    challenge: HeaderValue,
    invalid_token_challenge: HeaderValue,
    scope_challenge: HeaderValue,
    requests: Arc<Semaphore>,
}

impl<S: KeySource> Http<S> {
    pub(crate) async fn new(
        config: &Config,
        codec: crate::state::Codec,
        tools: &std::path::Path,
        source: S,
    ) -> Result<Self> {
        let resource = &config.policy.resource;
        let authority = &resource[Position::BeforeHost..Position::AfterPort];
        let resource_path = resource.path().to_owned();
        let resource_port = resource.port().unwrap_or(443);
        let metadata_path = if resource_path == "/" {
            METADATA_ROOT.to_owned()
        } else {
            format!("{METADATA_ROOT}{resource_path}")
        };
        let metadata_url = format!("{}{metadata_path}", &resource[..Position::BeforePath]);
        let metadata = serde_json::to_vec(&json!({
            "resource": resource.as_str(),
            "authorization_servers": [&config.policy.issuer],
            "scopes_supported": config.policy.scopes,
            "bearer_methods_supported": ["header"],
        }))?;
        let challenge = format!("Bearer resource_metadata=\"{metadata_url}\"");
        let scope_challenge = format!(
            "{challenge}, error=\"insufficient_scope\", scope=\"{}\"",
            config.policy.scopes.join(" ")
        );
        let server = crate::server_with_binding(tools, codec, resource.as_str().into())?;
        let mcp = StreamableHttpService::new(
            move || Ok(server.clone()),
            Arc::new(NeverSessionManager::default()),
            StreamableHttpServerConfig::default()
                .with_legacy_session_mode(false)
                .with_stateless_protocol_metadata_required(true)
                .with_allowed_hosts([authority])
                .with_allowed_origins(config.origins.clone())
                .enforce_origin_validation()
                .with_max_request_body_bytes(BODY_LIMIT)
                .with_json_response(true),
        );
        let auth = Auth::new(config.policy.clone(), source).await?;
        Ok(Self {
            auth: Arc::new(auth),
            mcp,
            resource_path,
            resource_host: resource.host_str().context("resource requires a host")?.to_owned(),
            origins: config.origins.clone(),
            resource_port,
            metadata_path,
            metadata: metadata.into(),
            challenge: challenge.parse()?,
            invalid_token_challenge: format!("{challenge}, error=\"invalid_token\"").parse()?,
            scope_challenge: scope_challenge.parse()?,
            requests: Arc::new(Semaphore::new(MAX_REQUESTS)),
        })
    }

    async fn handle<B>(&self, mut request: Request<B>) -> HttpResponse
    where
        B: Body + Send + 'static,
        B::Error: std::fmt::Display,
    {
        let mut response = if let Ok(permit) = Arc::clone(&self.requests).try_acquire_owned() {
            request.extensions_mut().insert(Arc::new(permit));
            tokio::time::timeout(REQUEST_TIMEOUT, self.dispatch(request))
                .await
                .unwrap_or_else(|_| response(StatusCode::GATEWAY_TIMEOUT, "Request timed out"))
        } else {
            response(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable")
        };
        response
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }

    async fn dispatch<B>(&self, mut request: Request<B>) -> HttpResponse
    where
        B: Body + Send + 'static,
        B::Error: std::fmt::Display,
    {
        if let Err(status) = self.check_request_headers(&request) {
            return response(
                status,
                if status == StatusCode::FORBIDDEN {
                    "Forbidden"
                } else {
                    "Bad request"
                },
            );
        }
        let path = request.uri().path();
        if path == METADATA_ROOT || path == self.metadata_path {
            if request.method() != Method::GET {
                return response(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed");
            }
            let mut metadata = response(StatusCode::OK, self.metadata.clone());
            metadata
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            return metadata;
        }
        if path != self.resource_path {
            return response(StatusCode::NOT_FOUND, "Not found");
        }
        let headers = request.headers_mut();
        let bearer_present = headers.get_all(AUTHORIZATION).iter().any(|value| {
            value
                .as_bytes()
                .split(u8::is_ascii_whitespace)
                .next()
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case(b"Bearer"))
        });
        let caller = if headers.get_all(AUTHORIZATION).iter().count() == 1 {
            match headers
                .remove(AUTHORIZATION)
                .as_ref()
                .and_then(|value| value.to_str().ok())
            {
                Some(header) => self.auth.authenticate(header).await,
                None => Err(AuthError::Invalid),
            }
        } else {
            Err(AuthError::Invalid)
        };
        let principal = match caller {
            Ok(principal) => principal,
            Err(AuthError::Invalid) => {
                let mut denied = response(StatusCode::UNAUTHORIZED, "Unauthorized");
                let challenge = if bearer_present {
                    &self.invalid_token_challenge
                } else {
                    &self.challenge
                };
                denied.headers_mut().insert(WWW_AUTHENTICATE, challenge.clone());
                return denied;
            }
            Err(AuthError::InsufficientScope) => {
                let mut denied = response(StatusCode::FORBIDDEN, "Forbidden");
                denied
                    .headers_mut()
                    .insert(WWW_AUTHENTICATE, self.scope_challenge.clone());
                return denied;
            }
        };
        request.extensions_mut().insert(principal);
        self.mcp.handle(request).await
    }

    fn check_request_headers<B>(&self, request: &Request<B>) -> Result<(), StatusCode> {
        let headers = request.headers();
        if [HOST, ORIGIN]
            .iter()
            .any(|name| headers.get_all(name).iter().count() > 1)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let authority = headers.get(HOST).map_or_else(
            || request.uri().authority().cloned(),
            |host| Authority::try_from(host.as_bytes()).ok(),
        );
        let authority = authority.ok_or(StatusCode::BAD_REQUEST)?;
        let port = authority_port(&authority, 443).ok_or(StatusCode::BAD_REQUEST)?;
        if port != self.resource_port
            || !authority.host().eq_ignore_ascii_case(&self.resource_host)
            || headers
                .get(ORIGIN)
                .is_some_and(|origin| !origin_is_allowed(origin, &self.origins))
        {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(())
    }

    pub(crate) async fn serve(self, bind_addr: SocketAddr) -> Result<()> {
        let listener = TcpListener::bind(bind_addr).await?;
        let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        tracing::info!(%bind_addr, "serving MCP over HTTP");
        Arc::new(self).serve_listener(listener, &connections).await
    }

    async fn serve_listener(self: Arc<Self>, listener: TcpListener, connections: &Arc<Semaphore>) -> Result<()> {
        loop {
            let stream = match listener.accept().await {
                Ok((stream, _)) => stream,
                Err(error) => {
                    tracing::warn!(%error, "HTTP accept failed");
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "production listener backoff bounds transient accept retries"
                    )]
                    tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                    continue;
                }
            };
            let permit = Arc::clone(connections).acquire_owned().await?;
            let http = Arc::clone(&self);
            tokio::spawn(async move {
                let _permit = permit;
                let service = service_fn(|request| async { Ok::<_, Infallible>(http.handle(request).await) });
                let result = http1::Builder::new()
                    .max_header_size(HEADER_LIMIT)
                    .max_buf_size(HEADER_LIMIT)
                    .timer(TokioTimer::new())
                    .header_read_timeout(HEADER_TIMEOUT)
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
                if result.is_err() {
                    tracing::debug!("HTTP connection closed with a transport error");
                }
            });
        }
    }
}

fn response(status: StatusCode, body: impl Into<Bytes>) -> HttpResponse {
    let mut response = Response::new(Full::new(body.into()).boxed());
    *response.status_mut() = status;
    response
}

#[cfg(test)]
mod tests;
