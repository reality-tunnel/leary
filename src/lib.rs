//! leary: an MCP server whose tools are JavaScript bundles running in psychoscript, paused and resumed across
//! SEP-2322 (MRTR) round trips by sealing the VM snapshot into `requestState`.

pub mod auth;
pub mod caps;
pub mod guard;
mod http;
pub mod sandbox;
pub mod server;
pub mod state;
pub mod tools;

#[cfg(test)]
mod mrtr_tests;

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use anyhow::Result;

/// A server over the bundles in `tools_dir`, with keys from the environment and the in-memory replay guard.
pub fn build_server(tools_dir: &Path) -> Result<server::Server> {
    #[expect(clippy::disallowed_methods, reason = "configuration is read only at startup")]
    let audience = std::env::var("LEARY_AUDIENCE").unwrap_or_else(|_| "leary".into());
    server_with_binding(tools_dir, state::Codec::from_env()?, audience.into())
}

fn server_with_binding(tools_dir: &Path, codec: state::Codec, audience: Arc<str>) -> Result<server::Server> {
    let registry = tools::Registry::load(tools_dir, tools::exe_digest()?)?;
    Ok(server::Server {
        registry: Arc::new(registry),
        codec: Arc::new(codec),
        guard: Arc::new(guard::InMemoryGuard::default()),
        caps: Arc::new(caps::Caps::demo()),
        audience,
    })
}

/// Starts the authenticated Streamable HTTP transport with startup configuration.
pub async fn serve_http(tools_dir: &Path) -> Result<()> {
    #[expect(clippy::disallowed_methods, reason = "HTTP configuration is read only at startup")]
    let (config, keys) = http::Config::load(|name| match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => anyhow::bail!("{name} must be valid UTF-8"),
    })?;
    let codec = state::Codec::from_required_keys(keys)?;
    let source = auth::RemoteKeys::new(config.jwks_uri.clone())?;
    http::Http::new(&config, codec, tools_dir, source)
        .await?
        .serve(config.bind_addr)
        .await
}

/// Locks a mutex. The only place `Mutex::lock` is called (see `clippy.toml`).
///
/// A poisoned lock is recovered rather than propagated: panics are denied crate-wide, and every critical section
/// here leaves its data consistent between statements, so a panic elsewhere can't leave it half-written.
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    #[expect(clippy::disallowed_methods, reason = "the one locking point")]
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
