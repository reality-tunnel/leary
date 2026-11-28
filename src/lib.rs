//! leary: an MCP server whose tools are JavaScript bundles running in psychoscript, paused and resumed across
//! SEP-2322 (MRTR) round trips by sealing the VM snapshot into `requestState`.

pub mod caps;
pub mod guard;
pub mod sandbox;
pub mod server;
pub mod state;
pub mod tools;

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use anyhow::Result;

/// A server over the bundles in `tools_dir`, with keys from the environment and the in-memory replay guard.
#[expect(
    clippy::disallowed_methods,
    reason = "server configuration is read here and in Codec::from_env only"
)]
pub fn build_server(tools_dir: &Path) -> Result<server::Server> {
    let registry = tools::Registry::load(tools_dir, tools::exe_digest()?)?;
    Ok(server::Server {
        registry: Arc::new(registry),
        codec: Arc::new(state::Codec::from_env()?),
        guard: Arc::new(guard::InMemoryGuard::default()),
        caps: Arc::new(caps::Caps::demo()),
        audience: std::env::var("LEARY_AUDIENCE")
            .unwrap_or_else(|_| "leary".into())
            .into(),
    })
}

/// Locks a mutex. The only place `Mutex::lock` is called (see `clippy.toml`).
///
/// A poisoned lock is recovered rather than propagated: panics are denied crate-wide, and every critical section
/// here leaves its data consistent between statements, so a panic elsewhere can't leave it half-written.
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    #[expect(clippy::disallowed_methods, reason = "the one locking point")]
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
