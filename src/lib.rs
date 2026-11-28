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

use anyhow::{Context, Result};

/// A stdio server over the bundles in `tools_dir`, with keys and replay storage configured at startup.
pub async fn build_server(tools_dir: &Path) -> Result<server::Server> {
    let tools_dir = tools_dir.to_owned();
    let registry =
        tokio::task::spawn_blocking(move || tools::Registry::load(&tools_dir, tools::exe_digest()?)).await??;
    #[expect(clippy::disallowed_methods, reason = "configuration is read only at startup")]
    let audience = std::env::var("LEARY_AUDIENCE").unwrap_or_else(|_| "leary".into());
    let codec = Arc::new(state::Codec::from_env()?);
    let guard = stdio_replay_guard(&codec).await?;
    Ok(server::Server {
        registry: Arc::new(registry),
        codec,
        guard,
        caps: Arc::new(caps::Caps::demo()),
        audience: audience.into(),
    })
}

async fn stdio_replay_guard(codec: &Arc<state::Codec>) -> Result<Arc<dyn guard::ReplayGuard>> {
    #[expect(clippy::disallowed_methods, reason = "configuration is read only at startup")]
    let url = std::env::var("LEARY_DATABASE_URL");
    match url {
        Ok(url) => Ok(Arc::new(
            guard::PgGuard::connect(&url, Arc::clone(codec))
                .await
                .context("connecting the replay guard using LEARY_DATABASE_URL")?,
        )),
        Err(std::env::VarError::NotPresent) => Ok(Arc::new(guard::InMemoryGuard::default())),
        Err(std::env::VarError::NotUnicode(_)) => anyhow::bail!("LEARY_DATABASE_URL must be valid Unicode"),
    }
}

/// Locks a mutex. The only place `Mutex::lock` is called (see `clippy.toml`).
///
/// A poisoned lock is recovered rather than propagated: panics are denied crate-wide, and every critical section
/// here leaves its data consistent between statements, so a panic elsewhere can't leave it half-written.
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    #[expect(clippy::disallowed_methods, reason = "the one locking point")]
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
