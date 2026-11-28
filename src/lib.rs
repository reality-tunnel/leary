//! leary: an MCP server whose tools are JavaScript bundles running in psychoscript, paused and resumed across
//! SEP-2322 (MRTR) round trips by sealing the VM snapshot into `requestState`.

pub mod caps;
pub mod guard;
pub mod sandbox;
pub mod server;
pub mod state;
pub mod tools;

use std::path::Path;
use std::sync::Arc;

use anyhow::Result;

/// A server over the bundles in `tools_dir`, with keys from the environment and the in-memory replay guard.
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
