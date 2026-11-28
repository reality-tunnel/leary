use std::path::PathBuf;

use anyhow::{Result, bail};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

const USAGE: &str = "usage: leary serve [TOOLS_DIR]   run the MCP server over stdio (default dist/tools)
       leary serve-http [TOOLS_DIR]   run Streamable HTTP with OAuth access tokens
       leary check [TOOLS_DIR]   load every bundle in the VM and print its description";

#[tokio::main]
async fn main() -> Result<()> {
    // stdout carries the protocol; logs go to stderr.
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::from_default_env())
        .with(tracing_subscriber::filter::filter_fn(|meta| {
            // rmcp's debug and trace events can include full protocol messages.
            let module = meta.target().split("::").next();
            !matches!(module, Some("rmcp" | "hyper" | "hyper_util" | "reqwest"))
                || *meta.level() <= tracing::Level::INFO
        }))
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
        .init();

    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_else(|| "serve".into());
    let dir = PathBuf::from(args.next().unwrap_or_else(|| "dist/tools".into()));

    match command.as_str() {
        "serve" => {
            let server = leary::build_server(&dir)?;
            tracing::info!(tools = server.registry.tools.len(), "serving over stdio");
            leary::auth::serve_stdio(server, rmcp::transport::stdio()).await?;
        }
        "serve-http" => leary::serve_http(&dir).await?,
        "check" => {
            let registry = leary::tools::Registry::load(&dir, leary::tools::exe_digest()?)?;
            if registry.tools.is_empty() {
                bail!("no tool bundles in {}", dir.display());
            }
            for t in registry.tools.values() {
                report(&format!(
                    "ok  {}  ({} bytes)  {}",
                    t.name,
                    t.bundle.len(),
                    t.description
                ));
            }
        }
        _ => bail!("{USAGE}"),
    }
    Ok(())
}

#[expect(
    clippy::print_stdout,
    clippy::disallowed_macros,
    reason = "`check` prints a report; it never runs alongside the stdio server"
)]
fn report(line: &str) {
    println!("{line}");
}
