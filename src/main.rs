use std::path::PathBuf;

use anyhow::{Result, bail};
use rmcp::ServiceExt;

const USAGE: &str = "usage: leary serve [TOOLS_DIR]   run the MCP server over stdio (default dist/tools)
       leary check [TOOLS_DIR]   load every bundle in the VM and print its description
       leary codegen OUT_FILE    write the TS capability wrappers declared in src/caps.rs";

#[tokio::main]
async fn main() -> Result<()> {
    // stdout carries the protocol; logs go to stderr.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_else(|| "serve".into());
    let operand = args.next();
    let dir = PathBuf::from(operand.clone().unwrap_or_else(|| "dist/tools".into()));

    match command.as_str() {
        "serve" => {
            let server = leary::build_server(&dir)?;
            tracing::info!(tools = server.registry.tools.len(), "serving over stdio");
            server.serve(rmcp::transport::stdio()).await?.waiting().await?;
        }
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
        "codegen" => {
            let Some(out) = operand else { bail!("{USAGE}") };
            std::fs::write(out, leary::caps::typescript())?;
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
