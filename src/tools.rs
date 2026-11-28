//! The tool registry: every bundle in the tools directory, described by running it in the VM.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

use crate::sandbox;

#[derive(Debug)]
pub struct ToolEntry {
    pub name: String,
    pub description: String,
    pub input_schema: serde_json::Map<String, Json>,
    pub validator: jsonschema::Validator,
    pub bundle: Arc<str>,
    /// What a continuation of this tool is pinned to: this server binary and this bundle. Any change to either makes
    /// in-flight continuations of the tool unusable (they fail closed with a "restart" error).
    pub exec_digest: [u8; 32],
}

#[derive(Debug)]
pub struct Registry {
    pub tools: BTreeMap<String, ToolEntry>,
}

/// SHA-256 of the running executable: covers the psychoscript build, host capabilities and this server's code.
pub fn exe_digest() -> Result<[u8; 32]> {
    let exe = std::env::current_exe().context("locating the server binary")?;
    let bytes = std::fs::read(&exe).with_context(|| format!("reading {}", exe.display()))?;
    Ok(Sha256::digest(bytes).into())
}

impl Registry {
    pub fn load(dir: &Path, exe_digest: [u8; 32]) -> Result<Self> {
        let mut tools = BTreeMap::new();
        let mut paths: Vec<_> = std::fs::read_dir(dir)
            .with_context(|| format!("reading {}", dir.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "js"))
            .collect();
        paths.sort();
        for path in paths {
            let entry = load_one(&path, exe_digest).with_context(|| format!("loading {}", path.display()))?;
            if tools.contains_key(&entry.name) {
                bail!("two bundles define a tool named {:?}", entry.name);
            }
            tools.insert(entry.name.clone(), entry);
        }
        Ok(Self { tools })
    }
}

fn load_one(path: &Path, exe_digest: [u8; 32]) -> Result<ToolEntry> {
    let bundle: Arc<str> = std::fs::read_to_string(path)?.into();
    let meta = sandbox::describe(&bundle)?;
    let name = meta
        .get("name")
        .and_then(Json::as_str)
        .context("the tool has no name")?
        .to_owned();
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        bail!("tool name {name:?} must be non-empty and use only letters, digits, _ and -");
    }
    let description = meta
        .get("description")
        .and_then(Json::as_str)
        .context("the tool has no description")?
        .to_owned();
    let input_schema = meta
        .get("inputSchema")
        .and_then(Json::as_object)
        .context("the tool has no input schema")?
        .clone();
    if input_schema.get("type") != Some(&Json::from("object")) {
        bail!("a tool's input schema must be an object schema");
    }
    let validator = jsonschema::validator_for(&Json::Object(input_schema.clone()))
        .map_err(|e| anyhow::anyhow!("invalid input schema: {e}"))?;

    let mut h = Sha256::new();
    h.update(exe_digest);
    h.update(Sha256::digest(bundle.as_bytes()));
    Ok(ToolEntry {
        name,
        description,
        input_schema,
        validator,
        bundle,
        exec_digest: h.finalize().into(),
    })
}
