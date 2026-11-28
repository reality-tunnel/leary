//! Host capabilities: everything a tool can do outside the VM. Each is reached as `Host.call("<path>", ...args)` from
//! the SDK, through the single `__leary_call` global.
//!
//! Rules every capability follows:
//! - Check arguments here; values from the VM are untrusted.
//! - A capability with side effects takes `call.key()` as its idempotency key, so a retried round can't repeat it.
//! - Recheck authorization here, on every call, not just when the tool started.
//!
//! The `projects.*` capabilities are an in-memory demo.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use psychoscript::{Call, Failure, HostResult, HostValue, Json};
use serde_json::json;

#[derive(Debug)]
pub struct Caps {
    projects: Mutex<BTreeMap<String, Vec<String>>>,
    /// Results of side-effecting calls by `call.key()`.
    effects: Mutex<HashMap<String, Json>>,
}

fn fail(kind: &str, message: impl Into<String>) -> HostValue {
    HostValue::Failure(Failure::new(kind, message.into()))
}

fn string_arg(args: &[Json], i: usize, name: &str) -> Result<String, HostValue> {
    args.get(i)
        .and_then(Json::as_str)
        .map(str::to_owned)
        .ok_or_else(|| fail("InvalidArgument", format!("{name} must be a string")))
}

impl Caps {
    #[must_use]
    pub fn demo() -> Self {
        let mut projects = BTreeMap::new();
        projects.insert(
            "ada".to_owned(),
            vec!["apollo".into(), "gemini".into(), "mercury".into()],
        );
        projects.insert("grace".to_owned(), vec![]);
        Self {
            projects: Mutex::new(projects),
            effects: Mutex::default(),
        }
    }

    pub fn invoke(&self, args: &[HostValue], call: &Call) -> HostResult {
        let path = args.first().and_then(HostValue::as_str).unwrap_or_default().to_owned();
        let args: Vec<Json> = match args.get(1).and_then(HostValue::to_json) {
            Some(Json::Array(a)) => a,
            _ => return Err(fail("InvalidArgument", "capability arguments must be an array")),
        };
        let value = match path.as_str() {
            "projects.list" => self.list(&args)?,
            "projects.delete" => self.delete(&args, &call.key())?,
            other => return Err(fail("UnknownCapability", format!("no capability named {other:?}"))),
        };
        Ok(HostValue::from_json(&value))
    }

    fn list(&self, args: &[Json]) -> Result<Json, HostValue> {
        let owner = string_arg(args, 0, "owner")?;
        let projects = crate::lock(&self.projects);
        Ok(json!(projects.get(&owner).cloned().unwrap_or_default()))
    }

    fn delete(&self, args: &[Json], idempotency_key: &str) -> Result<Json, HostValue> {
        if let Some(done) = crate::lock(&self.effects).get(idempotency_key) {
            return Ok(done.clone());
        }
        let owner = string_arg(args, 0, "owner")?;
        let name = string_arg(args, 1, "name")?;
        let mut projects = crate::lock(&self.projects);
        let list = projects
            .get_mut(&owner)
            .ok_or_else(|| fail("NotFound", format!("no owner {owner:?}")))?;
        let i = list
            .iter()
            .position(|p| *p == name)
            .ok_or_else(|| fail("NotFound", format!("{owner} has no project {name:?}")))?;
        let result = json!({ "deleted": name, "owner": owner });
        // Record first: if anything after this unwinds, a retry returns the result instead of re-running (A2).
        crate::lock(&self.effects).insert(idempotency_key.to_owned(), result.clone());
        list.remove(i);
        Ok(result)
    }

    pub fn projects_of(&self, owner: &str) -> Vec<String> {
        crate::lock(&self.projects).get(owner).cloned().unwrap_or_default()
    }
}
