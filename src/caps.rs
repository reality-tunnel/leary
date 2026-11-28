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
    pub fn demo() -> Self {
        let mut projects = BTreeMap::new();
        projects.insert(
            "ada".to_string(),
            vec!["apollo".into(), "gemini".into(), "mercury".into()],
        );
        projects.insert("grace".to_string(), vec![]);
        Self {
            projects: Mutex::new(projects),
            effects: Mutex::default(),
        }
    }

    pub async fn invoke(&self, args: Vec<HostValue>, call: &Call) -> HostResult {
        let path = args.first().and_then(HostValue::as_str).unwrap_or_default().to_string();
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
        let projects = self.projects.lock().unwrap();
        Ok(json!(projects.get(&owner).cloned().unwrap_or_default()))
    }

    fn delete(&self, args: &[Json], idempotency_key: &str) -> Result<Json, HostValue> {
        if let Some(done) = self.effects.lock().unwrap().get(idempotency_key) {
            return Ok(done.clone());
        }
        let owner = string_arg(args, 0, "owner")?;
        let name = string_arg(args, 1, "name")?;
        let mut projects = self.projects.lock().unwrap();
        let list = projects
            .get_mut(&owner)
            .ok_or_else(|| fail("NotFound", format!("no owner {owner:?}")))?;
        let i = list
            .iter()
            .position(|p| *p == name)
            .ok_or_else(|| fail("NotFound", format!("{owner} has no project {name:?}")))?;
        list.remove(i);
        let result = json!({ "deleted": name, "owner": owner });
        self.effects
            .lock()
            .unwrap()
            .insert(idempotency_key.to_string(), result.clone());
        Ok(result)
    }

    pub fn projects_of(&self, owner: &str) -> Vec<String> {
        self.projects.lock().unwrap().get(owner).cloned().unwrap_or_default()
    }
}
