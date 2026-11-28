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

use crate::auth::Principal;

/// All demo records belong to this tenant.
const DEMO_TENANT: &str = "demo";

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

    pub fn invoke(&self, principal: &Principal, args: &[HostValue], call: &Call) -> HostResult {
        let path = args.first().and_then(HostValue::as_str).unwrap_or_default().to_owned();
        let args: Vec<Json> = match args.get(1).and_then(HostValue::to_json) {
            Some(Json::Array(a)) => a,
            _ => return Err(fail("InvalidArgument", "capability arguments must be an array")),
        };
        let value = match path.as_str() {
            "projects.list" => self.list(principal, &args)?,
            "projects.delete" => self.delete(principal, &args, &call.key())?,
            other => return Err(fail("UnknownCapability", format!("no capability named {other:?}"))),
        };
        Ok(HostValue::from_json(&value))
    }

    fn list(&self, principal: &Principal, args: &[Json]) -> Result<Json, HostValue> {
        let owner = authorized_owner(principal, args)?;
        let projects = crate::lock(&self.projects);
        Ok(json!(projects.get(&owner).cloned().unwrap_or_default()))
    }

    fn delete(&self, principal: &Principal, args: &[Json], idempotency_key: &str) -> Result<Json, HostValue> {
        let owner = authorized_owner(principal, args)?;
        if let Some(done) = crate::lock(&self.effects).get(idempotency_key) {
            return Ok(done.clone());
        }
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

fn authorized_owner(principal: &Principal, args: &[Json]) -> Result<String, HostValue> {
    let owner = string_arg(args, 0, "owner")?;
    if principal
        .oauth_fields()
        .is_some_and(|(_, tenant, sub)| tenant != DEMO_TENANT || owner != sub)
    {
        return Err(fail("Forbidden", "project access denied"));
    }
    Ok(owner)
}
