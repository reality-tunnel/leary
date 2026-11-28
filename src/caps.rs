//! Host capabilities: everything a tool can do outside the VM, reached through the single `__leary_call` global.
//!
//! Each capability is declared once, here, as a [`Capability`]: its path, argument and result types, typed failures,
//! and whether it has side effects. The rest follows from that declaration:
//! - The TS wrappers tools call (`tools/services/capabilities.ts`) are generated from it by `just codegen`, and a test
//!   fails when the checked-in file is stale. Tools can't call a capability any other way (the build's lint).
//! - Arguments from the VM are untrusted (S1): `dispatch` decodes them into the declared `Args` before a handler runs,
//!   and anything else fails with `InvalidArgument`.
//! - A handler fails only with a declared tag, which reaches the tool's error channel. Anything else is a defect that
//!   ends the run.
//! - A side-effecting capability runs at most once per `call.key()` (S2).
//!
//! Still the handler's job: authorize the caller on every call.
//!
//! The `projects.*` capabilities are an in-memory demo.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::Mutex;

use psychoscript::{Call, Failure, HostResult, HostValue, Json};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;

#[derive(Debug)]
pub struct Caps {
    projects: Mutex<BTreeMap<String, Vec<String>>>,
    /// Replies of side-effecting calls by `call.key()`.
    effects: Mutex<HashMap<String, Json>>,
}

/// A typed failure. The tool sees it in its effect's error channel as `{ _tag, message }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tag {
    /// The arguments don't match the declared parameters. Every capability can fail with it.
    InvalidArgument,
    NotFound,
}

impl Tag {
    const fn name(self) -> &'static str {
        match self {
            Self::InvalidArgument => "InvalidArgument",
            Self::NotFound => "NotFound",
        }
    }
}

#[derive(Debug)]
struct CapError {
    tag: Tag,
    message: String,
}

fn not_found(message: String) -> CapError {
    CapError {
        tag: Tag::NotFound,
        message,
    }
}

/// A type both sides agree on: serde carries it across the boundary, and `ts` names it in the generated wrappers.
trait Shape {
    fn ts() -> String;
}

impl Shape for String {
    fn ts() -> String {
        "string".to_owned()
    }
}

impl<T: Shape> Shape for Vec<T> {
    fn ts() -> String {
        format!("readonly {}[]", T::ts())
    }
}

/// A struct declared with `record!`: its fields in order, with their TS types.
trait Record {
    fn fields() -> Vec<(&'static str, String)>;
}

/// Declares a struct and its `Record` and `Shape` from one field list, so its serde and TS shapes can't drift.
macro_rules! record {
    ($(#[$meta:meta])* struct $name:ident { $($field:ident: $ty:ty),* $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, serde::Serialize, serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct $name {
            $($field: $ty),*
        }

        impl Record for $name {
            fn fields() -> Vec<(&'static str, String)> {
                vec![$((stringify!($field), <$ty as Shape>::ts())),*]
            }
        }

        impl Shape for $name {
            fn ts() -> String {
                let fields: Vec<_> = Self::fields().into_iter().map(|(n, t)| format!("readonly {n}: {t}")).collect();
                format!("{{ {} }}", fields.join("; "))
            }
        }
    };
}

/// One capability: its contract and its handler. Register it in `CAPABILITIES`, then run `just codegen`.
trait Capability {
    /// The tool calls it as `<Service>.<method>` and the host knows it as `<service>.<method>`.
    const SERVICE: &'static str;
    const METHOD: &'static str;
    /// One line for the generated wrapper's doc comment.
    const DOC: &'static str;
    /// The typed failures it reports besides `InvalidArgument`.
    const ERRORS: &'static [Tag];
    /// A side-effecting capability runs at most once per `call.key()`; a repeat gets the first reply.
    const SIDE_EFFECTS: bool;
    /// The wrapper takes one parameter per field, in order.
    type Args: Record + DeserializeOwned;
    type Output: Shape + Serialize;

    fn run(caps: &Caps, args: Self::Args) -> Result<Self::Output, CapError>;
}

/// A capability with its types erased, so all of them fit in one table.
#[derive(Debug)]
struct Entry {
    service: &'static str,
    method: &'static str,
    side_effects: bool,
    invoke: fn(&Caps, Json) -> Result<Json, String>,
    wrapper: fn() -> String,
}

impl Entry {
    const fn of<C: Capability>() -> Self {
        Self {
            service: C::SERVICE,
            method: C::METHOD,
            side_effects: C::SIDE_EFFECTS,
            invoke: invoke::<C>,
            wrapper: wrapper::<C>,
        }
    }
}

const CAPABILITIES: &[Entry] = &[Entry::of::<ListProjects>(), Entry::of::<DeleteProject>()];

/// Decodes the arguments (S1), runs the handler, and encodes the reply the SDK driver reads: a success or a typed
/// failure. `Err` is a defect.
fn invoke<C: Capability>(caps: &Caps, args: Json) -> Result<Json, String> {
    match decode::<C::Args>(args).and_then(|args| C::run(caps, args)) {
        Ok(value) => {
            let value = serde_json::to_value(value).map_err(|e| e.to_string())?;
            Ok(json!({ "_tag": "Success", "value": value }))
        }
        Err(e) if e.tag == Tag::InvalidArgument || C::ERRORS.contains(&e.tag) => Ok(json!({
            "_tag": "Failure",
            "error": { "_tag": e.tag.name(), "message": e.message },
        })),
        Err(e) => Err(format!(
            "{}.{} failed with undeclared {:?}",
            C::SERVICE,
            C::METHOD,
            e.tag
        )),
    }
}

/// Arguments arrive as an array, one value per declared field. Anything else, including a missing or extra value,
/// is `InvalidArgument` with a fixed message (the values themselves never reach it).
fn decode<A: Record + DeserializeOwned>(args: Json) -> Result<A, CapError> {
    let fields = A::fields();
    let invalid = || {
        let params: Vec<_> = fields.iter().map(|(n, t)| format!("{n}: {t}")).collect();
        CapError {
            tag: Tag::InvalidArgument,
            message: format!("expected ({})", params.join(", ")),
        }
    };
    let Json::Array(values) = args else {
        return Err(invalid());
    };
    if values.len() != fields.len() {
        return Err(invalid());
    }
    let named = fields.iter().map(|(n, _)| (*n).to_owned()).zip(values).collect();
    serde_json::from_value(Json::Object(named)).map_err(|_| invalid())
}

/// One wrapper property, e.g. `list: (owner: string) => Host.call<..>("projects.list", owner),`.
fn wrapper<C: Capability>() -> String {
    let fields = C::Args::fields();
    let params: Vec<_> = fields.iter().map(|(n, t)| format!("{n}: {t}")).collect();
    let mut args = vec![format!("\"{}.{}\"", C::SERVICE, C::METHOD)];
    args.extend(fields.iter().map(|(n, _)| (*n).to_owned()));
    let errors: Vec<_> = std::iter::once(&Tag::InvalidArgument)
        .chain(C::ERRORS)
        .map(|t| format!("HostError<\"{}\">", t.name()))
        .collect();
    format!(
        "  /** {doc} */\n  {method}: ({params}) =>\n    Host.call<{output}, {errors}>({args}),\n",
        doc = C::DOC,
        method = C::METHOD,
        params = params.join(", "),
        output = C::Output::ts(),
        errors = errors.join(" | "),
        args = args.join(", "),
    )
}

/// `tools/services/capabilities.ts`: one object of wrappers per service.
#[must_use]
pub fn typescript() -> String {
    let mut services: BTreeMap<&str, String> = BTreeMap::new();
    for c in CAPABILITIES {
        services.entry(c.service).or_default().push_str(&(c.wrapper)());
    }
    let mut out = String::from(
        "// Generated from src/caps.rs by `just codegen`. Don't edit: `just check` fails when this file is stale.\n\
         import { Host, type HostError } from \"@learyhq/sdk\"\n",
    );
    for (service, wrappers) in services {
        let mut name = service.chars();
        let first = name.next().map(|c| c.to_ascii_uppercase()).unwrap_or_default();
        // Writing to a String can't fail.
        let _ = write!(out, "\nexport const {first}{} = {{\n{wrappers}}}\n", name.as_str());
    }
    out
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

    /// `__leary_call(path, args)`: the one way a tool reaches a capability.
    pub fn invoke(&self, args: &[HostValue], call: &Call) -> HostResult {
        let path = args.first().and_then(HostValue::as_str).unwrap_or_default();
        let args = args.get(1).and_then(HostValue::to_json).unwrap_or(Json::Null);
        match self.dispatch(path, args, &call.key()) {
            Ok(reply) => Ok(HostValue::from_json(&reply)),
            Err(defect) => Err(HostValue::Failure(Failure::new("Defect", defect))),
        }
    }

    fn dispatch(&self, path: &str, args: Json, key: &str) -> Result<Json, String> {
        let entry = CAPABILITIES
            .iter()
            .find(|c| path.split_once('.') == Some((c.service, c.method)))
            .ok_or("no such capability")?;
        if !entry.side_effects {
            return (entry.invoke)(self, args);
        }
        if let Some(done) = crate::lock(&self.effects).get(key) {
            return Ok(done.clone());
        }
        let reply = (entry.invoke)(self, args)?;
        // A concurrent call with the same key (the replay guard prevents one) can't replace the first reply.
        Ok(crate::lock(&self.effects)
            .entry(key.to_owned())
            .or_insert(reply)
            .clone())
    }

    pub fn projects_of(&self, owner: &str) -> Vec<String> {
        crate::lock(&self.projects).get(owner).cloned().unwrap_or_default()
    }
}

record! { struct OwnerArgs { owner: String } }
record! { struct DeleteArgs { owner: String, name: String } }
record! { struct Deleted { deleted: String, owner: String } }

#[derive(Debug)]
struct ListProjects;

impl Capability for ListProjects {
    const SERVICE: &'static str = "projects";
    const METHOD: &'static str = "list";
    const DOC: &'static str = "The owner's projects. NotFound: the host doesn't know the owner.";
    const ERRORS: &'static [Tag] = &[Tag::NotFound];
    const SIDE_EFFECTS: bool = false;
    type Args = OwnerArgs;
    type Output = Vec<String>;

    fn run(caps: &Caps, OwnerArgs { owner }: OwnerArgs) -> Result<Vec<String>, CapError> {
        crate::lock(&caps.projects)
            .get(&owner)
            .cloned()
            .ok_or_else(|| not_found(format!("no owner {owner:?}")))
    }
}

#[derive(Debug)]
struct DeleteProject;

impl Capability for DeleteProject {
    const SERVICE: &'static str = "projects";
    const METHOD: &'static str = "delete";
    const DOC: &'static str = "Deletes one project. NotFound: the owner or the project doesn't exist.";
    const ERRORS: &'static [Tag] = &[Tag::NotFound];
    const SIDE_EFFECTS: bool = true;
    type Args = DeleteArgs;
    type Output = Deleted;

    fn run(caps: &Caps, DeleteArgs { owner, name }: DeleteArgs) -> Result<Deleted, CapError> {
        let mut projects = crate::lock(&caps.projects);
        let list = projects
            .get_mut(&owner)
            .ok_or_else(|| not_found(format!("no owner {owner:?}")))?;
        let i = list
            .iter()
            .position(|p| *p == name)
            .ok_or_else(|| not_found(format!("{owner} has no project {name:?}")))?;
        list.remove(i);
        Ok(Deleted { deleted: name, owner })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::Caps;

    #[test]
    fn generated_wrappers_are_fresh() {
        assert_eq!(
            include_str!("../tools/services/capabilities.ts"),
            super::typescript(),
            "tools/services/capabilities.ts is stale: run `just codegen`"
        );
    }

    #[test]
    fn arguments_are_checked_against_the_declaration() {
        let caps = Caps::demo();
        let invalid = json!({
            "_tag": "Failure",
            "error": { "_tag": "InvalidArgument", "message": "expected (owner: string, name: string)" },
        });
        for (i, args) in [
            json!(["ada"]),
            json!(["ada", "gemini", "extra"]),
            json!(["ada", 7]),
            json!({ "owner": "ada", "name": "gemini" }),
            json!(null),
        ]
        .into_iter()
        .enumerate()
        {
            // A distinct key each, so no reply comes from the idempotency cache.
            assert_eq!(
                caps.dispatch("projects.delete", args, &i.to_string()),
                Ok(invalid.clone())
            );
        }
        assert_eq!(caps.projects_of("ada"), ["apollo", "gemini", "mercury"]);
        assert_eq!(
            caps.dispatch("projects.nope", json!([]), "k"),
            Err("no such capability".to_owned())
        );
    }

    #[test]
    fn a_side_effect_runs_once_per_call_key() {
        let caps = Caps::demo();
        let deleted = json!({ "_tag": "Success", "value": { "deleted": "gemini", "owner": "ada" } });
        assert_eq!(
            caps.dispatch("projects.delete", json!(["ada", "gemini"]), "k"),
            Ok(deleted.clone())
        );
        assert_eq!(
            caps.dispatch("projects.delete", json!(["ada", "gemini"]), "k"),
            Ok(deleted)
        );
        assert_eq!(
            caps.dispatch("projects.delete", json!(["ada", "gemini"]), "k2"),
            Ok(json!({
                "_tag": "Failure",
                "error": { "_tag": "NotFound", "message": "ada has no project \"gemini\"" },
            }))
        );
    }
}
