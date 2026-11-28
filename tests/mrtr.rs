//! End to end: an rmcp client talks to the server over an in-memory pipe and drives the MRTR rounds by hand.
//! Needs the bundles: run `npm run build` first.
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers fail loudly; clippy's in-test allowances don't reach helpers in an integration test crate"
)]

use std::path::Path;
use std::sync::Arc;

use leary::server::Server;
use rmcp::model::*;
use rmcp::service::{ClientLifecycleMode, ClientServiceExt, RunningService};
use rmcp::{ClientHandler, RoleClient, ServiceExt};
use serde_json::{Value as Json, json};

#[derive(Clone, Default)]
struct TestClient;

impl ClientHandler for TestClient {
    fn get_info(&self) -> ClientConfig {
        ClientConfig::new(
            ClientCapabilities::builder().enable_elicitation().build(),
            Implementation::new("leary-test", "0"),
        )
        .with_protocol_version(ProtocolVersion::V_2026_07_28)
    }
}

async fn connect(server: Server) -> RunningService<RoleClient, TestClient> {
    let (a, b) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        let s = server.serve(a).await.expect("server starts");
        drop(s.waiting().await);
    });
    // 2026-07-28 has no `initialize`: the client discovers the server and sends its version with every request.
    let lifecycle = ClientLifecycleMode::Discover {
        preferred_versions: vec![ProtocolVersion::V_2026_07_28],
    };
    TestClient
        .serve_with_lifecycle(b, lifecycle)
        .await
        .expect("client connects")
}

fn server() -> Server {
    leary::build_server(Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/dist/tools"))).expect("bundles built")
}

fn call(owner: &str) -> CallToolRequestParams {
    let mut p = CallToolRequestParams::new("delete_project");
    p.arguments = Some(json!({ "owner": owner }).as_object().unwrap().clone());
    p
}

fn retry(owner: &str, state: &str, key: &str, answer: Json) -> CallToolRequestParams {
    let mut p = call(owner);
    p.request_state = Some(state.to_owned());
    p.input_responses = Some([(key.to_owned(), answer)].into());
    p
}

fn accept(content: &Json) -> Json {
    json!({ "action": "accept", "content": content })
}

/// The one input request in an `input_required` response: its key, message and the token.
fn pending(r: CallToolResponse) -> (String, String, String) {
    let CallToolResponse::InputRequired(ir) = r else {
        panic!("expected input_required, got {r:?}")
    };
    let (key, req) = ir.input_requests.unwrap().into_iter().next().unwrap();
    let message = serde_json::to_value(&req).unwrap()["params"]["message"]
        .as_str()
        .unwrap()
        .to_owned();
    (key, message, ir.request_state.unwrap())
}

fn complete(r: CallToolResponse) -> CallToolResult {
    let CallToolResponse::Complete(c) = r else {
        panic!("expected a result, got {r:?}")
    };
    c
}

/// Asserts `r` is exactly the fixed internal-error text for `what`, with a well-formed error id and nothing else.
fn assert_internal_error(r: &CallToolResult, what: &str) {
    assert_eq!(r.is_error, Some(true));
    assert_eq!(r.structured_content, None);
    let [text] = r.content.as_slice() else {
        panic!("expected one content block, got {:?}", r.content)
    };
    let text = text.as_text().unwrap().text.as_str();
    let id = text
        .strip_prefix(&format!("{what} (error id "))
        .and_then(|rest| rest.strip_suffix(")."))
        .unwrap_or_else(|| panic!("not the fixed text for {what:?}: {text}"));
    assert!(uuid::Uuid::parse_str(id).is_ok(), "{text}");
}

#[tokio::test]
async fn pick_confirm_delete_across_two_round_trips() {
    let server = server();
    let caps = Arc::clone(&server.caps);
    let client = connect(server).await;

    let (k1, m1, s1) = pending(client.call_tool_once(call("ada")).await.unwrap());
    assert_eq!(m1, "Which of ada's projects should be deleted?");
    eprintln!("round 1 requestState: {} bytes", s1.len());

    let (k2, m2, s2) = pending(
        client
            .call_tool_once(retry("ada", &s1, &k1, accept(&json!({ "project": "gemini" }))))
            .await
            .unwrap(),
    );
    assert!(m2.contains("\"gemini\""), "{m2}");
    assert_ne!(k1, k2);
    assert_eq!(
        caps.projects_of("ada"),
        ["apollo", "gemini", "mercury"],
        "nothing deleted before the confirmation"
    );

    let done = complete(
        client
            .call_tool_once(retry("ada", &s2, &k2, accept(&json!({ "confirm": true }))))
            .await
            .unwrap(),
    );
    assert_eq!(done.is_error, Some(false));
    assert_eq!(
        done.structured_content,
        Some(json!({ "deleted": "gemini", "owner": "ada" }))
    );
    assert_eq!(caps.projects_of("ada"), ["apollo", "mercury"]);

    // Same final answer again (a network retry): the stored result, and nothing runs twice.
    let again = complete(
        client
            .call_tool_once(retry("ada", &s2, &k2, accept(&json!({ "confirm": true }))))
            .await
            .unwrap(),
    );
    assert_eq!(again.structured_content, done.structured_content);
    assert_eq!(caps.projects_of("ada"), ["apollo", "mercury"]);

    // A different answer to a round that was already answered: refused, so the run can't be forked.
    let fork = client
        .call_tool_once(retry("ada", &s1, &k1, accept(&json!({ "project": "apollo" }))))
        .await;
    assert!(fork.is_err(), "{fork:?}");
    assert_eq!(caps.projects_of("ada"), ["apollo", "mercury"]);
}

/// Confirms deleting `project` for ada, and returns the token and key of the final round.
async fn up_to_confirm(client: &RunningService<RoleClient, TestClient>, project: &str) -> (String, String) {
    let (k, _, s) = pending(client.call_tool_once(call("ada")).await.unwrap());
    let (k, _, s) = pending(
        client
            .call_tool_once(retry("ada", &s, &k, accept(&json!({ "project": project }))))
            .await
            .unwrap(),
    );
    (k, s)
}

#[tokio::test]
async fn typed_failures_declines_and_defects() {
    let client = connect(server()).await;

    let none = complete(client.call_tool_once(call("grace")).await.unwrap());
    assert_eq!(none.is_error, Some(true));
    assert_eq!(none.structured_content.unwrap()["error"]["tag"], "NoProjects");

    let (k, _, s) = pending(client.call_tool_once(call("ada")).await.unwrap());
    let declined = complete(
        client
            .call_tool_once(retry("ada", &s, &k, json!({ "action": "decline" })))
            .await
            .unwrap(),
    );
    assert_eq!(declined.structured_content.unwrap()["error"]["detail"]["step"], "pick");

    // Two runs delete the same project. The second one's host call fails, the tool doesn't handle it, and the
    // client gets fixed text and an error id, not the VM diagnostic with the host's message in it.
    let (k1, s1) = up_to_confirm(&client, "gemini").await;
    let (k2, s2) = up_to_confirm(&client, "gemini").await;
    let confirm = accept(&json!({ "confirm": true }));
    complete(
        client
            .call_tool_once(retry("ada", &s1, &k1, confirm.clone()))
            .await
            .unwrap(),
    );
    let defect = complete(client.call_tool_once(retry("ada", &s2, &k2, confirm)).await.unwrap());
    assert_internal_error(&defect, "The tool failed");
}

#[tokio::test]
async fn hostile_retries_are_refused() {
    let server = server();
    let caps = Arc::clone(&server.caps);
    let client = connect(server).await;
    let (k, _, s) = pending(client.call_tool_once(call("ada")).await.unwrap());

    // An answer outside the schema the tool asked with.
    let off_schema = client
        .call_tool_once(retry("ada", &s, &k, accept(&json!({ "project": "pluto" }))))
        .await;
    assert!(off_schema.is_err(), "{off_schema:?}");

    // Changed arguments on the retry.
    let other_owner = client
        .call_tool_once(retry("grace", &s, &k, accept(&json!({ "project": "apollo" }))))
        .await;
    assert!(other_owner.is_err(), "{other_owner:?}");

    // A tampered token.
    let mut forged = s.clone().into_bytes();
    let i = forged.len() - 3;
    forged[i] = if forged[i] == b'A' { b'B' } else { b'A' };
    let forged = String::from_utf8(forged).unwrap();
    let tampered = client
        .call_tool_once(retry("ada", &forged, &k, accept(&json!({ "project": "apollo" }))))
        .await;
    assert!(tampered.is_err(), "{tampered:?}");

    assert_eq!(caps.projects_of("ada"), ["apollo", "gemini", "mercury"]);
}

#[tokio::test]
async fn a_new_build_refuses_old_continuations() {
    let old = server();
    let client = connect(old.clone()).await;
    let (k, _, s) = pending(client.call_tool_once(call("ada")).await.unwrap());

    // The same keys, but a different execution digest, as after any deploy.
    let mut registry =
        leary::tools::Registry::load(Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/dist/tools")), [9; 32]).unwrap();
    for t in registry.tools.values_mut() {
        t.exec_digest[0] ^= 1;
    }
    let new = Server {
        registry: Arc::new(registry),
        ..old
    };
    let client = connect(new).await;
    let r = complete(
        client
            .call_tool_once(retry("ada", &s, &k, accept(&json!({ "project": "apollo" }))))
            .await
            .unwrap(),
    );
    assert_eq!(r.is_error, Some(true));
    let text = serde_json::to_string(&r.content).unwrap();
    assert!(text.contains("server was updated"), "{text}");
}

#[tokio::test]
async fn a_question_whose_answers_cant_be_checked_is_never_asked() {
    // Hand-written, bypassing the SDK: the server must not trust the shape of a tool's question (S1). The schema
    // passes rmcp's checks but doesn't compile (`required` repeats a field), so no answer could ever be validated.
    let dir = std::env::temp_dir().join(format!("leary-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(
        dir.join("bad_question.js"),
        r#"var __leary_tool = { default: {
          __describe: () => ({ name: "bad_question", description: "asks a form", inputSchema: { type: "object" } }),
          __run: (input) => __leary_elicit({ message: "?", requestedSchema: {
            type: "object", properties: { a: { type: "string" } }, required: ["a", "a"] } }),
        } };"#,
    )
    .unwrap();
    let registry = leary::tools::Registry::load(&dir, [0; 32]);
    std::fs::remove_dir_all(&dir).unwrap();
    let registry = registry.unwrap();
    let client = connect(Server {
        registry: Arc::new(registry),
        ..server()
    })
    .await;

    let r = complete(
        client
            .call_tool_once(CallToolRequestParams::new("bad_question"))
            .await
            .unwrap(),
    );
    assert_internal_error(&r, "The tool asked an invalid question");
}
