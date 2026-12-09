#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use leary::{
    Caller, CapabilityConfig, Engine, EventConfig, EventScope, InMemoryStore, ServerConfig,
    ToolConfig, ToolKind, VmLimits, run_in_memory,
};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, ClientCapabilities, ClientConfig, GetTaskParams,
    ProtocolVersion, TaskPayload, TaskStatus, UpdateTaskParams,
};
use rmcp::service::{ClientLifecycleMode, ClientServiceExt};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const DEPLOY_WORKFLOW: &str = r#"
const projects = await leary.call("projects.list", { owner: input.owner });
const pick = await leary.elicit("Pick a project", {
  type: "object",
  properties: { project: { type: "string", enum: projects } },
  required: ["project"],
});
if (pick.action !== "accept") return { cancelled: true };
const ev = await leary.waitEvent("deploy.finished", { project: pick.content.project });
return { project: pick.content.project, status: ev.data.status };
"#;

fn make_engine() -> Result<Engine, leary::ConfigError> {
    Engine::new(ServerConfig {
        name: "leary-rmcp-wire-test".to_owned(),
        version: "0.1.0".to_owned(),
        instructions: None,
        tools: vec![
            ToolConfig {
                name: "echo".to_owned(),
                description: Some("Echo tool".to_owned()),
                input_schema: json!({
                    "type": "object",
                    "properties": { "msg": { "type": "string" } },
                    "required": ["msg"],
                }),
                handler: ToolKind::Direct {
                    capability: "host.echo".to_owned(),
                },
            },
            ToolConfig {
                name: "deploy_project".to_owned(),
                description: Some("Deploy workflow".to_owned()),
                input_schema: json!({
                    "type": "object",
                    "properties": { "owner": { "type": "string" } },
                    "required": ["owner"],
                }),
                handler: ToolKind::Workflow {
                    source: DEPLOY_WORKFLOW.to_owned(),
                    typescript: false,
                },
            },
        ],
        capabilities: vec![CapabilityConfig {
            name: "projects.list".to_owned(),
            input_schema: None,
        }],
        events: vec![EventConfig {
            name: "deploy.finished".to_owned(),
            description: Some("Deploy completion event".to_owned()),
            input_schema: json!({ "type": "object", "properties": {} }),
            payload_schema: json!({
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "status": { "type": "string" },
                },
                "required": ["project", "status"],
            }),
        }],
        limits: VmLimits::default(),
        task_ttl_ms: Some(60_000),
        poll_interval_ms: Some(100),
        max_event_poll_limit: 50,
        max_step_turns: 64,
    })
}

fn handle_cap(cap: &str, _caller: &Caller, args: Value, _key: &str) -> Result<Value, String> {
    match cap {
        "host.echo" => Ok(json!({ "echoed": args["msg"] })),
        "projects.list" => Ok(json!(["alpha", "beta"])),
        _ => Err("unknown capability".to_owned()),
    }
}

#[tokio::test]
async fn real_rmcp_2026_07_28_client_drives_leary_tools_and_tasks()
-> Result<(), Box<dyn std::error::Error>> {
    let engine = Arc::new(Mutex::new(make_engine()?));
    let store = Arc::new(InMemoryStore::new());
    let caller = Caller {
        subject: "alice".to_owned(),
        tenant: Some("acme".to_owned()),
    };
    let now_ms = 1_700_000_000_000u64;

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);

    let srv_engine = Arc::clone(&engine);
    let srv_store = Arc::clone(&store);
    let srv_caller = caller.clone();
    let server_task = tokio::spawn(async move {
        let (read_half, mut write_half) = tokio::io::split(server_io);
        let mut lines = BufReader::new(read_half).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if line.trim().is_empty() {
                continue;
            }
            let Ok(req) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            // Notifications have no "id" and expect no JSON-RPC response.
            if req.get("id").is_none() {
                continue;
            }
            let response = {
                let mut eng = srv_engine
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let step = eng.start_request(srv_caller.clone(), req, now_ms);
                run_in_memory(&mut eng, step, &srv_store, handle_cap)
            };
            if let Ok(mut encoded) = serde_json::to_vec(&response) {
                encoded.push(b'\n');
                if write_half.write_all(&encoded).await.is_err() {
                    break;
                }
                let _ = write_half.flush().await;
            }
        }
    });

    let caps = ClientCapabilities::builder()
        .enable_elicitation()
        .enable_tasks()
        .build();
    let client_info = ClientConfig::new(
        caps,
        rmcp::model::Implementation::new("test-client", "0.1.0"),
    );
    let client = client_info
        .serve_with_lifecycle(
            client_io,
            ClientLifecycleMode::Discover {
                preferred_versions: vec![ProtocolVersion::V_2026_07_28],
            },
        )
        .await?;

    let tools = client.list_all_tools().await?;
    let mut names: Vec<String> = tools.into_iter().map(|t| t.name.into_owned()).collect();
    names.sort();
    assert_eq!(names, vec!["deploy_project", "echo"]);

    let mut echo_args = serde_json::Map::new();
    echo_args.insert("msg".to_owned(), json!("hello rmcp"));
    let direct = client
        .call_tool_once(CallToolRequestParams::new("echo").with_arguments(echo_args))
        .await?;
    let CallToolResponse::Complete(direct_res) = direct else {
        return Err("expected inline complete result for direct tool".into());
    };
    assert_eq!(
        direct_res.structured_content,
        Some(json!({ "echoed": "hello rmcp" }))
    );

    let mut deploy_args = serde_json::Map::new();
    deploy_args.insert("owner".to_owned(), json!("ada"));
    let created = client
        .call_tool_once(CallToolRequestParams::new("deploy_project").with_arguments(deploy_args))
        .await?;
    let CallToolResponse::Task(task_res) = created else {
        return Err("expected CreateTaskResult for suspending workflow".into());
    };
    assert_eq!(task_res.task.status, TaskStatus::InputRequired);
    let task_id = task_res.task.task_id;

    let fetched = client.get_task(GetTaskParams::new(&task_id)).await?;
    let TaskPayload::InputRequired { input_requests } = fetched.task.payload else {
        return Err("expected InputRequired payload from tasks/get".into());
    };
    let req_key = input_requests
        .keys()
        .next()
        .ok_or("missing elicitation request key")?
        .clone();

    let mut responses = BTreeMap::new();
    responses.insert(
        req_key,
        json!({ "action": "accept", "content": { "project": "beta" } }),
    );
    client
        .update_task(UpdateTaskParams::new(&task_id, responses))
        .await?;

    let waiting = client.get_task(GetTaskParams::new(&task_id)).await?;
    assert_eq!(waiting.task.status(), TaskStatus::Working);

    let woke = {
        let mut eng = engine
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let step = eng.start_ingest_event(
            EventScope {
                tenant: Some("acme".to_owned()),
                subject: None,
            },
            "deploy.finished".to_owned(),
            json!({ "project": "beta", "status": "live" }),
            now_ms + 500,
        );
        run_in_memory(&mut eng, step, &store, handle_cap)
    };
    assert_eq!(woke["resumedTaskIds"], json!([task_id]));

    let completed = client.get_task(GetTaskParams::new(&task_id)).await?;
    let TaskPayload::Completed { result } = completed.task.payload else {
        return Err("expected Completed payload after event wakeup".into());
    };
    assert_eq!(
        result.get("structuredContent"),
        Some(&json!({ "project": "beta", "status": "live" }))
    );

    client.cancel().await?;
    let _ = server_task.await;
    Ok(())
}
