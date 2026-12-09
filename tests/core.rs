use std::cell::RefCell;

use leary::{
    Caller, CapabilityConfig, Effect, EffectResult, Engine, EventConfig, EventScope, InMemoryStore,
    ServerConfig, StepOutput, ToolConfig, ToolKind, VmLimits, run_in_memory,
};
use serde_json::{Value, json};

const DEPLOY_WORKFLOW: &str = r#"
const projects = await leary.call("projects.list", { owner: input.owner });
const pick = await leary.elicit("Pick a project to deploy", {
  type: "object",
  properties: { project: { type: "string", enum: projects } },
  required: ["project"],
});
if (pick.action !== "accept") {
  return { cancelled: true };
}
await leary.emitEvent("deploy.requested", { project: pick.content.project });
const finished = await leary.waitEvent("deploy.finished", { project: pick.content.project });
const receipt = await leary.call("projects.record", {
  project: pick.content.project,
  status: finished.data.status,
});
return { project: pick.content.project, status: finished.data.status, receipt };
"#;

fn test_config(workflow_source: &str) -> ServerConfig {
    ServerConfig {
        name: "leary-test".to_owned(),
        version: "0.1.0".to_owned(),
        instructions: Some("Tasks and events demo".to_owned()),
        tools: vec![
            ToolConfig {
                name: "echo".to_owned(),
                description: Some("Direct host tool".to_owned()),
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
                description: Some("Multi-step deploy workflow".to_owned()),
                input_schema: json!({
                    "type": "object",
                    "properties": { "owner": { "type": "string" } },
                    "required": ["owner"],
                }),
                handler: ToolKind::Workflow {
                    source: workflow_source.to_owned(),
                    typescript: false,
                },
            },
        ],
        capabilities: vec![
            CapabilityConfig {
                name: "projects.list".to_owned(),
                input_schema: Some(json!({
                    "type": "object",
                    "properties": { "owner": { "type": "string" } },
                    "required": ["owner"],
                })),
            },
            CapabilityConfig {
                name: "projects.record".to_owned(),
                input_schema: Some(json!({
                    "type": "object",
                    "properties": {
                        "project": { "type": "string" },
                        "status": { "type": "string" },
                    },
                    "required": ["project", "status"],
                })),
            },
        ],
        events: vec![
            EventConfig {
                name: "deploy.requested".to_owned(),
                description: Some("Emitted when a deploy is requested".to_owned()),
                input_schema: json!({
                    "type": "object",
                    "properties": { "project": { "type": "string" } },
                }),
                payload_schema: json!({
                    "type": "object",
                    "properties": { "project": { "type": "string" } },
                    "required": ["project"],
                }),
            },
            EventConfig {
                name: "deploy.finished".to_owned(),
                description: Some("Emitted when a deploy completes".to_owned()),
                input_schema: json!({
                    "type": "object",
                    "properties": { "project": { "type": "string" } },
                }),
                payload_schema: json!({
                    "type": "object",
                    "properties": {
                        "project": { "type": "string" },
                        "status": { "type": "string" },
                    },
                    "required": ["project", "status"],
                }),
            },
        ],
        limits: VmLimits::default(),
        task_ttl_ms: Some(60_000),
        poll_interval_ms: Some(250),
        max_event_poll_limit: 50,
        max_step_turns: 64,
    }
}

fn alice() -> Caller {
    Caller {
        subject: "alice".to_owned(),
        tenant: Some("acme".to_owned()),
    }
}

fn bob() -> Caller {
    Caller {
        subject: "bob".to_owned(),
        tenant: Some("acme".to_owned()),
    }
}

fn rpc(id: u64, method: &str, params: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    })
}

fn new_engine(source: &str) -> Result<Engine, leary::ConfigError> {
    Engine::new(test_config(source))
}

#[test]
fn direct_tool_and_discovery() -> Result<(), Box<dyn std::error::Error>> {
    let mut engine = new_engine(DEPLOY_WORKFLOW)?;
    let store = InMemoryStore::new();
    let now = 1_700_000_000_000;

    let step = engine.start_request(alice(), rpc(1, "server/discover", json!({})), now);
    let discover = run_in_memory(&mut engine, step, &store, |_, _, _, _| Ok(json!(null)));
    assert_eq!(
        discover["result"]["supportedVersions"],
        json!(["2026-07-28"])
    );
    assert_eq!(
        discover["result"]["capabilities"]["extensions"]["io.modelcontextprotocol/events"]["deliveryModes"],
        json!(["poll"])
    );

    let step = engine.start_request(
        alice(),
        rpc(
            2,
            "tools/call",
            json!({ "name": "echo", "arguments": { "msg": "hello" } }),
        ),
        now,
    );
    let res = run_in_memory(&mut engine, step, &store, |cap, caller, args, _| {
        assert_eq!(cap, "host.echo");
        assert_eq!(caller.subject, "alice");
        Ok(json!({ "echoed": args["msg"] }))
    });
    assert_eq!(res["result"]["resultType"], "complete");
    assert_eq!(res["result"]["isError"], false);
    assert_eq!(
        res["result"]["structuredContent"],
        json!({ "echoed": "hello" })
    );

    let step = engine.start_request(
        alice(),
        rpc(3, "tools/call", json!({ "name": "echo", "arguments": {} })),
        now,
    );
    let bad = run_in_memory(&mut engine, step, &store, |_, _, _, _| Ok(json!(null)));
    assert_eq!(bad["error"]["code"], -32602);
    assert_eq!(engine.active_steps(), 0);
    Ok(())
}

#[test]
fn workflow_task_elicit_event_wakeup_and_poll() -> Result<(), Box<dyn std::error::Error>> {
    let mut engine_a = new_engine(DEPLOY_WORKFLOW)?;
    let mut engine_b = new_engine(DEPLOY_WORKFLOW)?;
    let store = InMemoryStore::new();
    let recorded_calls = RefCell::new(Vec::<(String, Caller, String)>::new());

    let exec_cap = |cap: &str, caller: &Caller, args: Value, key: &str| {
        recorded_calls
            .borrow_mut()
            .push((cap.to_owned(), caller.clone(), key.to_owned()));
        match cap {
            "projects.list" => Ok(json!(["alpha", "beta"])),
            "projects.record" => Ok(json!({
                "recorded": args["project"],
                "status": args["status"],
            })),
            _ => Err("unknown capability".to_owned()),
        }
    };

    let t0 = 1_700_000_000_000;
    let step = engine_a.start_request(
        alice(),
        rpc(
            1,
            "tools/call",
            json!({ "name": "deploy_project", "arguments": { "owner": "ada" } }),
        ),
        t0,
    );
    let created = run_in_memory(&mut engine_a, step, &store, exec_cap);
    assert_eq!(created["result"]["resultType"], "task");
    assert_eq!(created["result"]["status"], "input_required");
    let task_id = created["result"]["taskId"]
        .as_str()
        .ok_or("missing taskId")?
        .to_owned();

    let step = engine_b.start_request(bob(), rpc(2, "tasks/get", json!({ "taskId": task_id })), t0);
    let bob_get = run_in_memory(&mut engine_b, step, &store, exec_cap);
    assert_eq!(bob_get["error"]["code"], -32602);

    let step = engine_b.start_request(
        alice(),
        rpc(3, "tasks/get", json!({ "taskId": task_id })),
        t0 + 100,
    );
    let get1 = run_in_memory(&mut engine_b, step, &store, exec_cap);
    assert_eq!(get1["result"]["status"], "input_required");
    let req_key = get1["result"]["inputRequests"]
        .as_object()
        .and_then(|m| m.keys().next())
        .ok_or("missing inputRequest key")?
        .clone();

    let step = engine_b.start_request(
        alice(),
        rpc(
            4,
            "tasks/update",
            json!({
                "taskId": task_id,
                "inputResponses": {
                    &req_key: { "action": "accept", "content": { "project": "gamma" } }
                }
            }),
        ),
        t0 + 200,
    );
    let invalid = run_in_memory(&mut engine_b, step, &store, exec_cap);
    assert_eq!(invalid["error"]["code"], -32602);

    let step = engine_b.start_request(
        alice(),
        rpc(
            5,
            "tasks/update",
            json!({
                "taskId": task_id,
                "inputResponses": {
                    &req_key: { "action": "accept", "content": { "project": "beta" } }
                }
            }),
        ),
        t0 + 300,
    );
    let ack = run_in_memory(&mut engine_b, step, &store, exec_cap);
    assert_eq!(ack["result"]["resultType"], "complete");

    let step = engine_a.start_request(
        alice(),
        rpc(6, "tasks/get", json!({ "taskId": task_id })),
        t0 + 400,
    );
    let get2 = run_in_memory(&mut engine_a, step, &store, exec_cap);
    assert_eq!(get2["result"]["status"], "working");

    let acme_scope = EventScope {
        tenant: Some("acme".to_owned()),
        subject: None,
    };
    let step = engine_a.start_ingest_event(
        acme_scope.clone(),
        "deploy.finished".to_owned(),
        json!({ "project": "alpha", "status": "ok" }),
        t0 + 500,
    );
    let no_wake = run_in_memory(&mut engine_a, step, &store, exec_cap);
    assert_eq!(no_wake["resumedTaskIds"], json!([]));

    let other_tenant = EventScope {
        tenant: Some("other".to_owned()),
        subject: None,
    };
    let step = engine_a.start_ingest_event(
        other_tenant,
        "deploy.finished".to_owned(),
        json!({ "project": "beta", "status": "ok" }),
        t0 + 600,
    );
    let other_wake = run_in_memory(&mut engine_a, step, &store, exec_cap);
    assert_eq!(other_wake["resumedTaskIds"], json!([]));

    let step = engine_a.start_ingest_event(
        acme_scope,
        "deploy.finished".to_owned(),
        json!({ "project": "beta", "status": "deployed" }),
        t0 + 700,
    );
    let woke = run_in_memory(&mut engine_a, step, &store, exec_cap);
    assert_eq!(woke["resumedTaskIds"], json!([task_id]));

    let step = engine_b.start_request(
        alice(),
        rpc(7, "tasks/get", json!({ "taskId": task_id })),
        t0 + 800,
    );
    let done = run_in_memory(&mut engine_b, step, &store, exec_cap);
    assert_eq!(done["result"]["status"], "completed");
    assert_eq!(
        done["result"]["result"]["structuredContent"],
        json!({
            "project": "beta",
            "status": "deployed",
            "receipt": { "recorded": "beta", "status": "deployed" },
        })
    );

    let step = engine_a.start_request(
        bob(),
        rpc(
            8,
            "events/poll",
            json!({ "name": "deploy.requested", "arguments": { "project": "beta" } }),
        ),
        t0 + 900,
    );
    let poll1 = run_in_memory(&mut engine_a, step, &store, exec_cap);
    let events = poll1["result"]["events"]
        .as_array()
        .ok_or("missing events")?;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["data"]["project"], "beta");
    let cursor = poll1["result"]["nextCursor"]
        .as_str()
        .ok_or("missing nextCursor")?;

    let step = engine_a.start_request(
        bob(),
        rpc(
            9,
            "events/poll",
            json!({ "name": "deploy.requested", "cursor": cursor }),
        ),
        t0 + 1000,
    );
    let poll2 = run_in_memory(&mut engine_a, step, &store, exec_cap);
    assert_eq!(poll2["result"]["events"], json!([]));

    let calls = recorded_calls.borrow();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, "projects.list");
    assert_eq!(calls[0].1, alice());
    assert_eq!(calls[1].0, "projects.record");
    assert_eq!(calls[1].1, alice());
    assert_ne!(calls[0].2, calls[1].2);
    assert_eq!(engine_a.active_steps(), 0);
    assert_eq!(engine_b.active_steps(), 0);
    Ok(())
}

#[test]
fn concurrent_tasks_update_cas_prevents_double_resume() -> Result<(), Box<dyn std::error::Error>> {
    let mut engine = new_engine(DEPLOY_WORKFLOW)?;
    let store = InMemoryStore::new();
    let t0 = 1_700_000_000_000;

    let step = engine.start_request(
        alice(),
        rpc(
            1,
            "tools/call",
            json!({ "name": "deploy_project", "arguments": { "owner": "ada" } }),
        ),
        t0,
    );
    let created = run_in_memory(&mut engine, step, &store, |_, _, _, _| Ok(json!(["alpha"])));
    let task_id = created["result"]["taskId"]
        .as_str()
        .ok_or("missing taskId")?
        .to_owned();
    let task_snapshot = store.task_get(&task_id).ok_or("missing task")?;

    let update_req = |id| {
        rpc(
            id,
            "tasks/update",
            json!({
                "taskId": task_id,
                "inputResponses": {
                    "req_1": { "action": "accept", "content": { "project": "alpha" } }
                }
            }),
        )
    };

    let s1 = engine.start_request(alice(), update_req(2), t0 + 10);
    let s2 = engine.start_request(alice(), update_req(3), t0 + 10);

    let StepOutput::NeedEffect { step_id: id1, .. } = s1 else {
        return Err("expected TaskGet for s1".into());
    };
    let StepOutput::NeedEffect { step_id: id2, .. } = s2 else {
        return Err("expected TaskGet for s2".into());
    };

    let s1_claim = engine.resume_step(
        id1,
        EffectResult::Task {
            task: Some(Box::new(task_snapshot.clone())),
        },
    );
    let s2_claim = engine.resume_step(
        id2,
        EffectResult::Task {
            task: Some(Box::new(task_snapshot)),
        },
    );

    let res1 = run_in_memory(&mut engine, s1_claim, &store, |_, _, _, _| {
        Ok(json!({ "ok": true }))
    });
    let mut s2_side_effects = 0usize;
    let res2 = run_in_memory(&mut engine, s2_claim, &store, |_, _, _, _| {
        s2_side_effects += 1;
        Ok(json!({}))
    });

    assert_eq!(res1["result"]["resultType"], "complete");
    assert_eq!(res2["error"]["code"], -32602);
    assert_eq!(s2_side_effects, 0);
    assert_eq!(engine.active_steps(), 0);
    Ok(())
}

#[test]
fn stale_build_tag_and_cancel_and_unallowed_capability() -> Result<(), Box<dyn std::error::Error>> {
    let mut engine_v1 = new_engine(DEPLOY_WORKFLOW)?;
    let mut engine_v2 = new_engine("return { v: 2 };")?;
    let store = InMemoryStore::new();
    let t0 = 1_700_000_000_000;

    let step = engine_v1.start_request(
        alice(),
        rpc(
            1,
            "tools/call",
            json!({ "name": "deploy_project", "arguments": { "owner": "ada" } }),
        ),
        t0,
    );
    let created = run_in_memory(&mut engine_v1, step, &store, |_, _, _, _| {
        Ok(json!(["alpha"]))
    });
    let task_id = created["result"]["taskId"]
        .as_str()
        .ok_or("missing taskId")?
        .to_owned();

    let step = engine_v2.start_request(
        alice(),
        rpc(
            2,
            "tasks/update",
            json!({
                "taskId": task_id,
                "inputResponses": {
                    "req_1": { "action": "accept", "content": { "project": "alpha" } }
                }
            }),
        ),
        t0 + 100,
    );
    let ack = run_in_memory(&mut engine_v2, step, &store, |_, _, _, _| Ok(json!({})));
    assert_eq!(ack["result"]["resultType"], "complete");

    let step = engine_v2.start_request(
        alice(),
        rpc(3, "tasks/get", json!({ "taskId": task_id })),
        t0 + 200,
    );
    let failed = run_in_memory(&mut engine_v2, step, &store, |_, _, _, _| Ok(json!({})));
    assert_eq!(failed["result"]["status"], "failed");
    assert_eq!(
        failed["result"]["error"]["message"],
        "task build version expired; restart the tool"
    );

    let step = engine_v1.start_request(
        alice(),
        rpc(
            4,
            "tools/call",
            json!({ "name": "deploy_project", "arguments": { "owner": "ada" } }),
        ),
        t0,
    );
    let created2 = run_in_memory(&mut engine_v1, step, &store, |_, _, _, _| {
        Ok(json!(["alpha"]))
    });
    let task2_id = created2["result"]["taskId"]
        .as_str()
        .ok_or("missing taskId")?
        .to_owned();
    let step = engine_v1.start_request(
        alice(),
        rpc(5, "tasks/cancel", json!({ "taskId": task2_id })),
        t0 + 50,
    );
    let cancelled = run_in_memory(&mut engine_v1, step, &store, |_, _, _, _| Ok(json!({})));
    assert_eq!(cancelled["result"]["resultType"], "complete");
    let step = engine_v1.start_request(
        alice(),
        rpc(6, "tasks/get", json!({ "taskId": task2_id })),
        t0 + 60,
    );
    let get_cancelled = run_in_memory(&mut engine_v1, step, &store, |_, _, _, _| Ok(json!({})));
    assert_eq!(get_cancelled["result"]["status"], "cancelled");

    let step = engine_v1.start_request(
        alice(),
        rpc(7, "tasks/get", json!({ "taskId": task2_id })),
        t0 + 120_000,
    );
    let expired = run_in_memory(&mut engine_v1, step, &store, |_, _, _, _| Ok(json!({})));
    assert_eq!(expired["error"]["code"], -32602);

    let mut restricted = new_engine(r#"return await leary.call("secrets.dump", {});"#)?;
    let step = restricted.start_request(
        alice(),
        rpc(
            8,
            "tools/call",
            json!({ "name": "deploy_project", "arguments": { "owner": "ada" } }),
        ),
        t0,
    );
    assert!(
        !matches!(
            step,
            StepOutput::NeedEffect {
                effect: Effect::CallCapability { .. },
                ..
            }
        ),
        "unallowed capability must never emit CallCapability"
    );
    let StepOutput::Done { response } = step else {
        return Err("expected immediate tool error".into());
    };
    assert_eq!(response["result"]["isError"], true);
    Ok(())
}
