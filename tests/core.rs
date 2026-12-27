use std::cell::RefCell;

use leary::{
    Caller, CapabilityConfig, CapabilityError, Effect, EffectResult, Engine, EventAppended,
    EventConfig, EventDeliveryMode, EventRecord, EventScope, InMemoryStore, ServerConfig,
    StepOutput, Store, TaskStatus, ToolConfig, ToolKind, VmLimits, WaiterPage, WebhookConfig,
    WebhookErrorCategory, execute_store_effect, execute_subscription_effect, matches_filter,
    run_in_memory,
};
use serde::Deserialize;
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

fn wf(body: &str) -> String {
    format!("async (input, leary) => {{\n{body}\n}}")
}

fn test_config(workflow_source: &str) -> ServerConfig {
    ServerConfig {
        name: "leary-test".to_owned(),
        version: "0.1.0".to_owned(),
        instructions: Some("Tasks and events demo".to_owned()),
        labels: Default::default(),
        tools: vec![
            ToolConfig {
                name: "echo".to_owned(),
                description: Some("Direct host tool".to_owned()),
                input_schema: None,
                handler: ToolKind::Direct {
                    capability: "host.echo".to_owned(),
                },
            },
            ToolConfig {
                name: "deploy_project".to_owned(),
                description: Some("Multi-step deploy workflow".to_owned()),
                input_schema: Some(json!({
                    "type": "object",
                    "properties": { "owner": { "type": "string" } },
                    "required": ["owner"],
                })),
                handler: ToolKind::Workflow {
                    source: wf(workflow_source),
                    typescript: false,
                },
            },
        ],
        capabilities: vec![
            CapabilityConfig {
                name: "host.echo".to_owned(),
                input_schema: Some(json!({
                    "type": "object",
                    "properties": { "msg": { "type": "string", "minLength": 2 } },
                    "required": ["msg"],
                })),
                workflow_callable: true,
                returns_labels: Vec::new(),
                return_field_labels: Default::default(),
                accepts_labels: Vec::new(),
            },
            CapabilityConfig {
                name: "projects.list".to_owned(),
                input_schema: Some(json!({
                    "type": "object",
                    "properties": { "owner": { "type": "string" } },
                    "required": ["owner"],
                })),
                workflow_callable: true,
                returns_labels: Vec::new(),
                return_field_labels: Default::default(),
                accepts_labels: Vec::new(),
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
                workflow_callable: true,
                returns_labels: Vec::new(),
                return_field_labels: Default::default(),
                accepts_labels: Vec::new(),
            },
        ],
        events: vec![
            EventConfig {
                name: "deploy.requested".to_owned(),
                title: None,
                description: Some("Emitted when a deploy is requested".to_owned()),
                delivery: None,
                filterable: None,
                payload_field_labels: Default::default(),
                accepts_labels: Vec::new(),
                payload_schema: json!({
                    "type": "object",
                    "properties": { "project": { "type": "string" } },
                    "required": ["project"],
                }),
            },
            EventConfig {
                name: "deploy.finished".to_owned(),
                title: None,
                description: Some("Emitted when a deploy completes".to_owned()),
                delivery: None,
                filterable: None,
                payload_field_labels: Default::default(),
                accepts_labels: Vec::new(),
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
        claim_lease_ms: 5_000,
        max_event_poll_limit: 50,
        max_event_poll_bytes: 1024 * 1024,
        max_step_turns: 64,
        max_wake_batch: 16,
        max_active_steps: 64,
        default_stream_heartbeat_ms: 30_000,
        min_stream_heartbeat_ms: 1_000,
        max_stream_heartbeat_ms: 60_000,
        webhooks: Default::default(),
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

fn call_with_caps(id: u64, name: &str, arguments: Value, tasks: bool, elicit: bool) -> Value {
    let mut caps = serde_json::Map::new();
    if tasks {
        caps.insert(
            "extensions".to_owned(),
            json!({ "io.modelcontextprotocol/tasks": {} }),
        );
    }
    if elicit {
        caps.insert("elicitation".to_owned(), json!({}));
    }
    rpc(
        id,
        "tools/call",
        json!({
            "name": name,
            "arguments": arguments,
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": Value::Object(caps),
            }
        }),
    )
}

fn new_engine(source: &str) -> Result<Engine, leary::ConfigError> {
    Engine::new(test_config(source))
}

#[test]
fn direct_tool_capability_schema_and_error_hygiene() -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = test_config(DEPLOY_WORKFLOW);
    cfg.tools.push(ToolConfig {
        name: "admin_only".to_owned(),
        description: None,
        input_schema: None,
        handler: ToolKind::Direct {
            capability: "host.admin".to_owned(),
        },
    });
    assert!(
        Engine::new(cfg.clone())
            .err()
            .is_some_and(|e| e.0.contains("unknown capability host.admin"))
    );
    cfg.tools.pop();
    let mut explicit = cfg.clone();
    explicit.tools[0].input_schema = Some(json!({ "type": "object" }));
    assert!(
        Engine::new(explicit)
            .err()
            .is_some_and(|e| e.0.contains("inherits inputSchema"))
    );
    let mut engine = Engine::new(cfg)?;
    let store = InMemoryStore::new();
    let now = 1_700_000_000_000;

    let step = engine.start_request(
        alice(),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        now,
    );
    let notif = run_in_memory(&mut engine, step, &store, |_, _, _, _| Ok(json!(null)));
    assert_eq!(notif, Value::Null);

    let step = engine.start_request(
        alice(),
        json!({ "jsonrpc": "2.0", "id": true, "method": "ping" }),
        now,
    );
    let bad_id = run_in_memory(&mut engine, step, &store, |_, _, _, _| Ok(json!(null)));
    assert_eq!(bad_id["error"]["code"], -32600);

    let step = engine.start_request(alice(), rpc(1, "server/discover", json!({})), now);
    let discover = run_in_memory(&mut engine, step, &store, |_, _, _, _| Ok(json!(null)));
    assert_eq!(
        discover["result"]["supportedVersions"],
        json!(["2026-07-28"])
    );
    assert_eq!(
        discover["result"]["capabilities"]["extensions"]["io.modelcontextprotocol/events"],
        json!({})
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
    assert_eq!(
        res["result"]["structuredContent"],
        json!({ "echoed": "hello" })
    );

    let mut handler_called = false;
    let step = engine.start_request(
        alice(),
        rpc(
            3,
            "tools/call",
            json!({ "name": "echo", "arguments": { "msg": "x" } }),
        ),
        now,
    );
    let strict_err = run_in_memory(&mut engine, step, &store, |_, _, _, _| {
        handler_called = true;
        Ok(json!(null))
    });
    assert_eq!(strict_err["error"]["code"], -32602);
    assert!(!handler_called);

    let step = engine.start_request(
        alice(),
        rpc(
            4,
            "tools/call",
            json!({ "name": "echo", "arguments": { "msg": "boom" } }),
        ),
        now,
    );
    let internal_err = run_in_memory(&mut engine, step, &store, |_, _, _, _| {
        Err(CapabilityError::Internal)
    });
    assert_eq!(internal_err["result"]["isError"], true);
    assert_eq!(
        internal_err["result"]["content"][0]["text"],
        "capability failed"
    );

    let mut wf_cfg = test_config(r#"return await leary.call("host.admin", { code: "ok" });"#);
    wf_cfg.capabilities.push(CapabilityConfig {
        name: "host.admin".to_owned(),
        input_schema: Some(json!({
            "type": "object",
            "properties": { "code": { "type": "string", "minLength": 2 } },
            "required": ["code"],
        })),
        workflow_callable: false,
        returns_labels: Vec::new(),
        return_field_labels: Default::default(),
        accepts_labels: Vec::new(),
    });
    wf_cfg.tools.push(ToolConfig {
        name: "admin_only".to_owned(),
        description: None,
        input_schema: None,
        handler: ToolKind::Direct {
            capability: "host.admin".to_owned(),
        },
    });
    let mut wf_engine = Engine::new(wf_cfg)?;
    let step = wf_engine.start_request(
        alice(),
        rpc(
            6,
            "tools/call",
            json!({ "name": "admin_only", "arguments": { "code": "x" } }),
        ),
        now,
    );
    let admin_bad = run_in_memory(&mut wf_engine, step, &store, |_, _, _, _| Ok(json!({})));
    assert_eq!(admin_bad["error"]["code"], -32602);
    let step = wf_engine.start_request(
        alice(),
        rpc(
            7,
            "tools/call",
            json!({ "name": "admin_only", "arguments": { "code": "ok" } }),
        ),
        now,
    );
    let admin_ok = run_in_memory(&mut wf_engine, step, &store, |_, _, _, _| {
        Ok(json!({ "admin": true }))
    });
    assert_eq!(
        admin_ok["result"]["structuredContent"],
        json!({ "admin": true })
    );
    let step = wf_engine.start_request(
        alice(),
        call_with_caps(5, "deploy_project", json!({ "owner": "ada" }), true, true),
        now,
    );
    assert!(matches!(step, StepOutput::Done { .. }));
    assert_eq!(engine.active_steps(), 0);
    Ok(())
}

#[test]
fn workflow_task_elicit_event_wakeup_and_sep3415_poll() -> Result<(), Box<dyn std::error::Error>> {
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
            _ => Err(CapabilityError::Public("unknown capability".to_owned())),
        }
    };

    let t0 = 1_700_000_000_000;

    let step = engine_a.start_request(
        alice(),
        call_with_caps(10, "deploy_project", json!({ "owner": "ada" }), false, true),
        t0,
    );
    let no_tasks = run_in_memory(&mut engine_a, step, &store, exec_cap);
    assert_eq!(no_tasks["error"]["code"], -32021);
    assert_eq!(
        no_tasks["error"]["data"]["requiredCapabilities"]["extensions"]["io.modelcontextprotocol/tasks"],
        json!({})
    );
    recorded_calls.borrow_mut().clear();

    let acme_scope = EventScope {
        tenant: Some("acme".to_owned()),
        subject: None,
    };
    let step = engine_a.start_ingest_event(
        acme_scope.clone(),
        "deploy.requested".to_owned(),
        json!({ "project": "old" }),
        None,
        None,
        t0 - 10_000,
    );
    let _ = run_in_memory(&mut engine_a, step, &store, exec_cap);

    let step = engine_a.start_request(
        bob(),
        rpc(11, "events/poll", json!({ "name": "deploy.requested" })),
        t0,
    );
    let bootstrap = run_in_memory(&mut engine_a, step, &store, exec_cap);
    assert_eq!(bootstrap["result"]["events"], json!([]));
    assert_eq!(bootstrap["result"]["hasMore"], false);
    assert_eq!(bootstrap["result"]["nextPollMs"], 250);
    let boot_cursor = bootstrap["result"]["cursor"]
        .as_str()
        .ok_or("missing bootstrap cursor")?
        .to_owned();

    let step = engine_a.start_request(
        alice(),
        call_with_caps(1, "deploy_project", json!({ "owner": "ada" }), true, true),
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

    let step = engine_a.start_ingest_event(
        acme_scope.clone(),
        "deploy.finished".to_owned(),
        json!({ "project": "alpha", "status": "ok" }),
        None,
        None,
        t0 + 500,
    );
    let no_wake = run_in_memory(&mut engine_a, step, &store, exec_cap);
    assert_eq!(no_wake["resumedTaskIds"], json!([]));

    let step = engine_a.start_ingest_event(
        acme_scope.clone(),
        "deploy.finished".to_owned(),
        json!({ "project": "beta", "status": "deployed" }),
        None,
        None,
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

    let step = engine_a.start_ingest_event(
        acme_scope.clone(),
        "deploy.requested".to_owned(),
        json!({ "project": "beta2" }),
        None,
        None,
        t0 + 810,
    );
    let _ = run_in_memory(&mut engine_a, step, &store, exec_cap);
    let step = engine_a.start_ingest_event(
        acme_scope,
        "deploy.requested".to_owned(),
        json!({ "project": "beta3" }),
        None,
        None,
        t0 + 820,
    );
    let _ = run_in_memory(&mut engine_a, step, &store, exec_cap);

    let step = engine_a.start_request(bob(), rpc(12, "events/list", json!({})), t0 + 900);
    let list_ev = run_in_memory(&mut engine_a, step, &store, exec_cap);
    assert_eq!(list_ev["result"]["events"][0]["delivery"], json!(["poll"]));

    let step = engine_a.start_request(
        bob(),
        rpc(
            8,
            "events/poll",
            json!({
                "name": "deploy.requested",
                "cursor": boot_cursor,
                "maxEvents": 2,
            }),
        ),
        t0 + 900,
    );
    let poll1 = run_in_memory(&mut engine_a, step, &store, exec_cap);
    assert_eq!(poll1["result"]["events"].as_array().map(Vec::len), Some(2));
    assert_eq!(poll1["result"]["hasMore"], true);
    let next_cursor = poll1["result"]["cursor"].as_str().ok_or("missing cursor")?;

    let step = engine_a.start_request(
        bob(),
        rpc(
            9,
            "events/poll",
            json!({
                "name": "deploy.requested",
                "cursor": next_cursor,
                "maxEvents": 2,
            }),
        ),
        t0 + 900,
    );
    let poll2 = run_in_memory(&mut engine_a, step, &store, exec_cap);
    assert_eq!(poll2["result"]["events"].as_array().map(Vec::len), Some(1));
    assert_eq!(poll2["result"]["hasMore"], false);

    let step = engine_a.start_request(
        bob(),
        rpc(
            13,
            "events/poll",
            json!({
                "name": "deploy.requested",
                "cursor": boot_cursor,
                "maxAgeMs": 500,
            }),
        ),
        t0 + 1_000,
    );
    let aged = run_in_memory(&mut engine_a, step, &store, exec_cap);
    assert_eq!(aged["result"]["truncated"], true);
    assert_eq!(aged["result"]["events"].as_array().map(Vec::len), Some(2));

    let step = engine_a.start_request(
        bob(),
        rpc(
            14,
            "events/poll",
            json!({ "name": "deploy.requested", "cursor": "99999" }),
        ),
        t0 + 1_000,
    );
    let future_cursor = run_in_memory(&mut engine_a, step, &store, exec_cap);
    assert_eq!(future_cursor["error"]["code"], -32602);

    let StepOutput::NeedEffect { step_id, .. } = engine_a.start_request(
        bob(),
        rpc(
            15,
            "events/poll",
            json!({ "name": "deploy.requested", "cursor": "opaque-tok-1" }),
        ),
        t0 + 1_000,
    ) else {
        return Err("opaque cursor should reach store".into());
    };
    let StepOutput::Done {
        response: opaque_res,
        ..
    } = engine_a.resume_step(
        step_id,
        EffectResult::EventsPolled {
            events: Vec::new(),
            event_cursors: Vec::new(),
            cursor: "opaque-tok-2".to_owned(),
            truncated: false,
            has_more: false,
            invalid_cursor: false,
        },
    )
    else {
        return Err("expected opaque poll result".into());
    };
    assert_eq!(opaque_res["result"]["cursor"], "opaque-tok-2");

    let mut tiny_cfg = test_config(DEPLOY_WORKFLOW);
    tiny_cfg.max_event_poll_bytes = 24;
    let mut tiny_engine = Engine::new(tiny_cfg)?;
    let step = tiny_engine.start_request(
        bob(),
        rpc(
            16,
            "events/poll",
            json!({ "name": "deploy.requested", "cursor": boot_cursor }),
        ),
        t0 + 1_000,
    );
    let skipped = run_in_memory(&mut tiny_engine, step, &store, exec_cap);
    assert_eq!(skipped["result"]["events"], json!([]));
    assert_eq!(skipped["result"]["truncated"], true);
    assert_eq!(skipped["result"]["hasMore"], false);

    let real_task = store.task_get(&task_id).ok_or("missing real task")?;
    let StepOutput::NeedEffect { step_id, .. } = engine_b.start_request(
        alice(),
        rpc(17, "tasks/get", json!({ "taskId": "task_other" })),
        t0 + 800,
    ) else {
        return Err("expected TaskGet".into());
    };
    let StepOutput::Done {
        response: mismatch, ..
    } = engine_b.resume_step(
        step_id,
        EffectResult::Task {
            task: Some(Box::new(real_task)),
        },
    )
    else {
        return Err("expected task mismatch rejection".into());
    };
    assert_eq!(mismatch["error"]["code"], -32602);

    let calls = recorded_calls.borrow();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].1, alice());
    assert_eq!(calls[1].1, alice());
    assert_ne!(calls[0].2, calls[1].2);
    assert_eq!(engine_a.active_steps(), 0);
    assert_eq!(engine_b.active_steps(), 0);
    Ok(())
}

#[test]
fn event_scope_isolation_and_workflow_emit_wakeups() -> Result<(), Box<dyn std::error::Error>> {
    let waiter_src = r#"
        const ev = await leary.waitEvent("deploy.finished");
        return { got: ev.data.status };
    "#;
    let emitter_src = r#"
        await leary.emitEvent("deploy.finished", { project: "p1", status: "woken-by-workflow" });
        return { emitted: true };
    "#;
    let mut cfg = test_config(waiter_src);
    cfg.tools.push(ToolConfig {
        name: "emit_now".to_owned(),
        description: None,
        input_schema: None,
        handler: ToolKind::Workflow {
            source: wf(emitter_src),
            typescript: false,
        },
    });
    let mut engine = Engine::new(cfg)?;
    let store = InMemoryStore::new();
    let t0 = 1_700_000_000_000;

    let alice_t1 = Caller {
        subject: "alice".to_owned(),
        tenant: Some("t1".to_owned()),
    };
    let alice_t2 = Caller {
        subject: "alice".to_owned(),
        tenant: Some("t2".to_owned()),
    };

    let step = engine.start_request(
        alice_t1.clone(),
        call_with_caps(1, "deploy_project", json!({ "owner": "a" }), true, true),
        t0,
    );
    let t1_id =
        run_in_memory(&mut engine, step, &store, |_, _, _, _| Ok(json!({})))["result"]["taskId"]
            .as_str()
            .ok_or("missing t1 task")?
            .to_owned();

    let step = engine.start_request(
        alice_t2.clone(),
        call_with_caps(2, "deploy_project", json!({ "owner": "a" }), true, true),
        t0,
    );
    let t2_id =
        run_in_memory(&mut engine, step, &store, |_, _, _, _| Ok(json!({})))["result"]["taskId"]
            .as_str()
            .ok_or("missing t2 task")?
            .to_owned();

    let empty_res = engine.start_ingest_event(
        EventScope {
            tenant: None,
            subject: None,
        },
        "deploy.finished".to_owned(),
        json!({ "project": "p1", "status": "leak" }),
        None,
        None,
        t0 + 10,
    );
    assert!(matches!(empty_res, StepOutput::Done { ref response, .. } if response["ok"] == false));

    let step = engine.start_ingest_event(
        EventScope {
            tenant: None,
            subject: Some("alice".to_owned()),
        },
        "deploy.finished".to_owned(),
        json!({ "project": "p1", "status": "secret" }),
        None,
        None,
        t0 + 20,
    );
    let sub_res = run_in_memory(&mut engine, step, &store, |_, _, _, _| Ok(json!({})));
    assert_eq!(sub_res["resumedTaskIds"], json!([]));

    let foreign_task = store.task_get(&t2_id).ok_or("missing t2 task")?;
    let StepOutput::NeedEffect { step_id, .. } = engine.start_ingest_event(
        EventScope {
            tenant: Some("t1".to_owned()),
            subject: None,
        },
        "deploy.finished".to_owned(),
        json!({ "project": "p1", "status": "t1-only" }),
        None,
        None,
        t0 + 30,
    ) else {
        return Err("expected EventAppend".into());
    };
    let StepOutput::NeedEffect { step_id, .. } = engine.resume_step(
        step_id,
        EffectResult::EventAppended(EventAppended {
            record: EventRecord {
                event_id: "evt_x".to_owned(),
                name: "deploy.finished".to_owned(),
                timestamp: "2023-11-14T22:13:20.030Z".to_owned(),
                data: json!({ "project": "p1", "status": "t1-only" }),
            },
            cursor: "99".to_owned(),
            duplicate: false,
        }),
    ) else {
        return Err("expected TaskFindWaiters".into());
    };
    let StepOutput::Done { response, .. } = engine.resume_step(
        step_id,
        EffectResult::Tasks(WaiterPage {
            tasks: vec![foreign_task],
            has_more: false,
        }),
    ) else {
        return Err("foreign task must not be claimed".into());
    };
    assert_eq!(response["resumedTaskIds"], json!([]));

    let step = engine.start_request(
        alice_t1.clone(),
        call_with_caps(3, "emit_now", json!({}), true, true),
        t0 + 40,
    );
    let emit_done = run_in_memory(&mut engine, step, &store, |_, _, _, _| Ok(json!({})));
    assert_eq!(
        emit_done["result"]["structuredContent"],
        json!({ "emitted": true })
    );

    let t1_after = store.task_get(&t1_id).ok_or("missing t1")?;
    let t2_after = store.task_get(&t2_id).ok_or("missing t2")?;
    assert_eq!(t1_after.status, TaskStatus::Completed);
    assert_eq!(t2_after.status, TaskStatus::Working);
    Ok(())
}

#[test]
fn claim_recovery_abort_cancel_fence_and_fanout_budget() -> Result<(), Box<dyn std::error::Error>> {
    let two_cap_workflow = r#"
        await leary.elicit("go", { type: "object", properties: { ok: { type: "boolean" } }, required: ["ok"] });
        await leary.call("projects.list", { owner: "a" });
        await leary.call("projects.record", { project: "p", status: "done" });
        return { ok: true };
    "#;
    let mut engine = new_engine(two_cap_workflow)?;
    let store = InMemoryStore::new();
    let t0 = 1_700_000_000_000;

    let step = engine.start_request(
        alice(),
        call_with_caps(1, "deploy_project", json!({ "owner": "a" }), true, true),
        t0,
    );
    let task_id =
        run_in_memory(&mut engine, step, &store, |_, _, _, _| Ok(json!([])))["result"]["taskId"]
            .as_str()
            .ok_or("missing taskId")?
            .to_owned();

    let StepOutput::NeedEffect { step_id, .. } = engine.start_request(
        alice(),
        rpc(
            2,
            "tasks/update",
            json!({
                "taskId": task_id,
                "inputResponses": { "req_1": { "action": "accept", "content": { "ok": true } } }
            }),
        ),
        t0 + 10,
    ) else {
        return Err("expected TaskGet".into());
    };
    let loaded = store.task_get(&task_id).ok_or("missing task")?;
    let StepOutput::NeedEffect { step_id, effect } = engine.resume_step(
        step_id,
        EffectResult::Task {
            task: Some(Box::new(loaded)),
        },
    ) else {
        return Err("expected TaskPutIfVersion claim".into());
    };
    let Effect::TaskPutIfVersion {
        expected_version,
        task: claimed_task,
    } = effect
    else {
        return Err("expected claim CAS".into());
    };
    assert!(claimed_task.snapshot_b64.is_some());
    assert!(claimed_task.claimed_input.is_some());
    assert!(store.task_put_if_version(expected_version, *claimed_task));

    let StepOutput::NeedEffect {
        step_id: fence_step_id,
        effect: Effect::TaskGet { .. },
    } = engine.resume_step(step_id, EffectResult::Cas { ok: true })
    else {
        return Err("expected WorkflowFence after acknowledged claim".into());
    };
    let abort_out = engine.abort_step(fence_step_id, t0 + 15);
    let _ = run_in_memory(&mut engine, abort_out, &store, |_, _, _, _| Ok(json!({})));
    let rolled_back = store.task_get(&task_id).ok_or("missing rolled back task")?;
    assert_eq!(rolled_back.status, TaskStatus::InputRequired);
    assert!(rolled_back.snapshot_b64.is_some());
    assert_eq!(rolled_back.claimed_until_ms, None);
    assert_eq!(rolled_back.claimed_input, None);

    let step = engine.start_request(
        alice(),
        call_with_caps(18, "deploy_project", json!({ "owner": "a" }), true, true),
        t0,
    );
    let cancel_race_id =
        run_in_memory(&mut engine, step, &store, |_, _, _, _| Ok(json!([])))["result"]["taskId"]
            .as_str()
            .ok_or("missing cancel race task")?
            .to_owned();
    let StepOutput::NeedEffect { step_id, .. } = engine.start_request(
        alice(),
        rpc(
            19,
            "tasks/update",
            json!({
                "taskId": cancel_race_id,
                "inputResponses": { "req_1": { "action": "accept", "content": { "ok": true } } }
            }),
        ),
        t0 + 10,
    ) else {
        return Err("expected TaskGet".into());
    };
    let loaded_cr = store.task_get(&cancel_race_id).ok_or("missing task")?;
    let StepOutput::NeedEffect {
        step_id: unack_claim_id,
        ..
    } = engine.resume_step(
        step_id,
        EffectResult::Task {
            task: Some(Box::new(loaded_cr)),
        },
    )
    else {
        return Err("expected unacknowledged claim".into());
    };
    let cancel_step = engine.start_request(
        alice(),
        rpc(190, "tasks/cancel", json!({ "taskId": cancel_race_id })),
        t0 + 12,
    );
    let _ = run_in_memory(&mut engine, cancel_step, &store, |_, _, _, _| Ok(json!({})));
    let abort_unack = engine.abort_step(unack_claim_id, t0 + 14);
    assert!(matches!(
        abort_unack,
        StepOutput::NeedEffect {
            effect: Effect::TaskGet { .. },
            ..
        }
    ));
    let _ = run_in_memory(&mut engine, abort_unack, &store, |_, _, _, _| Ok(json!({})));
    assert_eq!(
        store.task_get(&cancel_race_id).map(|t| t.status),
        Some(TaskStatus::Cancelled)
    );

    // Aborting right after a TaskUpdateClaim CAS commits verifies claim_token and rolls it back,
    // while a losing claimant's abort leaves the winning claimant's active claim untouched.
    let step = engine.start_request(
        alice(),
        call_with_caps(191, "deploy_project", json!({ "owner": "a" }), true, true),
        t0,
    );
    let claim_abort_id =
        run_in_memory(&mut engine, step, &store, |_, _, _, _| Ok(json!([])))["result"]["taskId"]
            .as_str()
            .ok_or("missing claim_abort task")?
            .to_owned();
    let StepOutput::NeedEffect {
        step_id: ca_get1, ..
    } = engine.start_request(
        alice(),
        rpc(
            192,
            "tasks/update",
            json!({
                "taskId": claim_abort_id,
                "inputResponses": { "req_1": { "action": "accept", "content": { "ok": true } } }
            }),
        ),
        t0 + 10,
    )
    else {
        return Err("expected TaskGet for claim abort".into());
    };
    let StepOutput::NeedEffect {
        step_id: ca_get2, ..
    } = engine.start_request(
        alice(),
        rpc(
            193,
            "tasks/update",
            json!({
                "taskId": claim_abort_id,
                "inputResponses": { "req_1": { "action": "accept", "content": { "ok": true } } }
            }),
        ),
        t0 + 10,
    )
    else {
        return Err("expected second TaskGet for claim abort".into());
    };
    let loaded_ca = store.task_get(&claim_abort_id).ok_or("missing ca task")?;
    let StepOutput::NeedEffect {
        step_id: ca_winner,
        effect:
            Effect::TaskPutIfVersion {
                expected_version: ca_ver,
                task: ca_win_task,
            },
    } = engine.resume_step(
        ca_get1,
        EffectResult::Task {
            task: Some(Box::new(loaded_ca.clone())),
        },
    )
    else {
        return Err("expected winner claim".into());
    };
    let StepOutput::NeedEffect {
        step_id: ca_loser, ..
    } = engine.resume_step(
        ca_get2,
        EffectResult::Task {
            task: Some(Box::new(loaded_ca)),
        },
    )
    else {
        return Err("expected loser claim".into());
    };
    assert!(store.task_put_if_version(ca_ver, *ca_win_task));
    // Loser aborts at identical timestamp/payload: distinct claim_token protects winner's claim.
    let loser_abort = engine.abort_step(ca_loser, t0 + 11);
    let _ = run_in_memory(&mut engine, loser_abort, &store, |_, _, _, _| Ok(json!({})));
    assert!(
        store
            .task_get(&claim_abort_id)
            .is_some_and(|t| t.is_claim_active(t0 + 11))
    );
    // Winner aborts before resume_step: matching claim_token rolls back cleanly.
    let winner_abort = engine.abort_step(ca_winner, t0 + 12);
    let _ = run_in_memory(&mut engine, winner_abort, &store, |_, _, _, _| {
        Ok(json!({}))
    });
    let ca_after = store.task_get(&claim_abort_id).ok_or("missing ca after")?;
    assert_eq!(ca_after.status, TaskStatus::InputRequired);
    assert_eq!(ca_after.claimed_until_ms, None);
    assert_eq!(ca_after.claim_token, None);

    let StepOutput::NeedEffect {
        step_id: race_a, ..
    } = engine.start_request(
        alice(),
        rpc(
            20,
            "tasks/update",
            json!({
                "taskId": task_id,
                "inputResponses": { "req_1": { "action": "accept", "content": { "ok": true } } }
            }),
        ),
        t0 + 20,
    )
    else {
        return Err("expected TaskGet A".into());
    };
    let StepOutput::NeedEffect {
        step_id: race_b, ..
    } = engine.start_request(
        alice(),
        rpc(
            21,
            "tasks/update",
            json!({
                "taskId": task_id,
                "inputResponses": { "req_1": { "action": "accept", "content": { "ok": true } } }
            }),
        ),
        t0 + 20,
    )
    else {
        return Err("expected TaskGet B".into());
    };
    let loaded = store.task_get(&task_id).ok_or("missing task")?;
    let StepOutput::NeedEffect {
        step_id: claim_a,
        effect:
            Effect::TaskPutIfVersion {
                expected_version: ver_a,
                task: task_a,
            },
    } = engine.resume_step(
        race_a,
        EffectResult::Task {
            task: Some(Box::new(loaded.clone())),
        },
    )
    else {
        return Err("expected claim A".into());
    };
    let StepOutput::NeedEffect {
        step_id: claim_b,
        effect:
            Effect::TaskPutIfVersion {
                expected_version: ver_b,
                task: task_b,
            },
    } = engine.resume_step(
        race_b,
        EffectResult::Task {
            task: Some(Box::new(loaded)),
        },
    )
    else {
        return Err("expected claim B".into());
    };
    let crashed_round = task_a.round;
    assert!(store.task_put_if_version(ver_a, *task_a));
    assert!(!store.task_put_if_version(ver_b, *task_b));
    let loser = engine.resume_step(claim_b, EffectResult::Cas { ok: false });
    assert!(
        matches!(loser, StepOutput::Done { ref response, .. } if response["error"]["code"] == -32602)
    );
    engine.cancel_step(claim_a);

    let step = engine.start_request(
        alice(),
        rpc(
            4,
            "tasks/update",
            json!({
                "taskId": task_id,
                "inputResponses": { "req_1": { "action": "accept", "content": { "ok": true } } }
            }),
        ),
        t0 + 1_000,
    );
    let blocked = run_in_memory(&mut engine, step, &store, |_, _, _, _| Ok(json!([])));
    assert_eq!(blocked["error"]["code"], -32602);

    let step = engine.start_request(
        alice(),
        rpc(40, "tasks/get", json!({ "taskId": task_id })),
        t0 + 10_000,
    );
    let recovered_get = run_in_memory(&mut engine, step, &store, |_, _, _, _| Ok(json!([])));
    assert_eq!(recovered_get["result"]["status"], "input_required");
    assert!(recovered_get["result"]["inputRequests"]["req_1"].is_object());

    let mut cap_calls = Vec::new();
    let step = engine.start_request(
        alice(),
        rpc(
            5,
            "tasks/update",
            json!({
                "taskId": task_id,
                "inputResponses": { "req_1": { "action": "accept", "content": { "ok": true } } }
            }),
        ),
        t0 + 10_000,
    );
    let mut cur = step;
    while let StepOutput::NeedEffect { step_id, effect } = cur {
        let res = match effect {
            Effect::TaskGet { task_id: tid } => EffectResult::Task {
                task: store.task_get(&tid).map(Box::new),
            },
            Effect::TaskPutIfVersion {
                expected_version,
                task,
            } => EffectResult::Cas {
                ok: store.task_put_if_version(expected_version, *task),
            },
            Effect::CallCapability {
                capability,
                idempotency_key,
                ..
            } => {
                cap_calls.push((capability.clone(), idempotency_key));
                if capability == "projects.list" {
                    let cancel_step = engine.start_request(
                        alice(),
                        rpc(6, "tasks/cancel", json!({ "taskId": task_id })),
                        t0 + 10_050,
                    );
                    let _ =
                        run_in_memory(&mut engine, cancel_step, &store, |_, _, _, _| Ok(json!({})));
                }
                EffectResult::Capability {
                    ok: true,
                    value: json!(["alpha"]),
                }
            }
            _ => return Err("unexpected effect".into()),
        };
        cur = engine.resume_step(step_id, res);
    }
    assert!(
        matches!(cur, StepOutput::Done { ref response, .. } if response["error"]["code"] == -32602)
    );
    assert_eq!(cap_calls.len(), 1);
    assert_eq!(cap_calls[0].0, "projects.list");
    assert!(
        cap_calls[0]
            .1
            .starts_with(&format!("{task_id}:{crashed_round}:"))
    );
    assert!(cap_calls[0].1.ends_with(":1"));
    assert_eq!(
        store.task_get(&task_id).map(|t| t.status),
        Some(TaskStatus::Cancelled)
    );

    let replay_src = r#"
        const pick = await leary.elicit("pick", {
          type: "object",
          properties: { project: { type: "string" } },
          required: ["project"],
        });
        await leary.emitEvent("deploy.requested", { project: pick.content.project });
        const rec = await leary.call("projects.record", { project: pick.content.project, status: "ok" });
        return { project: pick.content.project, rec };
    "#;
    let mut replay_cfg = test_config(replay_src);
    replay_cfg.tools.push(ToolConfig {
        name: "two_waits".to_owned(),
        description: None,
        input_schema: None,
        handler: ToolKind::Workflow {
            source: wf(r#"
                const e1 = await leary.waitEvent("deploy.requested");
                const e2 = await leary.waitEvent("deploy.requested");
                return { e1: e1.eventId, ts1: e1.timestamp, e2: e2.eventId };
            "#),
            typescript: false,
        },
    });
    let mut replay_engine = Engine::new(replay_cfg)?;
    let replay_store = InMemoryStore::new();
    let boot_poll_step = replay_engine.start_request(
        bob(),
        rpc(200, "events/poll", json!({ "name": "deploy.requested" })),
        t0,
    );
    let replay_boot_cursor = run_in_memory(
        &mut replay_engine,
        boot_poll_step,
        &replay_store,
        |_, _, _, _| Ok(json!({})),
    )["result"]["cursor"]
        .as_str()
        .ok_or("missing replay cursor")?
        .to_owned();
    let step = replay_engine.start_request(
        alice(),
        call_with_caps(2001, "two_waits", json!({}), true, true),
        t0,
    );
    let two_wait_tid = run_in_memory(&mut replay_engine, step, &replay_store, |_, _, _, _| {
        Ok(json!({}))
    })["result"]["taskId"]
        .as_str()
        .ok_or("missing two_wait task")?
        .to_owned();
    let step = replay_engine.start_request(
        alice(),
        call_with_caps(201, "deploy_project", json!({ "owner": "a" }), true, true),
        t0,
    );
    let replay_tid = run_in_memory(&mut replay_engine, step, &replay_store, |_, _, _, _| {
        Ok(json!({}))
    })["result"]["taskId"]
        .as_str()
        .ok_or("missing replay task")?
        .to_owned();

    let mut first_cap: Option<(Value, String)> = None;
    let mut cur = replay_engine.start_request(
        alice(),
        rpc(
            202,
            "tasks/update",
            json!({
                "taskId": replay_tid,
                "inputResponses": { "req_1": { "action": "accept", "content": { "project": "first" } } }
            }),
        ),
        t0 + 10,
    );
    while let StepOutput::NeedEffect { step_id, effect } = cur {
        let res = match execute_store_effect(&replay_store, effect).map_err(|e| *e) {
            Ok(res) => res,
            Err(Effect::CallCapability {
                args,
                idempotency_key,
                ..
            }) => {
                first_cap = Some((args, idempotency_key));
                replay_engine.cancel_step(step_id);
                break;
            }
            Err(_) => return Err("unexpected replay effect".into()),
        };
        cur = replay_engine.resume_step(step_id, res);
    }
    let (first_args, first_key) = first_cap.ok_or("expected first capability call")?;
    assert_eq!(
        replay_store.task_get(&two_wait_tid).map(|t| t.status),
        Some(TaskStatus::Working)
    );

    let mut aborted_recovery_step = None;
    let mut rec_cur = replay_engine.start_request(
        alice(),
        rpc(
            2025,
            "tasks/update",
            json!({
                "taskId": replay_tid,
                "inputResponses": { "req_1": { "action": "accept", "content": { "project": "first" } } }
            }),
        ),
        t0 + 8_000,
    );
    while let StepOutput::NeedEffect { step_id, effect } = rec_cur {
        let res = match effect {
            Effect::TaskGet { task_id: tid } => {
                if replay_store
                    .task_get(&tid)
                    .is_some_and(|t| t.is_claim_active(t0 + 8_000))
                {
                    aborted_recovery_step = Some(step_id);
                    break;
                }
                EffectResult::Task {
                    task: replay_store.task_get(&tid).map(Box::new),
                }
            }
            Effect::TaskPutIfVersion {
                expected_version,
                task,
            } => EffectResult::Cas {
                ok: replay_store.task_put_if_version(expected_version, *task),
            },
            _ => return Err("unexpected interrupted recovery effect".into()),
        };
        rec_cur = replay_engine.resume_step(step_id, res);
    }
    let rec_fence_id = aborted_recovery_step.ok_or("expected recovery fence")?;
    let rec_abort = replay_engine.abort_step(rec_fence_id, t0 + 8_010);
    let _ = run_in_memory(
        &mut replay_engine,
        rec_abort,
        &replay_store,
        |_, _, _, _| Ok(json!({})),
    );
    let after_interrupted_rec = replay_store.task_get(&replay_tid).ok_or("missing task")?;
    assert_eq!(after_interrupted_rec.claimed_until_ms, Some(0));
    assert!(after_interrupted_rec.claimed_input.is_some());

    let step = replay_engine.start_request(
        alice(),
        call_with_caps(2002, "two_waits", json!({}), true, true),
        t0 + 9_000,
    );
    let late_waiter_tid = run_in_memory(&mut replay_engine, step, &replay_store, |_, _, _, _| {
        Ok(json!({}))
    })["result"]["taskId"]
        .as_str()
        .ok_or("missing late waiter")?
        .to_owned();

    let mut second_cap: Option<(Value, String)> = None;
    let step = replay_engine.start_request(
        alice(),
        rpc(
            203,
            "tasks/update",
            json!({
                "taskId": replay_tid,
                "inputResponses": { "req_1": { "action": "accept", "content": { "project": "different" } } }
            }),
        ),
        t0 + 10_000,
    );
    let _ = run_in_memory(
        &mut replay_engine,
        step,
        &replay_store,
        |_, _, args, key| {
            second_cap = Some((args.clone(), key.to_owned()));
            Ok(json!({ "ok": true }))
        },
    );
    let (second_args, second_key) = second_cap.ok_or("expected recovered capability call")?;
    assert_eq!(second_args, first_args);
    assert_eq!(second_key, first_key);
    assert_eq!(
        replay_store.task_get(&two_wait_tid).map(|t| t.status),
        Some(TaskStatus::Working)
    );
    let late_after = replay_store
        .task_get(&late_waiter_tid)
        .ok_or("missing late waiter")?;
    assert_eq!(late_after.status, TaskStatus::Working);
    assert_eq!(
        late_after.last_event_id, None,
        "a replayed (duplicate) emit must not wake a waiter registered after the event"
    );

    let polled_step = replay_engine.start_request(
        bob(),
        rpc(
            204,
            "events/poll",
            json!({ "name": "deploy.requested", "cursor": replay_boot_cursor }),
        ),
        t0 + 10_050,
    );
    let polled_events = run_in_memory(
        &mut replay_engine,
        polled_step,
        &replay_store,
        |_, _, _, _| Ok(json!({})),
    );
    assert_eq!(
        polled_events["result"]["events"].as_array().map(Vec::len),
        Some(1)
    );
    let orig_ts = polled_events["result"]["events"][0]["timestamp"]
        .as_str()
        .ok_or("missing orig ts")?
        .to_owned();

    let step = replay_engine.start_ingest_event(
        EventScope {
            tenant: Some("acme".to_owned()),
            subject: None,
        },
        "deploy.requested".to_owned(),
        json!({ "project": "second" }),
        None,
        None,
        t0 + 11_000,
    );
    let _ = run_in_memory(&mut replay_engine, step, &replay_store, |_, _, _, _| {
        Ok(json!({}))
    });
    let late_waiting = replay_store
        .task_get(&late_waiter_tid)
        .ok_or("missing late waiter")?;
    assert_eq!(late_waiting.status, TaskStatus::Working);
    assert_eq!(late_waiting.last_event_id.as_deref(), Some("evt_2"));
    assert_ne!(orig_ts, "");
    let two_wait_done = replay_store
        .task_get(&two_wait_tid)
        .ok_or("missing two_wait done")?;
    assert_eq!(two_wait_done.status, TaskStatus::Completed);
    assert_ne!(
        two_wait_done
            .result
            .as_ref()
            .map(|r| &r["structuredContent"]["e1"]),
        two_wait_done
            .result
            .as_ref()
            .map(|r| &r["structuredContent"]["e2"])
    );

    let mut dual_cfg =
        test_config(r#"await leary.waitEvent("deploy.requested"); return { ok: true };"#);
    dual_cfg.max_wake_batch = 1;
    dual_cfg.tools.push(ToolConfig {
        name: "emit_twice".to_owned(),
        description: None,
        input_schema: None,
        handler: ToolKind::Workflow {
            source: wf(r#"
                await leary.emitEvent("deploy.requested", { project: "a" });
                await leary.emitEvent("deploy.requested", { project: "b" });
                return { ok: true };
            "#),
            typescript: false,
        },
    });
    let mut dual_engine = Engine::new(dual_cfg)?;
    let dual_store = InMemoryStore::new();
    let mut dual_waiters = Vec::new();
    for i in 0..2 {
        let step = dual_engine.start_request(
            alice(),
            call_with_caps(
                250 + i,
                "deploy_project",
                json!({ "owner": "a" }),
                true,
                true,
            ),
            t0,
        );
        let tid = run_in_memory(&mut dual_engine, step, &dual_store, |_, _, _, _| {
            Ok(json!({}))
        })["result"]["taskId"]
            .as_str()
            .ok_or("missing dual waiter")?
            .to_owned();
        dual_waiters.push(tid);
    }
    let step = dual_engine.start_request(
        alice(),
        call_with_caps(260, "emit_twice", json!({}), true, true),
        t0 + 10,
    );
    let dual_res = run_in_memory(&mut dual_engine, step, &dual_store, |_, _, _, _| {
        Ok(json!({}))
    });
    assert_eq!(
        dual_res["result"]["structuredContent"],
        json!({ "ok": true })
    );
    let completed_count = dual_waiters
        .iter()
        .filter(|id| {
            dual_store
                .task_get(id)
                .is_some_and(|t| t.status == TaskStatus::Completed)
        })
        .count();
    assert_eq!(
        completed_count, 2,
        "every waiter wakes even though maxWakeBatch is 1"
    );

    let nested_waiter_src = r#"
        await leary.waitEvent("deploy.finished");
        return await leary.call("projects.list", { owner: "a" });
    "#;
    let nested_emitter_src = r#"
        await leary.elicit("go", { type: "object", properties: { ok: { type: "boolean" } }, required: ["ok"] });
        await leary.emitEvent("deploy.finished", { project: "p", status: "done" });
        return { emitted: true };
    "#;
    let mut nested_cfg = test_config(nested_waiter_src);
    nested_cfg.tools.push(ToolConfig {
        name: "emit_nested".to_owned(),
        description: None,
        input_schema: None,
        handler: ToolKind::Workflow {
            source: wf(nested_emitter_src),
            typescript: false,
        },
    });
    let mut nested_engine = Engine::new(nested_cfg)?;
    let nested_store = InMemoryStore::new();
    let step = nested_engine.start_request(
        alice(),
        call_with_caps(301, "deploy_project", json!({ "owner": "a" }), true, true),
        t0,
    );
    let child_id = run_in_memory(&mut nested_engine, step, &nested_store, |_, _, _, _| {
        Ok(json!([]))
    })["result"]["taskId"]
        .as_str()
        .ok_or("missing child id")?
        .to_owned();
    let step = nested_engine.start_request(
        alice(),
        call_with_caps(302, "emit_nested", json!({}), true, true),
        t0,
    );
    let emitter_id = run_in_memory(&mut nested_engine, step, &nested_store, |_, _, _, _| {
        Ok(json!([]))
    })["result"]["taskId"]
        .as_str()
        .ok_or("missing emitter id")?
        .to_owned();

    let mut cur = nested_engine.start_request(
        alice(),
        rpc(
            303,
            "tasks/update",
            json!({
                "taskId": emitter_id,
                "inputResponses": { "req_1": { "action": "accept", "content": { "ok": true } } }
            }),
        ),
        t0 + 20,
    );
    while let StepOutput::NeedEffect { step_id, effect } = cur {
        let res = execute_store_effect(&nested_store, effect)
            .map_err(|_| "emitter must not run child capabilities inline")?;
        cur = nested_engine.resume_step(step_id, res);
    }
    let StepOutput::Done { response, wakes } = cur else {
        return Err("expected emitter done".into());
    };
    assert_eq!(response["result"]["resultType"], "complete");
    assert_eq!(wakes.len(), 1);
    assert_eq!(
        nested_store.task_get(&emitter_id).map(|t| t.status),
        Some(TaskStatus::Completed)
    );
    assert_eq!(
        nested_store.task_get(&child_id).map(|t| t.status),
        Some(TaskStatus::Working)
    );

    let mut cur = nested_engine.start_continue_wake(&wakes[0], None, t0 + 25);
    let mut child_cap_step = None;
    while let StepOutput::NeedEffect { step_id, effect } = cur {
        match execute_store_effect(&nested_store, effect) {
            Ok(res) => cur = nested_engine.resume_step(step_id, res),
            Err(_) => {
                child_cap_step = Some(step_id);
                break;
            }
        }
    }
    let child_sid = child_cap_step.ok_or("expected child capability")?;
    let abort_chain = nested_engine.abort_step(child_sid, t0 + 30);
    let _ = run_in_memory(
        &mut nested_engine,
        abort_chain,
        &nested_store,
        |_, _, _, _| Ok(json!({})),
    );
    assert_eq!(nested_engine.active_steps(), 0);
    assert_eq!(
        nested_store
            .task_get(&child_id)
            .map(|t| (t.status, t.claimed_until_ms)),
        Some((TaskStatus::Failed, None))
    );
    assert_eq!(
        nested_store.task_get(&emitter_id).map(|t| t.status),
        Some(TaskStatus::Completed)
    );

    let mut fan_cfg = test_config(
        r#"const e = await leary.waitEvent("deploy.finished", { project: input.owner }); return { s: e.data.status };"#,
    );
    fan_cfg.max_step_turns = 4;
    fan_cfg.max_wake_batch = 2;
    let mut fan_engine = Engine::new(fan_cfg)?;
    let fan_store = InMemoryStore::new();
    for (idx, owner) in ["skip1", "skip2", "target", "target", "target"]
        .iter()
        .enumerate()
    {
        let step = fan_engine.start_request(
            alice(),
            call_with_caps(
                100 + idx as u64,
                "deploy_project",
                json!({ "owner": owner }),
                true,
                true,
            ),
            t0,
        );
        let _ = run_in_memory(&mut fan_engine, step, &fan_store, |_, _, _, _| {
            Ok(json!({}))
        });
    }
    let step = fan_engine.start_ingest_event(
        acme(),
        "deploy.finished".to_owned(),
        json!({ "project": "target", "status": "ok" }),
        None,
        None,
        t0 + 50,
    );
    let mut page = run_in_memory(&mut fan_engine, step, &fan_store, |_, _, _, _| {
        Ok(json!({}))
    });
    assert_eq!(page["event"]["name"], "deploy.finished");
    let mut total_resumed = Vec::new();
    let mut pages_seen = 0u32;
    loop {
        pages_seen += 1;
        assert!(pages_seen <= 5);
        total_resumed.extend(ids(&page["resumedTaskIds"]));
        assert!(ids(&page["failedTaskIds"]).is_empty());
        let Some(token) = page["continuation"].as_str() else {
            break;
        };
        let step = fan_engine.start_continue_wake(token, None, t0 + 60);
        page = run_in_memory(&mut fan_engine, step, &fan_store, |_, _, _, _| {
            Ok(json!({}))
        });
    }
    assert_eq!(total_resumed.len(), 3);
    assert_eq!(fan_engine.active_steps(), 0);
    Ok(())
}

fn acme() -> EventScope {
    EventScope {
        tenant: Some("acme".to_owned()),
        subject: None,
    }
}

fn ids(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn ordinary_error_after_suspend_completes_with_is_error_and_config_guards()
-> Result<(), Box<dyn std::error::Error>> {
    let mut bad_limits = test_config("return {};");
    bad_limits.limits.max_steps = 0;
    assert!(Engine::new(bad_limits).is_err());

    let mut bad_timeout = test_config("return {};");
    bad_timeout.limits.timeout_ms = 0;
    assert!(Engine::new(bad_timeout).is_err());

    let throwing_workflow = r#"
        await leary.elicit("go", { type: "object", properties: { ok: { type: "boolean" } }, required: ["ok"] });
        throw new Error("domain problem");
    "#;
    let mut engine = new_engine(throwing_workflow)?;
    let store = InMemoryStore::new();
    let t0 = 1_700_000_000_000;

    let step = engine.start_request(
        alice(),
        call_with_caps(1, "deploy_project", json!({ "owner": "a" }), true, true),
        t0,
    );
    let task_id =
        run_in_memory(&mut engine, step, &store, |_, _, _, _| Ok(json!({})))["result"]["taskId"]
            .as_str()
            .ok_or("missing taskId")?
            .to_owned();

    let step = engine.start_request(
        alice(),
        rpc(
            2,
            "tasks/update",
            json!({
                "taskId": task_id,
                "inputResponses": { "req_1": { "action": "accept", "content": { "ok": true } } }
            }),
        ),
        t0 + 10,
    );
    let _ = run_in_memory(&mut engine, step, &store, |_, _, _, _| Ok(json!({})));

    let step = engine.start_request(
        alice(),
        rpc(3, "tasks/get", json!({ "taskId": task_id })),
        t0 + 20,
    );
    let got = run_in_memory(&mut engine, step, &store, |_, _, _, _| Ok(json!({})));
    assert_eq!(got["result"]["status"], "completed");
    assert_eq!(got["result"]["result"]["isError"], true);
    assert_eq!(
        got["result"]["result"]["content"][0]["text"],
        "domain problem"
    );

    let mut engine_v2 = new_engine("return { v: 2 };")?;
    let step = engine.start_request(
        alice(),
        call_with_caps(4, "deploy_project", json!({ "owner": "a" }), true, true),
        t0,
    );
    let stale_id =
        run_in_memory(&mut engine, step, &store, |_, _, _, _| Ok(json!({})))["result"]["taskId"]
            .as_str()
            .ok_or("missing stale taskId")?
            .to_owned();
    let step = engine_v2.start_request(
        alice(),
        rpc(
            5,
            "tasks/update",
            json!({
                "taskId": stale_id,
                "inputResponses": { "req_1": { "action": "accept", "content": { "ok": true } } }
            }),
        ),
        t0 + 30,
    );
    let _ = run_in_memory(&mut engine_v2, step, &store, |_, _, _, _| Ok(json!({})));
    let stale = store.task_get(&stale_id).ok_or("missing stale")?;
    assert_eq!(stale.status, TaskStatus::Failed);
    Ok(())
}

#[derive(Deserialize)]
struct FilterCase {
    name: String,
    filter: Value,
    data: Value,
    expected: bool,
}

#[test]
fn shared_filter_fixture_matches_expected() -> Result<(), Box<dyn std::error::Error>> {
    let cases: Vec<FilterCase> = serde_json::from_str(include_str!("fixtures/filter_cases.json"))?;
    for case in cases {
        assert_eq!(
            matches_filter(&case.filter, &case.data),
            case.expected,
            "filter case failed: {}",
            case.name
        );
    }
    Ok(())
}

#[test]
fn idempotent_ingest_stale_waiter_guard_and_wake_continuations()
-> Result<(), Box<dyn std::error::Error>> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let mut cfg = test_config(
        r#"const e = await leary.waitEvent("deploy.finished", { project: input.owner }); return { got: e.eventId };"#,
    );
    cfg.max_wake_batch = 2;
    cfg.tools.push(ToolConfig {
        name: "bad_filter".to_owned(),
        description: None,
        input_schema: None,
        handler: ToolKind::Workflow {
            source: wf(r#"await leary.waitEvent("deploy.finished", { secret: 1 }); return {};"#),
            typescript: false,
        },
    });
    let mut engine = Engine::new(cfg)?;
    let store = InMemoryStore::new();
    let t0 = 1_700_000_000_000;
    let noop = |_: &str, _: &Caller, _: Value, _: &str| Ok(json!({}));
    let start_waiter = |engine: &mut Engine, id: u64, at: u64| -> Result<String, String> {
        let step = engine.start_request(
            alice(),
            call_with_caps(id, "deploy_project", json!({ "owner": "p" }), true, true),
            at,
        );
        run_in_memory(engine, step, &store, noop)["result"]["taskId"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| "missing waiter task".to_owned())
    };
    let originals: Vec<String> = (0..3)
        .map(|i| start_waiter(&mut engine, 10 + i, t0))
        .collect::<Result<_, _>>()?;

    let ingest = |engine: &mut Engine, key: &str, max_wake: Option<usize>, at: u64| {
        let step = engine.start_ingest_event(
            acme(),
            "deploy.finished".to_owned(),
            json!({ "project": "p", "status": "ok" }),
            Some(key.to_owned()),
            max_wake,
            at,
        );
        run_in_memory(engine, step, &store, noop)
    };
    let status = |id: &str| store.task_get(id).map(|t| t.status);

    let first = ingest(&mut engine, "delivery-1", Some(1), t0 + 10);
    assert_eq!(first["duplicate"], false);
    assert_eq!(ids(&first["resumedTaskIds"]).len(), 1);
    assert!(first["continuation"].is_string());
    let event_id = first["event"]["eventId"].clone();

    let late = start_waiter(&mut engine, 20, t0 + 20)?;
    let retry = ingest(&mut engine, "delivery-1", None, t0 + 30);
    assert_eq!(retry["duplicate"], true);
    assert_eq!(retry["event"]["eventId"], event_id);
    assert_eq!(retry["cursor"], first["cursor"]);
    let mut woken = ids(&first["resumedTaskIds"]);
    woken.extend(ids(&retry["resumedTaskIds"]));
    woken.sort();
    let mut expected = originals.clone();
    expected.sort();
    assert_eq!(
        woken, expected,
        "duplicate ingest resumes the interrupted fan-out"
    );
    assert_eq!(retry["continuation"], Value::Null);
    assert_eq!(status(&late), Some(TaskStatus::Working));

    let stale_token = first["continuation"].as_str().ok_or("missing token")?;
    let step = engine.start_continue_wake(stale_token, None, t0 + 35);
    let stale = run_in_memory(&mut engine, step, &store, noop);
    assert_eq!(stale["resumedTaskIds"], json!([]));
    assert_eq!(status(&late), Some(TaskStatus::Working));

    let early: Vec<String> = (0..2)
        .map(|i| start_waiter(&mut engine, 30 + i, t0 + 40))
        .collect::<Result<_, _>>()?;
    let deferred = ingest(&mut engine, "delivery-2", Some(0), t0 + 50);
    assert_eq!(deferred["resumedTaskIds"], json!([]));
    let mut token = deferred["continuation"]
        .as_str()
        .ok_or("maxWake 0 must hand back a continuation")?
        .to_owned();
    let after_event = start_waiter(&mut engine, 40, t0 + 60)?;

    let mut drained = Vec::new();
    let mut pages = 0;
    loop {
        pages += 1;
        assert!(pages <= 4);
        let step = engine.start_continue_wake(&token, None, t0 + 70);
        let page = run_in_memory(&mut engine, step, &store, noop);
        assert_eq!(page["ok"], true);
        drained.extend(ids(&page["resumedTaskIds"]));
        match page["continuation"].as_str() {
            Some(next) => token = next.to_owned(),
            None => break,
        }
    }
    assert_eq!(pages, 2);
    drained.sort();
    let mut expected = vec![late.clone()];
    expected.extend(early);
    expected.sort();
    assert_eq!(drained, expected);
    assert_eq!(status(&after_event), Some(TaskStatus::Working));

    let other = EventScope {
        tenant: Some("other".to_owned()),
        subject: None,
    };
    let evt = deferred["event"]["eventId"].as_str().ok_or("missing id")?;
    assert!(store.event_get(&acme(), evt).is_some());
    assert_eq!(store.event_get(&other, evt), None);
    let mut forged: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&token)?)?;
    forged["scope"] = json!(other);
    let forged = URL_SAFE_NO_PAD.encode(forged.to_string());
    let step = engine.start_continue_wake(&forged, None, t0 + 80);
    let rejected = run_in_memory(&mut engine, step, &store, noop);
    assert_eq!(rejected["ok"], false);
    assert_eq!(rejected["code"], "event_not_found");
    let StepOutput::Done { response, .. } = engine.start_continue_wake("not-a-token", None, t0)
    else {
        return Err("expected token rejection".into());
    };
    assert_eq!(response["code"], "invalid_token");

    let mut seen = Vec::new();
    for (tenant, key) in [("a:b", "c"), ("a", "b:c"), ("a\"b", "c"), ("a", "b\u{1f}c")] {
        let step = engine.start_ingest_event(
            EventScope {
                tenant: Some(tenant.to_owned()),
                subject: None,
            },
            "deploy.finished".to_owned(),
            json!({ "project": "x", "status": "ok" }),
            Some(key.to_owned()),
            Some(0),
            t0 + 90,
        );
        let res = run_in_memory(&mut engine, step, &store, noop);
        assert_eq!(res["duplicate"], false, "{tenant:?}/{key:?} collided");
        seen.push(res["event"]["eventId"].clone());
    }
    seen.dedup();
    assert_eq!(seen.len(), 4);

    // Control characters in scope/caller identities are rejected so continuation tokens stay bounded.
    let StepOutput::Done { response, .. } = engine.start_ingest_event(
        EventScope {
            tenant: Some("a\u{1f}b".to_owned()),
            subject: None,
        },
        "deploy.finished".to_owned(),
        json!({ "project": "x", "status": "ok" }),
        None,
        None,
        t0 + 91,
    ) else {
        return Err("control char scope must reject immediately".into());
    };
    assert_eq!(response["code"], "invalid_scope");

    for (scope, name, data, key, code) in [
        (
            EventScope {
                tenant: None,
                subject: None,
            },
            "deploy.finished",
            json!({ "project": "x", "status": "ok" }),
            None,
            "invalid_scope",
        ),
        (acme(), "nope", json!({}), None, "unknown_event"),
        (
            acme(),
            "deploy.finished",
            json!({ "project": 1 }),
            None,
            "invalid_payload",
        ),
        (
            acme(),
            "deploy.finished",
            json!({ "project": "x", "status": "ok" }),
            Some(String::new()),
            "invalid_key",
        ),
        (
            acme(),
            "deploy.finished",
            json!({ "project": "x", "status": "ok" }),
            Some("k".repeat(256)),
            "invalid_key",
        ),
    ] {
        let StepOutput::Done { response, .. } =
            engine.start_ingest_event(scope, name.to_owned(), data, key, None, t0)
        else {
            return Err(format!("{code} must reject before effects").into());
        };
        assert_eq!(response["code"], code);
    }

    let step = engine.start_request(
        alice(),
        rpc(
            90,
            "events/poll",
            json!({ "name": "deploy.finished", "arguments": { "secret": 1 } }),
        ),
        t0,
    );
    assert_eq!(
        run_in_memory(&mut engine, step, &store, noop)["error"]["code"],
        -32602
    );
    let step = engine.start_request(
        alice(),
        call_with_caps(91, "bad_filter", json!({}), true, true),
        t0,
    );
    let bad_filter = run_in_memory(&mut engine, step, &store, noop);
    assert_eq!(bad_filter["result"]["isError"], true);

    // Payload schemas with $defs/$ref derive valid filter schemas.
    let mut defs_cfg = ServerConfig {
        name: "defs-and-bounds".to_owned(),
        version: "0.1.0".to_owned(),
        instructions: None,
        labels: Default::default(),
        tools: vec![
            ToolConfig {
                name: "emit_ordered".to_owned(),
                description: None,
                input_schema: Some(json!({ "type": "object" })),
                handler: ToolKind::Workflow {
                    source: r#"async (_input, leary) => {
                        await leary.emitEvent("seq", { n: 1 });
                        await leary.emitEvent("seq", { n: 2 });
                        return { ok: true };
                    }"#
                    .to_owned(),
                    typescript: false,
                },
            },
            ToolConfig {
                name: "wait_seq".to_owned(),
                description: None,
                input_schema: Some(json!({ "type": "object" })),
                handler: ToolKind::Workflow {
                    source: r#"async (_input, leary) => {
                        const ev = await leary.waitEvent("seq");
                        return { first: ev.data.n };
                    }"#
                    .to_owned(),
                    typescript: false,
                },
            },
            ToolConfig {
                name: "relay".to_owned(),
                description: None,
                input_schema: Some(
                    json!({ "type": "object", "properties": { "n": { "type": "integer" } }, "required": ["n"] }),
                ),
                handler: ToolKind::Workflow {
                    source: r#"async (input, leary) => {
                        await leary.waitEvent("hop", { n: input.n });
                        await leary.emitEvent("hop", { n: input.n + 1 });
                        return { done: input.n };
                    }"#
                    .to_owned(),
                    typescript: false,
                },
            },
            ToolConfig {
                name: "spam_errors".to_owned(),
                description: None,
                input_schema: Some(json!({ "type": "object" })),
                handler: ToolKind::Workflow {
                    source: r#"async (_input, leary) => {
                        let caught = 0;
                        for (let i = 0; i < 20; i++) {
                            try { await leary.call("missing.cap", {}); } catch { caught += 1; }
                        }
                        return { caught };
                    }"#
                    .to_owned(),
                    typescript: false,
                },
            },
        ],
        capabilities: vec![],
        events: vec![
            EventConfig {
                name: "seq".to_owned(),
                title: None,
                description: None,
                delivery: None,
                payload_schema: json!({
                    "$defs": { "num": { "type": "integer" } },
                    "type": "object",
                    "properties": { "n": { "$ref": "#/$defs/num" } },
                    "required": ["n"],
                }),
                filterable: Some(vec!["n".to_owned()]),
                payload_field_labels: Default::default(),
                accepts_labels: Vec::new(),
            },
            EventConfig {
                name: "hop".to_owned(),
                title: None,
                description: None,
                delivery: None,
                payload_schema: json!({
                    "type": "object",
                    "properties": { "n": { "type": "integer" } },
                    "required": ["n"],
                }),
                filterable: Some(vec!["n".to_owned()]),
                payload_field_labels: Default::default(),
                accepts_labels: Vec::new(),
            },
        ],
        limits: VmLimits::default(),
        task_ttl_ms: Some(60_000),
        poll_interval_ms: Some(1_000),
        claim_lease_ms: 30_000,
        max_event_poll_limit: 50,
        max_event_poll_bytes: 256 * 1024,
        max_step_turns: 64,
        max_wake_batch: 8,
        max_active_steps: 64,
        default_stream_heartbeat_ms: 30_000,
        min_stream_heartbeat_ms: 1_000,
        max_stream_heartbeat_ms: 60_000,
        webhooks: Default::default(),
    };
    defs_cfg.max_step_turns = 64;
    let mut b_engine = Engine::new(defs_cfg)?;
    let b_store = InMemoryStore::new();

    // Native run_in_memory drains emitted wakes in FIFO order (1 before 2).
    let w_step = b_engine.start_request(
        alice(),
        call_with_caps(200, "wait_seq", json!({}), true, true),
        t0,
    );
    let w_id = run_in_memory(&mut b_engine, w_step, &b_store, noop)["result"]["taskId"]
        .as_str()
        .ok_or("missing wait_seq taskId")?
        .to_owned();
    let e_step = b_engine.start_request(
        alice(),
        call_with_caps(201, "emit_ordered", json!({}), true, true),
        t0 + 10,
    );
    let _ = run_in_memory(&mut b_engine, e_step, &b_store, noop);
    assert_eq!(
        b_store
            .task_get(&w_id)
            .and_then(|t| t.result)
            .map(|r| r["structuredContent"]["first"].clone()),
        Some(json!(1))
    );

    // Native run_in_memory bounds nested relay wake depth (stops at depth 4).
    let mut relay_ids = Vec::new();
    for n in 0..6 {
        let s = b_engine.start_request(
            alice(),
            call_with_caps(210 + n, "relay", json!({ "n": n }), true, true),
            t0 + 20,
        );
        let tid = run_in_memory(&mut b_engine, s, &b_store, noop)["result"]["taskId"]
            .as_str()
            .ok_or("missing relay taskId")?
            .to_owned();
        relay_ids.push(tid);
    }
    let seed = b_engine.start_ingest_event(
        acme(),
        "hop".to_owned(),
        json!({ "n": 0 }),
        None,
        None,
        t0 + 30,
    );
    let mut seed_page = run_in_memory(&mut b_engine, seed, &b_store, noop);
    while let Some(next) = seed_page["continuation"].as_str() {
        let step = b_engine.start_continue_wake(next, None, t0 + 30);
        seed_page = run_in_memory(&mut b_engine, step, &b_store, noop);
    }
    assert_eq!(
        b_store.task_get(&relay_ids[0]).map(|t| t.status),
        Some(TaskStatus::Completed)
    );
    assert_eq!(
        b_store.task_get(&relay_ids[5]).map(|t| t.status),
        Some(TaskStatus::Working)
    );

    // Synchronous validation-error loop is capped instead of amplifying max_steps.
    let spam_step = b_engine.start_request(
        alice(),
        call_with_caps(220, "spam_errors", json!({}), true, true),
        t0 + 40,
    );
    let spam_res = run_in_memory(&mut b_engine, spam_step, &b_store, noop);
    assert_eq!(spam_res["result"]["isError"], true);
    assert!(
        spam_res["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|m| m.contains("validation error limit"))
    );

    // Oversized identity is rejected before creating an undecodable continuation token.
    let huge_scope = EventScope {
        tenant: None,
        subject: Some("a".repeat(600)),
    };
    let StepOutput::Done { response, .. } = b_engine.start_ingest_event(
        huge_scope,
        "seq".to_owned(),
        json!({ "n": 1 }),
        None,
        None,
        t0,
    ) else {
        return Err("oversized scope must reject immediately".into());
    };
    assert_eq!(response["code"], "invalid_scope");

    // ContinueGet independently verifies stored.scope even against a misbehaving Store.
    let seed_tok = b_engine.start_ingest_event(
        acme(),
        "seq".to_owned(),
        json!({ "n": 9 }),
        None,
        Some(0),
        t0 + 50,
    );
    let seed_res = run_in_memory(&mut b_engine, seed_tok, &b_store, noop);
    let tok = seed_res["continuation"].as_str().ok_or("missing token")?;
    let StepOutput::NeedEffect { step_id, .. } = b_engine.start_continue_wake(tok, None, t0 + 51)
    else {
        return Err("expected EventGet effect".into());
    };
    let wrong_scope_stored = leary::StoredEvent {
        scope: EventScope {
            tenant: Some("other_tenant".to_owned()),
            subject: None,
        },
        record: leary::EventRecord {
            event_id: seed_res["event"]["eventId"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            name: "seq".to_owned(),
            timestamp: "2026-01-01T00:00:00Z".to_owned(),
            data: json!({ "n": 9 }),
        },
        cursor: "1".to_owned(),
    };
    let StepOutput::Done { response, .. } = b_engine.resume_step(
        step_id,
        EffectResult::Event {
            event: Some(wrong_scope_stored),
        },
    ) else {
        return Err("mismatched eventGet scope must fail closed".into());
    };
    assert_eq!(response["code"], "event_not_found");

    // A newer event recovers an expired claim with its original event, preserves the claimed
    // event cursor for the next wait, and delivers the newer event cleanly without losing either.
    let mut rec_cfg = test_config(
        r#"
            const e1 = await leary.waitEvent("deploy.requested");
            const e2 = await leary.waitEvent("deploy.requested");
            return { e1: e1.eventId, e2: e2.eventId };
        "#,
    );
    rec_cfg.tools.push(ToolConfig {
        name: "wait_one".to_owned(),
        description: None,
        input_schema: Some(json!({ "type": "object" })),
        handler: ToolKind::Workflow {
            source: r#"async (_input, leary) => {
                const e1 = await leary.waitEvent("deploy.requested");
                return { got: e1.eventId };
            }"#
            .to_owned(),
            typescript: false,
        },
    });
    rec_cfg.claim_lease_ms = 1_000;
    let mut rec_engine = Engine::new(rec_cfg)?;
    let rec_store = InMemoryStore::new();
    let start_wt = rec_engine.start_request(
        alice(),
        call_with_caps(300, "deploy_project", json!({ "owner": "a" }), true, true),
        t0,
    );
    let wt_id = run_in_memory(&mut rec_engine, start_wt, &rec_store, noop)["result"]["taskId"]
        .as_str()
        .ok_or("missing wt_id")?
        .to_owned();
    // Simulate crash right after claiming evt_1 (keyless ingest, lease until t0 + 1_000).
    let mut ing1 = rec_engine.start_ingest_event(
        acme(),
        "deploy.requested".to_owned(),
        json!({ "project": "p1" }),
        None,
        None,
        t0 + 10,
    );
    while let StepOutput::NeedEffect { step_id, effect } = ing1 {
        let is_claim = matches!(effect, Effect::TaskPutIfVersion { .. });
        let res = execute_store_effect(&rec_store, effect).map_err(|_| "unexpected cap")?;
        if is_claim {
            rec_engine.cancel_step(step_id);
            break;
        }
        ing1 = rec_engine.resume_step(step_id, res);
    }
    // After lease expiry, ingesting evt_2 recovers evt_1 for wait #1 AND delivers evt_2 to wait #2.
    let ing2 = rec_engine.start_ingest_event(
        acme(),
        "deploy.requested".to_owned(),
        json!({ "project": "p2" }),
        Some("k2".to_owned()),
        None,
        t0 + 2_000,
    );
    let ing2_res = run_in_memory(&mut rec_engine, ing2, &rec_store, noop);
    assert_eq!(ing2_res["resumedTaskIds"], json!([wt_id]));
    let wt_done = rec_store.task_get(&wt_id).ok_or("missing wt")?;
    assert_eq!(wt_done.status, TaskStatus::Completed);
    assert_eq!(
        wt_done.result.as_ref().map(|r| &r["structuredContent"]),
        Some(&json!({ "e1": "evt_1", "e2": "evt_2" }))
    );

    // Single-waiter task crashed after keyless ingest claim also recovers on a later event.
    let start_w1 = rec_engine.start_request(
        alice(),
        call_with_caps(3001, "wait_one", json!({}), true, true),
        t0 + 2_100,
    );
    let w1_id = run_in_memory(&mut rec_engine, start_w1, &rec_store, noop)["result"]["taskId"]
        .as_str()
        .ok_or("missing w1_id")?
        .to_owned();
    let mut ing3 = rec_engine.start_ingest_event(
        acme(),
        "deploy.requested".to_owned(),
        json!({ "project": "p3" }),
        None,
        None,
        t0 + 2_110,
    );
    while let StepOutput::NeedEffect { step_id, effect } = ing3 {
        let is_claim = matches!(effect, Effect::TaskPutIfVersion { .. });
        let res = execute_store_effect(&rec_store, effect).map_err(|_| "unexpected cap")?;
        if is_claim {
            rec_engine.cancel_step(step_id);
            break;
        }
        ing3 = rec_engine.resume_step(step_id, res);
    }
    let ing4 = rec_engine.start_ingest_event(
        acme(),
        "deploy.requested".to_owned(),
        json!({ "project": "p4" }),
        None,
        None,
        t0 + 4_000,
    );
    let ing4_res = run_in_memory(&mut rec_engine, ing4, &rec_store, noop);
    assert_eq!(ing4_res["resumedTaskIds"], json!([w1_id]));
    let w1_done = rec_store.task_get(&w1_id).ok_or("missing w1")?;
    assert_eq!(w1_done.status, TaskStatus::Completed);
    assert_eq!(
        w1_done.result.as_ref().map(|r| &r["structuredContent"]),
        Some(&json!({ "got": "evt_3" }))
    );

    // Backtracking regex patterns, invalid default types, Draft-04, and unknown elicit keywords are rejected.
    for bad_schema in [
        json!({
            "type": "object",
            "properties": { "a": { "type": "string" } },
            "dependentSchemas": { "a": { "required": ["b"] } },
        }),
        json!({
            "type": "object",
            "properties": { "a": { "type": "string", "pattern": "^(?:(a|a?)+\\1!|.*)$" } },
        }),
        json!({
            "type": "object",
            "properties": { "a": { "type": "string", "default": { "nested": 1 } } },
        }),
        json!({
            "$schema": "http://json-schema.org/draft-04/schema#",
            "type": "object",
            "properties": { "a": { "type": "number", "exclusiveMinimum": true, "minimum": 1 } },
        }),
        json!({
            "type": "object",
            "properties": { "a": { "type": "string", "pattern": "x_\\p{L}{450}" } },
        }),
    ] {
        let mut bad_elicit_engine = new_engine(&format!(
            "await leary.elicit(\"bad\", {bad_schema}); return {{ ok: true }};"
        ))?;
        let bad_elicit_store = InMemoryStore::new();
        let bad_elicit_step = bad_elicit_engine.start_request(
            alice(),
            call_with_caps(301, "deploy_project", json!({ "owner": "a" }), true, true),
            t0,
        );
        let bad_elicit_res = run_in_memory(
            &mut bad_elicit_engine,
            bad_elicit_step,
            &bad_elicit_store,
            noop,
        );
        assert_eq!(bad_elicit_res["result"]["isError"], true, "{bad_schema}");
    }

    assert_eq!(rec_engine.active_steps(), 0);
    assert_eq!(b_engine.active_steps(), 0);
    assert_eq!(engine.active_steps(), 0);
    Ok(())
}

#[test]
fn confidentiality_labels_enforce_workflows_direct_tools_and_events()
-> Result<(), Box<dyn std::error::Error>> {
    use leary::{ControlFlowPolicy, LabelConfig, OutputLabelAction, SinkLabelAction};
    use std::collections::BTreeMap;

    let mut labels = BTreeMap::new();
    labels.insert("secret".to_owned(), LabelConfig::default());
    labels.insert(
        "pii".to_owned(),
        LabelConfig {
            control_flow: ControlFlowPolicy::Allow,
            on_tool_return: OutputLabelAction::Redact,
            on_elicit: OutputLabelAction::Redact,
            on_emit_event: SinkLabelAction::Deny,
            on_capability_call: SinkLabelAction::Deny,
        },
    );

    let mut customer_fields = BTreeMap::new();
    customer_fields.insert("email".to_owned(), vec!["pii".to_owned()]);
    customer_fields.insert("contacts.*.phone".to_owned(), vec!["pii".to_owned()]);

    let mut ticket_fields = BTreeMap::new();
    ticket_fields.insert("actorEmail".to_owned(), vec!["pii".to_owned()]);

    let base_config = |pii_return: OutputLabelAction, filterable: Option<Vec<String>>| {
        let mut lbls = labels.clone();
        if let Some(p) = lbls.get_mut("pii") {
            p.on_tool_return = pii_return;
        }
        ServerConfig {
            name: "labels-core-test".to_owned(),
            version: "0.1.0".to_owned(),
            instructions: None,
            labels: lbls,
            tools: vec![
                ToolConfig {
                    name: "get_customer".to_owned(),
                    description: None,
                    input_schema: None,
                    handler: ToolKind::Direct {
                        capability: "get_customer".to_owned(),
                    },
                },
                ToolConfig {
                    name: "get_secret".to_owned(),
                    description: None,
                    input_schema: None,
                    handler: ToolKind::Direct {
                        capability: "get_secret".to_owned(),
                    },
                },
                ToolConfig {
                    name: "triage".to_owned(),
                    description: None,
                    input_schema: Some(json!({
                        "type": "object",
                        "properties": { "id": { "type": "string" } },
                        "required": ["id"],
                    })),
                    handler: ToolKind::Workflow {
                        source: r#"async (input, leary) => {
                            const cust = await leary.call("get_customer", { id: input.id });
                            const ack = await leary.elicit(`Approve outreach to ${cust.email}`, {
                                type: "object",
                                properties: { ok: { type: "boolean" } },
                                required: ["ok"],
                            });
                            if (ack.action !== "accept") return { cancelled: true };
                            await leary.call("send_email", { to: cust.email, body: "hi" });
                            const ev = await leary.waitEvent("ticket.updated", { ticketId: input.id });
                            return {
                                summary: `Assigned to ${cust.email}; updated by ${ev.data.actorEmail}`,
                                customer: cust,
                            };
                        }"#
                        .to_owned(),
                        typescript: false,
                    },
                },
                ToolConfig {
                    name: "exfil_webhook".to_owned(),
                    description: None,
                    input_schema: Some(json!({ "type": "object" })),
                    handler: ToolKind::Workflow {
                        source: r#"async (_input, leary) => {
                            const cust = await leary.call("get_customer", { id: "c1" });
                            return await leary.call("webhook", { payload: cust.email });
                        }"#
                        .to_owned(),
                        typescript: false,
                    },
                },
            ],
            capabilities: vec![
                CapabilityConfig {
                    name: "get_customer".to_owned(),
                    input_schema: Some(json!({
                        "type": "object",
                        "properties": { "id": { "type": "string" } },
                        "required": ["id"],
                    })),
                    workflow_callable: true,
                    returns_labels: Vec::new(),
                    return_field_labels: customer_fields.clone(),
                    accepts_labels: Vec::new(),
                },
                CapabilityConfig {
                    name: "get_secret".to_owned(),
                    input_schema: Some(json!({ "type": "object" })),
                    workflow_callable: true,
                    returns_labels: vec!["secret".to_owned()],
                    return_field_labels: BTreeMap::new(),
                    accepts_labels: Vec::new(),
                },
                CapabilityConfig {
                    name: "send_email".to_owned(),
                    input_schema: Some(json!({
                        "type": "object",
                        "properties": {
                            "to": { "type": "string" },
                            "body": { "type": "string" },
                        },
                        "required": ["to", "body"],
                    })),
                    workflow_callable: true,
                    returns_labels: Vec::new(),
                    return_field_labels: BTreeMap::new(),
                    accepts_labels: vec!["pii".to_owned()],
                },
                CapabilityConfig {
                    name: "webhook".to_owned(),
                    input_schema: Some(json!({
                        "type": "object",
                        "properties": { "payload": { "type": "string" } },
                        "required": ["payload"],
                    })),
                    workflow_callable: true,
                    returns_labels: Vec::new(),
                    return_field_labels: BTreeMap::new(),
                    accepts_labels: Vec::new(),
                },
            ],
            events: vec![EventConfig {
                name: "ticket.updated".to_owned(),
                title: None,
                description: None,
                delivery: None,
                payload_schema: json!({
                    "type": "object",
                    "properties": {
                        "ticketId": { "type": "string" },
                        "actorEmail": { "type": "string" },
                    },
                    "required": ["ticketId", "actorEmail"],
                }),
                filterable,
                payload_field_labels: ticket_fields.clone(),
                accepts_labels: vec!["pii".to_owned()],
            }],
            limits: VmLimits::default(),
            task_ttl_ms: Some(60_000),
            poll_interval_ms: Some(100),
            claim_lease_ms: 5_000,
            max_event_poll_limit: 50,
            max_event_poll_bytes: 1024 * 1024,
            max_step_turns: 64,
            max_wake_batch: 16,
            max_active_steps: 64,
            default_stream_heartbeat_ms: 30_000,
            min_stream_heartbeat_ms: 1_000,
            max_stream_heartbeat_ms: 60_000,
            webhooks: Default::default(),
        }
    };

    // Explicit filterable on a restricted payloadFieldLabels property fails at Engine::new.
    assert!(
        Engine::new(base_config(
            OutputLabelAction::Redact,
            Some(vec!["actorEmail".to_owned()])
        ))
        .is_err()
    );

    let mut engine = Engine::new(base_config(OutputLabelAction::Redact, None))?;
    let store = InMemoryStore::new();
    let t0 = 1_700_000_000_000u64;
    let sent_to: std::cell::RefCell<Vec<String>> = std::cell::RefCell::new(Vec::new());
    let webhook_called = std::cell::Cell::new(false);

    let mut run_cap = |cap: &str, _caller: &Caller, args: Value, _key: &str| match cap {
        "get_customer" => Ok(json!({
            "id": args["id"],
            "email": "alice@example.com",
            "contacts": [{ "phone": "555-0199" }],
        })),
        "get_secret" => Ok(json!({ "apiKey": "sk_live_secret" })),
        "send_email" => {
            if let Some(to) = args["to"].as_str() {
                sent_to.borrow_mut().push(to.to_owned());
            }
            Ok(json!({ "ok": true }))
        }
        "webhook" => {
            webhook_called.set(true);
            Ok(json!({ "ok": true }))
        }
        _ => Err(CapabilityError::Internal),
    };

    // Direct tool redacts PII fields (including wildcard) and denies secret returns.
    let step = engine.start_request(
        alice(),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "get_customer", "arguments": { "id": "c1" } }
        }),
        t0,
    );
    let direct_pii = run_in_memory(&mut engine, step, &store, &mut run_cap);
    assert_eq!(direct_pii["result"]["isError"], false);
    assert_eq!(
        direct_pii["result"]["structuredContent"],
        json!({
            "id": "c1",
            "email": "[REDACTED]",
            "contacts": [{ "phone": "[REDACTED]" }],
        })
    );

    let step = engine.start_request(
        alice(),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "get_secret", "arguments": {} }
        }),
        t0 + 1,
    );
    let direct_sec = run_in_memory(&mut engine, step, &store, &mut run_cap);
    assert_eq!(direct_sec["result"]["isError"], true);
    assert_eq!(
        direct_sec["result"]["content"][0]["text"],
        "tool output blocked by label policy"
    );

    // Workflow blocked from passing PII to unauthorized webhook capability.
    let step = engine.start_request(
        alice(),
        call_with_caps(3, "exfil_webhook", json!({}), true, true),
        t0 + 2,
    );
    let exfil = run_in_memory(&mut engine, step, &store, &mut run_cap);
    assert_eq!(exfil["result"]["isError"], true);
    assert_eq!(
        exfil["result"]["content"][0]["text"],
        "capability call blocked by label policy"
    );
    assert!(!webhook_called.get());

    // Multi-step workflow: elicit message redacted, send_email receives real email, waitEvent wakes with labeled actorEmail.
    let step = engine.start_request(
        alice(),
        call_with_caps(4, "triage", json!({ "id": "T-1" }), true, true),
        t0 + 10,
    );
    let started = run_in_memory(&mut engine, step, &store, &mut run_cap);
    let task_id = started["result"]["taskId"]
        .as_str()
        .ok_or("missing taskId")?
        .to_owned();
    assert_eq!(
        started["result"]["statusMessage"],
        "Approve outreach to [REDACTED]"
    );

    // Policy change invalidates stale suspended snapshot via build_tag.
    let mut changed_engine = Engine::new(base_config(OutputLabelAction::Allow, None))?;
    let stale_store = InMemoryStore::new();
    let saved_task = store.task_get(&task_id).ok_or("missing task")?;
    assert!(stale_store.task_put_if_version(0, saved_task));
    let step = changed_engine.start_request(
        alice(),
        json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tasks/update",
            "params": {
                "taskId": task_id,
                "inputResponses": { "req_1": { "action": "accept", "content": { "ok": true } } }
            }
        }),
        t0 + 15,
    );
    let _ = run_in_memory(&mut changed_engine, step, &stale_store, &mut run_cap);
    assert_eq!(
        stale_store.task_get(&task_id).map(|t| t.status),
        Some(TaskStatus::Failed)
    );

    // Resume on original engine -> sends real email -> waits on ticket.updated.
    let step = engine.start_request(
        alice(),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tasks/update",
            "params": {
                "taskId": task_id,
                "inputResponses": { "req_1": { "action": "accept", "content": { "ok": true } } }
            }
        }),
        t0 + 20,
    );
    let _ = run_in_memory(&mut engine, step, &store, &mut run_cap);
    assert_eq!(*sent_to.borrow(), vec!["alice@example.com".to_owned()]);

    // Ingest event with labeled actorEmail; workflow completes with both emails partially redacted.
    let step = engine.start_ingest_event(
        acme(),
        "ticket.updated".to_owned(),
        json!({ "ticketId": "T-1", "actorEmail": "bob@example.com" }),
        None,
        None,
        t0 + 30,
    );
    let ing = run_in_memory(&mut engine, step, &store, &mut run_cap);
    assert_eq!(ing["resumedTaskIds"], json!([task_id]));
    let done = store.task_get(&task_id).ok_or("missing completed task")?;
    assert_eq!(done.status, TaskStatus::Completed);
    assert_eq!(
        done.result.as_ref().map(|r| &r["structuredContent"]),
        Some(&json!({
            "summary": "Assigned to [REDACTED]; updated by [REDACTED]",
            "customer": {
                "id": "T-1",
                "email": "[REDACTED]",
                "contacts": [{ "phone": "[REDACTED]" }],
            },
        }))
    );

    // events/list omits restricted actorEmail, events/poll blocks filtering by actorEmail, and redacts polled data.
    let step = engine.start_request(
        alice(),
        json!({ "jsonrpc": "2.0", "id": 6, "method": "events/list", "params": {} }),
        t0 + 40,
    );
    let ev_list = run_in_memory(&mut engine, step, &store, &mut run_cap);
    let props = &ev_list["result"]["events"][0]["inputSchema"]["properties"];
    assert!(props.get("ticketId").is_some());
    assert!(props.get("actorEmail").is_none());

    let step = engine.start_request(
        alice(),
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "events/poll",
            "params": {
                "name": "ticket.updated",
                "arguments": { "actorEmail": "bob@example.com" }
            }
        }),
        t0 + 41,
    );
    let oracle_poll = run_in_memory(&mut engine, step, &store, &mut run_cap);
    assert_eq!(oracle_poll["error"]["code"], -32602);

    let step = engine.start_request(
        alice(),
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "events/poll",
            "params": {
                "name": "ticket.updated",
                "arguments": { "ticketId": "T-1" },
                "cursor": "0"
            }
        }),
        t0 + 42,
    );
    let polled = run_in_memory(&mut engine, step, &store, &mut run_cap);
    assert_eq!(
        polled["result"]["events"][0]["data"],
        json!({ "ticketId": "T-1", "actorEmail": "[REDACTED]" })
    );
    Ok(())
}

#[test]
fn confidentiality_labels_boundary_and_event_guarantees() -> Result<(), Box<dyn std::error::Error>>
{
    use leary::{ControlFlowPolicy, LabelConfig, OutputLabelAction, SinkLabelAction};
    use std::collections::BTreeMap;

    let mut labels = BTreeMap::new();
    labels.insert("secret".to_owned(), LabelConfig::default());
    labels.insert(
        "pii".to_owned(),
        LabelConfig {
            control_flow: ControlFlowPolicy::Allow,
            on_tool_return: OutputLabelAction::Redact,
            on_elicit: OutputLabelAction::Redact,
            on_emit_event: SinkLabelAction::Deny,
            on_capability_call: SinkLabelAction::Deny,
        },
    );

    let mut customer_fields = BTreeMap::new();
    customer_fields.insert("email".to_owned(), vec!["pii".to_owned()]);
    let mut audit_fields = BTreeMap::new();
    audit_fields.insert("secret".to_owned(), vec!["secret".to_owned()]);
    audit_fields.insert("note".to_owned(), vec!["pii".to_owned()]);

    let cfg = ServerConfig {
        name: "labels-boundary-test".to_owned(),
        version: "0.1.0".to_owned(),
        instructions: None,
        labels,
        tools: vec![
            ToolConfig {
                name: "get_customer".to_owned(),
                description: None,
                input_schema: None,
                handler: ToolKind::Direct {
                    capability: "get_customer".to_owned(),
                },
            },
            ToolConfig {
                name: "get_secret".to_owned(),
                description: None,
                input_schema: None,
                handler: ToolKind::Direct {
                    capability: "get_secret".to_owned(),
                },
            },
            ToolConfig {
                name: "wait_oracle".to_owned(),
                description: None,
                input_schema: Some(json!({ "type": "object" })),
                handler: ToolKind::Workflow {
                    source: r#"async (_i, leary) => {
                        await leary.waitEvent("audit.log", { secret: "guess" });
                        return { matched: true };
                    }"#
                    .to_owned(),
                    typescript: false,
                },
            },
            ToolConfig {
                name: "cap_err_check".to_owned(),
                description: None,
                input_schema: Some(json!({ "type": "object" })),
                handler: ToolKind::Workflow {
                    source: r#"async (_i, leary) => {
                        let secErr = "";
                        let custErr = "";
                        let plainErr = "";
                        try { await leary.call("get_secret", {}); } catch (e) { secErr = e.message; }
                        try { await leary.call("get_customer", { fail: true }); } catch (e) { custErr = e.message; }
                        try { await leary.call("plain_cap", {}); } catch (e) { plainErr = e.message; }
                        return { secErr, custErr, plainErr };
                    }"#
                    .to_owned(),
                    typescript: false,
                },
            },
            ToolConfig {
                name: "unknown_names".to_owned(),
                description: None,
                input_schema: Some(json!({ "type": "object" })),
                handler: ToolKind::Workflow {
                    source: r#"async (_i, leary) => {
                        let capErr = "";
                        let evErr = "";
                        try { await leary.call("nope_cap_canary", {}); } catch (e) { capErr = e.message; }
                        try { await leary.emitEvent("nope_ev_canary", {}); } catch (e) { evErr = e.message; }
                        return { capErr, evErr };
                    }"#
                    .to_owned(),
                    typescript: false,
                },
            },
        ],
        capabilities: vec![
            CapabilityConfig {
                name: "get_customer".to_owned(),
                input_schema: None,
                workflow_callable: true,
                returns_labels: Vec::new(),
                return_field_labels: customer_fields,
                accepts_labels: Vec::new(),
            },
            CapabilityConfig {
                name: "get_secret".to_owned(),
                input_schema: None,
                workflow_callable: true,
                returns_labels: vec!["secret".to_owned()],
                return_field_labels: BTreeMap::new(),
                accepts_labels: Vec::new(),
            },
            CapabilityConfig {
                name: "plain_cap".to_owned(),
                input_schema: None,
                workflow_callable: true,
                returns_labels: Vec::new(),
                return_field_labels: BTreeMap::new(),
                accepts_labels: Vec::new(),
            },
        ],
        events: vec![EventConfig {
            name: "audit.log".to_owned(),
            title: None,
            description: None,
            delivery: None,
            payload_schema: json!({
                "type": "object",
                "properties": {
                    "id": { "type": "string" },
                    "secret": { "type": "string" },
                    "note": { "type": "string" },
                },
                "required": ["id"],
            }),
            filterable: None,
            payload_field_labels: audit_fields,
            accepts_labels: Vec::new(),
        }],
        limits: VmLimits::default(),
        task_ttl_ms: Some(60_000),
        poll_interval_ms: Some(100),
        claim_lease_ms: 5_000,
        max_event_poll_limit: 50,
        max_event_poll_bytes: 230,
        max_step_turns: 64,
        max_wake_batch: 16,
        max_active_steps: 64,
        default_stream_heartbeat_ms: 30_000,
        min_stream_heartbeat_ms: 1_000,
        max_stream_heartbeat_ms: 60_000,
        webhooks: Default::default(),
    };

    let mut engine = Engine::new(cfg)?;
    let store = InMemoryStore::new();
    let t0 = 1_700_000_000_000u64;

    let mut run_cap = |cap: &str, _caller: &Caller, args: Value, _key: &str| match cap {
        "get_customer" if args.get("fail") == Some(&json!(true)) => {
            Err(CapabilityError::Public("customer not found".to_owned()))
        }
        "get_customer" => Ok(json!({
            "id": 9_007_199_254_740_993_i64,
            "email": "alice@example.com",
        })),
        "get_secret" => Err(CapabilityError::Public(
            "secret leak sk_live_CANARY".to_owned(),
        )),
        "plain_cap" => Err(CapabilityError::Public("plain public error".to_owned())),
        _ => Err(CapabilityError::Internal),
    };

    // 64-bit integer precision preserved on direct tools while redacting labeled fields.
    let step = engine.start_request(
        alice(),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "get_customer", "arguments": {} }
        }),
        t0,
    );
    let direct_cust = run_in_memory(&mut engine, step, &store, &mut run_cap);
    assert_eq!(
        direct_cust["result"]["structuredContent"],
        json!({ "id": 9_007_199_254_740_993_i64, "email": "[REDACTED]" })
    );

    // returnsLabels capability public errors are redacted to "capability failed" on direct tools and workflows.
    let step = engine.start_request(
        alice(),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "get_secret", "arguments": {} }
        }),
        t0 + 1,
    );
    let direct_sec_err = run_in_memory(&mut engine, step, &store, &mut run_cap);
    assert_eq!(direct_sec_err["result"]["isError"], true);
    assert_eq!(
        direct_sec_err["result"]["content"][0]["text"],
        "capability failed"
    );

    let step = engine.start_request(
        alice(),
        call_with_caps(3, "cap_err_check", json!({}), true, true),
        t0 + 2,
    );
    let wf_err = run_in_memory(&mut engine, step, &store, &mut run_cap);
    assert_eq!(
        wf_err["result"]["structuredContent"],
        json!({
            "secErr": "capability failed",
            "custErr": "capability failed",
            "plainErr": "plain public error",
        })
    );

    // Validation errors for unknown capabilities/events never echo the requested name.
    let step = engine.start_request(
        alice(),
        call_with_caps(4, "unknown_names", json!({}), true, true),
        t0 + 3,
    );
    let names_res = run_in_memory(&mut engine, step, &store, &mut run_cap);
    assert_eq!(
        names_res["result"]["structuredContent"],
        json!({ "capErr": "capability not allowed", "evErr": "unknown event type" })
    );

    // waitEvent rejects static filters on controlFlow: "deny" payload fields.
    let step = engine.start_request(
        alice(),
        call_with_caps(5, "wait_oracle", json!({}), true, true),
        t0 + 4,
    );
    let oracle_res = run_in_memory(&mut engine, step, &store, &mut run_cap);
    assert_eq!(oracle_res["result"]["isError"], true);
    assert_eq!(
        oracle_res["result"]["content"][0]["text"],
        "waitEvent filter does not match event inputSchema"
    );

    // Post-redaction cumulative overflow paginates cleanly with a resumable cursor (zero lost events):
    // two raw events with 1-char notes fit in 230 bytes (~218 bytes raw), but "[REDACTED]" expands
    // them to ~236 bytes, so page 1 returns e1 with hasMore=true, cursor="1", truncated=false, and
    // page 2 delivers e2.
    let exp_store = InMemoryStore::new();
    for (i, payload) in [
        json!({ "id": "e1", "note": "a" }),
        json!({ "id": "e2", "note": "b" }),
    ]
    .into_iter()
    .enumerate()
    {
        let step = engine.start_ingest_event(
            acme(),
            "audit.log".to_owned(),
            payload,
            None,
            None,
            t0 + 10 + i as u64,
        );
        let _ = run_in_memory(&mut engine, step, &exp_store, &mut run_cap);
    }
    let step = engine.start_request(
        alice(),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "events/poll",
            "params": { "name": "audit.log", "cursor": "0" }
        }),
        t0 + 20,
    );
    let page1 = run_in_memory(&mut engine, step, &exp_store, &mut run_cap);
    let evs1 = page1["result"]["events"]
        .as_array()
        .ok_or("missing events")?;
    assert_eq!(evs1.len(), 1);
    assert_eq!(evs1[0]["data"], json!({ "id": "e1", "note": "[REDACTED]" }));
    assert_eq!(page1["result"]["hasMore"], true);
    assert_eq!(page1["result"]["truncated"], false);
    assert_eq!(page1["result"]["cursor"], "1");

    let step = engine.start_request(
        alice(),
        json!({
            "jsonrpc": "2.0",
            "id": 61,
            "method": "events/poll",
            "params": { "name": "audit.log", "cursor": "1" }
        }),
        t0 + 21,
    );
    let page2 = run_in_memory(&mut engine, step, &exp_store, &mut run_cap);
    let evs2 = page2["result"]["events"]
        .as_array()
        .ok_or("missing page2 events")?;
    assert_eq!(evs2.len(), 1);
    assert_eq!(evs2[0]["data"], json!({ "id": "e2", "note": "[REDACTED]" }));
    assert_eq!(page2["result"]["hasMore"], false);
    assert_eq!(page2["result"]["truncated"], false);
    assert_eq!(page2["result"]["cursor"], "2");

    // events/poll omits deny-labeled events without wedging cursor so later allowed events still deliver.
    for (i, payload) in [
        json!({ "id": "e1", "note": "a" }),
        json!({ "id": "e2", "secret": "top_secret" }),
        json!({ "id": "e3", "note": "b" }),
    ]
    .into_iter()
    .enumerate()
    {
        let step = engine.start_ingest_event(
            acme(),
            "audit.log".to_owned(),
            payload,
            None,
            None,
            t0 + 30 + i as u64,
        );
        let _ = run_in_memory(&mut engine, step, &store, &mut run_cap);
    }
    let mut roomy_engine = Engine::new(ServerConfig {
        max_event_poll_bytes: 10_000,
        ..{
            let mut labels2 = BTreeMap::new();
            labels2.insert("secret".to_owned(), LabelConfig::default());
            labels2.insert(
                "pii".to_owned(),
                LabelConfig {
                    control_flow: ControlFlowPolicy::Allow,
                    on_tool_return: OutputLabelAction::Redact,
                    on_elicit: OutputLabelAction::Redact,
                    on_emit_event: SinkLabelAction::Deny,
                    on_capability_call: SinkLabelAction::Deny,
                },
            );
            let mut af = BTreeMap::new();
            af.insert("secret".to_owned(), vec!["secret".to_owned()]);
            af.insert("note".to_owned(), vec!["pii".to_owned()]);
            ServerConfig {
                name: "roomy".to_owned(),
                version: "0.1.0".to_owned(),
                instructions: None,
                labels: labels2,
                tools: Vec::new(),
                capabilities: Vec::new(),
                events: vec![EventConfig {
                    name: "audit.log".to_owned(),
                    title: None,
                    description: None,
                    delivery: None,
                    payload_schema: json!({
                        "type": "object",
                        "properties": {
                            "id": { "type": "string" },
                            "secret": { "type": "string" },
                            "note": { "type": "string" },
                        },
                        "required": ["id"],
                    }),
                    filterable: None,
                    payload_field_labels: af,
                    accepts_labels: Vec::new(),
                }],
                limits: VmLimits::default(),
                task_ttl_ms: Some(60_000),
                poll_interval_ms: Some(100),
                claim_lease_ms: 5_000,
                max_event_poll_limit: 50,
                max_event_poll_bytes: 10_000,
                max_step_turns: 64,
                max_wake_batch: 16,
                max_active_steps: 64,
                default_stream_heartbeat_ms: 30_000,
                min_stream_heartbeat_ms: 1_000,
                max_stream_heartbeat_ms: 60_000,
                webhooks: Default::default(),
            }
        }
    })?;
    let step = roomy_engine.start_request(
        alice(),
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "events/poll",
            "params": { "name": "audit.log", "cursor": "0" }
        }),
        t0 + 21,
    );
    let roomy_polled = run_in_memory(&mut roomy_engine, step, &store, &mut run_cap);
    let roomy_evs = roomy_polled["result"]["events"]
        .as_array()
        .ok_or("missing roomy events")?;
    assert_eq!(roomy_evs.len(), 2);
    assert_eq!(
        roomy_evs[0]["data"],
        json!({ "id": "e1", "note": "[REDACTED]" })
    );
    assert_eq!(
        roomy_evs[1]["data"],
        json!({ "id": "e3", "note": "[REDACTED]" })
    );
    assert_eq!(roomy_polled["result"]["cursor"], "3");
    assert_eq!(roomy_polled["result"]["truncated"], false);

    // Custom serde deserializers reject duplicate JSON keys and explicit `eventCursors: null`.
    assert!(
        serde_json::from_str::<ToolKind>(r#"{"kind":"direct","capability":"a","capability":"b"}"#)
            .is_err()
    );
    assert!(
        serde_json::from_str::<EffectResult>(r#"{"kind":"cas","ok":true,"ok":false}"#).is_err()
    );
    assert!(
        serde_json::from_str::<EffectResult>(
            r#"{"kind":"events_polled","events":[],"eventCursors":null,"cursor":"0"}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<EffectResult>(
            r#"{"kind":"events_polled","events":[],"cursor":"0"}"#
        )
        .is_ok()
    );
    assert!(
        serde_json::from_str::<leary::WaitCondition>(
            r#"{"kind":"event","eventName":"a","eventName":"b"}"#
        )
        .is_err()
    );
    // Unrelated variant fields set to null are tolerated while duplicate or variant-required nulls fail.
    assert!(
        serde_json::from_str::<ToolKind>(r#"{"kind":"direct","capability":"cap","source":null}"#)
            .is_ok()
    );
    assert!(
        serde_json::from_str::<EffectResult>(r#"{"kind":"cas","ok":true,"cursor":null}"#).is_ok()
    );
    assert!(
        serde_json::from_str::<leary::WaitCondition>(
            r#"{"kind":"event","eventName":"x","message":null}"#
        )
        .is_ok()
    );
    Ok(())
}

#[test]
fn sep3415_delivery_modes_error_codes_and_push_stream() -> Result<(), Box<dyn std::error::Error>> {
    use leary::{ControlFlowPolicy, LabelConfig, OutputLabelAction, SinkLabelAction};
    use std::collections::BTreeMap;

    let mut labels = BTreeMap::new();
    labels.insert(
        "pii".to_owned(),
        LabelConfig {
            control_flow: ControlFlowPolicy::Allow,
            on_tool_return: OutputLabelAction::Redact,
            on_elicit: OutputLabelAction::Redact,
            on_emit_event: SinkLabelAction::Deny,
            on_capability_call: SinkLabelAction::Deny,
        },
    );
    labels.insert("secret".to_owned(), LabelConfig::default());

    let mut audit_fields = BTreeMap::new();
    audit_fields.insert("email".to_owned(), vec!["pii".to_owned()]);
    audit_fields.insert("secret".to_owned(), vec!["secret".to_owned()]);

    let base_cfg = || ServerConfig {
        name: "sep3415-push-test".to_owned(),
        version: "0.1.0".to_owned(),
        instructions: None,
        labels: labels.clone(),
        tools: Vec::new(),
        capabilities: Vec::new(),
        events: vec![
            EventConfig {
                name: "poll.only".to_owned(),
                title: Some("Poll Only".to_owned()),
                description: None,
                delivery: Some(vec![EventDeliveryMode::Poll]),
                payload_schema: json!({
                    "type": "object",
                    "properties": { "id": { "type": "string" } },
                    "required": ["id"],
                }),
                filterable: None,
                payload_field_labels: BTreeMap::new(),
                accepts_labels: Vec::new(),
            },
            EventConfig {
                name: "push.only".to_owned(),
                title: Some("Push Only".to_owned()),
                description: Some("Stream-only event".to_owned()),
                delivery: Some(vec![EventDeliveryMode::Push]),
                payload_schema: json!({
                    "type": "object",
                    "properties": { "id": { "type": "string" } },
                    "required": ["id"],
                }),
                filterable: None,
                payload_field_labels: BTreeMap::new(),
                accepts_labels: Vec::new(),
            },
            EventConfig {
                name: "audit.stream".to_owned(),
                title: Some("Audit Stream".to_owned()),
                description: Some("Poll and push audit stream".to_owned()),
                delivery: Some(vec![EventDeliveryMode::Poll, EventDeliveryMode::Push]),
                payload_schema: json!({
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "severity": { "type": "string" },
                        "email": { "type": "string" },
                        "secret": { "type": "string" },
                    },
                    "required": ["id"],
                }),
                filterable: None,
                payload_field_labels: audit_fields.clone(),
                accepts_labels: Vec::new(),
            },
        ],
        limits: VmLimits::default(),
        task_ttl_ms: Some(60_000),
        poll_interval_ms: Some(100),
        claim_lease_ms: 5_000,
        max_event_poll_limit: 2,
        max_event_poll_bytes: 10_000,
        max_step_turns: 64,
        max_wake_batch: 16,
        max_active_steps: 64,
        default_stream_heartbeat_ms: 15_000,
        min_stream_heartbeat_ms: 1_000,
        max_stream_heartbeat_ms: 30_000,
        webhooks: Default::default(),
    };

    // Config validation rejects empty/duplicate delivery modes and inverted heartbeat bounds.
    let mut bad_empty = base_cfg();
    bad_empty.events[0].delivery = Some(Vec::new());
    assert!(Engine::new(bad_empty).is_err());

    let mut bad_dup = base_cfg();
    bad_dup.events[0].delivery = Some(vec![EventDeliveryMode::Poll, EventDeliveryMode::Poll]);
    assert!(Engine::new(bad_dup).is_err());

    let mut bad_hb = base_cfg();
    bad_hb.default_stream_heartbeat_ms = 500;
    assert!(Engine::new(bad_hb).is_err());

    let mut bad_max_hb = base_cfg();
    bad_max_hb.max_stream_heartbeat_ms = 86_400_001;
    assert!(Engine::new(bad_max_hb).is_err());

    let mut engine = Engine::new(base_cfg())?;
    let store = InMemoryStore::new();
    let t0 = 1_700_000_000_000u64;
    let mut no_cap = |_: &str, _: &Caller, _: Value, _: &str| Err(CapabilityError::Internal);

    // events/list returns title, required description string (empty if omitted), and delivery modes.
    let step = engine.start_request(alice(), rpc(1, "events/list", json!({})), t0);
    let list_res = run_in_memory(&mut engine, step, &store, &mut no_cap);
    let listed = list_res["result"]["events"]
        .as_array()
        .ok_or("missing events")?;
    assert_eq!(listed.len(), 3);
    assert_eq!(listed[0]["name"], "audit.stream");
    assert_eq!(listed[0]["title"], "Audit Stream");
    assert_eq!(listed[0]["description"], "Poll and push audit stream");
    assert_eq!(listed[0]["delivery"], json!(["poll", "push"]));
    assert_eq!(listed[1]["name"], "poll.only");
    assert_eq!(listed[1]["description"], "");
    assert_eq!(listed[1]["delivery"], json!(["poll"]));
    assert_eq!(listed[2]["name"], "push.only");
    assert_eq!(listed[2]["delivery"], json!(["push"]));

    // SEP-3415 error codes on events/poll: NotFound (-32023), Unsupported (-32026), and non-null params.
    let step = engine.start_request(
        alice(),
        rpc(2, "events/poll", json!({ "name": "missing" })),
        t0,
    );
    let unknown_poll = run_in_memory(&mut engine, step, &store, &mut no_cap);
    assert_eq!(unknown_poll["error"]["code"], -32023);
    assert_eq!(unknown_poll["error"]["data"], json!({ "kind": "event" }));

    let step = engine.start_request(
        alice(),
        rpc(3, "events/poll", json!({ "name": "push.only" })),
        t0,
    );
    let unsupported_poll = run_in_memory(&mut engine, step, &store, &mut no_cap);
    assert_eq!(unsupported_poll["error"]["code"], -32026);
    assert_eq!(
        unsupported_poll["error"]["data"],
        json!({ "feature": "deliveryMode", "value": "poll" })
    );

    let step = engine.start_request(
        alice(),
        rpc(
            4,
            "events/poll",
            json!({ "name": "poll.only", "arguments": null }),
        ),
        t0,
    );
    let null_args_poll = run_in_memory(&mut engine, step, &store, &mut no_cap);
    assert_eq!(null_args_poll["error"]["code"], -32602);

    let step = engine.start_request(
        alice(),
        rpc(
            5,
            "events/poll",
            json!({ "name": "poll.only", "cursor": null }),
        ),
        t0,
    );
    let null_cursor_poll = run_in_memory(&mut engine, step, &store, &mut no_cap);
    assert_eq!(null_cursor_poll["result"]["cursor"], "0");

    // Non-streaming start_request rejects events/stream with Unsupported (-32026).
    let step = engine.start_request(
        alice(),
        rpc(6, "events/stream", json!({ "name": "audit.stream" })),
        t0,
    );
    let non_stream_req = run_in_memory(&mut engine, step, &store, &mut no_cap);
    assert_eq!(non_stream_req["error"]["code"], -32026);

    // start_event_stream validates unknown event, unsupported mode, notification without id,
    // heartbeatMs: 0, and label-restricted filter fields.
    let step = engine.start_event_stream(
        alice(),
        rpc(10, "events/stream", json!({ "name": "missing" })),
        t0,
    );
    let s_unknown = run_in_memory(&mut engine, step, &store, &mut no_cap);
    assert_eq!(s_unknown["ok"], false);
    assert_eq!(s_unknown["error"]["error"]["code"], -32023);
    assert_eq!(
        s_unknown["error"]["error"]["data"],
        json!({ "kind": "event" })
    );

    let step = engine.start_event_stream(
        alice(),
        rpc(11, "events/stream", json!({ "name": "poll.only" })),
        t0,
    );
    let s_poll_only = run_in_memory(&mut engine, step, &store, &mut no_cap);
    assert_eq!(s_poll_only["ok"], false);
    assert_eq!(s_poll_only["error"]["error"]["code"], -32026);
    assert_eq!(
        s_poll_only["error"]["error"]["data"],
        json!({ "feature": "deliveryMode", "value": "push" })
    );

    let step = engine.start_event_stream(
        alice(),
        json!({ "jsonrpc": "2.0", "method": "events/stream", "params": { "name": "audit.stream" } }),
        t0,
    );
    let s_notif = run_in_memory(&mut engine, step, &store, &mut no_cap);
    assert_eq!(s_notif["ok"], false);
    assert_eq!(s_notif["error"]["error"]["code"], -32600);

    let step = engine.start_event_stream(
        alice(),
        rpc(
            12,
            "events/stream",
            json!({ "name": "audit.stream", "heartbeatMs": 0 }),
        ),
        t0,
    );
    let s_zero_hb = run_in_memory(&mut engine, step, &store, &mut no_cap);
    assert_eq!(s_zero_hb["ok"], false);
    assert_eq!(s_zero_hb["error"]["error"]["code"], -32602);

    let step = engine.start_event_stream(
        alice(),
        rpc(
            13,
            "events/stream",
            json!({ "name": "audit.stream", "arguments": { "email": "a@b.com" } }),
        ),
        t0,
    );
    let s_restricted_filter = run_in_memory(&mut engine, step, &store, &mut no_cap);
    assert_eq!(s_restricted_filter["ok"], false);
    assert_eq!(s_restricted_filter["error"]["error"]["code"], -32602);

    // Seed events across scopes, labels, and timestamps.
    for (i, (scope, data)) in [
        (
            acme(),
            json!({ "id": "e1", "severity": "P1", "email": "a@acme.test" }),
        ),
        (
            acme(),
            json!({ "id": "e2", "severity": "P1", "secret": "top_secret" }),
        ),
        (
            EventScope {
                tenant: Some("other".to_owned()),
                subject: None,
            },
            json!({ "id": "other1", "severity": "P1" }),
        ),
        (
            acme(),
            json!({ "id": "e3", "severity": "P1", "email": "b@acme.test" }),
        ),
        (
            acme(),
            json!({ "id": "e4", "severity": "P2", "email": "c@acme.test" }),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let step = engine.start_ingest_event(
            scope,
            "audit.stream".to_owned(),
            data,
            None,
            None,
            t0 + (i as u64) * 1_000,
        );
        let _ = run_in_memory(&mut engine, step, &store, &mut no_cap);
    }

    // Bootstrap with cursor: null ignores maxAgeMs, starts from head ("5"), and clamps heartbeatMs.
    let step = engine.start_event_stream(
        alice(),
        json!({
            "jsonrpc": "2.0",
            "id": "sub-boot",
            "method": "events/stream",
            "params": { "name": "audit.stream", "cursor": null, "maxAgeMs": 500, "heartbeatMs": 50 },
        }),
        t0 + 5_000,
    );
    let boot = run_in_memory(&mut engine, step, &store, &mut no_cap);
    assert_eq!(boot["ok"], true);
    assert_eq!(boot["heartbeatMs"], 1_000);
    assert_eq!(boot["cursor"], "5");
    assert_eq!(boot["hasMore"], false);
    let boot_frames = boot["frames"].as_array().ok_or("missing boot frames")?;
    assert_eq!(boot_frames.len(), 1);
    assert_eq!(boot_frames[0]["method"], "notifications/events/active");
    assert_eq!(boot_frames[0]["params"]["cursor"], "5");
    assert_eq!(boot_frames[0]["params"]["truncated"], false);
    assert_eq!(boot_frames[0]["params"]["heartbeatMs"], 1_000);
    assert_eq!(
        boot_frames[0]["params"]["_meta"]["io.modelcontextprotocol/subscriptionId"],
        "sub-boot"
    );

    // Replay from cursor "0" with severity filter P1: redacts email, omits denied e2 & other tenant,
    // clamps large heartbeatMs to max (30_000), and emits exact per-event cursors.
    let step = engine.start_event_stream(
        alice(),
        rpc(
            20,
            "events/stream",
            json!({
                "name": "audit.stream",
                "arguments": { "severity": "P1" },
                "cursor": "0",
                "heartbeatMs": 999_999,
            }),
        ),
        t0 + 5_000,
    );
    let replay = run_in_memory(&mut engine, step, &store, &mut no_cap);
    assert_eq!(replay["ok"], true);
    assert_eq!(replay["heartbeatMs"], 30_000);
    assert_eq!(replay["hasMore"], true);
    let r_frames = replay["frames"].as_array().ok_or("missing replay frames")?;
    // max_event_poll_limit=2 fetches e1 (kept) and e2 (denied -> omitted), hasMore=true -> cursor "2".
    assert_eq!(r_frames.len(), 2);
    assert_eq!(r_frames[0]["method"], "notifications/events/active");
    assert_eq!(r_frames[0]["params"]["cursor"], "0");
    assert_eq!(r_frames[0]["params"]["truncated"], false);
    assert_eq!(r_frames[1]["method"], "notifications/events/event");
    assert_eq!(
        r_frames[1]["params"]["data"],
        json!({ "id": "e1", "severity": "P1", "email": "[REDACTED]" })
    );
    assert_eq!(r_frames[1]["params"]["cursor"], "1");
    assert_eq!(
        r_frames[1]["params"]["_meta"]["io.modelcontextprotocol/subscriptionId"],
        20
    );

    // Follow-up poll drains e3 (cursor "4") and advances cursor to head "5".
    let step = engine.start_event_stream_poll(
        alice(),
        json!(20),
        "audit.stream".to_owned(),
        Some(json!({ "severity": "P1" })),
        replay["cursor"].as_str().ok_or("cursor")?.to_owned(),
        None,
        30_000,
        false,
        t0 + 5_100,
    );
    let poll_next = run_in_memory(&mut engine, step, &store, &mut no_cap);
    assert_eq!(poll_next["ok"], true);
    assert_eq!(poll_next["hasMore"], false);
    assert_eq!(poll_next["cursor"], "5");
    let p_frames = poll_next["frames"]
        .as_array()
        .ok_or("missing poll frames")?;
    assert_eq!(p_frames.len(), 1);
    assert_eq!(p_frames[0]["params"]["data"]["id"], "e3");
    assert_eq!(p_frames[0]["params"]["data"]["email"], "[REDACTED]");
    assert_eq!(p_frames[0]["params"]["cursor"], "4");

    // Quiet heartbeat poll emits notifications/events/heartbeat with advanced cursor.
    let step = engine.start_ingest_event(
        acme(),
        "poll.only".to_owned(),
        json!({ "id": "unrelated" }),
        None,
        None,
        t0 + 5_200,
    );
    let _ = run_in_memory(&mut engine, step, &store, &mut no_cap);
    let step = engine.start_event_stream_poll(
        alice(),
        json!(20),
        "audit.stream".to_owned(),
        Some(json!({ "severity": "P1" })),
        "5".to_owned(),
        None,
        30_000,
        true,
        t0 + 5_300,
    );
    let hb = run_in_memory(&mut engine, step, &store, &mut no_cap);
    assert_eq!(hb["cursor"], "6");
    let hb_frames = hb["frames"].as_array().ok_or("missing hb frames")?;
    assert_eq!(hb_frames.len(), 1);
    assert_eq!(hb_frames[0]["method"], "notifications/events/heartbeat");
    assert_eq!(hb_frames[0]["params"]["cursor"], "6");
    assert_eq!(
        hb_frames[0]["params"]["_meta"]["io.modelcontextprotocol/subscriptionId"],
        20
    );

    // Replay with maxAgeMs sets active.truncated = true and advances active.cursor before first kept event.
    let step = engine.start_event_stream(
        alice(),
        rpc(
            21,
            "events/stream",
            json!({
                "name": "audit.stream",
                "arguments": { "severity": "P1" },
                "cursor": "0",
                "maxAgeMs": 2_500,
            }),
        ),
        t0 + 5_000,
    );
    let aged = run_in_memory(&mut engine, step, &store, &mut no_cap);
    let aged_frames = aged["frames"].as_array().ok_or("missing aged frames")?;
    assert_eq!(aged_frames.len(), 2);
    assert_eq!(aged_frames[0]["method"], "notifications/events/active");
    assert_eq!(aged_frames[0]["params"]["truncated"], true);
    assert_eq!(aged_frames[0]["params"]["cursor"], "3");
    assert_eq!(aged_frames[1]["params"]["data"]["id"], "e3");
    assert_eq!(aged_frames[1]["params"]["cursor"], "4");

    // Mid-stream gap emits fresh notifications/events/active with truncated: true; invalid cursor terminates cleanly.
    let StepOutput::NeedEffect { step_id, .. } = engine.start_event_stream_poll(
        alice(),
        json!(22),
        "audit.stream".to_owned(),
        None,
        "1".to_owned(),
        None,
        15_000,
        false,
        t0 + 6_000,
    ) else {
        return Err("expected EventPoll".into());
    };
    let StepOutput::Done {
        response: gap_res, ..
    } = engine.resume_step(
        step_id,
        EffectResult::EventsPolled {
            events: Vec::new(),
            event_cursors: Vec::new(),
            cursor: "99".to_owned(),
            truncated: true,
            has_more: false,
            invalid_cursor: false,
        },
    )
    else {
        return Err("expected gap response".into());
    };
    assert_eq!(gap_res["closed"], false);
    assert_eq!(
        gap_res["frames"][0]["method"],
        "notifications/events/active"
    );
    assert_eq!(gap_res["frames"][0]["params"]["truncated"], true);
    assert_eq!(gap_res["frames"][0]["params"]["cursor"], "99");

    let StepOutput::NeedEffect { step_id, .. } = engine.start_event_stream_poll(
        alice(),
        json!(23),
        "audit.stream".to_owned(),
        None,
        "1".to_owned(),
        None,
        15_000,
        false,
        t0 + 6_000,
    ) else {
        return Err("expected EventPoll".into());
    };
    let StepOutput::Done {
        response: term_res, ..
    } = engine.resume_step(
        step_id,
        EffectResult::EventsPolled {
            events: Vec::new(),
            event_cursors: Vec::new(),
            cursor: String::new(),
            truncated: false,
            has_more: false,
            invalid_cursor: true,
        },
    )
    else {
        return Err("expected terminated response".into());
    };
    assert_eq!(term_res["closed"], true);
    assert_eq!(
        term_res["frames"][0]["method"],
        "notifications/events/terminated"
    );
    assert_eq!(term_res["frames"][0]["params"]["error"]["code"], -32602);
    assert_eq!(term_res["frames"][1]["id"], 23);
    assert_eq!(term_res["frames"][1]["result"]["resultType"], "complete");

    // Custom store omitting eventCursors keeps safe watermark on earlier items and page cursor on last.
    let StepOutput::NeedEffect { step_id, .. } = engine.start_event_stream_poll(
        alice(),
        json!(24),
        "push.only".to_owned(),
        None,
        "cur_start".to_owned(),
        None,
        15_000,
        false,
        t0 + 6_000,
    ) else {
        return Err("expected EventPoll".into());
    };
    let StepOutput::Done {
        response: custom_res,
        ..
    } = engine.resume_step(
        step_id,
        EffectResult::EventsPolled {
            events: vec![
                EventRecord {
                    event_id: "evt_a".to_owned(),
                    name: "push.only".to_owned(),
                    timestamp: "2023-11-14T22:13:20Z".to_owned(),
                    data: json!({ "id": "a" }),
                },
                EventRecord {
                    event_id: "evt_b".to_owned(),
                    name: "push.only".to_owned(),
                    timestamp: "2023-11-14T22:13:21Z".to_owned(),
                    data: json!({ "id": "b" }),
                },
            ],
            event_cursors: Vec::new(),
            cursor: "cur_end".to_owned(),
            truncated: false,
            has_more: false,
            invalid_cursor: false,
        },
    )
    else {
        return Err("expected custom store response".into());
    };
    assert_eq!(custom_res["frames"][0]["params"]["cursor"], "cur_start");
    assert_eq!(custom_res["frames"][1]["params"]["cursor"], "cur_end");
    assert_eq!(engine.active_steps(), 0);

    // Opaque non-numeric cursor + truncated: true with non-empty events returns a fresh cursor in active.
    let StepOutput::NeedEffect { step_id, .. } = engine.start_event_stream(
        alice(),
        rpc(
            25,
            "events/stream",
            json!({ "name": "push.only", "cursor": "expired-opaque" }),
        ),
        t0 + 6_000,
    ) else {
        return Err("expected EventPoll".into());
    };
    let StepOutput::Done {
        response: opaque_trunc,
        ..
    } = engine.resume_step(
        step_id,
        EffectResult::EventsPolled {
            events: vec![EventRecord {
                event_id: "evt_fresh".to_owned(),
                name: "push.only".to_owned(),
                timestamp: "2023-11-14T22:13:22Z".to_owned(),
                data: json!({ "id": "fresh" }),
            }],
            event_cursors: vec!["fresh-opaque-1".to_owned()],
            cursor: "fresh-opaque-1".to_owned(),
            truncated: true,
            has_more: false,
            invalid_cursor: false,
        },
    )
    else {
        return Err("expected opaque truncated response".into());
    };
    assert_eq!(opaque_trunc["frames"][0]["params"]["truncated"], true);
    assert_eq!(
        opaque_trunc["frames"][0]["params"]["cursor"],
        "fresh-opaque-1"
    );

    // Stream steps do not consume max_active_steps budget for general requests.
    let mut small_cap_cfg = base_cfg();
    small_cap_cfg.max_active_steps = 1;
    let mut cap_engine = Engine::new(small_cap_cfg)?;
    let StepOutput::NeedEffect {
        step_id: stream_s1, ..
    } = cap_engine.start_event_stream(
        alice(),
        rpc(30, "events/stream", json!({ "name": "push.only" })),
        t0 + 6_100,
    )
    else {
        return Err("expected stream step 1".into());
    };
    let StepOutput::NeedEffect {
        step_id: stream_s2, ..
    } = cap_engine.start_event_stream(
        alice(),
        rpc(31, "events/stream", json!({ "name": "push.only" })),
        t0 + 6_100,
    )
    else {
        return Err("expected stream step 2".into());
    };
    let StepOutput::NeedEffect {
        step_id: general_s, ..
    } = cap_engine.start_request(
        alice(),
        rpc(32, "tasks/get", json!({ "taskId": "t1" })),
        t0 + 6_100,
    )
    else {
        return Err("expected general step despite active stream steps".into());
    };
    cap_engine.cancel_step(stream_s1);
    cap_engine.cancel_step(stream_s2);
    cap_engine.cancel_step(general_s);
    assert_eq!(cap_engine.active_steps(), 0);

    Ok(())
}

type WebhookPostHandler<'a> = dyn FnMut(
        &str,
        &std::collections::BTreeMap<String, String>,
        &str,
    ) -> (Option<u16>, Option<String>, Option<WebhookErrorCategory>)
    + 'a;

fn run_with_webhooks(
    engine: &mut Engine,
    mut step: StepOutput,
    store: &InMemoryStore,
    post: &mut WebhookPostHandler<'_>,
) -> Value {
    for _ in 0..64 {
        match step {
            StepOutput::Done { response, .. } => return response,
            StepOutput::NeedEffect { step_id, effect } => {
                let res = match effect {
                    Effect::WebhookPost { url, headers, body } => {
                        let (status, resp_body, error) = post(&url, &headers, &body);
                        EffectResult::WebhookResponse {
                            status,
                            body: resp_body,
                            error,
                        }
                    }
                    other => match execute_subscription_effect(store, other) {
                        Ok(r) => r,
                        Err(e) => match execute_store_effect(store, *e) {
                            Ok(r) => r,
                            Err(_) => EffectResult::Capability {
                                ok: false,
                                value: json!("unexpected capability"),
                            },
                        },
                    },
                };
                step = engine.resume_step(step_id, res);
            }
        }
    }
    json!({ "error": "step loop exhausted" })
}

#[test]
fn sep3415_webhooks_subscribe_verify_deliver_rotate_suspend_and_labels()
-> Result<(), Box<dyn std::error::Error>> {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;

    let sec1 = format!("whsec_{}", B64.encode([0x11u8; 32]));
    let sec2 = format!("whsec_{}", B64.encode([0x22u8; 32]));
    let mut cfg = test_config("return {};");
    cfg.labels = [
        (
            "pii".to_owned(),
            leary::LabelConfig {
                control_flow: leary::ControlFlowPolicy::Allow,
                on_tool_return: leary::OutputLabelAction::Redact,
                on_elicit: leary::OutputLabelAction::Redact,
                on_emit_event: leary::SinkLabelAction::Deny,
                on_capability_call: leary::SinkLabelAction::Deny,
            },
        ),
        ("secret".to_owned(), leary::LabelConfig::default()),
    ]
    .into_iter()
    .collect();
    cfg.events = vec![
        EventConfig {
            name: "alert.hook".to_owned(),
            title: Some("Webhook Alerts".to_owned()),
            description: Some("Alerts supporting poll, push, and webhook".to_owned()),
            delivery: Some(vec![
                EventDeliveryMode::Poll,
                EventDeliveryMode::Push,
                EventDeliveryMode::Webhook,
            ]),
            filterable: None,
            payload_field_labels: [
                ("email".to_owned(), vec!["pii".to_owned()]),
                ("secret".to_owned(), vec!["secret".to_owned()]),
            ]
            .into_iter()
            .collect(),
            accepts_labels: Vec::new(),
            payload_schema: json!({
                "type": "object",
                "properties": {
                    "id": { "type": "string" },
                    "severity": { "type": "string" },
                    "email": { "type": "string" },
                    "secret": { "type": "string" },
                },
                "required": ["id"],
            }),
        },
        EventConfig {
            name: "poll.only".to_owned(),
            title: None,
            description: Some("Poll only".to_owned()),
            delivery: Some(vec![EventDeliveryMode::Poll]),
            filterable: None,
            payload_field_labels: Default::default(),
            accepts_labels: Vec::new(),
            payload_schema: json!({
                "type": "object",
                "properties": { "id": { "type": "string" } },
                "required": ["id"],
            }),
        },
    ];
    cfg.webhooks = WebhookConfig {
        default_ttl_ms: 300_000,
        min_ttl_ms: 10_000,
        max_ttl_ms: 600_000,
        allow_no_expiry: false,
        max_subscriptions_per_caller: 2,
        verification_ttl_ms: 600_000,
        secret_rotation_grace_ms: 60_000,
        allowed_url_prefixes: vec!["https://trusted.example.com/hooks".to_owned()],
        require_allowlist: false,
        max_delivery_attempts: 3,
        suspend_after_failures: 3,
        max_body_bytes: 1024,
        max_verifications_per_host_per_minute: 10,
    };

    // allowedUrlPrefixes rejects query strings at config compile time.
    let mut bad_prefix_cfg = cfg.clone();
    bad_prefix_cfg.webhooks.allowed_url_prefixes =
        vec!["https://trusted.example.com/hooks?tenant=allowed".to_owned()];
    assert!(Engine::new(bad_prefix_cfg).is_err());

    let mut engine = Engine::new(cfg.clone())?;
    let store = InMemoryStore::new();
    let t0 = 1_700_000_000_000u64;
    let alice = Caller {
        subject: "alice".to_owned(),
        tenant: Some("acme".to_owned()),
    };
    let bob = Caller {
        subject: "bob".to_owned(),
        tenant: Some("other".to_owned()),
    };
    let mut no_post = |_: &str, _: &std::collections::BTreeMap<String, String>, _: &str| {
        (None, None, Some(WebhookErrorCategory::ConnectionRefused))
    };

    // 1. events/list advertises webhook delivery mode.
    let step = engine.start_request(alice.clone(), rpc(1, "events/list", json!({})), t0);
    let list_res = run_with_webhooks(&mut engine, step, &store, &mut no_post);
    assert_eq!(
        list_res["result"]["events"][0]["delivery"],
        json!(["poll", "push", "webhook"])
    );

    // 2. Validation errors: unknown event, unsupported mode, invalid URLs/SSRF, bad secret, ttlMs: 0, restricted filter.
    let step = engine.start_request(
        alice.clone(),
        rpc(
            2,
            "events/subscribe",
            json!({
                "name": "missing.ev",
                "delivery": { "mode": "webhook", "url": "https://hooks.example.com/a", "secret": sec1 },
            }),
        ),
        t0,
    );
    let res = run_with_webhooks(&mut engine, step, &store, &mut no_post);
    assert_eq!(res["error"]["code"], -32023);
    assert_eq!(res["error"]["data"]["kind"], "event");

    let step = engine.start_request(
        alice.clone(),
        rpc(
            3,
            "events/subscribe",
            json!({
                "name": "poll.only",
                "delivery": { "mode": "webhook", "url": "https://hooks.example.com/a", "secret": sec1 },
            }),
        ),
        t0,
    );
    let res = run_with_webhooks(&mut engine, step, &store, &mut no_post);
    assert_eq!(res["error"]["code"], -32026);
    assert_eq!(res["error"]["data"]["value"], "webhook");

    for bad_url in [
        "http://hooks.example.com/a",
        "https://user:pass@hooks.example.com/a",
        "https://127.0.0.1/a",
        "https://127.0x.0x.1/a",
        "https://0x/a",
        "https://169.254.0x.1/a",
        "https://169.254.169.254/latest",
        "https://[::1]/a",
        "https://[::ffff:127.0.0.1]/a",
        "https://[3fff::1]/a",
        "https://localhost/a",
        "https://metadata/computeMetadata/v1/",
        "https://hooks.example.com./a",
        "https://hooks.example.com/../a",
    ] {
        let step = engine.start_request(
            alice.clone(),
            rpc(
                4,
                "events/subscribe",
                json!({
                    "name": "alert.hook",
                    "delivery": { "mode": "webhook", "url": bad_url, "secret": sec1 },
                }),
            ),
            t0,
        );
        let res = run_with_webhooks(&mut engine, step, &store, &mut no_post);
        assert_eq!(
            res["error"]["code"], -32602,
            "expected -32602 for {bad_url}"
        );
    }

    // Bad secret, ttlMs: 0, and filtering on labeled field rejected with -32602.
    for bad_params in [
        json!({
            "name": "alert.hook",
            "delivery": { "mode": "webhook", "url": "https://hooks.example.com/a", "secret": "whsec_short" },
        }),
        json!({
            "name": "alert.hook",
            "delivery": { "mode": "webhook", "url": "https://hooks.example.com/a", "secret": sec1 },
            "ttlMs": 0,
        }),
        json!({
            "name": "alert.hook",
            "arguments": { "email": "alice@acme.test" },
            "delivery": { "mode": "webhook", "url": "https://hooks.example.com/a", "secret": sec1 },
        }),
    ] {
        let step = engine.start_request(alice.clone(), rpc(5, "events/subscribe", bad_params), t0);
        let res = run_with_webhooks(&mut engine, step, &store, &mut no_post);
        assert_eq!(res["error"]["code"], -32602);
    }

    // require_allowlist rejects non-allowlisted URL with -32024 Forbidden.
    let mut strict_cfg = cfg.clone();
    strict_cfg.webhooks.require_allowlist = true;
    strict_cfg.webhooks.allow_no_expiry = true;
    let mut strict_engine = Engine::new(strict_cfg)?;
    let step = strict_engine.start_request(
        alice.clone(),
        rpc(
            6,
            "events/subscribe",
            json!({
                "name": "alert.hook",
                "delivery": { "mode": "webhook", "url": "https://hooks.example.com/a", "secret": sec1 },
            }),
        ),
        t0,
    );
    let res = run_with_webhooks(&mut strict_engine, step, &store, &mut no_post);
    assert_eq!(res["error"]["code"], -32024);

    // Allowlisted URL skips challenge AND ttlMs: null grants refreshBefore: null when allow_no_expiry: true.
    let mut allow_posts = 0usize;
    let mut count_post = |_: &str, _: &std::collections::BTreeMap<String, String>, _: &str| {
        allow_posts += 1;
        (Some(200), Some("{}".to_owned()), None)
    };
    let step = strict_engine.start_request(
        alice.clone(),
        rpc(
            7,
            "events/subscribe",
            json!({
                "name": "alert.hook",
                "delivery": { "mode": "webhook", "url": "https://trusted.example.com/hooks/a", "secret": sec1 },
                "ttlMs": null,
            }),
        ),
        t0,
    );
    let allow_store = InMemoryStore::new();
    let res = run_with_webhooks(&mut strict_engine, step, &allow_store, &mut count_post);
    assert_eq!(allow_posts, 0);
    assert_eq!(res["result"]["refreshBefore"], Value::Null);

    // 3. Verification handshake failure modes (wrong challenge, 500, 302 redirect, timeout).
    for (mode, expected_reason) in [
        ("wrong", "challenge_failed"),
        ("500", "http_5xx"),
        ("302", "challenge_failed"),
        ("timeout", "timeout"),
    ] {
        let mut failing_post =
            |_: &str, _: &std::collections::BTreeMap<String, String>, _: &str| match mode {
                "wrong" => (Some(200), Some(r#"{"challenge":"nope"}"#.to_owned()), None),
                "500" => (Some(500), Some("err".to_owned()), None),
                "302" => (Some(302), Some(String::new()), None),
                _ => (None, None, Some(WebhookErrorCategory::Timeout)),
            };
        let step = engine.start_request(
            alice.clone(),
            rpc(
                8,
                "events/subscribe",
                json!({
                    "name": "alert.hook",
                    "delivery": { "mode": "webhook", "url": "https://hooks.example.com/cb", "secret": sec1 },
                }),
            ),
            t0,
        );
        let res = run_with_webhooks(&mut engine, step, &store, &mut failing_post);
        assert_eq!(res["error"]["code"], -32027);
        assert_eq!(res["error"]["data"]["reason"], expected_reason);
    }

    // 4. Valid verification handshake succeeds; ttlMs: null clamps when allow_no_expiry: false.
    let verify_calls = std::cell::Cell::new(0usize);
    let mut echo_challenge =
        |_url: &str, headers: &std::collections::BTreeMap<String, String>, body: &str| {
            verify_calls.set(verify_calls.get() + 1);
            let parsed: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            assert_eq!(parsed["type"], "verification");
            assert!(
                headers
                    .get("webhook-id")
                    .is_some_and(|v| v.starts_with("msg_verification_"))
            );
            assert!(
                headers
                    .get("webhook-signature")
                    .is_some_and(|v| v.starts_with("v1,"))
            );
            let challenge = parsed["challenge"].as_str().unwrap_or_default();
            (
                Some(200),
                Some(json!({ "challenge": challenge }).to_string()),
                None,
            )
        };
    let step = engine.start_request(
        alice.clone(),
        rpc(
            10,
            "events/subscribe",
            json!({
                "name": "alert.hook",
                "arguments": { "severity": "P1" },
                "delivery": { "mode": "webhook", "url": "https://hooks.example.com/cb", "secret": sec1 },
                "ttlMs": null,
            }),
        ),
        t0,
    );
    let sub_res = run_with_webhooks(&mut engine, step, &store, &mut echo_challenge);
    assert_eq!(verify_calls.get(), 1);
    let sub_id = sub_res["result"]["id"]
        .as_str()
        .ok_or("missing sub id")?
        .to_owned();
    assert!(sub_id.starts_with("sub_"));
    assert!(sub_res["result"]["refreshBefore"].is_string());
    assert!(sub_res["result"].get("deliveryStatus").is_none());

    // Verification cache hit for same principal + same URL with different arguments; cross-principal still challenged.
    let step = engine.start_request(
        alice.clone(),
        rpc(
            11,
            "events/subscribe",
            json!({
                "name": "alert.hook",
                "arguments": { "severity": "P2" },
                "delivery": { "mode": "webhook", "url": "https://hooks.example.com/cb", "secret": sec1 },
            }),
        ),
        t0 + 1_000,
    );
    let sub2_res = run_with_webhooks(&mut engine, step, &store, &mut echo_challenge);
    assert_eq!(verify_calls.get(), 1);
    assert_ne!(sub2_res["result"]["id"], sub_id);

    // Quota: 3rd subscription for Alice (even to a brand-new unverified URL) fails with -32025 BEFORE sending any outbound verification POST.
    let calls_before_quota = verify_calls.get();
    let step = engine.start_request(
        alice.clone(),
        rpc(
            12,
            "events/subscribe",
            json!({
                "name": "alert.hook",
                "arguments": { "severity": "P3" },
                "delivery": { "mode": "webhook", "url": "https://unverified-victim.example.com/cb", "secret": sec1 },
            }),
        ),
        t0 + 1_000,
    );
    let quota_res = run_with_webhooks(&mut engine, step, &store, &mut echo_challenge);
    assert_eq!(quota_res["error"]["code"], -32025);
    assert_eq!(quota_res["error"]["data"]["limit"], "subscriptions");
    assert_eq!(quota_res["error"]["data"]["max"], 2);
    assert_eq!(verify_calls.get(), calls_before_quota);

    // Per-host verification rate limit stops flooding a non-consenting host with -32025.
    let mut flood_cfg = cfg.clone();
    flood_cfg.webhooks.max_verifications_per_host_per_minute = 2;
    let mut flood_engine = Engine::new(flood_cfg)?;
    let flood_store = InMemoryStore::new();
    let mut flood_posts = 0usize;
    let mut reject_challenge =
        |_: &str, _: &std::collections::BTreeMap<String, String>, _: &str| {
            flood_posts += 1;
            (Some(200), Some(r#"{"challenge":"wrong"}"#.to_owned()), None)
        };
    for i in 0..4u64 {
        let step = flood_engine.start_request(
            alice.clone(),
            rpc(
                90 + i,
                "events/subscribe",
                json!({
                    "name": "alert.hook",
                    "delivery": {
                        "mode": "webhook",
                        "url": format!("https://victim.example.com/cb?n={i}"),
                        "secret": sec1
                    },
                }),
            ),
            t0 + 1_000,
        );
        let r = run_with_webhooks(&mut flood_engine, step, &flood_store, &mut reject_challenge);
        if i < 2 {
            assert_eq!(r["error"]["code"], -32027);
        } else {
            assert_eq!(r["error"]["code"], -32025);
            assert_eq!(r["error"]["data"]["limit"], "verifications");
        }
    }
    assert_eq!(flood_posts, 2);

    // Different caller (Bob) subscribing to the SAME URL is NOT covered by Alice's verification cache.
    let step = engine.start_request(
        bob.clone(),
        rpc(
            13,
            "events/subscribe",
            json!({
                "name": "alert.hook",
                "delivery": { "mode": "webhook", "url": "https://hooks.example.com/cb", "secret": sec1 },
            }),
        ),
        t0 + 1_000,
    );
    let _ = run_with_webhooks(&mut engine, step, &store, &mut echo_challenge);
    assert_eq!(verify_calls.get(), 2);

    // 5. Idempotent refresh advances cursor over quiet periods, returns deliveryStatus, and rotates secret with dual-sign.
    let mut no_cap = |_: &str, _: &Caller, _: Value, _: &str| Ok(Value::Null);
    let step = engine.start_ingest_event(
        acme(),
        "poll.only".to_owned(),
        json!({ "id": "quiet-1" }),
        None,
        None,
        t0 + 2_000,
    );
    let _ = run_in_memory(&mut engine, step, &store, &mut no_cap);

    let step = engine.start_request(
        alice.clone(),
        rpc(
            14,
            "events/subscribe",
            json!({
                "name": "alert.hook",
                "arguments": { "severity": "P1" },
                "delivery": { "mode": "webhook", "url": "https://hooks.example.com/cb", "secret": sec2 },
                "cursor": "0",
            }),
        ),
        t0 + 3_000,
    );
    let refresh_res = run_with_webhooks(&mut engine, step, &store, &mut echo_challenge);
    assert_eq!(verify_calls.get(), 2);
    assert_eq!(refresh_res["result"]["id"], sub_id);
    assert_eq!(refresh_res["result"]["cursor"], "1");
    assert_eq!(refresh_res["result"]["deliveryStatus"]["active"], true);
    assert_eq!(
        refresh_res["result"]["deliveryStatus"]["lastError"],
        Value::Null
    );

    // 6. Dispatch returns matching subscriptionIds; replay enforces confidentiality labels (pii redacted, secret denied), dual-signs during grace, and sends gap when > max_body_bytes.
    let step = engine.start_ingest_event(
        acme(),
        "alert.hook".to_owned(),
        json!({ "id": "e-pii", "severity": "P1", "email": "alice@acme.test" }),
        None,
        None,
        t0 + 4_000,
    );
    let ing_pii = run_in_memory(&mut engine, step, &store, &mut no_cap);
    let ev_pii_id = ing_pii["event"]["eventId"]
        .as_str()
        .ok_or("missing eventId")?
        .to_owned();
    let step = engine.start_webhook_dispatch(acme(), ev_pii_id, None, t0 + 4_100);
    let disp_pii = run_with_webhooks(&mut engine, step, &store, &mut no_post);
    assert_eq!(disp_pii["subscriptionIds"], json!([sub_id]));

    let step = engine.start_webhook_replay(sub_id.clone(), None, None, t0 + 4_100);
    let rep_pii = run_with_webhooks(&mut engine, step, &store, &mut no_post);
    assert_eq!(rep_pii["stop"], false);
    let pii_d = &rep_pii["delivery"];
    assert_eq!(pii_d["subscriptionId"], sub_id);
    assert_eq!(pii_d["isGap"], false);
    let sig_header = pii_d["headers"]["webhook-signature"]
        .as_str()
        .ok_or("missing sig")?;
    // Dual-signed with new + old secret inside the 60s grace window!
    assert_eq!(sig_header.split(' ').count(), 2);
    let payload_body: Value = serde_json::from_str(pii_d["body"].as_str().ok_or("missing body")?)?;
    assert_eq!(payload_body["data"]["email"], "[REDACTED]");
    assert_eq!(payload_body["cursor"], "2");

    // Record 200 OK advancing watermark to "2".
    let step = engine.start_webhook_record_outcome(
        sub_id.clone(),
        "2".to_owned(),
        Some(200),
        None,
        1,
        t0 + 4_150,
    );
    let out_ok = run_with_webhooks(&mut engine, step, &store, &mut no_post);
    assert_eq!(out_ok["retry"], false);
    assert_eq!(out_ok["stop"], false);
    assert_eq!(out_ok["suspended"], false);

    // Denied secret event produces 0 matching subscriptionIds on dispatch and null delivery on replay.
    let step = engine.start_ingest_event(
        acme(),
        "alert.hook".to_owned(),
        json!({ "id": "e-sec", "severity": "P1", "secret": "sk_live_secret" }),
        None,
        None,
        t0 + 4_200,
    );
    let ing_sec = run_in_memory(&mut engine, step, &store, &mut no_cap);
    let ev_sec_id = ing_sec["event"]["eventId"]
        .as_str()
        .ok_or("missing eventId")?
        .to_owned();
    let step = engine.start_webhook_dispatch(acme(), ev_sec_id, None, t0 + 4_300);
    let disp_sec = run_with_webhooks(&mut engine, step, &store, &mut no_post);
    assert_eq!(disp_sec["subscriptionIds"], json!([]));

    let step = engine.start_webhook_replay(sub_id.clone(), None, None, t0 + 4_300);
    let rep_sec = run_with_webhooks(&mut engine, step, &store, &mut no_post);
    assert_eq!(rep_sec["delivery"], Value::Null);
    assert_eq!(rep_sec["nextCursor"], "3");

    // Oversized event (> 1024 bytes) produces a signed gap envelope; after grace window only single signature.
    let step = engine.start_ingest_event(
        acme(),
        "alert.hook".to_owned(),
        json!({ "id": "x".repeat(1200), "severity": "P1" }),
        None,
        None,
        t0 + 70_000,
    );
    let ing_big = run_in_memory(&mut engine, step, &store, &mut no_cap);
    let ev_big_id = ing_big["event"]["eventId"]
        .as_str()
        .ok_or("missing eventId")?
        .to_owned();
    let step = engine.start_webhook_dispatch(acme(), ev_big_id, None, t0 + 70_100);
    let disp_big = run_with_webhooks(&mut engine, step, &store, &mut no_post);
    assert_eq!(disp_big["subscriptionIds"], json!([sub_id]));

    let step = engine.start_webhook_replay(sub_id.clone(), Some("3".to_owned()), None, t0 + 70_100);
    let rep_big = run_with_webhooks(&mut engine, step, &store, &mut no_post);
    let big_d = &rep_big["delivery"];
    assert_eq!(big_d["isGap"], true);
    let gap_body: Value = serde_json::from_str(big_d["body"].as_str().ok_or("missing body")?)?;
    assert_eq!(gap_body["type"], "gap");
    assert_eq!(
        big_d["headers"]["webhook-signature"]
            .as_str()
            .ok_or("missing sig")?
            .split(' ')
            .count(),
        1
    );

    // 7. Outcomes: 410/413 abandon without penalizing, 3x 503 suspends, refresh reactivates.
    for code in [410u16, 413u16] {
        let step = engine.start_webhook_record_outcome(
            sub_id.clone(),
            "3".to_owned(),
            Some(code),
            None,
            1,
            t0 + 72_000,
        );
        let out_drop = run_with_webhooks(&mut engine, step, &store, &mut no_post);
        assert_eq!(out_drop["retry"], false);
        assert_eq!(out_drop["stop"], false);
        assert_eq!(out_drop["suspended"], false);
    }

    // Resign rejects invalid webhookId containing `.` or CRLF header injection.
    for bad_wid in ["msg_1.injected", "msg_1\r\nX-Evil: 1", ""] {
        let step = engine.start_webhook_resign(
            sub_id.clone(),
            bad_wid.to_owned(),
            "{}".to_owned(),
            t0 + 72_500,
        );
        let bad_resign = run_with_webhooks(&mut engine, step, &store, &mut no_post);
        assert_eq!(bad_resign["ok"], false);
    }

    // 3 consecutive 503s suspend the subscription (suspend_after_failures: 3).
    for attempt in 1..=2u32 {
        let step = engine.start_webhook_record_outcome(
            sub_id.clone(),
            "4".to_owned(),
            Some(503),
            None,
            attempt,
            t0 + 73_000 + u64::from(attempt) * 1_000,
        );
        let out_retry = run_with_webhooks(&mut engine, step, &store, &mut no_post);
        assert_eq!(out_retry["retry"], true);
        assert_eq!(out_retry["suspended"], false);
    }
    let step = engine.start_webhook_record_outcome(
        sub_id.clone(),
        "4".to_owned(),
        Some(503),
        None,
        3,
        t0 + 76_000,
    );
    let out_susp = run_with_webhooks(&mut engine, step, &store, &mut no_post);
    assert_eq!(out_susp["retry"], false);
    assert_eq!(out_susp["suspended"], true);

    // Resigning a suspended subscription returns stop: true.
    let step = engine.start_webhook_resign(
        sub_id.clone(),
        "msg_abc".to_owned(),
        "{}".to_owned(),
        t0 + 77_000,
    );
    let resign_stop = run_with_webhooks(&mut engine, step, &store, &mut no_post);
    assert_eq!(resign_stop["stop"], true);

    // Refreshing reports prior suspended status and reactivates delivery.
    let step = engine.start_request(
        alice.clone(),
        rpc(
            15,
            "events/subscribe",
            json!({
                "name": "alert.hook",
                "arguments": { "severity": "P1" },
                "delivery": { "mode": "webhook", "url": "https://hooks.example.com/cb", "secret": sec2 },
            }),
        ),
        t0 + 78_000,
    );
    let reactivated = run_with_webhooks(&mut engine, step, &store, &mut echo_challenge);
    assert_eq!(reactivated["result"]["deliveryStatus"]["active"], false);
    assert_eq!(
        reactivated["result"]["deliveryStatus"]["lastError"],
        "http_5xx"
    );
    assert!(
        reactivated["result"]["deliveryStatus"]["failedSince"].is_string(),
        "expected failedSince timestamp"
    );

    // 8. Unsubscribe isolates callers; terminate deletes and signs terminated envelope.
    let step = engine.start_request(
        bob.clone(),
        rpc(
            16,
            "events/unsubscribe",
            json!({
                "name": "alert.hook",
                "arguments": { "severity": "P1" },
                "delivery": { "url": "https://hooks.example.com/cb" },
            }),
        ),
        t0 + 79_000,
    );
    let wrong_unsub = run_with_webhooks(&mut engine, step, &store, &mut no_post);
    assert_eq!(wrong_unsub["error"]["code"], -32023);
    assert_eq!(wrong_unsub["error"]["data"]["kind"], "subscription");

    let step = engine.start_request(
        alice.clone(),
        rpc(
            17,
            "events/unsubscribe",
            json!({
                "name": "alert.hook",
                "arguments": { "severity": "P1" },
                "delivery": { "url": "https://hooks.example.com/cb" },
            }),
        ),
        t0 + 79_000,
    );
    let ok_unsub = run_with_webhooks(&mut engine, step, &store, &mut no_post);
    assert_eq!(ok_unsub["result"]["resultType"], "complete");

    // Second unsubscribe returns -32023 NotFound.
    let step = engine.start_request(
        alice.clone(),
        rpc(
            18,
            "events/unsubscribe",
            json!({
                "name": "alert.hook",
                "arguments": { "severity": "P1" },
                "delivery": { "url": "https://hooks.example.com/cb" },
            }),
        ),
        t0 + 79_100,
    );
    let dup_unsub = run_with_webhooks(&mut engine, step, &store, &mut no_post);
    assert_eq!(dup_unsub["error"]["code"], -32023);

    // Terminate Alice's P2 subscription returns signed terminated envelope and deletes it.
    let sub2_id = sub2_res["result"]["id"]
        .as_str()
        .ok_or("missing sub2 id")?
        .to_owned();
    let step = engine.start_webhook_terminate(
        sub2_id.clone(),
        -32024,
        "Forbidden".to_owned(),
        Some(json!({ "reason": "Access revoked" })),
        t0 + 80_000,
    );
    let term_res = run_with_webhooks(&mut engine, step, &store, &mut no_post);
    let term_body: Value = serde_json::from_str(
        term_res["delivery"]["body"]
            .as_str()
            .ok_or("missing term body")?,
    )?;
    assert_eq!(term_body["type"], "terminated");
    assert_eq!(term_body["error"]["code"], -32024);
    assert!(
        term_res["delivery"]["headers"]["webhook-id"]
            .as_str()
            .is_some_and(|v| v.starts_with("msg_terminated_"))
    );

    // Background webhook steps do not starve general max_active_steps budget.
    let mut small_cfg = cfg;
    small_cfg.max_active_steps = 1;
    let mut cap_engine = Engine::new(small_cfg)?;
    let StepOutput::NeedEffect { step_id: bg1, .. } =
        cap_engine.start_webhook_dispatch(acme(), "evt_1".to_owned(), None, t0 + 81_000)
    else {
        return Err("expected bg1".into());
    };
    let StepOutput::NeedEffect { step_id: bg2, .. } =
        cap_engine.start_webhook_replay(sub_id, None, None, t0 + 81_000)
    else {
        return Err("expected bg2".into());
    };
    let StepOutput::NeedEffect { step_id: gen1, .. } = cap_engine.start_request(
        alice,
        rpc(19, "tasks/get", json!({ "taskId": "t1" })),
        t0 + 81_000,
    ) else {
        return Err("expected general step".into());
    };
    cap_engine.cancel_step(bg1);
    cap_engine.cancel_step(bg2);
    cap_engine.cancel_step(gen1);
    assert_eq!(cap_engine.active_steps(), 0);
    assert_eq!(engine.active_steps(), 0);

    Ok(())
}
