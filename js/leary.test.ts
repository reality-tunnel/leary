import assert from "node:assert/strict";
import test from "node:test";
import { readFile } from "node:fs/promises";
import { InMemoryStore, createLeary, type Caller, type LearyOptions } from "./index.js";

const DEPLOY_WORKFLOW = `
const projects = await leary.call("projects.list", { owner: input.owner });
const pick = await leary.elicit("Choose a project to deploy", {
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
`;

let cachedModule: WebAssembly.Module | null = null;
async function loadTestWasm(): Promise<WebAssembly.Module> {
  if (cachedModule === null) {
    const bytes = await readFile(new URL("../dist/leary.wasm", import.meta.url));
    cachedModule = await WebAssembly.compile(bytes);
  }
  return cachedModule;
}

function makeOptions(
  wasm: WebAssembly.Module,
  store: InMemoryStore,
  clock: { now: number },
  recorded: Array<{ cap: string; caller: Caller; key: string }>,
): LearyOptions {
  return {
    name: "leary-node-demo",
    version: "0.1.0",
    wasm,
    store,
    now: () => clock.now,
    tools: [
      {
        name: "echo",
        description: "Direct host tool",
        inputSchema: {
          type: "object",
          properties: { msg: { type: "string" } },
          required: ["msg"],
        },
        kind: "direct",
        capability: "host.echo",
      },
      {
        name: "deploy_project",
        description: "Deploy workflow with elicitation and event wakeup",
        inputSchema: {
          type: "object",
          properties: { owner: { type: "string" } },
          required: ["owner"],
        },
        kind: "workflow",
        source: DEPLOY_WORKFLOW,
      },
    ],
    capabilities: [
      {
        name: "host.echo",
        handler: async (args, ctx) => {
          recorded.push({ cap: "host.echo", caller: ctx.caller, key: ctx.idempotencyKey });
          const obj = args as { msg: string };
          return { echoed: obj.msg, by: ctx.caller.subject };
        },
      },
      {
        name: "projects.list",
        handler: async (_args, ctx) => {
          recorded.push({ cap: "projects.list", caller: ctx.caller, key: ctx.idempotencyKey });
          return ["alpha", "beta"];
        },
      },
      {
        name: "projects.record",
        handler: async (args, ctx) => {
          recorded.push({ cap: "projects.record", caller: ctx.caller, key: ctx.idempotencyKey });
          const obj = args as { project: string; status: string };
          return { saved: true, project: obj.project, status: obj.status };
        },
      },
    ],
    events: [
      {
        name: "deploy.requested",
        description: "Deploy requested",
        inputSchema: { type: "object", properties: { project: { type: "string" } } },
        payloadSchema: {
          type: "object",
          properties: { project: { type: "string" } },
          required: ["project"],
        },
      },
      {
        name: "deploy.finished",
        description: "Deploy finished",
        inputSchema: { type: "object", properties: { project: { type: "string" } } },
        payloadSchema: {
          type: "object",
          properties: {
            project: { type: "string" },
            status: { type: "string" },
          },
          required: ["project", "status"],
        },
      },
    ],
  };
}

test("leary.wasm runs direct tools and suspends/resumes tasks across independent Wasm instances", async () => {
  const wasm = await loadTestWasm();
  const store = new InMemoryStore();
  const clock = { now: 1_700_000_000_000 };
  const recorded: Array<{ cap: string; caller: Caller; key: string }> = [];

  const instanceA = await createLeary(makeOptions(wasm, store, clock, recorded));
  const instanceB = await createLeary(makeOptions(wasm, store, clock, recorded));

  const alice: Caller = { subject: "alice", tenant: "acme" };
  const bob: Caller = { subject: "bob", tenant: "acme" };

  const echoRes = await instanceA.handleRequest(alice, {
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "echo", arguments: { msg: "hi wasm" } },
  });
  const echoResult = echoRes["result"] as Record<string, unknown>;
  assert.equal(echoResult["resultType"], "complete");
  assert.deepEqual(echoResult["structuredContent"], { echoed: "hi wasm", by: "alice" });

  const startRes = await instanceA.handleRequest(alice, {
    jsonrpc: "2.0",
    id: 2,
    method: "tools/call",
    params: { name: "deploy_project", arguments: { owner: "ada" } },
  });
  const startResult = startRes["result"] as Record<string, unknown>;
  assert.equal(startResult["resultType"], "task");
  assert.equal(startResult["status"], "input_required");
  const taskId = startResult["taskId"] as string;

  const bobGet = await instanceB.handleRequest(bob, {
    jsonrpc: "2.0",
    id: 3,
    method: "tasks/get",
    params: { taskId },
  });
  assert.equal((bobGet["error"] as Record<string, unknown>)["code"], -32602);

  clock.now += 100;
  const get1 = await instanceB.handleRequest(alice, {
    jsonrpc: "2.0",
    id: 4,
    method: "tasks/get",
    params: { taskId },
  });
  const inputRequests = (get1["result"] as Record<string, unknown>)["inputRequests"] as Record<
    string,
    unknown
  >;
  const reqKey = Object.keys(inputRequests)[0];
  assert.ok(reqKey);

  clock.now += 100;
  const updateRes = await instanceB.handleRequest(alice, {
    jsonrpc: "2.0",
    id: 5,
    method: "tasks/update",
    params: {
      taskId,
      inputResponses: {
        [reqKey]: { action: "accept", content: { project: "beta" } },
      },
    },
  });
  assert.equal((updateRes["result"] as Record<string, unknown>)["resultType"], "complete");

  clock.now += 100;
  const ingested = await instanceA.ingestEvent(
    { tenant: "acme" },
    "deploy.finished",
    { project: "beta", status: "live" },
  );
  assert.equal(ingested.ok, true);
  assert.deepEqual(ingested.resumedTaskIds, [taskId]);

  clock.now += 100;
  const finalTask = await instanceB.handleRequest(alice, {
    jsonrpc: "2.0",
    id: 6,
    method: "tasks/get",
    params: { taskId },
  });
  const finalResult = finalTask["result"] as Record<string, unknown>;
  assert.equal(finalResult["status"], "completed");
  assert.deepEqual(
    (finalResult["result"] as Record<string, unknown>)["structuredContent"],
    {
      project: "beta",
      status: "live",
      receipt: { saved: true, project: "beta", status: "live" },
    },
  );

  const listEvents = await instanceA.handleRequest(bob, {
    jsonrpc: "2.0",
    id: 7,
    method: "events/list",
    params: {},
  });
  const eventDefs = (listEvents["result"] as Record<string, unknown>)["events"] as Array<{
    name: string;
  }>;
  assert.deepEqual(
    eventDefs.map((e) => e.name),
    ["deploy.finished", "deploy.requested"],
  );

  const polled = await instanceB.handleRequest(bob, {
    jsonrpc: "2.0",
    id: 8,
    method: "events/poll",
    params: { name: "deploy.requested" },
  });
  const polledEvents = (polled["result"] as Record<string, unknown>)["events"] as Array<{
    data: { project: string };
  }>;
  assert.equal(polledEvents.length, 1);
  assert.equal(polledEvents[0]?.data.project, "beta");

  assert.equal(instanceA.activeSteps(), 0);
  assert.equal(instanceB.activeSteps(), 0);
});

test("aborted capability call cancels in-flight Wasm step cleanly", async () => {
  const wasm = await loadTestWasm();
  const controller = new AbortController();

  const leary = await createLeary({
    name: "abort-test",
    version: "0.1.0",
    wasm,
    tools: [
      {
        name: "slow",
        kind: "direct",
        capability: "slow.op",
      },
    ],
    capabilities: [
      {
        name: "slow.op",
        handler: async (_args, ctx) => {
          controller.abort(new Error("client disconnected"));
          assert.equal(ctx.signal?.aborted, true);
          return { ok: true };
        },
      },
    ],
  });

  await assert.rejects(
    leary.handleRequest(
      { subject: "alice" },
      { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "slow", arguments: {} } },
      { signal: controller.signal },
    ),
    /client disconnected/,
  );
  assert.equal(leary.activeSteps(), 0);
});
