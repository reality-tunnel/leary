import assert from "node:assert/strict";
import test from "node:test";
import { readFile } from "node:fs/promises";
import {
  InMemoryStore,
  LearyError,
  createLeary,
  matchesFilter,
  type Caller,
  type LearyOptions,
} from "./index.js";
import { createWasiImports } from "./wasi.js";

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

const TASKS_META = {
  "io.modelcontextprotocol/protocolVersion": "2026-07-28",
  "io.modelcontextprotocol/clientCapabilities": {
    elicitation: {},
    extensions: { "io.modelcontextprotocol/tasks": {} },
  },
};

let cachedModule: WebAssembly.Module | null = null;
async function loadTestWasm(): Promise<WebAssembly.Module> {
  if (cachedModule === null) {
    const bytes = await readFile(new URL("../dist/leary.wasm", import.meta.url));
    cachedModule = await WebAssembly.compile(bytes);
  }
  return cachedModule;
}

function requireResponse(res: Record<string, unknown> | null): Record<string, unknown> {
  assert.ok(res !== null);
  return res;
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
          if (obj.msg === "secret-crash") {
            throw new Error("postgres://admin:supersecret@db.internal:5432/prod");
          }
          if (obj.msg === "safe-err") {
            throw new LearyError("safe domain rejection");
          }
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

test("leary.wasm runs direct tools, tasks across Wasm instances, SEP-3415 events, and error hygiene", async () => {
  const wasm = await loadTestWasm();
  const store = new InMemoryStore();
  const clock = { now: 1_700_000_000_000 };
  const recorded: Array<{ cap: string; caller: Caller; key: string }> = [];

  const instanceA = await createLeary(makeOptions(wasm, store, clock, recorded));
  const instanceB = await createLeary(makeOptions(wasm, store, clock, recorded));

  const alice: Caller = { subject: "alice", tenant: "acme" };
  const bob: Caller = { subject: "bob", tenant: "acme" };

  const notifRes = await instanceA.handleRequest(alice, {
    jsonrpc: "2.0",
    method: "notifications/initialized",
  });
  assert.equal(notifRes, null);

  const echoRes = requireResponse(
    await instanceA.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "echo", arguments: { msg: "hi wasm" } },
    }),
  );
  const echoResult = echoRes["result"] as Record<string, unknown>;
  assert.equal(echoResult["resultType"], "complete");
  assert.deepEqual(echoResult["structuredContent"], { echoed: "hi wasm", by: "alice" });

  const secretErr = requireResponse(
    await instanceA.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: { name: "echo", arguments: { msg: "secret-crash" } },
    }),
  );
  const secretContent = (secretErr["result"] as Record<string, unknown>)["content"] as Array<{
    text: string;
  }>;
  assert.equal(secretContent[0]?.text, "capability failed");

  const safeErr = requireResponse(
    await instanceA.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 12,
      method: "tools/call",
      params: { name: "echo", arguments: { msg: "safe-err" } },
    }),
  );
  const safeContent = (safeErr["result"] as Record<string, unknown>)["content"] as Array<{
    text: string;
  }>;
  assert.equal(safeContent[0]?.text, "safe domain rejection");

  const bootPoll = requireResponse(
    await instanceB.handleRequest(bob, {
      jsonrpc: "2.0",
      id: 13,
      method: "events/poll",
      params: { name: "deploy.requested" },
    }),
  );
  const bootResult = bootPoll["result"] as Record<string, unknown>;
  assert.deepEqual(bootResult["events"], []);
  const bootCursor = bootResult["cursor"] as string;

  const startRes = requireResponse(
    await instanceA.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "deploy_project", arguments: { owner: "ada" }, _meta: TASKS_META },
    }),
  );
  const startResult = startRes["result"] as Record<string, unknown>;
  assert.equal(startResult["resultType"], "task");
  assert.equal(startResult["status"], "input_required");
  const taskId = startResult["taskId"] as string;

  const bobGet = requireResponse(
    await instanceB.handleRequest(bob, {
      jsonrpc: "2.0",
      id: 3,
      method: "tasks/get",
      params: { taskId },
    }),
  );
  assert.equal((bobGet["error"] as Record<string, unknown>)["code"], -32602);

  clock.now += 100;
  const get1 = requireResponse(
    await instanceB.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 4,
      method: "tasks/get",
      params: { taskId },
    }),
  );
  const inputRequests = (get1["result"] as Record<string, unknown>)["inputRequests"] as Record<
    string,
    unknown
  >;
  const reqKey = Object.keys(inputRequests)[0];
  assert.ok(reqKey);

  clock.now += 100;
  const updateRes = requireResponse(
    await instanceB.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 5,
      method: "tasks/update",
      params: {
        taskId,
        inputResponses: {
          [reqKey]: { action: "accept", content: { project: "beta" } },
        },
      },
    }),
  );
  assert.equal((updateRes["result"] as Record<string, unknown>)["resultType"], "complete");

  clock.now += 100;
  const ingested = await instanceA.ingestEvent({ tenant: "acme" }, "deploy.finished", {
    project: "beta",
    status: "live",
  });
  assert.equal(ingested.ok, true);
  assert.deepEqual(ingested.resumedTaskIds, [taskId]);

  clock.now += 100;
  const finalTask = requireResponse(
    await instanceB.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 6,
      method: "tasks/get",
      params: { taskId },
    }),
  );
  const finalResult = finalTask["result"] as Record<string, unknown>;
  assert.equal(finalResult["status"], "completed");
  assert.deepEqual((finalResult["result"] as Record<string, unknown>)["structuredContent"], {
    project: "beta",
    status: "live",
    receipt: { saved: true, project: "beta", status: "live" },
  });

  const listEvents = requireResponse(
    await instanceA.handleRequest(bob, {
      jsonrpc: "2.0",
      id: 7,
      method: "events/list",
      params: {},
    }),
  );
  const eventDefs = (listEvents["result"] as Record<string, unknown>)["events"] as Array<{
    name: string;
    delivery: string[];
  }>;
  assert.deepEqual(
    eventDefs.map((e) => ({ name: e.name, delivery: e.delivery })),
    [
      { name: "deploy.finished", delivery: ["poll"] },
      { name: "deploy.requested", delivery: ["poll"] },
    ],
  );

  const polled = requireResponse(
    await instanceB.handleRequest(bob, {
      jsonrpc: "2.0",
      id: 8,
      method: "events/poll",
      params: { name: "deploy.requested", cursor: bootCursor },
    }),
  );
  const pollResult = polled["result"] as Record<string, unknown>;
  const polledEvents = pollResult["events"] as Array<{ data: { project: string } }>;
  assert.equal(polledEvents.length, 1);
  assert.equal(polledEvents[0]?.data.project, "beta");
  assert.equal(pollResult["hasMore"], false);
  assert.equal(typeof pollResult["nextPollMs"], "number");

  assert.equal(instanceA.activeSteps(), 0);
  assert.equal(instanceB.activeSteps(), 0);
});

test("aborted stalled capability compensates claimed task and oversized ABI reply rolls back parked step", async () => {
  const wasm = await loadTestWasm();
  const store = new InMemoryStore();
  const controller = new AbortController();

  const leary = await createLeary({
    name: "abort-and-abi-test",
    version: "0.1.0",
    wasm,
    store,
    limits: { maxHeapBytes: 32 * 1024 * 1024, maxOutputBytes: 8 * 1024 * 1024 },
    tools: [
      {
        name: "hang_after_elicit",
        kind: "workflow",
        source: `
          await leary.elicit("go", { type: "object", properties: { ok: { type: "boolean" } }, required: ["ok"] });
          return await leary.call("hang.op", {});
        `,
      },
      {
        name: "oversize_effect",
        kind: "workflow",
        source: `
          let s = "x";
          for (let i = 0; i < 22; i++) { s = s + s; }
          return await leary.call("big.op", { blob: s });
        `,
      },
    ],
    capabilities: [
      {
        name: "hang.op",
        handler: async () => {
          controller.abort(new Error("client disconnected"));
          return new Promise(() => {});
        },
      },
      {
        name: "big.op",
        handler: async () => ({ ok: true }),
      },
    ],
  });

  const alice: Caller = { subject: "alice", tenant: "acme" };
  const started = requireResponse(
    await leary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "hang_after_elicit", arguments: {}, _meta: TASKS_META },
    }),
  );
  const taskId = (started["result"] as Record<string, unknown>)["taskId"] as string;

  const updatePromise = leary.handleRequest(
    alice,
    {
      jsonrpc: "2.0",
      id: 2,
      method: "tasks/update",
      params: {
        taskId,
        inputResponses: { req_1: { action: "accept", content: { ok: true } } },
      },
    },
    { signal: controller.signal },
  );

  await assert.rejects(updatePromise, /client disconnected/);
  assert.equal(leary.activeSteps(), 0);

  const after = store.taskGet(taskId);
  assert.ok(after);
  assert.equal(after.status, "failed");

  await assert.rejects(
    leary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "oversize_effect", arguments: {}, _meta: TASKS_META },
    }),
    /ABI response exceeded size limit/,
  );
  assert.equal(leary.activeSteps(), 0);

  let adminCalls = 0;
  const directOnly = await createLeary({
    name: "direct-only-test",
    version: "0.1.0",
    wasm,
    tools: [
      {
        name: "admin_ping",
        kind: "direct",
        capability: "host.admin",
        inputSchema: { type: "object" },
      },
      {
        name: "try_admin",
        kind: "workflow",
        source: `return await leary.call("host.admin", { code: "ok" });`,
      },
    ],
    capabilities: [
      {
        name: "host.admin",
        workflowCallable: false,
        inputSchema: {
          type: "object",
          properties: { code: { type: "string", minLength: 2 } },
          required: ["code"],
        },
        handler: async () => {
          adminCalls += 1;
          return { admin: true };
        },
      },
    ],
  });
  const directOk = requireResponse(
    await directOnly.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: { name: "admin_ping", arguments: { code: "ok" } },
    }),
  );
  assert.deepEqual((directOk["result"] as Record<string, unknown>)["structuredContent"], {
    admin: true,
  });
  assert.equal(adminCalls, 1);

  const wfDenied = requireResponse(
    await directOnly.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: { name: "try_admin", arguments: {} },
    }),
  );
  assert.equal((wfDenied["result"] as Record<string, unknown>)["isError"], true);
  assert.equal(adminCalls, 1);

  const badStore: InMemoryStore = new InMemoryStore();
  badStore.taskGet = () => ({ bogus: true }) as unknown as ReturnType<InMemoryStore["taskGet"]>;
  const malformedStoreLeary = await createLeary({
    name: "malformed-store-test",
    version: "0.1.0",
    wasm,
    store: badStore,
  });
  await assert.rejects(
    malformedStoreLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 12,
      method: "tasks/get",
      params: { taskId: "task_missing" },
    }),
    /invalid command JSON/,
  );
  assert.equal(malformedStoreLeary.activeSteps(), 0);

  const nestedStore = new InMemoryStore();
  let childIdToFailWrite = "";
  const origPut = nestedStore.taskPutIfVersion.bind(nestedStore);
  nestedStore.taskPutIfVersion = (expectedVersion, task) => {
    if (task.taskId === childIdToFailWrite && task.status === "failed") {
      throw new Error("transient child write failure");
    }
    return origPut(expectedVersion, task);
  };
  const nestedAbort = new AbortController();
  const nestedLeary = await createLeary({
    name: "nested-abort-test",
    version: "0.1.0",
    wasm,
    store: nestedStore,
    tools: [
      {
        name: "child_waiter",
        kind: "workflow",
        source: `
          await leary.waitEvent("ping");
          return await leary.call("hang.child", {});
        `,
      },
      {
        name: "parent_emitter",
        kind: "workflow",
        source: `
          await leary.elicit("go", { type: "object", properties: { ok: { type: "boolean" } }, required: ["ok"] });
          await leary.emitEvent("ping", {});
          return { done: true };
        `,
      },
    ],
    capabilities: [
      {
        name: "hang.child",
        handler: async () => {
          nestedAbort.abort(new Error("parent aborted"));
          return new Promise(() => {});
        },
      },
    ],
    events: [{ name: "ping" }],
  });

  const childStart = requireResponse(
    await nestedLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 20,
      method: "tools/call",
      params: { name: "child_waiter", arguments: {}, _meta: TASKS_META },
    }),
  );
  childIdToFailWrite = (childStart["result"] as Record<string, unknown>)["taskId"] as string;

  const emitterStart = requireResponse(
    await nestedLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 21,
      method: "tools/call",
      params: { name: "parent_emitter", arguments: {}, _meta: TASKS_META },
    }),
  );
  const emitterId = (emitterStart["result"] as Record<string, unknown>)["taskId"] as string;

  await assert.rejects(
    nestedLeary.handleRequest(
      alice,
      {
        jsonrpc: "2.0",
        id: 22,
        method: "tasks/update",
        params: {
          taskId: emitterId,
          inputResponses: { req_1: { action: "accept", content: { ok: true } } },
        },
      },
      { signal: nestedAbort.signal },
    ),
    /parent aborted/,
  );
  assert.equal(nestedLeary.activeSteps(), 0);
  const emitterAfter = nestedStore.taskGet(emitterId);
  assert.ok(emitterAfter);
  assert.equal(emitterAfter.status, "failed");
  assert.equal(emitterAfter.claimedUntilMs, undefined);
});

test("WASI shim rejects out-of-bounds pointers with EFAULT/EINVAL and shared filter fixtures pass", async () => {
  const mem = new WebAssembly.Memory({ initial: 1 });
  const imports = createWasiImports(() => mem);
  const wasi = imports["wasi_snapshot_preview1"] as {
    clock_time_get: (clockId: number, precision: bigint, outPtr: number) => number;
    random_get: (bufPtr: number, bufLen: number) => number;
    environ_sizes_get: (countPtr: number, sizePtr: number) => number;
    fd_write: (fd: number, iovsPtr: number, iovsLen: number, nwrittenPtr: number) => number;
  };
  const size = mem.buffer.byteLength;

  assert.equal(wasi.clock_time_get(0, 0n, size - 4), 21);
  assert.equal(wasi.random_get(size - 4, 16), 21);
  assert.equal(wasi.environ_sizes_get(size - 2, 0), 21);
  assert.equal(wasi.fd_write(1, 0, 2000, 0), 28);
  assert.equal(wasi.fd_write(1, size - 4, 1, 0), 21);

  const raw = await readFile(
    new URL("../tests/fixtures/filter_cases.json", import.meta.url),
    "utf8",
  );
  const cases = JSON.parse(raw) as Array<{
    name: string;
    filter: unknown;
    data: unknown;
    expected: boolean;
  }>;
  for (const c of cases) {
    assert.equal(matchesFilter(c.filter, c.data), c.expected, `filter case failed: ${c.name}`);
  }
});
