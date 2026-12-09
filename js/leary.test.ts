import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import test from "node:test";
import { readFile } from "node:fs/promises";
import {
  InMemoryStore,
  LearyError,
  createHttpHandler,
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

test("createHttpHandler serves MCP 2026-07-28 over real HTTP loopback", async () => {
  const wasm = await loadTestWasm();
  const store = new InMemoryStore();
  const clock = { now: 1_700_000_000_000 };
  const recorded: Array<{ cap: string; caller: Caller; key: string }> = [];
  const leary = await createLeary(makeOptions(wasm, store, clock, recorded));

  const tokens = new Map<string, Caller & { secretToken?: string }>([
    ["Bearer tok-alice", { subject: "alice", tenant: "acme", secretToken: "do-not-pass" }],
    ["Bearer tok-bob", { subject: "bob", tenant: "acme" }],
  ]);

  const handle = createHttpHandler(leary, {
    authenticate: (req) => {
      const auth = req.headers.get("authorization");
      return auth !== null ? (tokens.get(auth) ?? null) : null;
    },
    wwwAuthenticate: 'Bearer realm="leary"',
  });

  const server = createServer((req, res) => {
    const ac = new AbortController();
    res.on("close", () => {
      if (!res.writableEnded) {
        ac.abort();
      }
    });
    void (async () => {
      const origin = `http://${req.headers.host ?? "127.0.0.1"}`;
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (Array.isArray(v)) {
          for (const item of v) headers.append(k, item);
        } else if (v !== undefined) {
          headers.set(k, v);
        }
      }
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array));
      }
      const method = req.method ?? "GET";
      const init: RequestInit = { method, headers, signal: ac.signal };
      if (method !== "GET" && method !== "HEAD" && chunks.length > 0) {
        init.body = Buffer.concat(chunks);
      }
      const webRes = await handle(new Request(`${origin}${req.url ?? "/mcp"}`, init));
      res.statusCode = webRes.status;
      webRes.headers.forEach((value, key) => {
        res.setHeader(key, value);
      });
      const buf = Buffer.from(await webRes.arrayBuffer());
      res.end(buf);
    })();
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const { port } = server.address() as AddressInfo;
  const endpoint = `http://127.0.0.1:${port}/mcp`;

  try {
    const discoverRes = await fetch(endpoint, {
      method: "POST",
      headers: {
        Authorization: "Bearer tok-alice",
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "server/discover", params: {} }),
    });
    assert.equal(discoverRes.status, 200);
    assert.equal(discoverRes.headers.get("cache-control"), "no-store");
    const discoverJson = (await discoverRes.json()) as Record<string, unknown>;
    assert.deepEqual((discoverJson["result"] as Record<string, unknown>)["supportedVersions"], [
      "2026-07-28",
    ]);

    const notifRes = await fetch(endpoint, {
      method: "POST",
      headers: {
        Authorization: "Bearer tok-alice",
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "MCP-Protocol-Version": "2026-07-28",
      },
      body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    });
    assert.equal(notifRes.status, 202);
    assert.equal(await notifRes.text(), "");

    const startRes = await fetch(endpoint, {
      method: "POST",
      headers: {
        Authorization: "Bearer tok-alice",
        "Content-Type": "application/json; charset=utf-8",
        Accept: "application/json, text/event-stream",
        "MCP-Protocol-Version": "2026-07-28",
        "Mcp-Method": "tools/call",
        "Mcp-Name": "deploy_project",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "deploy_project", arguments: { owner: "ada" }, _meta: TASKS_META },
      }),
    });
    assert.equal(startRes.status, 200);
    const startJson = (await startRes.json()) as Record<string, unknown>;
    const taskId = (startJson["result"] as Record<string, unknown>)["taskId"] as string;
    assert.ok(taskId);
    assert.deepEqual(recorded[0]?.caller, { subject: "alice", tenant: "acme" });

    const bobGet = await fetch(endpoint, {
      method: "POST",
      headers: {
        Authorization: "Bearer tok-bob",
        "Content-Type": "application/json",
        Accept: "application/json",
        "MCP-Protocol-Version": "2026-07-28",
        "Mcp-Method": "tasks/get",
        "Mcp-Name": `=?base64?${Buffer.from(taskId).toString("base64")}?=`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tasks/get", params: { taskId } }),
    });
    assert.equal(bobGet.status, 200);
    const bobJson = (await bobGet.json()) as Record<string, unknown>;
    assert.equal((bobJson["error"] as Record<string, unknown>)["code"], -32602);

    const updateRes = await fetch(endpoint, {
      method: "POST",
      headers: {
        Authorization: "Bearer tok-alice",
        "Content-Type": "application/json",
        Accept: "application/json",
        "MCP-Protocol-Version": "2026-07-28",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tasks/update",
        params: {
          taskId,
          inputResponses: { req_1: { action: "accept", content: { project: "beta" } } },
        },
      }),
    });
    assert.equal(updateRes.status, 200);

    await leary.ingestEvent({ tenant: "acme" }, "deploy.finished", {
      project: "beta",
      status: "live",
    });

    const doneRes = await fetch(endpoint, {
      method: "POST",
      headers: {
        Authorization: "Bearer tok-alice",
        "Content-Type": "application/json",
        Accept: "application/json",
        "MCP-Protocol-Version": "2026-07-28",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 5, method: "tasks/get", params: { taskId } }),
    });
    const doneJson = (await doneRes.json()) as Record<string, unknown>;
    const doneResult = doneJson["result"] as Record<string, unknown>;
    assert.equal(doneResult["status"], "completed");
    assert.deepEqual((doneResult["result"] as Record<string, unknown>)["structuredContent"], {
      project: "beta",
      status: "live",
      receipt: { saved: true, project: "beta", status: "live" },
    });
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("createHttpHandler enforces auth, CORS, routing headers, body caps, and abort handling", async () => {
  const wasm = await loadTestWasm();
  const store = new InMemoryStore();
  const clock = { now: 1_700_000_000_000 };
  const recorded: Array<{ cap: string; caller: Caller; key: string }> = [];
  const leary = await createLeary(makeOptions(wasm, store, clock, recorded));

  assert.throws(
    () => createHttpHandler(leary, { authenticate: () => null, allowedOrigins: ["*"] }),
    /invalid allowed origin/,
  );
  assert.throws(
    () => createHttpHandler(leary, { authenticate: () => null, allowedOrigins: ["null"] }),
    /invalid allowed origin/,
  );
  assert.throws(
    () =>
      createHttpHandler(leary, {
        authenticate: () => null,
        allowedOrigins: ["https://app.example.com/path"],
      }),
    /invalid allowed origin/,
  );
  assert.throws(
    () => createHttpHandler(leary, { authenticate: () => null, maxBodyBytes: 0 }),
    /maxBodyBytes/,
  );
  assert.throws(
    () =>
      createHttpHandler(leary, {
        authenticate: () => null,
        wwwAuthenticate: 'Bearer realm="bad\0nul"',
      }),
    /wwwAuthenticate/,
  );

  const strictHandle = createHttpHandler(leary, {
    authenticate: async (req) => {
      const auth = req.headers.get("authorization");
      if (auth === "Bearer explode") {
        throw new Error("postgres://secret:pw@internal:5432/auth");
      }
      if (auth === "Bearer banned") {
        return new Response("account suspended", {
          status: 403,
          headers: { "WWW-Authenticate": 'Bearer error="insufficient_scope"' },
        });
      }
      if (auth === "Bearer empty-sub") {
        return { subject: "" };
      }
      if (auth === "Bearer undef") {
        return undefined as unknown as Caller;
      }
      if (auth === "Bearer read-body") {
        await req.text();
        return { subject: "alice", tenant: "acme" };
      }
      if (auth === "Bearer ok") {
        return { subject: "alice", tenant: "acme" };
      }
      return null;
    },
    allowedOrigins: ["https://app.example.com"],
    maxBodyBytes: 128,
    wwwAuthenticate: 'Bearer realm="leary"',
  });

  const getRes = await strictHandle(new Request("https://api.example.com/mcp", { method: "GET" }));
  assert.equal(getRes.status, 405);
  assert.equal(getRes.headers.get("allow"), "POST");

  const delRes = await strictHandle(
    new Request("https://api.example.com/mcp", { method: "DELETE" }),
  );
  assert.equal(delRes.status, 405);

  const nullOrigin = await strictHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: { Origin: "null", Authorization: "Bearer ok", "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    }),
  );
  assert.equal(nullOrigin.status, 403);
  assert.equal(nullOrigin.headers.get("access-control-allow-origin"), null);

  const preflightOk = await strictHandle(
    new Request("https://api.example.com/mcp", {
      method: "OPTIONS",
      headers: { Origin: "https://app.example.com" },
    }),
  );
  assert.equal(preflightOk.status, 204);
  assert.equal(preflightOk.headers.get("access-control-allow-origin"), "https://app.example.com");
  assert.equal(preflightOk.headers.get("access-control-expose-headers"), "WWW-Authenticate");
  assert.equal(preflightOk.headers.get("vary"), "Origin");

  const preflightBad = await strictHandle(
    new Request("https://api.example.com/mcp", {
      method: "OPTIONS",
      headers: { Origin: "https://evil.example" },
    }),
  );
  assert.equal(preflightBad.status, 403);

  const noAuthCors = await strictHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: { Origin: "https://app.example.com", "Content-Type": "application/json" },
      body: "{}",
    }),
  );
  assert.equal(noAuthCors.status, 401);
  assert.equal(noAuthCors.headers.get("www-authenticate"), 'Bearer realm="leary"');
  assert.equal(noAuthCors.headers.get("access-control-expose-headers"), "WWW-Authenticate");

  const custom403 = await strictHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: {
        Origin: "https://app.example.com",
        Authorization: "Bearer banned",
        "Content-Type": "application/json",
      },
      body: "{}",
    }),
  );
  assert.equal(custom403.status, 403);
  assert.equal(custom403.headers.get("cache-control"), "no-store");
  assert.equal(custom403.headers.get("access-control-expose-headers"), "WWW-Authenticate");

  const explodeAuth = await strictHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: { Authorization: "Bearer explode", "Content-Type": "application/json" },
      body: "{}",
    }),
  );
  assert.equal(explodeAuth.status, 500);
  assert.equal(await explodeAuth.text(), "authentication failed");

  const undefAuth = await strictHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: { Authorization: "Bearer undef", "Content-Type": "application/json" },
      body: "{}",
    }),
  );
  assert.equal(undefAuth.status, 401);

  const emptySub = await strictHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: { Authorization: "Bearer empty-sub", "Content-Type": "application/json" },
      body: "{}",
    }),
  );
  assert.equal(emptySub.status, 401);

  const lockedBody = await strictHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: { Authorization: "Bearer read-body", "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    }),
  );
  assert.equal(lockedBody.status, 500);

  const badCt = await strictHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: { Authorization: "Bearer ok", "Content-Type": "text/plain" },
      body: "{}",
    }),
  );
  assert.equal(badCt.status, 415);

  const badAccept = await strictHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: {
        Authorization: "Bearer ok",
        "Content-Type": "application/json",
        Accept: "application/json;q=0, */*;q=0.9",
      },
      body: "{}",
    }),
  );
  assert.equal(badAccept.status, 406);

  const badVersion = await strictHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: {
        Authorization: "Bearer ok",
        "Content-Type": "application/json",
        "MCP-Protocol-Version": "2025-03-26",
      },
      body: "{}",
    }),
  );
  assert.equal(badVersion.status, 400);

  const badCl = await strictHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: {
        Authorization: "Bearer ok",
        "Content-Type": "application/json",
        "Content-Length": "not-a-number",
      },
      body: "{}",
    }),
  );
  assert.equal(badCl.status, 400);

  const hugeCl = await strictHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: {
        Authorization: "Bearer ok",
        "Content-Type": "application/json",
        "Content-Length": "9999",
      },
      body: "{}",
    }),
  );
  assert.equal(hugeCl.status, 413);

  const bigStream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new TextEncoder().encode("x".repeat(80)));
      controller.enqueue(new TextEncoder().encode("y".repeat(80)));
      controller.close();
    },
  });
  const tooLargeStream = await strictHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: { Authorization: "Bearer ok", "Content-Type": "application/json" },
      body: bigStream,
      duplex: "half",
    } as RequestInit),
  );
  assert.equal(tooLargeStream.status, 413);

  const badJson = await strictHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: { Authorization: "Bearer ok", "Content-Type": "application/json" },
      body: "{not-json",
    }),
  );
  assert.equal(badJson.status, 400);
  const badJsonBody = (await badJson.json()) as Record<string, unknown>;
  assert.equal((badJsonBody["error"] as Record<string, unknown>)["code"], -32700);

  const batchJson = await strictHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: { Authorization: "Bearer ok", "Content-Type": "application/json" },
      body: JSON.stringify([{ jsonrpc: "2.0", id: 1, method: "ping" }]),
    }),
  );
  assert.equal(batchJson.status, 400);
  const batchBody = (await batchJson.json()) as Record<string, unknown>;
  assert.equal((batchBody["error"] as Record<string, unknown>)["code"], -32600);

  const invalidObj = await strictHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: { Authorization: "Bearer ok", "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, result: {} }),
    }),
  );
  assert.equal(invalidObj.status, 400);
  const invalidObjBody = (await invalidObj.json()) as Record<string, unknown>;
  assert.equal((invalidObjBody["error"] as Record<string, unknown>)["code"], -32600);

  const mismatchMethod = await strictHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: {
        Authorization: "Bearer ok",
        "Content-Type": "application/json",
        "Mcp-Method": "tools/list",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    }),
  );
  assert.equal(mismatchMethod.status, 400);

  const mismatchName = await strictHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: {
        Authorization: "Bearer ok",
        "Content-Type": "application/json",
        "Mcp-Method": "tools/call",
        "Mcp-Name": "other",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "echo", arguments: { msg: "hi" } },
      }),
    }),
  );
  assert.equal(mismatchName.status, 400);

  const preAborted = new AbortController();
  preAborted.abort(new Error("already gone"));
  const stalledStream = new ReadableStream<Uint8Array>({
    start() {},
  });
  const preAbortedRes = await strictHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: { Authorization: "Bearer ok", "Content-Type": "application/json" },
      signal: preAborted.signal,
      body: stalledStream,
      duplex: "half",
    } as RequestInit),
  );
  assert.equal(preAbortedRes.status, 408);

  const midAbort = new AbortController();
  const partialStream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('{"jsonrpc":'));
    },
    pull() {
      midAbort.abort(new Error("mid-body abort"));
      return new Promise(() => {});
    },
  });
  const midAbortRes = await strictHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: { Authorization: "Bearer ok", "Content-Type": "application/json" },
      signal: midAbort.signal,
      body: partialStream,
      duplex: "half",
    } as RequestInit),
  );
  assert.equal(midAbortRes.status, 408);

  const defaultNoOriginHandle = createHttpHandler(leary, {
    authenticate: () => ({ subject: "alice", tenant: "acme" }),
  });
  const blockedDefaultOrigin = await defaultNoOriginHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: { Origin: "https://app.example.com", "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    }),
  );
  assert.equal(blockedDefaultOrigin.status, 403);

  const abortStore = new InMemoryStore();
  const reqAbort = new AbortController();
  const abortLeary = await createLeary({
    name: "http-abort-test",
    version: "0.1.0",
    wasm,
    store: abortStore,
    tools: [
      {
        name: "hang_task",
        kind: "workflow",
        source: `
          await leary.elicit("go", { type: "object", properties: { ok: { type: "boolean" } }, required: ["ok"] });
          return await leary.call("hang.http", {});
        `,
      },
    ],
    capabilities: [
      {
        name: "hang.http",
        handler: async () => {
          reqAbort.abort(new Error("client hung up"));
          return new Promise(() => {});
        },
      },
    ],
  });
  const abortHandle = createHttpHandler(abortLeary, {
    authenticate: () => ({ subject: "alice", tenant: "acme" }),
  });

  const startedRes = await abortHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "hang_task", arguments: {}, _meta: TASKS_META },
      }),
    }),
  );
  const startedJson = (await startedRes.json()) as Record<string, unknown>;
  const abortTaskId = (startedJson["result"] as Record<string, unknown>)["taskId"] as string;

  const abortedRes = await abortHandle(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      signal: reqAbort.signal,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tasks/update",
        params: {
          taskId: abortTaskId,
          inputResponses: { req_1: { action: "accept", content: { ok: true } } },
        },
      }),
    }),
  );
  assert.equal(abortedRes.status, 408);
  assert.equal(abortLeary.activeSteps(), 0);
  const abortedTask = abortStore.taskGet(abortTaskId);
  assert.ok(abortedTask);
  assert.equal(abortedTask.status, "failed");
});
