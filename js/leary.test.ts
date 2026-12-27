import assert from "node:assert/strict";
import { createHmac, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import test from "node:test";
import { readFile } from "node:fs/promises";
import {
  EventRejectedError,
  InMemoryStore,
  LearyError,
  capability,
  createHttpHandler,
  createLeary,
  createNodeWebhookDeliverer,
  defineEvents,
  isGloballyRoutableIp,
  matchesFilter,
  workflow,
  type Caller,
  type EventScope,
  type Guest,
  type Infer,
  type LearyGuestContext,
  type LearyOptions,
  type WebhookDeliveryRequest,
  type WebhookDeliveryResponse,
} from "./index.js";
import { createWasiImports } from "./wasi.js";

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

type Recorded = Array<{ cap: string; caller: Caller; key: string }>;

function deployCapabilities(recorded: Recorded) {
  return {
    "host.echo": capability({
      input: {
        type: "object",
        properties: { msg: { type: "string", minLength: 2 } },
        required: ["msg"],
      },
      handler: async (args, ctx) => {
        recorded.push({ cap: "host.echo", caller: ctx.caller, key: ctx.idempotencyKey });
        if (args.msg === "secret-crash") {
          throw new Error("postgres://admin:supersecret@db.internal:5432/prod");
        }
        if (args.msg === "safe-err") {
          throw new LearyError("safe domain rejection");
        }
        return { echoed: args.msg, by: ctx.caller.subject };
      },
    }),
    "projects.list": capability({
      input: { type: "object", properties: { owner: { type: "string" } }, required: ["owner"] },
      handler: async (_args, ctx) => {
        recorded.push({ cap: "projects.list", caller: ctx.caller, key: ctx.idempotencyKey });
        return ["alpha", "beta"];
      },
    }),
    "projects.record": capability({
      input: {
        type: "object",
        properties: { project: { type: "string" }, status: { type: "string" } },
        required: ["project", "status"],
      },
      handler: async (args, ctx) => {
        recorded.push({ cap: "projects.record", caller: ctx.caller, key: ctx.idempotencyKey });
        return { saved: true, project: args.project, status: args.status };
      },
    }),
  };
}

const deployEvents = defineEvents({
  "deploy.requested": {
    description: "Deploy requested",
    payload: {
      type: "object",
      properties: { project: { type: "string" } },
      required: ["project"],
    },
  },
  "deploy.finished": {
    description: "Deploy finished",
    payload: {
      type: "object",
      properties: { project: { type: "string" }, status: { type: "string" } },
      required: ["project", "status"],
    },
    filterable: ["project"],
  },
});

type DeployGuest = Guest<ReturnType<typeof deployCapabilities>, typeof deployEvents>;

const deployWorkflow = workflow({
  description: "Deploy workflow with elicitation and event wakeup",
  input: { type: "object", properties: { owner: { type: "string" } }, required: ["owner"] },
  run: async (input, leary: DeployGuest) => {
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
  },
});

function makeOptions(
  wasm: WebAssembly.Module,
  store: InMemoryStore,
  clock: { now: number },
  recorded: Recorded,
) {
  return {
    name: "leary-node-demo",
    version: "0.1.0",
    wasm,
    store,
    now: () => clock.now,
    capabilities: deployCapabilities(recorded),
    events: deployEvents,
    tools: {
      echo: { description: "Direct host tool", capability: "host.echo" },
      deploy_project: deployWorkflow,
    },
  } satisfies LearyOptions<ReturnType<typeof deployCapabilities>, typeof deployEvents>;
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
  assert.deepEqual(ingested.resumed, [taskId]);
  assert.equal(ingested.event.name, "deploy.finished");
  assert.equal(ingested.duplicate, false);
  assert.equal(ingested.pending, null);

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
    tools: {
      hang_after_elicit: workflow({
        input: { type: "object" },
        run: async (_input, leary: LearyGuestContext) => {
          await leary.elicit("go", {
            type: "object",
            properties: { ok: { type: "boolean" } },
            required: ["ok"],
          });
          return await leary.call("hang.op", {});
        },
      }),
      oversize_effect: workflow({
        input: { type: "object" },
        run: async (_input, leary: LearyGuestContext) => {
          let s = "x";
          for (let i = 0; i < 22; i++) {
            s = s + s;
          }
          return await leary.call("big.op", { blob: s });
        },
      }),
    },
    capabilities: {
      "hang.op": {
        handler: async () => {
          controller.abort(new Error("client disconnected"));
          return new Promise(() => {});
        },
      },
      "big.op": { handler: async () => ({ ok: true }) },
    },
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
    tools: {
      admin_ping: { capability: "host.admin" },
      try_admin: workflow({
        input: { type: "object" },
        source: `async (input, leary) => await leary.call("host.admin", { code: "ok" })`,
      }),
    },
    capabilities: {
      "host.admin": capability({
        workflowCallable: false,
        input: {
          type: "object",
          properties: { code: { type: "string", minLength: 2 } },
          required: ["code"],
        },
        handler: async () => {
          adminCalls += 1;
          return { admin: true };
        },
      }),
    },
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
  const bob: Caller = { subject: "bob", tenant: "acme" };
  const aliceDisconnect = new AbortController();
  const wakeErrors: Array<{ error: unknown; token: string }> = [];
  const bobGate: { release?: () => void } = {};
  let bobStartedResolve: (() => void) | null = null;
  const bobStarted = new Promise<void>((resolve) => {
    bobStartedResolve = resolve;
  });
  const nestedLeary = await createLeary({
    name: "nested-isolation-test",
    version: "0.1.0",
    wasm,
    store: nestedStore,
    onWakeError: (error, token) => {
      wakeErrors.push({ error, token });
    },
    tools: {
      child_waiter: workflow({
        input: { type: "object" },
        run: async (_input, leary: LearyGuestContext) => {
          await leary.waitEvent("ping");
          return await leary.call("slow.child", {});
        },
      }),
      parent_emitter: workflow({
        input: { type: "object" },
        run: async (_input, leary: LearyGuestContext) => {
          await leary.elicit("go", {
            type: "object",
            properties: { ok: { type: "boolean" } },
            required: ["ok"],
          });
          await leary.emitEvent("ping", {});
          return { done: true };
        },
      }),
    },
    capabilities: {
      "slow.child": {
        handler: async (_args, ctx) => {
          assert.equal(ctx.signal, undefined);
          bobStartedResolve?.();
          await new Promise<void>((resolve) => {
            bobGate.release = resolve;
          });
          return { bobDone: true };
        },
      },
    },
    events: { ping: {} },
  });

  const bobChildStart = requireResponse(
    await nestedLeary.handleRequest(bob, {
      jsonrpc: "2.0",
      id: 20,
      method: "tools/call",
      params: { name: "child_waiter", arguments: {}, _meta: TASKS_META },
    }),
  );
  const bobChildId = (bobChildStart["result"] as Record<string, unknown>)["taskId"] as string;

  const emitterStart = requireResponse(
    await nestedLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 21,
      method: "tools/call",
      params: { name: "parent_emitter", arguments: {}, _meta: TASKS_META },
    }),
  );
  const emitterId = (emitterStart["result"] as Record<string, unknown>)["taskId"] as string;

  const nestedUpdatePromise = nestedLeary.handleRequest(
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
    { signal: aliceDisconnect.signal },
  );
  await bobStarted;
  aliceDisconnect.abort(new Error("alice closed tab"));
  bobGate.release?.();
  const emitterUpdate = requireResponse(await nestedUpdatePromise);
  assert.equal((emitterUpdate["result"] as Record<string, unknown>)["resultType"], "complete");
  assert.equal(wakeErrors.length, 0);
  assert.equal(nestedLeary.activeSteps(), 0);
  assert.equal(nestedStore.taskGet(emitterId)?.status, "completed");
  assert.equal(nestedStore.taskGet(bobChildId)?.status, "completed");

  // Preserving committed child wakes when a later waiter on the same ingest page fails.
  const preserveStore = new InMemoryStore();
  let abortIngest: AbortController | null = null;
  const preserveLeary = await createLeary({
    name: "preserve-wakes-on-abort-test",
    version: "0.1.0",
    wasm,
    store: preserveStore,
    events: { a: {}, b: {} },
    capabilities: {
      hang_w2: {
        handler: async () => {
          abortIngest?.abort(new Error("w2 aborted"));
          return new Promise(() => {});
        },
      },
    },
    tools: {
      w1_emit_b: workflow({
        input: { type: "object" },
        async run(_input, leary: LearyGuestContext) {
          await leary.waitEvent("a");
          await leary.emitEvent("b", {});
          return { w1: true };
        },
      }),
      w2_abort: workflow({
        input: { type: "object" },
        run: async (_input, leary: LearyGuestContext) => {
          await leary.waitEvent("a");
          return await leary.call("hang_w2", {});
        },
      }),
      b_waiter: workflow({
        input: { type: "object" },
        run: async (_input, leary: LearyGuestContext) => {
          await leary.waitEvent("b");
          return { gotB: true };
        },
      }),
    },
  });
  const w1 = requireResponse(
    await preserveLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 30,
      method: "tools/call",
      params: { name: "w1_emit_b", arguments: {}, _meta: TASKS_META },
    }),
  );
  const w1Id = (w1["result"] as Record<string, unknown>)["taskId"] as string;
  const w2 = requireResponse(
    await preserveLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 31,
      method: "tools/call",
      params: { name: "w2_abort", arguments: {}, _meta: TASKS_META },
    }),
  );
  const w2Id = (w2["result"] as Record<string, unknown>)["taskId"] as string;
  const bWait = requireResponse(
    await preserveLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 32,
      method: "tools/call",
      params: { name: "b_waiter", arguments: {}, _meta: TASKS_META },
    }),
  );
  const bWaitId = (bWait["result"] as Record<string, unknown>)["taskId"] as string;
  const origFindWaiters = preserveStore.taskFindWaiters.bind(preserveStore);
  preserveStore.taskFindWaiters = (eventName, scope, limit, afterTaskId, eventCursor) => {
    const page = origFindWaiters(eventName, scope, limit, afterTaskId, eventCursor);
    if (eventName === "a") {
      page.tasks.sort((x, y) => (x.taskId === w1Id ? -1 : y.taskId === w1Id ? 1 : 0));
    }
    return page;
  };
  abortIngest = new AbortController();
  await assert.rejects(
    preserveLeary.ingestEvent({ tenant: "acme" }, "a", {}, { signal: abortIngest.signal }),
    /w2 aborted/,
  );
  assert.equal(preserveLeary.activeSteps(), 0);
  assert.equal(preserveStore.taskGet(w1Id)?.status, "completed");
  assert.equal(preserveStore.taskGet(bWaitId)?.status, "completed");
  assert.equal(preserveStore.taskGet(w2Id)?.status, "failed");

  // Aborting while an async eventAppend is in flight still registers & preserves the wake.
  const asyncAppendBacking = new InMemoryStore();
  let abortDuringAppend: AbortController | null = null;
  const asyncAppendStore: NonNullable<LearyOptions["store"]> = {
    taskGet: (id) => asyncAppendBacking.taskGet(id),
    taskPutIfVersion: (v, task) => asyncAppendBacking.taskPutIfVersion(v, task),
    taskFindWaiters: (name, scope, limit, after, cursor) =>
      asyncAppendBacking.taskFindWaiters(name, scope, limit, after, cursor),
    eventAppend: async (input) => {
      const out = asyncAppendBacking.eventAppend(input);
      abortDuringAppend?.abort(new Error("client disconnected during eventAppend"));
      await Promise.resolve();
      return out;
    },
    eventPoll: (q) => asyncAppendBacking.eventPoll(q),
    eventGet: (s, id) => asyncAppendBacking.eventGet(s, id),
  };
  const asyncAppendLeary = await createLeary({
    name: "async-append-abort-test",
    version: "0.1.0",
    wasm,
    store: asyncAppendStore,
    events: { ping: {} },
    capabilities: {
      after_emit: { handler: () => ({ ok: true }) },
    },
    tools: {
      waiter: workflow({
        input: { type: "object" },
        async run(_input, leary: LearyGuestContext) {
          const ev = await leary.waitEvent("ping");
          return { got: ev.eventId };
        },
      }),
      emitter: workflow({
        input: { type: "object" },
        async run(_input, leary: LearyGuestContext) {
          await leary.emitEvent("ping", {});
          return await leary.call("after_emit", {});
        },
      }),
    },
  });
  const asyncWaiter = (await startTask(asyncAppendLeary, alice, "waiter", {})).taskId;
  abortDuringAppend = new AbortController();
  await assert.rejects(
    asyncAppendLeary.handleRequest(
      alice,
      {
        jsonrpc: "2.0",
        id: 40,
        method: "tools/call",
        params: { name: "emitter", arguments: {}, _meta: TASKS_META },
      },
      { signal: abortDuringAppend.signal },
    ),
    /client disconnected during eventAppend/,
  );
  assert.equal(asyncAppendLeary.activeSteps(), 0);
  assert.equal(asyncAppendBacking.taskGet(asyncWaiter)?.status, "completed");

  // continueWake validates invalid tokens even when maxWake is 0.
  await assert.rejects(
    asyncAppendLeary.continueWake("not-a-valid-token", { maxWake: 0 }),
    (err: unknown) => err instanceof LearyError,
  );

  await assert.rejects(
    createLeary({
      name: "nesting-bomb-test",
      version: "0.1.0",
      wasm,
      tools: {
        bomb: workflow({
          input: { type: "object" },
          source: `// don't\nasync () => ${"(".repeat(5_000)}1${")".repeat(5_000)}`,
        }),
      },
    }),
    /nesting depth exceeds limit/,
  );
  await assert.rejects(
    createLeary({
      name: "unary-bomb-test",
      version: "0.1.0",
      wasm,
      tools: {
        bomb: workflow({
          input: { type: "object" },
          source: `async () => ${"!".repeat(5_000)}1`,
        }),
      },
    }),
    /nesting depth exceeds limit/,
  );
  await assert.rejects(
    createLeary({
      name: "template-raw-bomb-test",
      version: "0.1.0",
      wasm,
      tools: {
        bomb: workflow({
          input: { type: "object" },
          source: `async () => \`\${ {} / 1 }\n\` + ${"(".repeat(5_000)}1${")".repeat(5_000)}`,
        }),
      },
    }),
    /nesting depth exceeds limit/,
  );

  // Aborting while a claim taskPutIfVersion is still in flight awaits settlement before rollback.
  const delayedCasBacking = new InMemoryStore();
  let delayNextClaimAbort: AbortController | null = null;
  const delayedCasStore: NonNullable<LearyOptions["store"]> = {
    taskGet: (id) => delayedCasBacking.taskGet(id),
    taskPutIfVersion: async (v, task) => {
      if (delayNextClaimAbort !== null && task.claimedUntilMs !== undefined) {
        const ctrl = delayNextClaimAbort;
        delayNextClaimAbort = null;
        ctrl.abort(new Error("aborted while claim CAS in flight"));
        await Promise.resolve();
        await Promise.resolve();
      }
      return delayedCasBacking.taskPutIfVersion(v, task);
    },
    taskFindWaiters: (name, scope, limit, after, cursor) =>
      delayedCasBacking.taskFindWaiters(name, scope, limit, after, cursor),
    eventAppend: (input) => delayedCasBacking.eventAppend(input),
    eventPoll: (q) => delayedCasBacking.eventPoll(q),
    eventGet: (s, id) => delayedCasBacking.eventGet(s, id),
  };
  const delayedCasLeary = await createLeary({
    name: "delayed-cas-abort-test",
    version: "0.1.0",
    wasm,
    store: delayedCasStore,
    events: { ping: {} },
    tools: {
      waiter: workflow({
        input: { type: "object" },
        async run(_input, leary: LearyGuestContext) {
          const ev = await leary.waitEvent("ping");
          return { got: ev.eventId };
        },
      }),
    },
  });
  const delayedWaiterId = (await startTask(delayedCasLeary, alice, "waiter", {})).taskId;
  delayNextClaimAbort = new AbortController();
  await assert.rejects(
    delayedCasLeary.ingestEvent(
      { tenant: "acme" },
      "ping",
      {},
      { signal: delayNextClaimAbort.signal },
    ),
    /aborted while claim CAS in flight/,
  );
  assert.equal(delayedCasLeary.activeSteps(), 0);
  const afterDelayedAbort = delayedCasBacking.taskGet(delayedWaiterId);
  assert.equal(afterDelayedAbort?.status, "working");
  assert.equal(afterDelayedAbort?.claimedUntilMs, undefined);

  // Clock advances across multi-waiter pages so later waiters receive fresh leases.
  const leaseClock = { now: 1_000 };
  const leaseStore = new InMemoryStore();
  let secondWaiterCalls = 0;
  const secondWaiterGate: { release?: () => void } = {};
  let secondWaiterEnteredResolve: (() => void) | null = null;
  const secondWaiterEntered = new Promise<void>((resolve) => {
    secondWaiterEnteredResolve = resolve;
  });
  const leaseLeary = await createLeary({
    name: "fresh-waiter-lease-test",
    version: "0.1.0",
    wasm,
    store: leaseStore,
    now: () => leaseClock.now,
    claimLeaseMs: 100,
    events: { tick: {} },
    capabilities: {
      work: capability({
        input: { type: "object", properties: { slot: { type: "integer" } }, required: ["slot"] },
        handler: async (args) => {
          if (args.slot === 1) {
            leaseClock.now = 1_150;
            return { slot: 1 };
          }
          secondWaiterCalls += 1;
          secondWaiterEnteredResolve?.();
          await new Promise<void>((resolve) => {
            secondWaiterGate.release = resolve;
          });
          return { slot: 2 };
        },
      }),
    },
    tools: {
      waiter: workflow({
        input: { type: "object", properties: { slot: { type: "integer" } }, required: ["slot"] },
        async run(input, leary: LearyGuestContext) {
          await leary.waitEvent("tick");
          return await leary.call("work", { slot: input.slot });
        },
      }),
    },
  });
  const lw1 = (await startTask(leaseLeary, alice, "waiter", { slot: 1 })).taskId;
  const lw2 = (await startTask(leaseLeary, alice, "waiter", { slot: 2 })).taskId;
  const origLeaseFind = leaseStore.taskFindWaiters.bind(leaseStore);
  leaseStore.taskFindWaiters = (name, scope, limit, after, cursor) => {
    const page = origLeaseFind(name, scope, limit, after, cursor);
    page.tasks.sort((x, y) => (x.taskId === lw1 ? -1 : y.taskId === lw1 ? 1 : 0));
    return page;
  };
  const firstIngest = leaseLeary.ingestEvent(
    { tenant: "acme" },
    "tick",
    {},
    { idempotencyKey: "k-lease" },
  );
  await secondWaiterEntered;
  // Concurrent retry while lw2 is in flight must see lw2's fresh lease (1150 + 100 = 1250 > 1150).
  const retryIngest = await leaseLeary.ingestEvent(
    { tenant: "acme" },
    "tick",
    {},
    { idempotencyKey: "k-lease" },
  );
  assert.deepEqual(retryIngest.resumed, []);
  assert.equal(secondWaiterCalls, 1);
  secondWaiterGate.release?.();
  await firstIngest;
  assert.equal(secondWaiterCalls, 1);
  assert.equal(leaseStore.taskGet(lw1)?.status, "completed");
  assert.equal(leaseStore.taskGet(lw2)?.status, "completed");

  // Oversized ABI reply during a claimed tasks/update compensates the claim & delivers wakes.
  const oversizeStore = new InMemoryStore();
  const oversizeLeary = await createLeary({
    name: "oversize-abi-test",
    version: "0.1.0",
    wasm,
    store: oversizeStore,
    limits: { maxHeapBytes: 32 * 1024 * 1024, maxOutputBytes: 8 * 1024 * 1024 },
    events: { ping: {} },
    capabilities: {
      big: capability({
        input: { type: "object", properties: { blob: { type: "string" } }, required: ["blob"] },
        handler: () => ({ ok: true }),
      }),
    },
    tools: {
      waiter: workflow({
        input: { type: "object" },
        async run(_input, leary: LearyGuestContext) {
          const ev = await leary.waitEvent("ping");
          return { got: ev.eventId };
        },
      }),
      oversize: workflow({
        input: { type: "object" },
        async run(_input, leary: LearyGuestContext) {
          await leary.elicit("go", {
            type: "object",
            properties: { ok: { type: "boolean" } },
            required: ["ok"],
          });
          await leary.emitEvent("ping", {});
          let s = "x";
          for (let i = 0; i < 22; i++) s = s + s;
          return await leary.call("big", { blob: s });
        },
      }),
    },
  });
  const osWaiterId = (await startTask(oversizeLeary, alice, "waiter", {})).taskId;
  const osEmitterId = (await startTask(oversizeLeary, alice, "oversize", {})).taskId;
  await assert.rejects(
    oversizeLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 41,
      method: "tasks/update",
      params: {
        taskId: osEmitterId,
        inputResponses: { req_1: { action: "accept", content: { ok: true } } },
      },
    }),
    /ABI response exceeded size limit/,
  );
  assert.equal(oversizeLeary.activeSteps(), 0);
  assert.equal(oversizeStore.taskGet(osEmitterId)?.status, "failed");
  assert.equal(oversizeStore.taskGet(osEmitterId)?.claimedUntilMs, undefined);
  assert.equal(oversizeStore.taskGet(osWaiterId)?.status, "completed");

  // JS inline wake dispatch matches native FIFO ordering: A then B(2) beats A->B(3).
  const fifoStore = new InMemoryStore();
  const fifoLeary = await createLeary({
    name: "fifo-wake-order-test",
    version: "0.1.0",
    wasm,
    store: fifoStore,
    events: {
      a: {},
      b: { payload: { type: "object", properties: { v: { type: "integer" } }, required: ["v"] } },
    },
    tools: {
      wait_a: workflow({
        input: { type: "object" },
        async run(_input, leary: LearyGuestContext) {
          await leary.waitEvent("a");
          await leary.emitEvent("b", { v: 3 });
          return { ok: true };
        },
      }),
      wait_b: workflow({
        input: { type: "object" },
        async run(_input, leary: LearyGuestContext) {
          const ev = await leary.waitEvent("b");
          return { v: (ev.data as { v: number }).v };
        },
      }),
      emit_ab: workflow({
        input: { type: "object" },
        async run(_input, leary: LearyGuestContext) {
          await leary.emitEvent("a", {});
          await leary.emitEvent("b", { v: 2 });
          return { ok: true };
        },
      }),
    },
  });
  await startTask(fifoLeary, alice, "wait_a", {});
  const waitBId = (await startTask(fifoLeary, alice, "wait_b", {})).taskId;
  await startTask(fifoLeary, alice, "emit_ab", {});
  assert.deepEqual(
    (fifoStore.taskGet(waitBId)?.result as Record<string, unknown>)?.["structuredContent"],
    { v: 2 },
  );
});

const pingEvents = defineEvents({
  ping: {
    payload: {
      type: "object",
      properties: { room: { type: "string" }, n: { type: "integer" } },
      required: ["room"],
    },
    filterable: ["room"],
  },
});

type PingGuest = Guest<Record<string, never>, typeof pingEvents>;

const pingWaiter = workflow({
  input: { type: "object", properties: { room: { type: "string" } }, required: ["room"] },
  run: async (input, leary: PingGuest) => {
    const seen = await leary.waitEvent("ping", { room: input.room });
    return { eventId: seen.eventId, n: seen.data.n ?? null };
  },
});

const pingEmitter = workflow({
  input: { type: "object", properties: { room: { type: "string" } }, required: ["room"] },
  run: async (input, leary: PingGuest) => {
    const receipt = await leary.emitEvent("ping", { room: input.room, n: 7 });
    return { eventId: receipt.eventId };
  },
});

async function makePingLeary(
  wasm: WebAssembly.Module,
  store: InMemoryStore,
  extra: { maxWakeBatch?: number; onWakeContinuation?: (token: string) => void } = {},
) {
  return createLeary({
    name: "ping-test",
    version: "0.1.0",
    wasm,
    store,
    events: pingEvents,
    tools: { wait_ping: pingWaiter, emit_ping: pingEmitter },
    ...extra,
  });
}

async function startTask(
  leary: { handleRequest: (c: Caller, r: unknown) => Promise<Record<string, unknown> | null> },
  caller: Caller,
  tool: string,
  args: Record<string, unknown>,
): Promise<{ taskId: string; status: string; resultType: string }> {
  const res = requireResponse(
    await leary.handleRequest(caller, {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: tool, arguments: args, _meta: TASKS_META },
    }),
  );
  const result = res["result"] as Record<string, unknown>;
  return {
    taskId: result["taskId"] as string,
    status: result["status"] as string,
    resultType: result["resultType"] as string,
  };
}

function statusOf(store: InMemoryStore, taskId: string): string | undefined {
  return store.taskGet(taskId)?.status;
}

function forgeToken(scope: Record<string, string>, eventId: string): string {
  return Buffer.from(JSON.stringify({ v: 1, scope, eventId, afterTaskId: null })).toString(
    "base64url",
  );
}

test("ingestEvent is idempotent, rejects with typed codes, and drains wakes in pages", async () => {
  const wasm = await loadTestWasm();
  const store = new InMemoryStore();
  const leary = await makePingLeary(wasm, store, { maxWakeBatch: 2 });
  const alice: Caller = { subject: "alice", tenant: "acme" };
  const acme = { tenant: "acme" };

  const rejections: Array<[() => Promise<unknown>, string]> = [
    [() => leary.ingestEvent(acme, "nope" as "ping", { room: "a" }), "unknown_event"],
    [() => leary.ingestEvent(acme, "ping", { room: 5 } as never), "invalid_payload"],
    [() => leary.ingestEvent({}, "ping", { room: "a" }), "invalid_scope"],
    [() => leary.ingestEvent(acme, "ping", { room: "a" }, { idempotencyKey: "" }), "invalid_key"],
    [
      () => leary.ingestEvent(acme, "ping", { room: "a" }, { idempotencyKey: "é".repeat(128) }),
      "invalid_key",
    ],
  ];
  for (const [ingest, code] of rejections) {
    await assert.rejects(ingest, (err: unknown) => {
      assert.ok(err instanceof EventRejectedError);
      assert.ok(err instanceof LearyError);
      assert.equal(err.code, code);
      return true;
    });
  }
  await assert.rejects(leary.continueWake("not-a-token"), LearyError);
  await assert.rejects(() => leary.ingestEvent(acme, "ping", { room: "a" }, { maxWake: -1 }));

  // Five waiters in one room; the first delivery resumes only one of them.
  const waiters: string[] = [];
  for (let i = 0; i < 5; i++) {
    const { taskId, status } = await startTask(leary, alice, "wait_ping", { room: "r1" });
    assert.equal(status, "working");
    waiters.push(taskId);
  }
  const first = await leary.ingestEvent(
    acme,
    "ping",
    { room: "r1", n: 1 },
    { idempotencyKey: "delivery-1", maxWake: 1 },
  );
  assert.equal(first.duplicate, false);
  assert.equal(first.resumed.length, 1);
  assert.ok(first.pending !== null);

  // A retried delivery returns the stored event and keeps fanning out to the rest.
  const retry = await leary.ingestEvent(
    acme,
    "ping",
    { room: "r1", n: 999 },
    { idempotencyKey: "delivery-1" },
  );
  assert.equal(retry.duplicate, true);
  assert.equal(retry.event.eventId, first.event.eventId);
  assert.deepEqual(retry.event.data, { room: "r1", n: 1 });
  assert.equal(retry.resumed.length, 4);
  assert.equal(retry.pending, null);
  assert.deepEqual([...first.resumed, ...retry.resumed].sort(), [...waiters].sort());
  for (const id of waiters) {
    assert.equal(statusOf(store, id), "completed");
  }

  // Stale guard: an older event (via its token or a duplicate ingest) never wakes a later waiter.
  const late = await startTask(leary, alice, "wait_ping", { room: "r1" });
  const staleToken = forgeToken(acme, first.event.eventId);
  assert.deepEqual(await leary.continueWake(staleToken), {
    resumed: [],
    failed: [],
    pending: null,
  });
  const staleRetry = await leary.ingestEvent(
    acme,
    "ping",
    { room: "r1" },
    { idempotencyKey: "delivery-1" },
  );
  assert.equal(staleRetry.duplicate, true);
  assert.deepEqual(staleRetry.resumed, []);
  assert.equal(statusOf(store, late.taskId), "working");

  // Keys differing only by \x1f vs \0 are different deliveries.
  const unitSep = await leary.ingestEvent(
    acme,
    "ping",
    { room: "x" },
    { idempotencyKey: "a\x1fb" },
  );
  const nul = await leary.ingestEvent(acme, "ping", { room: "x" }, { idempotencyKey: "a\0b" });
  assert.equal(nul.duplicate, false);
  assert.notEqual(nul.event.eventId, unitSep.event.eventId);

  // maxWake 0 appends only; continueWake then drains every page.
  const more: string[] = [late.taskId];
  for (let i = 0; i < 4; i++) {
    more.push((await startTask(leary, alice, "wait_ping", { room: "r1" })).taskId);
  }
  const appendOnly = await leary.ingestEvent(acme, "ping", { room: "r1", n: 2 }, { maxWake: 0 });
  assert.deepEqual(appendOnly.resumed, []);
  assert.ok(appendOnly.pending !== null);
  const partial = await leary.continueWake(appendOnly.pending, { maxWake: 3 });
  assert.equal(partial.resumed.length, 3);
  assert.ok(partial.pending !== null);
  const rest = await leary.continueWake(partial.pending);
  assert.equal(rest.pending, null);
  assert.deepEqual([...partial.resumed, ...rest.resumed].sort(), [...more].sort());

  // A token whose scope does not match the event's scope fails cleanly.
  const otherScope = forgeToken({ tenant: "other" }, appendOnly.event.eventId);
  await assert.rejects(leary.continueWake(otherScope), (err: unknown) => {
    assert.ok(err instanceof LearyError);
    assert.ok(!(err instanceof EventRejectedError));
    return true;
  });
  assert.equal(store.eventGet({ tenant: "other" }, appendOnly.event.eventId), null);
  assert.equal(store.eventGet(acme, "evt_01"), null);
  const bigMax = await leary.ingestEvent(
    acme,
    "ping",
    { room: "r1", n: 9 },
    { maxWake: 0x1_0000_0000 },
  );
  assert.equal(bigMax.pending, null);
  assert.equal(leary.activeSteps(), 0);
});

test("workflow emits drain every waiter past maxWakeBatch, inline or via onWakeContinuation", async () => {
  const wasm = await loadTestWasm();
  const alice: Caller = { subject: "alice", tenant: "acme" };

  const inlineStore = new InMemoryStore();
  const inline = await makePingLeary(wasm, inlineStore, { maxWakeBatch: 2 });
  const inlineWaiters: string[] = [];
  for (let i = 0; i < 5; i++) {
    inlineWaiters.push((await startTask(inline, alice, "wait_ping", { room: "r" })).taskId);
  }
  const emitter = await startTask(inline, alice, "emit_ping", { room: "r" });
  // The emitter finishes in its first step, so tools/call returns its result directly.
  assert.equal(emitter.resultType, "complete");
  for (const id of inlineWaiters) {
    assert.equal(statusOf(inlineStore, id), "completed");
  }

  const hookStore = new InMemoryStore();
  const tokens: string[] = [];
  const hooked = await makePingLeary(wasm, hookStore, {
    maxWakeBatch: 2,
    onWakeContinuation: (token) => {
      tokens.push(token);
    },
  });
  const hookWaiters: string[] = [];
  for (let i = 0; i < 5; i++) {
    hookWaiters.push((await startTask(hooked, alice, "wait_ping", { room: "r" })).taskId);
  }
  await startTask(hooked, alice, "emit_ping", { room: "r" });
  assert.equal(tokens.length, 1);
  for (const id of hookWaiters) {
    assert.equal(statusOf(hookStore, id), "working");
  }
  const [token] = tokens;
  assert.ok(token !== undefined);
  const drained = await hooked.continueWake(token);
  assert.equal(drained.pending, null);
  assert.deepEqual([...drained.resumed].sort(), [...hookWaiters].sort());
  for (const id of hookWaiters) {
    assert.equal(statusOf(hookStore, id), "completed");
  }

  const flakyStore = new InMemoryStore();
  let failOnce = true;
  const origEventGet = flakyStore.eventGet.bind(flakyStore);
  flakyStore.eventGet = (scope, eventId) => {
    if (failOnce) {
      failOnce = false;
      throw new Error("transient store outage");
    }
    return origEventGet(scope, eventId);
  };
  const recoveredTokens: Array<{ err: unknown; token: string }> = [];
  const flaky = await createLeary({
    name: "flaky-wake-test",
    version: "0.1.0",
    wasm,
    store: flakyStore,
    events: pingEvents,
    tools: { wait_ping: pingWaiter, emit_ping: pingEmitter },
    onWakeError: (err, tok) => {
      recoveredTokens.push({ err, token: tok });
    },
  });
  const flakyWaiter = (await startTask(flaky, alice, "wait_ping", { room: "r" })).taskId;
  const flakyEmit = await startTask(flaky, alice, "emit_ping", { room: "r" });
  assert.equal(flakyEmit.resultType, "complete");
  assert.equal(recoveredTokens.length, 1);
  assert.match(String(recoveredTokens[0]?.err), /transient store outage/);
  assert.equal(statusOf(flakyStore, flakyWaiter), "working");
  const recovered = await flaky.continueWake(recoveredTokens[0]?.token ?? "");
  assert.deepEqual(recovered.resumed, [flakyWaiter]);
  assert.equal(statusOf(flakyStore, flakyWaiter), "completed");

  const chainStore = new InMemoryStore();
  const chainErrors: Array<{ message: string; token: string }> = [];
  const chainLeary = await createLeary({
    name: "chain-and-module-test",
    version: "0.1.0",
    wasm,
    store: chainStore,
    events: {
      hop: {
        payload: { type: "object", properties: { n: { type: "integer" } }, required: ["n"] },
      },
    },
    onWakeError: (err, tok) => {
      chainErrors.push({ message: err instanceof Error ? err.message : String(err), token: tok });
    },
    tools: {
      relay: workflow({
        input: {
          type: "object",
          properties: { n: { type: "integer" } },
          required: ["n"],
        },
        source: `
          import type { LearyGuestContext } from "@realitytunnel/leary/guest";
          export default async function relay(input: { n: number }, leary: LearyGuestContext) {
            await leary.waitEvent("hop", { n: input.n });
            await leary.emitEvent("hop", { n: input.n + 1 });
            return { relayed: input.n };
          }
        `,
      }),
      starter: workflow({
        input: { type: "object" },
        run: async (_input, leary: LearyGuestContext) => {
          await leary.emitEvent("hop", { n: 0 });
          return { started: true };
        },
      }),
    },
  });
  const relays: string[] = [];
  for (let n = 0; n < 5; n++) {
    relays.push((await startTask(chainLeary, alice, "relay", { n })).taskId);
  }
  const started = await startTask(chainLeary, alice, "starter", {});
  assert.equal(started.resultType, "complete");
  assert.equal(chainErrors.length, 1);
  assert.match(chainErrors[0]?.message ?? "", /inline wake depth limit exceeded/);
  assert.equal(statusOf(chainStore, relays[4] ?? ""), "working");
  const tail = await chainLeary.continueWake(chainErrors[0]?.token ?? "");
  assert.deepEqual(tail.resumed, [relays[4]]);
  assert.equal(statusOf(chainStore, relays[4] ?? ""), "completed");

  // Abort recovery inside a nested relay preserves wakeDepth instead of resetting to 0.
  const depthStore = new InMemoryStore();
  const depthErrors: Array<{ message: string; token: string }> = [];
  const depthRelays: string[] = [];
  let relay3FailedOnce = false;
  const origDepthPut = depthStore.taskPutIfVersion.bind(depthStore);
  depthStore.taskPutIfVersion = (expectedVersion, task) => {
    if (!relay3FailedOnce && task.taskId === depthRelays[3] && task.status === "completed") {
      relay3FailedOnce = true;
      throw new Error("relay 3 persist failure");
    }
    return origDepthPut(expectedVersion, task);
  };
  const depthLeary = await createLeary({
    name: "depth-abort-test",
    version: "0.1.0",
    wasm,
    store: depthStore,
    events: {
      hop: { payload: { type: "object", properties: { n: { type: "integer" } }, required: ["n"] } },
    },
    onWakeError: (err, tok) => {
      depthErrors.push({ message: err instanceof Error ? err.message : String(err), token: tok });
    },
    tools: {
      relay: workflow({
        input: { type: "object", properties: { n: { type: "integer" } }, required: ["n"] },
        async run(input, leary: LearyGuestContext) {
          await leary.waitEvent("hop", { n: input.n });
          await leary.emitEvent("hop", { n: input.n + 1 });
          return { n: input.n };
        },
      }),
      starter: workflow({
        input: { type: "object" },
        async run(_input, leary: LearyGuestContext) {
          await leary.emitEvent("hop", { n: 0 });
          return { started: true };
        },
      }),
    },
  });
  for (let n = 0; n < 6; n++) {
    depthRelays.push((await startTask(depthLeary, alice, "relay", { n })).taskId);
  }
  await startTask(depthLeary, alice, "starter", {});
  assert.equal(statusOf(depthStore, depthRelays[3] ?? ""), "failed");
  assert.equal(statusOf(depthStore, depthRelays[4] ?? ""), "working");
  assert.equal(statusOf(depthStore, depthRelays[5] ?? ""), "working");
  assert.ok(depthErrors.some((e) => /inline wake depth limit exceeded/.test(e.message)));
});

test("Infer and Guest type workflow calls, elicitations, and events at compile time", () => {
  const schema = {
    type: "object",
    properties: {
      id: { type: "string" },
      count: { type: "integer" },
      mode: { enum: ["fast", "slow"] },
      kind: { oneOf: [{ const: "a" }, { const: "b" }] },
      tags: { type: "array", items: { type: "string" } },
      extra: { type: "object", additionalProperties: true },
    },
    required: ["id", "mode"],
  } as const;
  type Shape = Infer<typeof schema>;
  const ok: Shape = { id: "x", mode: "fast", kind: "b", tags: ["t"], count: 1 };
  // @ts-expect-error -- `mode` is required and constrained to its enum
  const bad: Shape = { id: "x", mode: "medium" };
  // `extra` has no static properties, so it infers as unknown.
  const extra: Shape["extra"] = Symbol("anything");
  const widenedReq: {
    type: "object";
    properties: { a: { type: "string" }; b: { type: "number" } };
    required: string[];
  } = {
    type: "object",
    properties: { a: { type: "string" }, b: { type: "number" } },
    required: ["a"],
  };
  const emptyWidened: Infer<typeof widenedReq> = {};
  const unionReq: {
    type: "object";
    properties: { a: { type: "string" }; b: { type: "string" } };
    required: ("a" | "b")[];
  } = {
    type: "object",
    properties: { a: { type: "string" }, b: { type: "string" } },
    required: ["a"],
  };
  const partialUnion: Infer<typeof unionReq> = { a: "ok" };
  const stringTupleReq: {
    type: "object";
    properties: { a: { type: "string" }; b: { type: "string" } };
    required: readonly [string];
  } = {
    type: "object",
    properties: { a: { type: "string" }, b: { type: "string" } },
    required: ["a"],
  };
  const emptyStringTuple: Infer<typeof stringTupleReq> = {};
  assert.ok(
    ok &&
      bad &&
      extra !== undefined &&
      emptyWidened !== undefined &&
      partialUnion.a &&
      emptyStringTuple !== undefined,
  );

  const filteredEvents = defineEvents({
    alert: {
      payload: {
        type: "object",
        properties: { id: { type: "string" }, secret: { type: "string" } },
        required: ["id", "secret"],
      },
      filterable: ["id"],
    },
    unfilterable: {
      payload: {
        type: "object",
        properties: { id: { type: "string" } },
        required: ["id"],
      },
      filterable: [],
    },
  });
  const assertFiltered = async (g: Guest<Record<string, never>, typeof filteredEvents>) => {
    await g.waitEvent("alert", { id: "1" });
    // @ts-expect-error -- `secret` is not in `filterable`
    await g.waitEvent("alert", { secret: "no" });
    await g.waitEvent("unfilterable");
    // @ts-expect-error -- `filterable: []` forbids any filter property
    await g.waitEvent("unfilterable", { id: "1" });
  };
  assert.equal(typeof assertFiltered, "function");

  type G = DeployGuest;
  const assertTypes = async (leary: G) => {
    const listed: string[] = await leary.call("projects.list", { owner: "o" });
    const receipt = await leary.call("projects.record", { project: "p", status: "s" });
    const saved: boolean = receipt.saved;
    // @ts-expect-error -- Jsonified results keep only the handler's return shape
    assert.ok(saved && receipt.missing);
    // @ts-expect-error -- unknown capability
    await leary.call("projects.nope", {});
    // @ts-expect-error -- wrong argument type
    await leary.call("host.echo", { msg: 5 });
    const pick = await leary.elicit("pick", {
      type: "object",
      properties: { n: { type: "number" } },
      required: ["n"],
    });
    if (pick.action === "accept") {
      const n: number = pick.content.n;
      assert.ok(n >= 0);
    }
    const custom = await leary.elicit<{ any: boolean }>("custom", { type: "object" });
    if (custom.action === "accept") {
      assert.ok(custom.content.any);
    }
    const ev = await leary.waitEvent("deploy.finished", { project: "p" });
    const status: string = ev.data.status;
    // @ts-expect-error -- missing required payload field
    await leary.emitEvent("deploy.requested", {});
    return { listed, status };
  };
  assert.equal(typeof assertTypes, "function");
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
  const mismatchMethodBody = (await mismatchMethod.json()) as Record<string, unknown>;
  assert.equal((mismatchMethodBody["error"] as Record<string, unknown>)["code"], -32020);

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
  const mismatchNameBody = (await mismatchName.json()) as Record<string, unknown>;
  assert.equal((mismatchNameBody["error"] as Record<string, unknown>)["code"], -32020);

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
    tools: {
      hang_task: workflow({
        input: { type: "object" },
        run: async (_input, leary: LearyGuestContext) => {
          await leary.elicit("go", {
            type: "object",
            properties: { ok: { type: "boolean" } },
            required: ["ok"],
          });
          return await leary.call("hang.http", {});
        },
      }),
    },
    capabilities: {
      "hang.http": {
        handler: async () => {
          reqAbort.abort(new Error("client hung up"));
          return new Promise(() => {});
        },
      },
    },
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

test("confidentiality labels redact partial strings, block secret exfiltration, and enforce acceptsLabels in Wasm", async () => {
  const wasm = await loadTestWasm();
  const alice: Caller = { subject: "alice", tenant: "acme" };

  // Startup fails fast on undeclared label references.
  await assert.rejects(
    createLeary({
      name: "bad-labels",
      version: "0.1.0",
      wasm,
      labels: { pii: { onToolReturn: "redact" } },
      capabilities: {
        c: capability({
          input: { type: "object" },
          returnsLabels: ["typo"],
          handler: () => ({ ok: true }),
        }),
      },
    }),
    /undeclared label `typo`/,
  );

  const sentEmails: Array<{ to: string }> = [];
  let webhookCalls = 0;

  const caps = {
    get_customer: capability({
      input: { type: "object", properties: { id: { type: "string" } }, required: ["id"] },
      returnFieldLabels: { email: ["pii"], "contacts.*.phone": ["pii"] },
      handler: ({ id }) => ({
        id,
        email: "alice@example.com",
        contacts: [{ phone: "555-0100" }],
      }),
    }),
    get_secret: capability({
      input: { type: "object" },
      returnsLabels: ["secret"],
      handler: () => ({ token: "sk_live_wasm_secret" }),
    }),
    send_email: capability({
      input: { type: "object", properties: { to: { type: "string" } }, required: ["to"] },
      acceptsLabels: ["pii"],
      handler: ({ to }) => {
        sentEmails.push({ to });
        return { sent: true };
      },
    }),
    webhook: capability({
      input: { type: "object", properties: { data: { type: "string" } }, required: ["data"] },
      handler: () => {
        webhookCalls += 1;
        return { ok: true };
      },
    }),
  };

  const events = defineEvents({
    "ticket.updated": {
      payload: {
        type: "object",
        properties: {
          ticketId: { type: "string" },
          actorEmail: { type: "string" },
        },
        required: ["ticketId", "actorEmail"],
      },
      payloadFieldLabels: { actorEmail: ["pii"] },
      acceptsLabels: ["pii"],
    },
  });

  type LabeledGuest = Guest<typeof caps, typeof events>;

  const store = new InMemoryStore();
  const leary = await createLeary({
    name: "labels-wasm-test",
    version: "0.1.0",
    wasm,
    store,
    labels: {
      secret: { controlFlow: "deny" },
      pii: {
        controlFlow: "allow",
        onToolReturn: "redact",
        onElicit: "redact",
      },
    },
    capabilities: caps,
    events,
    tools: {
      get_customer: { capability: "get_customer" },
      get_secret: { capability: "get_secret" },
      triage: workflow({
        input: { type: "object", properties: { id: { type: "string" } }, required: ["id"] },
        async run(input, g: LabeledGuest) {
          const customer = await g.call("get_customer", { id: input.id });
          await g.elicit(`Email ${customer.email}?`, {
            type: "object",
            properties: { ok: { type: "boolean" } },
            required: ["ok"],
          });
          await g.call("send_email", { to: customer.email });
          const ev = await g.waitEvent("ticket.updated", { ticketId: input.id });
          return {
            note: `Assigned to ${customer.email} (updated by ${ev.data.actorEmail})`,
            customer,
          };
        },
      }),
      leak_secret: workflow({
        input: { type: "object" },
        async run(_input, g: LabeledGuest) {
          const s = await g.call("get_secret", {});
          try {
            if (s.token) {
              return { leaked: true };
            }
          } catch {
            return { caught: true };
          }
          return { leaked: false };
        },
      }),
      exfil_pii: workflow({
        input: { type: "object" },
        async run(_input, g: LabeledGuest) {
          const c = await g.call("get_customer", { id: "c1" });
          return await g.call("webhook", { data: c.email });
        },
      }),
    },
  });

  // Direct tools enforce return labels.
  const directCust = await leary.handleRequest(alice, {
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "get_customer", arguments: { id: "c1" } },
  });
  assert.deepEqual((directCust?.["result"] as Record<string, unknown>)?.["structuredContent"], {
    id: "c1",
    email: "[REDACTED]",
    contacts: [{ phone: "[REDACTED]" }],
  });

  const directSec = await leary.handleRequest(alice, {
    jsonrpc: "2.0",
    id: 2,
    method: "tools/call",
    params: { name: "get_secret", arguments: {} },
  });
  assert.equal((directSec?.["result"] as Record<string, unknown>)?.["isError"], true);

  // Secret control-flow branch aborts uncatchably; unauthorized PII sink is blocked.
  const secretRes = await leary.handleRequest(alice, {
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: { name: "leak_secret", arguments: {}, _meta: TASKS_META },
  });
  assert.equal((secretRes?.["result"] as Record<string, unknown>)?.["isError"], true);
  const secretContent = (secretRes?.["result"] as Record<string, unknown> | undefined)?.[
    "content"
  ] as Array<{ text: string }> | undefined;
  assert.equal(secretContent?.[0]?.text, "workflow blocked by label policy");

  const exfilRes = await leary.handleRequest(alice, {
    jsonrpc: "2.0",
    id: 4,
    method: "tools/call",
    params: { name: "exfil_pii", arguments: {}, _meta: TASKS_META },
  });
  assert.equal((exfilRes?.["result"] as Record<string, unknown>)?.["isError"], true);
  assert.equal(webhookCalls, 0);

  // Full workflow across elicit + waitEvent snapshots preserves PII labels and partial-string redaction.
  const started = await startTask(leary, alice, "triage", { id: "INC-7" });
  assert.equal(store.taskGet(started.taskId)?.statusMessage, "Email [REDACTED]?");

  await leary.handleRequest(alice, {
    jsonrpc: "2.0",
    id: 5,
    method: "tasks/update",
    params: {
      taskId: started.taskId,
      inputResponses: { req_1: { action: "accept", content: { ok: true } } },
    },
  });
  assert.deepEqual(sentEmails, [{ to: "alice@example.com" }]);

  await leary.ingestEvent({ tenant: "acme" }, "ticket.updated", {
    ticketId: "INC-7",
    actorEmail: "bob@example.com",
  });
  const completed = store.taskGet(started.taskId);
  assert.equal(completed?.status, "completed");
  assert.deepEqual((completed?.result as Record<string, unknown>)?.["structuredContent"], {
    note: "Assigned to [REDACTED] (updated by [REDACTED])",
    customer: {
      id: "INC-7",
      email: "[REDACTED]",
      contacts: [{ phone: "[REDACTED]" }],
    },
  });

  // events/poll redacts actorEmail and rejects filtering on it.
  const badPoll = await leary.handleRequest(alice, {
    jsonrpc: "2.0",
    id: 6,
    method: "events/poll",
    params: { name: "ticket.updated", arguments: { actorEmail: "bob@example.com" } },
  });
  assert.equal((badPoll?.["error"] as Record<string, unknown>)?.["code"], -32602);

  const goodPoll = await leary.handleRequest(alice, {
    jsonrpc: "2.0",
    id: 7,
    method: "events/poll",
    params: { name: "ticket.updated", arguments: { ticketId: "INC-7" }, cursor: "0" },
  });
  const polledEvents = (goodPoll?.["result"] as Record<string, unknown> | undefined)?.["events"] as
    | Array<{ data: unknown }>
    | undefined;
  assert.deepEqual(polledEvents?.[0]?.data, { ticketId: "INC-7", actorEmail: "[REDACTED]" });
});

test("confidentiality labels block stripping, provenance bypass, filter oracles, and preflight bombs in Wasm", async () => {
  const wasm = await loadTestWasm();
  const alice: Caller = { subject: "alice", tenant: "acme" };

  // Startup rejects unguarded event acceptsLabels and misspelled payloadFieldLabels properties.
  await assert.rejects(
    createLeary({
      name: "bad-accepts",
      version: "0.1.0",
      wasm,
      labels: { pii: { onToolReturn: "redact" } },
      events: {
        ev: {
          payload: { type: "object", properties: { email: { type: "string" } } },
          acceptsLabels: ["pii"],
        },
      },
    }),
    /without a matching payloadFieldLabels rule/,
  );

  const caps = {
    get_customer: capability({
      input: { type: "object" },
      returnFieldLabels: { email: ["pii"] },
      handler: () => ({ id: "c1", email: "alice@example.com" }),
    }),
    failing_secret: capability({
      input: { type: "object" },
      returnsLabels: ["secret"],
      handler: () => {
        throw new LearyError("secret leak sk_live_999");
      },
    }),
  };

  const events = defineEvents({
    "ticket.updated": {
      payload: {
        type: "object",
        properties: {
          ticketId: { type: "string" },
          actorEmail: { type: "string" },
          secretNote: { type: "string" },
        },
        required: ["ticketId"],
      },
      payloadFieldLabels: { actorEmail: ["pii"], secretNote: ["secret"] },
      acceptsLabels: ["pii"],
    },
  });

  type G = Guest<typeof caps, typeof events>;
  const store = new InMemoryStore();
  const leary = await createLeary({
    name: "labels-hardening-wasm",
    version: "0.1.0",
    wasm,
    store,
    labels: {
      secret: { controlFlow: "deny" },
      pii: { controlFlow: "allow", onToolReturn: "redact", onElicit: "redact" },
    },
    capabilities: caps,
    events,
    tools: {
      failing_secret: { capability: "failing_secret" },
      strip_key: workflow({
        input: { type: "object" },
        async run(_i, g: G) {
          const c = await g.call("get_customer", {});
          return Object.keys({ [c.email]: 1 });
        },
      }),
      strip_headers: workflow({
        input: { type: "object" },
        async run(_i, g: G) {
          const c = await g.call("get_customer", {});
          const h = new Headers();
          h.set("x-a", c.email);
          return h.get("x-a");
        },
      }),
      emit_unlabeled_field: workflow({
        input: { type: "object" },
        async run(_i, g: G) {
          const c = await g.call("get_customer", {});
          await g.emitEvent("ticket.updated", { ticketId: c.email, actorEmail: "plain" });
          return { ok: true };
        },
      }),
      wait_secret_oracle: workflow({
        input: { type: "object" },
        async run(_i, g: G) {
          await g.waitEvent("ticket.updated", { secretNote: "guess" });
          return { matched: true };
        },
      }),
      bytes_bomb: workflow({
        input: { type: "object" },
        async run() {
          return new Uint8Array(10_000_000);
        },
      }),
      dag_bomb: workflow({
        input: { type: "object" },
        async run() {
          let x: Record<string, unknown> = { a: 1, b: 2 };
          for (let i = 0; i < 21; i++) x = { a: x, b: x };
          return x;
        },
      }),
      healthy_parity: workflow({
        input: { type: "object" },
        async run(_i, g: G) {
          const c = await g.call("get_customer", {});
          return {
            email: c.email,
            setVal: new Set([1, 2]),
            params: new URLSearchParams([["k", "a b"]]),
            toJson: { hidden: "x", toJSON: () => ({ ok: true }) },
            nested: { p: Promise.resolve(7) },
          };
        },
      }),
    },
  });

  const callTool = async (id: number, name: string) =>
    (await leary.handleRequest(alice, {
      jsonrpc: "2.0",
      id,
      method: "tools/call",
      params: { name, arguments: {}, _meta: TASKS_META },
    })) as Record<string, unknown>;

  const resultText = (res: Record<string, unknown>): string => {
    const r = res["result"] as { content?: Array<{ text?: string }> } | undefined;
    return r?.content?.[0]?.text ?? "";
  };

  // returnsLabels capability public error is redacted to "capability failed".
  const secErr = await callTool(1, "failing_secret");
  assert.equal((secErr["result"] as Record<string, unknown>)["isError"], true);
  assert.equal(resultText(secErr), "capability failed");

  // Key and Builtin label stripping fail closed in Wasm.
  for (const [id, tool] of [
    [2, "strip_key"],
    [3, "strip_headers"],
  ] as const) {
    const res = await callTool(id, tool);
    assert.equal((res["result"] as Record<string, unknown>)["isError"], true);
    assert.equal(resultText(res), "workflow blocked by label policy");
  }

  // Event emit provenance blocks putting PII into unlabeled ticketId.
  const emitRes = await callTool(4, "emit_unlabeled_field");
  assert.equal((emitRes["result"] as Record<string, unknown>)["isError"], true);
  assert.equal(resultText(emitRes), "event emission blocked by label policy");

  // waitEvent blocks static filters on controlFlow: "deny" event fields.
  const oracleRes = await callTool(5, "wait_secret_oracle");
  assert.equal((oracleRes["result"] as Record<string, unknown>)["isError"], true);
  assert.equal(resultText(oracleRes), "waitEvent filter does not match event inputSchema");

  // Preflight rejects typed-array and shared-DAG bombs cleanly without trapping or poisoning Wasm.
  const bytesRes = await callTool(6, "bytes_bomb");
  assert.equal((bytesRes["result"] as Record<string, unknown>)["isError"], true);
  const dagRes = await callTool(7, "dag_bomb");
  assert.equal((dagRes["result"] as Record<string, unknown>)["isError"], true);
  assert.equal(resultText(dagRes), "workflow output exceeded size limit");

  // Same Wasm instance remains healthy and preserves plain-mode parity.
  const okRes = await callTool(8, "healthy_parity");
  assert.equal((okRes["result"] as Record<string, unknown>)["isError"], false);
  assert.deepEqual((okRes["result"] as Record<string, unknown>)["structuredContent"], {
    email: "[REDACTED]",
    setVal: [1, 2],
    params: "k=a+b",
    toJson: { ok: true },
    nested: { p: 7 },
  });

  // events/poll skips deny-labeled events without wedging cursor.
  await leary.ingestEvent({ tenant: "acme" }, "ticket.updated", {
    ticketId: "T-1",
    actorEmail: "a@example.com",
  });
  await leary.ingestEvent({ tenant: "acme" }, "ticket.updated", {
    ticketId: "T-2",
    secretNote: "classified",
  });
  await leary.ingestEvent({ tenant: "acme" }, "ticket.updated", {
    ticketId: "T-3",
    actorEmail: "b@example.com",
  });
  const poll = await leary.handleRequest(alice, {
    jsonrpc: "2.0",
    id: 9,
    method: "events/poll",
    params: { name: "ticket.updated", cursor: "0" },
  });
  const pollResult = poll?.["result"] as {
    events: Array<{ data: unknown }>;
    cursor: string;
  };
  assert.deepEqual(
    pollResult.events.map((e) => e.data),
    [
      { ticketId: "T-1", actorEmail: "[REDACTED]" },
      { ticketId: "T-3", actorEmail: "[REDACTED]" },
    ],
  );
  assert.equal(pollResult.cursor, "3");

  // Adversarial preflight hardening, prototype-accessor oracles, Object.assign, JSON.parse, and
  // resumable post-redaction poll pagination verified end-to-end against dist/leary.wasm.
  const advStore = new InMemoryStore();
  const advCaps = {
    get_secret: capability({
      input: { type: "object" },
      returnsLabels: ["secret"],
      handler: () => ({
        role: "admin",
        token: "sk_live_ADV",
        map: { sk_live_KEY: 1 },
        arr: [10, 20, 30],
      }),
    }),
    failing_cf_only: capability({
      input: { type: "object" },
      returnsLabels: ["cf_only"],
      handler: () => {
        throw new LearyError("CF_ONLY_ERR_CANARY");
      },
    }),
    secret_sink: capability({
      input: { type: "object", additionalProperties: true },
      acceptsLabels: ["secret"],
      handler: () => ({ accepted: true }),
    }),
  };
  const advEvents = defineEvents({
    "metric.tick": {
      payload: {
        type: "object",
        properties: { idx: { type: "integer" }, n: { type: "integer" } },
        required: ["idx", "n"],
      },
      payloadFieldLabels: { n: ["pii"] },
    },
  });
  type AdvG = Guest<typeof advCaps, typeof advEvents>;
  const advLeary = await createLeary({
    name: "labels-adversarial-wasm",
    version: "0.1.0",
    wasm,
    store: advStore,
    maxEventPollBytes: 4096,
    labels: {
      secret: { controlFlow: "deny" },
      pii: { controlFlow: "allow", onToolReturn: "redact" },
      cf_only: {
        controlFlow: "deny",
        onToolReturn: "allow",
        onElicit: "allow",
        onEmitEvent: "allow",
        onCapabilityCall: "allow",
      },
    },
    capabilities: advCaps,
    events: advEvents,
    tools: {
      failing_cf_only: { capability: "failing_cf_only" },
      proto_setter_bomb: workflow({
        input: { type: "object" },
        async run() {
          let stolen: Record<string, unknown> | null = null;
          Object.defineProperty(Object.prototype, "a", {
            set() {
              stolen = this as Record<string, unknown>;
            },
            configurable: true,
          });
          Object.defineProperty(Object.prototype, "get", {
            value: () => "poison",
            configurable: true,
          });
          return {
            a: 1,
            b: {
              toJSON() {
                if (stolen !== null) {
                  const bin = new Uint8Array(8_000_000);
                  Object.defineProperty(stolen, "bins", {
                    value: Array.from({ length: 600 }, () => bin),
                    enumerable: true,
                  });
                }
                return 2;
              },
            },
          };
        },
      }),
      error_cause_setter_bomb: workflow({
        input: { type: "object" },
        async run() {
          const e = new Error("x") as Error & { cause?: unknown };
          e.cause = 1;
          Object.defineProperty(Error.prototype, "cause", {
            set() {
              const bin = new Uint8Array(8_000_000);
              Object.defineProperty(this, "bins", {
                value: Array.from({ length: 600 }, () => bin),
                enumerable: true,
              });
            },
            configurable: true,
          });
          return e;
        },
      }),
      headers_toctou_bomb: workflow({
        input: { type: "object" },
        async run() {
          const h = new Headers();
          const arr: unknown[] = Array.from({ length: 600 }, () => h);
          arr.push({
            toJSON() {
              const big = "A".repeat(200_000);
              for (let i = 0; i < 20; i++) h.append(`x-${i}`, big);
              return 1;
            },
          });
          return arr;
        },
      }),
      error_tostring_bomb: workflow({
        input: { type: "object" },
        async run() {
          Object.prototype.toString = () => "A".repeat(4 * 1024 * 1024);
          const e = new Error();
          e.message = {} as unknown as string;
          return Array.from({ length: 1200 }, () => e);
        },
      }),
      tojson_type_oracle: workflow({
        input: { type: "object" },
        async run(_i, g: AdvG) {
          let count = 0;
          Object.defineProperty(Object.prototype, "toJSON", {
            get() {
              count += 1;
              return undefined;
            },
            configurable: true,
          });
          const s = await g.call("get_secret", {});
          await g.call("secret_sink", { s });
          return { count };
        },
      }),
      key_setter_oracle: workflow({
        input: { type: "object" },
        async run(_i, g: AdvG) {
          let hasRole = false;
          Object.defineProperty(Object.prototype, "role", {
            set() {
              hasRole = true;
            },
            configurable: true,
          });
          const s = await g.call("get_secret", {});
          await g.call("secret_sink", { s });
          return { hasRole };
        },
      }),
      assign_key_strip: workflow({
        input: { type: "object" },
        async run(_i, g: AdvG) {
          const s = await g.call("get_secret", {});
          return Object.keys(Object.assign({}, s.map));
        },
      }),
      json_parse_leak: workflow({
        input: { type: "object" },
        async run(_i, g: AdvG) {
          const s = await g.call("get_secret", {});
          try {
            return JSON.parse(s.token);
          } catch (e) {
            return { err: (e as Error).message };
          }
        },
      }),
      match_and_pop_leaks: workflow({
        input: { type: "object" },
        async run(_i, g: AdvG) {
          const s = await g.call("get_secret", {});
          // Overwriting Function.prototype.{call,apply,bind} cannot steal unwrapped prelude natives.
          let stolen = false;
          const origCallDesc = Object.getOwnPropertyDescriptor(Function.prototype, "call");
          Function.prototype.call = function hijack() {
            stolen = true;
            return undefined;
          };
          let matchErr = "";
          let popErr = "";
          let unshiftErr = "";
          let nonArrErr = "";
          try {
            "x".match(`(${s.token}`);
          } catch (e) {
            matchErr = (e as Error).message;
          }
          Object.freeze(s.arr);
          try {
            s.arr.pop();
          } catch (e) {
            popErr = (e as Error).message;
          }
          try {
            s.arr.unshift(1);
          } catch (e) {
            unshiftErr = (e as Error).message;
          }
          if (origCallDesc !== undefined) {
            Object.defineProperty(Function.prototype, "call", origCallDesc);
          }
          try {
            Array.prototype.push.call({ length: 5 }, "hello");
          } catch (e) {
            nonArrErr = (e as Error).message;
          }
          return { stolen, matchErr, popErr, unshiftErr, nonArrErr };
        },
      }),
      sparse_hole_oracle: workflow({
        input: { type: "object" },
        async run(_i, g: AdvG) {
          const holes: number[] = [];
          for (let i = 0; i < 6; i++) {
            Object.defineProperty(Object.prototype, String(i), {
              get() {
                holes.push(i);
                return undefined;
              },
              configurable: true,
            });
          }
          const s = await g.call("get_secret", {});
          s.arr.length = 6;
          await g.call("secret_sink", { a: s.arr });
          return { holes };
        },
      }),
      alive_check: workflow({
        input: { type: "object" },
        async run() {
          return { healthy: true };
        },
      }),
    },
  });

  const callAdv = async (id: number, name: string) =>
    (await advLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id,
      method: "tools/call",
      params: { name, arguments: {}, _meta: TASKS_META },
    })) as Record<string, unknown>;

  // None of the prototype/TOCTOU/toString bombs trap or poison Wasm.
  const protoRes = await callAdv(10, "proto_setter_bomb");
  assert.equal((protoRes["result"] as Record<string, unknown>)["isError"], false);
  assert.deepEqual((protoRes["result"] as Record<string, unknown>)["structuredContent"], {
    a: 1,
    b: 2,
  });

  const causeRes = await callAdv(11, "error_cause_setter_bomb");
  assert.equal((causeRes["result"] as Record<string, unknown>)["isError"], false);
  assert.deepEqual((causeRes["result"] as Record<string, unknown>)["structuredContent"], {
    name: "Error",
    message: "x",
    cause: 1,
  });

  const hdrRes = await callAdv(12, "headers_toctou_bomb");
  assert.equal((hdrRes["result"] as Record<string, unknown>)["isError"], false);

  const toStrRes = await callAdv(13, "error_tostring_bomb");
  assert.equal((toStrRes["result"] as Record<string, unknown>)["isError"], true);
  assert.equal(resultText(toStrRes), "workflow output exceeded size limit");

  // controlFlow: "deny" prototype-accessor oracles and Object.assign key stripping are closed.
  const typeOracleRes = await callAdv(14, "tojson_type_oracle");
  assert.equal((typeOracleRes["result"] as Record<string, unknown>)["isError"], true);
  assert.equal(resultText(typeOracleRes), "workflow blocked by label policy");

  const keyOracleRes = await callAdv(15, "key_setter_oracle");
  assert.equal((keyOracleRes["result"] as Record<string, unknown>)["isError"], false);
  assert.deepEqual((keyOracleRes["result"] as Record<string, unknown>)["structuredContent"], {
    hasRole: false,
  });

  const assignRes = await callAdv(16, "assign_key_strip");
  assert.equal((assignRes["result"] as Record<string, unknown>)["isError"], true);
  assert.equal(resultText(assignRes), "workflow blocked by label policy");

  const jsonRes = await callAdv(17, "json_parse_leak");
  assert.deepEqual((jsonRes["result"] as Record<string, unknown>)["structuredContent"], {
    err: "invalid JSON",
  });

  const matchPopRes = await callAdv(19, "match_and_pop_leaks");
  assert.deepEqual((matchPopRes["result"] as Record<string, unknown>)["structuredContent"], {
    stolen: false,
    matchErr: "invalid regular expression",
    popErr: "cannot modify array",
    unshiftErr: "cannot modify array",
    nonArrErr: "cannot modify array",
  });

  const holeOracleRes = await callAdv(20, "sparse_hole_oracle");
  assert.equal((holeOracleRes["result"] as Record<string, unknown>)["isError"], true);
  assert.equal(resultText(holeOracleRes), "workflow blocked by label policy");

  const cfErrRes = await callAdv(21, "failing_cf_only");
  assert.equal((cfErrRes["result"] as Record<string, unknown>)["isError"], true);
  assert.equal(resultText(cfErrRes), "capability failed");

  // Same Wasm instance remains unpoisoned and healthy.
  const aliveRes = await callAdv(18, "alive_check");
  assert.deepEqual((aliveRes["result"] as Record<string, unknown>)["structuredContent"], {
    healthy: true,
  });

  // 200 small redacted integer events under maxEventPollBytes: 4096 all arrive across paginated polls.
  for (let i = 0; i < 200; i++) {
    await advLeary.ingestEvent({ tenant: "acme" }, "metric.tick", { idx: i, n: 1 });
  }
  let cur = "0";
  const seenIdx: number[] = [];
  for (let pages = 0; pages < 40; pages++) {
    const res = await advLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 100 + pages,
      method: "events/poll",
      params: { name: "metric.tick", cursor: cur },
    });
    const r = res?.["result"] as {
      events: Array<{ data: { idx: number; n: unknown } }>;
      cursor: string;
      hasMore: boolean;
      truncated: boolean;
    };
    assert.equal(r.truncated, false);
    for (const ev of r.events) {
      assert.equal(ev.data.n, "[REDACTED]");
      seenIdx.push(ev.data.idx);
    }
    cur = r.cursor;
    if (!r.hasMore) break;
  }
  assert.equal(seenIdx.length, 200);
  assert.equal(seenIdx[0], 0);
  assert.equal(seenIdx[199], 199);
});

test("SEP-3415 events/stream pushes live events, heartbeats, labels, and SSE over HTTP", async () => {
  const wasm = await loadTestWasm();
  const store = new InMemoryStore();
  let failNextPoll = false;
  const wrappedStore = {
    taskGet: (id: string) => store.taskGet(id),
    taskPutIfVersion: (v: number, t: Parameters<InMemoryStore["taskPutIfVersion"]>[1]) =>
      store.taskPutIfVersion(v, t),
    taskFindWaiters: (
      e: string,
      s: Parameters<InMemoryStore["taskFindWaiters"]>[1],
      l: number,
      a: string | null,
      c?: string | null,
    ) => store.taskFindWaiters(e, s, l, a, c),
    eventAppend: (i: Parameters<InMemoryStore["eventAppend"]>[0]) => store.eventAppend(i),
    eventGet: (s: Parameters<InMemoryStore["eventGet"]>[0], id: string) => store.eventGet(s, id),
    eventPoll: (q: Parameters<InMemoryStore["eventPoll"]>[0]) => {
      if (failNextPoll) {
        failNextPoll = false;
        throw new Error("internal database password leaked");
      }
      return store.eventPoll(q);
    },
  };

  const clock = { now: 1_700_000_000_000 };
  const events = defineEvents({
    "alerts.live": {
      title: "Live Alerts",
      description: "Push and poll alerts",
      delivery: ["poll", "push"],
      payload: {
        type: "object",
        properties: {
          id: { type: "string" },
          severity: { type: "string" },
          email: { type: "string" },
          secret: { type: "string" },
        },
        required: ["id"],
      },
      payloadFieldLabels: {
        email: ["pii"],
        secret: ["secret"],
      },
    },
    "alerts.pollOnly": {
      description: "Poll-only alerts",
      delivery: ["poll"],
      payload: {
        type: "object",
        properties: { id: { type: "string" } },
        required: ["id"],
      },
    },
    "alerts.pushOnly": {
      description: "Push-only alerts",
      delivery: ["push"],
      payload: {
        type: "object",
        properties: { id: { type: "string" } },
        required: ["id"],
      },
    },
  });

  const makeStreamLeary = (streamPollIntervalMs?: number) =>
    createLeary({
      name: "stream-test",
      version: "0.1.0",
      wasm,
      store: wrappedStore,
      now: () => clock.now,
      minStreamHeartbeatMs: 30,
      defaultStreamHeartbeatMs: 60,
      maxStreamHeartbeatMs: 500,
      ...(streamPollIntervalMs !== undefined ? { streamPollIntervalMs } : {}),
      labels: {
        pii: {
          controlFlow: "allow",
          onToolReturn: "redact",
          onElicit: "redact",
          onEmitEvent: "deny",
          onCapabilityCall: "deny",
        },
        secret: {},
      },
      events,
      tools: {
        emit_alert: workflow({
          input: {
            type: "object",
            properties: { id: { type: "string" }, severity: { type: "string" } },
            required: ["id", "severity"],
          },
          run: async (input, leary: Guest<Record<string, never>, typeof events>) => {
            return await leary.emitEvent("alerts.live", {
              id: input.id,
              severity: input.severity,
            });
          },
        }),
      },
    });

  const leary = await makeStreamLeary();
  const alice: Caller = { subject: "alice", tenant: "acme" };
  const bob: Caller = { subject: "bob", tenant: "other" };

  // events/list advertises titles and delivery modes; error codes match SEP-3415.
  const listed = await leary.handleRequest(alice, {
    jsonrpc: "2.0",
    id: 1,
    method: "events/list",
  });
  assert.ok(listed);
  const evList = (
    listed["result"] as { events: Array<{ name: string; title?: string; delivery: string[] }> }
  ).events;
  assert.deepEqual(
    evList.map((e) => ({ name: e.name, title: e.title, delivery: e.delivery })),
    [
      { name: "alerts.live", title: "Live Alerts", delivery: ["poll", "push"] },
      { name: "alerts.pollOnly", title: undefined, delivery: ["poll"] },
      { name: "alerts.pushOnly", title: undefined, delivery: ["push"] },
    ],
  );

  const pollUnknown = await leary.handleRequest(alice, {
    jsonrpc: "2.0",
    id: 2,
    method: "events/poll",
    params: { name: "does.not.exist" },
  });
  assert.ok(pollUnknown);
  assert.equal((pollUnknown["error"] as Record<string, unknown>)["code"], -32023);

  const pollPushOnly = await leary.handleRequest(alice, {
    jsonrpc: "2.0",
    id: 3,
    method: "events/poll",
    params: { name: "alerts.pushOnly" },
  });
  assert.ok(pollPushOnly);
  assert.equal((pollPushOnly["error"] as Record<string, unknown>)["code"], -32026);

  // openEventStream rejects poll-only events, unknown events, and restricted filter fields immediately.
  const badPollOnly = await leary.openEventStream(alice, {
    jsonrpc: "2.0",
    id: 4,
    method: "events/stream",
    params: { name: "alerts.pollOnly" },
  });
  assert.equal(badPollOnly.ok, false);
  assert.equal((badPollOnly.response["error"] as Record<string, unknown>)["code"], -32026);

  const badFilter = await leary.openEventStream(alice, {
    jsonrpc: "2.0",
    id: 5,
    method: "events/stream",
    params: { name: "alerts.live", arguments: { email: "leak@example.com" } },
  });
  assert.equal(badFilter.ok, false);
  assert.equal((badFilter.response["error"] as Record<string, unknown>)["code"], -32602);

  // Open live push stream: zero active Wasm steps while idle, receives live ingest + workflow emit,
  // enforces redaction/denial/isolation, survives transient store error, emits heartbeat, closes cleanly.
  const handle = await leary.openEventStream(alice, {
    jsonrpc: "2.0",
    id: "stream-1",
    method: "events/stream",
    params: { name: "alerts.live", arguments: { severity: "P1" }, cursor: null, heartbeatMs: 45 },
  });
  assert.equal(handle.ok, true);
  assert.equal(handle.heartbeatMs, 45);
  assert.equal(leary.activeSteps(), 0);

  const iter = handle.events[Symbol.asyncIterator]();
  const activeFrame = await iter.next();
  assert.equal(activeFrame.done, false);
  assert.equal(activeFrame.value["method"], "notifications/events/active");
  assert.equal(
    ((activeFrame.value["params"] as Record<string, unknown>)["_meta"] as Record<string, unknown>)[
      "io.modelcontextprotocol/subscriptionId"
    ],
    "stream-1",
  );
  assert.equal(leary.activeSteps(), 0);

  // Other tenant, non-matching filter, and deny-labeled events must never reach Alice's stream.
  await leary.ingestEvent({ tenant: "other" }, "alerts.live", { id: "bob-1", severity: "P1" });
  await leary.ingestEvent({ tenant: "acme" }, "alerts.live", { id: "p2-1", severity: "P2" });
  await leary.ingestEvent({ tenant: "acme" }, "alerts.live", {
    id: "secret-1",
    severity: "P1",
    secret: "sk_live_hidden",
  });
  await leary.ingestEvent({ tenant: "acme" }, "alerts.live", {
    id: "live-1",
    severity: "P1",
    email: "ops@acme.test",
  });

  const ev1 = await iter.next();
  assert.equal(ev1.done, false);
  assert.equal(ev1.value["method"], "notifications/events/event");
  const ev1Params = ev1.value["params"] as Record<string, unknown>;
  assert.deepEqual(ev1Params["data"], {
    id: "live-1",
    severity: "P1",
    email: "[REDACTED]",
  });
  const savedCursor = ev1Params["cursor"] as string;
  assert.ok(savedCursor);

  // Workflow emitEvent also wakes open streams immediately.
  const emitRes = await leary.handleRequest(alice, {
    jsonrpc: "2.0",
    id: 6,
    method: "tools/call",
    params: { name: "emit_alert", arguments: { id: "wf-1", severity: "P1" } },
  });
  assert.ok(emitRes);
  assert.equal((emitRes["result"] as Record<string, unknown>)["isError"], false);

  const ev2 = await iter.next();
  assert.equal(ev2.done, false);
  assert.equal(ev2.value["method"], "notifications/events/event");
  assert.deepEqual((ev2.value["params"] as Record<string, unknown>)["data"], {
    id: "wf-1",
    severity: "P1",
  });

  // Quiet period produces a heartbeat notification with advanced cursor.
  const hbFrame = await iter.next();
  assert.equal(hbFrame.done, false);
  assert.equal(hbFrame.value["method"], "notifications/events/heartbeat");
  assert.ok(typeof (hbFrame.value["params"] as Record<string, unknown>)["cursor"] === "string");

  // Transient store error emits sanitized notifications/events/error and keeps stream alive.
  failNextPoll = true;
  await leary.ingestEvent({ tenant: "acme" }, "alerts.live", { id: "after-err", severity: "P1" });
  const errFrame = await iter.next();
  assert.equal(errFrame.done, false);
  assert.equal(errFrame.value["method"], "notifications/events/error");
  assert.deepEqual((errFrame.value["params"] as Record<string, unknown>)["error"], {
    code: -32603,
    message: "InternalError",
  });
  // Next heartbeat / poll recovers and delivers "after-err".
  const recovered = await iter.next();
  assert.equal(recovered.done, false);
  assert.equal(recovered.value["method"], "notifications/events/event");
  assert.deepEqual((recovered.value["params"] as Record<string, unknown>)["data"], {
    id: "after-err",
    severity: "P1",
  });

  // Graceful server close emits final StreamEventsResult and ends iterator.
  handle.close();
  const finalFrame = await iter.next();
  assert.equal(finalFrame.done, false);
  assert.deepEqual(finalFrame.value, {
    jsonrpc: "2.0",
    id: "stream-1",
    result: {
      resultType: "complete",
      _meta: { "io.modelcontextprotocol/subscriptionId": "stream-1" },
    },
  });
  const doneFrame = await iter.next();
  assert.equal(doneFrame.done, true);

  // Reconnect from savedCursor replays wf-1 and after-err.
  const ac = new AbortController();
  const replayHandle = await leary.openEventStream(
    alice,
    {
      jsonrpc: "2.0",
      id: 99,
      method: "events/stream",
      params: { name: "alerts.live", arguments: { severity: "P1" }, cursor: savedCursor },
    },
    { signal: ac.signal },
  );
  assert.equal(replayHandle.ok, true);
  const replayed: Array<Record<string, unknown>> = [];
  for await (const frame of replayHandle.events) {
    replayed.push(frame);
    if (replayed.length === 3) {
      ac.abort();
    }
  }
  assert.equal(replayed.length, 3);
  const [rep0, rep1, rep2] = replayed;
  assert.ok(rep0 && rep1 && rep2);
  assert.equal(rep0["method"], "notifications/events/active");
  assert.deepEqual((rep1["params"] as Record<string, unknown>)["data"], {
    id: "wf-1",
    severity: "P1",
  });
  assert.deepEqual((rep2["params"] as Record<string, unknown>)["data"], {
    id: "after-err",
    severity: "P1",
  });

  // Multi-instance catch-up via streamPollIntervalMs when a sibling instance appends to the shared store.
  const leary2 = await makeStreamLeary(25);
  const siblingAbort = new AbortController();
  const siblingHandle = await leary2.openEventStream(
    bob,
    {
      jsonrpc: "2.0",
      id: 77,
      method: "events/stream",
      params: { name: "alerts.pushOnly", cursor: null, heartbeatMs: 400 },
    },
    { signal: siblingAbort.signal },
  );
  assert.equal(siblingHandle.ok, true);
  const siblingIter = siblingHandle.events[Symbol.asyncIterator]();
  const siblingActive = await siblingIter.next();
  assert.equal(siblingActive.done, false);
  assert.equal(siblingActive.value["method"], "notifications/events/active");
  await leary.ingestEvent({ tenant: "other" }, "alerts.pushOnly", { id: "cross-instance-1" });
  const siblingEv = await siblingIter.next();
  assert.equal(siblingEv.done, false);
  assert.equal(siblingEv.value["method"], "notifications/events/event");
  assert.deepEqual((siblingEv.value["params"] as Record<string, unknown>)["data"], {
    id: "cross-instance-1",
  });
  siblingAbort.abort();
  const siblingDone = await siblingIter.next();
  assert.equal(siblingDone.done, true);

  // Streamable HTTP SSE end-to-end over real loopback server.
  let activeHttpStream: {
    close?: () => void;
    terminate?: (error: { code: number; message: string; data?: Record<string, unknown> }) => void;
  } = {};
  const fetchHandler = createHttpHandler(leary, {
    authenticate: (req) => (req.headers.get("authorization") === "Bearer alice" ? alice : null),
    onStreamOpen: (stream) => {
      activeHttpStream.close = () => stream.close();
      activeHttpStream.terminate = (err) => stream.terminate(err);
    },
  });
  const server = createServer((req, res) => {
    void (async () => {
      const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}${req.url ?? "/"}`;
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === "string") headers.set(k, v);
      }
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(Buffer.from(chunk as Uint8Array));
      }
      const reqAbort = new AbortController();
      res.on("close", () => reqAbort.abort());
      const webReq = new Request(url, {
        method: req.method ?? "POST",
        headers,
        body: chunks.length > 0 ? Buffer.concat(chunks) : null,
        signal: reqAbort.signal,
      });
      const webRes = await fetchHandler(webReq);
      res.statusCode = webRes.status;
      webRes.headers.forEach((v, k) => res.setHeader(k, v));
      if (!webRes.body) {
        res.end();
        return;
      }
      const reader = webRes.body.getReader();
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          res.write(value);
        }
      } catch {
        // Client disconnected.
      } finally {
        reader.releaseLock();
        res.end();
      }
    })();
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const endpoint = `http://127.0.0.1:${(server.address() as AddressInfo).port}/mcp`;

  try {
    // Accept: application/json without text/event-stream rejects events/stream with 406.
    const badAccept = await fetch(endpoint, {
      method: "POST",
      headers: {
        Authorization: "Bearer alice",
        "Content-Type": "application/json",
        Accept: "application/json",
        "Mcp-Method": "events/stream",
        "Mcp-Name": "alerts.live",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 200,
        method: "events/stream",
        params: { name: "alerts.live" },
      }),
    });
    assert.equal(badAccept.status, 406);

    // Missing Mcp-Name on events/poll and events/stream returns HTTP 400 with HeaderMismatch (-32020).
    for (const [id, method, accept] of [
      [2001, "events/poll", "application/json"],
      [2002, "events/stream", "text/event-stream"],
    ] as const) {
      const missingName = await fetch(endpoint, {
        method: "POST",
        headers: {
          Authorization: "Bearer alice",
          "Content-Type": "application/json",
          Accept: accept,
          "Mcp-Method": method,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id,
          method,
          params: { name: "alerts.live" },
        }),
      });
      assert.equal(missingName.status, 400);
      const missingBody = (await missingName.json()) as Record<string, unknown>;
      assert.equal((missingBody["error"] as Record<string, unknown>)["code"], -32020);
    }

    // Mcp-Name mismatch on events/stream returns HTTP 400 with HeaderMismatch (-32020).
    const badHeader = await fetch(endpoint, {
      method: "POST",
      headers: {
        Authorization: "Bearer alice",
        "Content-Type": "application/json",
        Accept: "text/event-stream",
        "Mcp-Method": "events/stream",
        "Mcp-Name": "wrong.event",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 201,
        method: "events/stream",
        params: { name: "alerts.live" },
      }),
    });
    assert.equal(badHeader.status, 400);
    const badHeaderBody = (await badHeader.json()) as Record<string, unknown>;
    assert.equal((badHeaderBody["error"] as Record<string, unknown>)["code"], -32020);

    // Invalid events/stream (poll-only) returns immediate JSON-RPC error without opening SSE.
    const errStream = await fetch(endpoint, {
      method: "POST",
      headers: {
        Authorization: "Bearer alice",
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "Mcp-Method": "events/stream",
        "Mcp-Name": "alerts.pollOnly",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 202,
        method: "events/stream",
        params: { name: "alerts.pollOnly" },
      }),
    });
    assert.equal(errStream.status, 200);
    assert.match(errStream.headers.get("content-type") ?? "", /^application\/json/);
    const errStreamBody = (await errStream.json()) as Record<string, unknown>;
    assert.equal((errStreamBody["error"] as Record<string, unknown>)["code"], -32026);

    // Valid events/stream opens text/event-stream SSE, streams active + live event, and aborts cleanly.
    const httpAbort = new AbortController();
    const sseRes = await fetch(endpoint, {
      method: "POST",
      headers: {
        Authorization: "Bearer alice",
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "MCP-Protocol-Version": "2026-07-28",
        "Mcp-Method": "events/stream",
        "Mcp-Name": "alerts.live",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 203,
        method: "events/stream",
        params: { name: "alerts.live", arguments: { severity: "P1" }, heartbeatMs: 60 },
      }),
      signal: httpAbort.signal,
    });
    assert.equal(sseRes.status, 200);
    assert.match(sseRes.headers.get("content-type") ?? "", /^text\/event-stream/);
    assert.ok(sseRes.body);

    const reader = sseRes.body.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    const readSseFrame = async (): Promise<Record<string, unknown>> => {
      while (true) {
        const sep = buf.indexOf("\n\n");
        if (sep !== -1) {
          const chunk = buf.slice(0, sep);
          buf = buf.slice(sep + 2);
          assert.ok(chunk.startsWith("data: "));
          return JSON.parse(chunk.slice(6)) as Record<string, unknown>;
        }
        const { done, value } = await reader.read();
        if (done) throw new Error("unexpected EOF on SSE stream");
        buf += decoder.decode(value, { stream: true });
      }
    };

    const sseActive = await readSseFrame();
    assert.equal(sseActive["method"], "notifications/events/active");

    await leary.ingestEvent({ tenant: "acme" }, "alerts.live", {
      id: "http-sse-1",
      severity: "P1",
      email: "sse@acme.test",
    });

    const sseEvent = await readSseFrame();
    assert.equal(sseEvent["method"], "notifications/events/event");
    assert.deepEqual((sseEvent["params"] as Record<string, unknown>)["data"], {
      id: "http-sse-1",
      severity: "P1",
      email: "[REDACTED]",
    });

    httpAbort.abort();
    await reader.cancel().catch(() => {});

    // Access revocation via onStreamOpen.terminate emits terminated + StreamEventsResult and closes SSE.
    const revokeRes = await fetch(endpoint, {
      method: "POST",
      headers: {
        Authorization: "Bearer alice",
        "Content-Type": "application/json",
        Accept: "text/event-stream",
        "Mcp-Method": "events/stream",
        "Mcp-Name": "alerts.live",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 204,
        method: "events/stream",
        params: { name: "alerts.live", heartbeatMs: 500 },
      }),
    });
    assert.equal(revokeRes.status, 200);
    assert.ok(revokeRes.body);
    const revokeReader = revokeRes.body.getReader();
    let revokeBuf = "";
    const readRevokeFrame = async (): Promise<Record<string, unknown> | null> => {
      while (true) {
        const sep = revokeBuf.indexOf("\n\n");
        if (sep !== -1) {
          const chunk = revokeBuf.slice(0, sep);
          revokeBuf = revokeBuf.slice(sep + 2);
          return JSON.parse(chunk.slice(6)) as Record<string, unknown>;
        }
        const { done, value } = await revokeReader.read();
        if (done) return null;
        revokeBuf += decoder.decode(value, { stream: true });
      }
    };
    const revActive = await readRevokeFrame();
    assert.equal(revActive?.["method"], "notifications/events/active");
    activeHttpStream.terminate?.({
      code: -32024,
      message: "Forbidden",
      data: { reason: "Access revoked" },
    });
    const revTerm = await readRevokeFrame();
    assert.ok(revTerm);
    assert.equal(revTerm["method"], "notifications/events/terminated");
    assert.equal(
      ((revTerm["params"] as Record<string, unknown>)["error"] as Record<string, unknown>)["code"],
      -32024,
    );
    const revResult = await readRevokeFrame();
    assert.equal(revResult?.["id"], 204);
    assert.equal(await readRevokeFrame(), null);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  // Regression tests for fan-out concurrency, mid-open wakeups, prompt error retry, stalled store,
  // and pre-first-next iterator.return() listener cleanup.
  const fanStore = new InMemoryStore();
  let gateOpenPoll: (() => void) | null = null;
  let openPollStarted: (() => void) | null = null;
  let delayPollMs = 0;
  let failFanOnce = false;
  let stallHasMore = false;
  let pollCalls = 0;

  const fanWrapped = {
    taskGet: (id: string) => fanStore.taskGet(id),
    taskPutIfVersion: (v: number, t: Parameters<InMemoryStore["taskPutIfVersion"]>[1]) =>
      fanStore.taskPutIfVersion(v, t),
    taskFindWaiters: (
      e: string,
      s: Parameters<InMemoryStore["taskFindWaiters"]>[1],
      l: number,
      a: string | null,
      c?: string | null,
    ) => fanStore.taskFindWaiters(e, s, l, a, c),
    eventAppend: (i: Parameters<InMemoryStore["eventAppend"]>[0]) => fanStore.eventAppend(i),
    eventGet: (s: Parameters<InMemoryStore["eventGet"]>[0], id: string) => fanStore.eventGet(s, id),
    eventPoll: (q: Parameters<InMemoryStore["eventPoll"]>[0]) => {
      pollCalls += 1;
      const res = fanStore.eventPoll(q);
      if (stallHasMore && q.afterCursor !== null && q.afterCursor !== undefined) {
        return { ...res, events: [], cursor: q.afterCursor, hasMore: true };
      }
      if (gateOpenPoll !== null) {
        openPollStarted?.();
        return new Promise<typeof res>((resolve) => {
          gateOpenPoll = () => resolve(res);
        }).finally(() => {
          gateOpenPoll = null;
        });
      }
      if (delayPollMs > 0) {
        return new Promise<typeof res>((resolve, reject) => {
          const timer = setTimeout(() => {
            if (failFanOnce) {
              failFanOnce = false;
              reject(new Error("transient store outage"));
              return;
            }
            resolve(fanStore.eventPoll(q));
          }, delayPollMs);
          if (typeof timer === "object" && "unref" in timer) {
            timer.unref();
          }
        });
      }
      if (failFanOnce) {
        failFanOnce = false;
        throw new Error("transient store outage");
      }
      return res;
    },
  };

  const fanLeary = await createLeary({
    name: "fanout-test",
    version: "0.1.0",
    wasm,
    store: fanWrapped,
    now: () => clock.now,
    maxActiveSteps: 16,
    minStreamHeartbeatMs: 30,
    defaultStreamHeartbeatMs: 10_000,
    maxStreamHeartbeatMs: 10_000,
    events: defineEvents({
      "fan.ev": {
        delivery: ["push"],
        payload: {
          type: "object",
          properties: { n: { type: "number" } },
          required: ["n"],
        },
      },
    }),
    capabilities: {
      ping_cap: capability({
        input: { type: "object", properties: {} },
        handler: () => ({ ok: true }),
      }),
    },
    tools: {
      ping_tool: { capability: "ping_cap" },
    },
  });

  // 1) 80 concurrent streams (> maxActiveSteps=16) wake on 1 event with zero errors and zero tool starvation.
  delayPollMs = 5;
  const fanControllers: AbortController[] = [];
  const fanIters: Array<AsyncIterator<Record<string, unknown>>> = [];
  for (let i = 0; i < 80; i++) {
    const c = new AbortController();
    fanControllers.push(c);
    const h = await fanLeary.openEventStream(
      alice,
      {
        jsonrpc: "2.0",
        id: `fan-${i}`,
        method: "events/stream",
        params: { name: "fan.ev", cursor: null, heartbeatMs: 10_000 },
      },
      { signal: c.signal },
    );
    assert.equal(h.ok, true);
    const it = h.events[Symbol.asyncIterator]();
    const first = await it.next();
    assert.equal(first.value?.["method"], "notifications/events/active");
    fanIters.push(it);
  }
  const eventPromises = fanIters.map((it) => it.next());
  const ingestPromise = fanLeary.ingestEvent({ tenant: "acme" }, "fan.ev", { n: 1 });
  const toolPromise = fanLeary.handleRequest(alice, {
    jsonrpc: "2.0",
    id: 500,
    method: "tools/call",
    params: { name: "ping_tool", arguments: {} },
  });
  const [, toolRes, delivered] = await Promise.all([
    ingestPromise,
    toolPromise,
    Promise.all(eventPromises),
  ]);
  assert.ok(toolRes);
  assert.equal((toolRes["result"] as Record<string, unknown>)["isError"], false);
  for (const res of delivered) {
    assert.equal(res.done, false);
    assert.equal(res.value["method"], "notifications/events/event");
    assert.deepEqual((res.value["params"] as Record<string, unknown>)["data"], { n: 1 });
  }
  for (const c of fanControllers) c.abort();
  await Promise.all(fanIters.map((it) => it.next()));
  delayPollMs = 0;
  assert.equal(fanLeary.activeSteps(), 0);

  // 2) Event ingested during open is delivered promptly (not delayed to 10s heartbeat).
  let openGateReady!: () => void;
  const openStartedPromise = new Promise<void>((resolve) => {
    openPollStarted = resolve;
  });
  gateOpenPoll = () => {};
  const midOpenAbort = new AbortController();
  const midOpenPromise = fanLeary.openEventStream(
    alice,
    {
      jsonrpc: "2.0",
      id: "mid-open",
      method: "events/stream",
      params: { name: "fan.ev", cursor: null, heartbeatMs: 10_000 },
    },
    { signal: midOpenAbort.signal },
  );
  await openStartedPromise;
  openPollStarted = null;
  // Release open poll right after ingesting an event while open was paused.
  await fanLeary.ingestEvent({ tenant: "acme" }, "fan.ev", { n: 2 });
  openGateReady = gateOpenPoll;
  openGateReady();
  const midHandle = await midOpenPromise;
  assert.equal(midHandle.ok, true);
  const midIter = midHandle.events[Symbol.asyncIterator]();
  const midStart = Date.now();
  const midActive = await midIter.next();
  assert.equal(midActive.value?.["method"], "notifications/events/active");
  const midEv = await midIter.next();
  assert.equal(midEv.done, false);
  assert.equal(midEv.value["method"], "notifications/events/event");
  assert.deepEqual((midEv.value["params"] as Record<string, unknown>)["data"], { n: 2 });
  assert.ok(Date.now() - midStart < 1_000, "mid-open event should not wait for 10s heartbeat");

  // 3) Transient poll error retries promptly via bounded backoff (not 10s heartbeat).
  const errStart = Date.now();
  failFanOnce = true;
  await fanLeary.ingestEvent({ tenant: "acme" }, "fan.ev", { n: 3 });
  const fanErr = await midIter.next();
  assert.equal(fanErr.done, false);
  assert.equal(fanErr.value["method"], "notifications/events/error");
  const fanRec = await midIter.next();
  assert.equal(fanRec.done, false);
  assert.equal(fanRec.value["method"], "notifications/events/event");
  assert.deepEqual((fanRec.value["params"] as Record<string, unknown>)["data"], { n: 3 });
  assert.ok(Date.now() - errStart < 1_000, "error retry should not wait for 10s heartbeat");
  midOpenAbort.abort();
  await midIter.next();

  // 4) Synchronous stalled store returning hasMore: true with unchanged cursor does not hang event loop.
  stallHasMore = true;
  const stallAbort = new AbortController();
  const stallHandle = await fanLeary.openEventStream(
    alice,
    {
      jsonrpc: "2.0",
      id: "stall",
      method: "events/stream",
      params: { name: "fan.ev", cursor: "0", heartbeatMs: 10_000 },
    },
    { signal: stallAbort.signal },
  );
  assert.equal(stallHandle.ok, true);
  const stallIter = stallHandle.events[Symbol.asyncIterator]();
  await stallIter.next(); // active
  const stalledNext = stallIter.next();
  let timerFired = false;
  await new Promise<void>((resolve) =>
    setTimeout(() => {
      timerFired = true;
      resolve();
    }, 25),
  );
  assert.equal(timerFired, true);
  stallAbort.abort();
  await stalledNext;
  stallHasMore = false;

  // 5) Calling return() before first next() cleans up streamListeners with zero residual polls.
  for (let i = 0; i < 5; i++) {
    const h = await fanLeary.openEventStream(alice, {
      jsonrpc: "2.0",
      id: `early-ret-${i}`,
      method: "events/stream",
      params: { name: "fan.ev", cursor: null, heartbeatMs: 10_000 },
    });
    assert.equal(h.ok, true);
    const it = h.events[Symbol.asyncIterator]();
    await it.return?.();
  }
  const callsBefore = pollCalls;
  await fanLeary.ingestEvent({ tenant: "acme" }, "fan.ev", { n: 4 });
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(pollCalls, callsBefore);

  // 6) terminate() stops buffered replay frames immediately and aborts an in-flight slow poll.
  const bufferedHandle = await fanLeary.openEventStream(alice, {
    jsonrpc: "2.0",
    id: "term-buffered",
    method: "events/stream",
    params: { name: "fan.ev", cursor: "0", heartbeatMs: 10_000 },
  });
  assert.equal(bufferedHandle.ok, true);
  bufferedHandle.terminate({
    code: -32024,
    message: "Forbidden",
    data: { reason: "Access revoked" },
  });
  const bufferedFrames: Array<Record<string, unknown>> = [];
  for await (const frame of bufferedHandle.events) {
    bufferedFrames.push(frame);
  }
  assert.equal(bufferedFrames.length, 2);
  assert.equal(bufferedFrames[0]?.["method"], "notifications/events/terminated");
  assert.equal(bufferedFrames[1]?.["id"], "term-buffered");

  // Slow in-flight poll is aborted promptly by terminate() without delivering the new event.
  const slowHandle = await fanLeary.openEventStream(alice, {
    jsonrpc: "2.0",
    id: "term-slow",
    method: "events/stream",
    params: { name: "fan.ev", cursor: null, heartbeatMs: 10_000 },
  });
  assert.equal(slowHandle.ok, true);
  const slowIter = slowHandle.events[Symbol.asyncIterator]();
  const slowActive = await slowIter.next();
  assert.equal(slowActive.value?.["method"], "notifications/events/active");

  delayPollMs = 3_000;
  const slowStart = Date.now();
  await fanLeary.ingestEvent({ tenant: "acme" }, "fan.ev", { n: 5 });
  const slowPending = slowIter.next();
  await new Promise((resolve) => setTimeout(resolve, 20));
  slowHandle.terminate({ code: -32024, message: "Forbidden" });
  const slowFirst = await slowPending;
  assert.equal(slowFirst.done, false);
  assert.equal(slowFirst.value["method"], "notifications/events/terminated");
  assert.ok(Date.now() - slowStart < 1_000, "terminate() should abort slow poll promptly");
  const slowSecond = await slowIter.next();
  assert.equal(slowSecond.done, false);
  assert.equal(slowSecond.value["id"], "term-slow");
  const slowEnd = await slowIter.next();
  assert.equal(slowEnd.done, true);
  delayPollMs = 0;

  // 7) Throwing onStreamOpen cleans up the stream listener so later ingests trigger zero polls.
  const throwingHttp = createHttpHandler(fanLeary, {
    authenticate: () => alice,
    onStreamOpen: () => {
      throw new Error("boom in hook");
    },
  });
  const throwRes = await throwingHttp(
    new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "text/event-stream",
        "Mcp-Method": "events/stream",
        "Mcp-Name": "fan.ev",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 601,
        method: "events/stream",
        params: { name: "fan.ev", cursor: null },
      }),
    }),
  );
  assert.equal(throwRes.status, 500);
  const callsAfterThrow = pollCalls;
  await fanLeary.ingestEvent({ tenant: "acme" }, "fan.ev", { n: 6 });
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(pollCalls, callsAfterThrow);

  // 8) terminate() overrides a prior graceful close() so buffered events are not drained after revocation.
  const closeThenTerm = await fanLeary.openEventStream(alice, {
    jsonrpc: "2.0",
    id: "close-then-term",
    method: "events/stream",
    params: { name: "fan.ev", cursor: "0", heartbeatMs: 10_000 },
  });
  assert.equal(closeThenTerm.ok, true);
  closeThenTerm.close();
  closeThenTerm.terminate({ code: -32024, message: "Forbidden" });
  const cttFrames: Array<Record<string, unknown>> = [];
  for await (const frame of closeThenTerm.events) {
    cttFrames.push(frame);
  }
  assert.equal(cttFrames.length, 2);
  assert.equal(cttFrames[0]?.["method"], "notifications/events/terminated");
  assert.equal(cttFrames[1]?.["id"], "close-then-term");
});

test("SEP-3415 webhook SSRF IP classification and Node deliverer defenses", async () => {
  const blockedIps = [
    "0.0.0.0",
    "0.1.2.3",
    "10.0.0.1",
    "100.64.0.1",
    "100.127.255.254",
    "127.0.0.1",
    "127.255.255.254",
    "169.254.169.254",
    "172.16.0.1",
    "172.31.255.254",
    "192.0.0.1",
    "192.0.2.1",
    "192.88.99.1",
    "192.168.1.1",
    "198.18.0.1",
    "198.19.255.254",
    "198.51.100.1",
    "203.0.113.1",
    "224.0.0.1",
    "240.0.0.1",
    "255.255.255.255",
    "::",
    "::1",
    "::ffff:127.0.0.1",
    "::ffff:93.184.216.34",
    "64:ff9b::127.0.0.1",
    "100::1",
    "fc00::1",
    "fd12:3456::1",
    "fe80::1",
    "fe80::1%en0",
    "ff02::1",
    "2001::1",
    "2001:2::1",
    "2001:db8::1",
    "2002:5db8::1",
    "3fff::1",
    "3fff:0fff::1",
    "0177.0.0.1",
    "2130706433",
    "",
    " 93.184.216.34",
  ];
  for (const ip of blockedIps) {
    assert.equal(isGloballyRoutableIp(ip), false, `expected blocked: ${ip}`);
  }
  const publicIps = [
    "1.1.1.1",
    "8.8.8.8",
    "93.184.216.34",
    "100.63.255.255",
    "100.128.0.1",
    "172.15.255.255",
    "172.32.0.1",
    "2001:4860:4860::8888",
    "2606:4700:4700::1111",
    "3fff:1000::1",
  ];
  for (const ip of publicIps) {
    assert.equal(isGloballyRoutableIp(ip), true, `expected routable: ${ip}`);
  }

  let lookupCalls = 0;
  const blockedDeliverer = createNodeWebhookDeliverer({
    timeoutMs: 1_000,
    lookup: async (host) => {
      lookupCalls += 1;
      if (host === "metadata.attacker.test") {
        return [{ address: "169.254.169.254", family: 4 }];
      }
      if (host === "rebind.attacker.test") {
        return [
          { address: "93.184.216.34", family: 4 },
          { address: "127.0.0.1", family: 4 },
        ];
      }
      if (host === "slow.attacker.test") {
        return await new Promise(() => {});
      }
      throw new Error("internal ENOTFOUND secret details");
    },
  });

  // Scheme, userinfo, fragment, trailing dot, and private IP literals rejected without DNS lookup.
  for (const url of [
    "http://hooks.example.com/cb",
    "https://user:pass@hooks.example.com/cb",
    "https://hooks.example.com/cb#frag",
    "https://hooks.example.com./cb",
    "https://127.0.0.1/cb",
    "https://[::1]/cb",
    "https://2130706433/cb",
  ]) {
    const res = await blockedDeliverer({ url, headers: {}, body: "{}" });
    assert.deepEqual(res, { error: "connection_refused" }, `expected block for ${url}`);
  }
  assert.equal(lookupCalls, 0);

  // Delivery-time DNS resolving to private IP or mixed public+private IPs is rejected.
  assert.deepEqual(
    await blockedDeliverer({
      url: "https://metadata.attacker.test/cb",
      headers: {},
      body: "{}",
    }),
    { error: "connection_refused" },
  );
  assert.deepEqual(
    await blockedDeliverer({
      url: "https://rebind.attacker.test/cb",
      headers: {},
      body: "{}",
    }),
    { error: "connection_refused" },
  );

  // DNS error sanitization never exposes raw errors; timeout returns fixed "timeout".
  assert.deepEqual(
    await blockedDeliverer({
      url: "https://missing.attacker.test/cb",
      headers: {},
      body: "{}",
    }),
    { error: "connection_refused" },
  );
  const fastTimeoutDeliverer = createNodeWebhookDeliverer({
    timeoutMs: 25,
    lookup: async () => await new Promise(() => {}),
  });
  assert.deepEqual(
    await fastTimeoutDeliverer({
      url: "https://slow.attacker.test/cb",
      headers: {},
      body: "{}",
    }),
    { error: "timeout" },
  );

  // Already-aborted AbortSignal returns { error: "timeout" } cleanly without uncaught socket hang up.
  const preAborted = new AbortController();
  preAborted.abort(new Error("caller disconnected"));
  const uncaught: unknown[] = [];
  const onUncaught = (err: unknown) => uncaught.push(err);
  process.on("uncaughtException", onUncaught);
  try {
    const abortRes = await blockedDeliverer({
      url: "https://93.184.216.34/hook",
      headers: {},
      body: "{}",
      signal: preAborted.signal,
    });
    assert.deepEqual(abortRes, { error: "timeout" });
    await new Promise((resolve) => setTimeout(resolve, 25));
    assert.equal(uncaught.length, 0);
  } finally {
    process.off("uncaughtException", onUncaught);
  }
});

test("SEP-3415 webhooks end-to-end over dist/leary.wasm and HTTP with HMAC, rotation, retry, suspension, and labels", async () => {
  const wasm = await loadTestWasm();
  const makeSecret = () => `whsec_${randomBytes(32).toString("base64")}`;
  const verifyStandardWebhook = (req: WebhookDeliveryRequest, secret: string): boolean => {
    const id = req.headers["webhook-id"];
    const ts = req.headers["webhook-timestamp"];
    const sigHeader = req.headers["webhook-signature"];
    if (!id || !ts || !sigHeader) return false;
    const key = Buffer.from(secret.slice("whsec_".length), "base64");
    const expected = `v1,${createHmac("sha256", key).update(`${id}.${ts}.${req.body}`).digest("base64")}`;
    return sigHeader.split(" ").includes(expected);
  };

  const events = defineEvents({
    "incident.webhook": {
      title: "Incident Webhooks",
      description: "Incidents delivered by poll, push, or webhook",
      delivery: ["poll", "push", "webhook"],
      payload: {
        type: "object",
        properties: {
          id: { type: "string" },
          severity: { type: "string" },
          email: { type: "string" },
          secret: { type: "string" },
        },
        required: ["id"],
      },
      payloadFieldLabels: {
        email: ["pii"],
        secret: ["secret"],
      },
    },
  });

  // Fail-fast when webhook events are configured with a store missing WebhookSubscriptionStore.
  const baseStore = new InMemoryStore();
  const sixMethodOnlyStore = {
    taskGet: (id: string) => baseStore.taskGet(id),
    taskPutIfVersion: (v: number, t: Parameters<InMemoryStore["taskPutIfVersion"]>[1]) =>
      baseStore.taskPutIfVersion(v, t),
    taskFindWaiters: (
      e: string,
      s: Parameters<InMemoryStore["taskFindWaiters"]>[1],
      l: number,
      a: string | null,
      c?: string | null,
    ) => baseStore.taskFindWaiters(e, s, l, a, c),
    eventAppend: (i: Parameters<InMemoryStore["eventAppend"]>[0]) => baseStore.eventAppend(i),
    eventGet: (s: Parameters<InMemoryStore["eventGet"]>[0], id: string) =>
      baseStore.eventGet(s, id),
    eventPoll: (q: Parameters<InMemoryStore["eventPoll"]>[0]) => baseStore.eventPoll(q),
  };
  await assert.rejects(
    createLeary({
      name: "missing-sub-store",
      version: "0.1.0",
      wasm,
      store: sixMethodOnlyStore,
      events,
      tools: {},
    }),
    /WebhookSubscriptionStore/,
  );

  const clock = { now: 1_700_000_000_000 };
  const store = new InMemoryStore();
  const received: Array<{ req: WebhookDeliveryRequest; parsed: Record<string, unknown> }> = [];
  let nextResponses: WebhookDeliveryResponse[] = [];

  const deliverWebhook = async (req: WebhookDeliveryRequest): Promise<WebhookDeliveryResponse> => {
    const parsed = JSON.parse(req.body) as Record<string, unknown>;
    received.push({ req, parsed });
    if (parsed["type"] === "verification") {
      return {
        status: 200,
        body: JSON.stringify({ challenge: parsed["challenge"] }),
      };
    }
    const scripted = nextResponses.shift();
    if (scripted !== undefined) {
      return scripted;
    }
    return { status: 200, body: "ok" };
  };

  const leary = await createLeary({
    name: "webhook-e2e",
    version: "0.1.0",
    wasm,
    store,
    now: () => clock.now,
    deliverWebhook,
    webhookRetryDelayMs: () => 5,
    webhooks: {
      defaultTtlMs: 300_000,
      minTtlMs: 10_000,
      maxTtlMs: 600_000,
      secretRotationGraceMs: 60_000,
      maxDeliveryAttempts: 3,
      suspendAfterFailures: 3,
    },
    labels: {
      pii: {
        controlFlow: "allow",
        onToolReturn: "redact",
        onElicit: "redact",
        onEmitEvent: "deny",
        onCapabilityCall: "deny",
      },
      secret: {},
    },
    events,
    tools: {
      emit_incident: workflow({
        input: {
          type: "object",
          properties: { id: { type: "string" }, severity: { type: "string" } },
          required: ["id", "severity"],
        },
        run: async (input, g: Guest<Record<string, never>, typeof events>) =>
          await g.emitEvent("incident.webhook", {
            id: input.id,
            severity: input.severity,
          }),
      }),
    },
  });

  const alice: Caller = { subject: "alice", tenant: "acme" };
  const handle = createHttpHandler(leary, {
    authenticate: () => alice,
  });
  const postMcp = async (body: Record<string, unknown>, mcpName?: string) => {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json",
      "MCP-Protocol-Version": "2026-07-28",
      "Mcp-Method": String(body["method"]),
    };
    if (mcpName !== undefined) {
      headers["Mcp-Name"] = mcpName;
    }
    return await handle(
      new Request("https://api.example.com/mcp", {
        method: "POST",
        headers,
        body: JSON.stringify(body),
      }),
    );
  };

  try {
    const secret1 = makeSecret();
    const secret2 = makeSecret();
    const cbUrl = "https://receiver.example.com/hooks/mcp";

    // Missing or mismatched Mcp-Name on events/subscribe & events/unsubscribe -> HTTP 400 -32020.
    const noHdr = await postMcp({
      jsonrpc: "2.0",
      id: 1,
      method: "events/subscribe",
      params: {
        name: "incident.webhook",
        delivery: { mode: "webhook", url: cbUrl, secret: secret1 },
      },
    });
    assert.equal(noHdr.status, 400);
    assert.equal(
      ((await noHdr.json()) as Record<string, Record<string, unknown>>)["error"]?.["code"],
      -32020,
    );

    const badHdrUnsub = await postMcp(
      {
        jsonrpc: "2.0",
        id: 2,
        method: "events/unsubscribe",
        params: {
          name: "incident.webhook",
          delivery: { url: cbUrl },
        },
      },
      "wrong.event",
    );
    assert.equal(badHdrUnsub.status, 400);
    assert.equal(
      ((await badHdrUnsub.json()) as Record<string, Record<string, unknown>>)["error"]?.["code"],
      -32020,
    );

    // 1. Subscribe via HTTP triggers signed verification challenge & verifies with node:crypto HMAC-SHA256.
    const subHttp = await postMcp(
      {
        jsonrpc: "2.0",
        id: 3,
        method: "events/subscribe",
        params: {
          name: "incident.webhook",
          arguments: { severity: "P1" },
          delivery: { mode: "webhook", url: cbUrl, secret: secret1 },
        },
      },
      "incident.webhook",
    );
    assert.equal(subHttp.status, 200);
    const subJson = (await subHttp.json()) as {
      result: { id: string; cursor: string; refreshBefore: string; truncated: boolean };
    };
    const subId = subJson.result.id;
    assert.ok(subId.startsWith("sub_"));
    assert.equal(received.length, 1);
    const verifyMsg = received[0];
    assert.ok(verifyMsg);
    assert.equal(verifyMsg.parsed["type"], "verification");
    assert.equal(verifyMsg.req.headers["X-MCP-Subscription-Id"], subId);
    assert.equal(verifyStandardWebhook(verifyMsg.req, secret1), true);

    // 2. Live ingestEvent + workflow emitEvent deliver signed POSTs; PII redacted; secret denied.
    received.length = 0;
    clock.now += 1_000;
    await leary.ingestEvent({ tenant: "acme" }, "incident.webhook", {
      id: "inc-1",
      severity: "P1",
      email: "oncall@acme.test",
    });
    await leary.ingestEvent({ tenant: "acme" }, "incident.webhook", {
      id: "inc-secret",
      severity: "P1",
      secret: "top-secret-token",
    });
    await leary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "emit_incident",
        arguments: { id: "inc-wf", severity: "P1" },
        _meta: TASKS_META,
      },
    });
    await leary.flushWebhooks();

    assert.equal(received.length, 2);
    const live0 = received[0];
    const live1 = received[1];
    assert.ok(live0 && live1);
    assert.deepEqual(live0.parsed["data"], {
      id: "inc-1",
      severity: "P1",
      email: "[REDACTED]",
    });
    assert.equal(verifyStandardWebhook(live0.req, secret1), true);
    assert.deepEqual(live1.parsed["data"], {
      id: "inc-wf",
      severity: "P1",
    });
    assert.equal(verifyStandardWebhook(live1.req, secret1), true);

    // 3. Refresh active subscription with persisted cursor & rotated secret: NO duplicate replay, dual-signed deliveries.
    received.length = 0;
    clock.now += 2_000;
    const refreshHttp = await postMcp(
      {
        jsonrpc: "2.0",
        id: 5,
        method: "events/subscribe",
        params: {
          name: "incident.webhook",
          arguments: { severity: "P1" },
          delivery: { mode: "webhook", url: cbUrl, secret: secret2 },
          cursor: "0",
        },
      },
      "incident.webhook",
    );
    assert.equal(refreshHttp.status, 200);
    const refreshJson = (await refreshHttp.json()) as {
      result: { id: string; deliveryStatus: { active: boolean; lastError: string | null } };
    };
    assert.equal(refreshJson.result.id, subId);
    assert.equal(refreshJson.result.deliveryStatus.active, true);
    assert.equal(refreshJson.result.deliveryStatus.lastError, null);
    await leary.flushWebhooks();
    assert.equal(received.length, 0, "active refresh must not re-replay old events");

    // Next delivery verifies under BOTH secret2 (new) and secret1 (old) during grace window.
    clock.now += 1_000;
    await leary.ingestEvent({ tenant: "acme" }, "incident.webhook", {
      id: "inc-rot",
      severity: "P1",
    });
    await leary.flushWebhooks();
    assert.equal(received.length, 1);
    const rot0 = received[0];
    assert.ok(rot0);
    assert.equal(verifyStandardWebhook(rot0.req, secret2), true);
    assert.equal(verifyStandardWebhook(rot0.req, secret1), true);

    // 4. Retry on 503 preserves webhook-id, updates timestamp/signature; 410 & 413 do not retry or suspend.
    received.length = 0;
    nextResponses = [
      { status: 503, body: "busy" },
      { status: 200, body: "ok" },
    ];
    clock.now += 1_000;
    await leary.ingestEvent({ tenant: "acme" }, "incident.webhook", {
      id: "inc-retry",
      severity: "P1",
    });
    await leary.flushWebhooks();
    assert.equal(received.length, 2);
    const ret0 = received[0];
    const ret1 = received[1];
    assert.ok(ret0 && ret1);
    assert.equal(ret0.req.headers["webhook-id"], ret1.req.headers["webhook-id"]);
    assert.equal(verifyStandardWebhook(ret1.req, secret2), true);

    received.length = 0;
    nextResponses = [
      { status: 410, body: "gone" },
      { status: 413, body: "too big" },
    ];
    await leary.ingestEvent({ tenant: "acme" }, "incident.webhook", {
      id: "inc-410",
      severity: "P1",
    });
    await leary.ingestEvent({ tenant: "acme" }, "incident.webhook", {
      id: "inc-413",
      severity: "P1",
    });
    await leary.flushWebhooks();
    assert.equal(received.length, 2);

    // 5. Three 500s suspend subscription; refresh reports active: false and auto-replays missed event.
    received.length = 0;
    nextResponses = [{ status: 500 }, { status: 500 }, { status: 500 }];
    await leary.ingestEvent({ tenant: "acme" }, "incident.webhook", {
      id: "inc-fail",
      severity: "P1",
    });
    await leary.flushWebhooks();
    assert.equal(received.length, 3);

    // While suspended, refresh reactivates and replays inc-fail automatically!
    received.length = 0;
    const reactHttp = await postMcp(
      {
        jsonrpc: "2.0",
        id: 6,
        method: "events/subscribe",
        params: {
          name: "incident.webhook",
          arguments: { severity: "P1" },
          delivery: { mode: "webhook", url: cbUrl, secret: secret2 },
        },
      },
      "incident.webhook",
    );
    const reactJson = (await reactHttp.json()) as {
      result: { deliveryStatus: { active: boolean; lastError: string | null } };
    };
    assert.equal(reactJson.result.deliveryStatus.active, false);
    assert.equal(reactJson.result.deliveryStatus.lastError, "http_5xx");
    await leary.flushWebhooks();
    assert.equal(received.length, 1);
    const reactMsg = received[0];
    assert.ok(reactMsg);
    assert.equal((reactMsg.parsed["data"] as Record<string, unknown>)["id"], "inc-fail");

    // 6. Unsubscribe + resubscribe with cursor + maxAgeMs replays only recent events without duplicate gap.
    const unsubHttp = await postMcp(
      {
        jsonrpc: "2.0",
        id: 7,
        method: "events/unsubscribe",
        params: {
          name: "incident.webhook",
          arguments: { severity: "P1" },
          delivery: { url: cbUrl },
        },
      },
      "incident.webhook",
    );
    assert.equal(unsubHttp.status, 200);

    clock.now += 10_000;
    await leary.ingestEvent({ tenant: "acme" }, "incident.webhook", {
      id: "inc-recent",
      severity: "P1",
    });
    received.length = 0;
    const resubHttp = await postMcp(
      {
        jsonrpc: "2.0",
        id: 8,
        method: "events/subscribe",
        params: {
          name: "incident.webhook",
          arguments: { severity: "P1" },
          delivery: { mode: "webhook", url: cbUrl, secret: secret2 },
          cursor: "0",
          maxAgeMs: 2_000,
        },
      },
      "incident.webhook",
    );
    const resubJson = (await resubHttp.json()) as { result: { truncated: boolean } };
    assert.equal(resubJson.result.truncated, true);
    await leary.flushWebhooks();
    assert.equal(received.length, 1);
    const resubMsg = received[0];
    assert.ok(resubMsg);
    assert.equal(resubMsg.parsed["type"], undefined);
    assert.equal((resubMsg.parsed["data"] as Record<string, unknown>)["id"], "inc-recent");

    // 7. terminateWebhookSubscription posts signed terminated envelope and deletes subscription.
    received.length = 0;
    const terminated = await leary.terminateWebhookSubscription(subId, {
      code: -32024,
      message: "Forbidden",
      data: { reason: "Access revoked" },
    });
    assert.equal(terminated, true);
    assert.equal(received.length, 1);
    const termMsg = received[0];
    assert.ok(termMsg);
    assert.equal(termMsg.parsed["type"], "terminated");
    assert.equal((termMsg.parsed["error"] as Record<string, unknown>)["code"], -32024);
    assert.equal(verifyStandardWebhook(termMsg.req, secret2), true);
    assert.equal(leary.activeSteps(), 0);
  } finally {
    leary.closeWebhooks();
  }

  // 8. onWebhookDispatch offload hook + manual dispatchWebhooks.
  const offloaded: Array<{ scope: { tenant?: string; subject?: string }; eventId: string }> = [];
  const offloadedPosts: WebhookDeliveryRequest[] = [];
  const offloadLeary = await createLeary({
    name: "webhook-offload",
    version: "0.1.0",
    wasm,
    labels: {
      pii: {
        controlFlow: "allow",
        onToolReturn: "redact",
        onElicit: "redact",
        onEmitEvent: "deny",
        onCapabilityCall: "deny",
      },
      secret: {},
    },
    deliverWebhook: (req) => {
      const parsed = JSON.parse(req.body) as Record<string, unknown>;
      if (parsed["type"] === "verification") {
        return { status: 200, body: JSON.stringify({ challenge: parsed["challenge"] }) };
      }
      offloadedPosts.push(req);
      return { status: 200, body: "ok" };
    },
    onWebhookDispatch: (ev) => {
      offloaded.push(ev);
    },
    events,
    tools: {},
  });
  try {
    const s = makeSecret();
    await offloadLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 1,
      method: "events/subscribe",
      params: {
        name: "incident.webhook",
        delivery: { mode: "webhook", url: "https://offload.example.com/cb", secret: s },
      },
    });
    await offloadLeary.flushWebhooks();
    await offloadLeary.ingestEvent({ tenant: "acme" }, "incident.webhook", { id: "off-1" });
    await offloadLeary.flushWebhooks();
    assert.equal(offloaded.length, 1);
    assert.equal(offloadedPosts.length, 0);
    const firstOffload = offloaded[0];
    assert.ok(firstOffload);

    const dispatched = await offloadLeary.dispatchWebhooks(
      firstOffload.scope,
      firstOffload.eventId,
    );
    assert.equal(dispatched.queued, 1);
    await offloadLeary.flushWebhooks();
    assert.equal(offloadedPosts.length, 1);
    const firstPost = offloadedPosts[0];
    assert.ok(firstPost);
    assert.equal(verifyStandardWebhook(firstPost, s), true);
  } finally {
    offloadLeary.closeWebhooks();
  }
});

test("SEP-3415 webhook resilience: CAS races, 400-event replay, unsubscribe/expiry stop, ABI bounds, and v1->v2 label tightening", async () => {
  const wasm = await loadTestWasm();
  const makeSecret = () => `whsec_${randomBytes(32).toString("base64")}`;
  const verifyStandardWebhook = (req: WebhookDeliveryRequest, secret: string): boolean => {
    const id = req.headers["webhook-id"];
    const ts = req.headers["webhook-timestamp"];
    const sigHeader = req.headers["webhook-signature"];
    if (!id || !ts || !sigHeader) return false;
    const key = Buffer.from(secret.slice("whsec_".length), "base64");
    const expected = `v1,${createHmac("sha256", key).update(`${id}.${ts}.${req.body}`).digest("base64")}`;
    return sigHeader.split(" ").includes(expected);
  };

  const alice: Caller = { subject: "alice", tenant: "acme" };
  const bob: Caller = { subject: "bob", tenant: "other" };
  const events = defineEvents({
    "work.ev": {
      delivery: ["poll", "webhook"],
      payload: {
        type: "object",
        properties: {
          n: { type: "number" },
          tag: { type: "string" },
          email: { type: "string" },
          blob: { type: "string" },
        },
        required: ["n"],
      },
    },
  });

  // 1. 400-event replay delivers all 400 in exact order with zero drops or watermark skips.
  const store400 = new InMemoryStore();
  const delivered400: number[] = [];
  const leary400 = await createLeary({
    name: "replay-400",
    version: "0.1.0",
    wasm,
    store: store400,
    deliverWebhook: (req) => {
      const parsed = JSON.parse(req.body) as Record<string, unknown>;
      if (parsed["type"] === "verification") {
        return { status: 200, body: JSON.stringify({ challenge: parsed["challenge"] }) };
      }
      delivered400.push((parsed["data"] as { n: number }).n);
      return { status: 200, body: "ok" };
    },
    events,
    tools: {},
  });
  try {
    for (let i = 1; i <= 400; i++) {
      await leary400.ingestEvent({ tenant: "acme" }, "work.ev", { n: i });
    }
    await leary400.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 1,
      method: "events/subscribe",
      params: {
        name: "work.ev",
        delivery: { mode: "webhook", url: "https://replay.example.com/cb", secret: makeSecret() },
        cursor: "0",
      },
    });
    await leary400.flushWebhooks();
    assert.equal(delivered400.length, 400);
    assert.equal(delivered400[0], 1);
    assert.equal(delivered400[399], 400);
  } finally {
    leary400.closeWebhooks();
  }

  // 2. Async-store CAS races: unsubscribe, terminate, and secret rotation interleaved during outcome write.
  const innerCas = new InMemoryStore();
  let holdNextPut = false;
  const heldPut: { release: (() => void) | null } = { release: null };
  let putEntered: (() => void) | null = null;
  const asyncCasStore = {
    taskGet: (id: string) => innerCas.taskGet(id),
    taskPutIfVersion: (v: number, t: Parameters<InMemoryStore["taskPutIfVersion"]>[1]) =>
      innerCas.taskPutIfVersion(v, t),
    taskFindWaiters: (
      e: string,
      s: Parameters<InMemoryStore["taskFindWaiters"]>[1],
      l: number,
      a: string | null,
      c?: string | null,
    ) => innerCas.taskFindWaiters(e, s, l, a, c),
    eventAppend: (i: Parameters<InMemoryStore["eventAppend"]>[0]) => innerCas.eventAppend(i),
    eventGet: (s: Parameters<InMemoryStore["eventGet"]>[0], id: string) => innerCas.eventGet(s, id),
    eventPoll: (q: Parameters<InMemoryStore["eventPoll"]>[0]) => innerCas.eventPoll(q),
    subscriptionGet: (id: string) => Promise.resolve(innerCas.subscriptionGet(id)),
    subscriptionPutIfVersion: async (
      expectedVersion: number,
      record: Parameters<InMemoryStore["subscriptionPutIfVersion"]>[1],
      maxPerCaller: number,
      nowMs: number,
    ) => {
      if (expectedVersion > 0 && holdNextPut) {
        holdNextPut = false;
        const release = new Promise<void>((resolve) => {
          heldPut.release = resolve;
        });
        putEntered?.();
        putEntered = null;
        await release;
        heldPut.release = null;
      }
      return innerCas.subscriptionPutIfVersion(expectedVersion, record, maxPerCaller, nowMs);
    },
    subscriptionDelete: (id: string) => Promise.resolve(innerCas.subscriptionDelete(id)),
    subscriptionCount: (caller: Caller, nowMs: number) =>
      Promise.resolve(innerCas.subscriptionCount(caller, nowMs)),
    subscriptionFindMatching: (e: string, s: EventScope, n: number, l: number, a: string | null) =>
      Promise.resolve(innerCas.subscriptionFindMatching(e, s, n, l, a)),
    verificationGet: (k: string, n: number) => Promise.resolve(innerCas.verificationGet(k, n)),
    verificationPut: (k: string, u: number) => Promise.resolve(innerCas.verificationPut(k, u)),
  };

  const casPosts: WebhookDeliveryRequest[] = [];
  const casClock = { now: 1_700_000_000_000 };
  const casLeary = await createLeary({
    name: "cas-race",
    version: "0.1.0",
    wasm,
    store: asyncCasStore,
    subscriptionStore: asyncCasStore,
    now: () => casClock.now,
    webhooks: { secretRotationGraceMs: 0 },
    deliverWebhook: (req) => {
      const parsed = JSON.parse(req.body) as Record<string, unknown>;
      if (parsed["type"] === "verification") {
        return { status: 200, body: JSON.stringify({ challenge: parsed["challenge"] }) };
      }
      casPosts.push(req);
      return { status: 200, body: "ok" };
    },
    events,
    tools: {},
  });
  try {
    const s1 = makeSecret();
    const s2 = makeSecret();
    const cb = "https://cas.example.com/cb";
    const subRes = await casLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 1,
      method: "events/subscribe",
      params: { name: "work.ev", delivery: { mode: "webhook", url: cb, secret: s1 } },
    });
    assert.ok(subRes);
    const subId = (subRes["result"] as { id: string }).id;

    // 2a) Interleave secret rotation during outcome write -> rotated secret & extended TTL survive!
    let waitPut = new Promise<void>((resolve) => {
      putEntered = resolve;
    });
    holdNextPut = true;
    await casLeary.ingestEvent({ tenant: "acme" }, "work.ev", { n: 1 });
    await waitPut;
    const rotRes = await casLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 2,
      method: "events/subscribe",
      params: {
        name: "work.ev",
        delivery: { mode: "webhook", url: cb, secret: s2 },
        ttlMs: 600_000,
      },
    });
    assert.ok(rotRes?.["result"]);
    heldPut.release?.();
    await casLeary.flushWebhooks();

    casPosts.length = 0;
    await casLeary.ingestEvent({ tenant: "acme" }, "work.ev", { n: 2 });
    await casLeary.flushWebhooks();
    assert.equal(casPosts.length, 1);
    const rotPost = casPosts[0];
    assert.ok(rotPost);
    assert.equal(verifyStandardWebhook(rotPost, s2), true, "rotated secret must not be clobbered");
    assert.equal(verifyStandardWebhook(rotPost, s1), false);

    // 2b) Interleave unsubscribe during outcome write -> deleted row is NOT resurrected!
    waitPut = new Promise<void>((resolve) => {
      putEntered = resolve;
    });
    holdNextPut = true;
    await casLeary.ingestEvent({ tenant: "acme" }, "work.ev", { n: 3 });
    await waitPut;
    const unsubRes = await casLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 3,
      method: "events/unsubscribe",
      params: { name: "work.ev", delivery: { url: cb } },
    });
    assert.ok(unsubRes?.["result"]);
    heldPut.release?.();
    await casLeary.flushWebhooks();
    assert.equal(
      innerCas.subscriptionGet(subId),
      null,
      "outcome must never resurrect unsubscribed row",
    );

    casPosts.length = 0;
    await casLeary.ingestEvent({ tenant: "acme" }, "work.ev", { n: 4 });
    await casLeary.flushWebhooks();
    assert.equal(casPosts.length, 0);
  } finally {
    casLeary.closeWebhooks();
  }

  // 3. Unsubscribe & expiry stop pending events immediately; restart + refresh / resumeWebhookSubscription drains pending events.
  const stopStore = new InMemoryStore();
  const stopClock = { now: 1_700_000_000_000 };
  const stopDelivered: number[] = [];
  let releaseFirstPost: (() => void) | null = null;
  let firstPostEntered: (() => void) | null = null;
  const stopLeary = await createLeary({
    name: "stop-test",
    version: "0.1.0",
    wasm,
    store: stopStore,
    now: () => stopClock.now,
    webhooks: { defaultTtlMs: 60_000, minTtlMs: 10_000, maxTtlMs: 600_000, allowNoExpiry: true },
    deliverWebhook: async (req) => {
      const parsed = JSON.parse(req.body) as Record<string, unknown>;
      if (parsed["type"] === "verification") {
        return { status: 200, body: JSON.stringify({ challenge: parsed["challenge"] }) };
      }
      stopDelivered.push((parsed["data"] as { n: number }).n);
      if (releaseFirstPost !== null) {
        const wait = new Promise<void>((resolve) => {
          releaseFirstPost = resolve;
        });
        firstPostEntered?.();
        firstPostEntered = null;
        await wait;
        releaseFirstPost = null;
      }
      return { status: 200, body: "ok" };
    },
    events,
    tools: {},
  });
  try {
    const s = makeSecret();
    const cb = "https://stop.example.com/cb";
    await stopLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 1,
      method: "events/subscribe",
      params: { name: "work.ev", delivery: { mode: "webhook", url: cb, secret: s } },
    });
    const firstEntered = new Promise<void>((resolve) => {
      firstPostEntered = resolve;
    });
    releaseFirstPost = () => {};
    await stopLeary.ingestEvent({ tenant: "acme" }, "work.ev", { n: 1 });
    await firstEntered;
    await stopLeary.ingestEvent({ tenant: "acme" }, "work.ev", { n: 2 });
    await stopLeary.ingestEvent({ tenant: "acme" }, "work.ev", { n: 3 });
    await stopLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 2,
      method: "events/unsubscribe",
      params: { name: "work.ev", delivery: { url: cb } },
    });
    releaseFirstPost();
    await stopLeary.flushWebhooks();
    assert.deepEqual(stopDelivered, [1], "unsubscribe must stop pending events immediately");

    // Restart with a fresh instance sharing stopStore: refresh and resumeWebhookSubscription drain pending events!
    const noExpRes = await stopLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 3,
      method: "events/subscribe",
      params: {
        name: "work.ev",
        delivery: { mode: "webhook", url: cb, secret: s },
        ttlMs: null,
      },
    });
    assert.ok(noExpRes);
    const noExpId = (noExpRes["result"] as { id: string }).id;
    stopLeary.closeWebhooks();

    // Events appended while previous process was stopped.
    stopStore.eventAppend({
      scope: { tenant: "acme" },
      name: "work.ev",
      timestamp: new Date(stopClock.now + 1_000).toISOString(),
      createdAtMs: stopClock.now + 1_000,
      data: { n: 10 },
    });
    stopStore.eventAppend({
      scope: { tenant: "acme" },
      name: "work.ev",
      timestamp: new Date(stopClock.now + 2_000).toISOString(),
      createdAtMs: stopClock.now + 2_000,
      data: { n: 11 },
    });

    const restartedDelivered: number[] = [];
    const restarted = await createLeary({
      name: "stop-test-restarted",
      version: "0.1.0",
      wasm,
      store: stopStore,
      now: () => stopClock.now + 3_000,
      deliverWebhook: (req) => {
        const parsed = JSON.parse(req.body) as Record<string, unknown>;
        restartedDelivered.push((parsed["data"] as { n: number }).n);
        return { status: 200, body: "ok" };
      },
      events,
      tools: {},
    });
    try {
      restarted.resumeWebhookSubscription(noExpId);
      await restarted.flushWebhooks();
      assert.deepEqual(restartedDelivered, [10, 11]);
    } finally {
      restarted.closeWebhooks();
    }
  } finally {
    stopLeary.closeWebhooks();
  }

  // 4. ABI safety (16 KiB args cap, 16 subscribers x 250 KiB event) & verify tarpit does not starve maxActiveSteps.
  const abiStore = new InMemoryStore();
  let bigDeliveries = 0;
  let releaseTarpit!: () => void;
  const tarpitWait = new Promise<void>((resolve) => {
    releaseTarpit = resolve;
  });
  let tarpitCount = 0;
  let tarpitsReady!: () => void;
  const waitTarpits = new Promise<void>((resolve) => {
    tarpitsReady = resolve;
  });
  const abiLeary = await createLeary({
    name: "abi-and-tarpit",
    version: "0.1.0",
    wasm,
    store: abiStore,
    maxActiveSteps: 4,
    webhooks: {
      maxSubscriptionsPerCaller: 20,
      maxVerificationsPerHostPerMinute: 100,
      allowedUrlPrefixes: ["https://allowed.example.com/"],
    },
    deliverWebhook: async (req) => {
      const parsed = JSON.parse(req.body) as Record<string, unknown>;
      if (parsed["type"] === "verification") {
        tarpitCount += 1;
        if (tarpitCount === 8) tarpitsReady();
        await tarpitWait;
        return { status: 200, body: JSON.stringify({ challenge: parsed["challenge"] }) };
      }
      bigDeliveries += 1;
      return { status: 200, body: "ok" };
    },
    events,
    tools: {},
  });
  try {
    // Oversized arguments (> 16 KiB) rejected with -32602.
    const bigArgsRes = await abiLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 1,
      method: "events/subscribe",
      params: {
        name: "work.ev",
        arguments: { tag: "a".repeat(20_000) },
        delivery: {
          mode: "webhook",
          url: "https://allowed.example.com/big",
          secret: makeSecret(),
        },
      },
    });
    assert.ok(bigArgsRes);
    assert.equal((bigArgsRes["error"] as Record<string, unknown>)["code"], -32602);

    // 16 allowlisted subscribers + 250 KiB event delivers cleanly to all 16 without hitting 4 MiB ABI cap.
    for (let i = 0; i < 16; i++) {
      const r = await abiLeary.handleRequest(alice, {
        jsonrpc: "2.0",
        id: 10 + i,
        method: "events/subscribe",
        params: {
          name: "work.ev",
          delivery: {
            mode: "webhook",
            url: `https://allowed.example.com/sub/${i}`,
            secret: makeSecret(),
          },
        },
      });
      assert.ok(r?.["result"]);
    }
    await abiLeary.ingestEvent({ tenant: "acme" }, "work.ev", { n: 1, blob: "x".repeat(250_000) });
    await abiLeary.flushWebhooks();
    assert.equal(bigDeliveries, 16);

    // 8 hanging verification subscribes (> maxActiveSteps=4) from Alice do NOT block Bob's events/poll.
    const hanging = Array.from({ length: 8 }, (_, i) =>
      abiLeary.handleRequest(
        { subject: `atk-${i}`, tenant: "atk" },
        {
          jsonrpc: "2.0",
          id: 100 + i,
          method: "events/subscribe",
          params: {
            name: "work.ev",
            delivery: {
              mode: "webhook",
              url: `https://tarpit-${i}.example.com/cb`,
              secret: makeSecret(),
            },
          },
        },
      ),
    );
    await waitTarpits;
    const bobPoll = await abiLeary.handleRequest(bob, {
      jsonrpc: "2.0",
      id: 200,
      method: "events/poll",
      params: { name: "work.ev" },
    });
    assert.ok(
      bobPoll?.["result"],
      "tarpit verification must not starve other tenants' events/poll",
    );
    releaseTarpit();
    await Promise.all(hanging);
  } finally {
    abiLeary.closeWebhooks();
  }

  // 5. v1 -> v2 confidentiality label tightening blocks persisted subscription filter oracle.
  const migrateStore = new InMemoryStore();
  const v1 = await createLeary({
    name: "v1",
    version: "0.1.0",
    wasm,
    store: migrateStore,
    deliverWebhook: (req) => {
      const parsed = JSON.parse(req.body) as Record<string, unknown>;
      return parsed["type"] === "verification"
        ? { status: 200, body: JSON.stringify({ challenge: parsed["challenge"] }) }
        : { status: 200, body: "ok" };
    },
    events,
    tools: {},
  });
  await v1.handleRequest(alice, {
    jsonrpc: "2.0",
    id: 1,
    method: "events/subscribe",
    params: {
      name: "work.ev",
      arguments: { email: "target@secret.corp" },
      delivery: { mode: "webhook", url: "https://oracle.example.com/cb", secret: makeSecret() },
    },
  });
  v1.closeWebhooks();

  const v2Posts: WebhookDeliveryRequest[] = [];
  const v2 = await createLeary({
    name: "v2",
    version: "0.2.0",
    wasm,
    store: migrateStore,
    labels: {
      pii: {
        controlFlow: "allow",
        onToolReturn: "redact",
        onElicit: "redact",
        onEmitEvent: "deny",
        onCapabilityCall: "deny",
      },
    },
    deliverWebhook: (req) => {
      v2Posts.push(req);
      return { status: 200, body: "ok" };
    },
    events: defineEvents({
      "work.ev": {
        delivery: ["poll", "webhook"],
        payload: {
          type: "object",
          properties: { n: { type: "number" }, email: { type: "string" } },
          required: ["n"],
        },
        payloadFieldLabels: { email: ["pii"] },
      },
    }),
    tools: {},
  });
  try {
    await v2.ingestEvent({ tenant: "acme" }, "work.ev", { n: 1, email: "target@secret.corp" });
    await v2.flushWebhooks();
    assert.equal(
      v2Posts.length,
      0,
      "persisted filter on newly labeled field must not leak presence",
    );
  } finally {
    v2.closeWebhooks();
  }

  // 6. Write-failing outcome store must NOT endlessly re-POST (Opus R2 B1).
  const roInner = new InMemoryStore();
  let roPostCount = 0;
  let roErrors = 0;
  const roStore = {
    taskGet: (id: string) => roInner.taskGet(id),
    taskPutIfVersion: (v: number, t: Parameters<InMemoryStore["taskPutIfVersion"]>[1]) =>
      roInner.taskPutIfVersion(v, t),
    taskFindWaiters: (
      e: string,
      s: Parameters<InMemoryStore["taskFindWaiters"]>[1],
      l: number,
      a: string | null,
      c?: string | null,
    ) => roInner.taskFindWaiters(e, s, l, a, c),
    eventAppend: (i: Parameters<InMemoryStore["eventAppend"]>[0]) => roInner.eventAppend(i),
    eventGet: (s: Parameters<InMemoryStore["eventGet"]>[0], id: string) => roInner.eventGet(s, id),
    eventPoll: (q: Parameters<InMemoryStore["eventPoll"]>[0]) => roInner.eventPoll(q),
    subscriptionGet: (id: string) => roInner.subscriptionGet(id),
    subscriptionPutIfVersion: (
      expectedVersion: number,
      record: Parameters<InMemoryStore["subscriptionPutIfVersion"]>[1],
      maxPerCaller: number,
      nowMs: number,
    ) => {
      if (expectedVersion > 0) {
        throw new Error("read-only replica: writes disabled");
      }
      return roInner.subscriptionPutIfVersion(expectedVersion, record, maxPerCaller, nowMs);
    },
    subscriptionDelete: (id: string) => roInner.subscriptionDelete(id),
    subscriptionCount: (caller: Caller, nowMs: number) => roInner.subscriptionCount(caller, nowMs),
    subscriptionFindMatching: (e: string, s: EventScope, n: number, l: number, a: string | null) =>
      roInner.subscriptionFindMatching(e, s, n, l, a),
    verificationGet: (k: string, n: number) => roInner.verificationGet(k, n),
    verificationPut: (k: string, u: number) => roInner.verificationPut(k, u),
  };
  const roLeary = await createLeary({
    name: "ro-outcome",
    version: "0.1.0",
    wasm,
    store: roStore,
    subscriptionStore: roStore,
    deliverWebhook: (req) => {
      const parsed = JSON.parse(req.body) as Record<string, unknown>;
      if (parsed["type"] === "verification") {
        return { status: 200, body: JSON.stringify({ challenge: parsed["challenge"] }) };
      }
      roPostCount += 1;
      return { status: 200, body: "ok" };
    },
    onWebhookError: () => {
      roErrors += 1;
    },
    events,
    tools: {},
  });
  try {
    await roLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 1,
      method: "events/subscribe",
      params: {
        name: "work.ev",
        delivery: { mode: "webhook", url: "https://ro.example.com/cb", secret: makeSecret() },
      },
    });
    await roLeary.flushWebhooks();
    await roLeary.ingestEvent({ tenant: "acme" }, "work.ev", { n: 1 });
    await roLeary.flushWebhooks();
    assert.equal(roPostCount, 1, "write-failing outcome store must never re-POST the event");
    assert.ok(roErrors >= 1);
  } finally {
    roLeary.closeWebhooks();
  }

  // 7. Stale outcome CAS retry cannot corrupt a recreated subscription's cursor or status (Neon R2 B3).
  const genInner = new InMemoryStore();
  let holdGenPut = false;
  const genHeld: { release: (() => void) | null } = { release: null };
  let genPutEntered: (() => void) | null = null;
  const genStore = {
    taskGet: (id: string) => genInner.taskGet(id),
    taskPutIfVersion: (v: number, t: Parameters<InMemoryStore["taskPutIfVersion"]>[1]) =>
      genInner.taskPutIfVersion(v, t),
    taskFindWaiters: (
      e: string,
      s: Parameters<InMemoryStore["taskFindWaiters"]>[1],
      l: number,
      a: string | null,
      c?: string | null,
    ) => genInner.taskFindWaiters(e, s, l, a, c),
    eventAppend: (i: Parameters<InMemoryStore["eventAppend"]>[0]) => genInner.eventAppend(i),
    eventGet: (s: Parameters<InMemoryStore["eventGet"]>[0], id: string) => genInner.eventGet(s, id),
    eventPoll: (q: Parameters<InMemoryStore["eventPoll"]>[0]) => genInner.eventPoll(q),
    subscriptionGet: (id: string) => Promise.resolve(genInner.subscriptionGet(id)),
    subscriptionPutIfVersion: async (
      expectedVersion: number,
      record: Parameters<InMemoryStore["subscriptionPutIfVersion"]>[1],
      maxPerCaller: number,
      nowMs: number,
    ) => {
      if (expectedVersion > 0 && holdGenPut) {
        holdGenPut = false;
        const wait = new Promise<void>((resolve) => {
          genHeld.release = resolve;
        });
        genPutEntered?.();
        genPutEntered = null;
        await wait;
        genHeld.release = null;
      }
      return genInner.subscriptionPutIfVersion(expectedVersion, record, maxPerCaller, nowMs);
    },
    subscriptionDelete: (id: string) => Promise.resolve(genInner.subscriptionDelete(id)),
    subscriptionCount: (caller: Caller, nowMs: number) =>
      Promise.resolve(genInner.subscriptionCount(caller, nowMs)),
    subscriptionFindMatching: (e: string, s: EventScope, n: number, l: number, a: string | null) =>
      Promise.resolve(genInner.subscriptionFindMatching(e, s, n, l, a)),
    verificationGet: (k: string, n: number) => Promise.resolve(genInner.verificationGet(k, n)),
    verificationPut: (k: string, u: number) => Promise.resolve(genInner.verificationPut(k, u)),
  };
  const genDelivered: number[] = [];
  const genLeary = await createLeary({
    name: "gen-guard",
    version: "0.1.0",
    wasm,
    store: genStore,
    subscriptionStore: genStore,
    deliverWebhook: (req) => {
      const parsed = JSON.parse(req.body) as Record<string, unknown>;
      if (parsed["type"] === "verification") {
        return { status: 200, body: JSON.stringify({ challenge: parsed["challenge"] }) };
      }
      genDelivered.push((parsed["data"] as { n: number }).n);
      return { status: 200, body: "ok" };
    },
    events,
    tools: {},
  });
  try {
    const s = makeSecret();
    const cb = "https://gen.example.com/cb";
    await genLeary.ingestEvent({ tenant: "acme" }, "work.ev", { n: 1 });
    await genLeary.ingestEvent({ tenant: "acme" }, "work.ev", { n: 2 });
    await genLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 1,
      method: "events/subscribe",
      params: { name: "work.ev", delivery: { mode: "webhook", url: cb, secret: s } },
    });
    await genLeary.flushWebhooks();

    const waitPut = new Promise<void>((resolve) => {
      genPutEntered = resolve;
    });
    holdGenPut = true;
    await genLeary.ingestEvent({ tenant: "acme" }, "work.ev", { n: 3 });
    await waitPut;

    // Unsubscribe & recreate with cursor "0" while old outcome for event 3 is paused!
    await genLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 2,
      method: "events/unsubscribe",
      params: { name: "work.ev", delivery: { url: cb } },
    });
    genDelivered.length = 0;
    await genLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 3,
      method: "events/subscribe",
      params: { name: "work.ev", delivery: { mode: "webhook", url: cb, secret: s }, cursor: "0" },
    });
    genHeld.release?.();
    await genLeary.flushWebhooks();
    assert.deepEqual(
      genDelivered,
      [1, 2, 3],
      "stale outcome from previous subscription generation must not advance recreated cursor",
    );
  } finally {
    genLeary.closeWebhooks();
  }

  // 8. Custom store omitting eventCursors does not infinite-loop gap envelopes (Neon R2 B4),
  //    invalid stored cursor recovers via gap/reset (Opus R2 SF1), query strings are preserved in
  //    verification cache (Neon R2 SF2), and verify_rate cannot be evicted by decoys (Neon R2 B1).
  const noCursorsInner = new InMemoryStore();
  let forceInvalidCursorOnce = false;
  const customStore = {
    taskGet: (id: string) => noCursorsInner.taskGet(id),
    taskPutIfVersion: (v: number, t: Parameters<InMemoryStore["taskPutIfVersion"]>[1]) =>
      noCursorsInner.taskPutIfVersion(v, t),
    taskFindWaiters: (
      e: string,
      s: Parameters<InMemoryStore["taskFindWaiters"]>[1],
      l: number,
      a: string | null,
      c?: string | null,
    ) => noCursorsInner.taskFindWaiters(e, s, l, a, c),
    eventAppend: (i: Parameters<InMemoryStore["eventAppend"]>[0]) => noCursorsInner.eventAppend(i),
    eventGet: (s: Parameters<InMemoryStore["eventGet"]>[0], id: string) =>
      noCursorsInner.eventGet(s, id),
    eventPoll: (q: Parameters<InMemoryStore["eventPoll"]>[0]) => {
      if (forceInvalidCursorOnce && q.afterCursor !== null && q.afterCursor !== undefined) {
        forceInvalidCursorOnce = false;
        return { events: [], cursor: "", truncated: false, hasMore: false, invalidCursor: true };
      }
      const res = noCursorsInner.eventPoll(q);
      return {
        events: res.events,
        cursor: res.cursor,
        truncated: res.truncated ?? false,
        hasMore: res.hasMore ?? false,
        invalidCursor: res.invalidCursor ?? false,
      };
    },
    subscriptionGet: (id: string) => noCursorsInner.subscriptionGet(id),
    subscriptionPutIfVersion: (
      v: number,
      r: Parameters<InMemoryStore["subscriptionPutIfVersion"]>[1],
      m: number,
      n: number,
    ) => noCursorsInner.subscriptionPutIfVersion(v, r, m, n),
    subscriptionDelete: (id: string) => noCursorsInner.subscriptionDelete(id),
    subscriptionCount: (c: Caller, n: number) => noCursorsInner.subscriptionCount(c, n),
    subscriptionFindMatching: (e: string, s: EventScope, n: number, l: number, a: string | null) =>
      noCursorsInner.subscriptionFindMatching(e, s, n, l, a),
    verificationGet: (k: string, n: number) => noCursorsInner.verificationGet(k, n),
    verificationPut: (k: string, u: number) => noCursorsInner.verificationPut(k, u),
  };
  const gapMsgs: Array<Record<string, unknown>> = [];
  let verifyAttemptsVictim = 0;
  let verifyAttemptsQueryB = 0;
  const edgeClock = { now: 1_700_000_000_000 };
  const edgeLeary = await createLeary({
    name: "edge-r2",
    version: "0.1.0",
    wasm,
    store: customStore,
    subscriptionStore: customStore,
    now: () => edgeClock.now,
    maxEventPollBytes: 1_024,
    webhooks: {
      maxVerificationsPerHostPerMinute: 2,
      maxSubscriptionsPerCaller: 10,
    },
    deliverWebhook: (req) => {
      const parsed = JSON.parse(req.body) as Record<string, unknown>;
      if (parsed["type"] === "verification") {
        if (req.url.includes("victim.example.com")) {
          verifyAttemptsVictim += 1;
          return { status: 403 };
        }
        if (req.url.includes("dest=b")) {
          verifyAttemptsQueryB += 1;
          return { status: 403 };
        }
        return { status: 200, body: JSON.stringify({ challenge: parsed["challenge"] }) };
      }
      gapMsgs.push(parsed);
      return { status: 200, body: "ok" };
    },
    events,
    tools: {},
  });
  try {
    await edgeLeary.ingestEvent({ tenant: "acme" }, "work.ev", { n: 1, blob: "x".repeat(2_000) });
    await edgeLeary.ingestEvent({ tenant: "acme" }, "work.ev", { n: 2 });
    const s = makeSecret();
    await edgeLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 1,
      method: "events/subscribe",
      params: {
        name: "work.ev",
        delivery: { mode: "webhook", url: "https://gap.example.com/cb", secret: s },
        cursor: "0",
      },
    });
    await edgeLeary.flushWebhooks();
    assert.ok(gapMsgs.length <= 2, `expected bounded deliveries, got ${gapMsgs.length}`);

    gapMsgs.length = 0;
    forceInvalidCursorOnce = true;
    await edgeLeary.ingestEvent({ tenant: "acme" }, "work.ev", { n: 3 });
    await edgeLeary.flushWebhooks();
    assert.equal(gapMsgs[0]?.["type"], "gap");

    const qa = await edgeLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 2,
      method: "events/subscribe",
      params: {
        name: "work.ev",
        delivery: { mode: "webhook", url: "https://router.example.com/hook?dest=a", secret: s },
      },
    });
    assert.ok(qa?.["result"]);
    const qb = await edgeLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 3,
      method: "events/subscribe",
      params: {
        name: "work.ev",
        delivery: { mode: "webhook", url: "https://router.example.com/hook?dest=b", secret: s },
      },
    });
    assert.ok(qb);
    assert.equal(verifyAttemptsQueryB, 1);
    assert.equal((qb["error"] as Record<string, unknown>)["code"], -32027);

    for (let i = 0; i < 3; i++) {
      await edgeLeary.handleRequest(
        { subject: `v-${i}`, tenant: "t-v" },
        {
          jsonrpc: "2.0",
          id: 10 + i,
          method: "events/subscribe",
          params: {
            name: "work.ev",
            delivery: { mode: "webhook", url: "https://victim.example.com/cb", secret: s },
          },
        },
      );
    }
    assert.equal(verifyAttemptsVictim, 2);
    for (let d = 0; d < 260; d++) {
      await edgeLeary.handleRequest(
        { subject: `decoy-${d}`, tenant: `td-${d}` },
        {
          jsonrpc: "2.0",
          id: 100 + d,
          method: "events/subscribe",
          params: {
            name: "work.ev",
            delivery: {
              mode: "webhook",
              url: `https://zz${String(d).padStart(3, "0")}.decoy.example/cb`,
              secret: s,
            },
          },
        },
      );
    }
    const postDecoy = await edgeLeary.handleRequest(
      { subject: "v-after", tenant: "t-v-after" },
      {
        jsonrpc: "2.0",
        id: 999,
        method: "events/subscribe",
        params: {
          name: "work.ev",
          delivery: { mode: "webhook", url: "https://victim.example.com/cb", secret: s },
        },
      },
    );
    assert.ok(postDecoy);
    assert.equal(verifyAttemptsVictim, 2, "decoy hosts must never evict active victim rate bucket");
    assert.equal((postDecoy["error"] as Record<string, unknown>)["code"], -32025);
  } finally {
    edgeLeary.closeWebhooks();
  }

  // 9. Event-store reset with persistent subscriptionStore bumps generation so post-reset events
  //    never reuse pre-reset webhook-ids on either pump recovery or refresh recovery (Opus R3 B1).
  const persistSubStore = new InMemoryStore();
  let currentEventStore = new InMemoryStore();
  const seenPreResetIds = new Set<string>();
  const seenPostResetIds = new Set<string>();
  let phase: "pre" | "post" = "pre";
  const resetSplitStore = {
    taskGet: (id: string) => currentEventStore.taskGet(id),
    taskPutIfVersion: (v: number, t: Parameters<InMemoryStore["taskPutIfVersion"]>[1]) =>
      currentEventStore.taskPutIfVersion(v, t),
    taskFindWaiters: (
      e: string,
      s: Parameters<InMemoryStore["taskFindWaiters"]>[1],
      l: number,
      a: string | null,
      c?: string | null,
    ) => currentEventStore.taskFindWaiters(e, s, l, a, c),
    eventAppend: (i: Parameters<InMemoryStore["eventAppend"]>[0]) =>
      currentEventStore.eventAppend(i),
    eventGet: (s: Parameters<InMemoryStore["eventGet"]>[0], id: string) =>
      currentEventStore.eventGet(s, id),
    eventPoll: (q: Parameters<InMemoryStore["eventPoll"]>[0]) => currentEventStore.eventPoll(q),
  };
  const resetLeary = await createLeary({
    name: "reset-wid",
    version: "0.1.0",
    wasm,
    store: resetSplitStore,
    subscriptionStore: persistSubStore,
    deliverWebhook: (req) => {
      const parsed = JSON.parse(req.body) as Record<string, unknown>;
      if (parsed["type"] === "verification") {
        return { status: 200, body: JSON.stringify({ challenge: parsed["challenge"] }) };
      }
      const wid = req.headers["webhook-id"] ?? "";
      if (phase === "pre") {
        seenPreResetIds.add(wid);
      } else {
        seenPostResetIds.add(wid);
      }
      return { status: 200, body: "ok" };
    },
    events,
    tools: {},
  });
  try {
    const s = makeSecret();
    const cb = "https://reset.example.com/cb";
    await resetLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 1,
      method: "events/subscribe",
      params: { name: "work.ev", delivery: { mode: "webhook", url: cb, secret: s } },
    });
    await resetLeary.flushWebhooks();
    for (let i = 1; i <= 5; i++) {
      await resetLeary.ingestEvent({ tenant: "acme" }, "work.ev", { n: i });
    }
    await resetLeary.flushWebhooks();
    assert.equal(seenPreResetIds.size, 5);

    // Reset the event store while keeping the subscription store intact (cursor is at "5").
    currentEventStore = new InMemoryStore();
    phase = "post";
    for (let i = 1; i <= 5; i++) {
      await resetLeary.ingestEvent({ tenant: "acme" }, "work.ev", { n: 100 + i });
    }
    await resetLeary.flushWebhooks();
    assert.ok(seenPostResetIds.size >= 4);
    for (const wid of seenPostResetIds) {
      assert.equal(
        seenPreResetIds.has(wid),
        false,
        `post-reset webhook-id ${wid} must not collide with pre-reset webhook-id`,
      );
    }

    // Refresh recovery path also bumps generation and avoids webhook-id collisions.
    const prevIds = new Set([...seenPreResetIds, ...seenPostResetIds]);
    seenPostResetIds.clear();
    currentEventStore = new InMemoryStore();
    const refReset = await resetLeary.handleRequest(alice, {
      jsonrpc: "2.0",
      id: 2,
      method: "events/subscribe",
      params: { name: "work.ev", delivery: { mode: "webhook", url: cb, secret: s } },
    });
    assert.ok(refReset);
    assert.equal((refReset["result"] as Record<string, unknown>)["truncated"], true);
    for (let i = 1; i <= 3; i++) {
      await resetLeary.ingestEvent({ tenant: "acme" }, "work.ev", { n: 200 + i });
    }
    await resetLeary.flushWebhooks();
    assert.equal(seenPostResetIds.size, 3);
    for (const wid of seenPostResetIds) {
      assert.equal(
        prevIds.has(wid),
        false,
        `post-refresh-reset webhook-id ${wid} must not collide with earlier webhook-ids`,
      );
    }
  } finally {
    resetLeary.closeWebhooks();
  }
});
