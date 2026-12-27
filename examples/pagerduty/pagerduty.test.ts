import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import test from "node:test";
import type { Caller, EventScope } from "@realitytunnel/leary";
import {
  createNodeHttpBridge,
  createPagerDutyApp,
  incidentIdInput,
  listServicesInput,
} from "./server.js";
import { createPagerDutyWebhookHandler, signPagerDutyWebhook } from "./webhooks.js";

interface FakeIncident {
  id: string;
  incident_number: number;
  title: string;
  description: string;
  status: "triggered" | "acknowledged" | "resolved";
  urgency: "high" | "low";
  created_at: string;
  service: { id: string; summary: string };
  escalation_policy: { id: string; summary: string };
  priority: { summary: string };
  assignments: Array<{ assignee: { id: string; summary: string } }>;
  html_url: string;
}

interface FakeNote {
  id: string;
  content: string;
  created_at: string;
  user: { id: string; summary: string };
}

interface FakePagerDutyState {
  incidents: Map<string, FakeIncident>;
  notes: Map<string, FakeNote[]>;
  requests: Array<{
    method: string;
    path: string;
    from: string | null;
    idempotencyKey: string | null;
    body: unknown;
  }>;
  failNextGetWith500: boolean;
}

function startFakePagerDutyApi(expectedToken: string): Promise<{
  baseUrl: string;
  state: FakePagerDutyState;
  close: () => Promise<void>;
}> {
  const state: FakePagerDutyState = {
    incidents: new Map<string, FakeIncident>([
      [
        "Q1INCIDENT",
        {
          id: "Q1INCIDENT",
          incident_number: 1024,
          title: "Primary Postgres connection pool exhausted",
          description: "Active connections hit 100% on prod-db-1",
          status: "triggered",
          urgency: "high",
          created_at: "2026-12-09T18:00:00Z",
          service: { id: "PSVC1", summary: "Checkout API" },
          escalation_policy: { id: "PPOL1", summary: "Core SRE" },
          priority: { summary: "P1" },
          assignments: [{ assignee: { id: "PUSR1", summary: "Alice OnCall" } }],
          html_url: "https://example.pagerduty.com/incidents/Q1INCIDENT",
        },
      ],
      [
        "Q2OTHER",
        {
          id: "Q2OTHER",
          incident_number: 1025,
          title: "Elevated 5xx on search worker",
          description: "Error rate 4.2%",
          status: "triggered",
          urgency: "low",
          created_at: "2026-12-09T18:05:00Z",
          service: { id: "PSVC2", summary: "Search Worker" },
          escalation_policy: { id: "PPOL1", summary: "Core SRE" },
          priority: { summary: "P3" },
          assignments: [],
          html_url: "https://example.pagerduty.com/incidents/Q2OTHER",
        },
      ],
    ]),
    notes: new Map<string, FakeNote[]>([["Q1INCIDENT", []]]),
    requests: [],
    failNextGetWith500: false,
  };

  let noteSeq = 0;

  const server: Server = createServer((req: IncomingMessage, res: ServerResponse) => {
    void (async () => {
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const rawBody = Buffer.concat(chunks).toString("utf8");
      const parsedBody =
        rawBody.length > 0 ? (JSON.parse(rawBody) as Record<string, unknown>) : null;
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      const method = req.method ?? "GET";

      const auth = req.headers.authorization;
      const accept = req.headers.accept;
      if (auth !== `Token token=${expectedToken}`) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: { message: "Invalid API key" } }));
        return;
      }
      if (accept !== "application/vnd.pagerduty+json;version=2") {
        res.writeHead(406, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: { message: "Missing v2 Accept header" } }));
        return;
      }

      const fromHeader = typeof req.headers.from === "string" ? req.headers.from : null;
      const idempotencyKey =
        typeof req.headers["idempotency-key"] === "string" ? req.headers["idempotency-key"] : null;
      state.requests.push({
        method,
        path: `${url.pathname}${url.search}`,
        from: fromHeader,
        idempotencyKey,
        body: parsedBody,
      });

      if (method === "GET" && state.failNextGetWith500) {
        state.failNextGetWith500 = false;
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            error: { message: "postgres://pd_internal:supersecret@10.0.0.5:5432/pd crashed" },
          }),
        );
        return;
      }

      if (method === "GET" && url.pathname === "/incidents") {
        const statuses = url.searchParams.getAll("statuses[]");
        const urgencies = url.searchParams.getAll("urgencies[]");
        const list = [...state.incidents.values()].filter((inc) => {
          if (statuses.length > 0 && !statuses.includes(inc.status)) return false;
          if (urgencies.length > 0 && !urgencies.includes(inc.urgency)) return false;
          return true;
        });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ incidents: list, limit: 25, offset: 0, more: false }));
        return;
      }

      if (method === "GET" && url.pathname === "/services") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            services: [
              {
                id: "PSVC1",
                name: "Checkout API",
                status: "critical",
                escalation_policy: { id: "PPOL1" },
                html_url: "https://example.pagerduty.com/services/PSVC1",
              },
            ],
            limit: 25,
            offset: 0,
            more: false,
          }),
        );
        return;
      }

      if (method === "GET" && url.pathname === "/oncalls") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            oncalls: [
              {
                user: { id: "PUSR1", summary: "Alice OnCall" },
                escalation_level: 1,
                escalation_policy: { id: "PPOL1", summary: "Core SRE" },
                schedule: { summary: "Primary SRE" },
                start: "2026-12-09T00:00:00Z",
                end: "2026-12-10T00:00:00Z",
              },
              {
                user: { id: "PUSR2", summary: "Bob Secondary" },
                escalation_level: 2,
                escalation_policy: { id: "PPOL1", summary: "Core SRE" },
                schedule: { summary: "Secondary SRE" },
                start: "2026-12-09T00:00:00Z",
                end: "2026-12-10T00:00:00Z",
              },
            ],
            limit: 25,
            offset: 0,
            more: false,
          }),
        );
        return;
      }

      const incidentMatch = /^\/incidents\/([^/]+)$/.exec(url.pathname);
      if (incidentMatch) {
        const id = incidentMatch[1] ?? "";
        const existing = state.incidents.get(id);
        if (!existing) {
          res.writeHead(404, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: { message: "Incident Not Found" } }));
          return;
        }
        if (method === "GET") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ incident: existing }));
          return;
        }
        if (method === "PUT") {
          if (!fromHeader) {
            res.writeHead(400, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: { message: "Requester email is required" } }));
            return;
          }
          const patch = (parsedBody?.["incident"] ?? {}) as Record<string, unknown>;
          if (patch["status"] === "acknowledged" || patch["status"] === "resolved") {
            existing.status = patch["status"];
          }
          if (patch["urgency"] === "high" || patch["urgency"] === "low") {
            existing.urgency = patch["urgency"];
          }
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ incident: existing }));
          return;
        }
      }

      const notesMatch = /^\/incidents\/([^/]+)\/notes$/.exec(url.pathname);
      if (notesMatch) {
        const id = notesMatch[1] ?? "";
        if (!state.incidents.has(id)) {
          res.writeHead(404, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: { message: "Incident Not Found" } }));
          return;
        }
        if (method === "GET") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ notes: state.notes.get(id) ?? [] }));
          return;
        }
        if (method === "POST") {
          if (!fromHeader) {
            res.writeHead(400, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: { message: "Requester email is required" } }));
            return;
          }
          const noteInput = (parsedBody?.["note"] ?? {}) as Record<string, unknown>;
          noteSeq += 1;
          const created: FakeNote = {
            id: `PNOTE_${noteSeq}`,
            content: typeof noteInput["content"] === "string" ? noteInput["content"] : "",
            created_at: "2026-12-09T18:10:00Z",
            user: { id: "PUSR1", summary: fromHeader },
          };
          const existingNotes = state.notes.get(id) ?? [];
          existingNotes.push(created);
          state.notes.set(id, existingNotes);
          res.writeHead(201, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ note: created }));
          return;
        }
      }

      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: { message: "Unknown endpoint" } }));
    })();
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address() as AddressInfo;
      resolve({
        baseUrl: `http://127.0.0.1:${addr.port}`,
        state,
        close: () =>
          new Promise<void>((res, rej) => {
            server.closeAllConnections();
            server.close((err) => (err ? rej(err) : res()));
          }),
      });
    });
  });
}

async function mcpPost(
  baseUrl: string,
  token: string,
  payload: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const method = typeof payload["method"] === "string" ? payload["method"] : undefined;
  const params = payload["params"] as Record<string, unknown> | undefined;
  const headers: Record<string, string> = {
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
    Accept: "application/json",
    "MCP-Protocol-Version": "2026-07-28",
  };
  if (method) {
    headers["Mcp-Method"] = method;
  }
  if (method === "tools/call" || method === "events/poll") {
    if (typeof params?.["name"] === "string") {
      headers["Mcp-Name"] = params["name"];
    }
  } else if (method === "tasks/get" || method === "tasks/update" || method === "tasks/cancel") {
    if (typeof params?.["taskId"] === "string") {
      headers["Mcp-Name"] = params["taskId"];
    }
  }

  const res = await fetch(`${baseUrl}/mcp`, {
    method: "POST",
    headers,
    body: JSON.stringify(payload),
  });
  const body = (await res.json()) as Record<string, unknown>;
  return { status: res.status, body };
}

void test("PagerDuty MCP server runs direct tools, elicit triage, signed webhooks, event polling, and tenant isolation", async () => {
  const pdToken = "pd-test-token-123";
  const secretOld = "whsec-old-secret";
  const secretNew = "whsec-rotated-secret";

  const fakePd = await startFakePagerDutyApi(pdToken);
  let nowMs = Date.UTC(2026, 11, 9, 18, 0, 0);

  const callers = new Map<string, Caller>([
    ["token-writer", { subject: "oncall@example.com", tenant: "acct_alpha" }],
    ["token-viewer", { subject: "viewer@example.com", tenant: "acct_alpha" }],
    ["token-beta", { subject: "other@beta.example.com", tenant: "acct_beta" }],
  ]);

  const app = await createPagerDutyApp({
    pagerduty: {
      apiToken: pdToken,
      baseUrl: fakePd.baseUrl,
    },
    canWrite: (caller) => caller.subject === "oncall@example.com",
    webhookSecrets: [secretOld, secretNew],
    defaultWebhookScope: { tenant: "acct_alpha" },
    resolveWebhookScope(request): EventScope {
      const tenant = request.headers.get("x-test-tenant") ?? "acct_alpha";
      return { tenant };
    },
    now: () => nowMs,
    authenticate(request) {
      const auth = request.headers.get("authorization");
      if (!auth?.startsWith("Bearer ")) return null;
      return callers.get(auth.slice(7)) ?? null;
    },
  });

  const bridge = createNodeHttpBridge(app.fetchHandler);
  await new Promise<void>((resolve) => bridge.listen(0, "127.0.0.1", resolve));
  const addr = bridge.address() as AddressInfo;
  const appUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const discover = await mcpPost(appUrl, "token-writer", {
      jsonrpc: "2.0",
      id: 1,
      method: "server/discover",
    });
    assert.equal(discover.status, 200);
    const discoverResult = discover.body["result"] as Record<string, unknown>;
    const caps = discoverResult["capabilities"] as Record<string, unknown>;
    const extensions = caps["extensions"] as Record<string, unknown>;
    assert.ok("io.modelcontextprotocol/tasks" in extensions);
    assert.ok("io.modelcontextprotocol/events" in extensions);

    const toolsList = await mcpPost(appUrl, "token-writer", {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/list",
    });
    const tools = ((toolsList.body["result"] as Record<string, unknown>)["tools"] ?? []) as Array<{
      name: string;
      inputSchema: unknown;
    }>;
    // Direct tools inherit their capability's input schema.
    const toolSchema = (name: string) => tools.find((t) => t.name === name)?.inputSchema;
    assert.deepEqual(toolSchema("get_incident"), incidentIdInput);
    assert.deepEqual(toolSchema("list_services"), listServicesInput);
    assert.deepEqual(
      tools.map((t) => t.name),
      [
        "add_incident_note",
        "get_incident",
        "list_incidents",
        "list_oncalls",
        "list_services",
        "triage_incident",
        "watch_incident_resolution",
      ],
    );

    const listRes = await mcpPost(appUrl, "token-writer", {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "list_incidents", arguments: { urgencies: ["high"] } },
    });
    assert.equal(listRes.status, 200);
    const listed = (listRes.body["result"] as Record<string, unknown>)[
      "structuredContent"
    ] as Record<string, unknown>;
    const incidents = listed["incidents"] as Array<Record<string, unknown>>;
    assert.equal(incidents.length, 1);
    assert.equal(incidents[0]?.["id"], "Q1INCIDENT");

    const servicesRes = await mcpPost(appUrl, "token-writer", {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "list_services", arguments: {} },
    });
    const services = (
      (servicesRes.body["result"] as Record<string, unknown>)["structuredContent"] as Record<
        string,
        unknown
      >
    )["services"] as Array<Record<string, unknown>>;
    assert.equal(services[0]?.["id"], "PSVC1");

    const reqCountBeforeDenied = fakePd.state.requests.length;
    const deniedNote = await mcpPost(appUrl, "token-viewer", {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: {
        name: "add_incident_note",
        arguments: { incidentId: "Q1INCIDENT", content: "unauthorized write" },
      },
    });
    assert.equal(deniedNote.status, 200);
    const deniedResult = deniedNote.body["result"] as Record<string, unknown>;
    assert.equal(deniedResult["isError"], true);
    assert.equal(fakePd.state.requests.length, reqCountBeforeDenied);

    const triageBoot = await mcpPost(appUrl, "token-writer", {
      jsonrpc: "2.0",
      id: 6,
      method: "events/poll",
      params: { name: "pagerduty.triage.completed" },
    });
    const triageCursorRaw = (triageBoot.body["result"] as Record<string, unknown>)["cursor"];
    assert.equal(typeof triageCursorRaw, "string");
    const triageCursor = triageCursorRaw as string;

    const triggeredBoot = await mcpPost(appUrl, "token-writer", {
      jsonrpc: "2.0",
      id: 7,
      method: "events/poll",
      params: { name: "pagerduty.incident.triggered", arguments: { urgency: "high" } },
    });
    const triggeredCursorRaw = (triggeredBoot.body["result"] as Record<string, unknown>)["cursor"];
    assert.equal(typeof triggeredCursorRaw, "string");
    const triggeredCursor = triggeredCursorRaw as string;

    const triageStart = await mcpPost(appUrl, "token-writer", {
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: {
        name: "triage_incident",
        arguments: { incidentId: "Q1INCIDENT" },
        _meta: {
          "io.modelcontextprotocol/clientCapabilities": {
            elicitation: {},
            extensions: { "io.modelcontextprotocol/tasks": {} },
          },
        },
      },
    });
    assert.equal(triageStart.status, 200);
    const triageStartResult = triageStart.body["result"] as Record<string, unknown>;
    assert.equal(triageStartResult["resultType"], "task");
    assert.equal(triageStartResult["status"], "input_required");
    const triageTaskId = triageStartResult["taskId"] as string;

    const triageGet = await mcpPost(appUrl, "token-writer", {
      jsonrpc: "2.0",
      id: 85,
      method: "tasks/get",
      params: { taskId: triageTaskId },
    });
    const triageGetResult = triageGet.body["result"] as Record<string, unknown>;
    const inputRequests = triageGetResult["inputRequests"] as Record<
      string,
      { method: string; params: Record<string, unknown> }
    >;
    const [elicitKey, elicitReq] = Object.entries(inputRequests)[0] ?? [];
    assert.ok(elicitKey);
    assert.equal(elicitReq?.method, "elicitation/create");
    assert.match(String(elicitReq?.params["message"]), /Alice OnCall/);
    assert.match(
      String(elicitReq?.params["message"]),
      /Primary Postgres connection pool exhausted/,
    );

    const triageResume = await mcpPost(appUrl, "token-writer", {
      jsonrpc: "2.0",
      id: 9,
      method: "tasks/update",
      params: {
        taskId: triageTaskId,
        inputResponses: {
          [elicitKey]: {
            action: "accept",
            content: {
              action: "acknowledge",
              note: "Mitigating pool leak on prod-db-1",
            },
          },
        },
      },
    });
    assert.equal(triageResume.status, 200);

    const triageDone = await mcpPost(appUrl, "token-writer", {
      jsonrpc: "2.0",
      id: 10,
      method: "tasks/get",
      params: { taskId: triageTaskId },
    });
    const doneTask = triageDone.body["result"] as Record<string, unknown>;
    assert.equal(doneTask["status"], "completed");
    const triageOut = (doneTask["result"] as Record<string, unknown>)[
      "structuredContent"
    ] as Record<string, unknown>;
    assert.equal(triageOut["outcome"], "applied");
    assert.equal(triageOut["action"], "acknowledge");
    assert.equal(fakePd.state.incidents.get("Q1INCIDENT")?.status, "acknowledged");
    assert.equal(fakePd.state.notes.get("Q1INCIDENT")?.length, 1);

    const putReq = fakePd.state.requests.find(
      (r) => r.method === "PUT" && r.path === "/incidents/Q1INCIDENT",
    );
    assert.equal(putReq?.from, "oncall@example.com");
    assert.ok(putReq?.idempotencyKey?.startsWith(`${triageTaskId}:`));

    const triagePoll = await mcpPost(appUrl, "token-writer", {
      jsonrpc: "2.0",
      id: 11,
      method: "events/poll",
      params: { name: "pagerduty.triage.completed", cursor: triageCursor },
    });
    const polledTriage = ((triagePoll.body["result"] as Record<string, unknown>)["events"] ??
      []) as Array<Record<string, unknown>>;
    assert.equal(polledTriage.length, 1);
    const triageEventData = polledTriage[0]?.["data"] as Record<string, unknown> | undefined;
    assert.equal(triageEventData?.["action"], "acknowledge");

    const watchStart = await mcpPost(appUrl, "token-writer", {
      jsonrpc: "2.0",
      id: 12,
      method: "tools/call",
      params: {
        name: "watch_incident_resolution",
        arguments: { incidentId: "Q1INCIDENT", requestPostmortemNote: true },
        _meta: {
          "io.modelcontextprotocol/clientCapabilities": {
            elicitation: {},
            extensions: { "io.modelcontextprotocol/tasks": {} },
          },
        },
      },
    });
    const watchStartResult = watchStart.body["result"] as Record<string, unknown>;
    assert.equal(watchStartResult["resultType"], "task");
    assert.equal(watchStartResult["status"], "working");
    const watchTaskId = watchStartResult["taskId"] as string;

    const triggeredPayload = JSON.stringify({
      event: {
        id: "EVT_TRIG_1",
        event_type: "incident.triggered",
        resource_type: "incident",
        occurred_at: "2026-12-09T18:12:00Z",
        data: {
          id: "Q2OTHER",
          number: 1025,
          title: "High latency on checkout",
          status: "triggered",
          urgency: "high",
          service: { id: "PSVC1", summary: "Checkout API" },
        },
      },
    });
    const trigRes = await fetch(`${appUrl}/webhooks/pagerduty`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-PagerDuty-Signature": signPagerDutyWebhook(triggeredPayload, secretOld),
      },
      body: triggeredPayload,
    });
    assert.equal(trigRes.status, 200);
    const trigJson = (await trigRes.json()) as Record<string, unknown>;
    assert.deepEqual(trigJson["resumedTaskIds"], []);

    const trigPoll = await mcpPost(appUrl, "token-writer", {
      jsonrpc: "2.0",
      id: 13,
      method: "events/poll",
      params: {
        name: "pagerduty.incident.triggered",
        arguments: { urgency: "high" },
        cursor: triggeredCursor,
      },
    });
    const trigEvents = ((trigPoll.body["result"] as Record<string, unknown>)["events"] ??
      []) as Array<Record<string, unknown>>;
    assert.equal(trigEvents.length, 1);
    const trigEventData = trigEvents[0]?.["data"] as Record<string, unknown> | undefined;
    assert.equal(trigEventData?.["incidentId"], "Q2OTHER");

    const betaResolvedPayload = JSON.stringify({
      event: {
        id: "EVT_RES_BETA",
        event_type: "incident.resolved",
        resource_type: "incident",
        occurred_at: "2026-12-09T18:15:00Z",
        data: {
          id: "Q1INCIDENT",
          number: 1024,
          title: "Different tenant incident",
          status: "resolved",
          urgency: "high",
          service: { id: "PSVC1", summary: "Checkout API" },
        },
      },
    });
    const betaRes = await fetch(`${appUrl}/webhooks/pagerduty`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Test-Tenant": "acct_beta",
        "X-PagerDuty-Signature": signPagerDutyWebhook(betaResolvedPayload, secretNew),
      },
      body: betaResolvedPayload,
    });
    assert.equal(betaRes.status, 200);
    assert.deepEqual(((await betaRes.json()) as Record<string, unknown>)["resumedTaskIds"], []);

    const q1 = fakePd.state.incidents.get("Q1INCIDENT");
    assert.ok(q1);
    q1.status = "resolved";
    nowMs += 60_000;

    const alphaResolvedPayload = JSON.stringify({
      event: {
        id: "EVT_RES_ALPHA_1",
        event_type: "incident.resolved",
        resource_type: "incident",
        occurred_at: "2026-12-09T18:20:00Z",
        data: {
          id: "Q1INCIDENT",
          number: 1024,
          title: "Primary Postgres connection pool exhausted",
          status: "resolved",
          urgency: "high",
          service: { id: "PSVC1", summary: "Checkout API" },
        },
      },
    });
    const rotatedHeader = `v1=${"0".repeat(64)}, ${signPagerDutyWebhook(alphaResolvedPayload, secretNew)}`;
    const alphaRes = await fetch(`${appUrl}/webhooks/pagerduty`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-PagerDuty-Signature": rotatedHeader,
      },
      body: alphaResolvedPayload,
    });
    assert.equal(alphaRes.status, 200);
    const alphaJson = (await alphaRes.json()) as Record<string, unknown>;
    assert.deepEqual(alphaJson["resumedTaskIds"], [watchTaskId]);

    const dupRes = await fetch(`${appUrl}/webhooks/pagerduty`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-PagerDuty-Signature": signPagerDutyWebhook(alphaResolvedPayload, secretNew),
      },
      body: alphaResolvedPayload,
    });
    assert.equal(dupRes.status, 200);
    const dupJson = (await dupRes.json()) as Record<string, unknown>;
    assert.equal(dupJson["duplicate"], true);
    assert.equal(dupJson["eventId"], alphaJson["eventId"]);
    assert.deepEqual(dupJson["resumedTaskIds"], []);

    const watchMid = await mcpPost(appUrl, "token-writer", {
      jsonrpc: "2.0",
      id: 14,
      method: "tasks/get",
      params: { taskId: watchTaskId },
    });
    const watchMidTask = watchMid.body["result"] as Record<string, unknown>;
    assert.equal(watchMidTask["status"], "input_required");
    const pmInputs = watchMidTask["inputRequests"] as Record<string, Record<string, unknown>>;
    const [pmKey] = Object.keys(pmInputs);
    assert.ok(pmKey);

    await mcpPost(appUrl, "token-writer", {
      jsonrpc: "2.0",
      id: 15,
      method: "tasks/update",
      params: {
        taskId: watchTaskId,
        inputResponses: {
          [pmKey]: {
            action: "accept",
            content: {
              summary: "Increased pgbouncer pool size and fixed leaked transaction",
              postToPagerDuty: true,
            },
          },
        },
      },
    });

    const watchFinal = await mcpPost(appUrl, "token-writer", {
      jsonrpc: "2.0",
      id: 16,
      method: "tasks/get",
      params: { taskId: watchTaskId },
    });
    const finalTask = watchFinal.body["result"] as Record<string, unknown>;
    assert.equal(finalTask["status"], "completed");
    const finalOut = (finalTask["result"] as Record<string, unknown>)[
      "structuredContent"
    ] as Record<string, unknown>;
    assert.equal(finalOut["outcome"], "resolved");
    assert.equal(fakePd.state.notes.get("Q1INCIDENT")?.length, 2);
    assert.match(
      fakePd.state.notes.get("Q1INCIDENT")?.[1]?.content ?? "",
      /^Postmortem: Increased/,
    );

    const q2Triage = await mcpPost(appUrl, "token-writer", {
      jsonrpc: "2.0",
      id: 17,
      method: "tools/call",
      params: {
        name: "triage_incident",
        arguments: { incidentId: "Q2OTHER" },
        _meta: {
          "io.modelcontextprotocol/clientCapabilities": {
            elicitation: {},
            extensions: { "io.modelcontextprotocol/tasks": {} },
          },
        },
      },
    });
    const q2StartResult = q2Triage.body["result"] as Record<string, unknown>;
    assert.equal(q2StartResult["resultType"], "task");
    const q2TaskId = q2StartResult["taskId"] as string;
    const q2Get = await mcpPost(appUrl, "token-writer", {
      jsonrpc: "2.0",
      id: 175,
      method: "tasks/get",
      params: { taskId: q2TaskId },
    });
    const q2GetResult = q2Get.body["result"] as Record<string, unknown>;
    const [q2Key] = Object.keys(q2GetResult["inputRequests"] as Record<string, unknown>);
    assert.ok(q2Key);
    await mcpPost(appUrl, "token-writer", {
      jsonrpc: "2.0",
      id: 18,
      method: "tasks/update",
      params: {
        taskId: q2TaskId,
        inputResponses: { [q2Key]: { action: "decline" } },
      },
    });
    const q2Done = await mcpPost(appUrl, "token-writer", {
      jsonrpc: "2.0",
      id: 19,
      method: "tasks/get",
      params: { taskId: q2TaskId },
    });
    assert.equal((q2Done.body["result"] as Record<string, unknown>)["status"], "completed");
    assert.equal(
      (
        ((q2Done.body["result"] as Record<string, unknown>)["result"] as Record<string, unknown>)[
          "structuredContent"
        ] as Record<string, unknown>
      )["outcome"],
      "declined",
    );
    assert.equal(fakePd.state.incidents.get("Q2OTHER")?.status, "triggered");
  } finally {
    bridge.closeAllConnections();
    await new Promise<void>((res, rej) => bridge.close((err) => (err ? rej(err) : res())));
    await fakePd.close();
  }
});

void test("PagerDuty server enforces webhook signatures, path validation, error redaction, and routing", async () => {
  const pdToken = "pd-sec-token";
  const whSecret = "whsec-sec-test";
  const fakePd = await startFakePagerDutyApi(pdToken);

  const app = await createPagerDutyApp({
    pagerduty: { apiToken: pdToken, baseUrl: fakePd.baseUrl },
    enableWriteTools: false,
    webhookSecrets: [whSecret],
    defaultWebhookScope: { tenant: "acct_sec" },
    authenticate(request) {
      return request.headers.get("authorization") === "Bearer ok"
        ? { subject: "sec@example.com", tenant: "acct_sec" }
        : null;
    },
  });

  try {
    const health = await app.fetchHandler(new Request("https://pd.local/healthz"));
    assert.equal(health.status, 200);
    const missing = await app.fetchHandler(new Request("https://pd.local/unknown"));
    assert.equal(missing.status, 404);

    const whGet = await app.fetchHandler(
      new Request("https://pd.local/webhooks/pagerduty", { method: "GET" }),
    );
    assert.equal(whGet.status, 405);

    const sampleBody = JSON.stringify({
      event: { id: "E1", event_type: "pagey.ping", data: {} },
    });
    const whUnsigned = await app.fetchHandler(
      new Request("https://pd.local/webhooks/pagerduty", { method: "POST", body: sampleBody }),
    );
    assert.equal(whUnsigned.status, 401);

    const whBadSig = await app.fetchHandler(
      new Request("https://pd.local/webhooks/pagerduty", {
        method: "POST",
        headers: { "X-PagerDuty-Signature": signPagerDutyWebhook(sampleBody, "wrong-secret") },
        body: sampleBody,
      }),
    );
    assert.equal(whBadSig.status, 401);

    const whPing = await app.fetchHandler(
      new Request("https://pd.local/webhooks/pagerduty", {
        method: "POST",
        headers: { "X-PagerDuty-Signature": signPagerDutyWebhook(sampleBody, whSecret) },
        body: sampleBody,
      }),
    );
    assert.equal(whPing.status, 202);
    assert.equal(((await whPing.json()) as Record<string, unknown>)["ignored"], true);

    const longIdBody = JSON.stringify({
      event: {
        id: "E".repeat(256),
        event_type: "incident.triggered",
        data: { id: "Q1INCIDENT", title: "too-long delivery id" },
      },
    });
    const whLongId = await app.fetchHandler(
      new Request("https://pd.local/webhooks/pagerduty", {
        method: "POST",
        headers: { "X-PagerDuty-Signature": signPagerDutyWebhook(longIdBody, whSecret) },
        body: longIdBody,
      }),
    );
    assert.equal(whLongId.status, 400);
    assert.equal(((await whLongId.json()) as Record<string, unknown>)["code"], "invalid_key");

    const smallWebhook = createPagerDutyWebhookHandler(app.leary, {
      signingSecrets: [whSecret],
      defaultScope: { tenant: "acct_sec" },
      maxBodyBytes: 32,
    });
    const whTooLarge = await smallWebhook(
      new Request("https://pd.local/webhooks/pagerduty", {
        method: "POST",
        headers: { "X-PagerDuty-Signature": signPagerDutyWebhook(sampleBody, whSecret) },
        body: sampleBody,
      }),
    );
    assert.equal(whTooLarge.status, 413);

    const bootAnnot = await app.fetchHandler(
      new Request("https://pd.local/mcp", {
        method: "POST",
        headers: {
          Authorization: "Bearer ok",
          "Content-Type": "application/json",
          "MCP-Protocol-Version": "2026-07-28",
          "Mcp-Method": "events/poll",
          "Mcp-Name": "pagerduty.incident.annotated",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "events/poll",
          params: { name: "pagerduty.incident.annotated" },
        }),
      }),
    );
    const annotCursor = String(
      (((await bootAnnot.json()) as Record<string, unknown>)["result"] as Record<string, unknown>)[
        "cursor"
      ],
    );

    const annotatedBody = JSON.stringify({
      event: {
        id: "EVT_NOTE_1",
        event_type: "incident.annotated",
        occurred_at: "2026-12-09T18:30:00Z",
        data: {
          id: "PNOTE99",
          content: "Rolled back deploy v42",
          incident: { id: "Q1INCIDENT", summary: "DB pool exhausted" },
        },
      },
    });
    const annotRes = await app.fetchHandler(
      new Request("https://pd.local/webhooks/pagerduty", {
        method: "POST",
        headers: { "X-PagerDuty-Signature": signPagerDutyWebhook(annotatedBody, whSecret) },
        body: annotatedBody,
      }),
    );
    assert.equal(annotRes.status, 200);

    const pollAnnot = await app.fetchHandler(
      new Request("https://pd.local/mcp", {
        method: "POST",
        headers: {
          Authorization: "Bearer ok",
          "Content-Type": "application/json",
          "MCP-Protocol-Version": "2026-07-28",
          "Mcp-Method": "events/poll",
          "Mcp-Name": "pagerduty.incident.annotated",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "events/poll",
          params: {
            name: "pagerduty.incident.annotated",
            arguments: { incidentId: "Q1INCIDENT" },
            cursor: annotCursor,
          },
        }),
      }),
    );
    const annotEvents = (
      ((await pollAnnot.json()) as Record<string, unknown>)["result"] as Record<string, unknown>
    )["events"] as Array<Record<string, unknown>>;
    assert.equal(annotEvents.length, 1);
    const annotData = annotEvents[0]?.["data"] as Record<string, unknown> | undefined;
    assert.equal(annotData?.["content"], "Rolled back deploy v42");

    const beforeCount = fakePd.state.requests.length;
    const traversal = await app.fetchHandler(
      new Request("https://pd.local/mcp", {
        method: "POST",
        headers: {
          Authorization: "Bearer ok",
          "Content-Type": "application/json",
          "MCP-Protocol-Version": "2026-07-28",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "get_incident", arguments: { incidentId: "../users" } },
        }),
      }),
    );
    const travJson = (await traversal.json()) as Record<string, unknown>;
    const travRes = travJson["result"] as Record<string, unknown>;
    assert.equal(travRes["isError"], true);
    assert.equal(fakePd.state.requests.length, beforeCount);

    fakePd.state.failNextGetWith500 = true;
    const upstream500 = await app.fetchHandler(
      new Request("https://pd.local/mcp", {
        method: "POST",
        headers: {
          Authorization: "Bearer ok",
          "Content-Type": "application/json",
          "MCP-Protocol-Version": "2026-07-28",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: { name: "list_incidents", arguments: {} },
        }),
      }),
    );
    const raw500 = await upstream500.text();
    assert.ok(!raw500.includes("supersecret"));
    assert.ok(!raw500.includes("10.0.0.5"));
    assert.ok(raw500.includes("capability failed"));

    const notFound = await app.fetchHandler(
      new Request("https://pd.local/mcp", {
        method: "POST",
        headers: {
          Authorization: "Bearer ok",
          "Content-Type": "application/json",
          "MCP-Protocol-Version": "2026-07-28",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 5,
          method: "tools/call",
          params: { name: "get_incident", arguments: { incidentId: "MISSING999" } },
        }),
      }),
    );
    const nfText = await notFound.text();
    assert.ok(nfText.includes("pagerduty resource not found"));
  } finally {
    await fakePd.close();
  }
});
