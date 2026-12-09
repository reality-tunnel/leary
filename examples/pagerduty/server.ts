import { timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { fileURLToPath } from "node:url";
import {
  createHttpHandler,
  createLeary,
  LearyError,
  type Caller,
  type EventScope,
  type HttpHandlerOptions,
  type LearyInstance,
  type LearyStore,
} from "@realitytunnel/leary";
import { PagerDutyClient, type PagerDutyClientOptions } from "./pagerduty-client.js";
import {
  createPagerDutyWebhookHandler,
  type PagerDutyWebhookOptions,
  type ParsedWebhook,
} from "./webhooks.js";

const TRIAGE_INCIDENT_WORKFLOW = `
const incident = await leary.call("pd_get_incident", { incidentId: input.incidentId });
if (incident.status === "resolved") {
  return { outcome: "already_resolved", incident };
}

let oncalls = [];
if (incident.escalationPolicyId) {
  const oncallRes = await leary.call("pd_list_oncalls", {
    escalationPolicyIds: [incident.escalationPolicyId],
    limit: 5,
  });
  oncalls = oncallRes.oncalls || [];
}

const responderNames = oncalls.map((o) => o.userName + " (L" + (o.escalationLevel || 1) + ")").join(", ");
const summaryLine =
  "Incident " +
  incident.id +
  " [" +
  incident.urgency +
  "/" +
  incident.status +
  "]: " +
  incident.title +
  (incident.serviceName ? " on " + incident.serviceName : "") +
  (responderNames ? ". On-call: " + responderNames : "");

const decision = await leary.elicit(summaryLine + ". Choose triage action:", {
  type: "object",
  properties: {
    action: {
      type: "string",
      title: "Triage action",
      oneOf: [
        { const: "acknowledge", title: "Acknowledge incident" },
        { const: "resolve", title: "Resolve incident" },
        { const: "escalate", title: "Escalate to next level" },
        { const: "note_only", title: "Add note only (no status change)" },
      ],
    },
    note: {
      type: "string",
      title: "Optional triage note",
    },
    escalationLevel: {
      type: "integer",
      title: "Target escalation level (used for escalate)",
      minimum: 1,
      maximum: 10,
    },
  },
  required: ["action"],
  additionalProperties: false,
});

if (decision.action !== "accept") {
  return {
    outcome: decision.action === "decline" ? "declined" : "cancelled",
    incidentId: incident.id,
    status: incident.status,
  };
}

const content = decision.content || {};
const action = content.action;
const noteText = typeof content.note === "string" ? content.note.trim() : "";

let updated = incident;
if (action === "acknowledge") {
  updated = await leary.call("pd_update_incident", {
    incidentId: incident.id,
    status: "acknowledged",
  });
} else if (action === "resolve") {
  const patch = { incidentId: incident.id, status: "resolved" };
  if (noteText.length > 0) {
    patch.resolution = noteText;
  }
  updated = await leary.call("pd_update_incident", patch);
} else if (action === "escalate") {
  const level = typeof content.escalationLevel === "number" ? content.escalationLevel : 2;
  updated = await leary.call("pd_update_incident", {
    incidentId: incident.id,
    escalationLevel: level,
  });
}

let postedNote = null;
if (noteText.length > 0) {
  postedNote = await leary.call("pd_add_incident_note", {
    incidentId: incident.id,
    content: noteText,
  });
}

const emitted = await leary.emitEvent("pagerduty.triage.completed", {
  incidentId: incident.id,
  action,
  status: updated.status,
  serviceId: updated.serviceId,
  noteAdded: postedNote !== null,
});

return {
  outcome: "applied",
  action,
  incident: updated,
  note: postedNote,
  triageEventId: emitted.eventId,
};
`;

const WATCH_INCIDENT_RESOLUTION_WORKFLOW = `
const initial = await leary.call("pd_get_incident", { incidentId: input.incidentId });
if (initial.status === "resolved") {
  return { outcome: "already_resolved", incident: initial };
}

const resolvedEvent = await leary.waitEvent("pagerduty.incident.resolved", {
  incidentId: initial.id,
});

const finalIncident = await leary.call("pd_get_incident", { incidentId: initial.id });
let postmortemNote = null;

if (input.requestPostmortemNote === true) {
  const review = await leary.elicit(
    "Incident " +
      finalIncident.id +
      " (" +
      finalIncident.title +
      ") is resolved. Capture a brief postmortem summary?",
    {
      type: "object",
      properties: {
        summary: {
          type: "string",
          title: "Postmortem summary",
        },
        postToPagerDuty: {
          type: "boolean",
          title: "Post summary as PagerDuty incident note",
        },
      },
      required: ["summary", "postToPagerDuty"],
      additionalProperties: false,
    },
  );
  if (
    review.action === "accept" &&
    review.content &&
    review.content.postToPagerDuty === true &&
    typeof review.content.summary === "string" &&
    review.content.summary.trim().length > 0
  ) {
    postmortemNote = await leary.call("pd_add_incident_note", {
      incidentId: finalIncident.id,
      content: "Postmortem: " + review.content.summary.trim(),
    });
  }
}

return {
  outcome: "resolved",
  incident: finalIncident,
  resolvedEventId: resolvedEvent.eventId,
  resolvedAt: resolvedEvent.timestamp,
  postmortemNote,
};
`;

export interface PagerDutyAppOptions {
  pagerduty: PagerDutyClientOptions;
  authenticate: HttpHandlerOptions["authenticate"];
  allowedOrigins?: readonly string[];
  wwwAuthenticate?: string;
  /** Default false; when false, mutating capabilities reject with LearyError. */
  enableWriteTools?: boolean;
  /** Optional per-caller write policy overriding `enableWriteTools`. */
  canWrite?: (caller: Caller) => boolean;
  /** Optional PagerDuty Webhooks v3 signing secrets (enables POST /webhooks/pagerduty). */
  webhookSecrets?: readonly string[];
  /** Default EventScope for incoming webhooks (defaults to `{ tenant: "default" }`). */
  defaultWebhookScope?: EventScope;
  /** Optional per-request scope router for multi-tenant webhook deployments. */
  resolveWebhookScope?: PagerDutyWebhookOptions["resolveScope"];
  store?: LearyStore;
  now?: () => number;
}

export interface PagerDutyApp {
  leary: LearyInstance;
  client: PagerDutyClient;
  mcpHandler: (request: Request) => Promise<Response>;
  webhookHandler: ((request: Request) => Promise<Response>) | null;
  fetchHandler: (request: Request) => Promise<Response>;
}

export async function createPagerDutyApp(options: PagerDutyAppOptions): Promise<PagerDutyApp> {
  const client = new PagerDutyClient(options.pagerduty);
  const canWrite = options.canWrite ?? (() => options.enableWriteTools === true);

  function assertWritable(caller: Caller): void {
    if (!canWrite(caller)) {
      throw new LearyError("PagerDuty write tools are disabled for this caller");
    }
  }

  const leary = await createLeary({
    name: "pagerduty-leary",
    version: "0.1.0",
    instructions:
      "PagerDuty incident response MCP server powered by Leary. Use triage_incident for human-confirmed status changes, watch_incident_resolution to wait on PagerDuty webhooks, and events/poll to monitor incident streams.",
    ...(options.store !== undefined ? { store: options.store } : {}),
    ...(options.now !== undefined ? { now: options.now } : {}),
    capabilities: [
      {
        name: "pd_list_incidents",
        inputSchema: {
          type: "object",
          properties: {
            statuses: {
              type: "array",
              items: { type: "string", enum: ["triggered", "acknowledged", "resolved"] },
            },
            urgencies: {
              type: "array",
              items: { type: "string", enum: ["high", "low"] },
            },
            serviceIds: { type: "array", items: { type: "string" } },
            limit: { type: "integer", minimum: 1, maximum: 100 },
            offset: { type: "integer", minimum: 0 },
          },
          additionalProperties: false,
        },
        handler: (rawArgs, ctx) => {
          const args = asRecord(rawArgs);
          const statuses = readStringArray(args["statuses"]);
          const urgencies = readStringArray(args["urgencies"]);
          const serviceIds = readStringArray(args["serviceIds"]);
          return client.listIncidents(
            {
              ...(statuses !== undefined ? { statuses } : {}),
              ...(urgencies !== undefined ? { urgencies } : {}),
              ...(serviceIds !== undefined ? { serviceIds } : {}),
              ...(typeof args["limit"] === "number" ? { limit: args["limit"] } : {}),
              ...(typeof args["offset"] === "number" ? { offset: args["offset"] } : {}),
            },
            ctx.signal,
          );
        },
      },
      {
        name: "pd_get_incident",
        inputSchema: {
          type: "object",
          properties: { incidentId: { type: "string", minLength: 1 } },
          required: ["incidentId"],
          additionalProperties: false,
        },
        handler: (rawArgs, ctx) => {
          const args = asRecord(rawArgs);
          return client.getIncident(String(args["incidentId"]), ctx.signal);
        },
      },
      {
        name: "pd_list_services",
        workflowCallable: false,
        inputSchema: {
          type: "object",
          properties: {
            query: { type: "string" },
            limit: { type: "integer", minimum: 1, maximum: 100 },
            offset: { type: "integer", minimum: 0 },
          },
          additionalProperties: false,
        },
        handler: (rawArgs, ctx) => {
          const args = asRecord(rawArgs);
          return client.listServices(
            {
              ...(typeof args["query"] === "string" ? { query: args["query"] } : {}),
              ...(typeof args["limit"] === "number" ? { limit: args["limit"] } : {}),
              ...(typeof args["offset"] === "number" ? { offset: args["offset"] } : {}),
            },
            ctx.signal,
          );
        },
      },
      {
        name: "pd_list_oncalls",
        inputSchema: {
          type: "object",
          properties: {
            escalationPolicyIds: { type: "array", items: { type: "string" } },
            scheduleIds: { type: "array", items: { type: "string" } },
            limit: { type: "integer", minimum: 1, maximum: 100 },
            offset: { type: "integer", minimum: 0 },
          },
          additionalProperties: false,
        },
        handler: (rawArgs, ctx) => {
          const args = asRecord(rawArgs);
          const escalationPolicyIds = readStringArray(args["escalationPolicyIds"]);
          const scheduleIds = readStringArray(args["scheduleIds"]);
          return client.listOncalls(
            {
              ...(escalationPolicyIds !== undefined ? { escalationPolicyIds } : {}),
              ...(scheduleIds !== undefined ? { scheduleIds } : {}),
              ...(typeof args["limit"] === "number" ? { limit: args["limit"] } : {}),
              ...(typeof args["offset"] === "number" ? { offset: args["offset"] } : {}),
            },
            ctx.signal,
          );
        },
      },
      {
        name: "pd_update_incident",
        inputSchema: {
          type: "object",
          properties: {
            incidentId: { type: "string", minLength: 1 },
            status: { type: "string", enum: ["acknowledged", "resolved"] },
            escalationLevel: { type: "integer", minimum: 1, maximum: 10 },
            resolution: { type: "string" },
            urgency: { type: "string", enum: ["high", "low"] },
          },
          required: ["incidentId"],
          additionalProperties: false,
        },
        handler: (rawArgs, ctx) => {
          assertWritable(ctx.caller);
          const args = asRecord(rawArgs);
          const fromEmail = client.resolveFromEmail(ctx.caller.subject);
          return client.updateIncident(
            String(args["incidentId"]),
            {
              ...(args["status"] === "acknowledged" || args["status"] === "resolved"
                ? { status: args["status"] }
                : {}),
              ...(typeof args["escalationLevel"] === "number"
                ? { escalationLevel: args["escalationLevel"] }
                : {}),
              ...(typeof args["resolution"] === "string" ? { resolution: args["resolution"] } : {}),
              ...(args["urgency"] === "high" || args["urgency"] === "low"
                ? { urgency: args["urgency"] }
                : {}),
            },
            fromEmail,
            ctx.idempotencyKey,
            ctx.signal,
          );
        },
      },
      {
        name: "pd_add_incident_note",
        inputSchema: {
          type: "object",
          properties: {
            incidentId: { type: "string", minLength: 1 },
            content: { type: "string", minLength: 1, maxLength: 4000 },
          },
          required: ["incidentId", "content"],
          additionalProperties: false,
        },
        handler: (rawArgs, ctx) => {
          assertWritable(ctx.caller);
          const args = asRecord(rawArgs);
          const fromEmail = client.resolveFromEmail(ctx.caller.subject);
          return client.addIncidentNote(
            String(args["incidentId"]),
            String(args["content"]),
            fromEmail,
            ctx.idempotencyKey,
            ctx.signal,
          );
        },
      },
    ],
    tools: [
      {
        name: "list_incidents",
        description: "List PagerDuty incidents filtered by status, urgency, or service.",
        kind: "direct",
        capability: "pd_list_incidents",
        inputSchema: {
          type: "object",
          properties: {
            statuses: {
              type: "array",
              items: { type: "string", enum: ["triggered", "acknowledged", "resolved"] },
            },
            urgencies: {
              type: "array",
              items: { type: "string", enum: ["high", "low"] },
            },
            serviceIds: { type: "array", items: { type: "string" } },
            limit: { type: "integer", minimum: 1, maximum: 100 },
            offset: { type: "integer", minimum: 0 },
          },
          additionalProperties: false,
        },
      },
      {
        name: "get_incident",
        description: "Get PagerDuty incident details and notes by incident ID.",
        kind: "direct",
        capability: "pd_get_incident",
        inputSchema: {
          type: "object",
          properties: { incidentId: { type: "string", minLength: 1 } },
          required: ["incidentId"],
          additionalProperties: false,
        },
      },
      {
        name: "list_services",
        description: "List PagerDuty services to discover service IDs for filtering.",
        kind: "direct",
        capability: "pd_list_services",
        inputSchema: {
          type: "object",
          properties: {
            query: { type: "string" },
            limit: { type: "integer", minimum: 1, maximum: 100 },
            offset: { type: "integer", minimum: 0 },
          },
          additionalProperties: false,
        },
      },
      {
        name: "list_oncalls",
        description: "List current on-call responders for escalation policies or schedules.",
        kind: "direct",
        capability: "pd_list_oncalls",
        inputSchema: {
          type: "object",
          properties: {
            escalationPolicyIds: { type: "array", items: { type: "string" } },
            scheduleIds: { type: "array", items: { type: "string" } },
            limit: { type: "integer", minimum: 1, maximum: 100 },
            offset: { type: "integer", minimum: 0 },
          },
          additionalProperties: false,
        },
      },
      {
        name: "add_incident_note",
        description: "Post a note to a PagerDuty incident (requires write permission).",
        kind: "direct",
        capability: "pd_add_incident_note",
        inputSchema: {
          type: "object",
          properties: {
            incidentId: { type: "string", minLength: 1 },
            content: { type: "string", minLength: 1, maxLength: 4000 },
          },
          required: ["incidentId", "content"],
          additionalProperties: false,
        },
      },
      {
        name: "triage_incident",
        description:
          "Inspect an incident and its on-call responders, pause for human confirmation via elicitation, then apply the approved acknowledge/resolve/escalate/note action.",
        kind: "workflow",
        source: TRIAGE_INCIDENT_WORKFLOW,
        inputSchema: {
          type: "object",
          properties: { incidentId: { type: "string", minLength: 1 } },
          required: ["incidentId"],
          additionalProperties: false,
        },
      },
      {
        name: "watch_incident_resolution",
        description:
          "Wait durably for a PagerDuty incident.resolved webhook, then optionally elicit and attach a postmortem summary note.",
        kind: "workflow",
        source: WATCH_INCIDENT_RESOLUTION_WORKFLOW,
        inputSchema: {
          type: "object",
          properties: {
            incidentId: { type: "string", minLength: 1 },
            requestPostmortemNote: { type: "boolean" },
          },
          required: ["incidentId"],
          additionalProperties: false,
        },
      },
    ],
    events: [
      {
        name: "pagerduty.incident.triggered",
        description: "Fired when a PagerDuty incident is triggered (Webhook v3).",
        inputSchema: {
          type: "object",
          properties: {
            incidentId: { type: "string" },
            serviceId: { type: "string" },
            urgency: { type: "string", enum: ["high", "low"] },
          },
          additionalProperties: false,
        },
      },
      {
        name: "pagerduty.incident.acknowledged",
        description: "Fired when a PagerDuty incident is acknowledged.",
        inputSchema: {
          type: "object",
          properties: {
            incidentId: { type: "string" },
            serviceId: { type: "string" },
          },
          additionalProperties: false,
        },
      },
      {
        name: "pagerduty.incident.escalated",
        description: "Fired when a PagerDuty incident escalates.",
        inputSchema: {
          type: "object",
          properties: {
            incidentId: { type: "string" },
            serviceId: { type: "string" },
          },
          additionalProperties: false,
        },
      },
      {
        name: "pagerduty.incident.resolved",
        description: "Fired when a PagerDuty incident is resolved.",
        inputSchema: {
          type: "object",
          properties: {
            incidentId: { type: "string" },
            serviceId: { type: "string" },
          },
          additionalProperties: false,
        },
      },
      {
        name: "pagerduty.incident.annotated",
        description: "Fired when a note is added to a PagerDuty incident.",
        inputSchema: {
          type: "object",
          properties: {
            incidentId: { type: "string" },
          },
          additionalProperties: false,
        },
      },
      {
        name: "pagerduty.triage.completed",
        description: "Emitted by the triage_incident workflow after applying an approved action.",
        inputSchema: {
          type: "object",
          properties: {
            incidentId: { type: "string" },
            action: { type: "string" },
            serviceId: { type: "string" },
          },
          additionalProperties: false,
        },
      },
    ],
  });

  const mcpHandler = createHttpHandler(leary, {
    authenticate: options.authenticate,
    ...(options.allowedOrigins !== undefined ? { allowedOrigins: options.allowedOrigins } : {}),
    ...(options.wwwAuthenticate !== undefined ? { wwwAuthenticate: options.wwwAuthenticate } : {}),
  });

  const webhookHandler =
    options.webhookSecrets && options.webhookSecrets.length > 0
      ? createPagerDutyWebhookHandler(leary, {
          signingSecrets: options.webhookSecrets,
          defaultScope: options.defaultWebhookScope ?? { tenant: "default" },
          ...(options.resolveWebhookScope !== undefined
            ? { resolveScope: options.resolveWebhookScope }
            : {}),
        })
      : null;

  async function fetchHandler(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/mcp") {
      return mcpHandler(request);
    }
    if (url.pathname === "/webhooks/pagerduty" && webhookHandler !== null) {
      return webhookHandler(request);
    }
    if (url.pathname === "/healthz") {
      if (request.method !== "GET") {
        return new Response("method not allowed", { status: 405, headers: { Allow: "GET" } });
      }
      return new Response("ok", { status: 200, headers: { "Cache-Control": "no-store" } });
    }
    return new Response("not found", { status: 404, headers: { "Cache-Control": "no-store" } });
  }

  return { leary, client, mcpHandler, webhookHandler, fetchHandler };
}

export function createNodeHttpBridge(
  fetchHandler: (request: Request) => Promise<Response>,
): Server {
  return createServer((req: IncomingMessage, res: ServerResponse) => {
    const controller = new AbortController();
    res.on("close", () => {
      if (!res.writableEnded) {
        controller.abort(new Error("client disconnected"));
      }
    });

    void (async () => {
      try {
        const headers = new Headers();
        for (const [key, value] of Object.entries(req.headers)) {
          if (Array.isArray(value)) {
            for (const item of value) {
              headers.append(key, item);
            }
          } else if (value !== undefined) {
            headers.set(key, value);
          }
        }

        const method = req.method ?? "GET";
        const url = new URL(req.url ?? "/", "http://127.0.0.1").toString();
        const hasBody = method !== "GET" && method !== "HEAD";
        const init: RequestInit & { duplex?: "half" } = {
          method,
          headers,
          signal: controller.signal,
        };
        if (hasBody) {
          init.body = req as unknown as BodyInit;
          init.duplex = "half";
        }
        const webRequest = new Request(url, init);
        const webResponse = await fetchHandler(webRequest);

        if (res.writableEnded) {
          return;
        }
        const outHeaders: Record<string, string> = {};
        webResponse.headers.forEach((v, k) => {
          outHeaders[k] = v;
        });
        res.writeHead(webResponse.status, outHeaders);
        const body = new Uint8Array(await webResponse.arrayBuffer());
        res.end(body);
      } catch {
        if (!res.writableEnded) {
          res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" });
          res.end("internal error");
        }
      }
    })();
  });
}

function asRecord(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return {};
  }
  return value as Record<string, unknown>;
}

function readStringArray(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) {
    return undefined;
  }
  return value.filter((item): item is string => typeof item === "string");
}

function tokensEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  return bufA.byteLength === bufB.byteLength && timingSafeEqual(bufA, bufB);
}

async function runCli(): Promise<void> {
  const apiToken = process.env["PAGERDUTY_API_TOKEN"] ?? "";
  const mcpToken = process.env["MCP_BEARER_TOKEN"] ?? "";
  if (apiToken.length === 0 || mcpToken.length === 0) {
    process.stderr.write(
      "Missing required environment variables: PAGERDUTY_API_TOKEN and MCP_BEARER_TOKEN\n",
    );
    process.exitCode = 1;
    return;
  }

  const tenant = process.env["PAGERDUTY_TENANT"] ?? "default";
  const fromEmail = process.env["PAGERDUTY_FROM_EMAIL"];
  const baseUrl = process.env["PAGERDUTY_BASE_URL"];
  const authScheme = process.env["PAGERDUTY_AUTH_SCHEME"] === "bearer" ? "bearer" : "token";
  const enableWriteTools = process.env["PAGERDUTY_ENABLE_WRITES"] === "true";
  const webhookSecrets = (process.env["PAGERDUTY_WEBHOOK_SECRET"] ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  const allowedOrigins = (process.env["MCP_ALLOWED_ORIGINS"] ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  const port = Number.parseInt(process.env["PORT"] ?? "8787", 10);
  const host = process.env["HOST"] ?? "127.0.0.1";

  const app = await createPagerDutyApp({
    pagerduty: {
      apiToken,
      authScheme,
      ...(baseUrl ? { baseUrl } : {}),
      ...(fromEmail ? { defaultFromEmail: fromEmail } : {}),
    },
    enableWriteTools,
    ...(webhookSecrets.length > 0 ? { webhookSecrets } : {}),
    defaultWebhookScope: { tenant },
    allowedOrigins,
    wwwAuthenticate: 'Bearer realm="pagerduty-leary"',
    authenticate(request: Request): Caller | null {
      const auth = request.headers.get("authorization");
      if (auth === null || !auth.startsWith("Bearer ")) {
        return null;
      }
      const presented = auth.slice("Bearer ".length);
      if (!tokensEqual(presented, mcpToken)) {
        return null;
      }
      return { subject: fromEmail ?? "operator@local", tenant };
    },
  });

  const server = createNodeHttpBridge(app.fetchHandler);
  server.listen(port, host, () => {
    process.stdout.write(
      `pagerduty-leary listening on http://${host}:${port} (mcp=/mcp, writes=${String(enableWriteTools)}, webhooks=${webhookSecrets.length > 0 ? "/webhooks/pagerduty" : "disabled"})\n`,
    );
  });
}

export type { ParsedWebhook };

const isMain = process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  void runCli();
}
