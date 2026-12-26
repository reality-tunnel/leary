import { timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { fileURLToPath } from "node:url";
import {
  capability,
  createHttpHandler,
  createLeary,
  defineEvents,
  LearyError,
  workflow,
  type Caller,
  type EventScope,
  type Guest,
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

const paging = {
  limit: { type: "integer", minimum: 1, maximum: 100 },
  offset: { type: "integer", minimum: 0 },
} as const;

const listIncidentsInput = {
  type: "object",
  properties: {
    statuses: {
      type: "array",
      items: { type: "string", enum: ["triggered", "acknowledged", "resolved"] },
    },
    urgencies: { type: "array", items: { type: "string", enum: ["high", "low"] } },
    serviceIds: { type: "array", items: { type: "string" } },
    ...paging,
  },
  additionalProperties: false,
} as const;

export const incidentIdInput = {
  type: "object",
  properties: { incidentId: { type: "string", minLength: 1 } },
  required: ["incidentId"],
  additionalProperties: false,
} as const;

export const listServicesInput = {
  type: "object",
  properties: { query: { type: "string" }, ...paging },
  additionalProperties: false,
} as const;

const listOncallsInput = {
  type: "object",
  properties: {
    escalationPolicyIds: { type: "array", items: { type: "string" } },
    scheduleIds: { type: "array", items: { type: "string" } },
    ...paging,
  },
  additionalProperties: false,
} as const;

const updateIncidentInput = {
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
} as const;

const addIncidentNoteInput = {
  type: "object",
  properties: {
    incidentId: { type: "string", minLength: 1 },
    content: { type: "string", minLength: 1, maxLength: 4000 },
  },
  required: ["incidentId", "content"],
  additionalProperties: false,
} as const;

const watchIncidentInput = {
  type: "object",
  properties: {
    incidentId: { type: "string", minLength: 1 },
    requestPostmortemNote: { type: "boolean" },
  },
  required: ["incidentId"],
  additionalProperties: false,
} as const;

const nullableString = { oneOf: [{ type: "string" }, { type: "null" }] } as const;

const webhookFields = {
  deliveryEventId: { type: "string" },
  eventType: { type: "string" },
  incidentId: { type: "string" },
  occurredAt: { type: "string" },
  actor: { type: "string" },
} as const;

const incidentPayload = {
  type: "object",
  properties: {
    ...webhookFields,
    incidentNumber: { type: "number" },
    title: { type: "string" },
    status: { type: "string" },
    urgency: { type: "string" },
    serviceId: { type: "string" },
    serviceName: { type: "string" },
    priority: { type: "string" },
    htmlUrl: { type: "string" },
  },
  required: ["deliveryEventId", "eventType", "incidentId"],
} as const;

const pagerDutyEvents = defineEvents({
  "pagerduty.incident.triggered": {
    description: "Fired when a PagerDuty incident is triggered (Webhook v3).",
    payload: incidentPayload,
    filterable: ["incidentId", "serviceId", "urgency"],
  },
  "pagerduty.incident.acknowledged": {
    description: "Fired when a PagerDuty incident is acknowledged.",
    payload: incidentPayload,
    filterable: ["incidentId", "serviceId"],
  },
  "pagerduty.incident.escalated": {
    description: "Fired when a PagerDuty incident escalates.",
    payload: incidentPayload,
    filterable: ["incidentId", "serviceId"],
  },
  "pagerduty.incident.resolved": {
    description: "Fired when a PagerDuty incident is resolved.",
    payload: incidentPayload,
    filterable: ["incidentId", "serviceId"],
  },
  "pagerduty.incident.annotated": {
    description: "Fired when a note is added to a PagerDuty incident.",
    payload: {
      type: "object",
      properties: { ...webhookFields, noteId: nullableString, content: { type: "string" } },
      required: ["deliveryEventId", "eventType", "incidentId", "content"],
    },
    filterable: ["incidentId"],
  },
  "pagerduty.triage.completed": {
    description: "Emitted by the triage_incident workflow after applying an approved action.",
    payload: {
      type: "object",
      properties: {
        incidentId: { type: "string" },
        action: { type: "string", enum: ["acknowledge", "resolve", "escalate", "note_only"] },
        status: { type: "string" },
        serviceId: nullableString,
        noteAdded: { type: "boolean" },
      },
      required: ["incidentId", "action", "status", "serviceId", "noteAdded"],
      additionalProperties: false,
    },
    filterable: ["incidentId", "action", "serviceId"],
  },
});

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
  leary: LearyInstance<typeof pagerDutyEvents>;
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

  const capabilities = {
    pd_list_incidents: capability({
      input: listIncidentsInput,
      handler: (args, ctx) => client.listIncidents(args, ctx.signal),
    }),
    pd_get_incident: capability({
      input: incidentIdInput,
      handler: (args, ctx) => client.getIncident(args.incidentId, ctx.signal),
    }),
    pd_list_services: capability({
      input: listServicesInput,
      workflowCallable: false,
      handler: (args, ctx) => client.listServices(args, ctx.signal),
    }),
    pd_list_oncalls: capability({
      input: listOncallsInput,
      handler: (args, ctx) => client.listOncalls(args, ctx.signal),
    }),
    pd_update_incident: capability({
      input: updateIncidentInput,
      handler: ({ incidentId, ...update }, ctx) => {
        assertWritable(ctx.caller);
        const fromEmail = client.resolveFromEmail(ctx.caller.subject);
        return client.updateIncident(incidentId, update, fromEmail, ctx.idempotencyKey, ctx.signal);
      },
    }),
    pd_add_incident_note: capability({
      input: addIncidentNoteInput,
      handler: (args, ctx) => {
        assertWritable(ctx.caller);
        const fromEmail = client.resolveFromEmail(ctx.caller.subject);
        return client.addIncidentNote(
          args.incidentId,
          args.content,
          fromEmail,
          ctx.idempotencyKey,
          ctx.signal,
        );
      },
    }),
  };

  type PD = Guest<typeof capabilities, typeof pagerDutyEvents>;

  const leary = await createLeary({
    name: "pagerduty-leary",
    version: "0.1.0",
    instructions:
      "PagerDuty incident response MCP server powered by Leary. Use triage_incident for human-confirmed status changes, watch_incident_resolution to wait on PagerDuty webhooks, and events/poll to monitor incident streams.",
    ...(options.store !== undefined ? { store: options.store } : {}),
    ...(options.now !== undefined ? { now: options.now } : {}),
    capabilities,
    events: pagerDutyEvents,
    tools: {
      list_incidents: {
        description: "List PagerDuty incidents filtered by status, urgency, or service.",
        capability: "pd_list_incidents",
      },
      get_incident: {
        description: "Get PagerDuty incident details and notes by incident ID.",
        capability: "pd_get_incident",
      },
      list_services: {
        description: "List PagerDuty services to discover service IDs for filtering.",
        capability: "pd_list_services",
      },
      list_oncalls: {
        description: "List current on-call responders for escalation policies or schedules.",
        capability: "pd_list_oncalls",
      },
      add_incident_note: {
        description: "Post a note to a PagerDuty incident (requires write permission).",
        capability: "pd_add_incident_note",
      },
      triage_incident: workflow({
        description:
          "Inspect an incident and its on-call responders, pause for human confirmation via elicitation, then apply the approved acknowledge/resolve/escalate/note action.",
        input: incidentIdInput,
        async run(input, leary: PD) {
          const incident = await leary.call("pd_get_incident", { incidentId: input.incidentId });
          if (incident.status === "resolved") {
            return { outcome: "already_resolved", incident };
          }

          const oncalls = incident.escalationPolicyId
            ? (
                await leary.call("pd_list_oncalls", {
                  escalationPolicyIds: [incident.escalationPolicyId],
                  limit: 5,
                })
              ).oncalls
            : [];
          const responders = oncalls
            .map((o) => `${o.userName} (L${o.escalationLevel ?? 1})`)
            .join(", ");
          const summary =
            `Incident ${incident.id} [${incident.urgency}/${incident.status}]: ${incident.title}` +
            (incident.serviceName ? ` on ${incident.serviceName}` : "") +
            (responders ? `. On-call: ${responders}` : "");

          const decision = await leary.elicit(`${summary}. Choose triage action:`, {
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
              note: { type: "string", title: "Optional triage note" },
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

          const { action } = decision.content;
          const noteText = decision.content.note?.trim() ?? "";
          let updated: { status: string; serviceId: string | null } = incident;
          if (action === "acknowledge") {
            updated = await leary.call("pd_update_incident", {
              incidentId: incident.id,
              status: "acknowledged",
            });
          } else if (action === "resolve") {
            updated = await leary.call("pd_update_incident", {
              incidentId: incident.id,
              status: "resolved",
              ...(noteText.length > 0 ? { resolution: noteText } : {}),
            });
          } else if (action === "escalate") {
            updated = await leary.call("pd_update_incident", {
              incidentId: incident.id,
              escalationLevel: decision.content.escalationLevel ?? 2,
            });
          }

          const note =
            noteText.length > 0
              ? await leary.call("pd_add_incident_note", {
                  incidentId: incident.id,
                  content: noteText,
                })
              : null;

          const emitted = await leary.emitEvent("pagerduty.triage.completed", {
            incidentId: incident.id,
            action,
            status: updated.status,
            serviceId: updated.serviceId,
            noteAdded: note !== null,
          });

          return {
            outcome: "applied",
            action,
            incident: updated,
            note,
            triageEventId: emitted.eventId,
          };
        },
      }),
      watch_incident_resolution: workflow({
        description:
          "Wait durably for a PagerDuty incident.resolved webhook, then optionally elicit and attach a postmortem summary note.",
        input: watchIncidentInput,
        async run(input, leary: PD) {
          const initial = await leary.call("pd_get_incident", { incidentId: input.incidentId });
          if (initial.status === "resolved") {
            return { outcome: "already_resolved", incident: initial };
          }

          const resolved = await leary.waitEvent("pagerduty.incident.resolved", {
            incidentId: initial.id,
          });
          const incident = await leary.call("pd_get_incident", { incidentId: initial.id });

          let postmortemNote = null;
          if (input.requestPostmortemNote === true) {
            const review = await leary.elicit(
              `Incident ${incident.id} (${incident.title}) is resolved. Capture a brief postmortem summary?`,
              {
                type: "object",
                properties: {
                  summary: { type: "string", title: "Postmortem summary" },
                  postToPagerDuty: {
                    type: "boolean",
                    title: "Post summary as PagerDuty incident note",
                  },
                },
                required: ["summary", "postToPagerDuty"],
                additionalProperties: false,
              },
            );
            const summary = review.action === "accept" ? review.content.summary.trim() : "";
            if (
              review.action === "accept" &&
              review.content.postToPagerDuty &&
              summary.length > 0
            ) {
              postmortemNote = await leary.call("pd_add_incident_note", {
                incidentId: incident.id,
                content: `Postmortem: ${summary}`,
              });
            }
          }

          return {
            outcome: "resolved",
            incident,
            resolvedEventId: resolved.eventId,
            resolvedAt: resolved.timestamp,
            postmortemNote,
          };
        },
      }),
    },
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
