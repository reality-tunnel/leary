import { createHmac, timingSafeEqual } from "node:crypto";
import type { EventScope, LearyInstance } from "@realitytunnel/leary";

const DEFAULT_MAX_BODY_BYTES = 1024 * 1024;
const MAX_SIGNATURE_TOKENS = 16;
const MAX_DEDUP_IDS = 4096;
const MAX_WAKE_PAGES = 16;
const HEX_SHA256_PATTERN = /^[0-9a-f]{64}$/i;

const EVENT_TYPE_MAP: Record<string, string> = {
  "incident.triggered": "pagerduty.incident.triggered",
  "incident.acknowledged": "pagerduty.incident.acknowledged",
  "incident.escalated": "pagerduty.incident.escalated",
  "incident.resolved": "pagerduty.incident.resolved",
  "incident.annotated": "pagerduty.incident.annotated",
};

const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

export type ParsedWebhook =
  | {
      kind: "event";
      deliveryEventId: string;
      eventType: string;
      occurredAt: string | null;
      name: string;
      data: Record<string, unknown>;
    }
  | {
      kind: "ignored";
      deliveryEventId: string;
      eventType: string;
    }
  | {
      kind: "invalid";
      reason: string;
    };

export interface PagerDutyWebhookOptions {
  /** One or more PagerDuty v3 webhook signing secrets (supports rotation). */
  signingSecrets: readonly string[];
  /** Default event scope when `resolveScope` is not provided. */
  defaultScope: EventScope;
  /** Optional hook to route webhook deliveries to per-tenant event scopes. */
  resolveScope?: (
    request: Request,
    parsed: Extract<ParsedWebhook, { kind: "event" }>,
  ) => EventScope;
  maxBodyBytes?: number;
}

export function verifyPagerDutySignature(
  rawBody: Uint8Array,
  signatureHeader: string | null,
  secrets: readonly string[],
): boolean {
  if (signatureHeader === null || secrets.length === 0) {
    return false;
  }
  const tokens = signatureHeader
    .split(",")
    .slice(0, MAX_SIGNATURE_TOKENS)
    .map((part) => part.trim())
    .filter((part) => part.startsWith("v1="))
    .map((part) => part.slice(3))
    .filter((hex) => HEX_SHA256_PATTERN.test(hex));

  if (tokens.length === 0) {
    return false;
  }

  const candidateDigests = tokens.map((hex) => Buffer.from(hex, "hex"));
  for (const secret of secrets) {
    if (secret.length === 0) {
      continue;
    }
    const expected = createHmac("sha256", secret).update(rawBody).digest();
    for (const candidate of candidateDigests) {
      if (candidate.byteLength === expected.byteLength && timingSafeEqual(candidate, expected)) {
        return true;
      }
    }
  }
  return false;
}

export function signPagerDutyWebhook(rawBody: Uint8Array | string, secret: string): string {
  return `v1=${createHmac("sha256", secret).update(rawBody).digest("hex")}`;
}

export function parsePagerDutyWebhook(payload: unknown): ParsedWebhook {
  const root = asRecord(payload);
  const event = asRecord(root?.["event"]);
  if (event === null) {
    return { kind: "invalid", reason: "missing event envelope" };
  }
  const deliveryEventId = asString(event["id"]);
  const eventType = asString(event["event_type"]);
  if (deliveryEventId === null || deliveryEventId.length === 0 || eventType === null) {
    return { kind: "invalid", reason: "missing event.id or event.event_type" };
  }

  const mappedName = EVENT_TYPE_MAP[eventType];
  if (mappedName === undefined) {
    return { kind: "ignored", deliveryEventId, eventType };
  }

  const rawData = asRecord(event["data"]);
  if (rawData === null) {
    return { kind: "invalid", reason: "missing event.data object" };
  }

  const occurredAt = asString(event["occurred_at"]);
  const agent = asRecord(event["agent"]);
  const agentName = asString(agent?.["summary"]) ?? asString(agent?.["id"]);

  if (eventType === "incident.annotated") {
    const incidentRef = asRecord(rawData["incident"]);
    const incidentId = asString(incidentRef?.["id"]);
    if (incidentId === null) {
      return { kind: "invalid", reason: "missing incident.id on incident.annotated" };
    }
    const data: Record<string, unknown> = {
      deliveryEventId,
      eventType,
      incidentId,
      noteId: asString(rawData["id"]),
      content: asString(rawData["content"]) ?? "",
      ...(occurredAt !== null ? { occurredAt } : {}),
      ...(agentName !== null ? { actor: agentName } : {}),
    };
    return { kind: "event", deliveryEventId, eventType, occurredAt, name: mappedName, data };
  }

  const incidentId = asString(rawData["id"]);
  if (incidentId === null) {
    return { kind: "invalid", reason: "missing incident id in event.data" };
  }
  const service = asRecord(rawData["service"]);
  const priority = asRecord(rawData["priority"]);
  const data: Record<string, unknown> = {
    deliveryEventId,
    eventType,
    incidentId,
    ...(asNumber(rawData["number"]) !== null ? { incidentNumber: rawData["number"] } : {}),
    ...(asString(rawData["title"]) !== null ? { title: rawData["title"] } : {}),
    ...(asString(rawData["status"]) !== null ? { status: rawData["status"] } : {}),
    ...(asString(rawData["urgency"]) !== null ? { urgency: rawData["urgency"] } : {}),
    ...(asString(service?.["id"]) !== null ? { serviceId: service?.["id"] } : {}),
    ...(asString(service?.["summary"]) !== null ? { serviceName: service?.["summary"] } : {}),
    ...(asString(priority?.["summary"]) !== null ? { priority: priority?.["summary"] } : {}),
    ...(asString(rawData["html_url"]) !== null ? { htmlUrl: rawData["html_url"] } : {}),
    ...(occurredAt !== null ? { occurredAt } : {}),
    ...(agentName !== null ? { actor: agentName } : {}),
  };
  return { kind: "event", deliveryEventId, eventType, occurredAt, name: mappedName, data };
}

export function createPagerDutyWebhookHandler(
  leary: LearyInstance,
  options: PagerDutyWebhookOptions,
): (request: Request) => Promise<Response> {
  if (options.signingSecrets.length === 0 || options.signingSecrets.every((s) => s.length === 0)) {
    throw new Error("at least one non-empty signingSecret is required");
  }
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
    throw new Error("maxBodyBytes must be a positive safe integer");
  }

  const seenDeliveries = new Set<string>();

  return async function handlePagerDutyWebhook(request: Request): Promise<Response> {
    if (request.method !== "POST") {
      return jsonResponse(405, { ok: false, error: "method not allowed" }, { Allow: "POST" });
    }
    if (request.signal.aborted) {
      return new Response(null, { status: 408, headers: { "Cache-Control": "no-store" } });
    }

    const bodyResult = await readBoundedBytes(request, maxBodyBytes);
    if (request.signal.aborted) {
      return new Response(null, { status: 408, headers: { "Cache-Control": "no-store" } });
    }
    if (!bodyResult.ok) {
      return bodyResult.reason === "too_large"
        ? jsonResponse(413, { ok: false, error: "payload too large" })
        : jsonResponse(400, { ok: false, error: "unable to read body" });
    }

    const signature = request.headers.get("x-pagerduty-signature");
    if (!verifyPagerDutySignature(bodyResult.bytes, signature, options.signingSecrets)) {
      return jsonResponse(401, { ok: false, error: "invalid webhook signature" });
    }

    let payload: unknown;
    try {
      payload = JSON.parse(utf8Decoder.decode(bodyResult.bytes));
    } catch {
      return jsonResponse(400, { ok: false, error: "invalid JSON body" });
    }

    const parsed = parsePagerDutyWebhook(payload);
    if (parsed.kind === "invalid") {
      return jsonResponse(400, { ok: false, error: parsed.reason });
    }
    if (parsed.kind === "ignored") {
      return jsonResponse(202, {
        ok: true,
        ignored: true,
        eventType: parsed.eventType,
      });
    }

    const scope = options.resolveScope
      ? options.resolveScope(request, parsed)
      : options.defaultScope;
    const dedupKey = `${scope.tenant ?? ""}\0${scope.subject ?? ""}\0${parsed.deliveryEventId}`;
    if (seenDeliveries.has(dedupKey)) {
      return jsonResponse(200, {
        ok: true,
        duplicate: true,
        deliveryEventId: parsed.deliveryEventId,
      });
    }

    try {
      const ingest = await leary.ingestEvent(scope, parsed.name, parsed.data, {
        signal: request.signal,
      });
      if (!ingest.ok || !ingest.eventId || !ingest.cursor) {
        return jsonResponse(400, { ok: false, error: ingest.error ?? "event rejected" });
      }

      rememberDelivery(seenDeliveries, dedupKey);

      const resumedTaskIds = [...(ingest.resumedTaskIds ?? [])];
      const failedTaskIds = [...(ingest.failedTaskIds ?? [])];
      let hasMore = ingest.hasMore === true;
      let afterTaskId = ingest.nextAfterTaskId ?? null;
      const wakeTimestamp = parsed.occurredAt ?? new Date().toISOString();

      for (let page = 0; page < MAX_WAKE_PAGES && hasMore && afterTaskId !== null; page++) {
        const next = await leary.wakeEvent(
          scope,
          {
            eventId: ingest.eventId,
            name: parsed.name,
            timestamp: wakeTimestamp,
            data: parsed.data,
          },
          ingest.cursor,
          { signal: request.signal, afterTaskId },
        );
        if (!next.ok) {
          break;
        }
        resumedTaskIds.push(...(next.resumedTaskIds ?? []));
        failedTaskIds.push(...(next.failedTaskIds ?? []));
        hasMore = next.hasMore === true;
        afterTaskId = next.nextAfterTaskId ?? null;
      }

      return jsonResponse(200, {
        ok: true,
        eventId: ingest.eventId,
        cursor: ingest.cursor,
        resumedTaskIds,
        failedTaskIds,
        hasMore,
      });
    } catch {
      if (request.signal.aborted) {
        return new Response(null, { status: 408, headers: { "Cache-Control": "no-store" } });
      }
      return jsonResponse(500, { ok: false, error: "webhook processing failed" });
    }
  };
}

function rememberDelivery(seen: Set<string>, key: string): void {
  if (seen.size >= MAX_DEDUP_IDS) {
    const oldest = seen.values().next().value;
    if (oldest !== undefined) {
      seen.delete(oldest);
    }
  }
  seen.add(key);
}

async function readBoundedBytes(
  request: Request,
  maxBodyBytes: number,
): Promise<{ ok: true; bytes: Uint8Array } | { ok: false; reason: "too_large" | "read_error" }> {
  if (request.signal.aborted) {
    return { ok: false, reason: "read_error" };
  }
  if (request.body === null) {
    return { ok: true, bytes: new Uint8Array(0) };
  }
  const reader = request.body.getReader();
  const onAbort = () => {
    void reader.cancel().catch(() => {});
  };
  request.signal.addEventListener("abort", onAbort, { once: true });
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      total += value.byteLength;
      if (total > maxBodyBytes) {
        await reader.cancel().catch(() => {});
        return { ok: false, reason: "too_large" };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, reason: "read_error" };
  } finally {
    request.signal.removeEventListener("abort", onAbort);
    reader.releaseLock();
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes: combined };
}

function jsonResponse(
  status: number,
  body: Record<string, unknown>,
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return null;
  }
  return value as Record<string, unknown>;
}

function asString(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function asNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}
