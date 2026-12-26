import { LearyError } from "@realitytunnel/leary";

export interface IncidentSummary {
  id: string;
  incidentNumber: number | null;
  title: string;
  status: string;
  urgency: string;
  createdAt: string | null;
  serviceId: string | null;
  serviceName: string | null;
  escalationPolicyId: string | null;
  escalationPolicyName: string | null;
  priority: string | null;
  assignees: string[];
  htmlUrl: string | null;
}

export interface IncidentNote {
  id: string;
  content: string;
  createdAt: string | null;
  author: string | null;
}

export interface IncidentDetails extends IncidentSummary {
  description: string | null;
  notes: IncidentNote[];
}

export interface ServiceSummary {
  id: string;
  name: string;
  status: string;
  escalationPolicyId: string | null;
  htmlUrl: string | null;
}

export interface OncallSummary {
  userId: string | null;
  userName: string;
  escalationLevel: number | null;
  escalationPolicyId: string | null;
  escalationPolicyName: string | null;
  scheduleName: string | null;
  start: string | null;
  end: string | null;
}

const DEFAULT_PAGERDUTY_BASE_URL = "https://api.pagerduty.com";
const PAGERDUTY_ACCEPT = "application/vnd.pagerduty+json;version=2";
const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
const SAFE_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const EMAIL_PATTERN = /^[^\s@<>\r\n]+@[^\s@<>\r\n]+$/;

export interface PagerDutyClientOptions {
  apiToken: string;
  baseUrl?: string;
  authScheme?: "token" | "bearer";
  defaultFromEmail?: string;
  fetchImpl?: typeof fetch;
}

export interface ListIncidentsParams {
  statuses?: string[];
  urgencies?: string[];
  serviceIds?: string[];
  limit?: number;
  offset?: number;
}

export interface UpdateIncidentParams {
  status?: "acknowledged" | "resolved";
  escalationLevel?: number;
  resolution?: string;
  urgency?: "high" | "low";
}

export interface ListServicesParams {
  query?: string;
  limit?: number;
  offset?: number;
}

export interface ListOncallsParams {
  escalationPolicyIds?: string[];
  scheduleIds?: string[];
  limit?: number;
  offset?: number;
}

export class PagerDutyClient {
  private readonly baseUrl: string;
  private readonly authHeader: string;
  private readonly defaultFromEmail: string | undefined;
  private readonly fetchImpl: typeof fetch;

  constructor(options: PagerDutyClientOptions) {
    if (options.apiToken.length === 0 || hasControlChars(options.apiToken)) {
      throw new Error("PagerDuty apiToken must be a non-empty string without control characters");
    }
    this.baseUrl = validateBaseUrl(options.baseUrl ?? DEFAULT_PAGERDUTY_BASE_URL);
    this.authHeader =
      options.authScheme === "bearer"
        ? `Bearer ${options.apiToken}`
        : `Token token=${options.apiToken}`;
    if (options.defaultFromEmail !== undefined) {
      if (!EMAIL_PATTERN.test(options.defaultFromEmail)) {
        throw new Error("defaultFromEmail must be a valid email address");
      }
      this.defaultFromEmail = options.defaultFromEmail;
    }
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
  }

  resolveFromEmail(callerSubject: string): string {
    if (EMAIL_PATTERN.test(callerSubject)) {
      return callerSubject;
    }
    if (this.defaultFromEmail !== undefined) {
      return this.defaultFromEmail;
    }
    throw new LearyError("PagerDuty write requires a caller email or defaultFromEmail");
  }

  async listIncidents(
    params: ListIncidentsParams,
    signal?: AbortSignal,
  ): Promise<{ incidents: IncidentSummary[]; limit: number; offset: number; more: boolean }> {
    const query = new URLSearchParams();
    for (const status of params.statuses ?? []) {
      query.append("statuses[]", status);
    }
    for (const urgency of params.urgencies ?? []) {
      query.append("urgencies[]", urgency);
    }
    for (const serviceId of params.serviceIds ?? []) {
      query.append("service_ids[]", validateId(serviceId, "serviceId"));
    }
    if (params.limit !== undefined) {
      query.set("limit", String(clampInt(params.limit, 1, 100)));
    }
    if (params.offset !== undefined) {
      query.set("offset", String(clampInt(params.offset, 0, 10_000)));
    }
    const qs = query.toString();
    const body = await this.requestJson("GET", qs ? `/incidents?${qs}` : "/incidents", { signal });
    const rawList = Array.isArray(body["incidents"]) ? body["incidents"] : [];
    return {
      incidents: rawList.map(parseIncidentSummary).filter((x): x is IncidentSummary => x !== null),
      limit: asNumber(body["limit"]) ?? params.limit ?? 25,
      offset: asNumber(body["offset"]) ?? params.offset ?? 0,
      more: body["more"] === true,
    };
  }

  async getIncident(incidentId: string, signal?: AbortSignal): Promise<IncidentDetails> {
    const safeId = validateId(incidentId, "incidentId");
    const [incidentBody, notesBody] = await Promise.all([
      this.requestJson("GET", `/incidents/${safeId}`, { signal }),
      this.requestJson("GET", `/incidents/${safeId}/notes`, { signal }),
    ]);
    const rawIncident = asRecord(incidentBody["incident"]);
    const summary = rawIncident ? parseIncidentSummary(rawIncident) : null;
    if (summary === null || rawIncident === null) {
      throw new Error("unexpected PagerDuty incident payload");
    }
    const rawNotes = Array.isArray(notesBody["notes"]) ? notesBody["notes"] : [];
    return {
      ...summary,
      description: asString(rawIncident["description"]),
      notes: rawNotes.map(parseNote).filter((x): x is IncidentNote => x !== null),
    };
  }

  async updateIncident(
    incidentId: string,
    update: UpdateIncidentParams,
    fromEmail: string,
    idempotencyKey: string,
    signal?: AbortSignal,
  ): Promise<IncidentSummary> {
    const safeId = validateId(incidentId, "incidentId");
    const incidentPatch: Record<string, unknown> = { type: "incident_reference" };
    if (update.status !== undefined) {
      incidentPatch["status"] = update.status;
    }
    if (update.escalationLevel !== undefined) {
      incidentPatch["escalation_level"] = clampInt(update.escalationLevel, 1, 10);
    }
    if (update.resolution !== undefined) {
      incidentPatch["resolution"] = update.resolution;
    }
    if (update.urgency !== undefined) {
      incidentPatch["urgency"] = update.urgency;
    }
    const body = await this.requestJson("PUT", `/incidents/${safeId}`, {
      body: { incident: incidentPatch },
      fromEmail,
      idempotencyKey,
      signal,
    });
    const summary = parseIncidentSummary(body["incident"]);
    if (summary === null) {
      throw new Error("unexpected PagerDuty update payload");
    }
    return summary;
  }

  async addIncidentNote(
    incidentId: string,
    content: string,
    fromEmail: string,
    idempotencyKey: string,
    signal?: AbortSignal,
  ): Promise<IncidentNote> {
    const safeId = validateId(incidentId, "incidentId");
    const trimmed = content.trim();
    if (trimmed.length === 0) {
      throw new LearyError("note content must not be empty");
    }
    const body = await this.requestJson("POST", `/incidents/${safeId}/notes`, {
      body: { note: { content: trimmed } },
      fromEmail,
      idempotencyKey,
      signal,
    });
    const note = parseNote(body["note"]);
    if (note === null) {
      throw new Error("unexpected PagerDuty note payload");
    }
    return note;
  }

  async listServices(
    params: ListServicesParams,
    signal?: AbortSignal,
  ): Promise<{ services: ServiceSummary[]; limit: number; offset: number; more: boolean }> {
    const query = new URLSearchParams();
    if (params.query !== undefined && params.query.length > 0) {
      query.set("query", params.query);
    }
    if (params.limit !== undefined) {
      query.set("limit", String(clampInt(params.limit, 1, 100)));
    }
    if (params.offset !== undefined) {
      query.set("offset", String(clampInt(params.offset, 0, 10_000)));
    }
    const qs = query.toString();
    const body = await this.requestJson("GET", qs ? `/services?${qs}` : "/services", { signal });
    const rawList = Array.isArray(body["services"]) ? body["services"] : [];
    return {
      services: rawList.map(parseServiceSummary).filter((x): x is ServiceSummary => x !== null),
      limit: asNumber(body["limit"]) ?? params.limit ?? 25,
      offset: asNumber(body["offset"]) ?? params.offset ?? 0,
      more: body["more"] === true,
    };
  }

  async listOncalls(
    params: ListOncallsParams,
    signal?: AbortSignal,
  ): Promise<{ oncalls: OncallSummary[]; limit: number; offset: number; more: boolean }> {
    const query = new URLSearchParams();
    for (const id of params.escalationPolicyIds ?? []) {
      query.append("escalation_policy_ids[]", validateId(id, "escalationPolicyId"));
    }
    for (const id of params.scheduleIds ?? []) {
      query.append("schedule_ids[]", validateId(id, "scheduleId"));
    }
    if (params.limit !== undefined) {
      query.set("limit", String(clampInt(params.limit, 1, 100)));
    }
    if (params.offset !== undefined) {
      query.set("offset", String(clampInt(params.offset, 0, 10_000)));
    }
    const qs = query.toString();
    const body = await this.requestJson("GET", qs ? `/oncalls?${qs}` : "/oncalls", { signal });
    const rawList = Array.isArray(body["oncalls"]) ? body["oncalls"] : [];
    return {
      oncalls: rawList.map(parseOncallSummary).filter((x): x is OncallSummary => x !== null),
      limit: asNumber(body["limit"]) ?? params.limit ?? 25,
      offset: asNumber(body["offset"]) ?? params.offset ?? 0,
      more: body["more"] === true,
    };
  }

  private async requestJson(
    method: "GET" | "POST" | "PUT",
    path: string,
    opts: {
      body?: Record<string, unknown>;
      fromEmail?: string;
      idempotencyKey?: string;
      signal?: AbortSignal | undefined;
    },
  ): Promise<Record<string, unknown>> {
    if (opts.signal?.aborted) {
      throw new Error("request aborted");
    }
    const headers: Record<string, string> = {
      Accept: PAGERDUTY_ACCEPT,
      Authorization: this.authHeader,
    };
    if (opts.fromEmail !== undefined) {
      if (!EMAIL_PATTERN.test(opts.fromEmail)) {
        throw new LearyError("invalid PagerDuty From email");
      }
      headers["From"] = opts.fromEmail;
    }
    if (opts.idempotencyKey !== undefined && !hasControlChars(opts.idempotencyKey)) {
      headers["Idempotency-Key"] = opts.idempotencyKey;
    }

    const init: RequestInit = { method, headers };
    if (opts.body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(opts.body);
    }
    if (opts.signal !== undefined) {
      init.signal = opts.signal;
    }

    const response = await this.fetchImpl(`${this.baseUrl}${path}`, init);
    const bytes = await readBoundedResponse(response, MAX_RESPONSE_BYTES);
    const parsed = tryParseJsonObject(bytes);

    if (!response.ok) {
      if (response.status === 401 || response.status === 403) {
        throw new LearyError("pagerduty authentication failed");
      }
      if (response.status === 404) {
        throw new LearyError("pagerduty resource not found");
      }
      if (response.status === 429) {
        throw new LearyError("pagerduty rate limit exceeded");
      }
      if (response.status === 400 || response.status === 422) {
        const pdError = asRecord(parsed?.["error"]);
        const detail = scrubMessage(asString(pdError?.["message"]));
        throw new LearyError(detail ?? "pagerduty rejected request");
      }
      throw new Error(`pagerduty upstream error (${response.status})`);
    }

    if (parsed === null) {
      throw new Error("pagerduty returned invalid JSON");
    }
    return parsed;
  }
}

function validateBaseUrl(raw: string): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error("invalid PagerDuty baseUrl");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error("PagerDuty baseUrl must use http or https");
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new Error("PagerDuty baseUrl must not contain credentials, query, or fragment");
  }
  return url.toString().replace(/\/+$/, "");
}

function validateId(value: string, field: string): string {
  if (!SAFE_ID_PATTERN.test(value)) {
    throw new LearyError(`invalid ${field}`);
  }
  return value;
}

function clampInt(value: number, min: number, max: number): number {
  const truncated = Math.trunc(value);
  if (!Number.isFinite(truncated)) {
    return min;
  }
  return Math.max(min, Math.min(max, truncated));
}

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function scrubMessage(value: string | null): string | null {
  if (value === null) {
    return null;
  }
  let out = "";
  let prevSpace = false;
  for (let i = 0; i < value.length && out.length < 200; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      if (!prevSpace && out.length > 0) {
        out += " ";
        prevSpace = true;
      }
    } else {
      out += value[i] ?? "";
      prevSpace = false;
    }
  }
  const clean = out.trim();
  return clean.length > 0 ? clean : null;
}

async function readBoundedResponse(response: Response, maxBytes: number): Promise<Uint8Array> {
  if (response.body === null) {
    return new Uint8Array(0);
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new Error("pagerduty response exceeded size limit");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function tryParseJsonObject(bytes: Uint8Array): Record<string, unknown> | null {
  if (bytes.byteLength === 0) {
    return {};
  }
  try {
    const decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return asRecord(JSON.parse(decoded));
  } catch {
    return null;
  }
}

function parseIncidentSummary(value: unknown): IncidentSummary | null {
  const obj = asRecord(value);
  if (obj === null) {
    return null;
  }
  const id = asString(obj["id"]);
  const title = asString(obj["title"]) ?? asString(obj["summary"]);
  const status = asString(obj["status"]);
  if (id === null || title === null || status === null) {
    return null;
  }
  const service = asRecord(obj["service"]);
  const policy = asRecord(obj["escalation_policy"]);
  const priority = asRecord(obj["priority"]);
  const rawAssignments = Array.isArray(obj["assignments"]) ? obj["assignments"] : [];
  const assignees: string[] = [];
  for (const entry of rawAssignments) {
    const assignee = asRecord(asRecord(entry)?.["assignee"]);
    const name = asString(assignee?.["summary"]) ?? asString(assignee?.["id"]);
    if (name !== null) {
      assignees.push(name);
    }
  }
  return {
    id,
    incidentNumber: asNumber(obj["incident_number"]) ?? asNumber(obj["number"]),
    title,
    status,
    urgency: asString(obj["urgency"]) ?? "high",
    createdAt: asString(obj["created_at"]),
    serviceId: asString(service?.["id"]),
    serviceName: asString(service?.["summary"]),
    escalationPolicyId: asString(policy?.["id"]),
    escalationPolicyName: asString(policy?.["summary"]),
    priority: asString(priority?.["summary"]),
    assignees,
    htmlUrl: asString(obj["html_url"]),
  };
}

function parseNote(value: unknown): IncidentNote | null {
  const obj = asRecord(value);
  if (obj === null) {
    return null;
  }
  const id = asString(obj["id"]);
  const content = asString(obj["content"]);
  if (id === null || content === null) {
    return null;
  }
  const user = asRecord(obj["user"]);
  return {
    id,
    content,
    createdAt: asString(obj["created_at"]),
    author: asString(user?.["summary"]) ?? asString(user?.["id"]),
  };
}

function parseServiceSummary(value: unknown): ServiceSummary | null {
  const obj = asRecord(value);
  if (obj === null) {
    return null;
  }
  const id = asString(obj["id"]);
  const name = asString(obj["name"]) ?? asString(obj["summary"]);
  if (id === null || name === null) {
    return null;
  }
  const policy = asRecord(obj["escalation_policy"]);
  return {
    id,
    name,
    status: asString(obj["status"]) ?? "active",
    escalationPolicyId: asString(policy?.["id"]),
    htmlUrl: asString(obj["html_url"]),
  };
}

function parseOncallSummary(value: unknown): OncallSummary | null {
  const obj = asRecord(value);
  if (obj === null) {
    return null;
  }
  const user = asRecord(obj["user"]);
  const userName = asString(user?.["summary"]) ?? asString(user?.["id"]);
  if (userName === null) {
    return null;
  }
  const policy = asRecord(obj["escalation_policy"]);
  const schedule = asRecord(obj["schedule"]);
  return {
    userId: asString(user?.["id"]),
    userName,
    escalationLevel: asNumber(obj["escalation_level"]),
    escalationPolicyId: asString(policy?.["id"]),
    escalationPolicyName: asString(policy?.["summary"]),
    scheduleName: asString(schedule?.["summary"]),
    start: asString(obj["start"]),
    end: asString(obj["end"]),
  };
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
