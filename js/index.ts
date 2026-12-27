import type { EventDefinition, Infer, Schema } from "./guest.js";
import { WasmBridge } from "./wasm.js";
import {
  createNodeWebhookDeliverer,
  type WebhookDeliverer,
  type WebhookDeliveryResponse,
  type WebhookErrorCategory,
} from "./webhook.js";

export { createHttpHandler, type HttpEventStreamInfo, type HttpHandlerOptions } from "./http.js";
export { defineEvents } from "./guest.js";
export {
  createNodeWebhookDeliverer,
  isGloballyRoutableIp,
  type NodeWebhookDelivererOptions,
  type ResolvedAddress,
  type WebhookDeliverer,
  type WebhookDeliveryRequest,
  type WebhookDeliveryResponse,
  type WebhookErrorCategory,
} from "./webhook.js";
export type {
  ElicitResult,
  EmittedEventReceipt,
  EventDefinition,
  EventDeliveryMode,
  EventOccurrence,
  Guest,
  GuestCapability,
  GuestEvent,
  Infer,
  Jsonify,
  LearyGuestContext,
  Schema,
} from "./guest.js";

/** Domain error safe to surface to workflow scripts and MCP tool error responses. */
export class LearyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LearyError";
  }
}

export type EventRejectionCode =
  | "unknown_event"
  | "invalid_payload"
  | "invalid_scope"
  | "invalid_key";

/** `ingestEvent` refused the event before appending it. */
export class EventRejectedError extends LearyError {
  readonly code: EventRejectionCode;

  constructor(code: EventRejectionCode, message: string) {
    super(message);
    this.name = "EventRejectedError";
    this.code = code;
  }
}

export interface Caller {
  subject: string;
  tenant?: string;
}

export interface EventScope {
  tenant?: string;
  subject?: string;
}

export type TaskStatus = "working" | "input_required" | "completed" | "failed" | "cancelled";

export type WaitCondition =
  | {
      kind: "input_required";
      key: string;
      message: string;
      requestedSchema: Record<string, unknown>;
    }
  | {
      kind: "event";
      eventName: string;
      filter?: Record<string, unknown> | null;
      /** Event-store head when the waiter registered; events at or before it never wake the task. */
      afterCursor?: string;
    };

export interface TaskRecord {
  taskId: string;
  version: number;
  caller: Caller;
  toolName: string;
  buildTag: string;
  status: TaskStatus;
  statusMessage?: string;
  createdAt: string;
  createdAtMs: number;
  lastUpdatedAt: string;
  ttlMs: number | null;
  pollIntervalMs?: number;
  wait?: WaitCondition;
  snapshotB64?: string;
  claimedUntilMs?: number;
  claimedInput?: unknown;
  claimedEventCursor?: string;
  claimToken?: string;
  lastEventId?: string;
  round: number;
  result?: unknown;
  error?: unknown;
}

export interface EventRecord {
  eventId: string;
  name: string;
  timestamp: string;
  data: unknown;
}

export interface StoredEvent {
  scope: EventScope;
  record: EventRecord;
  cursor: string;
}

export interface EventAppended {
  record: EventRecord;
  cursor: string;
  duplicate: boolean;
}

export interface WaiterPage {
  tasks: TaskRecord[];
  hasMore: boolean;
}

export interface EventAppendInput {
  scope: EventScope;
  name: string;
  timestamp: string;
  createdAtMs: number;
  data: unknown;
  idempotencyKey?: string | null;
}

export interface EventPollQuery {
  scope: EventScope;
  name: string;
  arguments?: unknown;
  afterCursor?: string | null;
  maxAgeMs?: number | null;
  nowMs: number;
  limit: number;
  maxBytes: number;
}

export interface EventPollResult {
  events: EventRecord[];
  /**
   * Optional per-event cursors matching `events` so post-redaction pagination can resume without
   * dropping events. Custom stores that omit `eventCursors` drop overflowing tail events on
   * post-redaction expansion with `truncated: true`.
   */
  eventCursors?: string[];
  cursor: string;
  truncated?: boolean;
  hasMore?: boolean;
  invalidCursor?: boolean;
}

type Awaitable<T> = T | Promise<T>;

/**
 * Host persistence port; each method must be atomic with respect to concurrent callers and every
 * write (`taskPutIfVersion`, `eventAppend`) must settle so abort compensation can verify ownership.
 * Custom implementations should round-trip all optional `TaskRecord` fields (including
 * `claimToken` and `claimedEventCursor`) so abort verification and crash recovery stay exact.
 */
export interface LearyStore {
  taskGet(taskId: string): Awaitable<TaskRecord | null>;
  /** Writes `task` only if the stored version equals `expectedVersion` (0 = must not exist). */
  taskPutIfVersion(expectedVersion: number, task: TaskRecord): Awaitable<boolean>;
  /**
   * Working tasks waiting on `eventName` in `scope`, ordered by task id after `afterTaskId`.
   * When `eventCursor` is given, skip waiters whose `wait.afterCursor` is at or past it.
   */
  taskFindWaiters(
    eventName: string,
    scope: EventScope,
    limit: number,
    afterTaskId: string | null,
    eventCursor?: string | null,
  ): Awaitable<WaiterPage>;
  /** With an idempotency key the first append wins; later calls return it with `duplicate: true`. */
  eventAppend(input: EventAppendInput): Awaitable<EventAppended>;
  eventPoll(query: EventPollQuery): Awaitable<EventPollResult>;
  /** Returns `null` unless the event exists in exactly `scope`. */
  eventGet(scope: EventScope, eventId: string): Awaitable<StoredEvent | null>;
}

export type SubscriptionPutStatus = "ok" | "conflict" | "quota_exceeded";

export interface WebhookSubscriptionRecord {
  id: string;
  version: number;
  generation: number;
  caller: Caller;
  scope: EventScope;
  eventName: string;
  arguments?: unknown;
  url: string;
  secret: string;
  previousSecret?: string;
  previousSecretUntilMs?: number;
  createdAtMs: number;
  updatedAtMs: number;
  expiresAtMs?: number | null;
  cursor: string;
  active: boolean;
  verified: boolean;
  lastDeliveryAtMs?: number;
  lastError?: WebhookErrorCategory;
  failedSinceMs?: number;
  consecutiveFailures: number;
}

export interface WebhookSubscriptionPage {
  subscriptions: WebhookSubscriptionRecord[];
  hasMore: boolean;
}

/**
 * Optional persistence port for SEP-3415 webhook subscriptions (`events/subscribe`).
 * Required only when at least one event advertises `"webhook"` delivery; `InMemoryStore`
 * implements both `LearyStore` and `WebhookSubscriptionStore`.
 */
export interface WebhookSubscriptionStore {
  subscriptionGet(id: string): Awaitable<WebhookSubscriptionRecord | null>;
  /**
   * Conditionally writes `record`:
   * - `expectedVersion === 0`: creates or replaces an expired subscription; returns `"conflict"`
   *   if a live record already exists, or `"quota_exceeded"` if `caller` holds `>= maxPerCaller`
   *   live subscriptions at `nowMs`.
   * - `expectedVersion > 0`: updates only if the record exists, is not expired at `nowMs`, and
   *   its stored `version === expectedVersion`; otherwise returns `"conflict"`.
   */
  subscriptionPutIfVersion(
    expectedVersion: number,
    record: WebhookSubscriptionRecord,
    maxPerCaller: number,
    nowMs: number,
  ): Awaitable<SubscriptionPutStatus>;
  subscriptionDelete(id: string): Awaitable<boolean>;
  /** Counts live (non-expired at `nowMs`) subscriptions belonging to `caller`. */
  subscriptionCount(caller: Caller, nowMs: number): Awaitable<number>;
  /**
   * Active, verified, non-expired subscriptions for `eventName` in `scope`, ordered strictly by
   * `id > afterId`.
   */
  subscriptionFindMatching(
    eventName: string,
    scope: EventScope,
    nowMs: number,
    limit: number,
    afterId: string | null,
  ): Awaitable<WebhookSubscriptionPage>;
  verificationGet(key: string, nowMs: number): Awaitable<boolean>;
  verificationPut(key: string, verifiedUntilMs: number): Awaitable<void>;
}

export interface WebhookConfig {
  defaultTtlMs?: number;
  minTtlMs?: number;
  maxTtlMs?: number;
  allowNoExpiry?: boolean;
  maxSubscriptionsPerCaller?: number;
  verificationTtlMs?: number;
  secretRotationGraceMs?: number;
  allowedUrlPrefixes?: readonly string[];
  requireAllowlist?: boolean;
  maxDeliveryAttempts?: number;
  suspendAfterFailures?: number;
  maxBodyBytes?: number;
  maxVerificationsPerHostPerMinute?: number;
}

export interface WebhookDispatchResult {
  queued: number;
}

export interface VmLimits {
  maxSteps?: number;
  maxHeapBytes?: number;
  maxOutputBytes?: number;
  maxSnapshotBytes?: number;
  timeoutMs?: number;
}

export type ControlFlowPolicy = "deny" | "allow";
export type OutputLabelAction = "deny" | "redact" | "allow";
export type SinkLabelAction = "deny" | "allow";

/**
 * Confidentiality policy for a declared data label (defaults fail closed to `"deny"`).
 *
 * Designed for developer-authored workflows to block accidental exfiltration and explicit flows.
 * Remaining upstream `psychoscript` gaps (tracked in `psychoscript#528`): primitive property-write
 * error messages (e.g. `secret.x = 1`, which can reach clients if uncaught), direct user-code
 * prototype accessor reads on missing keys of labeled objects, and catchable throw-existence
 * oracles are not yet labeled by `psychoscript 0.10.3`.
 */
export interface LabelConfig {
  readonly controlFlow?: ControlFlowPolicy;
  readonly onToolReturn?: OutputLabelAction;
  readonly onElicit?: OutputLabelAction;
  readonly onEmitEvent?: SinkLabelAction;
  readonly onCapabilityCall?: SinkLabelAction;
}

export interface CapabilityCallContext {
  caller: Caller;
  idempotencyKey: string;
  signal?: AbortSignal;
}

/**
 * A host capability; build one with `capability(...)` so handler args are inferred from `input`.
 *
 * Capabilities declaring `returnsLabels` or `returnFieldLabels` with `controlFlow: "deny"` or
 * any restricted sink redact public `LearyError` messages to `"capability failed"` so error text
 * cannot bypass field labels.
 */
export interface CapabilityDefinition {
  readonly input?: Schema;
  readonly workflowCallable?: boolean;
  readonly returnsLabels?: readonly string[];
  readonly returnFieldLabels?: Readonly<Record<string, readonly string[]>>;
  readonly acceptsLabels?: readonly string[];
  readonly handler: (args: never, ctx: CapabilityCallContext) => unknown;
}

/** A direct tool runs its capability on the host and inherits the capability's input schema. */
export interface DirectToolDefinition<CapabilityName extends string = string> {
  readonly description?: string;
  readonly capability: CapabilityName;
}

export interface WorkflowToolDefinition {
  readonly kind: "workflow";
  readonly description?: string;
  readonly inputSchema: Schema;
  readonly source: string;
}

export function capability<const S extends Schema, R, const W extends boolean = true>(definition: {
  input: S;
  workflowCallable?: W;
  returnsLabels?: readonly string[];
  returnFieldLabels?: Readonly<Record<string, readonly string[]>>;
  acceptsLabels?: readonly string[];
  handler: (args: Infer<S>, ctx: CapabilityCallContext) => R;
}): {
  readonly input: S;
  readonly workflowCallable: W;
  readonly returnsLabels?: readonly string[];
  readonly returnFieldLabels?: Readonly<Record<string, readonly string[]>>;
  readonly acceptsLabels?: readonly string[];
  readonly handler: (args: Infer<S>, ctx: CapabilityCallContext) => R;
} {
  return {
    input: definition.input,
    workflowCallable: (definition.workflowCallable ?? true) as W,
    ...(definition.returnsLabels !== undefined ? { returnsLabels: definition.returnsLabels } : {}),
    ...(definition.returnFieldLabels !== undefined
      ? { returnFieldLabels: definition.returnFieldLabels }
      : {}),
    ...(definition.acceptsLabels !== undefined ? { acceptsLabels: definition.acceptsLabels } : {}),
    handler: definition.handler,
  };
}

/**
 * Declares a workflow tool from either an inline `run` function (serialized with `run.toString()`,
 * so it must not capture outer variables) or a standalone `.workflow.ts` module `source`.
 */
export function workflow<const S extends Schema, G = unknown>(definition: {
  description?: string;
  input: S;
  run: (input: Infer<S>, leary: G) => Promise<unknown>;
}): WorkflowToolDefinition;
export function workflow<const S extends Schema>(definition: {
  description?: string;
  input: S;
  source: string;
}): WorkflowToolDefinition;
export function workflow(definition: {
  description?: string;
  input: Schema;
  run?: (input: never, leary: never) => Promise<unknown>;
  source?: string;
}): WorkflowToolDefinition {
  const source =
    definition.source ??
    (definition.run !== undefined ? normalizeWorkflowRun(definition.run.toString()) : undefined);
  if (source === undefined) {
    throw new TypeError("workflow requires `run` or `source`");
  }
  return {
    kind: "workflow",
    ...(definition.description !== undefined ? { description: definition.description } : {}),
    inputSchema: definition.input,
    source,
  };
}

function normalizeWorkflowRun(source: string): string {
  const trimmed = source.trimStart();
  if (
    trimmed.startsWith("async") &&
    !/^async\s+(?:function\b|\()/.test(trimmed) &&
    !/^async\s+[A-Za-z_$][\w$]*\s*=>/.test(trimmed)
  ) {
    const match = /^async\s+[A-Za-z_$][\w$]*\s*\(/.exec(trimmed);
    if (match !== null) {
      return `async function (${trimmed.slice(match[0].length)}`;
    }
  }
  return source;
}

export interface LearyOptions<
  C extends Record<string, CapabilityDefinition> = Record<string, CapabilityDefinition>,
  E extends Record<string, EventDefinition> = Record<string, EventDefinition>,
> {
  name: string;
  version: string;
  instructions?: string;
  labels?: Readonly<Record<string, LabelConfig>>;
  capabilities?: C;
  events?: E;
  tools?: Record<string, DirectToolDefinition<keyof C & string> | WorkflowToolDefinition>;
  limits?: VmLimits;
  taskTtlMs?: number | null;
  pollIntervalMs?: number;
  claimLeaseMs?: number;
  maxEventPollLimit?: number;
  maxEventPollBytes?: number;
  maxStepTurns?: number;
  maxWakeBatch?: number;
  maxActiveSteps?: number;
  defaultStreamHeartbeatMs?: number;
  minStreamHeartbeatMs?: number;
  maxStreamHeartbeatMs?: number;
  /**
   * Optional store-polling interval (ms) for open `events/stream` push subscriptions when events
   * may be appended by another process sharing the same store. In-process events still wake
   * immediately without waiting for this interval.
   */
  streamPollIntervalMs?: number;
  webhooks?: WebhookConfig;
  store?: LearyStore;
  /**
   * Persistence port for webhook subscriptions (`events/subscribe`). Defaults to `store` when
   * `store` implements `WebhookSubscriptionStore` (as `InMemoryStore` does).
   */
  subscriptionStore?: WebhookSubscriptionStore;
  /**
   * Outbound HTTPS POST transport for webhook verification and event delivery. Defaults to
   * `createNodeWebhookDeliverer()` (SSRF IP-pinned Node/Bun HTTPS). Pass a custom deliverer on
   * runtimes without `node:https` (such as Cloudflare Workers) or in tests.
   */
  deliverWebhook?: WebhookDeliverer;
  /**
   * Offloads outbound webhook dispatch when an event is appended (pass `{ scope, eventId }` to
   * `dispatchWebhooks`). When omitted, matching webhooks deliver in-process with per-subscription
   * FIFO ordering and exponential retry backoff.
   */
  onWebhookDispatch?: (event: { scope: EventScope; eventId: string }) => void | Promise<void>;
  onWebhookError?: (
    error: unknown,
    context: { subscriptionId?: string; eventId?: string },
  ) => void | Promise<void>;
  /** Optional retry delay override (ms) for deterministic backoff testing. */
  webhookRetryDelayMs?: (attempt: number, suggestedDelayMs: number) => number;
  wasm?: BufferSource | WebAssembly.Module;
  now?: () => number;
  /**
   * Receives continuation tokens for events emitted by workflows (pass each to `continueWake`).
   * When omitted, those wakeups drain inline before `handleRequest` returns. Either way delivery
   * is best-effort across a crash between the emitter's task persist and the drain.
   */
  onWakeContinuation?: (token: string) => void | Promise<void>;
  /**
   * Invoked if dispatching or draining an emitted workflow wake fails after the emitter has
   * already committed. Keeps the emitter's reply intact and hands back the failing token so the
   * host can log or enqueue it for retry.
   */
  onWakeError?: (error: unknown, token: string) => void | Promise<void>;
}

export interface CallOptions {
  /**
   * Cancels this request's own in-flight work. Inline wakes for events already emitted by this
   * request drain without inheriting `signal` so one caller's disconnect cannot fail another
   * caller's task; use `onWakeContinuation` to offload wakes under a hard request deadline.
   */
  signal?: AbortSignal;
}

export interface WakeOptions extends CallOptions {
  /** Upper bound on waiters resumed or failed by this call (default: all). */
  maxWake?: number;
}

export interface IngestEventOptions extends WakeOptions {
  /** Deduplicates retried deliveries per (scope, event name); 1..=255 UTF-8 bytes. */
  idempotencyKey?: string;
}

export interface WakeResult {
  resumed: string[];
  failed: string[];
  /** Continuation token when `maxWake` stopped the fan-out early; pass it to `continueWake`. */
  pending: string | null;
}

export interface IngestEventResult extends WakeResult {
  event: EventRecord;
  cursor: string;
  duplicate: boolean;
}

type EventData<E, K extends keyof E> = E[K] extends { readonly payload: infer S }
  ? Infer<S>
  : Record<string, unknown>;

export interface EventStreamTerminationError {
  readonly code: number;
  readonly message: string;
  readonly data?: Record<string, unknown>;
}

export interface EventStreamOpenError {
  readonly ok: false;
  readonly response: Record<string, unknown>;
}

export interface EventStreamHandle {
  readonly ok: true;
  readonly subscriptionId: string | number;
  readonly heartbeatMs: number;
  readonly events: AsyncIterable<Record<string, unknown>>;
  /** Gracefully ends the stream and emits the final `StreamEventsResult` frame. */
  close(): void;
  /** Ends the stream with `notifications/events/terminated` followed by `StreamEventsResult`. */
  terminate(error: EventStreamTerminationError): void;
}

export type EventStreamOpenResult = EventStreamHandle | EventStreamOpenError;

export interface LearyInstance<E = Record<string, EventDefinition>> {
  handleRequest(
    caller: Caller,
    request: unknown,
    options?: CallOptions,
  ): Promise<Record<string, unknown> | null>;
  /** Validates and opens a push `events/stream` subscription, returning JSON-RPC notification frames. */
  openEventStream(
    caller: Caller,
    request: unknown,
    options?: CallOptions,
  ): Promise<EventStreamOpenResult>;
  /** Appends a host event and wakes matching waiters; throws `EventRejectedError` on rejection. */
  ingestEvent<K extends keyof E & string>(
    scope: EventScope,
    name: K,
    data: EventData<E, K>,
    options?: IngestEventOptions,
  ): Promise<IngestEventResult>;
  continueWake(token: string, options?: WakeOptions): Promise<WakeResult>;
  /** Fans out a persisted event to matching webhook subscriptions (for queue workers or tests). */
  dispatchWebhooks(
    scope: EventScope,
    eventId: string,
    options?: CallOptions,
  ): Promise<WebhookDispatchResult>;
  /**
   * Wakes a persisted webhook subscription's cursor-driven delivery pump (e.g. after restarting
   * a process holding durable `allowNoExpiry` subscriptions).
   */
  resumeWebhookSubscription(subscriptionId: string): void;
  /** Terminates a webhook subscription, deletes it, and sends a signed `terminated` POST. */
  terminateWebhookSubscription(
    subscriptionId: string,
    error: EventStreamTerminationError,
  ): Promise<boolean>;
  /** Waits for all queued/in-flight in-process webhook deliveries and retries to settle. */
  flushWebhooks(): Promise<void>;
  /** Cancels pending webhook retry timers and aborts in-flight webhook deliveries on shutdown. */
  closeWebhooks(): void;
  activeSteps(): number;
}

type Effect =
  | { kind: "task_get"; taskId: string }
  | { kind: "task_put_if_version"; expectedVersion: number; task: TaskRecord }
  | {
      kind: "task_find_waiters";
      eventName: string;
      scope: EventScope;
      limit: number;
      afterTaskId?: string | null;
      eventCursor?: string | null;
    }
  | ({ kind: "event_append" } & EventAppendInput)
  | ({ kind: "event_poll" } & EventPollQuery)
  | { kind: "event_get"; scope: EventScope; eventId: string }
  | {
      kind: "call_capability";
      capability: string;
      caller: Caller;
      args: unknown;
      idempotencyKey: string;
    }
  | { kind: "subscription_get"; id: string }
  | {
      kind: "subscription_put_if_version";
      expectedVersion: number;
      subscription: WebhookSubscriptionRecord;
      maxPerCaller: number;
      nowMs: number;
    }
  | { kind: "subscription_delete"; id: string }
  | { kind: "subscription_count"; caller: Caller; nowMs: number }
  | {
      kind: "subscription_find_matching";
      eventName: string;
      scope: EventScope;
      nowMs: number;
      limit: number;
      afterId?: string | null;
    }
  | { kind: "verification_get"; key: string; nowMs: number }
  | { kind: "verification_put"; key: string; verifiedUntilMs: number }
  | { kind: "webhook_post"; url: string; headers: Record<string, string>; body: string };

type StepOutput =
  | { status: "need_effect"; stepId: number; effect: Effect }
  | { status: "done"; response: Record<string, unknown> | null; wakes?: string[] };

type WasmReply =
  | { ok: true; output?: StepOutput; count?: number; maxHostStepTurns?: number }
  | { ok: false; error: string; abortStepId?: number; wakes?: string[] };

type WakePage =
  | {
      ok: true;
      resumedTaskIds: string[];
      failedTaskIds: string[];
      continuation: string | null;
      event?: EventRecord;
      cursor?: string;
      duplicate?: boolean;
    }
  | { ok: false; code?: string; error: string };

type StreamOpenReply =
  | {
      ok: true;
      subscriptionId: string | number;
      scope: EventScope;
      name: string;
      arguments?: unknown;
      heartbeatMs: number;
      cursor: string;
      hasMore: boolean;
      frames: Array<Record<string, unknown>>;
    }
  | { ok: false; error: Record<string, unknown> };

type StreamPollReply =
  | {
      ok: true;
      cursor: string;
      hasMore: boolean;
      closed: boolean;
      frames: Array<Record<string, unknown>>;
    }
  | { ok: false; code?: string; error: string };

interface PreparedWebhookDelivery {
  subscriptionId: string;
  generation?: number;
  fairKey?: string;
  url: string;
  webhookId: string;
  eventCursor: string;
  resetCursor?: boolean;
  headers: Record<string, string>;
  body: string;
  isGap: boolean;
  maxAttempts: number;
}

type WebhookDispatchPage =
  | { ok: true; subscriptionIds: string[]; nextAfterId: string | null }
  | { ok: false; error: string };

type WebhookReplayPage =
  | {
      ok: true;
      stop: boolean;
      delivery: PreparedWebhookDelivery | null;
      hasMore: boolean;
      nextCursor: string | null;
    }
  | { ok: false; error: string };

type WebhookResignReply =
  | { ok: true; stop: true }
  | { ok: true; stop: false; url: string; headers: Record<string, string> }
  | { ok: false; error: string };

type WebhookOutcomeReply =
  | {
      ok: true;
      stop: boolean;
      retry: boolean;
      retryDelayMs: number | null;
      suspended: boolean;
    }
  | { ok: false; error: string };

type WebhookTerminateReply =
  | {
      ok: true;
      delivery: {
        subscriptionId: string;
        url: string;
        webhookId: string;
        headers: Record<string, string>;
        body: string;
      } | null;
    }
  | { ok: false; error: string };

const REJECTION_CODES: ReadonlySet<string> = new Set([
  "unknown_event",
  "invalid_payload",
  "invalid_scope",
  "invalid_key",
]);

const utf8Encoder = new TextEncoder();

export class InMemoryStore implements LearyStore, WebhookSubscriptionStore {
  private readonly tasks = new Map<string, TaskRecord>();
  private readonly events: Array<{
    seq: number;
    createdAtMs: number;
    scope: EventScope;
    record: EventRecord;
  }> = [];
  private readonly seqByKey = new Map<string, number>();
  private nextSeq = 0;
  private readonly subscriptions = new Map<string, WebhookSubscriptionRecord>();
  private readonly verifications = new Map<string, number>();

  taskGet(taskId: string): TaskRecord | null {
    const found = this.tasks.get(taskId);
    return found ? structuredClone(found) : null;
  }

  taskPutIfVersion(expectedVersion: number, task: TaskRecord): boolean {
    const existing = this.tasks.get(task.taskId);
    if (existing === undefined ? expectedVersion !== 0 : existing.version !== expectedVersion) {
      return false;
    }
    this.tasks.set(task.taskId, structuredClone(task));
    return true;
  }

  taskFindWaiters(
    eventName: string,
    scope: EventScope,
    limit: number,
    afterTaskId: string | null,
    eventCursor?: string | null,
  ): WaiterPage {
    if (!isValidScope(scope) || limit <= 0) {
      return { tasks: [], hasMore: false };
    }
    const matched: TaskRecord[] = [];
    for (const taskId of [...this.tasks.keys()].sort()) {
      if (afterTaskId !== null && taskId <= afterTaskId) continue;
      const task = this.tasks.get(taskId);
      if (task?.status !== "working" || task.wait?.kind !== "event") continue;
      if (task.wait.eventName !== eventName || !scopeMatchesCaller(scope, task.caller)) continue;
      if (!acceptsEventCursor(task.wait.afterCursor, eventCursor)) continue;
      if (matched.length >= limit) {
        return { tasks: matched, hasMore: true };
      }
      matched.push(structuredClone(task));
    }
    return { tasks: matched, hasMore: false };
  }

  eventAppend(input: EventAppendInput): EventAppended {
    const existingSeq = input.idempotencyKey ? this.seqByKey.get(input.idempotencyKey) : undefined;
    const existing = existingSeq !== undefined ? this.events[existingSeq - 1] : undefined;
    if (existing !== undefined) {
      return {
        record: structuredClone(existing.record),
        cursor: String(existing.seq),
        duplicate: true,
      };
    }
    this.nextSeq += 1;
    const seq = this.nextSeq;
    const record: EventRecord = {
      eventId: `evt_${seq}`,
      name: input.name,
      timestamp: input.timestamp,
      data: structuredClone(input.data),
    };
    this.events.push({ seq, createdAtMs: input.createdAtMs, scope: { ...input.scope }, record });
    if (input.idempotencyKey) {
      this.seqByKey.set(input.idempotencyKey, seq);
    }
    return { record: structuredClone(record), cursor: String(seq), duplicate: false };
  }

  eventGet(scope: EventScope, eventId: string): StoredEvent | null {
    const seq = /^evt_(\d+)$/.exec(eventId)?.[1];
    const stored = seq !== undefined ? this.events[Number(seq) - 1] : undefined;
    if (
      stored === undefined ||
      stored.record.eventId !== eventId ||
      !scopesEqual(stored.scope, scope)
    ) {
      return null;
    }
    return {
      scope: { ...stored.scope },
      record: structuredClone(stored.record),
      cursor: String(stored.seq),
    };
  }

  eventPoll(input: EventPollQuery): EventPollResult {
    if (input.afterCursor === null || input.afterCursor === undefined) {
      return {
        events: [],
        cursor: String(this.nextSeq),
        truncated: false,
        hasMore: false,
        invalidCursor: false,
      };
    }

    const invalid = {
      events: [],
      cursor: "",
      truncated: false,
      hasMore: false,
      invalidCursor: true,
    };
    if (!/^\d+$/.test(input.afterCursor)) {
      return invalid;
    }
    const parsedCursor = Number.parseInt(input.afterCursor, 10);
    if (!Number.isSafeInteger(parsedCursor) || parsedCursor > this.nextSeq) {
      return invalid;
    }
    const minTs =
      input.maxAgeMs !== null && input.maxAgeMs !== undefined ? input.nowMs - input.maxAgeMs : null;

    const out: EventRecord[] = [];
    const eventCursors: string[] = [];
    let totalBytes = 0;
    let lastSeq = parsedCursor;
    let truncated = false;
    let hasMore = false;

    for (const stored of this.events) {
      if (stored.seq <= parsedCursor) continue;
      if (stored.record.name !== input.name) continue;
      if (!scopesEqual(stored.scope, input.scope)) continue;
      if (input.arguments !== undefined && !matchesFilter(input.arguments, stored.record.data)) {
        continue;
      }
      if (minTs !== null && stored.createdAtMs < minTs) {
        truncated = true;
        lastSeq = stored.seq;
        continue;
      }
      const itemBytes = utf8Encoder.encode(JSON.stringify(stored.record)).byteLength;
      if (itemBytes > input.maxBytes) {
        truncated = true;
        lastSeq = stored.seq;
        continue;
      }
      if (out.length >= input.limit || totalBytes + itemBytes > input.maxBytes) {
        hasMore = true;
        break;
      }
      totalBytes += itemBytes;
      lastSeq = stored.seq;
      eventCursors.push(String(stored.seq));
      out.push(structuredClone(stored.record));
    }

    const cursor = hasMore ? String(lastSeq) : String(Math.max(this.nextSeq, lastSeq));
    return { events: out, eventCursors, cursor, truncated, hasMore, invalidCursor: false };
  }

  private pruneExpiredWebhooks(nowMs: number): void {
    for (const [id, sub] of this.subscriptions) {
      if (sub.expiresAtMs !== undefined && sub.expiresAtMs !== null && nowMs >= sub.expiresAtMs) {
        this.subscriptions.delete(id);
      }
    }
    for (const [key, until] of this.verifications) {
      if (nowMs >= until) {
        this.verifications.delete(key);
      }
    }
  }

  subscriptionGet(id: string): WebhookSubscriptionRecord | null {
    const found = this.subscriptions.get(id);
    return found ? structuredClone(found) : null;
  }

  subscriptionPutIfVersion(
    expectedVersion: number,
    record: WebhookSubscriptionRecord,
    maxPerCaller: number,
    nowMs: number,
  ): SubscriptionPutStatus {
    this.pruneExpiredWebhooks(nowMs);
    if (expectedVersion === 0) {
      if (this.subscriptions.has(record.id)) {
        return "conflict";
      }
      let liveForCaller = 0;
      for (const sub of this.subscriptions.values()) {
        if (callersEqual(sub.caller, record.caller)) {
          liveForCaller += 1;
        }
      }
      if (liveForCaller >= maxPerCaller) {
        return "quota_exceeded";
      }
      this.subscriptions.set(record.id, structuredClone(record));
      return "ok";
    }
    const existing = this.subscriptions.get(record.id);
    if (existing === undefined || existing.version !== expectedVersion) {
      return "conflict";
    }
    this.subscriptions.set(record.id, structuredClone(record));
    return "ok";
  }

  subscriptionDelete(id: string): boolean {
    return this.subscriptions.delete(id);
  }

  subscriptionCount(caller: Caller, nowMs: number): number {
    this.pruneExpiredWebhooks(nowMs);
    let count = 0;
    for (const sub of this.subscriptions.values()) {
      if (callersEqual(sub.caller, caller)) {
        count += 1;
      }
    }
    return count;
  }

  subscriptionFindMatching(
    eventName: string,
    scope: EventScope,
    nowMs: number,
    limit: number,
    afterId: string | null,
  ): WebhookSubscriptionPage {
    if (!isValidScope(scope) || limit <= 0) {
      return { subscriptions: [], hasMore: false };
    }
    this.pruneExpiredWebhooks(nowMs);
    const matched: WebhookSubscriptionRecord[] = [];
    for (const id of [...this.subscriptions.keys()].sort()) {
      if (afterId !== null && id <= afterId) continue;
      const sub = this.subscriptions.get(id);
      if (sub === undefined) continue;
      if (
        sub.eventName !== eventName ||
        !scopesEqual(sub.scope, scope) ||
        !sub.active ||
        !sub.verified
      ) {
        continue;
      }
      if (matched.length >= limit) {
        return { subscriptions: matched, hasMore: true };
      }
      matched.push(structuredClone(sub));
    }
    return { subscriptions: matched, hasMore: false };
  }

  verificationGet(key: string, nowMs: number): boolean {
    const until = this.verifications.get(key);
    if (until === undefined) {
      return false;
    }
    if (nowMs >= until) {
      this.verifications.delete(key);
      return false;
    }
    return true;
  }

  verificationPut(key: string, verifiedUntilMs: number): void {
    this.verifications.set(key, verifiedUntilMs);
  }
}

export async function createLeary<
  const C extends Record<string, CapabilityDefinition>,
  const E extends Record<string, EventDefinition>,
>(options: LearyOptions<C, E>): Promise<LearyInstance<E>> {
  const wasmSource = options.wasm ?? (await loadBundledWasm());
  const capabilities = new Map<string, CapabilityDefinition>(
    Object.entries(options.capabilities ?? {}),
  );

  const serverConfig = {
    name: options.name,
    version: options.version,
    ...(options.instructions !== undefined ? { instructions: options.instructions } : {}),
    ...(options.labels !== undefined ? { labels: options.labels } : {}),
    tools: Object.entries(options.tools ?? {}).map(([name, tool]) => ({
      name,
      ...(tool.description !== undefined ? { description: tool.description } : {}),
      ...("capability" in tool
        ? {
            ...("inputSchema" in tool ? { inputSchema: tool.inputSchema } : {}),
            handler: { kind: "direct", capability: tool.capability },
          }
        : {
            inputSchema: tool.inputSchema,
            handler: { kind: "workflow", source: tool.source },
          }),
    })),
    capabilities: [...capabilities].map(([name, cap]) => ({
      name,
      ...(cap.input !== undefined ? { inputSchema: cap.input } : {}),
      ...(cap.workflowCallable !== undefined ? { workflowCallable: cap.workflowCallable } : {}),
      ...(cap.returnsLabels !== undefined ? { returnsLabels: cap.returnsLabels } : {}),
      ...(cap.returnFieldLabels !== undefined ? { returnFieldLabels: cap.returnFieldLabels } : {}),
      ...(cap.acceptsLabels !== undefined ? { acceptsLabels: cap.acceptsLabels } : {}),
    })),
    events: Object.entries(options.events ?? {}).map(([name, ev]) => ({
      name,
      ...(ev.title !== undefined ? { title: ev.title } : {}),
      ...(ev.description !== undefined ? { description: ev.description } : {}),
      ...(ev.delivery !== undefined ? { delivery: ev.delivery } : {}),
      ...(ev.payload !== undefined ? { payloadSchema: ev.payload } : {}),
      ...(ev.filterable !== undefined ? { filterable: ev.filterable } : {}),
      ...(ev.payloadFieldLabels !== undefined ? { payloadFieldLabels: ev.payloadFieldLabels } : {}),
      ...(ev.acceptsLabels !== undefined ? { acceptsLabels: ev.acceptsLabels } : {}),
    })),
    ...(options.limits !== undefined ? { limits: options.limits } : {}),
    ...(options.taskTtlMs !== undefined ? { taskTtlMs: options.taskTtlMs } : {}),
    ...(options.pollIntervalMs !== undefined ? { pollIntervalMs: options.pollIntervalMs } : {}),
    ...(options.claimLeaseMs !== undefined ? { claimLeaseMs: options.claimLeaseMs } : {}),
    ...(options.maxEventPollLimit !== undefined
      ? { maxEventPollLimit: options.maxEventPollLimit }
      : {}),
    ...(options.maxEventPollBytes !== undefined
      ? { maxEventPollBytes: options.maxEventPollBytes }
      : {}),
    ...(options.maxStepTurns !== undefined ? { maxStepTurns: options.maxStepTurns } : {}),
    ...(options.maxWakeBatch !== undefined ? { maxWakeBatch: options.maxWakeBatch } : {}),
    ...(options.maxActiveSteps !== undefined ? { maxActiveSteps: options.maxActiveSteps } : {}),
    ...(options.defaultStreamHeartbeatMs !== undefined
      ? { defaultStreamHeartbeatMs: options.defaultStreamHeartbeatMs }
      : {}),
    ...(options.minStreamHeartbeatMs !== undefined
      ? { minStreamHeartbeatMs: options.minStreamHeartbeatMs }
      : {}),
    ...(options.maxStreamHeartbeatMs !== undefined
      ? { maxStreamHeartbeatMs: options.maxStreamHeartbeatMs }
      : {}),
    ...(options.webhooks !== undefined ? { webhooks: options.webhooks } : {}),
  };

  const store = options.store ?? new InMemoryStore();
  const hasWebhookEvents = Object.values(options.events ?? {}).some(
    (ev) => ev.delivery !== undefined && ev.delivery.includes("webhook"),
  );
  const subscriptionStore: WebhookSubscriptionStore | undefined =
    options.subscriptionStore ?? (isWebhookSubscriptionStore(store) ? store : undefined);
  if (hasWebhookEvents && subscriptionStore === undefined) {
    throw new Error(
      "events with webhook delivery require a WebhookSubscriptionStore (pass subscriptionStore or implement it on store)",
    );
  }
  const webhookDeliverer: WebhookDeliverer | undefined = hasWebhookEvents
    ? (options.deliverWebhook ?? createNodeWebhookDeliverer())
    : options.deliverWebhook;

  let webhooksClosed = false;
  const webhooksAbort = new AbortController();
  const webhookTimers = new Set<ReturnType<typeof setTimeout>>();
  const webhookTasks = new Set<Promise<void>>();
  const activeWebhookPumps = new Set<string>();
  const dirtyWebhookPumps = new Set<string>();
  const dirtyWebhookEpochs = new Map<string, number>();
  let wakeEpochCounter = 0;
  const pendingReplayOpts = new Map<string, { maxAgeMs?: number; nowMs: number }>();
  const webhookSubAborts = new Map<string, AbortController>();
  const deliverySlotPool = createFairSlotPool(MAX_CONCURRENT_WEBHOOK_DELIVERIES);
  const verifySlotPool = createFairSlotPool(MAX_CONCURRENT_WEBHOOK_DELIVERIES, 64);

  function trackWebhookTask(promise: Promise<void>): void {
    webhookTasks.add(promise);
    void promise.finally(() => {
      webhookTasks.delete(promise);
    });
  }

  function waitWebhookDelay(delayMs: number, signal?: AbortSignal): Promise<boolean> {
    if (webhooksClosed || signal?.aborted || delayMs <= 0) {
      return Promise.resolve(!webhooksClosed && !signal?.aborted);
    }
    return new Promise<boolean>((resolve) => {
      const cleanup = () => {
        clearTimeout(timer);
        webhookTimers.delete(timer);
        webhooksAbort.signal.removeEventListener("abort", onClose);
        if (signal !== undefined) {
          signal.removeEventListener("abort", onClose);
        }
      };
      const onClose = () => {
        cleanup();
        resolve(false);
      };
      const timer = setTimeout(() => {
        cleanup();
        resolve(!webhooksClosed && !signal?.aborted);
      }, delayMs);
      if (typeof timer === "object" && "unref" in timer) {
        timer.unref();
      }
      webhookTimers.add(timer);
      webhooksAbort.signal.addEventListener("abort", onClose, { once: true });
      if (signal !== undefined) {
        signal.addEventListener("abort", onClose, { once: true });
      }
    });
  }

  async function reportWebhookError(
    error: unknown,
    context: { subscriptionId?: string; eventId?: string },
  ): Promise<void> {
    if (options.onWebhookError === undefined) {
      return;
    }
    try {
      await options.onWebhookError(error, context);
    } catch {
      // Never let a user error logger break delivery processing.
    }
  }

  function cancelSubscriptionPump(
    subId: string,
    snapshot?: { abort: AbortController | undefined; epoch: number },
  ): void {
    if (snapshot !== undefined) {
      snapshot.abort?.abort(new Error("subscription cancelled"));
      const currentEpoch = dirtyWebhookEpochs.get(subId) ?? 0;
      if (currentEpoch > snapshot.epoch) {
        return;
      }
      if (snapshot.abort !== undefined && webhookSubAborts.get(subId) !== snapshot.abort) {
        return;
      }
    }
    dirtyWebhookPumps.delete(subId);
    dirtyWebhookEpochs.delete(subId);
    pendingReplayOpts.delete(subId);
    const activeAbort = webhookSubAborts.get(subId);
    if (activeAbort !== undefined) {
      activeAbort.abort(new Error("subscription cancelled"));
      webhookSubAborts.delete(subId);
    }
  }

  function snapshotSubscriptionPump(subId: string): {
    abort: AbortController | undefined;
    epoch: number;
  } {
    return { abort: webhookSubAborts.get(subId), epoch: wakeEpochCounter };
  }

  function wakeSubscription(
    subId: string,
    replayOpts?: { maxAgeMs?: number; nowMs: number },
  ): void {
    if (!hasWebhookEvents || webhooksClosed || webhookDeliverer === undefined) {
      return;
    }
    wakeEpochCounter += 1;
    dirtyWebhookEpochs.set(subId, wakeEpochCounter);
    if (replayOpts !== undefined) {
      pendingReplayOpts.set(subId, replayOpts);
    }
    dirtyWebhookPumps.add(subId);
    if (!activeWebhookPumps.has(subId)) {
      activeWebhookPumps.add(subId);
      trackWebhookTask(runSubscriptionPump(subId));
    }
  }

  async function runSubscriptionPump(subId: string): Promise<void> {
    const deliverer = webhookDeliverer;
    if (deliverer === undefined) {
      activeWebhookPumps.delete(subId);
      return;
    }
    const subAbort = new AbortController();
    const onGlobalClose = () => {
      subAbort.abort(webhooksAbort.signal.reason);
    };
    if (webhooksAbort.signal.aborted) {
      subAbort.abort(webhooksAbort.signal.reason);
    } else {
      webhooksAbort.signal.addEventListener("abort", onGlobalClose, { once: true });
    }
    webhookSubAborts.set(subId, subAbort);

    let consecutiveStoreErrors = 0;

    try {
      while (!webhooksClosed && !subAbort.signal.aborted) {
        dirtyWebhookPumps.delete(subId);
        let replayOpts = pendingReplayOpts.get(subId);
        pendingReplayOpts.delete(subId);

        let skipAfterCursor: string | undefined;
        let prevSkipCursor: string | undefined;

        while (!webhooksClosed && !subAbort.signal.aborted) {
          let page: WebhookReplayPage | null;
          try {
            const liveNow = now();
            const effectiveMaxAgeMs =
              replayOpts?.maxAgeMs !== undefined
                ? replayOpts.maxAgeMs + Math.max(0, liveNow - replayOpts.nowMs)
                : undefined;
            const { response } = await drive({
              cmd: "start_webhook_replay",
              subscriptionId: subId,
              ...(skipAfterCursor !== undefined ? { cursor: skipAfterCursor } : {}),
              ...(effectiveMaxAgeMs !== undefined ? { maxAgeMs: effectiveMaxAgeMs } : {}),
              nowMs: liveNow,
            });
            page = response as WebhookReplayPage | null;
            replayOpts = undefined;
          } catch (err) {
            await reportWebhookError(err, { subscriptionId: subId });
            consecutiveStoreErrors += 1;
            if (consecutiveStoreErrors > MAX_PUMP_STORE_RETRIES) {
              return;
            }
            const backoffMs = Math.min(5_000, 50 * 2 ** (consecutiveStoreErrors - 1));
            const keepGoing = await waitWebhookDelay(backoffMs, subAbort.signal);
            if (!keepGoing) {
              return;
            }
            continue;
          }

          if (page === null || !page.ok) {
            await reportWebhookError(new Error(page?.error ?? "webhook replay failed"), {
              subscriptionId: subId,
            });
            return;
          }
          if (page.stop) {
            return;
          }

          if (page.delivery === null) {
            consecutiveStoreErrors = 0;
            if (
              page.hasMore &&
              page.nextCursor !== null &&
              page.nextCursor !== prevSkipCursor &&
              page.nextCursor !== skipAfterCursor
            ) {
              prevSkipCursor = skipAfterCursor;
              skipAfterCursor = page.nextCursor;
              continue;
            }
            break;
          }

          skipAfterCursor = undefined;
          prevSkipCursor = undefined;

          const item = page.delivery;
          let attempt = 1;
          let currentUrl = item.url;
          let currentHeaders = item.headers;

          while (!webhooksClosed && !subAbort.signal.aborted) {
            const postRes: WebhookDeliveryResponse = await deliverySlotPool
              .run(item.fairKey ?? subId, subAbort.signal, () =>
                safeDeliverWebhook(deliverer, {
                  url: currentUrl,
                  headers: currentHeaders,
                  body: item.body,
                  signal: subAbort.signal,
                }),
              )
              .catch((): WebhookDeliveryResponse => ({ error: "timeout" }));

            if (webhooksClosed || subAbort.signal.aborted) {
              return;
            }

            // Retry only the outcome store write without ever re-POSTing the delivered event.
            let outcome: WebhookOutcomeReply | null = null;
            let outcomeErrors = 0;
            while (!webhooksClosed && !subAbort.signal.aborted) {
              try {
                const { response: outcomeRaw } = await drive({
                  cmd: "start_webhook_record_outcome",
                  subscriptionId: subId,
                  eventCursor: item.eventCursor,
                  ...(item.generation !== undefined ? { expectedGeneration: item.generation } : {}),
                  ...(item.resetCursor === true ? { resetCursor: true } : {}),
                  ...(postRes.status !== undefined ? { status: postRes.status } : {}),
                  ...(postRes.error !== undefined ? { error: postRes.error } : {}),
                  attempt,
                  nowMs: now(),
                });
                outcome = outcomeRaw as WebhookOutcomeReply | null;
                consecutiveStoreErrors = 0;
                break;
              } catch (err) {
                await reportWebhookError(err, { subscriptionId: subId });
                outcomeErrors += 1;
                if (outcomeErrors > MAX_PUMP_STORE_RETRIES) {
                  return;
                }
                const backoffMs = Math.min(5_000, 50 * 2 ** (outcomeErrors - 1));
                const keepGoing = await waitWebhookDelay(backoffMs, subAbort.signal);
                if (!keepGoing) {
                  return;
                }
              }
            }

            if (webhooksClosed || subAbort.signal.aborted) {
              return;
            }
            if (outcome === null || !outcome.ok) {
              await reportWebhookError(new Error(outcome?.error ?? "webhook outcome failed"), {
                subscriptionId: subId,
              });
              return;
            }
            if (outcome.stop || outcome.suspended) {
              return;
            }
            if (!outcome.retry) {
              break;
            }

            const suggested = outcome.retryDelayMs ?? 1_000;
            const delayMs =
              options.webhookRetryDelayMs !== undefined
                ? Math.max(0, options.webhookRetryDelayMs(attempt, suggested))
                : suggested;
            const keepGoing = await waitWebhookDelay(delayMs, subAbort.signal);
            if (!keepGoing) {
              return;
            }

            attempt += 1;
            let resigned: WebhookResignReply | null = null;
            let resignErrors = 0;
            while (!webhooksClosed && !subAbort.signal.aborted) {
              try {
                const { response: resignRaw } = await drive({
                  cmd: "start_webhook_resign",
                  subscriptionId: subId,
                  ...(item.generation !== undefined ? { expectedGeneration: item.generation } : {}),
                  webhookId: item.webhookId,
                  body: item.body,
                  nowMs: now(),
                });
                resigned = resignRaw as WebhookResignReply | null;
                break;
              } catch (err) {
                await reportWebhookError(err, { subscriptionId: subId });
                resignErrors += 1;
                if (resignErrors > MAX_PUMP_STORE_RETRIES) {
                  return;
                }
                const backoffMs = Math.min(5_000, 50 * 2 ** (resignErrors - 1));
                const keepResigning = await waitWebhookDelay(backoffMs, subAbort.signal);
                if (!keepResigning) {
                  return;
                }
              }
            }
            if (webhooksClosed || subAbort.signal.aborted) {
              return;
            }
            if (resigned === null || !resigned.ok) {
              await reportWebhookError(new Error(resigned?.error ?? "webhook resign failed"), {
                subscriptionId: subId,
              });
              return;
            }
            if (resigned.stop) {
              return;
            }
            currentUrl = resigned.url;
            currentHeaders = resigned.headers;
          }
        }

        if (!dirtyWebhookPumps.has(subId)) {
          return;
        }
      }
    } catch (err) {
      await reportWebhookError(err, { subscriptionId: subId });
    } finally {
      webhooksAbort.signal.removeEventListener("abort", onGlobalClose);
      if (webhookSubAborts.get(subId) === subAbort) {
        webhookSubAborts.delete(subId);
      }
      activeWebhookPumps.delete(subId);
      if (!webhooksClosed && dirtyWebhookPumps.has(subId)) {
        activeWebhookPumps.add(subId);
        trackWebhookTask(runSubscriptionPump(subId));
      } else {
        dirtyWebhookEpochs.delete(subId);
      }
    }
  }

  async function runWebhookDispatch(
    scope: EventScope,
    eventId: string,
    signal?: AbortSignal,
  ): Promise<WebhookDispatchResult> {
    if (!hasWebhookEvents || webhooksClosed) {
      return { queued: 0 };
    }
    let afterId: string | null = null;
    let queued = 0;
    for (let pages = 0; pages < 512; pages++) {
      if (webhooksClosed || signal?.aborted) {
        break;
      }
      let page: WebhookDispatchPage | null = null;
      let dispatchErrors = 0;
      while (!webhooksClosed && !signal?.aborted) {
        try {
          const { response } = await drive(
            {
              cmd: "start_webhook_dispatch",
              scope,
              eventId,
              ...(afterId !== null ? { afterId } : {}),
              nowMs: now(),
            },
            signal,
          );
          page = response as WebhookDispatchPage | null;
          break;
        } catch (err) {
          dispatchErrors += 1;
          if (dispatchErrors > 3 || signal?.aborted || webhooksClosed) {
            throw err;
          }
          await waitWebhookDelay(50 * 2 ** (dispatchErrors - 1), signal);
        }
      }
      if (webhooksClosed || signal?.aborted) {
        break;
      }
      if (page === null || !page.ok) {
        throw new Error(page?.error ?? "webhook dispatch failed");
      }
      for (const subId of page.subscriptionIds) {
        wakeSubscription(subId);
        queued += 1;
      }
      if (page.nextAfterId === null) {
        break;
      }
      afterId = page.nextAfterId;
    }
    return { queued };
  }

  function scheduleWebhookEventDispatch(scope: EventScope, eventId: string): void {
    if (!hasWebhookEvents || webhooksClosed) {
      return;
    }
    const task = (async () => {
      try {
        if (options.onWebhookDispatch !== undefined) {
          await options.onWebhookDispatch({ scope, eventId });
        } else {
          await runWebhookDispatch(scope, eventId);
        }
      } catch (err) {
        await reportWebhookError(err, { eventId });
      }
    })();
    trackWebhookTask(task);
  }

  if (
    options.streamPollIntervalMs !== undefined &&
    (!Number.isSafeInteger(options.streamPollIntervalMs) ||
      options.streamPollIntervalMs < 1 ||
      options.streamPollIntervalMs > MAX_STREAM_TIMER_MS)
  ) {
    throw new TypeError(`streamPollIntervalMs must be an integer in 1..=${MAX_STREAM_TIMER_MS}`);
  }
  const streamPollIntervalMs = options.streamPollIntervalMs;
  const streamListeners = new Map<string, Set<() => void>>();
  let inFlightStreamPolls = 0;
  const streamPollWaiters: Array<() => void> = [];

  async function withStreamPollSlot<T>(
    signal: AbortSignal | undefined,
    run: () => Promise<T>,
  ): Promise<T> {
    if (signal?.aborted) {
      throw abortError(signal);
    }
    if (inFlightStreamPolls < MAX_CONCURRENT_STREAM_POLLS) {
      inFlightStreamPolls += 1;
    } else {
      await new Promise<void>((resolve, reject) => {
        const grant = () => {
          if (signal !== undefined) {
            signal.removeEventListener("abort", onAbort);
          }
          resolve();
        };
        const onAbort = () => {
          const idx = streamPollWaiters.indexOf(grant);
          if (idx !== -1) {
            streamPollWaiters.splice(idx, 1);
          }
          reject(signal !== undefined ? abortError(signal) : new Error("aborted"));
        };
        streamPollWaiters.push(grant);
        if (signal !== undefined) {
          signal.addEventListener("abort", onAbort, { once: true });
        }
      });
    }
    try {
      if (signal?.aborted) {
        throw abortError(signal);
      }
      return await run();
    } finally {
      const next = streamPollWaiters.shift();
      if (next !== undefined) {
        next();
      } else {
        inFlightStreamPolls -= 1;
      }
    }
  }

  function notifyEventAppended(scope: EventScope, eventName: string, eventId: string): void {
    const listeners = streamListeners.get(eventStreamKey(scope, eventName));
    if (listeners !== undefined) {
      for (const listener of listeners) {
        listener();
      }
    }
    scheduleWebhookEventDispatch(scope, eventId);
  }

  let maxHostStepTurns = 1_024;
  async function bootBridge(): Promise<WasmBridge> {
    const fresh = await WasmBridge.instantiate(wasmSource);
    const initReply = fresh.call<WasmReply>({ cmd: "init", config: serverConfig });
    if (!initReply.ok) {
      throw new Error(`leary init failed: ${initReply.error}`);
    }
    if (initReply.maxHostStepTurns !== undefined) {
      maxHostStepTurns = initReply.maxHostStepTurns;
    }
    return fresh;
  }

  let bridge = await bootBridge();
  let rebootPromise: Promise<WasmBridge> | null = null;
  const now = options.now ?? (() => Date.now());

  async function recoverBridge(failedBridge: WasmBridge): Promise<WasmBridge> {
    if (bridge !== failedBridge && !bridge.isPoisoned()) {
      return bridge;
    }
    if (rebootPromise === null) {
      rebootPromise = bootBridge()
        .then((fresh) => {
          bridge = fresh;
          return fresh;
        })
        .finally(() => {
          rebootPromise = null;
        });
    }
    return rebootPromise;
  }

  async function ensureHealthyBridge(): Promise<WasmBridge> {
    if (bridge.isPoisoned()) {
      return recoverBridge(bridge);
    }
    return bridge;
  }

  async function abortActiveStep(activeBridge: WasmBridge, stepId: number): Promise<string[]> {
    if (activeBridge.isPoisoned()) {
      return [];
    }
    const collectedWakes: string[] = [];
    let reply = activeBridge.call<WasmReply>({ cmd: "abort_step", stepId, nowMs: now() });
    for (let i = 0; i < 8; i++) {
      if (!reply.ok || !reply.output) {
        if (!reply.ok) {
          if (reply.wakes) {
            collectedWakes.push(...reply.wakes);
          }
          if (reply.abortStepId !== undefined && !activeBridge.isPoisoned()) {
            reply = activeBridge.call<WasmReply>({
              cmd: "abort_step",
              stepId: reply.abortStepId,
              nowMs: now(),
            });
            continue;
          }
        }
        return collectedWakes;
      }
      if (reply.output.status !== "need_effect") {
        if (reply.output.wakes) {
          collectedWakes.push(...reply.output.wakes);
        }
        return collectedWakes;
      }
      const compStepId = reply.output.stepId;
      try {
        const compResult = await executeEffect(
          reply.output.effect,
          store,
          subscriptionStore,
          webhookDeliverer,
          capabilities,
          undefined,
          notifyEventAppended,
          snapshotSubscriptionPump,
          cancelSubscriptionPump,
          verifySlotPool,
          "abort",
        );
        if (activeBridge.isPoisoned()) {
          return collectedWakes;
        }
        reply = activeBridge.call<WasmReply>({
          cmd: "resume_step",
          stepId: compStepId,
          result: compResult,
          nowMs: now(),
        });
      } catch {
        if (activeBridge.isPoisoned()) {
          return collectedWakes;
        }
        reply = activeBridge.call<WasmReply>({
          cmd: "abort_step",
          stepId: compStepId,
          nowMs: now(),
        });
      }
    }
    if (!activeBridge.isPoisoned() && reply.ok && reply.output) {
      if (reply.output.status === "done" && reply.output.wakes) {
        collectedWakes.push(...reply.output.wakes);
      } else if (reply.output.status === "need_effect") {
        activeBridge.call<WasmReply>({ cmd: "cancel_step", stepId: reply.output.stepId });
      }
    } else if (!reply.ok) {
      if (reply.wakes) {
        collectedWakes.push(...reply.wakes);
      }
      if (reply.abortStepId !== undefined && !activeBridge.isPoisoned()) {
        activeBridge.call<WasmReply>({ cmd: "cancel_step", stepId: reply.abortStepId });
      }
    }
    return collectedWakes;
  }

  async function drive(
    initialCommand: Record<string, unknown>,
    signal?: AbortSignal,
    wakeDepth = 0,
  ): Promise<{ response: Record<string, unknown> | null; wakes: string[] }> {
    if (signal?.aborted) {
      throw abortError(signal);
    }

    const activeBridge = await ensureHealthyBridge();
    let activeStepId: number | null = null;
    const preservedWakes: string[] = [];

    try {
      let reply = activeBridge.call<WasmReply>(initialCommand);
      if (!reply.ok || !reply.output) {
        if (!reply.ok) {
          if (reply.abortStepId !== undefined) {
            activeStepId = reply.abortStepId;
          }
          if (reply.wakes) {
            preservedWakes.push(...reply.wakes);
          }
        }
        throw new Error(reply.ok ? "missing step output" : reply.error);
      }

      let step: StepOutput = reply.output;
      let turns = 0;

      while (step.status === "need_effect") {
        activeStepId = step.stepId;
        turns += 1;
        if (turns > maxHostStepTurns) {
          throw new Error("host step-loop turn limit exceeded");
        }
        if (signal?.aborted) {
          throw abortError(signal);
        }

        const awaitSettlement =
          step.effect.kind === "event_append" ||
          step.effect.kind === "task_put_if_version" ||
          step.effect.kind === "subscription_put_if_version" ||
          step.effect.kind === "subscription_delete";
        const fairKey = extractCallerFairKey(initialCommand["caller"]);
        const result = awaitSettlement
          ? await executeEffect(
              step.effect,
              store,
              subscriptionStore,
              webhookDeliverer,
              capabilities,
              signal,
              notifyEventAppended,
              snapshotSubscriptionPump,
              cancelSubscriptionPump,
              verifySlotPool,
              fairKey,
            )
          : await raceWithAbort(
              executeEffect(
                step.effect,
                store,
                subscriptionStore,
                webhookDeliverer,
                capabilities,
                signal,
                notifyEventAppended,
                snapshotSubscriptionPump,
                cancelSubscriptionPump,
                verifySlotPool,
                fairKey,
              ),
              signal,
            );

        if (step.effect.kind !== "event_append" && signal?.aborted) {
          throw abortError(signal);
        }

        reply = activeBridge.call<WasmReply>({
          cmd: "resume_step",
          stepId: step.stepId,
          result,
          nowMs: now(),
        });
        if (!reply.ok || !reply.output) {
          if (!reply.ok) {
            if (reply.abortStepId !== undefined) {
              activeStepId = reply.abortStepId;
            } else if (reply.wakes !== undefined) {
              activeStepId = null;
            }
            if (reply.wakes) {
              preservedWakes.push(...reply.wakes);
            }
          }
          throw new Error(reply.ok ? "missing step output" : reply.error);
        }
        activeStepId = null;
        step = reply.output;
      }
      return { response: step.response, wakes: step.wakes ?? [] };
    } catch (err) {
      if (activeBridge.isPoisoned()) {
        await recoverBridge(activeBridge);
      } else if (activeStepId !== null) {
        preservedWakes.push(...(await abortActiveStep(activeBridge, activeStepId)));
      }
      if (preservedWakes.length > 0) {
        await dispatchWakes(preservedWakes, wakeDepth);
      }
      throw err;
    }
  }

  async function dispatchWakes(wakes: readonly string[], startDepth = 0): Promise<void> {
    const queue: Array<{ token: string; depth: number }> = wakes.map((token) => ({
      token,
      depth: startDepth,
    }));
    while (queue.length > 0) {
      const item = queue.shift();
      if (item === undefined) {
        break;
      }
      if (options.onWakeContinuation !== undefined) {
        try {
          await options.onWakeContinuation(item.token);
        } catch (err) {
          await reportWakeError(options.onWakeError, err, item.token);
        }
        continue;
      }
      if (item.depth >= MAX_INLINE_WAKE_DEPTH) {
        await reportWakeError(
          options.onWakeError,
          new Error("inline wake depth limit exceeded"),
          item.token,
        );
        continue;
      }
      try {
        const { page, wakes: childWakes } = await runWakePage(
          { cmd: "start_continue_wake", token: item.token },
          Number.POSITIVE_INFINITY,
          undefined,
          item.depth + 1,
        );
        if (page.continuation !== null) {
          queue.unshift({ token: page.continuation, depth: item.depth });
        }
        for (const child of childWakes) {
          queue.push({ token: child, depth: item.depth + 1 });
        }
      } catch (err) {
        await reportWakeError(options.onWakeError, err, item.token);
      }
    }
  }

  async function runWakePage(
    command: Record<string, unknown>,
    budget: number,
    signal?: AbortSignal,
    wakeDepth = 0,
  ): Promise<{ page: Extract<WakePage, { ok: true }>; wakes: string[] }> {
    const { response, wakes } = await drive(
      { ...command, ...(Number.isFinite(budget) ? { maxWake: budget } : {}), nowMs: now() },
      signal,
      wakeDepth,
    );
    const page = response as WakePage | null;
    if (page === null || !page.ok) {
      const code = page?.code ?? "internal";
      const message = page?.error ?? "missing wake response";
      if (REJECTION_CODES.has(code)) {
        throw new EventRejectedError(code as EventRejectionCode, message);
      }
      throw code === "invalid_token" || code === "event_not_found"
        ? new LearyError(message)
        : new Error(`leary wake failed: ${message}`);
    }
    return { page, wakes };
  }

  async function drainWake(
    seed: WakeResult,
    maxWake: number,
    signal: AbortSignal | undefined,
    initialWakes: readonly string[],
  ): Promise<WakeResult> {
    const result = { resumed: [...seed.resumed], failed: [...seed.failed], pending: seed.pending };
    const pendingWakes = [...initialWakes];
    let budget = maxWake - result.resumed.length - result.failed.length;
    try {
      while (result.pending !== null && budget > 0) {
        const { page, wakes } = await runWakePage(
          { cmd: "start_continue_wake", token: result.pending },
          budget,
          signal,
        );
        pendingWakes.push(...wakes);
        result.resumed.push(...page.resumedTaskIds);
        result.failed.push(...page.failedTaskIds);
        budget -= page.resumedTaskIds.length + page.failedTaskIds.length;
        result.pending = page.continuation;
      }
    } finally {
      if (pendingWakes.length > 0) {
        await dispatchWakes(pendingWakes, 0);
      }
    }
    return result;
  }

  return {
    async handleRequest(caller, request, callOptions) {
      const reqNowMs = now();
      const { response, wakes } = await drive(
        { cmd: "start_request", caller, request, nowMs: reqNowMs },
        callOptions?.signal,
      );
      await dispatchWakes(wakes);
      if (hasWebhookEvents && !webhooksClosed) {
        const subWake = extractWebhookSubscribeWake(request, response);
        if (subWake !== null) {
          wakeSubscription(
            subWake.subscriptionId,
            subWake.maxAgeMs !== undefined
              ? { maxAgeMs: subWake.maxAgeMs, nowMs: reqNowMs }
              : undefined,
          );
        }
      }
      return response;
    },

    async openEventStream(caller, request, callOptions) {
      const signal = callOptions?.signal;
      const initialNowMs = now();

      let closedByServer = false;
      let terminationError: EventStreamTerminationError | null = null;
      let consumed = false;
      let cleanedUp = false;
      let dirty = false;
      let wakeup: (() => void) | null = null;
      let registeredKey: string | null = null;

      const triggerWake = () => {
        const fn = wakeup;
        wakeup = null;
        fn?.();
      };
      const onEvent = () => {
        dirty = true;
        triggerWake();
      };
      const unregisterListener = () => {
        if (registeredKey === null) {
          return;
        }
        const set = streamListeners.get(registeredKey);
        if (set !== undefined) {
          set.delete(onEvent);
          if (set.size === 0) {
            streamListeners.delete(registeredKey);
          }
        }
        registeredKey = null;
      };
      const registerListener = (key: string) => {
        if (registeredKey === key) {
          return;
        }
        unregisterListener();
        let listeners = streamListeners.get(key);
        if (listeners === undefined) {
          listeners = new Set();
          streamListeners.set(key, listeners);
        }
        listeners.add(onEvent);
        registeredKey = key;
      };

      // Subscribe before the opening poll so events appended mid-open mark `dirty` immediately.
      const preOpenName = extractStreamEventName(request);
      if (preOpenName !== null && isValidCallerIdentity(caller) && !signal?.aborted) {
        registerListener(eventStreamKey(callerEventScope(caller), preOpenName));
      }

      let opened: StreamOpenReply | null;
      try {
        const { response } = await withStreamPollSlot(signal, () =>
          drive({ cmd: "start_event_stream", caller, request, nowMs: initialNowMs }, signal),
        );
        opened = response as StreamOpenReply | null;
      } catch (err) {
        unregisterListener();
        throw err;
      }

      if (opened === null || !opened.ok) {
        unregisterListener();
        return {
          ok: false,
          response: opened?.error ?? {
            jsonrpc: "2.0",
            id: null,
            error: { code: -32603, message: "internal error" },
          },
        };
      }

      const subscriptionId = opened.subscriptionId;
      const heartbeatMs = opened.heartbeatMs;
      const eventName = opened.name;
      const subArgs = opened.arguments;
      const hasSubArgs = subArgs !== undefined && subArgs !== null;
      const initialFrames = opened.frames;
      const listenerKey = eventStreamKey(opened.scope, eventName);
      let replayMaxAgeMs = extractReplayMaxAgeMs(request);
      let cursor = opened.cursor;
      let hasMore = opened.hasMore;
      if (!hasMore) {
        replayMaxAgeMs = undefined;
      }

      const pollAbort = new AbortController();

      const onAbort = () => {
        cleanup();
        pollAbort.abort(signal?.reason);
        triggerWake();
      };
      const cleanup = () => {
        if (cleanedUp) {
          return;
        }
        cleanedUp = true;
        unregisterListener();
        if (signal !== undefined) {
          signal.removeEventListener("abort", onAbort);
        }
      };

      if (signal?.aborted) {
        cleanup();
        pollAbort.abort(signal.reason);
      } else {
        if (registeredKey !== listenerKey) {
          registerListener(listenerKey);
          dirty = true;
        }
        if (signal !== undefined) {
          signal.addEventListener("abort", onAbort, { once: true });
        }
      }

      const close = () => {
        if (!closedByServer) {
          closedByServer = true;
          cleanup();
          triggerWake();
        }
      };
      const terminate = (error: EventStreamTerminationError) => {
        if (terminationError === null) {
          terminationError = error;
          closedByServer = true;
          cleanup();
          pollAbort.abort(new Error("stream terminated"));
          triggerWake();
        }
      };

      async function* streamFrames(): AsyncGenerator<Record<string, unknown>, void, void> {
        let lastActivityAt = Date.now();
        let consecutiveErrors = 0;
        let nextRetryAt = 0;
        try {
          for (const frame of initialFrames) {
            if (signal?.aborted) {
              return;
            }
            if (terminationError !== null) {
              yield streamTerminatedNotification(subscriptionId, terminationError);
              yield streamCloseResult(subscriptionId);
              return;
            }
            lastActivityAt = Date.now();
            yield frame;
          }

          while (!signal?.aborted) {
            if (closedByServer) {
              if (terminationError !== null) {
                yield streamTerminatedNotification(subscriptionId, terminationError);
              }
              yield streamCloseResult(subscriptionId);
              return;
            }

            const nowWall = Date.now();
            const retryPending = nextRetryAt > 0;
            const retryDue = retryPending && nowWall >= nextRetryAt;
            let pollTimerFired = false;

            if (!hasMore && !dirty && !retryDue) {
              const heartbeatRemaining = Math.max(0, heartbeatMs - (nowWall - lastActivityAt));
              let waitMs =
                streamPollIntervalMs !== undefined
                  ? Math.min(heartbeatRemaining, streamPollIntervalMs)
                  : heartbeatRemaining;
              if (retryPending) {
                waitMs = Math.min(waitMs, Math.max(0, nextRetryAt - nowWall));
              }
              if (waitMs > 0) {
                pollTimerFired = await new Promise<boolean>((resolve) => {
                  const timer = setTimeout(() => {
                    wakeup = null;
                    resolve(true);
                  }, waitMs);
                  wakeup = () => {
                    clearTimeout(timer);
                    resolve(false);
                  };
                });
              } else {
                pollTimerFired = true;
              }
            }

            if (signal?.aborted) {
              return;
            }
            if (closedByServer) {
              if (terminationError !== null) {
                yield streamTerminatedNotification(subscriptionId, terminationError);
              }
              yield streamCloseResult(subscriptionId);
              return;
            }

            const afterWaitWall = Date.now();
            const heartbeatDue = afterWaitWall - lastActivityAt >= heartbeatMs;
            const retryReady = nextRetryAt > 0 && afterWaitWall >= nextRetryAt;
            const shouldPoll =
              dirty ||
              hasMore ||
              heartbeatDue ||
              retryReady ||
              (streamPollIntervalMs !== undefined && pollTimerFired);
            if (!shouldPoll) {
              continue;
            }
            dirty = false;
            nextRetryAt = 0;
            const prevCursor = cursor;

            try {
              const { response: pollRes } = await withStreamPollSlot(pollAbort.signal, () =>
                drive(
                  {
                    cmd: "start_event_stream_poll",
                    caller,
                    subscriptionId,
                    name: eventName,
                    ...(hasSubArgs ? { arguments: subArgs } : {}),
                    cursor,
                    ...(replayMaxAgeMs !== undefined ? { maxAgeMs: replayMaxAgeMs } : {}),
                    heartbeatMs,
                    emitHeartbeatIfEmpty: heartbeatDue,
                    nowMs: replayMaxAgeMs !== undefined ? initialNowMs : now(),
                  },
                  pollAbort.signal,
                ),
              );
              if (signal?.aborted) {
                return;
              }
              if (terminationError !== null) {
                yield streamTerminatedNotification(subscriptionId, terminationError);
                yield streamCloseResult(subscriptionId);
                return;
              }
              const polled = pollRes as StreamPollReply | null;
              if (polled === null || !polled.ok) {
                throw new Error(polled?.error ?? "missing stream poll response");
              }
              consecutiveErrors = 0;
              cursor = polled.cursor;
              // Guard against a misbehaving store reporting `hasMore: true` without advancing.
              if (polled.hasMore && polled.cursor === prevCursor) {
                hasMore = false;
                if (polled.frames.length === 0) {
                  consecutiveErrors = 1;
                  nextRetryAt = Date.now() + Math.min(heartbeatMs, 50);
                }
              } else {
                hasMore = polled.hasMore;
              }
              if (!hasMore) {
                replayMaxAgeMs = undefined;
              }
              for (const frame of polled.frames) {
                if (signal?.aborted) {
                  return;
                }
                if (terminationError !== null) {
                  yield streamTerminatedNotification(subscriptionId, terminationError);
                  yield streamCloseResult(subscriptionId);
                  return;
                }
                lastActivityAt = Date.now();
                yield frame;
              }
              if (polled.closed) {
                return;
              }
            } catch {
              if (signal?.aborted) {
                return;
              }
              if (closedByServer) {
                if (terminationError !== null) {
                  yield streamTerminatedNotification(subscriptionId, terminationError);
                }
                yield streamCloseResult(subscriptionId);
                return;
              }
              hasMore = false;
              consecutiveErrors += 1;
              const backoffMs = Math.min(heartbeatMs, 50 * 2 ** Math.min(consecutiveErrors - 1, 6));
              nextRetryAt = Date.now() + backoffMs;
              lastActivityAt = Date.now();
              yield {
                jsonrpc: "2.0",
                method: "notifications/events/error",
                params: {
                  error: { code: -32603, message: "InternalError" },
                  _meta: { "io.modelcontextprotocol/subscriptionId": subscriptionId },
                },
              };
            }
          }
        } finally {
          cleanup();
        }
      }

      const events: AsyncIterable<Record<string, unknown>> = {
        [Symbol.asyncIterator]() {
          if (consumed) {
            throw new Error("event stream already consumed");
          }
          consumed = true;
          const gen = streamFrames();
          return {
            next: () => gen.next(),
            return: async () => {
              cleanup();
              triggerWake();
              return gen.return();
            },
            throw: async (err: unknown) => {
              cleanup();
              triggerWake();
              return gen.throw(err);
            },
            [Symbol.asyncIterator]() {
              return this;
            },
          };
        },
      };

      return {
        ok: true,
        subscriptionId,
        heartbeatMs,
        events,
        close,
        terminate,
      };
    },

    async ingestEvent(scope, name, data, ingestOptions) {
      const maxWake = checkMaxWake(ingestOptions?.maxWake);
      const signal = ingestOptions?.signal;
      const { page: first, wakes } = await runWakePage(
        {
          cmd: "start_ingest_event",
          scope,
          name,
          data,
          ...(ingestOptions?.idempotencyKey !== undefined
            ? { idempotencyKey: ingestOptions.idempotencyKey }
            : {}),
        },
        maxWake,
        signal,
      );
      if (first.event === undefined || first.cursor === undefined) {
        throw new Error("leary ingest response missing event");
      }
      const seed = {
        resumed: first.resumedTaskIds,
        failed: first.failedTaskIds,
        pending: first.continuation,
      };
      const drained = await drainWake(seed, maxWake, signal, wakes);
      return {
        event: first.event,
        cursor: first.cursor,
        duplicate: first.duplicate === true,
        ...drained,
      };
    },

    async continueWake(token, wakeOptions) {
      const maxWake = checkMaxWake(wakeOptions?.maxWake);
      const signal = wakeOptions?.signal;
      const { page: first, wakes } = await runWakePage(
        { cmd: "start_continue_wake", token },
        maxWake,
        signal,
      );
      const seed = {
        resumed: first.resumedTaskIds,
        failed: first.failedTaskIds,
        pending: first.continuation,
      };
      return drainWake(seed, maxWake, signal, wakes);
    },

    async dispatchWebhooks(scope, eventId, callOptions) {
      return runWebhookDispatch(scope, eventId, callOptions?.signal);
    },

    resumeWebhookSubscription(subscriptionId) {
      if (subscriptionId.length > 0) {
        wakeSubscription(subscriptionId);
      }
    },

    async terminateWebhookSubscription(subscriptionId, error) {
      if (!hasWebhookEvents) {
        return false;
      }
      cancelSubscriptionPump(subscriptionId);
      const { response } = await drive({
        cmd: "start_webhook_terminate",
        subscriptionId,
        code: error.code,
        message: error.message,
        ...(error.data !== undefined ? { data: error.data } : {}),
        nowMs: now(),
      });
      const reply = response as WebhookTerminateReply | null;
      if (reply === null || !reply.ok || reply.delivery === null) {
        return false;
      }
      if (webhookDeliverer !== undefined && !webhooksClosed) {
        await safeDeliverWebhook(webhookDeliverer, {
          url: reply.delivery.url,
          headers: reply.delivery.headers,
          body: reply.delivery.body,
          signal: webhooksAbort.signal,
        });
      }
      return true;
    },

    async flushWebhooks() {
      while (webhookTasks.size > 0) {
        await Promise.allSettled(webhookTasks);
      }
    },

    closeWebhooks() {
      if (webhooksClosed) {
        return;
      }
      webhooksClosed = true;
      webhooksAbort.abort(new Error("webhooks closed"));
      for (const timer of webhookTimers) {
        clearTimeout(timer);
      }
      webhookTimers.clear();
      dirtyWebhookPumps.clear();
      pendingReplayOpts.clear();
    },

    activeSteps() {
      if (bridge.isPoisoned()) {
        return 0;
      }
      const reply = bridge.call<WasmReply>({ cmd: "active_steps" });
      if (!reply.ok || reply.count === undefined) {
        throw new Error(reply.ok ? "missing active_steps count" : reply.error);
      }
      return reply.count;
    },
  };
}

const MAX_INLINE_WAKE_DEPTH = 4;
const MAX_CONCURRENT_STREAM_POLLS = 16;
const MAX_CONCURRENT_WEBHOOK_DELIVERIES = 16;
const MAX_PUMP_STORE_RETRIES = 5;
const MAX_STREAM_TIMER_MS = 86_400_000;

interface FairSlotPool {
  run<T>(key: string, signal: AbortSignal | undefined, task: () => Promise<T>): Promise<T>;
}

/**
 * Bounded concurrency pool with round-robin fairness across waiter keys so one tenant's
 * slow endpoints cannot starve another tenant behind a deep FIFO burst.
 */
function createFairSlotPool(maxConcurrent: number, maxQueued?: number): FairSlotPool {
  let inFlight = 0;
  let queuedTotal = 0;
  const queues = new Map<string, Array<() => void>>();
  const queuedKeys = new Set<string>();
  const keyOrder: string[] = [];

  const removeKeyFromOrder = (key: string): void => {
    queuedKeys.delete(key);
    const idx = keyOrder.indexOf(key);
    if (idx !== -1) {
      keyOrder.splice(idx, 1);
    }
  };

  const grantNext = (): boolean => {
    while (keyOrder.length > 0) {
      const key = keyOrder.shift();
      if (key === undefined) {
        break;
      }
      const bucket = queues.get(key);
      if (bucket === undefined || bucket.length === 0) {
        queues.delete(key);
        queuedKeys.delete(key);
        continue;
      }
      const next = bucket.shift();
      queuedTotal -= 1;
      if (bucket.length > 0) {
        keyOrder.push(key);
      } else {
        queues.delete(key);
        queuedKeys.delete(key);
      }
      if (next !== undefined) {
        next();
        return true;
      }
    }
    return false;
  };

  return {
    async run<T>(key: string, signal: AbortSignal | undefined, task: () => Promise<T>): Promise<T> {
      if (signal?.aborted) {
        throw abortError(signal);
      }
      if (inFlight < maxConcurrent) {
        inFlight += 1;
      } else {
        if (maxQueued !== undefined && queuedTotal >= maxQueued) {
          throw new Error("slot pool busy");
        }
        queuedTotal += 1;
        await new Promise<void>((resolve, reject) => {
          const grant = () => {
            if (signal !== undefined) {
              signal.removeEventListener("abort", onAbort);
            }
            resolve();
          };
          const onAbort = () => {
            const bucket = queues.get(key);
            if (bucket !== undefined) {
              const idx = bucket.indexOf(grant);
              if (idx !== -1) {
                bucket.splice(idx, 1);
                queuedTotal -= 1;
              }
              if (bucket.length === 0) {
                queues.delete(key);
                removeKeyFromOrder(key);
              }
            }
            reject(signal !== undefined ? abortError(signal) : new Error("aborted"));
          };
          let bucket = queues.get(key);
          if (bucket === undefined) {
            bucket = [];
            queues.set(key, bucket);
          }
          if (!queuedKeys.has(key)) {
            queuedKeys.add(key);
            keyOrder.push(key);
          }
          bucket.push(grant);
          if (signal !== undefined) {
            signal.addEventListener("abort", onAbort, { once: true });
          }
        });
      }
      try {
        if (signal?.aborted) {
          throw abortError(signal);
        }
        return await task();
      } finally {
        if (!grantNext()) {
          inFlight -= 1;
        }
      }
    },
  };
}

async function reportWakeError(
  handler: ((error: unknown, token: string) => void | Promise<void>) | undefined,
  error: unknown,
  token: string,
): Promise<void> {
  if (handler === undefined) {
    return;
  }
  try {
    await handler(error, token);
  } catch {
    // Keep committed emitter replies intact even if the host's error reporter throws.
  }
}

const MAX_WASM_WAKE = 0xffff_ffff;

function checkMaxWake(maxWake: number | undefined): number {
  if (maxWake === undefined || maxWake === Number.POSITIVE_INFINITY) {
    return Number.POSITIVE_INFINITY;
  }
  if (!Number.isSafeInteger(maxWake) || maxWake < 0) {
    throw new TypeError("maxWake must be a non-negative integer or Infinity");
  }
  return Math.min(maxWake, MAX_WASM_WAKE);
}

function abortError(signal: AbortSignal): Error {
  return signal.reason instanceof Error ? signal.reason : new Error("aborted");
}

function raceWithAbort<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) {
    return promise;
  }
  if (signal.aborted) {
    return Promise.reject(abortError(signal));
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => {
      reject(abortError(signal));
    };
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (err) => {
        signal.removeEventListener("abort", onAbort);
        reject(err);
      },
    );
  });
}

async function executeEffect(
  effect: Effect,
  store: LearyStore,
  subscriptionStore: WebhookSubscriptionStore | undefined,
  webhookDeliverer: WebhookDeliverer | undefined,
  capabilities: Map<string, CapabilityDefinition>,
  signal?: AbortSignal,
  onEventAppended?: (scope: EventScope, name: string, eventId: string) => void,
  onSubscriptionDeleteStart?: (subscriptionId: string) => {
    abort: AbortController | undefined;
    epoch: number;
  },
  onSubscriptionDeleted?: (
    subscriptionId: string,
    snapshot?: { abort: AbortController | undefined; epoch: number },
  ) => void,
  verifySlotPool?: FairSlotPool,
  fairKey = "default",
): Promise<Record<string, unknown>> {
  switch (effect.kind) {
    case "task_get":
      return { kind: "task", task: await store.taskGet(effect.taskId) };
    case "task_put_if_version":
      return { kind: "cas", ok: await store.taskPutIfVersion(effect.expectedVersion, effect.task) };
    case "task_find_waiters": {
      const page = await store.taskFindWaiters(
        effect.eventName,
        effect.scope,
        effect.limit,
        effect.afterTaskId ?? null,
        effect.eventCursor ?? null,
      );
      return { kind: "tasks", tasks: page.tasks, hasMore: page.hasMore };
    }
    case "event_append": {
      const { kind: _kind, ...input } = effect;
      const appended = await store.eventAppend(input);
      if (!appended.duplicate) {
        onEventAppended?.(input.scope, input.name, appended.record.eventId);
      }
      return {
        kind: "event_appended",
        record: appended.record,
        cursor: appended.cursor,
        duplicate: appended.duplicate,
      };
    }
    case "event_poll": {
      const polled = await store.eventPoll({
        scope: effect.scope,
        name: effect.name,
        arguments: effect.arguments,
        afterCursor: effect.afterCursor ?? null,
        maxAgeMs: effect.maxAgeMs ?? null,
        nowMs: effect.nowMs,
        limit: effect.limit,
        maxBytes: effect.maxBytes,
      });
      return {
        kind: "events_polled",
        events: polled.events,
        ...(polled.eventCursors !== undefined ? { eventCursors: polled.eventCursors } : {}),
        cursor: polled.cursor,
        truncated: polled.truncated ?? false,
        hasMore: polled.hasMore ?? false,
        invalidCursor: polled.invalidCursor ?? false,
      };
    }
    case "event_get":
      return { kind: "event", event: await store.eventGet(effect.scope, effect.eventId) };
    case "call_capability": {
      const handler = capabilities.get(effect.capability)?.handler;
      if (!handler) {
        return {
          kind: "capability",
          ok: false,
          value: "capability handler not registered",
        };
      }
      try {
        const ctx: CapabilityCallContext = {
          caller: effect.caller,
          idempotencyKey: effect.idempotencyKey,
          ...(signal !== undefined ? { signal } : {}),
        };
        const value = await handler(effect.args as never, ctx);
        return { kind: "capability", ok: true, value: value === undefined ? null : value };
      } catch (err) {
        const msg = err instanceof LearyError ? err.message : "capability failed";
        return { kind: "capability", ok: false, value: msg };
      }
    }
    case "subscription_get": {
      if (subscriptionStore === undefined) {
        throw new Error("webhook subscription store not configured");
      }
      return {
        kind: "subscription",
        subscription: await subscriptionStore.subscriptionGet(effect.id),
      };
    }
    case "subscription_put_if_version": {
      if (subscriptionStore === undefined) {
        throw new Error("webhook subscription store not configured");
      }
      return {
        kind: "subscription_put",
        putStatus: await subscriptionStore.subscriptionPutIfVersion(
          effect.expectedVersion,
          effect.subscription,
          effect.maxPerCaller,
          effect.nowMs,
        ),
      };
    }
    case "subscription_delete": {
      if (subscriptionStore === undefined) {
        throw new Error("webhook subscription store not configured");
      }
      const deleteSnapshot = onSubscriptionDeleteStart?.(effect.id);
      const deleted = await subscriptionStore.subscriptionDelete(effect.id);
      if (deleted && deleteSnapshot !== undefined) {
        onSubscriptionDeleted?.(effect.id, deleteSnapshot);
      }
      return {
        kind: "subscription_deleted",
        deleted,
      };
    }
    case "subscription_count": {
      if (subscriptionStore === undefined) {
        throw new Error("webhook subscription store not configured");
      }
      return {
        kind: "subscription_count",
        count: await subscriptionStore.subscriptionCount(effect.caller, effect.nowMs),
      };
    }
    case "subscription_find_matching": {
      if (subscriptionStore === undefined) {
        throw new Error("webhook subscription store not configured");
      }
      const page = await subscriptionStore.subscriptionFindMatching(
        effect.eventName,
        effect.scope,
        effect.nowMs,
        effect.limit,
        effect.afterId ?? null,
      );
      return { kind: "subscriptions", subscriptions: page.subscriptions, hasMore: page.hasMore };
    }
    case "verification_get": {
      if (subscriptionStore === undefined) {
        throw new Error("webhook subscription store not configured");
      }
      return {
        kind: "verification",
        verified: await subscriptionStore.verificationGet(effect.key, effect.nowMs),
      };
    }
    case "verification_put": {
      if (subscriptionStore === undefined) {
        throw new Error("webhook subscription store not configured");
      }
      await subscriptionStore.verificationPut(effect.key, effect.verifiedUntilMs);
      return { kind: "verification_stored" };
    }
    case "webhook_post": {
      if (webhookDeliverer === undefined) {
        return { kind: "webhook_response", error: "connection_refused" };
      }
      const runPost = () =>
        safeDeliverWebhook(webhookDeliverer, {
          url: effect.url,
          headers: effect.headers,
          body: effect.body,
          ...(signal !== undefined ? { signal } : {}),
        });
      const res =
        verifySlotPool !== undefined
          ? await verifySlotPool.run(fairKey, signal, runPost)
          : await runPost();
      return {
        kind: "webhook_response",
        ...(res.status !== undefined ? { status: res.status } : {}),
        ...(res.body !== undefined ? { body: res.body } : {}),
        ...(res.error !== undefined ? { error: res.error } : {}),
      };
    }
  }
}

async function safeDeliverWebhook(
  deliverer: WebhookDeliverer,
  req: {
    url: string;
    headers: Record<string, string>;
    body: string;
    signal?: AbortSignal;
  },
): Promise<{ status?: number; body?: string; error?: WebhookErrorCategory }> {
  try {
    return await deliverer(req);
  } catch {
    return { error: "connection_refused" };
  }
}

function isWebhookSubscriptionStore(value: unknown): value is WebhookSubscriptionStore {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const obj = value as Record<string, unknown>;
  return (
    typeof obj["subscriptionGet"] === "function" &&
    typeof obj["subscriptionPutIfVersion"] === "function" &&
    typeof obj["subscriptionDelete"] === "function" &&
    typeof obj["subscriptionCount"] === "function" &&
    typeof obj["subscriptionFindMatching"] === "function" &&
    typeof obj["verificationGet"] === "function" &&
    typeof obj["verificationPut"] === "function"
  );
}

function callersEqual(a: Caller, b: Caller): boolean {
  return a.subject === b.subject && (a.tenant ?? undefined) === (b.tenant ?? undefined);
}

function extractCallerFairKey(caller: unknown): string {
  if (typeof caller !== "object" || caller === null) {
    return "default";
  }
  const obj = caller as Record<string, unknown>;
  if (typeof obj["tenant"] === "string" && obj["tenant"].length > 0) {
    return `t:${obj["tenant"]}`;
  }
  if (typeof obj["subject"] === "string" && obj["subject"].length > 0) {
    return `s:${obj["subject"]}`;
  }
  return "default";
}

function extractWebhookSubscribeWake(
  request: unknown,
  response: Record<string, unknown> | null,
): { subscriptionId: string; maxAgeMs?: number } | null {
  if (
    response === null ||
    typeof request !== "object" ||
    request === null ||
    Array.isArray(request)
  ) {
    return null;
  }
  const req = request as Record<string, unknown>;
  if (req["method"] !== "events/subscribe") {
    return null;
  }
  const result = response["result"];
  if (typeof result !== "object" || result === null || Array.isArray(result)) {
    return null;
  }
  const resObj = result as Record<string, unknown>;
  const subId = resObj["id"];
  if (typeof subId !== "string" || subId.length === 0) {
    return null;
  }
  const isRefresh = resObj["deliveryStatus"] !== undefined;
  const params = req["params"];
  const paramsObj =
    typeof params === "object" && params !== null && !Array.isArray(params)
      ? (params as Record<string, unknown>)
      : null;
  const hasCursor = typeof paramsObj?.["cursor"] === "string";
  const rawMaxAge = paramsObj?.["maxAgeMs"];
  const maxAgeMs =
    !isRefresh &&
    hasCursor &&
    typeof rawMaxAge === "number" &&
    Number.isSafeInteger(rawMaxAge) &&
    rawMaxAge >= 0
      ? rawMaxAge
      : undefined;
  return maxAgeMs !== undefined ? { subscriptionId: subId, maxAgeMs } : { subscriptionId: subId };
}

async function loadBundledWasm(): Promise<Uint8Array<ArrayBuffer>> {
  const { readFile } = await import("node:fs/promises");
  const bytes = await readFile(new URL("./leary.wasm", import.meta.url));
  return new Uint8Array(bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength));
}

function eventStreamKey(scope: EventScope, eventName: string): string {
  return JSON.stringify([scope.tenant ?? null, scope.subject ?? null, eventName]);
}

function extractReplayMaxAgeMs(request: unknown): number | undefined {
  if (typeof request !== "object" || request === null || Array.isArray(request)) {
    return undefined;
  }
  const params = (request as Record<string, unknown>)["params"];
  if (typeof params !== "object" || params === null || Array.isArray(params)) {
    return undefined;
  }
  const obj = params as Record<string, unknown>;
  if (typeof obj["cursor"] !== "string") {
    return undefined;
  }
  const maxAgeMs = obj["maxAgeMs"];
  return typeof maxAgeMs === "number" && Number.isSafeInteger(maxAgeMs) && maxAgeMs >= 0
    ? maxAgeMs
    : undefined;
}

function extractStreamEventName(request: unknown): string | null {
  if (typeof request !== "object" || request === null || Array.isArray(request)) {
    return null;
  }
  const params = (request as Record<string, unknown>)["params"];
  if (typeof params !== "object" || params === null || Array.isArray(params)) {
    return null;
  }
  const name = (params as Record<string, unknown>)["name"];
  return typeof name === "string" && name.length > 0 ? name : null;
}

function isValidCallerIdentity(caller: Caller): boolean {
  return (
    typeof caller.subject === "string" &&
    caller.subject.length > 0 &&
    (caller.tenant === undefined || (typeof caller.tenant === "string" && caller.tenant.length > 0))
  );
}

function streamTerminatedNotification(
  subscriptionId: string | number,
  error: EventStreamTerminationError,
): Record<string, unknown> {
  return {
    jsonrpc: "2.0",
    method: "notifications/events/terminated",
    params: {
      error: {
        code: error.code,
        message: error.message,
        ...(error.data !== undefined ? { data: error.data } : {}),
      },
      _meta: { "io.modelcontextprotocol/subscriptionId": subscriptionId },
    },
  };
}

function streamCloseResult(subscriptionId: string | number): Record<string, unknown> {
  return {
    jsonrpc: "2.0",
    id: subscriptionId,
    result: {
      resultType: "complete",
      _meta: { "io.modelcontextprotocol/subscriptionId": subscriptionId },
    },
  };
}

function isValidScope(scope: EventScope): boolean {
  const hasTenant = typeof scope.tenant === "string" && scope.tenant.length > 0;
  const hasSubject = typeof scope.subject === "string" && scope.subject.length > 0;
  return (hasTenant && scope.subject === undefined) || (hasSubject && scope.tenant === undefined);
}

function callerEventScope(caller: Caller): EventScope {
  return caller.tenant !== undefined ? { tenant: caller.tenant } : { subject: caller.subject };
}

function scopeMatchesCaller(scope: EventScope, caller: Caller): boolean {
  return isValidScope(scope) && scopesEqual(scope, callerEventScope(caller));
}

function acceptsEventCursor(
  afterCursor: string | undefined,
  eventCursor: string | null | undefined,
): boolean {
  if (afterCursor === undefined || eventCursor === null || eventCursor === undefined) {
    return true;
  }
  if (!/^\d+$/.test(afterCursor) || !/^\d+$/.test(eventCursor)) {
    return true;
  }
  return BigInt(eventCursor) > BigInt(afterCursor);
}

function scopesEqual(a: EventScope, b: EventScope): boolean {
  return (
    (a.tenant ?? undefined) === (b.tenant ?? undefined) &&
    (a.subject ?? undefined) === (b.subject ?? undefined)
  );
}

export function matchesFilter(filter: unknown, data: unknown): boolean {
  if (filter === null || filter === undefined) return true;
  return matchesValue(filter, data);
}

function matchesValue(filter: unknown, data: unknown): boolean {
  if (Array.isArray(filter)) {
    if (!Array.isArray(data) || filter.length !== data.length) return false;
    for (let i = 0; i < filter.length; i++) {
      if (!matchesValue(filter[i], data[i])) return false;
    }
    return true;
  }
  if (typeof filter === "object" && filter !== null) {
    if (typeof data !== "object" || data === null || Array.isArray(data)) return false;
    const fObj = filter as Record<string, unknown>;
    const dObj = data as Record<string, unknown>;
    for (const [key, value] of Object.entries(fObj)) {
      if (!Object.prototype.hasOwnProperty.call(dObj, key) || !matchesValue(value, dObj[key])) {
        return false;
      }
    }
    return true;
  }
  return filter === data;
}
