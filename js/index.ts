import { WasmBridge } from "./wasm.js";

export { createHttpHandler, type HttpHandlerOptions } from "./http.js";
export type {
  ElicitResult,
  EmittedEventReceipt,
  EventOccurrence,
  LearyGuestContext,
} from "./guest.js";

/** Domain error safe to surface to workflow scripts and MCP tool error responses. */
export class LearyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LearyError";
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

export interface WaiterPage {
  tasks: TaskRecord[];
  hasMore?: boolean;
}

export interface EventPollResult {
  events: EventRecord[];
  cursor: string;
  truncated?: boolean;
  hasMore?: boolean;
  invalidCursor?: boolean;
}

export interface LearyStore {
  taskGet(taskId: string): Promise<TaskRecord | null> | TaskRecord | null;
  taskPutIfVersion(expectedVersion: number, task: TaskRecord): Promise<boolean> | boolean;
  taskFindWaiters(
    eventName: string,
    scope: EventScope,
    limit: number,
    afterTaskId?: string | null,
  ): Promise<WaiterPage | TaskRecord[]> | WaiterPage | TaskRecord[];
  eventAppend(input: {
    scope: EventScope;
    name: string;
    timestamp: string;
    createdAtMs: number;
    data: unknown;
    idempotencyKey?: string | null;
  }):
    | Promise<{ eventId: string; cursor: string; timestamp?: string }>
    | { eventId: string; cursor: string; timestamp?: string };
  eventPoll(input: {
    scope: EventScope;
    name: string;
    arguments?: unknown;
    afterCursor?: string | null;
    maxAgeMs?: number | null;
    nowMs: number;
    limit: number;
    maxBytes: number;
  }): Promise<EventPollResult> | EventPollResult;
}

export interface VmLimits {
  maxSteps?: number;
  maxHeapBytes?: number;
  maxOutputBytes?: number;
  maxSnapshotBytes?: number;
  timeoutMs?: number;
}

export interface CapabilityCallContext {
  caller: Caller;
  idempotencyKey: string;
  signal?: AbortSignal;
}

export type CapabilityHandler = (args: unknown, ctx: CapabilityCallContext) => unknown;

export interface CapabilityDefinition {
  name: string;
  inputSchema?: Record<string, unknown>;
  workflowCallable?: boolean;
  handler: CapabilityHandler;
}

export type ToolConfig =
  | {
      name: string;
      description?: string;
      inputSchema?: Record<string, unknown>;
      kind: "direct";
      capability: string;
    }
  | {
      name: string;
      description?: string;
      inputSchema?: Record<string, unknown>;
      kind: "workflow";
      source: string;
      typescript?: boolean;
    };

export interface EventConfig {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  payloadSchema?: Record<string, unknown>;
}

export interface LearyOptions {
  name: string;
  version: string;
  instructions?: string;
  tools?: ToolConfig[];
  capabilities?: CapabilityDefinition[];
  events?: EventConfig[];
  limits?: VmLimits;
  taskTtlMs?: number | null;
  pollIntervalMs?: number;
  claimLeaseMs?: number;
  maxEventPollLimit?: number;
  maxEventPollBytes?: number;
  maxStepTurns?: number;
  maxWakeBatch?: number;
  maxActiveSteps?: number;
  store?: LearyStore;
  wasm?: BufferSource | WebAssembly.Module;
  now?: () => number;
}

export interface CallOptions {
  signal?: AbortSignal;
}

export interface IngestEventResult {
  ok: boolean;
  eventId?: string;
  cursor?: string;
  resumedTaskIds?: string[];
  failedTaskIds?: string[];
  hasMore?: boolean;
  nextAfterTaskId?: string | null;
  error?: string;
}

export interface LearyInstance {
  handleRequest(
    caller: Caller,
    request: unknown,
    options?: CallOptions,
  ): Promise<Record<string, unknown> | null>;
  ingestEvent(
    scope: EventScope,
    name: string,
    data: Record<string, unknown>,
    options?: CallOptions,
  ): Promise<IngestEventResult>;
  wakeEvent(
    scope: EventScope,
    event: EventRecord,
    cursor: string,
    options?: CallOptions & { afterTaskId?: string | null },
  ): Promise<IngestEventResult>;
  activeSteps(): number;
}

type Effect =
  | { kind: "task_get"; taskId: string }
  | { kind: "task_put_if_version"; expectedVersion: number; task: TaskRecord }
  | {
      kind: "task_find_waiters";
      eventName: string;
      scope: EventScope;
      afterTaskId?: string | null;
      limit: number;
    }
  | {
      kind: "event_append";
      scope: EventScope;
      name: string;
      timestamp: string;
      createdAtMs: number;
      data: unknown;
      idempotencyKey?: string | null;
    }
  | {
      kind: "event_poll";
      scope: EventScope;
      name: string;
      arguments?: unknown;
      afterCursor?: string | null;
      maxAgeMs?: number | null;
      nowMs: number;
      limit: number;
      maxBytes: number;
    }
  | {
      kind: "call_capability";
      capability: string;
      caller: Caller;
      args: unknown;
      idempotencyKey: string;
    };

type StepOutput =
  | { status: "need_effect"; stepId: number; effect: Effect }
  | { status: "done"; response: Record<string, unknown> | null };

type WasmReply =
  | { ok: true; output?: StepOutput; count?: number; maxHostStepTurns?: number }
  | { ok: false; error: string };

const utf8Encoder = new TextEncoder();

export class InMemoryStore implements LearyStore {
  private readonly tasks = new Map<string, TaskRecord>();
  private readonly events: Array<{
    seq: number;
    createdAtMs: number;
    scope: EventScope;
    record: EventRecord;
  }> = [];
  private readonly emittedByKey = new Map<
    string,
    { eventId: string; cursor: string; timestamp: string }
  >();
  private nextSeq = 0;

  taskGet(taskId: string): TaskRecord | null {
    const found = this.tasks.get(taskId);
    return found ? structuredClone(found) : null;
  }

  taskPutIfVersion(expectedVersion: number, task: TaskRecord): boolean {
    const existing = this.tasks.get(task.taskId);
    if (existing === undefined) {
      if (expectedVersion !== 0) return false;
      this.tasks.set(task.taskId, structuredClone(task));
      return true;
    }
    if (existing.version !== expectedVersion) return false;
    this.tasks.set(task.taskId, structuredClone(task));
    return true;
  }

  taskFindWaiters(
    eventName: string,
    scope: EventScope,
    limit: number,
    afterTaskId?: string | null,
  ): WaiterPage {
    if (!isValidScope(scope) || limit <= 0) {
      return { tasks: [], hasMore: false };
    }
    const sortedIds = [...this.tasks.keys()].sort();
    const matched: TaskRecord[] = [];
    let hasMore = false;
    for (const taskId of sortedIds) {
      if (afterTaskId !== undefined && afterTaskId !== null && taskId <= afterTaskId) continue;
      const task = this.tasks.get(taskId);
      if (!task) continue;
      if (task.status !== "working") continue;
      if (task.wait?.kind !== "event" || task.wait.eventName !== eventName) continue;
      if (!scopeMatchesCaller(scope, task.caller)) continue;
      if (matched.length >= limit) {
        hasMore = true;
        break;
      }
      matched.push(structuredClone(task));
    }
    return { tasks: matched, hasMore };
  }

  eventAppend(input: {
    scope: EventScope;
    name: string;
    timestamp: string;
    createdAtMs: number;
    data: unknown;
    idempotencyKey?: string | null;
  }): { eventId: string; cursor: string; timestamp: string } {
    if (input.idempotencyKey) {
      const existing = this.emittedByKey.get(input.idempotencyKey);
      if (existing) {
        return { ...existing };
      }
    }
    this.nextSeq += 1;
    const seq = this.nextSeq;
    const eventId = `evt_${seq}`;
    const cursor = String(seq);
    this.events.push({
      seq,
      createdAtMs: input.createdAtMs,
      scope: { ...input.scope },
      record: {
        eventId,
        name: input.name,
        timestamp: input.timestamp,
        data: structuredClone(input.data),
      },
    });
    if (input.idempotencyKey) {
      this.emittedByKey.set(input.idempotencyKey, {
        eventId,
        cursor,
        timestamp: input.timestamp,
      });
    }
    return { eventId, cursor, timestamp: input.timestamp };
  }

  eventPoll(input: {
    scope: EventScope;
    name: string;
    arguments?: unknown;
    afterCursor?: string | null;
    maxAgeMs?: number | null;
    nowMs: number;
    limit: number;
    maxBytes: number;
  }): EventPollResult {
    if (input.afterCursor === null || input.afterCursor === undefined) {
      return {
        events: [],
        cursor: String(this.nextSeq),
        truncated: false,
        hasMore: false,
        invalidCursor: false,
      };
    }

    if (!/^\d+$/.test(input.afterCursor)) {
      return {
        events: [],
        cursor: "",
        truncated: false,
        hasMore: false,
        invalidCursor: true,
      };
    }
    const parsedCursor = Number.parseInt(input.afterCursor, 10);
    if (!Number.isSafeInteger(parsedCursor) || parsedCursor > this.nextSeq) {
      return {
        events: [],
        cursor: "",
        truncated: false,
        hasMore: false,
        invalidCursor: true,
      };
    }
    const minTs =
      input.maxAgeMs !== null && input.maxAgeMs !== undefined ? input.nowMs - input.maxAgeMs : null;

    const out: EventRecord[] = [];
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
      out.push(structuredClone(stored.record));
    }

    const cursor = hasMore ? String(lastSeq) : String(Math.max(this.nextSeq, lastSeq));
    return { events: out, cursor, truncated, hasMore, invalidCursor: false };
  }
}

export async function createLeary(options: LearyOptions): Promise<LearyInstance> {
  const wasmSource = options.wasm ?? (await loadBundledWasm());

  const capabilities = new Map<string, CapabilityHandler>();
  for (const cap of options.capabilities ?? []) {
    if (capabilities.has(cap.name)) {
      throw new Error(`duplicate capability: ${cap.name}`);
    }
    capabilities.set(cap.name, cap.handler);
  }

  const serverConfig = {
    name: options.name,
    version: options.version,
    ...(options.instructions !== undefined ? { instructions: options.instructions } : {}),
    tools: (options.tools ?? []).map((tool) => ({
      name: tool.name,
      ...(tool.description !== undefined ? { description: tool.description } : {}),
      ...(tool.inputSchema !== undefined ? { inputSchema: tool.inputSchema } : {}),
      handler:
        tool.kind === "direct"
          ? { kind: "direct", capability: tool.capability }
          : {
              kind: "workflow",
              source: tool.source,
              typescript: tool.typescript ?? false,
            },
    })),
    capabilities: (options.capabilities ?? []).map((cap) => ({
      name: cap.name,
      ...(cap.inputSchema !== undefined ? { inputSchema: cap.inputSchema } : {}),
      ...(cap.workflowCallable !== undefined ? { workflowCallable: cap.workflowCallable } : {}),
    })),
    events: (options.events ?? []).map((ev) => ({
      name: ev.name,
      ...(ev.description !== undefined ? { description: ev.description } : {}),
      ...(ev.inputSchema !== undefined ? { inputSchema: ev.inputSchema } : {}),
      ...(ev.payloadSchema !== undefined ? { payloadSchema: ev.payloadSchema } : {}),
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
  };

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
  const store = options.store ?? new InMemoryStore();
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

  async function abortActiveStep(activeBridge: WasmBridge, stepId: number): Promise<void> {
    if (activeBridge.isPoisoned()) {
      return;
    }
    let reply = activeBridge.call<WasmReply>({ cmd: "abort_step", stepId, nowMs: now() });
    for (let i = 0; i < 8; i++) {
      if (!reply.ok || !reply.output || reply.output.status !== "need_effect") {
        return;
      }
      const compStepId = reply.output.stepId;
      try {
        const compResult = await executeEffect(reply.output.effect, store, capabilities);
        if (activeBridge.isPoisoned()) {
          return;
        }
        reply = activeBridge.call<WasmReply>({
          cmd: "resume_step",
          stepId: compStepId,
          result: compResult,
        });
      } catch {
        if (activeBridge.isPoisoned()) {
          return;
        }
        reply = activeBridge.call<WasmReply>({
          cmd: "abort_step",
          stepId: compStepId,
          nowMs: now(),
        });
      }
    }
  }

  async function drive(
    initialCommand: Record<string, unknown>,
    signal?: AbortSignal,
  ): Promise<Record<string, unknown> | null> {
    if (signal?.aborted) {
      throw abortError(signal);
    }

    const activeBridge = await ensureHealthyBridge();
    let activeStepId: number | null = null;

    try {
      let reply = activeBridge.call<WasmReply>(initialCommand);
      if (!reply.ok || !reply.output) {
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

        const result = await raceWithAbort(
          executeEffect(step.effect, store, capabilities, signal),
          signal,
        );

        if (signal?.aborted) {
          throw abortError(signal);
        }

        reply = activeBridge.call<WasmReply>({
          cmd: "resume_step",
          stepId: step.stepId,
          result,
        });
        if (!reply.ok || !reply.output) {
          throw new Error(reply.ok ? "missing step output" : reply.error);
        }
        activeStepId = null;
        step = reply.output;
      }
      return step.response;
    } catch (err) {
      if (activeBridge.isPoisoned()) {
        await recoverBridge(activeBridge);
      } else if (activeStepId !== null) {
        await abortActiveStep(activeBridge, activeStepId);
      }
      throw err;
    }
  }

  return {
    handleRequest(caller, request, callOptions) {
      return drive({ cmd: "start_request", caller, request, nowMs: now() }, callOptions?.signal);
    },

    async ingestEvent(scope, name, data, callOptions) {
      const response = await drive(
        { cmd: "start_ingest_event", scope, name, data, nowMs: now() },
        callOptions?.signal,
      );
      return response as unknown as IngestEventResult;
    },

    async wakeEvent(scope, event, cursor, callOptions) {
      const response = await drive(
        {
          cmd: "start_wake_event",
          scope,
          event,
          cursor,
          ...(callOptions?.afterTaskId !== undefined
            ? { afterTaskId: callOptions.afterTaskId }
            : {}),
          nowMs: now(),
        },
        callOptions?.signal,
      );
      return response as unknown as IngestEventResult;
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
  capabilities: Map<string, CapabilityHandler>,
  signal?: AbortSignal,
): Promise<Record<string, unknown>> {
  switch (effect.kind) {
    case "task_get": {
      const task = await store.taskGet(effect.taskId);
      return { kind: "task", task };
    }
    case "task_put_if_version": {
      const ok = await store.taskPutIfVersion(effect.expectedVersion, effect.task);
      return { kind: "cas", ok };
    }
    case "task_find_waiters": {
      const found = await store.taskFindWaiters(
        effect.eventName,
        effect.scope,
        effect.limit,
        effect.afterTaskId ?? null,
      );
      if (Array.isArray(found)) {
        return { kind: "tasks", tasks: found, hasMore: false };
      }
      return { kind: "tasks", tasks: found.tasks, hasMore: found.hasMore ?? false };
    }
    case "event_append": {
      const { eventId, cursor, timestamp } = await store.eventAppend({
        scope: effect.scope,
        name: effect.name,
        timestamp: effect.timestamp,
        createdAtMs: effect.createdAtMs,
        data: effect.data,
        ...(effect.idempotencyKey !== undefined ? { idempotencyKey: effect.idempotencyKey } : {}),
      });
      return {
        kind: "event_appended",
        eventId,
        cursor,
        ...(timestamp !== undefined ? { timestamp } : {}),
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
        cursor: polled.cursor,
        truncated: polled.truncated ?? false,
        hasMore: polled.hasMore ?? false,
        invalidCursor: polled.invalidCursor ?? false,
      };
    }
    case "call_capability": {
      const handler = capabilities.get(effect.capability);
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
        const value = await handler(effect.args, ctx);
        return { kind: "capability", ok: true, value: value === undefined ? null : value };
      } catch (err) {
        const msg = err instanceof LearyError ? err.message : "capability failed";
        return { kind: "capability", ok: false, value: msg };
      }
    }
  }
}

async function loadBundledWasm(): Promise<Uint8Array<ArrayBuffer>> {
  const { readFile } = await import("node:fs/promises");
  const bytes = await readFile(new URL("./leary.wasm", import.meta.url));
  return new Uint8Array(bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength));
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

function scopesEqual(a: EventScope, b: EventScope): boolean {
  return (
    (a.tenant ?? undefined) === (b.tenant ?? undefined) &&
    (a.subject ?? undefined) === (b.subject ?? undefined)
  );
}

export function matchesFilter(filter: unknown, data: unknown): boolean {
  if (filter === null || filter === undefined) return true;
  if (Array.isArray(filter)) {
    if (!Array.isArray(data) || filter.length !== data.length) return false;
    for (let i = 0; i < filter.length; i++) {
      if (!matchesFilter(filter[i], data[i])) return false;
    }
    return true;
  }
  if (typeof filter === "object") {
    if (typeof data !== "object" || data === null || Array.isArray(data)) return false;
    const fObj = filter as Record<string, unknown>;
    const dObj = data as Record<string, unknown>;
    for (const [key, value] of Object.entries(fObj)) {
      if (!Object.prototype.hasOwnProperty.call(dObj, key) || !matchesFilter(value, dObj[key])) {
        return false;
      }
    }
    return true;
  }
  return filter === data;
}
