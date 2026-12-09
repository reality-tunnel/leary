import { readFile } from "node:fs/promises";
import { WasmBridge } from "./wasm.js";

export type {
  ElicitResult,
  EmittedEventReceipt,
  EventOccurrence,
  LearyGuestContext,
} from "./guest.js";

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
  round: number;
  result?: unknown;
  error?: unknown;
}

export interface EventRecord {
  eventId: string;
  name: string;
  timestamp: string;
  data: unknown;
  cursor: string;
}

export interface EventPollResult {
  events: EventRecord[];
  nextCursor?: string | null;
  truncated?: boolean;
}

export interface LearyStore {
  taskGet(taskId: string): Promise<TaskRecord | null> | TaskRecord | null;
  taskPutIfVersion(expectedVersion: number, task: TaskRecord): Promise<boolean> | boolean;
  taskFindWaiters(eventName: string, scope: EventScope): Promise<TaskRecord[]> | TaskRecord[];
  eventAppend(input: {
    scope: EventScope;
    name: string;
    timestamp: string;
    data: unknown;
  }): Promise<{ eventId: string; cursor: string }> | { eventId: string; cursor: string };
  eventPoll(input: {
    scope: EventScope;
    name: string;
    arguments?: unknown;
    afterCursor?: string | null;
    limit: number;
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

export type CapabilityHandler = (
  args: unknown,
  ctx: CapabilityCallContext,
) => Promise<unknown> | unknown;

export interface CapabilityDefinition {
  name: string;
  inputSchema?: Record<string, unknown>;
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
  maxEventPollLimit?: number;
  maxStepTurns?: number;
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
  error?: string;
}

export interface LearyInstance {
  handleRequest(
    caller: Caller,
    request: unknown,
    options?: CallOptions,
  ): Promise<Record<string, unknown>>;
  ingestEvent(
    scope: EventScope,
    name: string,
    data: Record<string, unknown>,
    options?: CallOptions,
  ): Promise<IngestEventResult>;
  activeSteps(): number;
}

type Effect =
  | { kind: "task_get"; taskId: string }
  | { kind: "task_put_if_version"; expectedVersion: number; task: TaskRecord }
  | { kind: "task_find_waiters"; eventName: string; scope: EventScope }
  | { kind: "event_append"; scope: EventScope; name: string; timestamp: string; data: unknown }
  | {
      kind: "event_poll";
      scope: EventScope;
      name: string;
      arguments?: unknown;
      afterCursor?: string | null;
      limit: number;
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
  | { status: "done"; response: Record<string, unknown> };

type WasmReply =
  | { ok: true; output?: StepOutput; count?: number }
  | { ok: false; error: string };

const MAX_HOST_STEP_TURNS = 256;

export class InMemoryStore implements LearyStore {
  private readonly tasks = new Map<string, TaskRecord>();
  private readonly events: Array<{ seq: number; scope: EventScope; record: EventRecord }> = [];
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

  taskFindWaiters(eventName: string, scope: EventScope): TaskRecord[] {
    const matched: TaskRecord[] = [];
    for (const task of this.tasks.values()) {
      if (task.status !== "working") continue;
      if (task.wait?.kind !== "event" || task.wait.eventName !== eventName) continue;
      if (!scopeMatchesCaller(scope, task.caller)) continue;
      matched.push(structuredClone(task));
    }
    return matched;
  }

  eventAppend(input: {
    scope: EventScope;
    name: string;
    timestamp: string;
    data: unknown;
  }): { eventId: string; cursor: string } {
    this.nextSeq += 1;
    const seq = this.nextSeq;
    const eventId = `evt_${seq}`;
    const cursor = String(seq);
    this.events.push({
      seq,
      scope: { ...input.scope },
      record: {
        eventId,
        name: input.name,
        timestamp: input.timestamp,
        data: structuredClone(input.data),
        cursor,
      },
    });
    return { eventId, cursor };
  }

  eventPoll(input: {
    scope: EventScope;
    name: string;
    arguments?: unknown;
    afterCursor?: string | null;
    limit: number;
  }): EventPollResult {
    const parsedCursor = input.afterCursor ? Number.parseInt(input.afterCursor, 10) : 0;
    const afterSeq = Number.isFinite(parsedCursor) ? parsedCursor : 0;
    const out: EventRecord[] = [];
    for (const stored of this.events) {
      if (stored.seq <= afterSeq) continue;
      if (stored.record.name !== input.name) continue;
      if (!scopesEqual(stored.scope, input.scope)) continue;
      if (input.arguments !== undefined && !matchesFilter(input.arguments, stored.record.data)) {
        continue;
      }
      out.push(structuredClone(stored.record));
      if (out.length >= input.limit) break;
    }
    const last = out[out.length - 1];
    return {
      events: out,
      nextCursor: last ? last.cursor : (input.afterCursor ?? null),
      truncated: false,
    };
  }
}

export async function createLeary(options: LearyOptions): Promise<LearyInstance> {
  const wasmSource = options.wasm ?? (await loadBundledWasm());
  const bridge = await WasmBridge.instantiate(wasmSource);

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
    ...(options.maxEventPollLimit !== undefined
      ? { maxEventPollLimit: options.maxEventPollLimit }
      : {}),
    ...(options.maxStepTurns !== undefined ? { maxStepTurns: options.maxStepTurns } : {}),
  };

  const initReply = bridge.call<WasmReply>({ cmd: "init", config: serverConfig });
  if (!initReply.ok) {
    throw new Error(`leary init failed: ${initReply.error}`);
  }

  const store = options.store ?? new InMemoryStore();
  const now = options.now ?? (() => Date.now());

  async function drive(
    initialCommand: Record<string, unknown>,
    signal?: AbortSignal,
  ): Promise<Record<string, unknown>> {
    if (signal?.aborted) {
      throw signal.reason instanceof Error ? signal.reason : new Error("aborted");
    }

    let reply = bridge.call<WasmReply>(initialCommand);
    if (!reply.ok || !reply.output) {
      throw new Error(reply.ok ? "missing step output" : reply.error);
    }

    let step: StepOutput = reply.output;
    let turns = 0;
    let activeStepId: number | null = null;

    try {
      while (step.status === "need_effect") {
        activeStepId = step.stepId;
        turns += 1;
        if (turns > MAX_HOST_STEP_TURNS) {
          throw new Error("host step-loop turn limit exceeded");
        }
        if (signal?.aborted) {
          throw signal.reason instanceof Error ? signal.reason : new Error("aborted");
        }

        const result = await executeEffect(step.effect, store, capabilities, signal);

        if (signal?.aborted) {
          throw signal.reason instanceof Error ? signal.reason : new Error("aborted");
        }

        reply = bridge.call<WasmReply>({
          cmd: "resume_step",
          stepId: step.stepId,
          result,
        });
        activeStepId = null;
        if (!reply.ok || !reply.output) {
          throw new Error(reply.ok ? "missing step output" : reply.error);
        }
        step = reply.output;
      }
      return step.response;
    } catch (err) {
      if (activeStepId !== null) {
        bridge.call<WasmReply>({ cmd: "cancel_step", stepId: activeStepId });
      }
      throw err;
    }
  }

  return {
    handleRequest(caller, request, callOptions) {
      return drive(
        { cmd: "start_request", caller, request, nowMs: now() },
        callOptions?.signal,
      );
    },

    async ingestEvent(scope, name, data, callOptions) {
      const response = await drive(
        { cmd: "start_ingest_event", scope, name, data, nowMs: now() },
        callOptions?.signal,
      );
      return response as unknown as IngestEventResult;
    },

    activeSteps() {
      const reply = bridge.call<WasmReply>({ cmd: "active_steps" });
      if (!reply.ok || reply.count === undefined) {
        throw new Error(reply.ok ? "missing active_steps count" : reply.error);
      }
      return reply.count;
    },
  };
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
      const tasks = await store.taskFindWaiters(effect.eventName, effect.scope);
      return { kind: "tasks", tasks };
    }
    case "event_append": {
      const { eventId, cursor } = await store.eventAppend({
        scope: effect.scope,
        name: effect.name,
        timestamp: effect.timestamp,
        data: effect.data,
      });
      return { kind: "event_appended", eventId, cursor };
    }
    case "event_poll": {
      const polled = await store.eventPoll({
        scope: effect.scope,
        name: effect.name,
        arguments: effect.arguments,
        afterCursor: effect.afterCursor ?? null,
        limit: effect.limit,
      });
      return {
        kind: "events_polled",
        events: polled.events,
        nextCursor: polled.nextCursor ?? null,
        truncated: polled.truncated ?? false,
      };
    }
    case "call_capability": {
      const handler = capabilities.get(effect.capability);
      if (!handler) {
        return {
          kind: "capability",
          ok: false,
          value: `capability handler not registered: ${effect.capability}`,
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
        const msg = err instanceof Error ? err.message : String(err);
        return { kind: "capability", ok: false, value: msg };
      }
    }
  }
}

async function loadBundledWasm(): Promise<Uint8Array<ArrayBuffer>> {
  const bytes = await readFile(new URL("./leary.wasm", import.meta.url));
  return new Uint8Array(bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength));
}

function scopeMatchesCaller(scope: EventScope, caller: Caller): boolean {
  if (scope.tenant !== undefined && caller.tenant !== scope.tenant) {
    return false;
  }
  if (scope.subject !== undefined && caller.subject !== scope.subject) {
    return false;
  }
  return true;
}

function scopesEqual(a: EventScope, b: EventScope): boolean {
  return (a.tenant ?? undefined) === (b.tenant ?? undefined) &&
    (a.subject ?? undefined) === (b.subject ?? undefined);
}

function matchesFilter(filter: unknown, data: unknown): boolean {
  if (filter === null || filter === undefined) return true;
  if (typeof filter === "object" && !Array.isArray(filter)) {
    if (typeof data !== "object" || data === null || Array.isArray(data)) return false;
    const fObj = filter as Record<string, unknown>;
    const dObj = data as Record<string, unknown>;
    for (const [key, value] of Object.entries(fObj)) {
      if (!(key in dObj) || !matchesFilter(value, dObj[key])) return false;
    }
    return true;
  }
  return filter === data;
}
