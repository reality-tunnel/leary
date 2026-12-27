---
name: leary
description: Embed a Leary MCP (2026-07-28) server in TypeScript/JavaScript or Rust using `@realitytunnel/leary` or the `leary` crate. Covers direct host tools (`capability`), durable sandboxed Psychoscript workflows (`workflow` with `elicit`, `waitEvent`, `emitEvent`), SEP-3415 events (`defineEvents`, `ingestEvent`, `continueWake`), stateless HTTP (`createHttpHandler`), declarative confidentiality `labels`, and durable `LearyStore` adapters. Use when building or extending an MCP server with Leary, wiring webhooks into durable tasks, implementing a custom `LearyStore`, or adding confidentiality labels to workflows.
---

# leary

`leary` is a stateless, sans-IO MCP (`2026-07-28`) server core compiled to Core Wasm (`wasm32-wasip1`), wrapped by `@realitytunnel/leary` in JS/TS and exposed natively via the `leary` Rust crate. Fast calls run directly on the host; multi-step or suspending workflows run in a sandboxed Psychoscript VM and snapshot to your store across days, deploys, or processes.

Reference server: `examples/pagerduty/server.ts` · Architecture: `DESIGN.md`.

## Work in passes

Start minimal and verify end-to-end before adding persistence or extra features:

1. **Read the host project first** (runtime, auth/session model, existing HTTP framework, DB, test runner). Embed Leary inside that setup rather than inventing a parallel stack.
2. **Pass 1 — vertical slice.** Wire `createLeary` with `InMemoryStore`, 1–2 direct `capability` tools, 1 `workflow` (if the task suspends or orchestrates multiple calls), and `createHttpHandler`. Add a test proving real suspend/resume across two `createLeary` instances sharing one store, plus cross-tenant isolation.
3. **Pass 2 — production wiring (when needed).** Swap `InMemoryStore` for a durable `LearyStore`, wire signed webhooks into `ingestEvent(..., { idempotencyKey })`, offload fan-out with `maxWake: 0` + `continueWake` if needed, and add `labels` for secrets/PII.

## Choose the right primitive

| Need | Use |
|---|---|
| Single request/response host operation | `capability({ input, handler })` + direct tool `{ description, capability }` |
| Multi-step flow, human approval (`elicit`), or async wait (`waitEvent`) | `workflow({ description, input, run })` (or `{ source }` for `.workflow.ts` modules) |
| External webhook or workflow-to-workflow wakeup + client `events/poll` | `defineEvents(...)` + `leary.ingestEvent(...)` / guest `leary.emitEvent(...)` |
| Prevent secrets/PII from leaking out of workflows or events | `labels` + `returnsLabels` / `returnFieldLabels` / `payloadFieldLabels` / `acceptsLabels` |

## TypeScript SDK (`@realitytunnel/leary`)

### Core wiring

```ts
import {
  capability,
  createHttpHandler,
  createLeary,
  defineEvents,
  LearyError,
  workflow,
  type Guest,
} from "@realitytunnel/leary";

const capabilities = {
  get_deploy: capability({
    input: { type: "object", properties: { sha: { type: "string" } }, required: ["sha"] },
    handler: async ({ sha }, { caller, idempotencyKey, signal }) => {
      // `args` is inferred from `input`. Throw `LearyError` for safe client-facing errors;
      // plain `Error` messages are redacted automatically.
      return { sha, status: "pending", by: caller.subject, key: idempotencyKey };
    },
  }),
  run_deploy: capability({
    input: { type: "object", properties: { sha: { type: "string" } }, required: ["sha"] },
    // Pass `idempotencyKey` through to external mutating APIs for safe crash recovery.
    handler: async ({ sha }, { idempotencyKey }) => ({ deployed: sha, key: idempotencyKey }),
  }),
  list_internal: capability({
    input: { type: "object", properties: {} },
    workflowCallable: false, // exposed only as a direct tool, hidden from workflows
    handler: async () => [],
  }),
};

const events = defineEvents({
  "ci.passed": {
    description: "CI workflow finished cleanly for a commit.",
    payload: { type: "object", properties: { sha: { type: "string" } }, required: ["sha"] },
    filterable: ["sha"], // defaults to all non-restricted payload fields
  },
});

type G = Guest<typeof capabilities, typeof events>;

const leary = await createLeary({
  name: "ops",
  version: "0.1.0",
  capabilities,
  events,
  tools: {
    // Direct tool: inherits the capability's `input` schema.
    list_internal: { description: "List internal targets.", capability: "list_internal" },
    // Workflow tool: runs in the Psychoscript sandbox as an MCP Task.
    ship: workflow({
      description: "Wait for CI, request approval, then deploy.",
      input: { type: "object", properties: { sha: { type: "string" } }, required: ["sha"] },
      async run(input, leary: G) {
        const cur = await leary.call("get_deploy", { sha: input.sha });
        if (cur.status !== "passed") {
          await leary.waitEvent("ci.passed", { sha: input.sha });
        }
        const reply = await leary.elicit(`Ship ${input.sha}?`, {
          type: "object",
          properties: { note: { type: "string", title: "Release note" } },
          additionalProperties: false,
        });
        if (reply.action !== "accept") return { shipped: false, reason: reply.action };
        return await leary.call("run_deploy", { sha: input.sha });
      },
    }),
  },
});

// Web-standard Fetch handler (`Request -> Response`) for Node, Bun, or Workers.
const handleMcp = createHttpHandler(leary, {
  authenticate: async (req) => verifyAuth(req), // return Caller | Response | null
  allowedOrigins: [], // rejects browser Origin headers unless explicitly allowlisted
});
```

### Workflow sandbox rules (avoid these pitfalls)

- **No closures or value imports in inline `run`.** Inline `run` functions are serialized with `run.toString()`. Capturing outer variables or calling module helpers fails startup validation. Pass data via `input` or expose host logic via `capability(...)`.
- **Use `.workflow.ts` (`workflow({ input, source })`) for stable build tags.** Inline `run.toString()` hashes the serialized source into `buildTag`, so minifier/bundler output changes invalidate suspended snapshots across deploys. Standalone `.workflow.ts` files (`import type` only, default-export `async function (input, leary)`) keep `buildTag` independent of bundling.
- **Await `leary.*` sequentially.** Concurrent calls (`Promise.all([leary.call(...), leary.call(...)])`) reject inside the sandbox; await one operation at a time.
- **Check state before `waitEvent` when races matter.** `waitEvent` records `afterCursor` and only wakes on events appended *after* registration. If the event could already have fired, check current state via a capability first or emit after registering.
- **Elicitation schemas must be flat objects.** `leary.elicit(message, schema)` accepts `{ type: "object", properties: ... }` with primitive/enum fields (<= 64 properties) and returns `{ action: "accept", content } | { action: "decline" } | { action: "cancel" }`.
- **Schema validator bounds.** Prefer `maxLength` over large repeated dot regexes (`^.{1,200}$`). Backtracking patterns, `\B`, `\A`, `\z`, `\<`, `\>`, and inline flags (`(?i)`) fail closed at compile time; remote `$ref` and `$dynamicRef` are rejected.

### Events, webhooks, and fan-out

- **Scope rule:** `EventScope` must have **exactly one** of `{ tenant }` or `{ subject }` (never both). Tasks for a `Caller` match `{ tenant: caller.tenant }` when `tenant` is set, otherwise `{ subject: caller.subject }`.
- **Always pass `idempotencyKey` on webhooks.** Verify the webhook signature first, then call:
  ```ts
  const res = await leary.ingestEvent(
    { tenant: accountId },
    "ci.passed",
    { sha },
    { idempotencyKey: deliveryId, maxWake: 0 }, // maxWake: 0 defers fan-out to a queue
  );
  if (res.pending) await wakeQueue.enqueue(res.pending);
  ```
  Retrying with the same `idempotencyKey` deduplicates the append (`res.duplicate === true`) and still fans out to any waiters missed on an earlier crash.
- **Background fan-out:** Drain tokens with `leary.continueWake(token, { maxWake })` until `pending === null`. For events emitted inside workflows (`leary.emitEvent`), set `onWakeContinuation` (and `onWakeError`) in `createLeary` so wakes offload out of the HTTP request lifecycle.

### Confidentiality labels

Declare labels at startup; every omitted action defaults to `"deny"` (fail-closed):

```ts
const leary = await createLeary({
  name: "crm",
  version: "0.1.0",
  labels: {
    secret: {}, // controlFlow: "deny", all outputs/sinks: "deny"
    pii: { controlFlow: "allow", onToolReturn: "redact", onElicit: "redact" },
  },
  capabilities: {
    read_customer: capability({
      input: { type: "object", properties: { id: { type: "string" } }, required: ["id"] },
      returnFieldLabels: { email: ["pii"], "tokens.*": ["secret"] },
      handler: async ({ id }) => fetchCustomer(id),
    }),
    send_email: capability({
      input: { type: "object", properties: { to: { type: "string" } }, required: ["to"] },
      acceptsLabels: ["pii"], // explicitly permitted sink for `pii`, still blocks `secret`
      handler: async ({ to }) => send(to),
    }),
  },
  events: defineEvents({
    "customer.updated": {
      payload: { type: "object", properties: { email: { type: "string" } } },
      payloadFieldLabels: { email: ["pii"] },
      acceptsLabels: ["pii"],
    },
  }),
  tools: { /* ... */ },
});
```

- Use `returnsLabels` to label an entire capability result, or `returnFieldLabels` / `payloadFieldLabels` for dot/wildcard field paths (`*` matches one segment).
- Capabilities returning labeled values with restricted sinks redact even `LearyError` messages to `"capability failed"` so error text cannot bypass labels.

### Events (`events/list`, `events/poll`, `events/stream`, `events/subscribe`)

- Declare events with `defineEvents(...)`, setting `delivery: ["poll", "push", "webhook"]` (defaults to `["poll"]`) and optional `title` / `description`.
- `createHttpHandler` serves `events/stream` as `text/event-stream` SSE (`notifications/events/{active,event,heartbeat,error,terminated}`) and enforces `Mcp-Name` on `events/poll`, `events/stream`, `events/subscribe`, and `events/unsubscribe` (`-32020 HeaderMismatch` on missing/mismatched headers). Use `onStreamOpen` to close streams on shutdown or call `terminate(...)` on access revocation.
- Programmatic hosts can call `leary.openEventStream(caller, request, { signal })` directly; set `streamPollIntervalMs` when sibling processes append events to a shared store.
- **Outbound webhooks (`"webhook"` delivery):**
  - Requires a `WebhookSubscriptionStore` (`InMemoryStore` implements both `LearyStore` and `WebhookSubscriptionStore`; custom stores must implement atomic `subscriptionPutIfVersion` CAS and `subscriptionCount`).
  - Node and Bun default to `createNodeWebhookDeliverer()`, which validates resolved IPs at delivery time against IANA special-purpose blocklists, pins TLS connections to the validated IP with original `Host` + SNI, disables redirects, and bounds timeouts/response size. On Cloudflare Workers or custom transports, pass your own `deliverWebhook`.
  - Configure `webhooks: { allowedUrlPrefixes, requireAllowlist, allowNoExpiry, defaultTtlMs, maxTtlMs, secretRotationGraceMs, maxVerificationsPerHostPerMinute, ... }` as needed; use `onWebhookDispatch` + `leary.dispatchWebhooks(scope, eventId)` to offload delivery to a queue, `leary.resumeWebhookSubscription(subId)` after restarts for durable `allowNoExpiry` subscriptions, `leary.terminateWebhookSubscription(subId, error)` on access revocation, and `leary.flushWebhooks()` / `leary.closeWebhooks()` on shutdown.

### Implementing a durable `LearyStore`

`InMemoryStore` is for dev/tests only. In production, implement all 6 methods of `LearyStore`:

1. `taskGet(taskId)` — return `TaskRecord | null`, round-tripping **every** optional field (`snapshotB64`, `buildTag`, `wait`, `claimedUntilMs`, `claimedInput`, `claimedEventCursor`, `claimToken`, `lastEventId`, `result`, `error`).
2. `taskPutIfVersion(expectedVersion, task)` — atomic CAS (`expectedVersion === 0` inserts only if absent; otherwise updates only when stored `version === expectedVersion`). Must settle before resolving/rejecting so abort compensation can verify ownership.
3. `taskFindWaiters(eventName, scope, limit, afterTaskId, eventCursor)` — return `working` tasks with `wait.kind === "event"` matching `eventName` and `scope`, ordered strictly by `taskId > afterTaskId`, skipping tasks whose `wait.afterCursor` is `>= eventCursor` (using your store's monotonic cursor order), with `hasMore`.
4. `eventAppend(input)` — atomic append returning `{ record, cursor, duplicate }`; when `input.idempotencyKey` is set (already namespaced per scope/event by the engine), deduplicate on it and return the original record + cursor with `duplicate: true`.
5. `eventPoll(query)` — filter by `scope`, `name`, `afterCursor`, `maxAgeMs`, and `matchesFilter(record.data, query.arguments)` up to `limit` and `maxBytes`. **Always return `eventCursors`** (parallel to `events`) so post-redaction pagination resumes without dropping events.
6. `eventGet(scope, eventId)` — return `StoredEvent | null` only when `eventId` exists in exact `scope`.

## Native Rust (`leary` crate)

Rust hosts use the exact same sans-IO step loop without Wasm: build `Engine::new(ServerConfig { ... })`, drive `engine.start_request(...)` / `start_ingest_event(...)` / `start_continue_wake(...)` -> `StepOutput::NeedEffect` / `Done`, dispatch store effects with `execute_store_effect(&store, effect)`, and execute `Effect::CallCapability` on your host. See `tests/core.rs` and `tests/mcp_client.rs`.

## Verification checklist

Before finishing, write and run tests verifying:

- Direct tools validate arguments and redact plain `Error` while preserving `LearyError`.
- Suspending workflows (`elicit` and `waitEvent`) persist to the store and resume cleanly on a **fresh** `createLeary` instance.
- Caller isolation: caller B cannot `tasks/get`, `tasks/update`, `tasks/cancel`, or `events/poll` caller A's tenant/subject data.
- Webhook retries with the same `idempotencyKey` do not duplicate events and still wake missed waiters.
- If `labels` are configured, restricted fields are blocked or redacted across tool returns, elicitations, capability args, and `events/poll`.
