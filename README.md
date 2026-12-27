<img src="assets/demo.svg" alt="Someone tips too far back in a chair and freezes mid-fall, coffee in the air, because the script on their monitor has stopped to ask: Ship it? Three days pass and a spider webs their shoe to the monitor. Then someone accepts, and the fall carries on exactly where it stopped." width="100%">

# leary

Paste this into your agent:

```text
Read https://raw.githubusercontent.com/reality-tunnel/leary/main/skills/leary/SKILL.md and follow it. Embed a Leary MCP server in this repo using direct tools for single calls, workflows for multi-step or suspending operations, and events for async wakeups.
```

**leary** is a stateless, Wasm-first MCP (`2026-07-28`) server library for durable **Tasks**, **Events** (SEP-3415), and sandboxed workflows.

## Why

- **Freeze mid-execution, resume anywhere.** Workflows are plain `async`/`await` JS/TS running in [Psychoscript](https://github.com/anomalyco/psychoscript). When one hits `leary.elicit(...)` (human approval) or `leary.waitEvent(...)` (webhook/event), Leary snapshots the VM to your store and exits—no held connections or sticky workers.
- **Stateless Core Wasm (`~6.4 MiB`, `~2.1 MiB` gzip).** Sans-IO Rust core compiled to `wasm32-wasip1` behind a 6-method `Store` port (`taskGet`, `taskPutIfVersion`, `taskFindWaiters`, `eventAppend`, `eventPoll`, `eventGet`). Embed in Node, Bun, Workers, or native Rust; bring your own HTTP, auth, and database.
- **Hybrid execution, zero duplicate schemas.** Single-shot tools run directly on the host (`capability`); multi-step or suspending flows run in the sandbox (`workflow`), with `Guest<typeof capabilities, typeof events>` inferring types straight from your JSON Schemas.
- **Tenant isolation & confidentiality labels.** Every call takes a verified `Caller { subject, tenant? }`. Declarative VM-level labels (`labels`) track secrets and PII across variables, strings, and snapshots to block or redact leaks at tool returns, elicitations, capabilities, and events.

## How it works

```mermaid
sequenceDiagram
    participant Client as MCP Client
    participant Host as Host App
    participant Core as leary.wasm
    participant Store as Store

    Client->>Host: tools/call (workflow)
    Host->>Core: handleRequest(caller, rpc)
    Core-->>Host: NeedEffects (call / elicit / waitEvent)
    Host->>Store: snapshot VM + save task
    Host-->>Client: taskId (stateless exit)

    Note over Client,Store: Minutes or days later, on any worker

    Client->>Host: tasks/update or webhook -> ingestEvent()
    Host->>Store: load snapshot + CAS claim lease
    Host->>Core: resume from snapshot
    Core-->>Host: Done (result / emitted events)
    Host->>Store: persist completed task
    Host-->>Client: result
```

## Example

```ts
import {
  capability,
  createHttpHandler,
  createLeary,
  defineEvents,
  workflow,
  type Guest,
} from "@realitytunnel/leary";

const capabilities = {
  deploy: capability({
    input: { type: "object", properties: { sha: { type: "string" } }, required: ["sha"] },
    handler: async ({ sha }, { caller, idempotencyKey }) => ({
      deployed: sha,
      by: caller.subject,
      key: idempotencyKey,
    }),
  }),
};

const events = defineEvents({
  "ci.passed": {
    payload: { type: "object", properties: { sha: { type: "string" } }, required: ["sha"] },
  },
});

type G = Guest<typeof capabilities, typeof events>;

const leary = await createLeary({
  name: "ops",
  version: "0.1.0",
  capabilities,
  events,
  tools: {
    ship: workflow({
      description: "Wait for CI, ask for approval, then deploy.",
      input: { type: "object", properties: { sha: { type: "string" } }, required: ["sha"] },
      async run(input, leary: G) {
        await leary.waitEvent("ci.passed", { sha: input.sha });
        const reply = await leary.elicit(`Ship ${input.sha}?`, { type: "object", properties: {} });
        if (reply.action !== "accept") return { shipped: false };
        return await leary.call("deploy", { sha: input.sha });
      },
    }),
  },
});

const handle = createHttpHandler(leary, { authenticate: verifyRequest });
// Feed webhooks via: await leary.ingestEvent(scope, "ci.passed", { sha }, { idempotencyKey })
```

Native Rust callers embed the `leary` crate directly using the same sans-IO `Engine` and `Store` trait.

## Docs & examples

- [skills/leary/SKILL.md](skills/leary/SKILL.md) — agent skill (also bundled in `@realitytunnel/leary`)
- [examples/pagerduty/](examples/pagerduty/) — reference MCP `2026-07-28` server (direct tools, approval workflow, signed Webhook v3 wakeups, `events/poll`)
- [DESIGN.md](DESIGN.md) — architecture and boundary decisions
- [AGENTS.md](AGENTS.md) & [CODING_STANDARDS.md](CODING_STANDARDS.md) — contributor workflow (`just check`)

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
