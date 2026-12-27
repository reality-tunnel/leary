# Design

`leary` is an embeddable, sans-IO Rust MCP server library focused on **Events, Tasks, and declarative confidentiality labels**, compiled to **Core Wasm (`wasm32-wasip1`, ~6.1 MiB raw / ~2.0 MiB gzip)** so any Wasm-capable runtime (Node, Bun, Cloudflare Workers, Java/Chicory, Go/wazero, Rust/wasmtime) can embed it.

## Boundary

| Layer | Owns |
|---|---|
| `leary` (Rust core / `leary.wasm`) | MCP `2026-07-28`+ JSON-RPC wire types (minimal `serde`, zero `tokio`), Tasks & Events state machine, in-tree JSON Schema validator (`regex-automata`), Psychoscript VM + confidentiality label enforcement |
| Host app / host SDK | Transport (HTTP/Fetch/stdio), authentication (verified `Caller`), durable `Store`, domain capability execution, webhook signature verification |

## Architecture Decisions

- **Hybrid execution:**
  1. Direct host tools (`capability`): simple single-shot operations run on the host without Psychoscript and inherit the capability's input schema.
  2. Developer-authored Psychoscript workflows (`workflow`): multi-step tools that suspend for `input_required` (`elicit`) or server Events (`waitEvent`).
  3. Opt-in agent-submitted ephemeral tasks & event triggers (Phase 2+).
- **Protocol (`MCP 2026-07-28`+ only):** Stateless core + `io.modelcontextprotocol/tasks` + `io.modelcontextprotocol/events` (SEP-3415). No legacy 2025 stateful session support. Wire compatibility is verified against official `rmcp` clients in tests.
- **Tasks-only suspend/resume:** Fast tools return inline; suspending operations run as MCP Tasks (`working` / `input_required` / `completed` / `failed` / `cancelled`) with the Psychoscript snapshot stored **server-side** on the task record (tagged with runtime + workflow `buildTag` so stale post-deploy snapshots fail cleanly, plus `claimToken` / lease CAS for crash recovery). No client-carried MRTR `requestState`.
- **Events (SEP-3415):** Full `io.modelcontextprotocol/events` (`events/list`, `events/poll`, stateless push `events/stream` SSE in `createHttpHandler` + `openEventStream`, and `events/subscribe`/`events/unsubscribe` Standard Webhooks with verification handshake, dual-sign secret rotation, SSRF IP-pinned Node/Bun deliverer, and optional `WebhookSubscriptionStore` port), plus idempotent `ingestEvent`, bounded wake fan-out (`maxWake` / `continueWake` / `onWakeContinuation`), and `afterCursor` stale-waiter protection.
- **Wasm ABI & state:** `wasm32-wasip1` + tiny bytes/JSON step loop (input → `Done(response, wakes)` or `NeedEffect`, zero Asyncify/JSPI/Component Model). Native Rust calls the same step API directly. Wasm instances are stateless across calls behind a 6-method host `Store` port (`task.get`, `task.put_if_version`, `task.find_waiters`, `event.append`, `event.poll`, `event.get`). Host SDKs include an in-memory `InMemoryStore` for dev/tests and a runtime-agnostic Web Fetch handler (`createHttpHandler`).
- **Caller isolation & confidentiality labels:** Host passes verified `Caller { subject, tenant? }` on every call. Tasks isolate by `(tenant, subject)`; Events partition by `{ tenant }` (or `{ subject }` without `tenant`). Declarative VM-level `labels` track secrets and PII across variables, strings, and snapshots to block or redact leaks at tool returns, elicitations, capability calls, and emitted/polled events (default fail-closed `"deny"`).
- **Script authoring:** Plain modern JS/TS (`async`/`await`) inside Psychoscript calling injected capabilities and `leary` primitives (`call`, `elicit`, `waitEvent`, `emitEvent`). Inline `workflow({ input, run })` functions (serialized via `run.toString()` and checked by `oxc` at startup for captures/imports) and standalone `.workflow.ts` modules (`source`) both share `Guest<typeof capabilities, typeof events>` type inference directly from JSON Schema literals.

## Packages & Roadmap

- **Rust crate (`crates.io`):** `leary` (core sans-IO library; internal `leary-wasm` crate produces `leary.wasm`).
- **JS/TS host SDK (`npm`):** `@realitytunnel/leary` — bundles `leary.wasm`, WASI clock/random shim, Fetch `createHttpHandler`, `InMemoryStore`, `Guest`/`Infer` types, and the [`skills/leary/SKILL.md`](skills/leary/SKILL.md) agent skill.

1. **Milestone 1 (Shipped):** Rust core, `~6.1 MiB` `leary.wasm`, `@realitytunnel/leary` SDK + Fetch HTTP handler, in-tree JSON Schema validator, declarative confidentiality labels, `rmcp` integration test, PagerDuty reference server (`examples/pagerduty/`), and agent skill.
2. **Pre-1.0 roadmap:** reference Postgres `LearyStore` / `WebhookSubscriptionStore` adapter, Cloudflare Workers host proof, and opt-in agent-submitted ephemeral tasks/triggers.
