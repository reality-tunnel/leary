# Design

`leary` is an embeddable, sans-IO Rust MCP server library focused on **Events and Tasks**, compiled to **Core Wasm (`wasm32-wasip1`)** so any Wasm-capable runtime (Node/Bun/Workers, Java/Chicory, Go/wazero, Rust/wasmtime) can embed it.

## Boundary

| Layer | Owns |
|---|---|
| `leary` (Rust core / `leary.wasm`) | MCP `2026-07-28`+ JSON-RPC wire types (minimal `serde`, zero `tokio`), Tasks & Events state machine, schema validation, Psychoscript VM |
| Host app / host SDK | Transport (HTTP/stdio), authentication (verified `Caller`), storage, domain capability execution |

## Architecture Decisions

- **Hybrid execution (incremental):**
  1. Direct host tools (simple operations run on the host without Psychoscript).
  2. Developer-authored Psychoscript workflows (multi-step tools that suspend for `input_required` or server Events).
  3. Opt-in agent-submitted ephemeral tasks & event triggers (Phase 2+).
- **Protocol (`MCP 2026-07-28`+ only):** Stateless core + `io.modelcontextprotocol/tasks` + `io.modelcontextprotocol/events` (SEP-3415). No legacy 2025 stateful session support. Wire compatibility is verified against real official MCP clients in tests.
- **Tasks-only suspend/resume:** Fast tools return inline; suspending operations run as MCP Tasks (`working` / `input_required` / `completed` / `failed` / `cancelled`) with the Psychoscript snapshot stored **server-side** on the task record (tagged with runtime/workflow build version so stale post-deploy snapshots fail cleanly). No client-carried MRTR `requestState`.
- **Events (SEP-3415):** `events/list` + `events/poll` first; shaped to add `events/subscribe` webhooks in Phase 2. No `events/stream` unless needed.
- **Wasm ABI & state:** `wasm32-wasip1` + tiny bytes/JSON step loop (input → `Done(response)` or `NeedEffects([...])`, zero Asyncify/JSPI/Component Model). Native Rust calls the same step API directly. Wasm instances are stateless across calls (poolable and disposable) behind a tiny host `Store` port (`task.get`, `task.put_if_version`, `event.append`, `event.poll`, plus `task.find_waiters` for event wakeups). Host SDKs include a minimal in-memory default `Store` for dev.
- **Caller isolation:** Host passes verified `Caller { subject, tenant?: string }` on every call. Tasks isolate by `(tenant, subject)`; Events default to `tenant` scope (or `subject` without `tenant`); `Caller` is passed verbatim to host capability callbacks.
- **Script authoring:** Plain modern JS/TS (`async`/`await`) inside Psychoscript calling injected capabilities and `leary` primitives (`elicit`, `waitEvent`, `emitEvent`). Elicitations return MCP's `{ action, content }` union; host errors throw structured errors. No custom DSL.

## Packages & Milestones

- **Rust crate (`crates.io`):** `leary` (core library; internal Wasm target produces `leary.wasm`).
- **JS/TS host SDK (`npm`):** `@realitytunnel/leary` — bundles `leary.wasm`, tiny WASI clock shim, in-memory `Store`, and guest script `.d.ts` types.

1. **Milestone 1 (Thin vertical proof):** Rust core + `leary.wasm` + JS/TS host SDK in Node — direct host tool, 1 Psychoscript workflow suspending on both `input_required` and an event and resuming from server-side snapshot, `events/list` + `events/poll`, and an end-to-end test against a real MCP client.
2. **Phase 2+:** Java/Chicory host proof, SEP-3415 webhooks (`events/subscribe`), opt-in agent-submitted ephemeral tasks/triggers, reference SQL/Postgres `Store` adapters.
