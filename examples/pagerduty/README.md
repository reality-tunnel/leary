# PagerDuty MCP Server Example (`@realitytunnel/leary`)

Reference MCP `2026-07-28` server built on `@realitytunnel/leary` (`leary.wasm` + `createHttpHandler`) targeting the PagerDuty REST API v2 and Webhooks v3.

## What it exercises

- **Direct host tools:** `list_incidents`, `get_incident`, `list_services` (`workflowCallable: false`), `list_oncalls`, and `add_incident_note` (write-gated; disabled by default). Each is declared once with `capability({ input, handler })`; the tool inherits the capability's input schema and the handler's `args` are inferred from it.
- **Human-in-the-loop workflow (`triage_incident`):** inline `workflow({ input, async run(input, leary: PD) { ... } })` in [server.ts](server.ts). It fetches the incident and on-call responders, suspends on `leary.elicit(...)` for operator approval (`acknowledge` / `resolve` / `escalate` / `note_only`), applies the PagerDuty write with `From` + `Idempotency-Key`, and emits `pagerduty.triage.completed`.
- **Event-driven workflow (`watch_incident_resolution`):** inline `workflow({ input, async run(input, leary: PD) { ... } })` that suspends durably on `leary.waitEvent("pagerduty.incident.resolved", { incidentId })`, wakes when PagerDuty delivers a signed Webhook v3, and optionally elicits a postmortem summary to post back as an incident note.
- **SEP-3415 Events (`events/list`, `events/poll`):** `pagerduty.incident.{triggered,acknowledged,escalated,resolved,annotated}` + `pagerduty.triage.completed`, verified via HMAC-SHA256 `X-PagerDuty-Signature` (with secret rotation). Webhook deliveries are ingested with the PagerDuty delivery id as `idempotencyKey`, so retries are deduplicated by the store and still resume any waiters a failed first attempt missed.

## Typed workflows

`type PD = Guest<typeof capabilities, typeof pagerDutyEvents>` is inferred directly from the server's `capabilities` and `defineEvents(...)` maps—no duplicate contract layer required. Inline `run` functions are serialized with `run.toString()` and run in Leary's sandbox, so they cannot capture outer variables (Leary rejects captures, value imports, and invalid entries at startup). For long-running workflows that need build tags insulated from bundler output changes, pass a standalone `.workflow.ts` module via `workflow({ input, source })`.

## Running locally against a PagerDuty Developer Account

1. Build `leary` and the example from the repo root:
   ```bash
   npm run build
   npm run build:examples
   ```
2. Start the server (read-only by default; set `PAGERDUTY_ENABLE_WRITES=true` to allow mutations):
   ```bash
   PAGERDUTY_API_TOKEN="<your-pd-api-token>" \
   PAGERDUTY_FROM_EMAIL="you@example.com" \
   PAGERDUTY_WEBHOOK_SECRET="<your-v3-webhook-secret>" \
   PAGERDUTY_ENABLE_WRITES="true" \
   MCP_BEARER_TOKEN="<your-mcp-bearer-token>" \
   node dist-examples/pagerduty/server.js
   ```
3. Endpoints:
   - `POST /mcp` — stateless MCP `2026-07-28` Streamable HTTP endpoint (`Authorization: Bearer <MCP_BEARER_TOKEN>`).
   - `POST /webhooks/pagerduty` — PagerDuty Webhooks v3 receiver (`X-PagerDuty-Signature: v1=...`).
   - `GET /healthz` — liveness probe.

For multi-tenant production deployments, derive `Caller { subject, tenant }` from a verified OAuth token/JWT and supply a durable `LearyStore` instead of the default in-memory store.

## Running the test suite

```bash
npm run build:examples && npm run lint:examples && npm run test:examples
```
