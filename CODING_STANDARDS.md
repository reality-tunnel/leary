# Coding Standards

Read before writing code and during code review. Mechanical checks (formatting, clippy, Wasm build, typecheck, tests) run in CI and `just check`; focus judgement on the rules below.

## Code shape

- Keep type definitions beside their consumers; export from crate or package roots only when reused across modules or external callers.
- Prefer inferred types over redundant annotations.
- Hold to the smallest model that satisfies the intent; flag dead code, speculative abstractions, and unrequested machinery.
- Keep `leary` core sans-IO: no runtime, transport, socket, filesystem, or auth-provider coupling inside the core or Wasm module.

## Comments

- Comments MUST only be added if you cannot determine what code does by looking at it.
- Comments MUST not be used to explain your reasoning or make excuses for doing something wrong.
- Comments MUST not reference specs, PRs, issues, or any outside documents unless it is a `TODO`.
- Public library interfaces may use doc comments / JSDoc as long as they don't just restate the obvious.

## Tests

- Test behavior that can break (MCP wire parsing, task state transitions & CAS races, Psychoscript suspend/resume, Wasm step-loop ABI, caller/tenant isolation, resource caps) against real collaborators; verify real behavior rather than mocking the thing under test.
- Skip ceremony tests — don't string-match static strings or add tests when nothing behavioral changed.
- Keep tests fast and deterministic: drive state transitions and clocks explicitly rather than using real-clock sleeps or wall-clock timeouts; assert exact outcomes rather than hedging ranges.
- Isolate mutable state per test so the suite passes in any order.
- Extend an existing test before adding a new one; flag redundant matrix tests or duplicate validation checks across layers.

## Security and boundaries

- **Untrusted inputs and VM boundary**: treat MCP payloads, capability arguments from Psychoscript, and restored snapshots as untrusted; validate schemas, sizes, and build/version compatibility before executing or resuming.
- **Caller and tenant isolation**: isolate every Task by `(tenant, subject)` and scope Events by their declared scope; always pass the live verified `Caller` to host capabilities, never an identity from script arguments or snapshot data.
- **Resource and snapshot bounds**: enforce memory, slice/CPU, output, and snapshot size caps on every Psychoscript run; keep Wasm instances stateless across calls so a trapped instance can be discarded without losing task state.
- **Error hygiene**: return bounded, sanitized errors to MCP clients; never surface internal error chains, host stack traces, secrets, or snapshot bytes across the wire or into logs.

## Async, concurrency, and loops

- **Atomic task transitions**: persist task updates with optimistic concurrency (`put_if_version`); never allow duplicate resumes or double execution of a suspended step.
- **Cancellation**: check cancellation / `AbortSignal` before starting work and forward it across host capability awaits; clean up timers and listeners on settlement.
- **Bounded loops and pagination**: bound step-loop turns, event poll batches, retries, and host effect round-trips against cycles or repeated/malformed responses.
