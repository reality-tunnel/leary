# Handoff: leary

You're picking up a working skeleton. Read this, then `README.md`, then the code. Everything below was verified on
2026-11-28 unless marked otherwise.

## What it is

An MCP server in Rust. Its tools are TypeScript, written in an Effect-like style, and always run inside the
[psychoscript](https://github.com/anomalyco/psychoscript) VM (Rust crate `psychoscript` 0.1.3).

When a tool asks the user something (an elicitation):
1. The run is suspended.
2. Its VM snapshot is encrypted and returned as the `requestState` of an MCP 2026-07-28 MRTR `input_required`
   result ([SEP-2322](https://modelcontextprotocol.io/seps/2322-MRTR)).
3. The client's retry resumes the run on any instance.

Tools are "stateless state machines": each round's state is the snapshot.

The user's goals, in their words: psychoscript is non-negotiable ("pause and restart for mrtr elicitations"). Effect
is for authoring, "cause it is so dang strict and structured it makes fully LLM written code easier to verify".
Design priorities are "whatever is most secure" and "make it hard to do the wrong thing".

## Status

`just check` is the gate (format, strict clippy, `cargo deny`, TS lint and typecheck, tests, VM load), and CI runs
exactly that. The repo is `vibdev/leary` (private), dual-licensed MIT OR Apache-2.0.

Registry names (handled by the user, 2026-11-28): crates.io `leary` 0.0.0 is published as a placeholder (owner
vibdev). npm refused unscoped `leary` and the `@leary` scope isn't ours, so npm packages go under the `learyhq` org:
the SDK is `@learyhq/sdk`. Agents don't publish.

## Layout

| Path | What |
|---|---|
| `src/server.rs` | rmcp 3.12 `ServerHandler`: `tools/list`, and `tools/call` with the MRTR start/resume flow |
| `src/sandbox.rs` | Runs or resumes a bundle in psychoscript. Host globals `__leary_call` and `__leary_elicit`. Suspends when `elicit` parks. |
| `src/state.rs` | `requestState` envelope: XChaCha20-Poly1305 encryption with associated data (key id, execution digest, audience, principal, tool). The header holds the run id, round, pending key and request, an args digest, the expiry and the policy epoch. |
| `src/guard.rs` | Replay guard: each `(run_id, round)` can be claimed once. In-memory only. |
| `src/caps.rs` | Host capabilities (an in-memory `projects.*` demo), each declared once as a `Capability`: types, typed failures, side effects. Dispatch decodes arguments from the declaration and runs side effects once per `call.key()`. Also generates the TS wrappers. |
| `src/tools.rs` | Loads `dist/tools/*.js` and asks each bundle to describe itself in the VM. Execution digest = sha256(exe + bundle). |
| `sdk/index.ts` | `@learyhq/sdk`: `defineTool`, `Effect.gen`, `Data.TaggedError`, `Schema`, `Elicit`, `Host.call`, `Effect.either`/`catchTag`, and the one-effect-at-a-time driver |
| `scripts/build.ts` | AST lint, then `tsc` strict, then esbuild IIFE bundles (`globalName: __leary_tool`) |
| `tools/` | The example tool `delete_project.ts` and the generated capability wrappers `services/capabilities.ts` (`just codegen`) |
| `tests/mrtr.rs` | rmcp client over an in-memory pipe: happy path, replay and fork attempts, a tampered token, an off-schema answer, changed args, and a resume on a new build |

## Decisions already made (don't relitigate without the user)

1. **Real Effect can't run in psychoscript.** We tested it: a bundled Effect 4.1.7 tool fails in the VM. The VM has
   no `DataView`, `Symbol.for`, `globalThis` or timers, and it only allows `new` on classes, while Effect's core calls
   `new` on plain functions. So the SDK copies Effect's shapes using only what the VM supports. Effect itself could be
   used at build time only.
2. **Deploys hard-fail.** The user leaned toward draining, but Astra's pick (hard fail) was adopted for security.
   Tokens are pinned to the execution digest. A token from any other build gets a "restart the tool" tool error
   before its snapshot is decoded. Redeploying identical artifacts keeps in-flight calls. Continuations expire 15
   minutes after the first pause, and later rounds don't extend that. Revoke with `LEARY_POLICY_EPOCH` or by rotating
   keys.
3. **Resume semantics.** Tested in psychoscript's TypeScript package:
   - Completed host calls are never re-run on resume.
   - An in-flight idempotent call re-runs with the same `call.key`.
   - An in-flight non-idempotent call makes `suspend()` fail.

   The SDK driver does one effect at a time, and the lint bans `Promise`, `async` and `await` in tools, so nothing is
   ever in flight at an elicitation. Capability calls are non-idempotent on purpose.
4. **Encryption, not just signing.** rmcp ships a `RequestStateCodec`, but it only signs with HMAC. The snapshot holds
   the tool's heap, so it must be encrypted.

## Gotchas

- 2026-07-28 has no `initialize`. Clients must use
  `serve_with_lifecycle(.., ClientLifecycleMode::Discover { .. })`. Otherwise rmcp refuses `InputRequiredResult`.
- A psychoscript run's future isn't `Send`. Each run is driven on `spawn_blocking` + `Handle::block_on`.
  `Suspender::suspend` blocks, so it is called from another `spawn_blocking`.
- Snapshots resume only in the same psychoscript build and implementation (Rust and TypeScript formats differ).
- `requestState` is about 22 KB for the example and capped at 256 KB (`MAX_SNAPSHOT_BYTES`).
- Tests need `dist/tools`, so run `npm run build` first.
- Use TypeScript 6.0.3, not 7. The lint uses the TypeScript JS compiler API, which TS 7 (the Go port) doesn't offer.

## Next steps (suggested order)

1. Workspace layout: should the SDK become a publishable `@learyhq/sdk` package? (Done: repo, license, lint gate.)
2. A shared replay guard (Redis `SET NX PX` or a SQL unique key) for multiple replicas.
3. Streamable HTTP transport with auth. `server.rs::principal()` then returns the verified tenant and subject, which
   is bound into every token.
4. Generate `tools/services/*.ts` types from the Rust capability registry, so the two can't drift apart. (Done.)
5. Typed capability errors, plus `Effect.catchTag` and `Effect.either`. (Done: a host failure is a reply the driver
   puts in the effect's error channel; only defects end the run.)
6. State that outlives one `tools/call`, if wanted: a sealed handle the tool returns and accepts on its next call.
   Ask the user first; they think of state as living in the MRTR payload.
7. Support for sampling and roots input requests (MRTR allows them), if tools need them.

## Working with this user

- The agent owns this repo: it makes the calls (including what to trim or delete) and orchestrates other agents. The
  user reviews PRs.
- Review workflow is in `AGENTS.md`: council (three providers, Astra as the Codex member) for security and
  performance, sol-loop for everything else.
- Prefer the most secure option, and make misuse hard by construction (lint, types, host checks) rather than by
  documentation.

## Sources

- psychoscript: https://github.com/anomalyco/psychoscript (Rust API in `rust/README.md`; tested at commit `e8380b6`)
- rmcp: https://github.com/modelcontextprotocol/rust-sdk (`examples/servers/src/mrtr.rs`,
  `crates/rmcp/src/model/request_state.rs`)
- SEP-2322 MRTR: https://modelcontextprotocol.io/seps/2322-MRTR
- 2026-07-28 spec post: https://blog.modelcontextprotocol.io/posts/2026-07-28/
