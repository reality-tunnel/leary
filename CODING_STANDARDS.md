# Coding standards

Builders read this before writing code. Reviewers cite rules by ID (`S3`, `T2`) in findings.

Anything a machine can check is a lint, not a rule here. `just check` runs every lint, and CI runs exactly that
(`fmt-check`, `clippy`, `cargo deny`, the TS lint, strict `tsc`, tests, and a load of every bundle in the real VM). A
reviewer who finds a mistake that a lint could have caught should propose the lint, not only the fix.

## Enforced by tooling (don't re-review these; extend them)

| What | Where |
|---|---|
| Format | `rustfmt.toml`, `cargo fmt --check` |
| Clippy `all` + `pedantic` denied, plus restriction lints: no `unwrap`/`expect`/`panic`/indexing/slicing outside tests, no `as` casts, no wildcard enum arms, no `println!`/`dbg!` (stdout is the MCP channel), `Arc::clone` spelled out, `unsafe` forbidden | `[lints]` in `Cargo.toml` |
| Every exception is `#[expect(lint, reason = "...")]` at the narrowest scope. `#[allow]` is an error, and a stale `expect` fails the build | `allow_attributes*` lints, `-D warnings` |
| One place for each dangerous thing: AEAD only in `state.rs`; VMs built only in `sandbox.rs`; snapshots resumed only in `sandbox::resume`; wall-clock time only via `state::now_ms`; env only in `lib.rs`/`Codec::from_env`; mutexes only via `crate::lock`; no `thread::sleep`, `process::exit`, ad hoc `serde_json::from_str` | `clippy.toml` `disallowed-*` |
| `Debug` on every type; types holding secrets or snapshots implement it by hand without them (`Codec`) or opt out with a reason (`Sealed`) | `missing_debug_implementations` |
| Supply chain: RustSec advisories, licenses, crates.io only, no wildcard versions | `deny.toml` |
| Toolchain pinned so lints can't shift under us | `rust-toolchain.toml` |
| Tools: no `async`/`await`/`Promise`, `yield*` only, no `#private`/`Symbol`/`globalThis`/timers/`console`, no `throw` or `try/catch`, no `as` (except `as const`) or `!`, imports only `@learyhq/sdk` and `tools/`, `Host` only in the generated wrappers | `scripts/build.ts` lint |
| Capabilities are declared once (`src/caps.rs`); arguments are decoded from the declaration, and the TS wrappers are generated from it and must be fresh | `caps::tests`, `just codegen` |
| Everywhere in TS: no `any`, no `@ts-ignore`/`@ts-expect-error`/`@ts-nocheck`; `tsc` strict for tools, SDK and scripts | `scripts/build.ts`, `tsconfig.json`, `scripts/tsconfig.json` |
| Actions pinned by SHA, read-only token | `.github/workflows/check.yml` |

## Code shape

- **C1** Keep types beside their only consumer. Make something `pub` only when another module or the test crate uses
  it.
- **C2** Prefer inferred types over redundant annotations.
- **C3** Comments explain invariants and external constraints (VM limits, MRTR rules, threat model), not what the
  code says.
- **C4** Hold to the smallest model that meets the intent. Flag dead code, speculative abstractions, unrequested
  options, and new config that nothing reads. Deleting is a valid fix.
- **C5** Make illegal states unrepresentable: a private constructor, a consumed ticket, or a newtype beats a runtime
  check, and a runtime check beats a doc comment.

## Tests

- **T1** Test behavior that can break (codec, guard, auth, the MRTR flow, resume semantics) against real collaborators.
  The end-to-end tests drive a real rmcp client over an in-memory pipe and real bundles in the real VM. Don't mock the
  thing under test.
- **T2** No ceremony tests: don't assert static strings or add a test when no behavior changed.
- **T3** Deterministic and fast: synchronize on events, barriers, or explicit timestamps (an `expires_at_ms` in the
  past), never sleeps. Assert the exact outcome (`Err(OpenError::Integrity)`), not "some error".
- **T4** Isolate mutable state per test (a fresh `Server`/`Caps`/guard each time) so tests pass in any order.
- **T5** Extend an existing test before adding a new one. Flag duplicate checks of the same thing across layers.
- **T6** A security fix lands with a test that fails without it.
- **T7** A test that needs an external service (Postgres) fails when it's missing in CI; it never silently skips.

## Security and boundaries

- **S1** Everything from the VM is untrusted: capability arguments, elicitation requests, the tool's result. Check it
  on the host side.
- **S2** Every capability authorizes the caller on every call (the verified principal from the request, never a value
  from the snapshot or the tool's arguments) and takes `call.key()` as its idempotency key if it has side effects.
- **S3** A continuation is opened only through `Codec::open`, and nothing reads the snapshot before it succeeds. New
  token fields go in the AEAD-authenticated header or associated data, never beside them.
- **S4** Fail closed. A missing principal, store, key, or config is an error, never a default. A "dev mode" can't be
  reachable from a production entry point. The one exception is local stdio (`leary serve`), which may fall back to a
  process-local random key and the default audience; network entry points must refuse to start without them.
- **S5** Errors returned to clients are fixed, bounded text. Error chains, VM diagnostics, answers, and tokens go to
  `tracing`, and only after removing secrets. Never log `requestState`, keys, bearer tokens, or elicitation answers.
- **S6** Bound every input: request and token size, header size, snapshot size, VM CPU and heap, guard and cache
  growth.
- **S7** Authenticated HTTP responses send `Cache-Control: no-store`, errors included.
- **S8** Nothing in flight at a suspend: tools reach the host only through the SDK driver, one effect at a time.

## Async and concurrency

- **A1** Never block a runtime thread. A VM run goes through `on_blocking_thread`, and blocking calls through
  `spawn_blocking`.
- **A2** No lock held across `.await` (`await_holding_lock` enforces std locks). Critical sections leave data
  consistent between statements; that is why `crate::lock` may recover from poisoning.
- **A3** Work that must finish once started (claim, run, finish a round) can't be skipped by a dropped request future:
  spawn it, or make the abandoned state fail closed.
- **A4** Bound loops and retries against repeated or malformed input.

## Before opening a PR

1. `just check` passes locally.
2. The PR description gives the intent, what's out of scope, and how it was verified. Security and performance
   changes record their council review; others their sol-loop review (see `AGENTS.md`).
