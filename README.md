# leary

An MCP server in Rust whose tools are TypeScript, written in an Effect-like style, and always run inside the
[psychoscript](https://github.com/anomalyco/psychoscript) VM. When a tool asks the user something, the run is
suspended and its VM snapshot is sealed into the SEP-2322 (MRTR) `requestState`. The client's retry resumes it on
any instance. Nothing is kept server-side between rounds except the replay guard.

```sh
npm install
npm run build              # lint + strict typecheck + bundle tools/*.ts -> dist/tools/*.js
cargo run -- check         # load every bundle in the real VM
cargo test                 # unit tests + end-to-end MRTR tests (needs the build)
cargo run -- serve         # stdio server (protocol 2026-07-28)
just check                 # the full gate CI runs: fmt, strict clippy, cargo deny, TS lint, tests, VM load
```

Contributing: see `AGENTS.md` and `CODING_STANDARDS.md`.

## Writing a tool

```ts
export default defineTool({
  name: "delete_project",
  description: "...",
  input: Schema.Struct({ owner: Schema.String }),
  *run({ owner }) {
    const projects = yield* Projects.list(owner)                  // host capability (generated wrapper)
    const pick = yield* Elicit.form("Which?", { project: Schema.Literal(...projects) })
    if (pick.action !== "accept") return yield* new Cancelled({})  // typed failure
    if (!(yield* Elicit.confirm(`Delete ${pick.content.project}?`))) return yield* new Cancelled({})
    return yield* Effect.catchTag(                                // mutate last; host failures are typed
      Projects.delete(owner, pick.content.project),
      "NotFound",
      () => new AlreadyGone({}),
    )
  },
})
```

The SDK (`sdk/index.ts`) mirrors Effect's shapes: `yield*`, `Effect.gen`, `Effect.either`, `Effect.catchTag`,
`Data.TaggedError`, `Schema.Struct`. It uses only what the VM supports.

Capabilities are declared once, in `src/caps.rs`: path, argument and result types, typed failures, side effects. The
host checks arguments against that declaration, and `just codegen` writes the typed wrappers tools import
(`tools/services/capabilities.ts`, e.g. `Projects.delete(owner, name): Effect<Deleted, HostError<"NotFound"> | ...>`).
`just check` fails when the wrappers are stale, and the lint rejects calling `Host` anywhere else. Real Effect can't run in psychoscript: the VM only allows `new` on classes, and it
has no `Symbol.for`, timers or `DataView`.

## What makes the wrong thing hard

| Risk | Guard |
|---|---|
| A side effect re-runs on resume | Tools can't hold promises: the build rejects `Promise`, `async` and `await`. The SDK driver runs one effect at a time, so nothing is in flight when a run suspends. Completed host calls are never re-run: their results live in the snapshot. Capability calls aren't idempotent, so the VM refuses to suspend during one. A side-effecting capability runs at most once per `call.key()`. |
| The tool and the host disagree about a capability | One declaration in `src/caps.rs`. The host decodes arguments from it, the TS wrappers are generated from it (`just check` fails when they're stale), and tools can't call `Host` around them. |
| Reading an answer the user declined | `ElicitResult` is a union: strict TS won't let a tool read `.content` before it checks `action === "accept"`. |
| Code the VM can't run | The lint (`scripts/build.ts`) rejects it at build time, and `leary check` loads every bundle in the real VM. |
| Tampered or forged `requestState` | XChaCha20-Poly1305 is checked before the snapshot is decoded. The associated data binds the key id, the execution digest, the audience, the principal and the tool. |
| Replayed or forked rounds | `guard.rs` lets each `(run, round)` be claimed once. Retrying with the same answer returns the stored result. A different answer is refused. |
| Changed arguments or an answer outside the schema | The arguments' digest is sealed in the token. Answers are validated against the `requestedSchema` the tool asked with. |
| Old code resumed after a deploy | The execution digest is SHA-256 of the server binary plus the tool bundle. A token from any other build is refused with a "restart the tool" error. Nothing is drained or replayed. |
| Revocation | Bump `LEARY_POLICY_EPOCH` to revoke every continuation, or rotate `LEARY_STATE_KEYS`. Continuations expire 15 minutes after the first pause. |

## Configuration

- `LEARY_STATE_KEYS=kid:hex32,kid:hex32`: the first key seals and every listed key can open. Without it, a random
  key is used and continuations die with the process.
- `LEARY_POLICY_EPOCH`: an integer. Tokens sealed under an older epoch are refused.
- `LEARY_AUDIENCE`: this deployment's identity. It is bound into every token.

## Not done yet

- A shared replay-guard store (Redis or SQL) for running more than one replica. Today's guard is in-memory.
- The principal comes from HTTP auth. stdio is always `"local"` (`server.rs::principal`).
- A `requestState` is about 22 KB for the example. It grows with the tool's heap and is capped at 256 KB.
