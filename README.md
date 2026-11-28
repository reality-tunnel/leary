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
    const projects = yield* Projects.list(owner)                  // host capability
    const pick = yield* Elicit.form("Which?", { project: Schema.Literal(...projects) })
    if (pick.action !== "accept") return yield* new Cancelled({})  // typed failure
    if (!(yield* Elicit.confirm(`Delete ${pick.content.project}?`))) return yield* new Cancelled({})
    return yield* Projects.remove(owner, pick.content.project)    // mutate last
  },
})
```

The SDK (`sdk/index.ts`) mirrors Effect's shapes: `yield*`, `Effect.gen`, `Data.TaggedError`, `Schema.Struct`.
It uses only what the VM supports. Real Effect can't run in psychoscript: the VM only allows `new` on classes, and it
has no `Symbol.for`, timers or `DataView`.

## What makes the wrong thing hard

| Risk | Guard |
|---|---|
| A side effect re-runs on resume | Tools can't hold promises: the build rejects `Promise`, `async` and `await`. The SDK driver runs one effect at a time, so nothing is in flight when a run suspends. Completed host calls are never re-run: their results live in the snapshot. Capability calls aren't idempotent, so the VM refuses to suspend during one. Side-effecting capabilities also take `call.key()` as an idempotency key. |
| Reading an answer the user declined | `ElicitResult` is a union: strict TS won't let a tool read `.content` before it checks `action === "accept"`. |
| Code the VM can't run | The lint (`scripts/build.ts`) rejects it at build time, and `leary check` loads every bundle in the real VM. |
| Tampered or forged `requestState` | XChaCha20-Poly1305 is checked before the snapshot is decoded. The associated data binds the key id, the execution digest, the audience, the principal and the tool. |
| Replayed or forked rounds | `guard` lets each `(audience, run, round)` be claimed once. Retrying with the same answer returns the stored result. A different answer is refused. |
| Changed arguments or an answer outside the schema | The arguments' digest is sealed in the token. Answers are validated against the `requestedSchema` the tool asked with. |
| Old code resumed after a deploy | The execution digest is SHA-256 of the server binary plus the tool bundle. A token from any other build is refused with a "restart the tool" error. Nothing is drained or replayed. |
| Revocation | Bump `LEARY_POLICY_EPOCH` to revoke every continuation, or rotate `LEARY_STATE_KEYS`. Continuations expire 15 minutes after the first pause. |

## Configuration

- `LEARY_STATE_KEYS=kid:hex32,kid:hex32`: the first key seals and every listed key can open. Without it, a random
  key is used and continuations die with the process.
- `LEARY_POLICY_EPOCH`: an integer. Tokens sealed under an older epoch are refused.
- `LEARY_AUDIENCE`: this deployment's identity. It is bound into every token and namespaces Postgres replay claims.
- `LEARY_DATABASE_URL`: Postgres connection string for shared replay protection. The database role needs permission
  to create the replay table and index on startup. TCP connections require verified TLS by default. Local stdio
  uses an in-memory guard when this variable is unset.

Replicas must share the database schema, state keys, policy epoch, audience, and build. Use an application-controlled
schema and a Postgres primary whose failover preserves acknowledged commits. To run the Postgres tests locally, set `LEARY_TEST_DATABASE_URL` to
a test database where the role can create schemas. For a local test container without TLS, add `?sslmode=disable`
to the connection URL.

## Not done yet

- The principal comes from HTTP auth. stdio is always `"local"` (`server.rs::principal`).
- Generating the TS capability types (`tools/services/`) from the Rust registry (`caps.rs`).
- Typed errors from capabilities. Today a failed host call is thrown into the generator.
- A `requestState` is about 22 KB for the example. It grows with the tool's heap and is capped at 256 KB.
