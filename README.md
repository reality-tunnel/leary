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
cargo run -- serve-http    # OAuth-protected Streamable HTTP (see configuration below)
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
| Replayed or forked rounds | `guard.rs` lets each `(run, round)` be claimed once. Retrying with the same answer returns the stored result. A different answer is refused. |
| Changed arguments or an answer outside the schema | The arguments' digest is sealed in the token. Answers are validated against the `requestedSchema` the tool asked with. |
| Old code resumed after a deploy | The execution digest is SHA-256 of the server binary plus the tool bundle. A token from any other build is refused with a "restart the tool" error. Nothing is drained or replayed. |
| Revocation | Bump `LEARY_POLICY_EPOCH` to revoke every continuation, or rotate `LEARY_STATE_KEYS`. Continuations expire 15 minutes after the first pause. |

## Configuration

- `LEARY_STATE_KEYS=kid:hex32,kid:hex32`: the first key seals and every listed key can open. Without it, a random
  key is used and continuations die with the process.
- `LEARY_POLICY_EPOCH`: an integer. Tokens sealed under an older epoch are refused.
- `LEARY_AUDIENCE`: this deployment's identity. It is bound into every token.

### Streamable HTTP

`leary serve-http [TOOLS_DIR]` is a stateless OAuth resource server for MCP 2026-07-28. It requires these settings at startup.

| Variable | Value |
|---|---|
| `LEARY_RESOURCE_URL` | The canonical HTTPS URL of the MCP endpoint, for example `https://leary.example/mcp`. Use the exact URL as the access token's sole audience. For an endpoint at the root, include the trailing slash. |
| `LEARY_OAUTH_ISSUER` | The exact HTTPS `iss` value from the OAuth authorization server. |
| `LEARY_JWKS_URI` | A pinned HTTPS JWKS endpoint. Leary loads signing keys at startup and refreshes the set at most once per minute. Known-key requests start an early refresh after four minutes. Cached keys expire after one hour without a successful refresh. |
| `LEARY_TENANT_CLAIM` | The name of an issuer-controlled immutable string claim for the caller's tenant, for example `tenant`. |
| `LEARY_REQUIRED_SCOPES` | Space-separated scopes. Every scope is required. |
| `LEARY_HTTP_BIND` | Private HTTP listener socket address, for example `127.0.0.1:8080`. |
| `LEARY_ALLOWED_ORIGINS` | Optional comma-separated HTTP(S) browser origins, matched by scheme, host and port. If unset or empty, every request with an Origin header is rejected. Requests without an Origin are accepted. |
| `LEARY_STATE_KEYS` | Continuation encryption keys in the format above. HTTP requires explicit keys and uses `LEARY_RESOURCE_URL` for continuation binding. |

Terminate TLS at a trusted ingress and restrict the plaintext listener to that ingress. Preserve the public
`Host` and `Origin` headers and set `Cache-Control: no-store` on ingress responses, including errors generated by
the ingress or by the HTTP parser before Leary receives a request. Set idle and response-write deadlines on the ingress.

Clients send RFC 9068 JWT access tokens in `Authorization: Bearer …`. Leary accepts RS256, ES256 and EdDSA
(Ed25519). Unauthenticated metadata is served at `/.well-known/oauth-protected-resource` and at the path-qualified
metadata URL advertised in the bearer challenge. Every tool round binds the verified issuer, tenant and subject
into `requestState` and uses the same identity when accessing host capabilities.

The example `projects.*` records belong to the `demo` tenant. An HTTP caller can access them only when the token's
tenant is `demo` and its `sub` equals the requested owner. Stdio uses its local identity and can access every demo
owner. Until the shared replay guard lands, run HTTP as a single instance. The process-local guard loses replay
history on restart, so rotate all continuation keys before restarting an instance that has handled requests.

## Not done yet

- A shared replay-guard store (Redis or SQL) for running more than one replica. Today's guard is in-memory.
- Generating the TS capability types (`tools/services/`) from the Rust registry (`caps.rs`).
- Typed errors from capabilities. Today a failed host call is thrown into the generator.
- A `requestState` is about 22 KB for the example. It grows with the tool's heap and is capped at 256 KB.
