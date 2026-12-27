default:
    @just --list

check: fmt-check lint wasm-build test ts-check pack-check

pack-check:
    cargo package --list --locked --allow-dirty >/dev/null
    node -e 'const out=JSON.parse(require("node:child_process").execFileSync("npm",["pack","--dry-run","--json"],{encoding:"utf8"}));const files=new Set(out[0].files.map(f=>f.path));for(const req of["dist/leary.wasm","dist/index.js","dist/index.d.ts","dist/webhook.js","dist/webhook.d.ts","dist/guest.d.ts","skills/leary/SKILL.md","README.md","LICENSE-MIT","LICENSE-APACHE"]){if(!files.has(req)){console.error("missing packed file:",req);process.exit(1);}}'
    just pack-smoke node

pack-smoke runtime="node":
    #!/usr/bin/env bash
    set -euo pipefail
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    tarball="$(npm pack --pack-destination "$tmp" --silent | tail -n 1)"
    mkdir -p "$tmp/node_modules/@realitytunnel/leary"
    tar -xzf "$tmp/$tarball" -C "$tmp/node_modules/@realitytunnel/leary" --strip-components=1
    test -f "$tmp/node_modules/@realitytunnel/leary/skills/leary/SKILL.md"
    cat > "$tmp/smoke.mjs" <<'EOF'
    import assert from "node:assert/strict";
    import { capability, createHttpHandler, createLeary } from "@realitytunnel/leary";
    import "@realitytunnel/leary/guest";

    const leary = await createLeary({
      name: "pack-smoke",
      version: "0.1.0",
      capabilities: {
        ping: capability({
          input: { type: "object", properties: { msg: { type: "string" } }, required: ["msg"] },
          handler: async ({ msg }, { caller }) => ({ pong: msg, by: caller.subject }),
        }),
      },
      tools: { ping: { description: "Ping", capability: "ping" } },
    });
    const handle = createHttpHandler(leary, { authenticate: () => ({ subject: "smoke" }) });
    const res = await handle(new Request("http://localhost/", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        "mcp-protocol-version": "2026-07-28",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "ping", arguments: { msg: "ok" } },
      }),
    }));
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.deepEqual(body.result.structuredContent, { pong: "ok", by: "smoke" });
    EOF
    {{runtime}} "$tmp/smoke.mjs"

bun-test:
    bun test dist-test/leary.test.js dist-examples/pagerduty/pagerduty.test.js

fmt-check:
    cargo fmt --all -- --check
    npm run fmt:check

lint: oxc-dedupe
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo clippy -p leary-wasm --target wasm32-wasip1 --locked -- -D warnings
    npm run lint

oxc-dedupe:
    @out=$(cargo tree -d -e normal --workspace --target all --locked) && if printf '%s\n' "$out" | grep -E '^oxc_'; then echo "duplicate oxc_* crates: pin leary's oxc deps to psychoscript's exact version" >&2; exit 1; fi

wasm-build:
    cargo build -p leary-wasm --target wasm32-wasip1 --release --locked

test:
    cargo test --workspace --locked

ts-check: wasm-build
    npm run build:ts
    npx tsc -p tsconfig.test.json
    npm test
    npm run build:examples
    npm run lint:examples
    npm run test:examples

fmt:
    cargo fmt --all
    npm run fmt
