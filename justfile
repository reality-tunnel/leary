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
    mkdir -p "$tmp/app"
    cat > "$tmp/app/package.json" <<'PKG'
    {"name":"leary-pack-smoke","private":true,"type":"module"}
    PKG
    npm --prefix "$tmp/app" install --offline --no-audit --no-fund --no-package-lock "$tmp/$tarball" >/dev/null
    test -f "$tmp/app/node_modules/@realitytunnel/leary/skills/leary/SKILL.md"
    cat > "$tmp/app/smoke.mjs" <<'EOF'
    import assert from "node:assert/strict";
    import crypto from "node:crypto";
    import {
      capability,
      createHttpHandler,
      createLeary,
      createNodeWebhookDeliverer,
      defineEvents,
      workflow,
    } from "@realitytunnel/leary";
    import "@realitytunnel/leary/guest";

    assert.equal(typeof createNodeWebhookDeliverer, "function");

    const delivered = [];
    const leary = await createLeary({
      name: "pack-smoke",
      version: "0.2.0",
      capabilities: {
        ping: capability({
          input: { type: "object", properties: { msg: { type: "string" } }, required: ["msg"] },
          handler: async ({ msg }, { caller }) => ({ pong: msg, by: caller.subject }),
        }),
      },
      events: defineEvents({
        "demo.updated": {
          payload: { type: "object", properties: { id: { type: "string" } }, required: ["id"] },
          delivery: ["poll", "push", "webhook"],
        },
      }),
      tools: {
        ping: { description: "Ping", capability: "ping" },
        approve: workflow({
          description: "Elicit then ping",
          input: { type: "object", properties: { msg: { type: "string" } }, required: ["msg"] },
          async run(input, g) {
            const reply = await g.elicit("Approve?", { type: "object", properties: {} });
            if (reply.action !== "accept") return { ok: false };
            return await g.call("ping", { msg: input.msg });
          },
        }),
      },
      deliverWebhook: async (req) => {
        const parsed = JSON.parse(req.body);
        delivered.push({ req, parsed });
        if (parsed.type === "verification") {
          return { status: 200, body: JSON.stringify({ challenge: parsed.challenge }) };
        }
        return { status: 200, body: "ok" };
      },
    });
    const handle = createHttpHandler(leary, { authenticate: () => ({ subject: "smoke" }) });
    const headers = {
      "content-type": "application/json",
      accept: "application/json",
      "mcp-protocol-version": "2026-07-28",
    };

    // 1. Direct tool
    const directRes = await handle(new Request("http://localhost/", {
      method: "POST",
      headers,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "ping", arguments: { msg: "ok" } },
      }),
    }));
    assert.equal(directRes.status, 200);
    assert.deepEqual((await directRes.json()).result.structuredContent, { pong: "ok", by: "smoke" });

    // 2. Durable workflow (suspend on elicit -> resume via tasks/update -> tasks/get)
    const tasksMeta = {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientCapabilities": {
        elicitation: {},
        extensions: { "io.modelcontextprotocol/tasks": {} },
      },
    };
    const startRes = await handle(new Request("http://localhost/", {
      method: "POST",
      headers,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "approve", arguments: { msg: "wf" }, _meta: tasksMeta },
      }),
    }));
    const startBody = await startRes.json();
    assert.equal(startBody.result.status, "input_required");
    const taskId = startBody.result.taskId;
    const getRes = await handle(new Request("http://localhost/", {
      method: "POST",
      headers,
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tasks/get", params: { taskId } }),
    }));
    const reqKey = Object.keys((await getRes.json()).result.inputRequests)[0];
    assert.ok(reqKey);
    const updRes = await handle(new Request("http://localhost/", {
      method: "POST",
      headers,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tasks/update",
        params: { taskId, inputResponses: { [reqKey]: { action: "accept", content: {} } } },
      }),
    }));
    assert.equal((await updRes.json()).result.resultType, "complete");
    const doneRes = await handle(new Request("http://localhost/", {
      method: "POST",
      headers,
      body: JSON.stringify({ jsonrpc: "2.0", id: 5, method: "tasks/get", params: { taskId } }),
    }));
    const doneBody = await doneRes.json();
    assert.equal(doneBody.result.status, "completed");
    assert.deepEqual(doneBody.result.result.structuredContent, { pong: "wf", by: "smoke" });

    // 3. SEP-3415 webhook subscribe + events/stream SSE + signed delivery
    const secret = "whsec_" + crypto.randomBytes(32).toString("base64");
    const subRes = await handle(new Request("http://localhost/", {
      method: "POST",
      headers: { ...headers, "mcp-name": "demo.updated" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 6,
        method: "events/subscribe",
        params: {
          name: "demo.updated",
          delivery: { mode: "webhook", url: "https://example.com/hook", secret },
        },
      }),
    }));
    assert.equal(subRes.status, 200);
    assert.ok((await subRes.json()).result.id.startsWith("sub_"));

    const streamAbort = new AbortController();
    const streamRes = await handle(new Request("http://localhost/", {
      method: "POST",
      headers: { ...headers, accept: "text/event-stream", "mcp-name": "demo.updated" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 7,
        method: "events/stream",
        params: { name: "demo.updated" },
      }),
      signal: streamAbort.signal,
    }));
    assert.equal(streamRes.status, 200);
    const reader = streamRes.body.getReader();
    const dec = new TextDecoder();
    let sseBuf = "";
    const firstChunk = await reader.read();
    sseBuf += dec.decode(firstChunk.value, { stream: true });
    assert.match(sseBuf, /notifications\/events\/active/);

    await leary.ingestEvent({ subject: "smoke" }, "demo.updated", { id: "e1" });
    await leary.flushWebhooks();
    while (!sseBuf.includes('"e1"')) {
      const next = await reader.read();
      if (next.done) break;
      sseBuf += dec.decode(next.value, { stream: true });
    }
    streamAbort.abort();
    await reader.cancel().catch(() => {});
    assert.match(sseBuf, /notifications\/events\/event/);
    assert.equal(delivered.length, 2);
    const evReq = delivered[1].req;
    const expectedSig = crypto
      .createHmac("sha256", Buffer.from(secret.slice("whsec_".length), "base64"))
      .update(`${evReq.headers["webhook-id"]}.${evReq.headers["webhook-timestamp"]}.${evReq.body}`)
      .digest("base64");
    assert.equal(evReq.headers["webhook-signature"], `v1,${expectedSig}`);
    assert.deepEqual(delivered[1].parsed.data, { id: "e1" });
    await leary.closeWebhooks();
    EOF
    {{runtime}} "$tmp/app/smoke.mjs"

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
