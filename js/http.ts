import type { Caller, EventStreamTerminationError, LearyInstance } from "./index.js";

const SUPPORTED_PROTOCOL_VERSION = "2026-07-28";
const DEFAULT_MAX_BODY_BYTES = 1024 * 1024;
const JSON_CONTENT_TYPE = "application/json";
const EVENT_STREAM_CONTENT_TYPE = "text/event-stream";
const CORS_ALLOW_HEADERS =
  "Content-Type, Accept, Authorization, MCP-Protocol-Version, Mcp-Method, Mcp-Name";
const CORS_EXPOSE_HEADERS = "WWW-Authenticate";
const BASE64_HEADER_PREFIX = "=?base64?";
const BASE64_HEADER_SUFFIX = "?=";

const utf8Decoder = new TextDecoder("utf-8", { fatal: true });
const utf8Encoder = new TextEncoder();

/** Handle passed to `HttpHandlerOptions.onStreamOpen` for graceful shutdown or access revocation. */
export interface HttpEventStreamInfo {
  readonly caller: Caller;
  readonly subscriptionId: string | number;
  close(): void;
  terminate(error: EventStreamTerminationError): void;
}

/** Options for the Web-standard Fetch (`Request -> Response`) MCP HTTP handler. */
export interface HttpHandlerOptions {
  /**
   * Verifies the incoming HTTP request and returns its `Caller`.
   * Return `null` for a default `401 Unauthorized`, or a `Response` for custom auth errors.
   * Thrown errors are mapped to a fixed `500` response without leaking exception details.
   */
  authenticate: (request: Request) => Promise<Caller | Response | null> | Caller | Response | null;
  /**
   * Allowed browser `Origin` values (e.g. `["https://app.example.com"]`).
   * Defaults to `[]`, rejecting every request that carries an `Origin` header.
   */
  allowedOrigins?: readonly string[];
  /** Maximum POST JSON body size in bytes (default: 1 MiB). */
  maxBodyBytes?: number;
  /** Optional `WWW-Authenticate` header sent on default `401` responses. */
  wwwAuthenticate?: string;
  /**
   * Called when an `events/stream` SSE stream opens so the host can gracefully `close()` it on
   * shutdown or `terminate(...)` it on access revocation.
   */
  onStreamOpen?: (stream: HttpEventStreamInfo) => void;
}

/**
 * Wraps a `LearyInstance` in a runtime-agnostic Web Fetch handler for stateless MCP Streamable HTTP.
 *
 * `request.signal` is forwarded into `leary.handleRequest` for each HTTP request:
 * disconnecting mid-request aborts and compensates the in-flight turn (including `tasks/update`,
 * where an abort after side effects start marks the task `failed`). Between requests, suspended
 * tasks persist durably for later `tasks/get` and `tasks/update` calls.
 */
export function createHttpHandler(
  leary: LearyInstance,
  options: HttpHandlerOptions,
): (request: Request) => Promise<Response> {
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
    throw new Error("maxBodyBytes must be a positive safe integer");
  }
  if (options.wwwAuthenticate !== undefined) {
    try {
      new Headers([["WWW-Authenticate", options.wwwAuthenticate]]);
    } catch {
      throw new Error("invalid wwwAuthenticate header value");
    }
  }

  const allowedOrigins = new Set<string>();
  for (const entry of options.allowedOrigins ?? []) {
    const normalized = parseOrigin(entry);
    if (normalized === null) {
      throw new Error(`invalid allowed origin: ${entry}`);
    }
    allowedOrigins.add(normalized);
  }

  return async function handleHttp(request: Request): Promise<Response> {
    const originHeader = request.headers.get("origin");
    let corsOrigin: string | null = null;
    if (originHeader !== null) {
      const parsedOrigin = parseOrigin(originHeader);
      if (parsedOrigin === null || !allowedOrigins.has(parsedOrigin)) {
        return textResponse(403, "forbidden origin", { Vary: "Origin" });
      }
      corsOrigin = parsedOrigin;
    }

    try {
      if (request.method === "OPTIONS") {
        if (corsOrigin !== null) {
          return new Response(null, {
            status: 204,
            headers: {
              "Access-Control-Allow-Origin": corsOrigin,
              "Access-Control-Allow-Methods": "POST",
              "Access-Control-Allow-Headers": CORS_ALLOW_HEADERS,
              "Access-Control-Expose-Headers": CORS_EXPOSE_HEADERS,
              "Access-Control-Max-Age": "600",
              "Cache-Control": "no-store",
              Vary: "Origin",
            },
          });
        }
        return textResponse(405, "method not allowed", { Allow: "POST" });
      }

      if (request.method !== "POST") {
        return textResponse(405, "method not allowed", {
          Allow: "POST",
          ...corsHeaders(corsOrigin),
        });
      }

      let authResult: unknown;
      try {
        authResult = await options.authenticate(request);
      } catch {
        return textResponse(500, "authentication failed", corsHeaders(corsOrigin));
      }

      if (authResult instanceof Response) {
        return withSecurityHeaders(authResult, corsOrigin);
      }
      if (authResult === null) {
        return textResponse(401, "unauthorized", {
          ...(options.wwwAuthenticate !== undefined
            ? { "WWW-Authenticate": options.wwwAuthenticate }
            : {}),
          ...corsHeaders(corsOrigin),
        });
      }
      if (!isValidCaller(authResult)) {
        return textResponse(401, "invalid caller", corsHeaders(corsOrigin));
      }
      const caller: Caller =
        authResult.tenant !== undefined
          ? { subject: authResult.subject, tenant: authResult.tenant }
          : { subject: authResult.subject };

      const contentType = request.headers.get("content-type");
      if (!isJsonContentType(contentType)) {
        return textResponse(415, "Content-Type must be application/json", corsHeaders(corsOrigin));
      }

      const accept = request.headers.get("accept");
      if (
        accept !== null &&
        !acceptsMediaType(accept, JSON_CONTENT_TYPE) &&
        !acceptsMediaType(accept, EVENT_STREAM_CONTENT_TYPE)
      ) {
        return textResponse(406, "Accept must allow application/json", corsHeaders(corsOrigin));
      }

      const protocolVersion = request.headers.get("mcp-protocol-version");
      if (protocolVersion !== null && protocolVersion !== SUPPORTED_PROTOCOL_VERSION) {
        return textResponse(400, "unsupported MCP-Protocol-Version", corsHeaders(corsOrigin));
      }

      const rawContentLength = request.headers.get("content-length");
      if (rawContentLength !== null) {
        const trimmedLength = rawContentLength.trim();
        if (!/^\d+$/.test(trimmedLength)) {
          return textResponse(400, "invalid Content-Length", corsHeaders(corsOrigin));
        }
        if (Number(trimmedLength) > maxBodyBytes) {
          return textResponse(413, "request body exceeds limit", corsHeaders(corsOrigin));
        }
      }

      if (request.signal.aborted) {
        return abortedResponse(corsOrigin);
      }
      if (request.bodyUsed) {
        return jsonRpcHttpError(500, -32603, "internal error", corsOrigin);
      }

      const bodyResult = await readBoundedBytes(request, maxBodyBytes);
      if (request.signal.aborted) {
        return abortedResponse(corsOrigin);
      }
      if (!bodyResult.ok) {
        if (bodyResult.reason === "too_large") {
          return textResponse(413, "request body exceeds limit", corsHeaders(corsOrigin));
        }
        return jsonRpcHttpError(400, -32700, "parse error", corsOrigin);
      }

      let parsed: unknown;
      try {
        const text = utf8Decoder.decode(bodyResult.bytes);
        parsed = JSON.parse(text);
      } catch {
        return jsonRpcHttpError(400, -32700, "parse error", corsOrigin);
      }

      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
        return jsonRpcHttpError(400, -32600, "invalid JSON-RPC request", corsOrigin);
      }

      const bodyObj = parsed as Record<string, unknown>;
      const headerMismatch = validateMcpRoutingHeaders(request.headers, bodyObj);
      if (headerMismatch !== null) {
        return headerMismatchResponse(bodyObj, headerMismatch, corsOrigin);
      }

      if (bodyObj["method"] === "events/stream") {
        if (accept !== null && !acceptsMediaType(accept, EVENT_STREAM_CONTENT_TYPE)) {
          return textResponse(406, "Accept must allow text/event-stream", corsHeaders(corsOrigin));
        }
        const streamController = new AbortController();
        const onReqAbort = () => {
          streamController.abort(request.signal.reason);
        };
        if (request.signal.aborted) {
          streamController.abort(request.signal.reason);
        } else {
          request.signal.addEventListener("abort", onReqAbort, { once: true });
        }
        let opened;
        try {
          opened = await leary.openEventStream(caller, bodyObj, {
            signal: streamController.signal,
          });
        } catch (err) {
          request.signal.removeEventListener("abort", onReqAbort);
          throw err;
        }
        if (!opened.ok) {
          request.signal.removeEventListener("abort", onReqAbort);
          const status = opened.response["id"] === null && "error" in opened.response ? 400 : 200;
          return new Response(JSON.stringify(opened.response), {
            status,
            headers: {
              "Content-Type": JSON_CONTENT_TYPE,
              "Cache-Control": "no-store",
              ...corsHeaders(corsOrigin),
            },
          });
        }
        try {
          options.onStreamOpen?.({
            caller,
            subscriptionId: opened.subscriptionId,
            close: () => opened.close(),
            terminate: (error) => opened.terminate(error),
          });
        } catch (err) {
          opened.close();
          request.signal.removeEventListener("abort", onReqAbort);
          throw err;
        }
        const iterator = opened.events[Symbol.asyncIterator]();
        const sse = new ReadableStream<Uint8Array>(
          {
            async pull(controller) {
              try {
                const next = await iterator.next();
                if (next.done) {
                  request.signal.removeEventListener("abort", onReqAbort);
                  controller.close();
                  return;
                }
                controller.enqueue(utf8Encoder.encode(`data: ${JSON.stringify(next.value)}\n\n`));
              } catch {
                request.signal.removeEventListener("abort", onReqAbort);
                controller.close();
              }
            },
            async cancel() {
              streamController.abort(new Error("stream cancelled"));
              request.signal.removeEventListener("abort", onReqAbort);
              await iterator.return?.().catch(() => {});
            },
          },
          { highWaterMark: 0 },
        );
        return new Response(sse, {
          status: 200,
          headers: {
            "Content-Type": EVENT_STREAM_CONTENT_TYPE,
            "Cache-Control": "no-store",
            ...corsHeaders(corsOrigin),
          },
        });
      }

      if (accept !== null && !acceptsMediaType(accept, JSON_CONTENT_TYPE)) {
        return textResponse(406, "Accept must allow application/json", corsHeaders(corsOrigin));
      }

      const reply = await leary.handleRequest(caller, bodyObj, { signal: request.signal });
      if (reply === null) {
        return new Response(null, {
          status: 202,
          headers: { "Cache-Control": "no-store", ...corsHeaders(corsOrigin) },
        });
      }
      const status = reply["id"] === null && "error" in reply ? 400 : 200;
      return new Response(JSON.stringify(reply), {
        status,
        headers: {
          "Content-Type": JSON_CONTENT_TYPE,
          "Cache-Control": "no-store",
          ...corsHeaders(corsOrigin),
        },
      });
    } catch {
      if (request.signal.aborted) {
        return abortedResponse(corsOrigin);
      }
      return jsonRpcHttpError(500, -32603, "internal error", corsOrigin);
    }
  };
}

function parseOrigin(raw: string): string | null {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return null;
  }
  if (url.origin !== raw) {
    return null;
  }
  return url.origin;
}

function isValidCaller(value: unknown): value is Caller {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const candidate = value as Record<string, unknown>;
  if (typeof candidate["subject"] !== "string" || candidate["subject"].length === 0) {
    return false;
  }
  if (
    candidate["tenant"] !== undefined &&
    (typeof candidate["tenant"] !== "string" || candidate["tenant"].length === 0)
  ) {
    return false;
  }
  return true;
}

function validateMcpRoutingHeaders(headers: Headers, body: Record<string, unknown>): string | null {
  const mcpMethod = headers.get("mcp-method");
  const bodyMethod = typeof body["method"] === "string" ? body["method"] : null;
  if (mcpMethod !== null && mcpMethod !== bodyMethod) {
    return "Mcp-Method header does not match body method";
  }

  const params =
    typeof body["params"] === "object" && body["params"] !== null && !Array.isArray(body["params"])
      ? (body["params"] as Record<string, unknown>)
      : null;

  const rawMcpName = headers.get("mcp-name");
  if (rawMcpName === null) {
    if (
      (bodyMethod === "events/poll" ||
        bodyMethod === "events/stream" ||
        bodyMethod === "events/subscribe" ||
        bodyMethod === "events/unsubscribe") &&
      typeof params?.["name"] === "string" &&
      params["name"].length > 0
    ) {
      return "missing Mcp-Name header";
    }
    return null;
  }

  const decoded = decodeHeaderValue(rawMcpName);
  if (decoded === null) {
    return "invalid Mcp-Name header encoding";
  }
  const expectedName =
    bodyMethod === "tools/call" ||
    bodyMethod === "events/poll" ||
    bodyMethod === "events/stream" ||
    bodyMethod === "events/subscribe" ||
    bodyMethod === "events/unsubscribe"
      ? typeof params?.["name"] === "string"
        ? params["name"]
        : null
      : bodyMethod === "tasks/get" || bodyMethod === "tasks/update" || bodyMethod === "tasks/cancel"
        ? typeof params?.["taskId"] === "string"
          ? params["taskId"]
          : null
        : null;
  if (expectedName === null || decoded !== expectedName) {
    return "Mcp-Name header does not match body";
  }

  return null;
}

function decodeHeaderValue(raw: string): string | null {
  if (!raw.startsWith(BASE64_HEADER_PREFIX)) {
    return raw;
  }
  if (!raw.endsWith(BASE64_HEADER_SUFFIX)) {
    return null;
  }
  const b64 = raw.slice(BASE64_HEADER_PREFIX.length, -BASE64_HEADER_SUFFIX.length);
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length % 4 !== 0) {
    return null;
  }
  try {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return utf8Decoder.decode(bytes);
  } catch {
    return null;
  }
}

function isJsonContentType(header: string | null): boolean {
  if (header === null) {
    return false;
  }
  const semi = header.indexOf(";");
  const essence = (semi === -1 ? header : header.slice(0, semi)).trim().toLowerCase();
  return essence === JSON_CONTENT_TYPE;
}

function acceptsMediaType(header: string, target: string): boolean {
  if (header.trim().length === 0) {
    return true;
  }
  const slash = target.indexOf("/");
  const typeWildcard = slash === -1 ? "" : `${target.slice(0, slash)}/*`;
  let exactQ: number | null = null;
  let typeWildcardQ: number | null = null;
  let anyWildcardQ: number | null = null;

  for (const part of splitUnquoted(header, ",")) {
    const segments = splitUnquoted(part, ";");
    const essence = (segments[0] ?? "").trim().toLowerCase();
    if (essence.length === 0) {
      continue;
    }
    let q = 1;
    for (let i = 1; i < segments.length; i++) {
      const param = (segments[i] ?? "").trim();
      const eq = param.indexOf("=");
      if (eq === -1) {
        continue;
      }
      const key = param.slice(0, eq).trim().toLowerCase();
      if (key !== "q") {
        continue;
      }
      const parsedQ = parseQuality(param.slice(eq + 1).trim());
      if (parsedQ !== null) {
        q = parsedQ;
      }
    }
    if (essence === target) {
      exactQ = exactQ === null ? q : Math.max(exactQ, q);
    } else if (essence === typeWildcard) {
      typeWildcardQ = typeWildcardQ === null ? q : Math.max(typeWildcardQ, q);
    } else if (essence === "*/*") {
      anyWildcardQ = anyWildcardQ === null ? q : Math.max(anyWildcardQ, q);
    }
  }

  const effectiveQ = exactQ ?? typeWildcardQ ?? anyWildcardQ ?? 0;
  return effectiveQ > 0;
}

function parseQuality(raw: string): number | null {
  if (!/^(?:0(?:\.\d{0,3})?|1(?:\.0{0,3})?)$/.test(raw)) {
    return null;
  }
  return Number(raw);
}

function splitUnquoted(value: string, delimiter: string): string[] {
  const parts: string[] = [];
  let start = 0;
  let quoted = false;
  let escaped = false;
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    if (escaped) {
      escaped = false;
    } else if (quoted && ch === "\\") {
      escaped = true;
    } else if (ch === '"') {
      quoted = !quoted;
    } else if (!quoted && ch === delimiter) {
      parts.push(value.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(value.slice(start));
  return parts;
}

async function readBoundedBytes(
  request: Request,
  maxBodyBytes: number,
): Promise<{ ok: true; bytes: Uint8Array } | { ok: false; reason: "too_large" | "read_error" }> {
  if (request.signal.aborted) {
    return { ok: false, reason: "read_error" };
  }
  if (request.body === null) {
    return { ok: true, bytes: new Uint8Array(0) };
  }
  const reader = request.body.getReader();
  const onAbort = () => {
    void reader.cancel().catch(() => {});
  };
  request.signal.addEventListener("abort", onAbort, { once: true });
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      total += value.byteLength;
      if (total > maxBodyBytes) {
        await reader.cancel().catch(() => {});
        return { ok: false, reason: "too_large" };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, reason: "read_error" };
  } finally {
    request.signal.removeEventListener("abort", onAbort);
    reader.releaseLock();
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes: combined };
}

function corsHeaders(corsOrigin: string | null): Record<string, string> {
  if (corsOrigin === null) {
    return {};
  }
  return {
    "Access-Control-Allow-Origin": corsOrigin,
    "Access-Control-Expose-Headers": CORS_EXPOSE_HEADERS,
    Vary: "Origin",
  };
}

function withSecurityHeaders(response: Response, corsOrigin: string | null): Response {
  const headers = new Headers(response.headers);
  if (!headers.has("cache-control")) {
    headers.set("Cache-Control", "no-store");
  }
  if (corsOrigin !== null) {
    if (!headers.has("access-control-allow-origin")) {
      headers.set("Access-Control-Allow-Origin", corsOrigin);
    }
    const expose = headers.get("access-control-expose-headers") ?? "";
    if (
      !expose
        .split(",")
        .map((v) => v.trim().toLowerCase())
        .includes("www-authenticate")
    ) {
      headers.append("Access-Control-Expose-Headers", CORS_EXPOSE_HEADERS);
    }
    const vary = headers.get("vary") ?? "";
    if (
      !vary
        .split(",")
        .map((v) => v.trim().toLowerCase())
        .includes("origin")
    ) {
      headers.append("Vary", "Origin");
    }
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function abortedResponse(corsOrigin: string | null): Response {
  return new Response(null, {
    status: 408,
    headers: { "Cache-Control": "no-store", ...corsHeaders(corsOrigin) },
  });
}

function textResponse(
  status: number,
  message: string,
  extraHeaders: Record<string, string> = {},
): Response {
  return new Response(message, {
    status,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
}

function headerMismatchResponse(
  body: Record<string, unknown>,
  reason: string,
  corsOrigin: string | null,
): Response {
  const rawId = body["id"];
  const id = typeof rawId === "string" || typeof rawId === "number" ? rawId : null;
  return new Response(
    JSON.stringify({
      jsonrpc: "2.0",
      id,
      error: { code: -32020, message: "HeaderMismatch", data: { reason } },
    }),
    {
      status: 400,
      headers: {
        "Content-Type": JSON_CONTENT_TYPE,
        "Cache-Control": "no-store",
        ...corsHeaders(corsOrigin),
      },
    },
  );
}

function jsonRpcHttpError(
  status: number,
  code: number,
  message: string,
  corsOrigin: string | null,
): Response {
  return new Response(
    JSON.stringify({
      jsonrpc: "2.0",
      id: null,
      error: { code, message },
    }),
    {
      status,
      headers: {
        "Content-Type": JSON_CONTENT_TYPE,
        "Cache-Control": "no-store",
        ...corsHeaders(corsOrigin),
      },
    },
  );
}
