import type { Caller, LearyInstance } from "./index.js";

const SUPPORTED_PROTOCOL_VERSION = "2026-07-28";
const DEFAULT_MAX_BODY_BYTES = 1024 * 1024;
const JSON_CONTENT_TYPE = "application/json";
const CORS_ALLOW_HEADERS =
  "Content-Type, Accept, Authorization, MCP-Protocol-Version, Mcp-Method, Mcp-Name";

const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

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
}

/**
 * Wraps a `LearyInstance` in a runtime-agnostic Web Fetch handler for stateless MCP Streamable HTTP.
 */
export function createHttpHandler(
  leary: LearyInstance,
  options: HttpHandlerOptions,
): (request: Request) => Promise<Response> {
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
    throw new Error("maxBodyBytes must be a positive safe integer");
  }

  if (options.wwwAuthenticate !== undefined && /[\r\n]/.test(options.wwwAuthenticate)) {
    throw new Error("wwwAuthenticate must not contain CR or LF");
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

    if (request.method === "OPTIONS") {
      if (corsOrigin !== null) {
        return new Response(null, {
          status: 204,
          headers: {
            "Access-Control-Allow-Origin": corsOrigin,
            "Access-Control-Allow-Methods": "POST",
            "Access-Control-Allow-Headers": CORS_ALLOW_HEADERS,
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

    let authResult: Caller | Response | null;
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

    const contentType = request.headers.get("content-type");
    if (!isJsonContentType(contentType)) {
      return textResponse(415, "Content-Type must be application/json", corsHeaders(corsOrigin));
    }

    const accept = request.headers.get("accept");
    if (accept !== null && !acceptsJson(accept)) {
      return textResponse(406, "Accept must allow application/json", corsHeaders(corsOrigin));
    }

    const protocolVersion = request.headers.get("mcp-protocol-version");
    if (protocolVersion !== null && protocolVersion !== SUPPORTED_PROTOCOL_VERSION) {
      return textResponse(400, "unsupported MCP-Protocol-Version", corsHeaders(corsOrigin));
    }

    const contentLength = request.headers.get("content-length");
    if (contentLength !== null) {
      if (!/^\d+$/.test(contentLength.trim())) {
        return textResponse(400, "invalid Content-Length", corsHeaders(corsOrigin));
      }
      if (Number(contentLength.trim()) > maxBodyBytes) {
        return textResponse(413, "request body exceeds limit", corsHeaders(corsOrigin));
      }
    }

    const bodyResult = await readBoundedBytes(request, maxBodyBytes);
    if (!bodyResult.ok) {
      if (bodyResult.reason === "too_large") {
        return textResponse(413, "request body exceeds limit", corsHeaders(corsOrigin));
      }
      if (request.signal.aborted) {
        return new Response(null, {
          status: 408,
          headers: { "Cache-Control": "no-store", ...corsHeaders(corsOrigin) },
        });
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

    if (request.signal.aborted) {
      return new Response(null, {
        status: 408,
        headers: { "Cache-Control": "no-store", ...corsHeaders(corsOrigin) },
      });
    }

    try {
      const reply = await leary.handleRequest(authResult, parsed, { signal: request.signal });
      if (reply === null) {
        return new Response(null, {
          status: 202,
          headers: { "Cache-Control": "no-store", ...corsHeaders(corsOrigin) },
        });
      }
      return new Response(JSON.stringify(reply), {
        status: 200,
        headers: {
          "Content-Type": JSON_CONTENT_TYPE,
          "Cache-Control": "no-store",
          ...corsHeaders(corsOrigin),
        },
      });
    } catch {
      if (request.signal.aborted) {
        return new Response(null, {
          status: 408,
          headers: { "Cache-Control": "no-store", ...corsHeaders(corsOrigin) },
        });
      }
      return jsonRpcHttpError(500, -32603, "internal error", corsOrigin);
    }
  };
}

function parseOrigin(raw: string): string | null {
  if (raw === "null") {
    return "null";
  }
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

function isValidCaller(caller: Caller): boolean {
  if (typeof caller.subject !== "string" || caller.subject.length === 0) {
    return false;
  }
  if (
    caller.tenant !== undefined &&
    (typeof caller.tenant !== "string" || caller.tenant.length === 0)
  ) {
    return false;
  }
  return true;
}

function isJsonContentType(header: string | null): boolean {
  if (header === null) {
    return false;
  }
  const semi = header.indexOf(";");
  const essence = (semi === -1 ? header : header.slice(0, semi)).trim().toLowerCase();
  return essence === JSON_CONTENT_TYPE;
}

function acceptsJson(header: string): boolean {
  if (header.trim().length === 0) {
    return true;
  }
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
    if (essence === JSON_CONTENT_TYPE) {
      exactQ = exactQ === null ? q : Math.max(exactQ, q);
    } else if (essence === "application/*") {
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
    Vary: "Origin",
  };
}

function withSecurityHeaders(response: Response, corsOrigin: string | null): Response {
  const headers = new Headers(response.headers);
  if (!headers.has("cache-control")) {
    headers.set("Cache-Control", "no-store");
  }
  if (corsOrigin !== null && !headers.has("access-control-allow-origin")) {
    headers.set("Access-Control-Allow-Origin", corsOrigin);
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
