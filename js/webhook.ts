const DEFAULT_TIMEOUT_MS = 5_000;
const DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024;

export type WebhookErrorCategory =
  | "connection_refused"
  | "timeout"
  | "tls_error"
  | "http_4xx"
  | "http_5xx"
  | "challenge_failed";

export interface WebhookDeliveryRequest {
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
  readonly signal?: AbortSignal;
}

export interface WebhookDeliveryResponse {
  readonly status?: number;
  readonly body?: string;
  readonly error?: WebhookErrorCategory;
}

export type WebhookDeliverer = (
  request: WebhookDeliveryRequest,
) => Promise<WebhookDeliveryResponse> | WebhookDeliveryResponse;

export interface ResolvedAddress {
  readonly address: string;
  readonly family: number;
}

export interface NodeWebhookDelivererOptions {
  /** Per-attempt timeout in milliseconds (default: 5000). */
  timeoutMs?: number;
  /** Maximum response body bytes read per attempt (default: 16384). */
  maxResponseBytes?: number;
  /** Optional DNS lookup override (defaults to `node:dns/promises.lookup` with `{ all: true }`). */
  lookup?: (hostname: string) => Promise<readonly ResolvedAddress[]>;
}

const utf8Encoder = new TextEncoder();

/**
 * Returns true only if `ip` is a canonical IPv4 or IPv6 address that is globally routable under
 * the IANA IPv4 and IPv6 Special-Purpose Address Registries.
 */
export function isGloballyRoutableIp(ip: string): boolean {
  if (ip.length === 0 || ip.includes("%") || ip.trim() !== ip) {
    return false;
  }
  const v4 = parseCanonicalIpv4(ip);
  if (v4 !== null) {
    return isGloballyRoutableIpv4(v4);
  }
  const v6 = parseCanonicalIpv6(ip);
  if (v6 !== null) {
    return isGloballyRoutableIpv6(v6);
  }
  return false;
}

/**
 * Creates an SSRF-hardened HTTPS POST deliverer for Node/Bun:
 * resolves DNS at delivery time, verifies every returned IP against IANA special-purpose
 * blocklists, pins the TLS connection directly to the validated IP while preserving the original
 * `Host` header and TLS SNI, never follows redirects, and enforces bounded timeouts and bodies.
 */
export function createNodeWebhookDeliverer(
  options: NodeWebhookDelivererOptions = {},
): WebhookDeliverer {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 60_000) {
    throw new TypeError("timeoutMs must be an integer in 1..=60000");
  }
  if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes < 64) {
    throw new TypeError("maxResponseBytes must be an integer >= 64");
  }

  return async function deliverWebhook(
    req: WebhookDeliveryRequest,
  ): Promise<WebhookDeliveryResponse> {
    if (req.signal?.aborted) {
      return { error: "timeout" };
    }
    if (req.url.includes("\\") || hasControlOrSpace(req.url)) {
      return { error: "connection_refused" };
    }
    let parsed: URL;
    try {
      parsed = new URL(req.url);
    } catch {
      return { error: "connection_refused" };
    }
    if (
      parsed.protocol !== "https:" ||
      parsed.username.length > 0 ||
      parsed.password.length > 0 ||
      parsed.hash.length > 0
    ) {
      return { error: "connection_refused" };
    }

    const rawHostname = parsed.hostname;
    const hostname =
      rawHostname.startsWith("[") && rawHostname.endsWith("]")
        ? rawHostname.slice(1, -1)
        : rawHostname;
    if (hostname.length === 0 || hostname.endsWith(".")) {
      return { error: "connection_refused" };
    }
    const port = parsed.port.length > 0 ? Number(parsed.port) : 443;
    if (!Number.isInteger(port) || port < 1 || port > 65_535) {
      return { error: "connection_refused" };
    }

    const { lookup: dnsLookup } = await import("node:dns/promises");
    const https = await import("node:https");

    const deadline = Date.now() + timeoutMs;
    const isLiteralV4 = parseCanonicalIpv4(hostname) !== null;
    const isLiteralV6 = !isLiteralV4 && parseCanonicalIpv6(hostname) !== null;

    let addresses: readonly ResolvedAddress[];
    if (isLiteralV4 || isLiteralV6) {
      addresses = [{ address: hostname, family: isLiteralV4 ? 4 : 6 }];
    } else {
      try {
        const resolveFn =
          options.lookup ?? ((host: string) => dnsLookup(host, { all: true, verbatim: true }));
        addresses = await withTimeout(resolveFn(hostname), timeoutMs, req.signal);
      } catch (err) {
        return { error: classifyError(err) };
      }
    }

    if (addresses.length === 0) {
      return { error: "connection_refused" };
    }
    for (const entry of addresses) {
      if (!isGloballyRoutableIp(entry.address)) {
        return { error: "connection_refused" };
      }
    }
    const pinned = addresses[0];
    if (pinned === undefined) {
      return { error: "connection_refused" };
    }
    const pinnedFamily = parseCanonicalIpv4(pinned.address) !== null ? 4 : 6;

    if (req.signal?.aborted) {
      return { error: "timeout" };
    }

    const remainingMs = Math.max(1, deadline - Date.now());
    const bodyBytes = utf8Encoder.encode(req.body);
    const outHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(req.headers)) {
      const lower = k.toLowerCase();
      if (lower !== "host" && lower !== "content-length") {
        outHeaders[k] = v;
      }
    }
    outHeaders["Host"] = parsed.host;
    outHeaders["Content-Length"] = String(bodyBytes.byteLength);

    return new Promise<WebhookDeliveryResponse>((resolve) => {
      let settled = false;
      const finish = (res: WebhookDeliveryResponse) => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timer);
        if (req.signal !== undefined) {
          req.signal.removeEventListener("abort", onAbort);
        }
        resolve(res);
      };

      const httpReq = https.request(
        {
          host: pinned.address,
          family: pinnedFamily,
          port,
          path: `${parsed.pathname}${parsed.search}`,
          method: "POST",
          ...(isLiteralV4 || isLiteralV6 ? {} : { servername: hostname }),
          rejectUnauthorized: true,
          agent: false,
          headers: outHeaders,
        },
        (res) => {
          const status = res.statusCode ?? 0;
          const chunks: Uint8Array[] = [];
          let total = 0;
          let overflowed = false;
          res.on("data", (chunk: Uint8Array | string) => {
            if (overflowed) {
              return;
            }
            const buf = typeof chunk === "string" ? utf8Encoder.encode(chunk) : chunk;
            total += buf.byteLength;
            if (total > maxResponseBytes) {
              overflowed = true;
              res.destroy();
              finish({ status });
              return;
            }
            chunks.push(buf);
          });
          res.on("end", () => {
            if (overflowed) {
              return;
            }
            const combined = concatBytes(chunks, total);
            const text = new TextDecoder("utf-8", { fatal: false }).decode(combined);
            finish({ status, body: text });
          });
          res.on("error", (err) => {
            if (overflowed) {
              finish({ status });
              return;
            }
            finish({ error: classifyError(err) });
          });
        },
      );

      // Attach error listener immediately so an early destroy() can never emit an uncaught error.
      httpReq.on("error", (err) => {
        finish({ error: classifyError(err) });
      });

      const timer = setTimeout(() => {
        httpReq.destroy();
        finish({ error: "timeout" });
      }, remainingMs);
      if (typeof timer === "object" && "unref" in timer) {
        timer.unref();
      }

      const onAbort = () => {
        httpReq.destroy();
        finish({ error: "timeout" });
      };
      if (req.signal !== undefined) {
        if (req.signal.aborted) {
          onAbort();
          return;
        }
        req.signal.addEventListener("abort", onAbort, { once: true });
      }

      httpReq.end(bodyBytes);
    });
  };
}

function parseCanonicalIpv4(ip: string): [number, number, number, number] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) {
    return null;
  }
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) {
      return null;
    }
    const n = Number(part);
    if (n > 255) {
      return null;
    }
    nums.push(n);
  }
  return [nums[0] ?? 0, nums[1] ?? 0, nums[2] ?? 0, nums[3] ?? 0];
}

function isGloballyRoutableIpv4(octets: [number, number, number, number]): boolean {
  const [a, b, c] = octets;
  if (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 192 && b === 88 && c === 99) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    a >= 224
  ) {
    return false;
  }
  return true;
}

function parseCanonicalIpv6(ip: string): number[] | null {
  if (!ip.includes(":")) {
    return null;
  }
  let normalized = ip;
  const lastColon = ip.lastIndexOf(":");
  const tail = ip.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = parseCanonicalIpv4(tail);
    if (v4 === null) {
      return null;
    }
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    normalized = `${ip.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = normalized.split("::");
  if (halves.length > 2) {
    return null;
  }
  const parsePart = (segment: string): number[] | null => {
    if (segment.length === 0) {
      return [];
    }
    const out: number[] = [];
    for (const grp of segment.split(":")) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(grp)) {
        return null;
      }
      out.push(Number.parseInt(grp, 16));
    }
    return out;
  };

  if (halves.length === 1) {
    const segs = parsePart(halves[0] ?? "");
    return segs !== null && segs.length === 8 ? segs : null;
  }
  const left = parsePart(halves[0] ?? "");
  const right = parsePart(halves[1] ?? "");
  if (left === null || right === null) {
    return null;
  }
  const zeros = 8 - left.length - right.length;
  if (zeros < 1) {
    return null;
  }
  return [...left, ...Array<number>(zeros).fill(0), ...right];
}

function isGloballyRoutableIpv6(segs: readonly number[]): boolean {
  const s0 = segs[0] ?? 0;
  const s1 = segs[1] ?? 0;
  if ((s0 & 0xe000) !== 0x2000) {
    return false;
  }
  if (s0 === 0x2001 && s1 < 0x0200) {
    return false;
  }
  if (s0 === 0x2001 && s1 === 0x0db8) {
    return false;
  }
  if (s0 === 0x2002) {
    return false;
  }
  if (s0 === 0x3fff && (s1 & 0xf000) === 0x0000) {
    return false;
  }
  return true;
}

function classifyError(err: unknown): WebhookErrorCategory {
  if (err instanceof Error && err.message === "__timeout__") {
    return "timeout";
  }
  const code =
    typeof err === "object" && err !== null && "code" in err && typeof err.code === "string"
      ? err.code
      : "";
  if (code === "ETIMEDOUT" || code === "ESOCKETTIMEDOUT") {
    return "timeout";
  }
  if (
    code === "EPROTO" ||
    /^(?:ERR_TLS_|ERR_SSL_|UNABLE_TO_VERIFY|CERT_|DEPTH_ZERO_|SELF_SIGNED|HOSTNAME_MISMATCH|ALTNAME)/.test(
      code,
    )
  ) {
    return "tls_error";
  }
  return "connection_refused";
}

async function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<T> {
  if (signal?.aborted) {
    throw new Error("__timeout__");
  }
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error("__timeout__"));
    }, timeoutMs);
    if (typeof timer === "object" && "unref" in timer) {
      timer.unref();
    }
    const onAbort = () => {
      cleanup();
      reject(new Error("__timeout__"));
    };
    const cleanup = () => {
      clearTimeout(timer);
      if (signal !== undefined) {
        signal.removeEventListener("abort", onAbort);
      }
    };
    if (signal !== undefined) {
      signal.addEventListener("abort", onAbort, { once: true });
    }
    promise.then(
      (v) => {
        cleanup();
        resolve(v);
      },
      (e) => {
        cleanup();
        reject(e);
      },
    );
  });
}

function hasControlOrSpace(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function concatBytes(chunks: readonly Uint8Array[], total: number): Uint8Array {
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}
