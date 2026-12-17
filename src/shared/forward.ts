import { request as httpRequest, type IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import { Readable, Writable } from "node:stream";

const protocolHeaders = [
  "accept", "content-type", "mcp-session-id", "mcp-protocol-version", "last-event-id",
];
const responseHeaders = [
  ...protocolHeaders, "allow", "retry-after", "cache-control", "content-encoding",
];

interface ForwardOptions {
  headers?: Record<string, string>;
  timeoutMs?: number;
  bridge?: boolean;
}

export function mcpHeaders(source: Headers): Headers {
  const headers = new Headers();
  for (const name of protocolHeaders) {
    const value = source.get(name);
    if (value !== null) headers.set(name, value);
  }
  return headers;
}

function responseFrom(source: IncomingMessage, timer: ReturnType<typeof setTimeout>): Response {
  const status = source.statusCode!;
  const headers = new Headers();
  for (const name of responseHeaders) {
    const value = source.headers[name];
    if (typeof value === "string") headers.set(name, value);
  }
  if (/^text\/event-stream\s*(?:;|$)/i.test(headers.get("content-type") ?? "")) {
    clearTimeout(timer);
    headers.set("x-accel-buffering", "no");
    headers.set("cache-control", "no-cache, no-transform");
  }
  if (status === 204 || status === 205 || status === 304) {
    source.resume();
    return new Response(null, { status, headers });
  }
  const body = Readable.toWeb(source, { strategy: new ByteLengthQueuingStrategy({ highWaterMark: 65_536 }) });
  // Node and DOM declare incompatible BYOB overloads for the same Bun byte stream.
  return new Response(body as unknown as ReadableStream<Uint8Array>, { status, headers });
}

export async function forwardHttp(req: Request, url: string, options: ForwardOptions = {}): Promise<Response> {
  if (!["POST", "GET", "DELETE"].includes(req.method)) {
    return new Response(null, { status: 405, headers: { Allow: "POST, GET, DELETE" } });
  }
  const timeout = new AbortController();
  const signal = AbortSignal.any([req.signal, timeout.signal]);
  let connected = false;
  const deadline = setTimeout(() => timeout.abort(), options.timeoutMs ?? 60_000);
  // A dropped VPN handshake must not consume the entire tool execution budget.
  const connectTimer = options.bridge ? setTimeout(() => timeout.abort(), 3_000) : undefined;
  try {
    const target = new URL(url);
    if (!["http:", "https:"].includes(target.protocol) || target.username || target.password) {
      throw new Error("Invalid upstream URL");
    }
    const headers = mcpHeaders(req.headers);
    for (const [name, value] of Object.entries(options.headers ?? {})) headers.set(name, value);
    for (const name of ["host", "connection", "transfer-encoding", "content-length", "upgrade", "expect"]) {
      headers.delete(name);
    }

    // A single HTTP exchange: no redirect following, environment proxy or cookie jar.
    const request = target.protocol === "https:" ? httpsRequest : httpRequest;
    const source = await new Promise<IncomingMessage>((resolve, reject) => {
      const outgoing = request(target, { method: req.method, headers: Object.fromEntries(headers), signal }, resolve);
      outgoing.once("error", reject);
      outgoing.once("socket", (socket) => {
        function ready() {
          connected = true;
          clearTimeout(connectTimer);
        }
        if (socket.connecting) socket.once("connect", ready);
        else ready();
      });
      if (req.body) void req.body.pipeTo(Writable.toWeb(outgoing), { signal }).catch(reject);
      else outgoing.end();
    });
    source.once("close", () => clearTimeout(deadline));
    return responseFrom(source, deadline);
  } catch {
    clearTimeout(deadline);
    if (req.signal.aborted) return new Response(null, { status: 499 });
    if (options.bridge && (!connected || !timeout.signal.aborted)) {
      return Response.json({ error: "Local bridge offline" }, { status: 503 });
    }
    if (timeout.signal.aborted) return Response.json({ error: "Upstream timeout" }, { status: 504 });
    return Response.json({ error: "Upstream unavailable" }, { status: 502 });
  } finally {
    clearTimeout(connectTimer);
  }
}
