import { LATEST_PROTOCOL_VERSION, SUPPORTED_PROTOCOL_VERSIONS } from "@modelcontextprotocol/sdk/types.js";
import { EventSourceParserStream } from "eventsource-parser/stream";
import type { GatewayOptions, ServerConfig } from "../shared/types";
import type { createProxy } from "./proxy-http";
import { isSse, object, toolName, type Fields, type RpcId } from "./virtual-protocol";

export class UpstreamError extends Error {
  constructor(readonly status: number, readonly missingSession = false) {
    super(status === 404 ? "Session not found" : "Upstream unavailable");
  }
}

// Bridge route failures can also be 404. Only its small JSON-RPC session error permits a retry.
async function missingBridgeSession(response: Response) {
  const reader = response.body?.getReader();
  if (!reader) return false;
  try {
    if (!/^application\/json\s*(?:;|$)/i.test(response.headers.get("content-type") ?? "")) return false;
    const bytes = Buffer.alloc(512);
    let size = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (size + value.byteLength > bytes.length) return false;
      bytes.set(value, size);
      size += value.byteLength;
    }
    const rpc: unknown = JSON.parse(bytes.toString("utf8", 0, size));
    return object(rpc) && rpc.jsonrpc === "2.0" && rpc.id === null && object(rpc.error) &&
      rpc.error.code === -32000 && rpc.error.message === "Session not found";
  } catch {
    return false;
  } finally {
    void reader.cancel().catch(() => {});
  }
}

// Consume only the matching reply, even if a server leaves the SSE stream open.
async function resultOf(response: Response, id: string, signal?: AbortSignal): Promise<Fields> {
  if (!response.ok || !response.body) {
    await response.body?.cancel();
    signal?.throwIfAborted();
    throw new UpstreamError(response.status === 404 ? 404 : 503);
  }
  function result(message: unknown) {
    if (!object(message) || message.jsonrpc !== "2.0" || message.id !== id || "method" in message) return;
    if (!object(message.result) || "error" in message) throw new UpstreamError(502);
    return message.result;
  }
  if (isSse(response)) {
    const reader = response.body.pipeThrough(new TextDecoderStream()).pipeThrough(new EventSourceParserStream()).getReader();
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value.data || (value.event && value.event !== "message")) continue;
        const reply = result(JSON.parse(value.data));
        if (reply) return reply;
      }
    } finally {
      await reader.cancel().catch(() => {});
    }
  } else {
    const reply = result(await response.json());
    if (reply) return reply;
  }
  signal?.throwIfAborted();
  throw new UpstreamError(502);
}

export function connectionKey(server: ServerConfig) {
  const { location, transport, targetUrl, command, args, cwd, env, headers } = server;
  return JSON.stringify({ location, transport, targetUrl, command, args, cwd, env, headers });
}

interface PendingInit {
  promise: Promise<void>;
  controller: AbortController;
  waiters: number;
}

// One client per (outer session, source). Only initialize is shared across concurrent requests.
export class Upstream {
  private initialized = false;
  private init?: PendingInit;
  private active = 0;
  private readonly cleanups = new Set<Promise<void>>();
  private sessionId?: string;
  private readonly lifetime = new AbortController();
  readonly key: string;

  constructor(
    private readonly options: GatewayOptions,
    private readonly proxy: ReturnType<typeof createProxy>,
    private readonly slug: string,
    private version: string,
    server: ServerConfig,
  ) {
    this.key = connectionKey(server);
  }

  private send(signal: AbortSignal, rpc?: Fields, override?: { sessionId?: string; version?: string }) {
    signal.throwIfAborted();
    const current = this.options.registry().servers[this.slug];
    if (!current || this.key !== connectionKey(current)) throw new UpstreamError(404);
    const sessionId = override ? override.sessionId : this.sessionId;
    const version = override?.version ?? this.version;
    const headers = new Headers({ accept: "application/json, text/event-stream" });
    if (rpc) headers.set("content-type", "application/json");
    if (sessionId) headers.set("mcp-session-id", sessionId);
    if (rpc?.method !== "initialize") headers.set("mcp-protocol-version", version);
    return this.proxy.forward(this.slug, new Request(this.options.publicOrigin, {
      method: rpc ? "POST" : "DELETE", signal, headers,
      body: rpc ? JSON.stringify({ jsonrpc: "2.0", ...rpc }) : undefined,
    }));
  }

  private async initialize(signal: AbortSignal) {
    const id = crypto.randomUUID();
    let sessionId: string | undefined;
    let protocolVersion = this.version;
    try {
      const response = await this.send(signal, {
        method: "initialize", id,
        params: { protocolVersion: this.version, capabilities: {}, clientInfo: { name: "mcp-hub", version: "1.0" } },
      });
      if (response.ok) sessionId = response.headers.get("mcp-session-id") ?? undefined;
      const result = await resultOf(response, id, signal);
      if (typeof result.protocolVersion !== "string" || !SUPPORTED_PROTOCOL_VERSIONS.includes(result.protocolVersion)) {
        throw new UpstreamError(502);
      }
      protocolVersion = result.protocolVersion;
      const ack = await this.send(
        signal,
        { method: "notifications/initialized" },
        { sessionId, version: protocolVersion },
      );
      await ack.body?.cancel();
      if (!ack.ok) {
        signal.throwIfAborted();
        throw new UpstreamError(ack.status === 404 ? 404 : 503);
      }
      signal.throwIfAborted();
      this.sessionId = sessionId;
      this.version = protocolVersion;
      this.initialized = true;
    } catch (cause) {
      if (sessionId && !(cause instanceof UpstreamError && cause.status === 404)) {
        const cleanup = Promise.resolve()
          .then(async () => {
            const res = await this.send(AbortSignal.timeout(2000), undefined, { sessionId, version: protocolVersion });
            await res.body?.cancel();
          })
          .catch(() => {})
          .finally(() => {
            this.cleanups.delete(cleanup);
          });
        this.cleanups.add(cleanup);
      }
      throw cause;
    }
  }

  get hasSession() {
    return !!this.sessionId;
  }

  enter() {
    this.active += 1;
  }

  leave() {
    this.active = Math.max(0, this.active - 1);
    return this.active;
  }

  async connect(req: Request, serverOrTimeout?: ServerConfig | AbortSignal) {
    const timeout = serverOrTimeout instanceof AbortSignal
      ? serverOrTimeout
      : AbortSignal.timeout(serverOrTimeout?.timeoutMs ?? 60_000);
    const signal = AbortSignal.any([req.signal, this.lifetime.signal, timeout]);
    signal.throwIfAborted();
    if (this.initialized) return signal;

    let current = this.init;
    if (!current) {
      const controller = new AbortController();
      const initSignal = AbortSignal.any([controller.signal, this.lifetime.signal]);
      const entry: PendingInit = {
        controller,
        waiters: 0,
        promise: Promise.resolve(),
      };
      entry.promise = this.initialize(initSignal).finally(() => {
        if (this.init === entry) this.init = undefined;
      });
      entry.promise.catch(() => {});
      this.init = current = entry;
    }

    current.waiters += 1;
    let onAbort: (() => void) | undefined;
    const aborted = new Promise<never>((_, reject) => {
      if (signal.aborted) {
        reject(signal.reason);
        return;
      }
      onAbort = () => reject(signal.reason);
      signal.addEventListener("abort", onAbort, { once: true });
    });
    aborted.catch(() => {});

    try {
      await Promise.race([current.promise, aborted]);
    } finally {
      if (onAbort) signal.removeEventListener("abort", onAbort);
      current.waiters -= 1;
      if (current.waiters === 0 && !this.initialized) {
        if (this.init === current) this.init = undefined;
        current.controller.abort();
      }
    }
    signal.throwIfAborted();
    return signal;
  }

  async list(signal: AbortSignal, detectMissingSession = false) {
    const tools = new Map<string, Fields>();
    const seen = new Set<string>();
    let cursor: string | undefined;
    for (;;) {
      const id = crypto.randomUUID();
      const response = await this.send(signal, { id, method: "tools/list", params: { cursor } });
      if (detectMissingSession && this.sessionId && response.status === 404) {
        const missing = await missingBridgeSession(response);
        signal.throwIfAborted();
        throw new UpstreamError(404, missing);
      }
      const page = await resultOf(response, id, signal);
      if (!Array.isArray(page.tools)) throw new UpstreamError(502);
      for (const tool of page.tools) {
        if (!object(tool) || !toolName(tool.name) || tools.has(tool.name)) throw new UpstreamError(502);
        tools.set(tool.name, tool);
      }
      if (page.nextCursor === undefined) return tools;
      if (typeof page.nextCursor !== "string" || seen.has(page.nextCursor) || seen.size >= 100) {
        throw new UpstreamError(502);
      }
      seen.add(cursor = page.nextCursor);
    }
  }

  async call(signal: AbortSignal, id: RpcId, params: Fields) {
    const response = await this.send(signal, { id, method: "tools/call", params });
    if (!response.ok) {
      await response.body?.cancel();
      signal.throwIfAborted();
      throw new UpstreamError(response.status === 404 ? 404 : 503);
    }
    // Calls retain their original id and stream progress straight through, but not the inner session.
    const headers = new Headers(response.headers);
    headers.delete("mcp-session-id");
    headers.delete("mcp-protocol-version");
    return new Response(response.body, { status: response.status, headers });
  }

  async close() {
    if (this.lifetime.signal.aborted) return;
    const inflight = this.init?.promise;
    this.lifetime.abort();
    try {
      await inflight?.catch(() => {});
      if (this.cleanups.size) await Promise.all([...this.cleanups]);
      if (this.sessionId) {
        const response = await this.send(AbortSignal.timeout(2000));
        await response.body?.cancel();
      }
    } catch {
      // A restarted or removed upstream may no longer recognize this session.
    }
  }
}

export async function probeUpstreamTools(
  options: GatewayOptions,
  proxy: ReturnType<typeof createProxy>,
  slug: string,
  outerSignal?: AbortSignal,
): Promise<string[]> {
  const server = Object.hasOwn(options.registry().servers, slug) ? options.registry().servers[slug] : undefined;
  if (!server || server.enabled === false) throw new UpstreamError(404);
  const timeout = AbortSignal.timeout(Math.min(server.timeoutMs ?? 15_000, 20_000));
  const req = new Request(options.publicOrigin, { signal: outerSignal });
  const client = new Upstream(options, proxy, slug, LATEST_PROTOCOL_VERSION, server);
  try {
    const signal = await client.connect(req, timeout);
    const tools = await client.list(signal);
    return [...tools.keys()];
  } finally {
    await client.close();
  }
}
