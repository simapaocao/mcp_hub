import { SUPPORTED_PROTOCOL_VERSIONS } from "@modelcontextprotocol/sdk/types.js";
import { EventSourceParserStream } from "eventsource-parser/stream";
import type { GatewayOptions, ServerConfig } from "../shared/types";
import type { createProxy } from "./proxy-http";
import { isSse, object, toolName, type Fields, type RpcId } from "./virtual-protocol";

export class UpstreamError extends Error {
  constructor(readonly status: number) {
    super(status === 404 ? "Session not found" : "Upstream unavailable");
  }
}

// Consume only the matching reply, even if a server leaves the SSE stream open.
async function resultOf(response: Response, id: string): Promise<Fields> {
  if (!response.ok || !response.body) {
    await response.body?.cancel();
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
  throw new UpstreamError(502);
}

export function connectionKey(server: ServerConfig) {
  const { location, transport, targetUrl, command, args, cwd, env, headers } = server;
  return JSON.stringify({ location, transport, targetUrl, command, args, cwd, env, headers });
}

// One client per (outer session, source). Only initialize is shared across concurrent requests.
export class Upstream {
  private ready?: Promise<void>;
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

  private send(signal: AbortSignal, rpc?: Fields) {
    signal.throwIfAborted();
    const current = this.options.registry().servers[this.slug];
    if (!current || this.key !== connectionKey(current)) throw new UpstreamError(404);
    const headers = new Headers({ accept: "application/json, text/event-stream" });
    if (rpc) headers.set("content-type", "application/json");
    if (this.sessionId) headers.set("mcp-session-id", this.sessionId);
    if (rpc?.method !== "initialize") headers.set("mcp-protocol-version", this.version);
    return this.proxy.forward(this.slug, new Request(this.options.publicOrigin, {
      method: rpc ? "POST" : "DELETE", signal, headers,
      body: rpc ? JSON.stringify({ jsonrpc: "2.0", ...rpc }) : undefined,
    }));
  }

  private async initialize(signal: AbortSignal) {
    const id = crypto.randomUUID();
    const response = await this.send(signal, {
      method: "initialize", id,
      params: { protocolVersion: this.version, capabilities: {}, clientInfo: { name: "mcp-hub", version: "1.0" } },
    });
    if (response.ok) this.sessionId = response.headers.get("mcp-session-id") ?? undefined;
    const { protocolVersion } = await resultOf(response, id);
    if (typeof protocolVersion !== "string" || !SUPPORTED_PROTOCOL_VERSIONS.includes(protocolVersion)) {
      throw new UpstreamError(502);
    }
    this.version = protocolVersion;
    const ack = await this.send(signal, { method: "notifications/initialized" });
    await ack.body?.cancel();
    if (!ack.ok) throw new UpstreamError(ack.status === 404 ? 404 : 503);
  }

  async connect(req: Request, server: ServerConfig) {
    const signal = AbortSignal.any([req.signal, this.lifetime.signal, AbortSignal.timeout(server.timeoutMs ?? 60_000)]);
    await (this.ready ??= this.initialize(signal));
    signal.throwIfAborted();
    return signal;
  }

  async list(signal: AbortSignal) {
    const tools = new Map<string, Fields>();
    const seen = new Set<string>();
    let cursor: string | undefined;
    for (;;) {
      const id = crypto.randomUUID();
      const response = await this.send(signal, { id, method: "tools/list", params: { cursor } });
      const page = await resultOf(response, id);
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
    this.lifetime.abort();
    try {
      await this.ready?.catch(() => {});
      if (this.sessionId) {
        const response = await this.send(AbortSignal.timeout(2000));
        await response.body?.cancel();
      }
    } catch {
      // A restarted or removed upstream may no longer recognize this session.
    }
  }
}
