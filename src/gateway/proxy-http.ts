import { createAdapter } from "../bridge/adapter";
import { forwardHttp, mcpHeaders } from "../shared/forward";
import type { GatewayOptions } from "../shared/types";

export function createProxy(options: GatewayOptions) {
  const shutdown = new AbortController();
  let adapter: ReturnType<typeof createAdapter> | undefined;

  async function forward(slug: string, req: Request): Promise<Response> {
    if (shutdown.signal.aborted) return new Response(null, { status: 503 });
    const { servers } = options.registry();
    const config = Object.hasOwn(servers, slug) ? servers[slug] : undefined;
    if (!config || config.enabled === false) return new Response(null, { status: 404 });

    const request = new Request(req, {
      headers: mcpHeaders(req.headers),
      signal: AbortSignal.any([req.signal, shutdown.signal]),
    });
    if (config.location === "bridge") {
      if (!options.bridgeUrl || !options.bridgeToken?.trim()) {
        return Response.json({ error: "Local bridge not configured" }, { status: 503 });
      }
      const target = new URL(`/mcp/${encodeURIComponent(slug)}`, options.bridgeUrl);
      return forwardHttp(request, target.href, {
        bridge: true,
        headers: { Authorization: `Bearer ${options.bridgeToken}` },
        timeoutMs: config.timeoutMs,
      });
    }
    if (config.transport === "sse") {
      adapter ??= createAdapter();
      return adapter.fetch(request, slug, config);
    }
    if (config.transport !== "streamable-http" || !config.targetUrl) {
      return Response.json({ error: "Invalid cloud transport" }, { status: 502 });
    }
    return forwardHttp(request, config.targetUrl, { headers: config.headers, timeoutMs: config.timeoutMs });
  }

  function close() {
    shutdown.abort();
    void adapter?.close();
  }

  return { forward, close };
}
