import { timingSafeEqual } from "node:crypto";
import { isIP } from "node:net";
import { forwardHttp } from "../shared/forward";
import type { Registry } from "../shared/types";
import { createAdapter } from "./adapter";

interface BridgeOptions {
  registry: () => Registry;
  token: string;
  allowedIps: string[];
  logDir?: string;
}

function address(ip: string) {
  return ip.replace(/^::ffff:(?=\d+\.)/i, "");
}

export function createBridge({ registry, token, allowedIps, logDir }: BridgeOptions) {
  if (!token || /[\s,]/.test(token)) throw new Error("HUB_BRIDGE_TOKEN is required and must be a single token");
  const allowed = new Set(allowedIps.map(ip => address(ip.trim())));
  if (!allowed.size || [...allowed].some(ip => !isIP(ip))) throw new Error("Invalid BRIDGE_ALLOWED_IPS");
  const secret = Buffer.from(token);
  const adapter = createAdapter(logDir);
  let closed = false;

  return {
    async fetch(req: Request, peerIp: string): Promise<Response> {
      if (!allowed.has(address(peerIp))) return new Response(null, { status: 403 });
      const supplied = Buffer.from(/^Bearer +([^\s,]+)$/i.exec(req.headers.get("authorization") ?? "")?.[1] ?? "");
      if (supplied.length !== secret.length || !timingSafeEqual(supplied, secret)) {
        return new Response(null, { status: 401, headers: { "WWW-Authenticate": "Bearer" } });
      }
      if (closed) return new Response(null, { status: 503 });
      const slug = /^\/mcp\/([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)$/.exec(new URL(req.url).pathname)?.[1];
      if (!slug) return new Response(null, { status: 404 });
      if (!["POST", "GET", "DELETE"].includes(req.method)) {
        return new Response(null, { status: 405, headers: { Allow: "POST, GET, DELETE" } });
      }
      let servers: Registry["servers"];
      try {
        servers = registry().servers;
      } catch {
        return new Response("Bridge configuration unavailable", { status: 503 });
      }
      const config = Object.hasOwn(servers, slug) ? servers[slug] : undefined;
      if (config?.location !== "bridge" || config.enabled === false) return new Response(null, { status: 404 });
      if (config.transport === "streamable-http") {
        if (!config.targetUrl) return new Response(null, { status: 503 });
        return forwardHttp(req, config.targetUrl, { headers: config.headers, timeoutMs: config.timeoutMs });
      }
      return adapter.fetch(req, slug, config);
    },
    close() {
      closed = true;
      return adapter.close();
    },
  };
}
