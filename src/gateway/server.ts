import type { GatewayOptions, Target } from "../shared/types";
import { createAdmin } from "./admin";
import { authority, registeredTarget } from "./authority";
import { teamProbeMarker, type EndpointProbe } from "./endpoint-probe";
import { createOAuth } from "./oauth";
import { createMcp } from "./virtual-mcp";

const MCP_HEADERS = "Accept, Content-Type, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID";
const METHODS = "GET, POST, DELETE, OPTIONS";
const METADATA = /^\/\.well-known\/(oauth-protected-resource|oauth-authorization-server|openid-configuration)(\/.*)?$/;
const SCOPED_OAUTH = /^\/mcp\/([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\/(oauth\/(?:authorize|token|revoke|register)|\.well-known\/(?:oauth-protected-resource|oauth-authorization-server|openid-configuration))$/;
const PATH_SECRET = /^\/mcp\/([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\/s\/([A-Za-z0-9_-]{24,256}|pr_[A-Za-z0-9_-]{20})$/;
const SUB_SECRET = /^\/mcp\/s\/([A-Za-z0-9_-]{24,256}|pr_[A-Za-z0-9_-]{20})$/;

function origin(value: string): URL {
  if (!/^https?:\/\//i.test(value) || !URL.canParse(value)) throw new Error("Invalid HTTP(S) origin");
  const url = new URL(value);
  if (url.href !== `${url.origin}/`) {
    throw new Error("Expected an HTTP(S) origin without credentials, path, query or fragment");
  }
  return url;
}

function cors(response: Response, allowed: string | null) {
  const headers = new Headers(response.headers);
  headers.delete("Access-Control-Allow-Credentials");
  headers.delete("Access-Control-Allow-Origin");
  if (allowed) headers.set("Access-Control-Allow-Origin", allowed);
  headers.append("Vary", "Origin");
  headers.set("Access-Control-Allow-Methods", METHODS);
  headers.set("Access-Control-Allow-Headers", `Authorization, WWW-Authenticate, ${MCP_HEADERS}`);
  headers.set("Access-Control-Expose-Headers", `WWW-Authenticate, ${MCP_HEADERS}`);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

// Check streamed bytes too: chunked requests may omit Content-Length entirely.
async function boundedRequest(req: Request, url: string, mcp: boolean): Promise<Request | Response> {
  const limit = mcp ? 1024 * 1024 : 64 * 1024;
  const headers = new Headers(req.headers);
  if (mcp) {
    headers.delete("Authorization");
    headers.delete("Cookie");
    if (req.method === "POST") {
      const accept = (headers.get("Accept") ?? "").toLowerCase();
      if (!accept.includes("application/json") || !accept.includes("text/event-stream")) {
        headers.set("Accept", "application/json, text/event-stream");
      }
    }
  }
  if (Number(headers.get("Content-Length")) > limit) return new Response(null, { status: 413 });
  headers.delete("Content-Length");
  headers.delete("Transfer-Encoding");
  const init = { method: req.method, headers, signal: req.signal };
  if (!req.body) return new Request(url, init);
  const chunks: Uint8Array[] = [];
  let size = 0;
  const reader = req.body.getReader();
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) {
        void reader.cancel().catch(() => {});
        return new Response(null, { status: 413 });
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return new Request(url, { ...init, body: Buffer.concat(chunks, size) });
}

export function createGateway(options: GatewayOptions, endpointProbe?: EndpointProbe) {
  if (!options.adminPassword?.trim()) throw new Error("HUB_ADMIN_PASSWORD is required");
  if (options.bridgeUrl) {
    origin(options.bridgeUrl);
    if (!options.bridgeToken || /[\s,]/.test(options.bridgeToken)) {
      throw new Error("HUB_BRIDGE_TOKEN must be a single token when HUB_BRIDGE_URL is set");
    }
  }
  const base = origin(options.publicOrigin);
  const allowed = new Set(options.allowedOrigins?.map((value) => origin(value).origin));
  options = { ...options, publicOrigin: base.origin };
  const oauth = createOAuth(options, slug => admin.isEnabled(slug));
  let mcp!: ReturnType<typeof createMcp>;
  const admin = createAdmin(options, oauth, (slug, signal) => mcp.probe(slug, signal), endpointProbe);
  mcp = createMcp(options, admin);
  let closed = false;

  async function route(req: Request, url: URL, issuer: string, subdomain?: string): Promise<Response> {
    const { pathname, search } = url;
    const publicUrl = issuer + pathname + search;
    const missing = () => new Response(null, { status: 404 });
    if (pathname === "/admin" || pathname.startsWith("/admin/")) {
      if (subdomain) return missing();
      if (req.method === "OPTIONS") return new Response(null, { status: 204 });
      const request = await boundedRequest(req, publicUrl, false);
      return request instanceof Response ? request : admin.handle(request);
    }

    const registry = options.registry();

    // 1. Team MCP endpoints authenticated by a secret path.
    const secretMatch = subdomain ? SUB_SECRET.exec(pathname) : PATH_SECRET.exec(pathname);
    if (secretMatch) {
      const secretSlug = subdomain ? subdomain : secretMatch[1]!;
      const secretToken = subdomain ? secretMatch[1]! : secretMatch[2]!;
      if (!registeredTarget(registry, secretSlug) || !admin.isEnabled(secretSlug)) return missing();
      // A probe is shorter than every valid credential and can only return 404.
      const resource = issuer + (subdomain ? "/mcp" : `/mcp/${secretSlug}`);
      if (secretToken.length < 24) {
        const marker = req.method === "POST" && teamProbeMarker(secretToken, resource);
        return marker ? new Response(null, {
          status: 404, headers: { "X-MCP-Team-Probe": marker, "Cache-Control": "no-store" },
        }) : missing();
      }
      if (req.method === "OPTIONS") return new Response(null, { status: 204 });
      if (!["GET", "POST", "DELETE"].includes(req.method)) {
        return new Response(null, { status: 405, headers: { Allow: METHODS } });
      }
      const secretTarget: Target = { issuer, slug: secretSlug, resource };
      const principal = admin.verifyTeamToken(secretSlug, secretToken, secretTarget.resource);
      if (!principal) return missing();
      if (req.method === "POST" && !/^application\/json\s*(?:;|$)/i.test(req.headers.get("Content-Type") ?? "")) {
        return new Response(null, { status: 415 });
      }
      const request = await boundedRequest(req, secretTarget.resource, true);
      return request instanceof Response ? request : mcp.handle(request, secretTarget, principal);
    }

    // 2. Scoped OAuth 2.0 & discovery routes (/mcp/<slug>/oauth/* and /mcp/<slug>/.well-known/*)
    const scopedMatch = !subdomain ? SCOPED_OAUTH.exec(pathname) : null;
    if (scopedMatch) {
      const scopedSlug = scopedMatch[1]!;
      if (!registeredTarget(registry, scopedSlug) || !admin.isEnabled(scopedSlug)) return missing();
      if (req.method === "OPTIONS") return new Response(null, { status: 204 });
      const scopedTarget: Target = { issuer, slug: scopedSlug, resource: `${issuer}/mcp/${scopedSlug}` };
      const request = await boundedRequest(req, publicUrl, false);
      if (request instanceof Response) return request;
      return (await oauth.handle(request, issuer, scopedTarget)) ?? missing();
    }

    // 3. Standard OAuth 2.1 discovery, /oauth/* and Bearer-protected /mcp endpoints
    const metadata = METADATA.exec(pathname);
    const oauthPath = pathname.startsWith("/oauth/");
    let path = metadata ? metadata[2] : oauthPath ? undefined : pathname;
    if (!subdomain && metadata?.[1] === "oauth-protected-resource" && !path && url.searchParams.has("resource")) {
      const resource = url.searchParams.get("resource")!;
      if (!resource.startsWith(`${issuer}/mcp/`)) return missing();
      path = resource.slice(issuer.length);
    }
    let slug = subdomain;
    if (path) {
      if (subdomain) {
        if (path !== "/mcp") return missing();
      } else {
        if (!path.startsWith("/mcp/")) return missing();
        slug = path.slice(5);
        if (!slug) return missing();
      }
    }
    let target: Target | undefined;
    if (slug) {
      if (!registeredTarget(registry, slug) || !admin.isEnabled(slug)) return missing();
      target = { issuer, slug, resource: issuer + (subdomain ? "/mcp" : `/mcp/${slug}`) };
    }
    if (req.method === "OPTIONS") return new Response(null, { status: 204 });
    if (metadata || oauthPath) {
      const request = await boundedRequest(req, publicUrl, false);
      if (request instanceof Response) return request;
      return (await oauth.handle(request, issuer, target)) ?? missing();
    }

    if (!target) return missing();
    if (!["GET", "POST", "DELETE"].includes(req.method)) {
      return new Response(null, { status: 405, headers: { Allow: METHODS } });
    }
    const principal = oauth.verifyBearer(req, target);
    if (!principal || principal.resource !== target.resource) {
      return oauth.challenge(target, true);
    }
    if (req.method === "POST" && !/^application\/json\s*(?:;|$)/i.test(req.headers.get("Content-Type") ?? "")) {
      return new Response(null, { status: 415 });
    }
    const request = await boundedRequest(req, publicUrl, true);
    return request instanceof Response ? request : mcp.handle(request, target, principal);
  }

  return {
    async fetch(req: Request): Promise<Response> {
      const url = new URL(req.url);
      const host = authority(base, url, req.headers.get("host"));
      if (!host) return new Response("Invalid Host", { status: 400 });
      const source = req.headers.get("Origin");
      const privatePage =
        /^\/admin(?:\/|$)/.test(url.pathname) ||
        url.pathname === "/oauth/authorize" ||
        /^\/mcp\/[^/]+\/oauth\/authorize$/.test(url.pathname);
      if (source !== null && source !== host.issuer && (privatePage || !allowed.has(source))) {
        return new Response("Forbidden Origin", { status: 403 });
      }
      if (closed) return cors(new Response(null, { status: 503 }), source);
      try {
        return cors(await route(req, url, host.issuer, host.subdomain), source);
      } catch {
        return cors(new Response("Gateway unavailable", { status: 503 }), source);
      }
    },
    close(): void {
      if (closed) return;
      closed = true;
      mcp.close();
      admin.close();
      oauth.close();
    },
  };
}
