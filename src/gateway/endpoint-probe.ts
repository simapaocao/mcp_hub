import { createHash, randomBytes } from "node:crypto";
import { serviceOrigins } from "./authority";

export type EndpointStatus = "ok" | "dns" | "tls" | "timeout" | "protocol" | "redirect" | "network" |
  "status" | "challenge" | "prm" | "as" | "team" | "origin" | "length";
type Result = { oauth: EndpointStatus; team: EndpointStatus };
export type EndpointProbe = (origin: string, slug: string, signal: AbortSignal, access?: "read" | "write") =>
  Promise<{ subdomain: Result; path: Result }>;
type Send = (request: Request, options: BunFetchRequestInit) => Promise<Response>;

const MAX_BYTES = 16 * 1024;
const TIMEOUT_MS = 12_000;

// This 23-character public nonce cannot be a Team credential. Bind the 404 to the
// actual route seen by the gateway, not merely to a cacheable status.
export function teamProbeMarker(token: string, resource: string): string | null {
  if (!/^pr_[A-Za-z0-9_-]{20}$/.test(token)) return null;
  return createHash("sha256").update(resource).update("\0").update(token).digest("base64url");
}

function errorCode(error: unknown) {
  return error && typeof error === "object" && "code" in error && typeof error.code === "string" ? error.code : "";
}

function failure(error: unknown): EndpointStatus {
  const code = errorCode(error);
  if (/^(?:ENOTFOUND|EAI_AGAIN|EAI_NONAME|DNS_|DNSException)/i.test(code)) return "dns";
  if (/CERT|TLS|SSL|ISSUER|SELF_SIGNED|UNABLE_TO_VERIFY/i.test(code)) return "tls";
  if (/TIMEOUT|TIMEDOUT/i.test(code)) return "timeout";
  if (/HTTP2|HPE_|EPROTO|InvalidHTTP/i.test(code)) return "protocol";
  return "network";
}

async function timed(parent: AbortSignal, run: (signal: AbortSignal) => Promise<EndpointStatus>): Promise<EndpointStatus> {
  const signal = AbortSignal.any([parent, AbortSignal.timeout(TIMEOUT_MS)]);
  if (signal.aborted) return "timeout";
  let abort!: () => void;
  const deadline = new Promise<EndpointStatus>(resolve => {
    abort = () => resolve("timeout");
    signal.addEventListener("abort", abort, { once: true });
  });
  try {
    return await Promise.race([run(signal), deadline]);
  } catch (error) {
    return signal.aborted ? "timeout" : failure(error);
  } finally {
    signal.removeEventListener("abort", abort);
  }
}

async function direct(send: Send, request: Request, requireH2: boolean) {
  const options: BunFetchRequestInit = {
    proxy: false, redirect: "manual", credentials: "omit", keepalive: false, decompress: false,
    tls: { rejectUnauthorized: true }, signal: request.signal,
  };
  try {
    return await send(request, { ...options, protocol: "http2" });
  } catch (error) {
    // Bun defaults to HTTP/1.1. Only the explicit lack of h2 negotiation may
    // fall back; a broken h2 stream or TLS verification is a failed probe.
    if (requireH2 || errorCode(error) !== "HTTP2Unsupported" || request.signal.aborted) throw error;
    return send(request, { ...options, protocol: "http1.1" });
  }
}

async function boundedBody(response: Response, signal: AbortSignal): Promise<Buffer | null> {
  const length = response.headers.get("content-length");
  const encoding = response.headers.get("content-encoding");
  if ((length !== null && (!/^\d+$/.test(length) || Number(length) > MAX_BYTES)) ||
      (encoding !== null && encoding.toLowerCase() !== "identity")) return null;
  const reader = response.body?.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  if (reader) {
    const abort = () => { void reader.cancel().catch(() => {}); };
    signal.addEventListener("abort", abort, { once: true });
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > MAX_BYTES) return null;
        chunks.push(value);
      }
    } finally {
      signal.removeEventListener("abort", abort);
      reader.releaseLock();
    }
  }
  return length !== null && Number(length) !== size ? null : Buffer.concat(chunks, size);
}

async function check(send: Send, requireH2: boolean, url: string, signal: AbortSignal, stage: "challenge" | "prm" | "as" | "team",
  matches: (data: Record<string, unknown>, headers: Headers) => boolean): Promise<EndpointStatus> {
  signal.throwIfAborted();
  const post = stage === "challenge" || stage === "team";
  const request = new Request(url, {
    method: post ? "POST" : "GET", redirect: "manual", credentials: "omit", signal,
    headers: {
      Host: new URL(url).host, "Accept-Encoding": "identity", "Cache-Control": "no-store",
      Accept: post ? "application/json, text/event-stream" : "application/json",
      ...(post && { "Content-Type": "application/json" }),
    },
  });
  const response = await direct(send, request, requireH2);
  try {
    signal.throwIfAborted();
    if (response.redirected || (response.status >= 300 && response.status < 400)) return "redirect";
    if (response.url && response.url !== url) return "origin";
    const expected = stage === "challenge" ? 401 : stage === "team" ? 404 : 200;
    if (response.status !== expected) return "status";
    const body = await boundedBody(response, signal);
    if (!body) return "protocol";
    if (stage === "team") return !body.length && matches({}, response.headers) ? "ok" : "team";
    if (!/^application\/json\s*(?:;|$)/i.test(response.headers.get("content-type") ?? "")) return stage;
    try {
      const data = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
      return data && typeof data === "object" && !Array.isArray(data) && matches(data, response.headers) ? "ok" : stage;
    } catch {
      return stage;
    }
  } finally {
    void response.body?.cancel().catch(() => {});
  }
}

function supports(values: unknown, value: string) {
  return Array.isArray(values) && values.includes(value);
}

async function probeRoute(send: Send, issuer: string, path: string, parent: AbortSignal, access: "read" | "write",
  requireH2 = false): Promise<Result> {
  const scopes = (values: unknown) => supports(values, "mcp:read") && (access === "read" || supports(values, "mcp:write"));
  const resource = issuer + path;
  const rootPrm = `${issuer}/.well-known/oauth-protected-resource`;
  const prm = rootPrm + path;
  const oauth = timed(parent, async signal => {
    const challenge = await check(send, requireH2, resource, signal, "challenge", (data, headers) => {
      const bearer = /^Bearer[ \t]+resource_metadata="([^"]+)"(?:[ \t]*,[ \t]*scope="mcp:read(?: mcp:write)?")?$/i;
      return data.error === "invalid_token" && bearer.exec(headers.get("www-authenticate") ?? "")?.[1] === prm;
    });
    if (challenge !== "ok") return challenge;
    // Only the dedicated subdomain has a service-specific root PRM.
    for (const endpoint of path === "/mcp" ? [prm, rootPrm] : [prm]) {
      const metadata = await check(send, requireH2, endpoint, signal, "prm", data => {
        const servers = data.authorization_servers;
        return data.resource === resource && Array.isArray(servers) && servers.length === 1 && servers[0] === issuer &&
          scopes(data.scopes_supported) && supports(data.bearer_methods_supported, "header");
      });
      if (metadata !== "ok") return metadata;
    }
    return check(send, requireH2, `${issuer}/.well-known/oauth-authorization-server`, signal, "as", data =>
      data.issuer === issuer && data.authorization_endpoint === `${issuer}/oauth/authorize` &&
      data.token_endpoint === `${issuer}/oauth/token` && data.registration_endpoint === `${issuer}/oauth/register` &&
      data.revocation_endpoint === `${issuer}/oauth/revoke` && supports(data.response_types_supported, "code") &&
      supports(data.grant_types_supported, "authorization_code") && supports(data.code_challenge_methods_supported, "S256") &&
      scopes(data.scopes_supported) && supports(data.token_endpoint_auth_methods_supported, "none"));
  });
  const team = timed(parent, signal => {
    const nonce = `pr_${randomBytes(15).toString("base64url")}`;
    const marker = teamProbeMarker(nonce, resource);
    return check(send, requireH2, `${resource}/s/${nonce}`, signal, "team", (_, headers) =>
      marker !== null && headers.get("X-MCP-Team-Probe") === marker);
  });
  const [oauthStatus, teamStatus] = await Promise.all([oauth, team]);
  return { oauth: oauthStatus, team: teamStatus };
}

export function createEndpointProbe(send: Send): EndpointProbe {
  return async (origin, slug, signal, access = "read") => {
    const base = URL.canParse(origin) ? new URL(origin) : null;
    const origins = base && serviceOrigins(base, slug);
    if (!base || !origins || base.protocol !== "https:" || (origin !== base.origin && origin !== `${base.origin}/`)) {
      return { subdomain: { oauth: "origin", team: "origin" }, path: { oauth: "origin", team: "origin" } };
    }
    const [subdomain, path] = await Promise.all([
      origins.preferred ? probeRoute(send, origins.preferred, "/mcp", signal, access, !!origins.sibling)
        : { oauth: "length", team: "length" } as const,
      probeRoute(send, base.origin, `/mcp/${slug}`, signal, access),
    ]);
    return { subdomain, path };
  };
}

export const probeEndpoints = createEndpointProbe(fetch);
