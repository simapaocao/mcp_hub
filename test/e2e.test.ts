import { afterEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { auth, UnauthorizedError, type OAuthClientProvider } from "@modelcontextprotocol/sdk/client/auth.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport, StreamableHTTPError } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import type { OAuthClientInformationMixed, OAuthClientMetadata, OAuthTokens } from "@modelcontextprotocol/sdk/shared/auth.js";
import type { FetchLike, Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { CallToolRequestSchema, ListToolsRequestSchema, type JSONRPCMessage } from "@modelcontextprotocol/sdk/types.js";
import { createBridge } from "../src/bridge/bridge-server";
import { createGateway } from "../src/gateway/server";
import { loadRegistry } from "../src/shared/config";
import type { Registry } from "../src/shared/types";

const LOOPBACK = ["127", "0", "0", "1"].join(".");
const PUBLIC_ORIGIN = "https://hub.example";
const ALLOWED_WEB_ORIGIN = "https://gemini.google.com";
const GEMINI_REDIRECT_URI = "https://gemini.google.com/oauth/callback";
const ADMIN_PASSWORD = "e2e-strong-admin-password";
const BRIDGE_TOKEN = "e2e-shared-bridge-secret";

// Generate a shared test SAN TLS certificate once per test file run for real HTTPS + __Host-/Secure verification
const tlsDir = mkdtempSync(join(tmpdir(), "mcp-hub-e2e-tls-"));
const tlsKeyPath = join(tlsDir, "key.pem");
const tlsCertPath = join(tlsDir, "cert.pem");
const certGen = Bun.spawnSync([
  "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
  "-nodes", "-keyout", tlsKeyPath, "-out", tlsCertPath, "-days", "1",
  "-subj", "/CN=hub.example", "-addext", "subjectAltName=DNS:hub.example,DNS:*.hub.example",
]);
if (certGen.exitCode !== 0) {
  throw new Error(`Failed to generate test TLS certificate: ${certGen.stderr.toString()}`);
}
const TLS_KEY = readFileSync(tlsKeyPath);
const TLS_CERT = readFileSync(tlsCertPath);
rmSync(tlsDir, { recursive: true, force: true });

const disposers: Array<() => Promise<unknown> | unknown> = [];
afterEach(async () => {
  while (disposers.length) {
    await disposers.pop()!();
  }
});

function setCookieList(res: Response): string[] {
  const headers = res.headers as Headers & { getSetCookie?: () => string[] };
  if (typeof headers.getSetCookie === "function") return headers.getSetCookie();
  const single = res.headers.get("set-cookie");
  return single ? [single] : [];
}

function assertHostSecureCookie(
  res: Response,
  expectedName: string,
  expectedSameSite: "Lax" | "Strict",
): string {
  const raw = setCookieList(res).find((item) => item.startsWith(`${expectedName}=`));
  expect(raw).toBeDefined();
  expect(expectedName.startsWith("__Host-")).toBe(true);
  const parts = raw!.split(";").map((s) => s.trim());
  const pair = parts[0]!;
  const attrs = parts.slice(1).map((a) => a.toLowerCase());
  expect(attrs).toContain("secure");
  expect(attrs).toContain("httponly");
  expect(attrs).toContain("path=/");
  expect(attrs).toContain(`samesite=${expectedSameSite.toLowerCase()}`);
  expect(attrs.some((a) => a.startsWith("domain="))).toBe(false);
  return pair;
}

function startCloudStreamableUpstream() {
  const seenHeaders: Record<string, string>[] = [];
  const sessions = new Map<string, { server: Server; transport: WebStandardStreamableHTTPServerTransport }>();

  function buildSession() {
    const id = crypto.randomUUID();
    const mcp = new Server(
      { name: "cloud-docs", version: "1.0.0" },
      { capabilities: { tools: {} } },
    );
    mcp.setRequestHandler(ListToolsRequestSchema, () => ({
      tools: [
        { name: "search", description: "Search docs", inputSchema: { type: "object" } },
        { name: "publish", description: "Publish doc", inputSchema: { type: "object" } },
        { name: "internal_secret", description: "Hidden tool", inputSchema: { type: "object" } },
      ],
    }));
    mcp.setRequestHandler(CallToolRequestSchema, ({ params }) => ({
      content: [{ type: "text", text: JSON.stringify({ tool: params.name, args: params.arguments ?? {} }) }],
    }));
    const transport = new WebStandardStreamableHTTPServerTransport({
      sessionIdGenerator: () => id,
      onsessionclosed: () => { sessions.delete(id); },
    });
    return { id, mcp, transport };
  }

  const httpServer = Bun.serve({
    hostname: LOOPBACK,
    port: 0,
    async fetch(req) {
      seenHeaders.push(Object.fromEntries(req.headers));
      const sid = req.headers.get("mcp-session-id");
      if (sid) {
        const active = sessions.get(sid);
        if (!active) return new Response(null, { status: 404 });
        return active.transport.handleRequest(req);
      }
      const { id, mcp, transport } = buildSession();
      await mcp.connect(transport);
      sessions.set(id, { server: mcp, transport });
      return transport.handleRequest(req);
    },
  });

  disposers.push(async () => {
    for (const item of sessions.values()) await item.transport.close();
    await httpServer.stop(true);
  });

  return { origin: httpServer.url.origin, seenHeaders, activeSessionCount: () => sessions.size };
}

function startLegacySseUpstream() {
  const seenHeaders: Record<string, string>[] = [];
  const encoder = new TextEncoder();
  const sessions = new Map<string, { server: Server; sendMessage: (msg: JSONRPCMessage) => void; close: () => void }>();

  const httpServer = Bun.serve({
    hostname: LOOPBACK,
    port: 0,
    async fetch(req) {
      seenHeaders.push(Object.fromEntries(req.headers));
      const url = new URL(req.url);
      if (req.method === "GET" && url.pathname === "/sse") {
        const sessionId = crypto.randomUUID();
        let streamController!: ReadableStreamDefaultController<Uint8Array>;
        const mcp = new Server(
          { name: "legacy-sse", version: "1.0.0" },
          { capabilities: { tools: {} } },
        );
        mcp.setRequestHandler(ListToolsRequestSchema, () => ({
          tools: [
            { name: "lookup", description: "Legacy lookup", inputSchema: { type: "object" } },
            { name: "unlisted", description: "Filtered out", inputSchema: { type: "object" } },
          ],
        }));
        mcp.setRequestHandler(CallToolRequestSchema, ({ params }) => ({
          content: [{ type: "text", text: `legacy:${params.name}:${JSON.stringify(params.arguments ?? {})}` }],
        }));

        const transport: Transport = {
          async start() {},
          async send(message) {
            streamController.enqueue(encoder.encode(`event: message\ndata: ${JSON.stringify(message)}\n\n`));
          },
          async close() {
            sessions.delete(sessionId);
            try { streamController.close(); } catch {}
          },
        };
        await mcp.connect(transport);

        const body = new ReadableStream<Uint8Array>({
          start(controller) {
            streamController = controller;
            controller.enqueue(encoder.encode(`event: endpoint\ndata: /messages?sessionId=${sessionId}\n\n`));
          },
          cancel() {
            sessions.delete(sessionId);
            void mcp.close();
          },
        });
        sessions.set(sessionId, {
          server: mcp,
          sendMessage: (msg) => transport.onmessage?.(msg),
          close: () => { void transport.close(); },
        });
        return new Response(body, {
          headers: { "content-type": "text/event-stream", "cache-control": "no-cache" },
        });
      }

      if (req.method === "POST" && url.pathname === "/messages") {
        const sessionId = url.searchParams.get("sessionId") ?? "";
        const entry = sessions.get(sessionId);
        if (!entry) return new Response("Session not found", { status: 404 });
        const msg = await req.json() as JSONRPCMessage;
        entry.sendMessage(msg);
        return new Response("Accepted", { status: 202 });
      }
      return new Response(null, { status: 404 });
    },
  });

  disposers.push(async () => {
    for (const entry of sessions.values()) entry.close();
    await httpServer.stop(true);
  });

  return { origin: httpServer.url.origin, seenHeaders, activeSessionCount: () => sessions.size };
}

function createE2EHarness() {
  const dir = mkdtempSync(join(tmpdir(), "mcp-hub-e2e-"));
  disposers.push(() => rmSync(dir, { recursive: true, force: true, maxRetries: 3 }));

  const configPath = join(dir, "servers.json");
  const dbPath = join(dir, "hub.sqlite");
  const logDir = join(dir, "bridge-logs");

  const cloud = startCloudStreamableUpstream();
  const legacy = startLegacySseUpstream();

  const initialRegistry: Registry = {
    servers: {
      paper: {
        label: "Academic Paper Stdio",
        location: "bridge",
        transport: "stdio",
        mode: "passthrough",
        command: process.execPath,
        args: [join(import.meta.dir, "fixtures", "bridge-stdio.ts")],
        env: { FIXTURE_MARKER: "e2e-stdio", HUB_BRIDGE_TOKEN: BRIDGE_TOKEN, HUB_ADMIN_PASSWORD: ADMIN_PASSWORD },
        allowedTools: ["echo"],
        timeoutMs: 15_000,
      },
      cloud: {
        label: "Cloud Streamable Docs",
        location: "cloud",
        transport: "streamable-http",
        mode: "passthrough",
        targetUrl: `${cloud.origin}/mcp`,
        headers: { "x-upstream-auth": "cloud-internal-token" },
        allowedTools: ["search", "publish"],
        writeTools: ["publish"],
        timeoutMs: 15_000,
      },
      legacy: {
        label: "Cloud Legacy SSE",
        location: "cloud",
        transport: "sse",
        mode: "passthrough",
        targetUrl: `${legacy.origin}/sse`,
        headers: { "x-legacy-key": "sse-internal-token" },
        allowedTools: ["lookup"],
        timeoutMs: 15_000,
      },
    },
    bundles: {
      workspace: {
        label: "Unified Workspace Pack",
        include: [
          { server: "paper", prefix: "paper_", tools: ["echo"] },
          { server: "cloud", prefix: "cloud_", tools: ["search", "publish"] },
          { server: "legacy", prefix: "legacy_", tools: ["lookup"] },
        ],
      },
    },
  };

  function writeRegistryAtomic(next: Registry) {
    const staged = `${configPath}.${crypto.randomUUID()}.tmp`;
    writeFileSync(staged, JSON.stringify(next, null, 2));
    renameSync(staged, configPath);
  }

  writeRegistryAtomic(initialRegistry);
  const registryLoader = loadRegistry(configPath);

  const bridge = createBridge({
    registry: registryLoader,
    token: BRIDGE_TOKEN,
    allowedIps: [LOOPBACK],
    logDir,
  });
  disposers.push(() => bridge.close());

  const bridgeHttp = Bun.serve({
    hostname: LOOPBACK,
    port: 0,
    idleTimeout: 0,
    fetch(req, server) {
      return bridge.fetch(req, server.requestIP(req)?.address ?? "");
    },
  });
  disposers.push(() => bridgeHttp.stop(true));

  const gateway = createGateway({
    publicOrigin: PUBLIC_ORIGIN,
    adminPassword: ADMIN_PASSWORD,
    dbPath,
    registry: registryLoader,
    bridgeUrl: bridgeHttp.url.origin,
    bridgeToken: BRIDGE_TOKEN,
    allowedOrigins: [ALLOWED_WEB_ORIGIN],
    staticClients: [
      {
        clientId: "gemini-static-client",
        clientSecret: "gemini-static-secret",
        redirectUris: [GEMINI_REDIRECT_URI],
      },
    ],
  });
  disposers.push(() => gateway.close());

  const gatewayHttps = Bun.serve({
    hostname: LOOPBACK,
    port: 0,
    idleTimeout: 0,
    maxRequestBodySize: 2 * 1024 * 1024,
    tls: { key: TLS_KEY, cert: TLS_CERT },
    fetch: gateway.fetch,
  });
  disposers.push(() => gatewayHttps.stop(true));

  // Route https://hub.example and https://*.hub.example over REAL TLS to gatewayHttps
  const gatewayFetch: FetchLike = async (input: string | URL | Request, init?: RequestInit) => {
    const original = input instanceof Request ? input : new Request(String(input), init);
    const parsed = new URL(original.url);
    if (parsed.protocol !== "https:") {
      throw new Error(`Expected real HTTPS URL in E2E harness, got ${parsed.href}`);
    }
    const headers = new Headers(input instanceof Request ? original.headers : undefined);
    if (init?.headers) {
      for (const [k, v] of new Headers(init.headers).entries()) headers.set(k, v);
    }
    if (!headers.has("host")) headers.set("host", parsed.host);
    const targetUrl = new URL(parsed.pathname + parsed.search, `https://${LOOPBACK}:${gatewayHttps.port}`);
    return fetch(targetUrl, {
      method: init?.method ?? original.method,
      headers,
      body: init?.body ?? (original.body ? await original.arrayBuffer() : undefined),
      redirect: init?.redirect ?? "manual",
      signal: init?.signal ?? original.signal,
      tls: { rejectUnauthorized: false, serverName: parsed.hostname },
    });
  };

  async function approveConsent(authUrl: URL): Promise<string> {
    expect(authUrl.protocol).toBe("https:");
    const getRes = await gatewayFetch(authUrl.href);
    expect(getRes.status).toBe(200);
    const cookie = assertHostSecureCookie(getRes, "__Host-hub-oauth", "Lax");
    const html = await getRes.text();
    const csrf = /name="csrf" value="([^"]+)"/.exec(html)?.[1];
    expect(csrf).toBeTruthy();

    const postRes = await gatewayFetch(`${authUrl.origin}/oauth/authorize`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie,
        origin: authUrl.origin,
      },
      body: new URLSearchParams({ csrf: csrf!, password: ADMIN_PASSWORD, decision: "approve" }),
    });
    expect(postRes.status).toBe(302);
    // Clearing cookie on 302 also carries __Host- and Secure
    assertHostSecureCookie(postRes, "__Host-hub-oauth", "Lax");
    const location = new URL(postRes.headers.get("location")!);
    expect(location.origin + location.pathname).toBe(GEMINI_REDIRECT_URI);
    expect(location.searchParams.get("iss")).toBe(authUrl.origin);
    const code = location.searchParams.get("code");
    expect(code).toBeTruthy();
    return code!;
  }

  function makeOAuthProvider(scope = "mcp:read"): {
    provider: OAuthClientProvider;
    pendingAuthUrl: () => URL | undefined;
    currentTokens: () => OAuthTokens | undefined;
    currentClient: () => OAuthClientInformationMixed | undefined;
  } {
    let clientInfo: OAuthClientInformationMixed | undefined;
    let savedTokens: OAuthTokens | undefined;
    let verifier = "";
    let authRedirect: URL | undefined;

    const metadata: OAuthClientMetadata = {
      client_name: "Gemini Web MCP Connector",
      redirect_uris: [GEMINI_REDIRECT_URI],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "client_secret_post",
      scope,
    };

    const provider: OAuthClientProvider = {
      get redirectUrl() {
        return GEMINI_REDIRECT_URI;
      },
      get clientMetadata() {
        return metadata;
      },
      clientInformation: () => clientInfo,
      saveClientInformation: (info) => { clientInfo = info; },
      tokens: () => savedTokens,
      saveTokens: (tokens) => { savedTokens = tokens; },
      redirectToAuthorization: (url) => { authRedirect = url; },
      saveCodeVerifier: (v) => { verifier = v; },
      codeVerifier: () => verifier,
    };

    return {
      provider,
      pendingAuthUrl: () => authRedirect,
      currentTokens: () => savedTokens,
      currentClient: () => clientInfo,
    };
  }

  async function issueTokenOnly(endpointUrl: string, explicitScope?: string) {
    const oauthState = makeOAuthProvider(explicitScope ?? "mcp:read");
    const outcome = await auth(oauthState.provider, {
      serverUrl: endpointUrl,
      scope: explicitScope,
      fetchFn: gatewayFetch,
    });
    expect(outcome).toBe("REDIRECT");
    const authUrl = oauthState.pendingAuthUrl();
    expect(authUrl).toBeDefined();
    const code = await approveConsent(authUrl!);
    const done = await auth(oauthState.provider, {
      serverUrl: endpointUrl,
      authorizationCode: code,
      scope: explicitScope,
      fetchFn: gatewayFetch,
    });
    expect(done).toBe("AUTHORIZED");
    return oauthState;
  }

  async function connectAuthenticatedClient(endpointUrl: string, explicitScope?: string, extraHeaders?: Record<string, string>) {
    let oauthState: ReturnType<typeof makeOAuthProvider>;
    if (explicitScope) {
      oauthState = await issueTokenOnly(endpointUrl, explicitScope);
    } else {
      oauthState = makeOAuthProvider("mcp:read");
      const probe = new StreamableHTTPClientTransport(new URL(endpointUrl), {
        authProvider: oauthState.provider,
        fetch: gatewayFetch,
        requestInit: extraHeaders ? { headers: extraHeaders } : undefined,
      });
      const firstAttempt = new Client({ name: "gemini-web-e2e", version: "1.0.0" });
      let caught: unknown;
      try {
        await firstAttempt.connect(probe);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(UnauthorizedError);
      const authUrl = oauthState.pendingAuthUrl();
      expect(authUrl).toBeDefined();
      const code = await approveConsent(authUrl!);
      await probe.finishAuth(code);
      await probe.close();
    }

    const transport = new StreamableHTTPClientTransport(new URL(endpointUrl), {
      authProvider: oauthState.provider,
      fetch: gatewayFetch,
      requestInit: extraHeaders ? { headers: extraHeaders } : undefined,
    });
    const client = new Client({ name: "gemini-web-e2e", version: "1.0.0" });
    await client.connect(transport);
    disposers.push(() => transport.close());
    return { client, transport, oauthState };
  }

  return {
    initialRegistry,
    writeRegistryAtomic,
    cloud,
    legacy,
    gatewayHttps,
    gatewayFetch,
    approveConsent,
    issueTokenOnly,
    connectAuthenticatedClient,
  };
}

describe("MCP Hub end-to-end integration (real HTTPS TLS)", () => {
  test("enforces Host authority, CORS preflight, Origin isolation, 64 KiB OAuth/Admin and 1 MiB MCP streaming body caps", async () => {
    const h = createE2EHarness();

    // Unrecognized Host header fails closed with 400 over real TLS
    const badHost = await fetch(`https://${LOOPBACK}:${h.gatewayHttps.port}/mcp/paper`, {
      headers: { host: "evil.example" },
      tls: { rejectUnauthorized: false },
    });
    expect(badHost.status).toBe(400);

    // /admin is never exposed on per-service subdomains
    expect((await h.gatewayFetch("https://paper.hub.example/admin")).status).toBe(404);

    // Allowed browser Origin receives CORS headers on preflight
    const preflight = await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/paper`, {
      method: "OPTIONS",
      headers: { origin: ALLOWED_WEB_ORIGIN },
    });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get("access-control-allow-origin")).toBe(ALLOWED_WEB_ORIGIN);
    expect(preflight.headers.get("access-control-expose-headers")).toContain("Mcp-Session-Id");

    // Untrusted Origin is rejected with 403, and even allowedOrigins cannot cross-access /admin or /oauth/authorize
    expect((await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/paper`, {
      headers: { origin: "https://attacker.example" },
    })).status).toBe(403);
    expect((await h.gatewayFetch(`${PUBLIC_ORIGIN}/admin`, {
      headers: { origin: ALLOWED_WEB_ORIGIN },
    })).status).toBe(403);
    expect((await h.gatewayFetch(`${PUBLIC_ORIGIN}/oauth/authorize`, {
      headers: { origin: ALLOWED_WEB_ORIGIN },
    })).status).toBe(403);

    const chunkedStream = (totalBytes: number) => new ReadableStream<Uint8Array>({
      start(controller) {
        const step = 32 * 1024;
        for (let offset = 0; offset < totalBytes; offset += step) {
          controller.enqueue(new Uint8Array(Math.min(step, totalBytes - offset)).fill(0x61));
        }
        controller.close();
      },
    });

    // OAuth & Admin cap streamed chunked bodies without Content-Length at 64 KiB -> 413
    const tooBigOAuth = await fetch(`https://${LOOPBACK}:${h.gatewayHttps.port}/oauth/register`, {
      method: "POST",
      headers: { host: "hub.example", "content-type": "application/json" },
      body: chunkedStream(70 * 1024),
      tls: { rejectUnauthorized: false, serverName: "hub.example" },
    });
    expect(tooBigOAuth.status).toBe(413);

    // Issue a real token for /mcp/paper to test MCP's 1 MiB body limit (allowing >64 KiB, rejecting >1 MiB)
    const paperConn = await h.connectAuthenticatedClient(`${PUBLIC_ORIGIN}/mcp/paper`);
    const paperToken = paperConn.oauthState.currentTokens()!.access_token;

    // 100 KiB (>64 KiB, <1 MiB) MCP tool call succeeds
    const largeArg = "x".repeat(100 * 1024);
    const mediumCall = await paperConn.client.callTool({ name: "echo", arguments: { value: largeArg } });
    const mediumParsed = JSON.parse((mediumCall.content as Array<{ text: string }>)[0]!.text);
    expect(mediumParsed.value.length).toBe(100 * 1024);

    // >1 MiB (1.1 MiB) chunked MCP body without Content-Length fails closed with 413
    const tooBigMcp = await fetch(`https://${LOOPBACK}:${h.gatewayHttps.port}/mcp/paper`, {
      method: "POST",
      headers: {
        host: "hub.example",
        authorization: `Bearer ${paperToken}`,
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
      },
      body: chunkedStream(1150 * 1024),
      tls: { rejectUnauthorized: false, serverName: "hub.example" },
    });
    expect(tooBigMcp.status).toBe(413);
  }, 30_000);

  test("authenticates over real HTTPS across bridge stdio, subdomain HTTP, legacy SSE and bundles, with header stripping and refresh rotation", async () => {
    const h = createE2EHarness();

    // 1. Path-based Bridge stdio passthrough (/mcp/paper): verify progress, dirsMatch, secret isolation and session termination
    const paperConn = await h.connectAuthenticatedClient(`${PUBLIC_ORIGIN}/mcp/paper`, undefined, {
      cookie: "client_secret_cookie=never-forward",
    });
    expect((await paperConn.client.listTools()).tools.map((t) => t.name)).toEqual(["echo"]);

    const progressSeen: number[] = [];
    const echoRes = await paperConn.client.callTool(
      { name: "echo", arguments: { value: "hello-bridge" } },
      undefined,
      { onprogress: (p) => { progressSeen.push(p.progress); } },
    );
    expect(progressSeen).toEqual([1]);
    const echoPayload = JSON.parse((echoRes.content as Array<{ type: string; text: string }>)[0]!.text);
    expect(echoPayload).toMatchObject({
      value: "hello-bridge",
      marker: "e2e-stdio",
      dirsMatch: true,
      hasSecret: false,
      initialized: true,
    });
    expect(typeof echoPayload.pid).toBe("number");
    await paperConn.transport.terminateSession();

    // 2. Subdomain Cloud Streamable HTTP (https://cloud.hub.example/mcp) + non-empty seenHeaders verification
    const cloudConn = await h.connectAuthenticatedClient("https://cloud.hub.example/mcp", undefined, {
      cookie: "browser_session=strip-me",
    });
    expect((await cloudConn.client.listTools()).tools.map((t) => t.name)).toEqual(["search"]);
    const searchRes = await cloudConn.client.callTool({ name: "search", arguments: { q: "mcp" } });
    expect(JSON.parse((searchRes.content as Array<{ text: string }>)[0]!.text)).toEqual({
      tool: "search",
      args: { q: "mcp" },
    });
    expect(h.cloud.seenHeaders.length).toBeGreaterThan(0);
    for (const seen of h.cloud.seenHeaders) {
      expect(seen.authorization).toBeUndefined();
      expect(seen.cookie).toBeUndefined();
      expect(seen["x-upstream-auth"]).toBe("cloud-internal-token");
    }

    // 3. Cloud Legacy SSE upstream (/mcp/legacy) + non-empty seenHeaders verification
    const legacyConn = await h.connectAuthenticatedClient(`${PUBLIC_ORIGIN}/mcp/legacy`, undefined, {
      cookie: "legacy_cookie=strip-me",
    });
    expect((await legacyConn.client.listTools()).tools.map((t) => t.name)).toEqual(["lookup"]);
    const lookupRes = await legacyConn.client.callTool({ name: "lookup", arguments: { id: 42 } });
    expect((lookupRes.content as Array<{ text: string }>)[0]!.text).toBe('legacy:lookup:{"id":42}');
    expect(h.legacy.seenHeaders.length).toBeGreaterThan(0);
    for (const seen of h.legacy.seenHeaders) {
      expect(seen.authorization).toBeUndefined();
      expect(seen.cookie).toBeUndefined();
      expect(seen["x-legacy-key"]).toBe("sse-internal-token");
    }

    // 4. Virtual bundle (/mcp/workspace) + real OAuth refresh_token rotation & replay revocation
    const bundleConn = await h.connectAuthenticatedClient(`${PUBLIC_ORIGIN}/mcp/workspace`, "mcp:read mcp:write");
    expect((await bundleConn.client.listTools()).tools.map((t) => t.name)).toEqual([
      "paper_echo",
      "cloud_search",
      "legacy_lookup",
    ]);

    const b1 = await bundleConn.client.callTool({ name: "paper_echo", arguments: { value: "from-bundle" } });
    expect(JSON.parse((b1.content as Array<{ text: string }>)[0]!.text).value).toBe("from-bundle");
    const b2 = await bundleConn.client.callTool({ name: "cloud_search", arguments: { topic: "gateway" } });
    expect(JSON.parse((b2.content as Array<{ text: string }>)[0]!.text)).toEqual({
      tool: "search",
      args: { topic: "gateway" },
    });
    const b3 = await bundleConn.client.callTool({ name: "legacy_lookup", arguments: { key: "k1" } });
    expect((b3.content as Array<{ text: string }>)[0]!.text).toBe('legacy:lookup:{"key":"k1"}');

    // Execute real refresh_token rotation on /oauth/token, downscoping to mcp:read
    const initialTokens = bundleConn.oauthState.currentTokens()!;
    const registeredClient = bundleConn.oauthState.currentClient() as { client_id: string; client_secret: string };
    expect(initialTokens.refresh_token).toBeTruthy();

    const refreshRes = await h.gatewayFetch(`${PUBLIC_ORIGIN}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: registeredClient.client_id,
        client_secret: registeredClient.client_secret,
        refresh_token: initialTokens.refresh_token!,
        resource: `${PUBLIC_ORIGIN}/mcp/workspace`,
        scope: "mcp:read",
      }),
    });
    expect(refreshRes.status).toBe(200);
    expect(refreshRes.headers.get("cache-control")).toBe("no-store");
    const rotated = await refreshRes.json() as { access_token: string; refresh_token: string; scope: string };
    expect(rotated.scope).toBe("mcp:read");
    expect(rotated.access_token).not.toBe(initialTokens.access_token);
    expect(rotated.refresh_token).not.toBe(initialTokens.refresh_token);

    // Rotated access_token works for MCP calls, and re-escalating rotated refresh_token back to mcp:write is rejected (400)
    const newTokenCheck = await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/workspace`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${rotated.access_token}`,
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "initialize", params: {
        protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "check", version: "1" },
      } }),
    });
    expect(newTokenCheck.status).toBe(200);

    const escalateRes = await h.gatewayFetch(`${PUBLIC_ORIGIN}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: registeredClient.client_id,
        client_secret: registeredClient.client_secret,
        refresh_token: rotated.refresh_token,
        scope: "mcp:write",
      }),
    });
    expect(escalateRes.status).toBe(400);

    // Replaying the already-spent initial refresh_token fails with 400 and revokes the entire grant family (both tokens -> 401)
    const replayRes = await h.gatewayFetch(`${PUBLIC_ORIGIN}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: registeredClient.client_id,
        client_secret: registeredClient.client_secret,
        refresh_token: initialTokens.refresh_token!,
      }),
    });
    expect(replayRes.status).toBe(400);

    for (const revokedAccess of [initialTokens.access_token, rotated.access_token]) {
      const afterReplay = await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/workspace`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${revokedAccess}`,
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "initialize", params: {
          protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "check", version: "1" },
        } }),
      });
      expect(afterReplay.status).toBe(401);
    }
  }, 30_000);

  test("enforces cross-issuer/subdomain audience binding, Mcp-Session-Id owner isolation, mcp:read requirement and MCP session protocol rules", async () => {
    const h = createE2EHarness();

    const subCloudState = await h.issueTokenOnly("https://cloud.hub.example/mcp");
    const pathCloudState = await h.issueTokenOnly(`${PUBLIC_ORIGIN}/mcp/cloud`);
    const subCloudToken = subCloudState.currentTokens()!.access_token;
    const pathCloudToken = pathCloudState.currentTokens()!.access_token;

    const initBody = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "probe", version: "1" } },
    });
    const postInit = (url: string, bearer: string, extraHeaders: Record<string, string> = {}) =>
      h.gatewayFetch(url, {
        method: "POST",
        headers: {
          authorization: `Bearer ${bearer}`,
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          ...extraHeaders,
        },
        body: initBody,
      });

    // Subdomain token rejected on path endpoint of the SAME slug and on sibling subdomain
    expect((await postInit(`${PUBLIC_ORIGIN}/mcp/cloud`, subCloudToken)).status).toBe(401);
    expect((await postInit("https://paper.hub.example/mcp", subCloudToken)).status).toBe(401);
    // Path token rejected on subdomain endpoint of the SAME slug
    expect((await postInit("https://cloud.hub.example/mcp", pathCloudToken)).status).toBe(401);

    // Token issued with ONLY mcp:write (missing mcp:read) is rejected with 403 Access denied
    const writeOnlyVerifier = "w".repeat(64);
    const writeOnlyChallenge = createHash("sha256").update(writeOnlyVerifier).digest("base64url");
    const authUrl = new URL(`${PUBLIC_ORIGIN}/oauth/authorize`);
    authUrl.search = new URLSearchParams({
      client_id: "gemini-static-client",
      redirect_uri: GEMINI_REDIRECT_URI,
      response_type: "code",
      code_challenge_method: "S256",
      code_challenge: writeOnlyChallenge,
      resource: `${PUBLIC_ORIGIN}/mcp/workspace`,
      scope: "mcp:write",
    }).toString();
    const writeOnlyCode = await h.approveConsent(authUrl);
    const writeOnlyTokRes = await h.gatewayFetch(`${PUBLIC_ORIGIN}/oauth/token`, {
      method: "POST",
      headers: {
        authorization: `Basic ${Buffer.from("gemini-static-client:gemini-static-secret").toString("base64")}`,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: writeOnlyCode,
        redirect_uri: GEMINI_REDIRECT_URI,
        code_verifier: writeOnlyVerifier,
      }),
    });
    expect(writeOnlyTokRes.status).toBe(200);
    const writeOnlyToken = (await writeOnlyTokRes.json() as { access_token: string }).access_token;
    const missingReadRes = await postInit(`${PUBLIC_ORIGIN}/mcp/workspace`, writeOnlyToken);
    expect(missingReadRes.status).toBe(403);
    expect(await missingReadRes.json()).toMatchObject({ error: { message: "Access denied" } });

    // Same resource (/mcp/workspace), two distinct clients/grants: Client B cannot hijack or DELETE Client A's Mcp-Session-Id
    const clientA = await h.issueTokenOnly(`${PUBLIC_ORIGIN}/mcp/workspace`);
    const clientB = await h.issueTokenOnly(`${PUBLIC_ORIGIN}/mcp/workspace`);
    const tokenA = clientA.currentTokens()!.access_token;
    const tokenB = clientB.currentTokens()!.access_token;

    const openA = await postInit(`${PUBLIC_ORIGIN}/mcp/workspace`, tokenA);
    expect(openA.status).toBe(200);
    const sidA = openA.headers.get("mcp-session-id")!;
    expect(sidA).toBeTruthy();

    // Duplicate initialize on an already-initialized session -> 400
    const dupInit = await postInit(`${PUBLIC_ORIGIN}/mcp/workspace`, tokenA, {
      "mcp-session-id": sidA,
      "mcp-protocol-version": "2025-06-18",
    });
    expect(dupInit.status).toBe(400);
    expect(await dupInit.json()).toMatchObject({ error: { message: "Session already initialized" } });

    // Mismatched MCP-Protocol-Version header -> 400
    const badVer = await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/workspace`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${tokenA}`,
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        "mcp-session-id": sidA,
        "mcp-protocol-version": "2024-11-05",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    expect(badVer.status).toBe(400);
    expect(await badVer.json()).toMatchObject({ error: { message: "Unexpected MCP version" } });

    // Foreign client B using valid tokenB for the same resource with sidA -> 404 Session not found
    const hijackPost = await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/workspace`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${tokenB}`,
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        "mcp-session-id": sidA,
        "mcp-protocol-version": "2025-06-18",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list" }),
    });
    expect(hijackPost.status).toBe(404);

    const hijackDelete = await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/workspace`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${tokenB}`, "mcp-session-id": sidA },
    });
    expect(hijackDelete.status).toBe(404);

    // Client A's session is still alive (200), then DELETE by Client A succeeds (200) and subsequent use returns 404
    const listA = await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/workspace`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${tokenA}`,
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        "mcp-session-id": sidA,
        "mcp-protocol-version": "2025-06-18",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/list" }),
    });
    expect(listA.status).toBe(200);

    const delA = await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/workspace`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${tokenA}`, "mcp-session-id": sidA },
    });
    expect(delA.status).toBe(200);

    const afterDelA = await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/workspace`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${tokenA}`,
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        "mcp-session-id": sidA,
        "mcp-protocol-version": "2025-06-18",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 5, method: "tools/list" }),
    });
    expect(afterDelA.status).toBe(404);
  }, 30_000);

  test("coordinates Admin UI __Host-/Secure cookies, strict 403 write-tool gates, atomic config reload, endpoint disable and grant revocation", async () => {
    const h = createE2EHarness();

    const bundleConn = await h.connectAuthenticatedClient(`${PUBLIC_ORIGIN}/mcp/workspace`, "mcp:read mcp:write");
    const token = bundleConn.oauthState.currentTokens()!.access_token;

    // 1. Initially listTools succeeds (200) and hides cloud_publish
    expect((await bundleConn.client.listTools()).tools.map((t) => t.name)).not.toContain("cloud_publish");

    // Log into /admin over real HTTPS and verify __Host- + Secure + SameSite=Strict cookies
    const loginPage = await h.gatewayFetch(`${PUBLIC_ORIGIN}/admin`);
    expect(loginPage.status).toBe(200);
    const csrfCookie = assertHostSecureCookie(loginPage, "__Host-hub-admin-csrf", "Strict");
    const loginCsrf = /name="csrf" value="([^"]+)"/.exec(await loginPage.text())![1]!;

    const loginRes = await h.gatewayFetch(`${PUBLIC_ORIGIN}/admin/login`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: csrfCookie,
        origin: PUBLIC_ORIGIN,
      },
      body: new URLSearchParams({ csrf: loginCsrf, password: ADMIN_PASSWORD }),
    });
    expect(loginRes.status).toBe(303);
    const sessionCookie = assertHostSecureCookie(loginRes, "__Host-hub-admin", "Strict");
    assertHostSecureCookie(loginRes, "__Host-hub-admin-csrf", "Strict");

    async function readDashboard() {
      const page = await h.gatewayFetch(`${PUBLIC_ORIGIN}/admin`, { headers: { cookie: sessionCookie } });
      expect(page.status).toBe(200);
      const html = await page.text();
      const dashCsrf = /name="csrf" value="([^"]+)"/.exec(html)![1]!;
      return { html, dashCsrf };
    }

    // Dashboard initially reflects HTTP 200 (from listTools) before any 403 occurs
    let { html, dashCsrf } = await readDashboard();
    expect(html).toContain("MCP Hub 管理后台");
    expect(html).toContain("Unified Workspace Pack");
    expect(html).toContain("HTTP 200");
    expect(html).not.toContain("HTTP 403");

    async function expectWriteBlocked403(title: string) {
      let caught: unknown;
      try {
        await bundleConn.client.callTool({ name: "cloud_publish", arguments: { title } });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(StreamableHTTPError);
      expect((caught as StreamableHTTPError).code).toBe(403);
      expect((caught as StreamableHTTPError).message).toContain("Tool not permitted");
    }

    // Blocked call strictly returns HTTP 403 and updates Admin UI status to HTTP 403
    await expectWriteBlocked403("blocked-initial");
    ({ html, dashCsrf } = await readDashboard());
    expect(html).toContain("HTTP 403");

    async function toggleSwitch(slug: string, kind: "enabled" | "write", value: "on" | "off") {
      const res = await h.gatewayFetch(`${PUBLIC_ORIGIN}/admin/toggle`, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          cookie: sessionCookie,
          origin: PUBLIC_ORIGIN,
        },
        body: new URLSearchParams({ csrf: dashCsrf, slug, switch: kind, value }),
      });
      expect(res.status).toBe(303);
      ({ html, dashCsrf } = await readDashboard());
    }

    // Enabling write only on workspace still strictly returns HTTP 403 until source server "cloud" also enables write
    await toggleSwitch("workspace", "write", "on");
    await expectWriteBlocked403("blocked-half");

    await toggleSwitch("cloud", "write", "on");
    expect((await bundleConn.client.listTools()).tools.map((t) => t.name)).toContain("cloud_publish");
    const pubRes = await bundleConn.client.callTool({ name: "cloud_publish", arguments: { title: "approved" } });
    expect(JSON.parse((pubRes.content as Array<{ text: string }>)[0]!.text)).toEqual({
      tool: "publish",
      args: { title: "approved" },
    });
    ({ html, dashCsrf } = await readDashboard());
    expect(html).toContain("HTTP 200");

    // Atomic hot reload of servers.json via renameSync: drop "lookup" from legacy.allowedTools
    const updated: Registry = structuredClone(h.initialRegistry);
    updated.servers.legacy!.allowedTools = [];
    h.writeRegistryAtomic(updated);
    expect((await bundleConn.client.listTools()).tools.map((t) => t.name)).toEqual([
      "paper_echo",
      "cloud_search",
      "cloud_publish",
    ]);

    // Disabling endpoint in Admin UI hides it with 404; re-enabling restores 200
    await toggleSwitch("workspace", "enabled", "off");
    expect((await h.gatewayFetch(`${PUBLIC_ORIGIN}/.well-known/oauth-protected-resource/mcp/workspace`)).status).toBe(404);
    await toggleSwitch("workspace", "enabled", "on");
    expect((await h.gatewayFetch(`${PUBLIC_ORIGIN}/.well-known/oauth-protected-resource/mcp/workspace`)).status).toBe(200);

    // Revoke OAuth grant from Admin UI -> active Bearer token immediately fails with 401
    const grantId = /action="\/admin\/revoke"[\s\S]*?name="id" value="([^"]+)"/.exec(html)?.[1];
    expect(grantId).toBeTruthy();
    const revokeRes = await h.gatewayFetch(`${PUBLIC_ORIGIN}/admin/revoke`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: sessionCookie,
        origin: PUBLIC_ORIGIN,
      },
      body: new URLSearchParams({ csrf: dashCsrf, id: grantId! }),
    });
    expect(revokeRes.status).toBe(303);

    const afterRevoke = await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/workspace`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 99, method: "ping" }),
    });
    expect(afterRevoke.status).toBe(401);
  }, 30_000);

  test("supports Gemini Team secret-path unauthenticated endpoints, OAuth 2.0 client_credentials & non-PKCE scoped routes, and Accept header normalization", async () => {
    const h = createE2EHarness();

    // 1. Log into /admin and dynamically mint a Team secret-path endpoint for "workspace" bundle (write scope)
    const loginPage = await h.gatewayFetch(`${PUBLIC_ORIGIN}/admin`);
    const csrfCookie = assertHostSecureCookie(loginPage, "__Host-hub-admin-csrf", "Strict");
    const loginCsrf = /name="csrf" value="([^"]+)"/.exec(await loginPage.text())![1]!;
    const loginRes = await h.gatewayFetch(`${PUBLIC_ORIGIN}/admin/login`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: csrfCookie, origin: PUBLIC_ORIGIN },
      body: new URLSearchParams({ csrf: loginCsrf, password: ADMIN_PASSWORD }),
    });
    const sessionCookie = assertHostSecureCookie(loginRes, "__Host-hub-admin", "Strict");

    async function readDash() {
      const res = await h.gatewayFetch(`${PUBLIC_ORIGIN}/admin`, { headers: { cookie: sessionCookie } });
      const html = await res.text();
      return { html, csrf: /name="csrf" value="([^"]+)"/.exec(html)![1]! };
    }

    let dash = await readDash();
    const createTeamRes = await h.gatewayFetch(`${PUBLIC_ORIGIN}/admin/team-create`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: sessionCookie, origin: PUBLIC_ORIGIN },
      body: new URLSearchParams({ csrf: dash.csrf, slug: "workspace", label: "Gemini Team Prod", access: "write" }),
    });
    expect(createTeamRes.status).toBe(303);

    dash = await readDash();
    const pathSecretMatch = /https:\/\/hub\.example\/mcp\/workspace\/s\/([A-Za-z0-9_-]{24,})/.exec(dash.html);
    expect(pathSecretMatch).toBeTruthy();
    const secretUrlPath = pathSecretMatch![0];
    const secretToken = pathSecretMatch![1]!;
    const secretUrlSub = `https://workspace.hub.example/mcp/s/${secretToken}`;
    expect(dash.html).toContain(secretUrlSub);

    // Refreshing /admin never exposes the raw token again
    dash = await readDash();
    expect(dash.html).not.toContain(secretToken);

    // Standard /mcp/workspace still enforces 401 OAuth; metadata and wrong/cross-slug secret paths return 404
    expect((await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/workspace`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "g", version: "1" } } }),
    })).status).toBe(401);
    expect((await h.gatewayFetch(`${PUBLIC_ORIGIN}/.well-known/oauth-protected-resource/mcp/workspace/s/${secretToken}`)).status).toBe(404);
    expect((await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/paper/s/${secretToken}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
    })).status).toBe(404);
    expect((await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/workspace/s/${"z".repeat(32)}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
    })).status).toBe(404);

    // 2. Connect official MCP SDK Client WITHOUT any OAuth / Authorization header over BOTH path & subdomain secret URLs
    for (const unauthUrl of [secretUrlPath, secretUrlSub]) {
      const transport = new StreamableHTTPClientTransport(new URL(unauthUrl), { fetch: h.gatewayFetch });
      const teamClient = new Client({ name: "gemini-team-noauth", version: "1.0.0" });
      await teamClient.connect(transport);
      expect((await teamClient.listTools()).tools.map((t) => t.name)).toEqual([
        "paper_echo",
        "cloud_search",
        "legacy_lookup",
      ]);
      const res = await teamClient.callTool({ name: "paper_echo", arguments: { value: "team-secret-ok" } });
      expect(JSON.parse((res.content as Array<{ text: string }>)[0]!.text).value).toBe("team-secret-ok");

      // Write tool is still blocked with 403 until /admin write switches are turned on!
      let writeErr: unknown;
      try {
        await teamClient.callTool({ name: "cloud_publish", arguments: { title: "nope" } });
      } catch (e) {
        writeErr = e;
      }
      expect(writeErr).toBeInstanceOf(StreamableHTTPError);
      expect((writeErr as StreamableHTTPError).code).toBe(403);
      await transport.terminateSession();
      await transport.close();
    }

    // Revoking the Team secret endpoint in /admin immediately turns it into 404
    const teamEpId = /action="\/admin\/team-revoke"[\s\S]*?name="id" value="([^"]+)"/.exec(dash.html)?.[1];
    expect(teamEpId).toBeTruthy();
    const revokeTeamRes = await h.gatewayFetch(`${PUBLIC_ORIGIN}/admin/team-revoke`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: sessionCookie, origin: PUBLIC_ORIGIN },
      body: new URLSearchParams({ csrf: dash.csrf, id: teamEpId! }),
    });
    expect(revokeTeamRes.status).toBe(303);
    expect((await h.gatewayFetch(secretUrlPath, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "g", version: "1" } } }),
    })).status).toBe(404);

    // 3. Gemini Team OAuth 2.0 Mode on single-domain scoped route (/mcp/paper/oauth/*) without PKCE or resource + Accept: application/json normalization
    const basicStatic = `Basic ${Buffer.from("gemini-static-client:gemini-static-secret").toString("base64")}`;

    // 3a. client_credentials without resource param on /mcp/paper/oauth/token
    const ccRes = await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/paper/oauth/token`, {
      method: "POST",
      headers: { authorization: basicStatic, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "client_credentials" }),
    });
    expect(ccRes.status).toBe(200);
    const ccToken = (await ccRes.json() as { access_token: string; refresh_token?: string });
    expect(ccToken.refresh_token).toBeUndefined();

    // Send POST /mcp/paper with Accept: application/json ONLY (no text/event-stream) -> gateway normalizes Accept instead of 406!
    const initOnlyJsonAccept = await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/paper`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${ccToken.access_token}`,
        "content-type": "application/json",
        accept: "application/json",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "gemini-team-oauth2", version: "1.0" } },
      }),
    });
    expect(initOnlyJsonAccept.status).toBe(200);
    const paperSid = initOnlyJsonAccept.headers.get("mcp-session-id")!;
    expect(paperSid).toBeTruthy();
    await initOnlyJsonAccept.text();
    expect((await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/paper`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${ccToken.access_token}`, "mcp-session-id": paperSid },
    })).status).toBe(200);

    // Token issued via /mcp/paper/oauth/token is strictly rejected on /mcp/workspace (401)
    expect((await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/workspace`, {
      method: "POST",
      headers: { authorization: `Bearer ${ccToken.access_token}`, "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "g", version: "1" } } }),
    })).status).toBe(401);

    // 3b. Non-PKCE authorization_code without resource param on /mcp/paper/oauth/authorize + /mcp/paper/oauth/token
    const auth2Url = new URL(`${PUBLIC_ORIGIN}/mcp/paper/oauth/authorize`);
    auth2Url.search = new URLSearchParams({
      client_id: "gemini-static-client",
      redirect_uri: GEMINI_REDIRECT_URI,
      response_type: "code",
      state: "oauth2-no-pkce",
    }).toString();
    const getAuth2 = await h.gatewayFetch(auth2Url.href);
    expect(getAuth2.status).toBe(200);
    const oauth2Cookie = assertHostSecureCookie(getAuth2, "__Host-hub-oauth", "Lax");
    const auth2Html = await getAuth2.text();
    expect(auth2Html).toContain('action="/mcp/paper/oauth/authorize"');
    const auth2Csrf = /name="csrf" value="([^"]+)"/.exec(auth2Html)![1]!;

    // Cross-origin POST to /mcp/paper/oauth/authorize is blocked by privatePage check (403)
    expect((await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/paper/oauth/authorize`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: oauth2Cookie, origin: ALLOWED_WEB_ORIGIN },
      body: new URLSearchParams({ csrf: auth2Csrf, password: ADMIN_PASSWORD, decision: "approve" }),
    })).status).toBe(403);

    const postAuth2 = await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/paper/oauth/authorize`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: oauth2Cookie, origin: PUBLIC_ORIGIN },
      body: new URLSearchParams({ csrf: auth2Csrf, password: ADMIN_PASSWORD, decision: "approve" }),
    });
    expect(postAuth2.status).toBe(302);
    const auth2Code = new URL(postAuth2.headers.get("location")!).searchParams.get("code")!;

    const tok2Res = await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/paper/oauth/token`, {
      method: "POST",
      headers: { authorization: basicStatic, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: auth2Code,
        redirect_uri: GEMINI_REDIRECT_URI,
      }),
    });
    expect(tok2Res.status).toBe(200);
    const tok2 = await tok2Res.json() as { access_token: string; refresh_token: string };
    expect(tok2.access_token).toBeTruthy();
    expect(tok2.refresh_token).toBeTruthy();

    const transport2 = new StreamableHTTPClientTransport(new URL(`${PUBLIC_ORIGIN}/mcp/paper`), {
      fetch: h.gatewayFetch,
      requestInit: { headers: { authorization: `Bearer ${tok2.access_token}` } },
    });
    const client2 = new Client({ name: "gemini-team-3lo", version: "1.0.0" });
    await client2.connect(transport2);
    const echo2 = await client2.callTool({ name: "echo", arguments: { value: "oauth2-3lo-ok" } });
    expect(JSON.parse((echo2.content as Array<{ text: string }>)[0]!.text).value).toBe("oauth2-3lo-ok");
    await transport2.terminateSession();
    await transport2.close();
  }, 30_000);

  test("probes live tools across Bridge stdio, Cloud Streamable HTTP and Legacy SSE from /admin without leaking upstream sessions", async () => {
    const h = createE2EHarness();

    const loginGet = await h.gatewayFetch(`${PUBLIC_ORIGIN}/admin`);
    const csrfCookie = assertHostSecureCookie(loginGet, "__Host-hub-admin-csrf", "Strict");
    const loginCsrf = /name="csrf" value="([^"]+)"/.exec(await loginGet.text())![1]!;
    const loginPost = await h.gatewayFetch(`${PUBLIC_ORIGIN}/admin/login`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: csrfCookie, origin: PUBLIC_ORIGIN },
      body: new URLSearchParams({ csrf: loginCsrf, password: ADMIN_PASSWORD }),
    });
    expect(loginPost.status).toBe(303);
    const sessionCookie = assertHostSecureCookie(loginPost, "__Host-hub-admin", "Strict");

    const dash0 = await (await h.gatewayFetch(`${PUBLIC_ORIGIN}/admin`, { headers: { cookie: sessionCookie } })).text();
    const adminCsrf = /name="csrf" value="([^"]+)"/.exec(dash0)![1]!;

    // Probe all 3 configured servers concurrently (paper: bridge stdio, cloud: streamable-http, legacy: sse)
    const probeAllRes = await h.gatewayFetch(`${PUBLIC_ORIGIN}/admin/probe`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: sessionCookie, origin: PUBLIC_ORIGIN },
      body: new URLSearchParams({ csrf: adminCsrf, slug: "*" }),
    });
    expect(probeAllRes.status).toBe(303);

    // Temporary probe sessions on Cloud HTTP upstream are immediately DELETEd (zero leaked sessions)
    expect(h.cloud.activeSessionCount()).toBe(0);

    const dash1 = await (await h.gatewayFetch(`${PUBLIC_ORIGIN}/admin`, { headers: { cookie: sessionCookie } })).text();
    expect(dash1).toContain("已完成 3 个服务的工具探测（成功 3 个，2 个服务存在白名单差异）");
    // paper (stdio) has ["echo"] in allowedTools and ["echo"] upstream -> synced
    expect(dash1).toContain("已与上游同步（共 1 个工具");
    // cloud has ["search", "publish"] in allowedTools and ["search", "publish", "internal_secret"] upstream -> + internal_secret
    expect(dash1).toContain("+ internal_secret");
    // legacy has ["lookup"] in allowedTools and ["lookup", "unlisted"] upstream -> + unlisted
    expect(dash1).toContain("+ unlisted");

    // Hot-reload servers.json: add "unlisted" to legacy.allowedTools and add a non-existent "ghost_tool" to paper.allowedTools
    const nextReg: Registry = structuredClone(h.initialRegistry);
    nextReg.servers.legacy!.allowedTools = ["lookup", "unlisted"];
    nextReg.servers.paper!.allowedTools = ["echo", "ghost_tool"];
    h.writeRegistryAtomic(nextReg);

    const dash2 = await (await h.gatewayFetch(`${PUBLIC_ORIGIN}/admin`, { headers: { cookie: sessionCookie } })).text();
    expect(dash2).toContain("已与上游同步（共 2 个工具");
    expect(dash2).toContain("ghost_tool · 上游已移除");
  }, 30_000);
});
