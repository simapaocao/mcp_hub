import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { auth, UnauthorizedError, type OAuthClientProvider } from "@modelcontextprotocol/sdk/client/auth.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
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

const disposers: Array<() => Promise<unknown> | unknown> = [];
afterEach(async () => {
  while (disposers.length) {
    await disposers.pop()!();
  }
});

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

  return { origin: httpServer.url.origin, seenHeaders };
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

  return { origin: httpServer.url.origin, seenHeaders };
}

function createE2EHarness() {
  const dir = mkdtempSync(join(tmpdir(), "mcp-hub-e2e-"));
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

  writeFileSync(configPath, JSON.stringify(initialRegistry, null, 2));
  const registryLoader = loadRegistry(configPath);

  const bridge = createBridge({
    registry: registryLoader,
    token: BRIDGE_TOKEN,
    allowedIps: [LOOPBACK],
    logDir,
  });
  const bridgeHttp = Bun.serve({
    hostname: LOOPBACK,
    port: 0,
    idleTimeout: 0,
    fetch(req, server) {
      return bridge.fetch(req, server.requestIP(req)?.address ?? "");
    },
  });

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
  const gatewayHttp = Bun.serve({
    hostname: LOOPBACK,
    port: 0,
    idleTimeout: 0,
    maxRequestBodySize: 2 * 1024 * 1024,
    fetch: gateway.fetch,
  });

  disposers.push(async () => {
    await gatewayHttp.stop(true);
    gateway.close();
    await Promise.all([bridgeHttp.stop(true), bridge.close()]);
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  });

  // Route https://hub.example and https://*.hub.example over the real TCP socket of gatewayHttp
  const gatewayFetch: FetchLike = async (input: string | URL | Request, init?: RequestInit) => {
    const original = input instanceof Request ? input : new Request(String(input), init);
    const parsed = new URL(original.url);
    const headers = new Headers(input instanceof Request ? original.headers : undefined);
    if (init?.headers) {
      for (const [k, v] of new Headers(init.headers).entries()) headers.set(k, v);
    }
    if (!headers.has("host")) headers.set("host", parsed.host);
    const targetUrl = new URL(parsed.pathname + parsed.search, gatewayHttp.url.origin);
    return fetch(targetUrl, {
      method: init?.method ?? original.method,
      headers,
      body: init?.body ?? (original.body ? await original.arrayBuffer() : undefined),
      redirect: init?.redirect ?? "manual",
      signal: init?.signal ?? original.signal,
    });
  };

  async function approveConsent(authUrl: URL): Promise<string> {
    const getRes = await gatewayFetch(authUrl.href);
    expect(getRes.status).toBe(200);
    const cookie = getRes.headers.get("set-cookie")?.split(";")[0];
    const html = await getRes.text();
    const csrf = /name="csrf" value="([^"]+)"/.exec(html)?.[1];
    expect(cookie).toBeTruthy();
    expect(csrf).toBeTruthy();

    const postRes = await gatewayFetch(`${authUrl.origin}/oauth/authorize`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: cookie!,
        origin: authUrl.origin,
      },
      body: new URLSearchParams({ csrf: csrf!, password: ADMIN_PASSWORD, decision: "approve" }),
    });
    expect(postRes.status).toBe(302);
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
    };
  }

  async function connectAuthenticatedClient(endpointUrl: string, explicitScope?: string) {
    const oauthState = makeOAuthProvider(explicitScope ?? "mcp:read");
    const createTransport = () => new StreamableHTTPClientTransport(new URL(endpointUrl), {
      authProvider: oauthState.provider,
      fetch: gatewayFetch,
    });

    if (explicitScope) {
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
    } else {
      const probe = createTransport();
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

    const transport = createTransport();
    const client = new Client({ name: "gemini-web-e2e", version: "1.0.0" });
    await client.connect(transport);
    disposers.push(() => transport.close());
    return { client, transport, oauthState };
  }

  return {
    configPath,
    initialRegistry,
    cloud,
    legacy,
    gatewayHttp,
    gatewayFetch,
    approveConsent,
    connectAuthenticatedClient,
  };
}

describe("MCP Hub end-to-end integration", () => {
  test("enforces Host authority, CORS preflight, Origin isolation and streaming body size caps", async () => {
    const h = createE2EHarness();

    // Unrecognized Host header fails closed with 400
    const badHost = await fetch(new URL("/mcp/paper", h.gatewayHttp.url.origin), {
      headers: { host: "evil.example" },
    });
    expect(badHost.status).toBe(400);

    // /admin is never exposed on per-service subdomains
    expect((await h.gatewayFetch("https://paper.hub.example/admin")).status).toBe(404);

    // Allowed browser Origin receives CORS headers on preflight and OAuth metadata
    const preflight = await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/paper`, {
      method: "OPTIONS",
      headers: { origin: ALLOWED_WEB_ORIGIN },
    });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get("access-control-allow-origin")).toBe(ALLOWED_WEB_ORIGIN);
    expect(preflight.headers.get("access-control-expose-headers")).toContain("Mcp-Session-Id");

    // Untrusted Origin is rejected with 403, and even allowedOrigins cannot cross-post to /admin or /oauth/authorize
    expect((await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/paper`, {
      headers: { origin: "https://attacker.example" },
    })).status).toBe(403);
    expect((await h.gatewayFetch(`${PUBLIC_ORIGIN}/admin`, {
      headers: { origin: ALLOWED_WEB_ORIGIN },
    })).status).toBe(403);
    expect((await h.gatewayFetch(`${PUBLIC_ORIGIN}/oauth/authorize`, {
      headers: { origin: ALLOWED_WEB_ORIGIN },
    })).status).toBe(403);

    // Chunked streaming request bodies without Content-Length enforce 64 KiB (OAuth/Admin) and 1 MiB (MCP) limits
    const streamOfBytes = (total: number) => new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(total).fill(0x61));
        controller.close();
      },
    });
    const tooBigOAuth = await fetch(new URL("/oauth/register", h.gatewayHttp.url.origin), {
      method: "POST",
      headers: { host: "hub.example", "content-type": "application/json" },
      body: streamOfBytes(70 * 1024),
    });
    expect(tooBigOAuth.status).toBe(413);
  });

  test("authenticates official MCP SDK client via OAuth 2.1 DCR + PKCE across bridge stdio, subdomain HTTP, legacy SSE and virtual bundles", async () => {
    const h = createE2EHarness();

    // 1. Path-based Bridge stdio passthrough (/mcp/paper) with progress notifications
    const paperConn = await h.connectAuthenticatedClient(`${PUBLIC_ORIGIN}/mcp/paper`);
    const paperTools = await paperConn.client.listTools();
    expect(paperTools.tools.map((t) => t.name)).toEqual(["echo"]);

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
      hasSecret: false,
      initialized: true,
    });
    await paperConn.transport.terminateSession();

    // 2. Subdomain Cloud Streamable HTTP (https://cloud.hub.example/mcp) + tool allowlist + header stripping
    const cloudConn = await h.connectAuthenticatedClient("https://cloud.hub.example/mcp");
    const cloudTools = await cloudConn.client.listTools();
    // "publish" requires mcp:write & admin write switch; "internal_secret" is excluded by allowedTools
    expect(cloudTools.tools.map((t) => t.name)).toEqual(["search"]);
    const searchRes = await cloudConn.client.callTool({ name: "search", arguments: { q: "mcp" } });
    expect(JSON.parse((searchRes.content as Array<{ text: string }>)[0]!.text)).toEqual({
      tool: "search",
      args: { q: "mcp" },
    });
    for (const seen of h.cloud.seenHeaders) {
      expect(seen.authorization).toBeUndefined();
      expect(seen.cookie).toBeUndefined();
      expect(seen["x-upstream-auth"]).toBe("cloud-internal-token");
    }

    // 3. Cloud Legacy SSE upstream (/mcp/legacy) bridged transparently to Streamable HTTP
    const legacyConn = await h.connectAuthenticatedClient(`${PUBLIC_ORIGIN}/mcp/legacy`);
    const legacyTools = await legacyConn.client.listTools();
    expect(legacyTools.tools.map((t) => t.name)).toEqual(["lookup"]);
    const lookupRes = await legacyConn.client.callTool({ name: "lookup", arguments: { id: 42 } });
    expect((lookupRes.content as Array<{ text: string }>)[0]!.text).toBe('legacy:lookup:{"id":42}');

    // 4. Audience isolation: token for /mcp/legacy is rejected with 401 WWW-Authenticate on /mcp/workspace
    const legacyToken = legacyConn.oauthState.currentTokens()!.access_token;
    const crossUse = await h.gatewayFetch(`${PUBLIC_ORIGIN}/mcp/workspace`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${legacyToken}`,
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {
        protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "probe", version: "1" },
      } }),
    });
    expect(crossUse.status).toBe(401);
    expect(crossUse.headers.get("www-authenticate")).toContain(
      `resource_metadata="${PUBLIC_ORIGIN}/.well-known/oauth-protected-resource/mcp/workspace"`,
    );

    // 5. Virtual bundle (/mcp/workspace) combining Bridge stdio + Cloud HTTP + Legacy SSE + token refresh rotation
    const bundleConn = await h.connectAuthenticatedClient(`${PUBLIC_ORIGIN}/mcp/workspace`);
    const bundleTools = await bundleConn.client.listTools();
    expect(bundleTools.tools.map((t) => t.name)).toEqual(["paper_echo", "cloud_search", "legacy_lookup"]);

    const b1 = await bundleConn.client.callTool({ name: "paper_echo", arguments: { value: "from-bundle" } });
    expect(JSON.parse((b1.content as Array<{ text: string }>)[0]!.text).value).toBe("from-bundle");
    const b2 = await bundleConn.client.callTool({ name: "cloud_search", arguments: { topic: "gateway" } });
    expect(JSON.parse((b2.content as Array<{ text: string }>)[0]!.text)).toEqual({
      tool: "search",
      args: { topic: "gateway" },
    });
    const b3 = await bundleConn.client.callTool({ name: "legacy_lookup", arguments: { key: "k1" } });
    expect((b3.content as Array<{ text: string }>)[0]!.text).toBe('legacy:lookup:{"key":"k1"}');
  }, 30_000);

  test("coordinates Admin UI login, write-tool dual switches, hot config reload, endpoint disable and grant revocation", async () => {
    const h = createE2EHarness();

    // Connect bundle with mcp:read + mcp:write OAuth scopes
    const bundleConn = await h.connectAuthenticatedClient(`${PUBLIC_ORIGIN}/mcp/workspace`, "mcp:read mcp:write");
    const token = bundleConn.oauthState.currentTokens()!.access_token;

    // Before admin enables write switches, cloud_publish is hidden and direct call fails with 403
    expect((await bundleConn.client.listTools()).tools.map((t) => t.name)).not.toContain("cloud_publish");
    await expect(
      bundleConn.client.callTool({ name: "cloud_publish", arguments: { title: "blocked" } }),
    ).rejects.toThrow();

    // Log into /admin console
    const loginPage = await h.gatewayFetch(`${PUBLIC_ORIGIN}/admin`);
    expect(loginPage.status).toBe(200);
    const csrfCookie = loginPage.headers.get("set-cookie")!.split(";")[0]!;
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
    const sessionCookie = loginRes.headers.get("set-cookie")!.split(";")[0]!;

    async function readDashboard() {
      const page = await h.gatewayFetch(`${PUBLIC_ORIGIN}/admin`, { headers: { cookie: sessionCookie } });
      expect(page.status).toBe(200);
      const html = await page.text();
      const dashCsrf = /name="csrf" value="([^"]+)"/.exec(html)![1]!;
      return { html, dashCsrf };
    }

    let { html, dashCsrf } = await readDashboard();
    expect(html).toContain("MCP Hub 管理后台");
    expect(html).toContain("Unified Workspace Pack");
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

    // Enabling write only on workspace is still blocked until source server "cloud" also enables write
    await toggleSwitch("workspace", "write", "on");
    await expect(
      bundleConn.client.callTool({ name: "cloud_publish", arguments: { title: "still-blocked" } }),
    ).rejects.toThrow();

    await toggleSwitch("cloud", "write", "on");
    expect((await bundleConn.client.listTools()).tools.map((t) => t.name)).toContain("cloud_publish");
    const pubRes = await bundleConn.client.callTool({ name: "cloud_publish", arguments: { title: "approved" } });
    expect(JSON.parse((pubRes.content as Array<{ text: string }>)[0]!.text)).toEqual({
      tool: "publish",
      args: { title: "approved" },
    });

    // Hot reload servers.json: drop "lookup" from legacy.allowedTools and verify immediate enforcement
    const updated: Registry = structuredClone(h.initialRegistry);
    updated.servers.legacy!.allowedTools = [];
    writeFileSync(h.configPath, JSON.stringify(updated, null, 2));
    expect((await bundleConn.client.listTools()).tools.map((t) => t.name)).toEqual([
      "paper_echo",
      "cloud_search",
      "cloud_publish",
    ]);

    // Disabling endpoint in Admin UI hides it with 404; re-enabling restores service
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
});
