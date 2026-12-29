import { afterEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { auth, UnauthorizedError, type OAuthClientProvider } from "@modelcontextprotocol/sdk/client/auth.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport, StreamableHTTPError } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import type { OAuthClientInformationMixed, OAuthClientMetadata, OAuthTokens } from "@modelcontextprotocol/sdk/shared/auth.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { CallToolRequestSchema, LATEST_PROTOCOL_VERSION, ListToolsRequestSchema, type JSONRPCMessage } from "@modelcontextprotocol/sdk/types.js";
import { createBridge } from "../src/bridge/bridge-server";
import { createEndpointProbe } from "../src/gateway/endpoint-probe";
import { createGateway } from "../src/gateway/server";
import { loadRegistry } from "../src/shared/config";
import type { Registry } from "../src/shared/types";

const LOOPBACK = ["127", "0", "0", "1"].join(".");
const PUBLIC_ORIGIN = "https://hub.example";
const ALLOWED_WEB_ORIGIN = "https://gemini.google.com";
const GEMINI_REDIRECT_URI = "https://gemini.google.com/oauth/callback";
const ADMIN_PASSWORD = "e2e-strong-admin-password";
const BRIDGE_TOKEN = "e2e-shared-bridge-secret";

const FLAT_ORIGIN = "https://mcp.hub.example";
// The sibling and legacy hostnames require different wildcard depths. Keep both PEMs in memory.
const certGen = Bun.spawnSync([
  "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
  "-nodes", "-keyout", "-", "-out", "-", "-days", "1",
  "-subj", "/CN=hub.example", "-addext", "subjectAltName=DNS:hub.example,DNS:*.hub.example,DNS:*.mcp.hub.example",
]);
const pem = certGen.stdout.toString();
const TLS_KEY = pem.match(/-----BEGIN (?:EC )?PRIVATE KEY-----[\s\S]+?-----END (?:EC )?PRIVATE KEY-----/)?.[0];
const TLS_CERT = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/)?.[0];
if (certGen.exitCode !== 0 || !TLS_KEY || !TLS_CERT) {
  throw new Error("Failed to generate isolated test TLS certificate");
}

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

function startCloudStreamableUpstream(catalog?: readonly string[]) {
  const seenHeaders: Record<string, string>[] = [];
  let toolCalls = 0;
  const sessions = new Map<string, { server: Server; transport: WebStandardStreamableHTTPServerTransport }>();

  function buildSession() {
    const id = crypto.randomUUID();
    const mcp = new Server(
      { name: "cloud-docs", version: "1.0.0" },
      { capabilities: { tools: {} } },
    );
    mcp.setRequestHandler(ListToolsRequestSchema, () => ({
      tools: catalog ? catalog.map(name => ({ name, inputSchema: { type: "object" as const } })) : [
        { name: "search", description: "Search docs", inputSchema: { type: "object" } },
        { name: "publish", description: "Publish doc", inputSchema: { type: "object" } },
        { name: "internal_secret", description: "Hidden tool", inputSchema: { type: "object" } },
      ],
    }));
    mcp.setRequestHandler(CallToolRequestSchema, ({ params }) => {
      toolCalls++;
      return { content: [{ type: "text", text: JSON.stringify({ tool: params.name, args: params.arguments ?? {} }) }] };
    });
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

  return { origin: httpServer.url.origin, seenHeaders, activeSessionCount: () => sessions.size, toolCalls: () => toolCalls };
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

function createE2EHarness(redirectUri = GEMINI_REDIRECT_URI, readOnlyMetadata?: URL, publicOrigin = PUBLIC_ORIGIN) {
  const dir = mkdtempSync(join(tmpdir(), "mcp-hub-e2e-"));
  disposers.push(() => rmSync(dir, { recursive: true, force: true, maxRetries: 3 }));

  const configPath = join(dir, "servers.json");
  const dbPath = ":memory:";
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

  writeRegistryAtomic(publicOrigin === FLAT_ORIGIN ? { servers: {}, bundles: {} } : initialRegistry);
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

  const probeResponses: { host: string; result: string; anonymous: boolean }[] = [];
  const probe = createEndpointProbe(async req => {
    const res = await gatewayFetch(req);
    const { pathname } = new URL(req.url);
    const stage = pathname === "/.well-known/oauth-authorization-server" ? "as" :
      pathname === "/.well-known/oauth-protected-resource" ? "root" :
      pathname.startsWith("/.well-known/oauth-protected-resource/") ? "prm" :
      pathname.includes("/s/") ? "team" : "oauth";
    probeResponses.push({
      host: req.headers.get("host") ?? "",
      result: `${req.method} ${stage} ${res.status}`,
      anonymous: !req.headers.has("authorization") && !req.headers.has("cookie"),
    });
    // Hide the loopback transport URL without changing any gateway response data.
    return new Response(res.body, res);
  });
  const gateway = createGateway({
    publicOrigin,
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
  }, probe);
  disposers.push(() => gateway.close());

  const gatewayHttps = Bun.serve({
    hostname: LOOPBACK,
    port: 0,
    idleTimeout: 0,
    maxRequestBodySize: 2 * 1024 * 1024,
    tls: { key: TLS_KEY, cert: TLS_CERT },
    async fetch(req) {
      const response = await gateway.fetch(req);
      if (readOnlyMetadata && req.headers.get("host") === readOnlyMetadata.host &&
          new URL(req.url).pathname === readOnlyMetadata.pathname && response.ok) {
        const data = await response.json() as Record<string, unknown>;
        return Response.json({ ...data, scopes_supported: ["mcp:read"] });
      }
      return response;
    },
  });
  disposers.push(() => gatewayHttps.stop(true));

  // Route https://hub.example and https://*.hub.example over REAL TLS to gatewayHttps
  const gatewayFetch = async (input: string | URL | Request, init?: RequestInit) => {
    const original = input instanceof Request ? input : new Request(String(input), init);
    const parsed = new URL(original.url);
    if (parsed.protocol !== "https:") {
      throw new Error("Expected HTTPS in E2E harness");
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
      tls: { ca: TLS_CERT, rejectUnauthorized: true, serverName: parsed.hostname },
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
    expect(location.origin + location.pathname).toBe(redirectUri);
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
      redirect_uris: [redirectUri],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "client_secret_post",
      scope,
    };

    const provider: OAuthClientProvider = {
      get redirectUrl() {
        return redirectUri;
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
    publicOrigin,
    initialRegistry,
    writeRegistryAtomic,
    cloud,
    legacy,
    gatewayHttps,
    gatewayFetch,
    probeResponses,
    approveConsent,
    issueTokenOnly,
    connectAuthenticatedClient,
  };
}

type Harness = ReturnType<typeof createE2EHarness>;

// Use the rendered submit button (including formaction), hidden values and available options.
function adminForm(html: string, action: string, fields: Record<string, string>) {
  let formAction = "";
  let body: URLSearchParams;
  let select = "";
  let submitted: URLSearchParams | undefined;
  new HTMLRewriter()
    .on("form[method=post]", { element(el) {
      formAction = el.getAttribute("action") ?? "";
      body = new URLSearchParams();
    } })
    .on("form[method=post] input[name]:not([disabled])", { element(el) {
      const name = el.getAttribute("name")!;
      const value = el.getAttribute("value") ?? "";
      body.set(name, el.getAttribute("type") === "hidden" ? value : fields[name] ?? value);
    } })
    .on("form[method=post] select[name]", { element(el) { select = el.getAttribute("name")!; } })
    .on("form[method=post] select:not([disabled]) option:not([disabled])", { element(el) {
      const value = el.getAttribute("value")!;
      if (fields[select] === value || (fields[select] === undefined && (!body.has(select) || el.hasAttribute("selected")))) {
        body.set(select, value);
      }
    } })
    .on("form[method=post] button[type=submit]:not([disabled])", { element(el) {
      if ((el.getAttribute("formaction") ?? formAction) === action &&
          Object.entries(fields).every(([name, value]) => body.get(name) === value)) submitted = body;
    } })
    .transform(html);
  if (!submitted?.get("csrf")) throw new Error("Missing enabled admin form or CSRF field");
  return submitted;
}

async function loginAdmin(h: Harness) {
  const login = await h.gatewayFetch(`${h.publicOrigin}/admin`);
  expect(login.status).toBe(200);
  let cookie = assertHostSecureCookie(login, "__Host-hub-admin-csrf", "Strict");
  async function submit(action: string, body: URLSearchParams, status = 303) {
    const res = await h.gatewayFetch(h.publicOrigin + action, {
      method: "POST", headers: { cookie, origin: h.publicOrigin, "content-type": "application/x-www-form-urlencoded" }, body,
    });
    expect(res.status).toBe(status);
    if (status === 303) expect(res.headers.get("location") === "/admin").toBe(true);
    return res;
  }
  const action = "/admin/login";
  const res = await submit(action, adminForm(await login.text(), action, { password: ADMIN_PASSWORD }));
  cookie = assertHostSecureCookie(res, "__Host-hub-admin", "Strict");
  async function read() {
    const page = await h.gatewayFetch(`${h.publicOrigin}/admin`, { headers: { cookie } });
    expect(page.status).toBe(200);
    expect(page.headers.get("cache-control")?.includes("no-store")).toBe(true);
    return page.text();
  }
  async function toggle(slug: string, value: "on" | "off") {
    const action = "/admin/toggle";
    await submit(action, adminForm(await read(), action, { slug, switch: "write", value }));
  }
  return { read, submit, toggle, sessionCookie: cookie };
}

const NF_TOOLS = [
  "nf_list_instances", "nf_list_projects", "nf_list_sessions", "nf_get_session", "nf_create_session",
  "nf_send_message", "nf_interrupt_session", "nf_attention", "nf_session_ops", "nf_batch", "nf_control",
  "nf_env", "nf_catalog", "nf_git", "nf_files",
];
const NF_READ = ["nf_list_instances", "nf_list_projects", "nf_list_sessions", "nf_get_session", "nf_env"];

function isolatedCatalog(h: Harness, slug: string, all: string[], read: string[]) {
  const upstream = startCloudStreamableUpstream([...all, "not_allowlisted"]);
  const registry: Registry = {
    servers: {
      [slug]: {
        label: slug, location: "cloud", transport: "streamable-http", mode: "virtual",
        targetUrl: `${upstream.origin}/mcp`, allowedTools: all, writeTools: all.filter(name => !read.includes(name)),
      },
      cloud: { ...h.initialRegistry.servers.cloud!, headers: undefined },
    },
    bundles: {},
  };
  h.writeRegistryAtomic(registry);
  return { ...upstream, registry };
}

async function listCatalog(h: Harness, url: string, expected: string[], auth?: string | { bearer: string }, otherTeamUrls: string[] = []) {
  // SDK exceptions can include request URLs. Never print an address, grant or response body.
  const scope = typeof auth === "string" ? auth : undefined;
  const grant = scope ? await h.issueTokenOnly(url, scope).catch(() => {
    throw new Error("Isolated DCR authorization failed");
  }) : undefined;
  if (grant) {
    const authUrl = grant.pendingAuthUrl()!;
    const clientId = grant.currentClient()?.client_id;
    expect(!!clientId && authUrl.searchParams.get("client_id") === clientId).toBe(true);
    expect(authUrl.origin === new URL(url).origin).toBe(true);
    expect(authUrl.searchParams.get("resource") === url).toBe(true);
    expect(authUrl.searchParams.get("code_challenge_method") === "S256").toBe(true);
    expect(authUrl.searchParams.get("scope") === scope).toBe(true);
    expect(grant.currentTokens()?.scope === scope).toBe(true);
  }
  const transport = new StreamableHTTPClientTransport(new URL(url), {
    fetch: h.gatewayFetch, authProvider: grant?.provider,
    requestInit: typeof auth === "object" ? { headers: { authorization: `Bearer ${auth.bearer}` } } : undefined,
  });
  const client = new Client({ name: "isolated-catalog", version: "1" });
  let names: string[];
  let initialized: boolean;
  const foreignSessionStatuses: number[] = [];
  try {
    await client.connect(transport);
    initialized = !!transport.sessionId && !!client.getServerCapabilities()?.tools;
    for (const other of otherTeamUrls) {
      const foreign = await h.gatewayFetch(other, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json, text/event-stream", "mcp-session-id": transport.sessionId! },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
      });
      foreignSessionStatuses.push(foreign.status);
      await foreign.body?.cancel();
    }
    names = (await client.listTools()).tools.map(tool => tool.name);
    await transport.terminateSession();
  } catch {
    throw new Error(auth ? "OAuth catalog handshake or list failed" : "Team catalog handshake or list failed");
  } finally {
    await transport.close();
  }
  expect(initialized).toBe(true);
  expect(foreignSessionStatuses).toEqual(otherTeamUrls.map(() => 404));
  expect(names.length).toBe(expected.length);
  expect(names.every((name, index) => name === expected[index])).toBe(true);
  return grant?.currentTokens()?.access_token;
}

async function checkDiscovery(h: Harness, endpoint: string, writable: boolean) {
  const { origin, pathname } = new URL(endpoint);
  const subdomain = origin !== h.publicOrigin;
  const prm = `${origin}/.well-known/oauth-protected-resource`;
  const challenge = await h.gatewayFetch(endpoint, { method: "POST" });
  expect(challenge.status).toBe(401);
  const scope = "mcp:read mcp:write";
  expect(challenge.headers.get("www-authenticate") === `Bearer resource_metadata="${prm}${pathname}", scope="${scope}"`).toBe(true);
  for (const url of subdomain ? [prm, prm + pathname] : [prm + pathname]) {
    const response = await h.gatewayFetch(url);
    expect(response.status).toBe(200);
    const data = await response.json() as { resource: string; authorization_servers: string[] };
    expect(data.resource === endpoint && data.authorization_servers.length === 1 && data.authorization_servers[0] === origin).toBe(true);
  }
  for (const suffix of ["", pathname]) {
    const response = await h.gatewayFetch(`${origin}/.well-known/oauth-authorization-server${suffix}`);
    expect(response.status).toBe(200);
    const metadata = await response.json() as Record<string, unknown>;
    expect(metadata.issuer === origin && metadata.authorization_endpoint === `${origin}/oauth/authorize` &&
      metadata.registration_endpoint === `${origin}/oauth/register` && metadata.token_endpoint === `${origin}/oauth/token`).toBe(true);
    expect(Array.isArray(metadata.code_challenge_methods_supported) && metadata.code_challenge_methods_supported.includes("S256")).toBe(true);
  }
  expect((await h.gatewayFetch(endpoint, { headers: { host: "other.invalid" } })).status).toBe(400);
}

describe("MCP Hub end-to-end integration (real HTTPS TLS)", () => {
  for (const [publicOrigin, writable] of [
    [PUBLIC_ORIGIN, false], [PUBLIC_ORIGIN, true], [FLAT_ORIGIN, false], [FLAT_ORIGIN, true],
  ] as const) {
    const flat = publicOrigin === FLAT_ORIGIN;
    test(`NF readiness: ${flat ? "sibling" : "nested"} OAuth and Team endpoints list ${writable ? 15 : 5} tools`, async () => {
      const h = createE2EHarness(GEMINI_REDIRECT_URI, undefined, publicOrigin);
      const upstream = isolatedCatalog(h, "nf", NF_TOOLS, NF_READ);
      const base = new URL(publicOrigin);
      const legacy = `${base.protocol}//nf.${base.host}/mcp`;
      const existing = flat ? await listCatalog(h, legacy, NF_READ, "mcp:read") : undefined;
      const admin = await loginAdmin(h);
      const check = "/admin/endpoint-check";
      const create = "/admin/team-create";
      const initial = await admin.read();
      expect(adminForm(initial, "/admin/toggle", { slug: "nf", switch: "write" }).get("value") === "on").toBe(true);
      for (const action of [check, create]) {
        const invalid = adminForm(initial, action, { slug: "nf" });
        invalid.delete("csrf");
        await admin.submit(action, invalid, 403);
      }
      await admin.submit(create, adminForm(initial, create, { slug: "nf", access: "write" }));
      const denied = await admin.read();
      expect(denied.includes("写开关已关闭")).toBe(true);
      expect(denied.includes("/admin/team-revoke") || denied.includes("<code class=\"secret-url\">")).toBe(false);
      expect(h.probeResponses.length).toBe(0);
      if (writable) await admin.toggle("nf", "on");

      const expected = writable ? NF_TOOLS : NF_READ;
      const label = "NF <test> \"web\" & CLI";
      const fields = { slug: "nf", label, access: writable ? "write" : "read" };
      const selection = adminForm(await admin.read(), check, fields);
      expect(selection.get("access") === (writable ? "write" : "read")).toBe(true);
      await admin.submit(check, selection);
      const checked = await admin.read();
      expect(checked.includes(`发现 ${expected.length} 个可用工具`)).toBe(true);
      expect(checked.includes("/admin/team-revoke") || checked.includes("<code class=\"secret-url\">")).toBe(false);
      const endpoints = Array.from(checked.matchAll(/<code class="oauth-url">([^<]+)<\/code>/g), m => m[1]!);
      expect(endpoints.length).toBe(2);
      expect(endpoints[0] === (flat ? "https://mcp-nf.hub.example/mcp" : legacy)).toBe(true);
      expect(endpoints[1] === `${base.origin}/mcp/nf`).toBe(true);
      if (flat) {
        const report = /<section class="endpoint-report[^"]*"[\s\S]*?<\/section>/.exec(checked)?.[0];
        expect(report?.includes(legacy)).toBe(false);
        expect(checked.includes(legacy)).toBe(true);
      }
      const verifyProbes = () => {
        expect(h.probeResponses.length).toBe(9);
        expect(h.probeResponses.every(probe => probe.anonymous)).toBe(true);
        for (const endpoint of endpoints) {
          const { host } = new URL(endpoint);
          const responses = h.probeResponses.filter(probe => probe.host === host);
          const stages = ["GET as 200", "GET prm 200", "POST oauth 401", "POST team 404"];
          if (host !== base.host) stages.push("GET root 200");
          expect(responses.map(probe => probe.result).sort()).toEqual(stages.sort());
        }
        h.probeResponses.length = 0;
        expect(upstream.activeSessionCount()).toBe(0);
      };
      verifyProbes();
      const confirmed = adminForm(checked, create, {});
      expect(confirmed.get("slug") === "nf").toBe(true);
      expect(confirmed.get("access") === selection.get("access")).toBe(true);
      // HTMLRewriter returns raw attribute text, while a browser submits the decoded value.
      expect(confirmed.get("label") === Bun.escapeHTML(label)).toBe(true);
      confirmed.set("label", label);
      await admin.submit(create, confirmed);
      const generated = await admin.read();
      expect(generated.includes(Bun.escapeHTML(label)) && !generated.includes(label)).toBe(true);
      verifyProbes();
      const team = Array.from(generated.matchAll(/<code class="secret-url">([^<]+)<\/code>/g), m => m[1]!);
      expect(team.length).toBe(2);
      const secret = team[0]!.split("/").at(-1)!;
      expect(/^[A-Za-z0-9_-]{24,}$/.test(secret) && team.every((url, i) => url === `${endpoints[i]}/s/${secret}`)).toBe(true);
      const refreshed = await admin.read();
      expect(refreshed.includes(secret)).toBe(false);

      if (flat) {
        const headers = { authorization: `Bearer ${existing}` };
        for (const endpoint of endpoints) expect((await h.gatewayFetch(endpoint, { headers })).status).toBe(401);
        await listCatalog(h, legacy, NF_READ, { bearer: existing! });
        endpoints.push(legacy);
        team.push(`${legacy}/s/${secret}`);
      }
      for (const [i, endpoint] of endpoints.entries()) {
        await checkDiscovery(h, endpoint, writable);
        const token = await listCatalog(h, endpoint, expected, writable ? "mcp:read mcp:write" : "mcp:read");
        expect(!!token).toBe(true);
        const headers = { authorization: `Bearer ${token}` };
        for (const other of [...endpoints.filter(other => other !== endpoint), `${publicOrigin}/mcp/cloud`]) {
          expect((await h.gatewayFetch(other, { headers })).status).toBe(401);
        }
        if (writable) await listCatalog(h, endpoint, NF_READ, "mcp:read");
        await listCatalog(h, team[i]!, expected, undefined, team.filter((_, j) => j !== i));
        const wrong = team[i]!.replace(secret, crypto.randomUUID().replaceAll("-", ""));
        expect((await h.gatewayFetch(wrong)).status).toBe(404);
        expect((await admin.read()).includes(token!)).toBe(false);
      }
      const revoke = "/admin/team-revoke";
      await admin.submit(revoke, adminForm(refreshed, revoke, {}));
      for (const url of team) expect((await h.gatewayFetch(url)).status).toBe(404);
      expect(upstream.seenHeaders.every(headers => !headers.authorization && !headers.cookie && !JSON.stringify(headers).includes(secret))).toBe(true);
      expect(upstream.activeSessionCount()).toBe(0);
      expect(upstream.toolCalls()).toBe(0);
    }, 30_000);
  }

  test("NF readiness: a sibling hot-registers and disappears without restarting or disturbing an existing grant", async () => {
    const h = createE2EHarness(GEMINI_REDIRECT_URI, undefined, FLAT_ORIGIN);
    const nf = isolatedCatalog(h, "nf", NF_TOOLS, NF_READ);
    const previous = "https://nf.mcp.hub.example/mcp";
    const token = await listCatalog(h, previous, NF_READ, "mcp:read");
    const admin = await loginAdmin(h);
    const create = "/admin/team-create";
    await admin.submit(create, adminForm(await admin.read(), create, { slug: "nf", access: "read" }));
    const initial = /<code class="secret-url">([^<]+)<\/code>/.exec(await admin.read())?.[1];
    const legacyTeam = initial!.replace("mcp-nf.hub.example", "nf.mcp.hub.example");
    expect(legacyTeam.startsWith(`${previous}/s/`)).toBe(true);
    await listCatalog(h, legacyTeam, NF_READ);
    const slug = "test-" + crypto.randomUUID().slice(0, 8);
    const endpoint = `https://mcp-${slug}.hub.example/mcp`;
    expect((await h.gatewayFetch(endpoint)).status).toBe(404);
    const added = startCloudStreamableUpstream(["lookup", "not_allowlisted"]);
    const next = structuredClone(nf.registry);
    next.servers[slug] = {
      label: slug, location: "cloud", transport: "streamable-http", mode: "virtual",
      targetUrl: `${added.origin}/mcp`, allowedTools: ["lookup"],
    };
    h.writeRegistryAtomic(next);
    await checkDiscovery(h, endpoint, false);
    const check = "/admin/endpoint-check";
    await admin.submit(check, adminForm(await admin.read(), check, { slug, access: "read" }));
    const checked = await admin.read();
    const selected = /<code class="oauth-url">([^<]+)<\/code>/.exec(checked)?.[1];
    expect(selected === endpoint).toBe(true);
    const grant = await listCatalog(h, selected!, ["lookup"], "mcp:read");
    await admin.submit(create, adminForm(checked, create, {}));
    const team = /<code class="secret-url">([^<]+)<\/code>/.exec(await admin.read())?.[1];
    expect(team?.startsWith(`${endpoint}/s/`)).toBe(true);
    await listCatalog(h, team!, ["lookup"]);
    const headers = { authorization: `Bearer ${token}` };
    expect((await h.gatewayFetch(endpoint, { headers })).status).toBe(401);
    expect((await h.gatewayFetch(team!.replace(`mcp-${slug}.`, "mcp-nf."))).status).toBe(404);
    h.writeRegistryAtomic(nf.registry);
    expect((await h.gatewayFetch(endpoint, { headers: { authorization: `Bearer ${grant}` } })).status).toBe(404);
    expect((await h.gatewayFetch(team!)).status).toBe(404);
    await listCatalog(h, previous, NF_READ, { bearer: token! });
    await listCatalog(h, legacyTeam, NF_READ);
    await listCatalog(h, initial!, NF_READ);
    expect(added.toolCalls() + nf.toolCalls()).toBe(0);
  }, 30_000);

  for (const [subdomain, stage] of [[false, "prm"], [true, "root"], [true, "as"]] as const) {
    test(`NF readiness: read-only ${stage} metadata blocks only its own write route`, async () => {
      const base = new URL(PUBLIC_ORIGIN);
      const sub = `${base.protocol}//nf.${base.host}`;
      const prm = "/.well-known/oauth-protected-resource";
      const path = stage === "as" ? "/.well-known/oauth-authorization-server" : stage === "root" ? prm : `${prm}/mcp/nf`;
      const h = createE2EHarness(GEMINI_REDIRECT_URI, new URL(path, subdomain ? sub : base));
      const upstream = isolatedCatalog(h, "nf", NF_TOOLS, NF_READ);
      const admin = await loginAdmin(h);
      await admin.toggle("nf", "on");
      const action = "/admin/endpoint-check";
      for (const access of ["read", "write"]) {
        await admin.submit(action, adminForm(await admin.read(), action, { slug: "nf", access }));
        const page = await admin.read();
        const valid = subdomain ? `${PUBLIC_ORIGIN}/mcp/nf` : `${sub}/mcp`;
        const urls = Array.from(page.matchAll(/<code class="oauth-url">([^<]+)<\/code>/g), m => m[1]!);
        expect(urls.length).toBe(access === "write" ? 1 : 2);
        expect(urls.includes(valid)).toBe(true);
        expect(page.match(/class="status ok"/g)?.length).toBe(access === "write" ? 2 : 4);
        expect(page.includes("/admin/team-revoke")).toBe(false);
      }
      expect(upstream.toolCalls()).toBe(0);
    }, 30_000);
  }

  for (const [slug, total, readable] of [["nf-7791", 5, 0], ["mobile", 34, 3], ["xhs", 2, 2]] as const) {
    test(`NF readiness: ${slug} retains its own ${total}/${readable} catalog policy`, async () => {
      const h = createE2EHarness();
      const all = Array.from({ length: total }, (_, i) => `fixture_${i}`);
      const read = all.slice(0, readable);
      const upstream = isolatedCatalog(h, slug, all, read);
      const admin = await loginAdmin(h);
      const endpoint = `${PUBLIC_ORIGIN}/mcp/${slug}`;
      await listCatalog(h, endpoint, read, "mcp:read");
      await admin.toggle(slug, "on");
      await listCatalog(h, endpoint, all, "mcp:read mcp:write");
      await listCatalog(h, endpoint, read, "mcp:read");
      expect(upstream.toolCalls()).toBe(0);
      const flat = createE2EHarness(GEMINI_REDIRECT_URI, undefined, FLAT_ORIGIN);
      const other = isolatedCatalog(flat, slug, all, read);
      const sibling = `https://mcp-${slug}.hub.example/mcp`;
      await listCatalog(flat, sibling, read, "mcp:read");
      await (await loginAdmin(flat)).toggle(slug, "on");
      await listCatalog(flat, sibling, all, "mcp:read mcp:write");
      await listCatalog(flat, `${FLAT_ORIGIN}/mcp/${slug}`, read, "mcp:read");
      expect(other.toolCalls()).toBe(0);
    }, 30_000);
  }

  test("Gemini Google DCR discovers virtual mobile without reinitializing an unknown session", async () => {
    const h = createE2EHarness("https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-0123456789abcdef01234567");
    h.initialRegistry.servers.mobile = { ...h.initialRegistry.servers.paper!, mode: "virtual" };
    h.writeRegistryAtomic(h.initialRegistry);
    const endpoint = `${PUBLIC_ORIGIN}/mcp/mobile`;
    const state = await h.issueTokenOnly(endpoint, "mcp:read mcp:write");
    const discover = (url: string, token: string, sid?: string, version?: string) => h.gatewayFetch(url, {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`, "content-type": "application/json",
        ...(version && { "mcp-protocol-version": version }),
        ...(sid && { "mcp-session-id": sid }),
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    const token = state.currentTokens()!.access_token;
    const response = await discover(`${endpoint}?client=gemini`, token, "unknown", "2025-06-18");
    expect(response.status).toBe(200);
    const original = response.headers.get("mcp-session-id")!;
    expect(original).toBeTruthy();
    expect(original).not.toBe("unknown");
    expect(response.headers.get("mcp-protocol-version")).toBe("2025-06-18");
    expect(await response.json()).toMatchObject({ id: 1, result: { tools: [{ name: "echo" }] } });
    const reader = (await h.issueTokenOnly(endpoint)).currentTokens()!.access_token;
    const next = await discover(endpoint, reader, original, "2025-06-18");
    const assigned = next.headers.get("mcp-session-id")!;
    expect(next.status).toBe(200);
    expect(assigned).toBeTruthy();
    expect(assigned).not.toBe(original);
    expect((await discover(endpoint, reader, assigned)).status).toBe(200);
    expect((await discover(endpoint, reader, undefined, "unsupported")).status).toBe(400);
    expect((await discover(endpoint, reader, assigned, "2025-03-26")).status).toBe(400);
    expect((await discover(endpoint, "invalid", original)).status).toBe(401);
    const unbound = await discover(endpoint, reader);
    expect(unbound.status).toBe(200);
    expect(unbound.headers.get("mcp-protocol-version")).toBe(LATEST_PROTOCOL_VERSION);
    const fresh = unbound.headers.get("mcp-session-id")!;
    expect(fresh).toBeTruthy();
    expect([original, assigned]).not.toContain(fresh);
    for (const [sid, owner] of [[original, token], [assigned, reader], [fresh, reader]]) {
      expect((await h.gatewayFetch(endpoint, {
        method: "DELETE", headers: { authorization: `Bearer ${owner}`, "mcp-session-id": sid },
      })).status).toBe(200);
    }
    const sub = "https://mobile.hub.example/mcp";
    const subToken = (await h.issueTokenOnly(sub)).currentTokens()!.access_token;
    expect((await discover(sub, subToken, "unknown")).status).toBe(404);
  });

  test("Gemini query and client name cannot enable mobile discovery for an ordinary DCR", async () => {
    const h = createE2EHarness();
    h.initialRegistry.servers.mobile = { ...h.initialRegistry.servers.paper!, mode: "virtual" };
    h.writeRegistryAtomic(h.initialRegistry);
    const endpoint = `${PUBLIC_ORIGIN}/mcp/mobile`;
    const token = (await h.issueTokenOnly(endpoint)).currentTokens()!.access_token;
    for (const sid of [undefined, "unknown"]) {
      const response = await h.gatewayFetch(`${endpoint}?client=gemini`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`, "content-type": "application/json", "user-agent": "Gemini",
          ...(sid && { "mcp-session-id": sid }),
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      });
      expect(response.status).toBe(sid ? 404 : 400);
      expect(response.headers.has("mcp-session-id")).toBe(false);
    }
  });

  test("enforces Host authority, CORS preflight, Origin isolation, 64 KiB OAuth/Admin and 1 MiB MCP streaming body caps", async () => {
    const h = createE2EHarness();

    // Unrecognized Host header fails closed with 400 over real TLS
    const badHost = await fetch(`https://${LOOPBACK}:${h.gatewayHttps.port}/mcp/paper`, {
      headers: { host: "evil.example" },
      tls: { ca: TLS_CERT, rejectUnauthorized: true, serverName: "hub.example" },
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
      tls: { ca: TLS_CERT, rejectUnauthorized: true, serverName: "hub.example" },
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
      tls: { ca: TLS_CERT, rejectUnauthorized: true, serverName: "hub.example" },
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

    async function expectChallenge(endpoint: string, scope: string) {
      const { origin, pathname } = new URL(endpoint);
      const res = await h.gatewayFetch(endpoint);
      expect(res.status).toBe(401);
      expect(res.headers.get("www-authenticate")).toBe(
        `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource${pathname}", scope="${scope}"`,
      );
    }
    const cloudUrl = `${PUBLIC_ORIGIN}/mcp/cloud`;
    await expectChallenge(cloudUrl, "mcp:read mcp:write");

    // Enabling write only on workspace still strictly returns HTTP 403 until source server "cloud" also enables write
    await toggleSwitch("workspace", "write", "on");
    await expectWriteBlocked403("blocked-half");

    await toggleSwitch("cloud", "write", "on");
    await expectChallenge(cloudUrl, "mcp:read mcp:write");
    await expectChallenge(`${PUBLIC_ORIGIN}/mcp/workspace`, "mcp:read mcp:write");
    await expectChallenge("https://cloud.hub.example/mcp", "mcp:read mcp:write");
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

    // An open Gemini consent page must respect the live admin switch at approval time.
    const redirect_uri = "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-0123456789abcdef01234567";
    const dcr = await h.gatewayFetch(`${PUBLIC_ORIGIN}/oauth/register`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ redirect_uris: [GEMINI_REDIRECT_URI, redirect_uri], token_endpoint_auth_method: "client_secret_post" }),
    });
    expect(dcr.status).toBe(201);
    const { client_id } = await dcr.json() as { client_id: string };
    const qs = new URLSearchParams({
      client_id, redirect_uri, response_type: "code", resource: PUBLIC_ORIGIN,
      code_challenge_method: "S256", code_challenge: createHash("sha256").update("v".repeat(64)).digest("base64url"),
    });
    const consent = await h.gatewayFetch(`${PUBLIC_ORIGIN}/oauth/authorize?${qs}`);
    expect(consent.status).toBe(200);
    const cookie = assertHostSecureCookie(consent, "__Host-hub-oauth", "Lax");
    const csrf = /name="csrf" value="([^"]+)"/.exec(await consent.text())![1]!;
    const approve = () => h.gatewayFetch(`${PUBLIC_ORIGIN}/oauth/authorize`, {
      method: "POST", headers: { cookie, origin: PUBLIC_ORIGIN },
      body: new URLSearchParams({ csrf, password: ADMIN_PASSWORD, decision: "approve", slug: "workspace" }),
    });

    // Disabling endpoint in Admin UI hides it with 404; re-enabling restores 200
    await toggleSwitch("workspace", "enabled", "off");
    expect((await h.gatewayFetch(`${PUBLIC_ORIGIN}/.well-known/oauth-protected-resource/mcp/workspace`)).status).toBe(404);
    expect(await (await approve()).json()).toEqual({ error: "invalid_target" });
    await toggleSwitch("workspace", "enabled", "on");
    expect((await h.gatewayFetch(`${PUBLIC_ORIGIN}/.well-known/oauth-protected-resource/mcp/workspace`)).status).toBe(200);
    expect((await approve()).status).toBe(302);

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

    // The challenge is only a hint; explicitly read-only grants cannot use a write tool.
    const readOnly = await h.connectAuthenticatedClient(cloudUrl, "mcp:read");
    expect(readOnly.oauthState.currentTokens()!.scope).toBe("mcp:read");
    expect((await readOnly.client.listTools()).tools.map(t => t.name)).toEqual(["search"]);
    await expect(readOnly.client.callTool({ name: "publish", arguments: { title: "read-only" } })).rejects.toMatchObject({ code: 403 });
    await toggleSwitch("paper", "write", "on");
    await expectChallenge(`${PUBLIC_ORIGIN}/mcp/paper`, "mcp:read mcp:write");
    updated.servers.cloud!.allowedTools = ["search"];
    h.writeRegistryAtomic(updated);
    await expectChallenge(cloudUrl, "mcp:read mcp:write");
    h.writeRegistryAtomic(h.initialRegistry);
    await expectChallenge(cloudUrl, "mcp:read mcp:write");
    await toggleSwitch("cloud", "write", "off");
    await expectChallenge(cloudUrl, "mcp:read mcp:write");
  }, 30_000);

  test("supports Gemini Team secret-path unauthenticated endpoints, OAuth 2.0 client_credentials & non-PKCE scoped routes, and Accept header normalization", async () => {
    const h = createE2EHarness();

    // 1. Log into /admin and dynamically mint a Team secret-path endpoint for "workspace" bundle (write scope)
    const { sessionCookie, toggle } = await loginAdmin(h);
    await toggle("workspace", "on");
    await toggle("cloud", "on");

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
    expect(dash.html.includes("paper：")).toBe(false);
    expect(dash.html.includes("cloud：")).toBe(false);
    expect(dash.html.includes("legacy：")).toBe(false);
    expect(dash.html.includes("发现 4 个可用工具")).toBe(true);
    const pathSecretMatch = /https:\/\/hub\.example\/mcp\/workspace\/s\/([A-Za-z0-9_-]{24,})/.exec(dash.html);
    expect(pathSecretMatch).toBeTruthy();
    const secretUrlPath = pathSecretMatch![0];
    const secretToken = pathSecretMatch![1]!;
    const secretUrlSub = `https://workspace.hub.example/mcp/s/${secretToken}`;
    expect(dash.html.includes(secretUrlSub)).toBe(true);
    await toggle("cloud", "off");
    await toggle("workspace", "off");

    // Refreshing /admin never exposes the raw token again
    dash = await readDash();
    expect(dash.html.includes(secretToken)).toBe(false);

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
