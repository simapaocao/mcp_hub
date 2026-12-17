import { afterEach, expect, test } from "bun:test";
import { createProxy } from "../src/gateway/proxy-http";
import { forwardHttp } from "../src/shared/forward";
import type { GatewayOptions, ServerConfig } from "../src/shared/types";

const cleanup: (() => void)[] = [];
afterEach(() => {
  while (cleanup.length) cleanup.pop()!();
});

function listen(fetch: (req: Request) => Response | Promise<Response>) {
  const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch });
  cleanup.push(() => { void server.stop(true); });
  return server.url.origin;
}

function proxyFor(servers: Record<string, ServerConfig>, extra: Partial<GatewayOptions> = {}) {
  const proxy = createProxy({
    registry: () => ({ servers, bundles: {} }),
    publicOrigin: "https://gateway.invalid", adminPassword: "test", dbPath: ":memory:",
    ...extra,
  });
  cleanup.push(proxy.close);
  return proxy;
}

const http: ServerConfig = { location: "cloud", transport: "streamable-http", label: "Demo" };
const clientUrl = "https://gateway.invalid/mcp/demo?token=external";
const protocol = {
  accept: "application/json, text/event-stream",
  "content-type": "application/json",
  "mcp-session-id": "old-session",
  "mcp-protocol-version": "2025-06-18",
  "last-event-id": "event-42",
};
const headers = {
  ...protocol, authorization: "Bearer external", cookie: "login=external",
  "x-forwarded-for": "203.0.113.1", "x-api-key": "external",
};

test("cloud sends only the configured URL, credentials and MCP headers", async () => {
  const origin = listen(async req => Response.json({
    url: req.url, method: req.method, headers: Object.fromEntries(req.headers), body: await req.text(),
  }, { headers: { ...protocol, "mcp-session-id": "new-session", "set-cookie": "login=internal" } }));
  const targetUrl = origin + "/fixed?key=registered";
  const configured = { authorization: "Bearer service", "x-api-key": "configured" };
  const proxy = proxyFor({ demo: { ...http, targetUrl, headers: configured } });
  const body = JSON.stringify({ id: 5, jsonrpc: "2.0", method: "tools/list" });
  const res = await proxy.forward("demo", new Request(clientUrl, { method: "POST", headers, body }));
  expect(res.status).toBe(200);
  const seen = await res.json();
  expect(seen).toMatchObject({ url: targetUrl, method: "POST", headers: { ...protocol, ...configured }, body });
  expect(JSON.stringify(seen)).not.toContain("external");
  expect(seen.headers["x-forwarded-for"]).toBeUndefined();
  expect(Object.fromEntries(res.headers)).toMatchObject({ ...protocol, "mcp-session-id": "new-session" });
  expect(res.headers.has("set-cookie")).toBeFalse();
});

test("bridge uses the slug and internal bearer; the next hop drops that bearer", async () => {
  let atBridge: Record<string, string> = {};
  let bridgePath = "";
  const upstream = listen(async req => Response.json({ headers: Object.fromEntries(req.headers), body: await req.text() }));
  const bridgeUrl = listen(req => {
    atBridge = Object.fromEntries(req.headers);
    bridgePath = req.url;
    return forwardHttp(req, upstream + "/local");
  });
  const proxy = proxyFor({ demo: {
    ...http, location: "bridge", targetUrl: upstream + "/never", headers: { "x-api-key": "local-only" },
  } }, { bridgeUrl: bridgeUrl + "/", bridgeToken: "private" });
  const res = await proxy.forward("demo", new Request(clientUrl, { method: "POST", body: "{}", headers }));
  expect(bridgePath).toBe(bridgeUrl + "/mcp/demo");
  expect(atBridge).toMatchObject({ ...protocol, authorization: "Bearer private" });
  expect(atBridge.cookie).toBeUndefined();
  expect(atBridge["x-api-key"]).toBeUndefined();
  const seen = await res.json();
  expect(seen).toMatchObject({ body: "{}", headers: protocol });
  expect(seen.headers.authorization).toBeUndefined();
  expect(seen.headers.cookie).toBeUndefined();
});

test("preserves 202, expired session 404, method 405 and no-body 204", async () => {
  const origin = listen(req => {
    if (req.method === "POST") return new Response(null, { status: 202 });
    if (req.method === "GET") return new Response("POST only", { status: 405, headers: { Allow: "POST" } });
    if (req.headers.get("mcp-session-id") === "old-session") return new Response("Session not found", { status: 404 });
    return new Response(null, { status: 204 });
  });
  const proxy = proxyFor({ demo: { ...http, targetUrl: origin } });
  for (const [method, status, text] of [
    ["POST", 202, ""], ["GET", 405, "POST only"], ["DELETE", 404, "Session not found"], ["DELETE", 204, ""],
  ] as const) {
    const res = await proxy.forward("demo", new Request(clientUrl, { method, headers: status === 204 ? {} : headers }));
    expect(res.status).toBe(status);
    expect(await res.text()).toBe(text);
    if (status === 405) expect(res.headers.get("allow")).toBe("POST");
    if (status === 204) expect(res.body).toBeNull();
  }
});

test("never follows or publishes an upstream redirect", async () => {
  let redirected = false;
  const dest = listen(() => { redirected = true; return new Response(); });
  const origin = listen(() => Response.redirect(dest + "/secret", 307));
  const proxy = proxyFor({ demo: { ...http, targetUrl: origin, headers: { "x-api-key": "private" } } });
  const res = await proxy.forward("demo", new Request(clientUrl, { headers }));
  expect(res.status).toBe(307);
  expect(res.headers.has("location")).toBeFalse();
  await res.body?.cancel();
  expect(redirected).toBeFalse();
});

test("an offline bridge fails quickly without blocking cloud requests or exposing credentials", async () => {
  const offline = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response() });
  const bridgeUrl = offline.url.origin;
  await offline.stop(true);
  const targetUrl = listen(() => new Response("online"));
  const proxy = proxyFor({
    local: { label: "Local", transport: "stdio", location: "bridge", timeoutMs: 60_000 },
    cloud: { ...http, targetUrl }, disabled: { ...http, targetUrl, enabled: false },
  }, { bridgeUrl, bridgeToken: "private" });
  const [local, cloud] = await Promise.all(["local", "cloud"].map(slug => proxy.forward(slug, new Request(clientUrl))));
  expect(local.status).toBe(503);
  expect(await local.json()).toEqual({ error: "Local bridge offline" });
  expect(await cloud.text()).toBe("online");
  for (const slug of ["disabled", "constructor", "missing"]) {
    expect((await proxy.forward(slug, new Request(clientUrl))).status).toBe(404);
  }
}, 4_500);

test("response header timeout aborts a pending request", async () => {
  const aborted = Promise.withResolvers<void>();
  const targetUrl = listen(async req => {
    req.signal.addEventListener("abort", () => aborted.resolve());
    await aborted.promise;
    return new Response(null, { status: 204 });
  });
  const proxy = proxyFor({ demo: { ...http, targetUrl, timeoutMs: 150 } });
  const res = await proxy.forward("demo", new Request(clientUrl));
  expect(res.status).toBe(504);
  await aborted.promise;
});

for (const cancellation of ["reader", "signal", "close"]) {
  test(`SSE survives the initial deadline and stops on ${cancellation} cancellation`, async () => {
    const stopped = Promise.withResolvers<void>();
    const bytes = new TextEncoder();
    let events!: ReadableStreamDefaultController<Uint8Array>;
    const targetUrl = listen(req => {
      req.signal.addEventListener("abort", () => stopped.resolve());
      return new Response(new ReadableStream<Uint8Array>({
        start(controller) {
          events = controller;
          events.enqueue(bytes.encode(": first\n\n"));
        },
      }), { headers: { "content-type": "text/event-stream; charset=utf-8" } });
    });
    const proxy = proxyFor({ demo: { ...http, targetUrl, timeoutMs: 150 } });
    const abort = new AbortController();
    const method = cancellation === "signal" ? "POST" : "GET";
    const res = await proxy.forward("demo", new Request(clientUrl, {
      signal: abort.signal, method, headers, body: method === "POST" ? "{}" : undefined,
    }));
    expect(res.status).toBe(200);
    expect(res.headers.get("x-accel-buffering")).toBe("no");
    const reader = res.body!.getReader();
    expect((await reader.read()).value).toEqual(bytes.encode(": first\n\n"));
    await Bun.sleep(180);
    events.enqueue(bytes.encode("data: {}\n\n"));
    expect((await reader.read()).value).toEqual(bytes.encode("data: {}\n\n"));
    if (cancellation === "reader") await reader.cancel();
    else if (cancellation === "signal") abort.abort();
    else proxy.close();
    await stopped.promise;
  });
}

test("cloud legacy SSE uses the shared SDK adapter and retires deleted sessions", async () => {
  const bytes = new TextEncoder();
  let events!: ReadableStreamDefaultController<Uint8Array>;
  const calls: unknown[] = [];
  const origin = listen(async req => {
    calls.push([req.method, new URL(req.url).pathname, req.headers.get("authorization"), req.headers.get("cookie")]);
    if (req.method === "GET") {
      return new Response(new ReadableStream<Uint8Array>({
        start(controller) {
          events = controller;
          events.enqueue(bytes.encode("event: endpoint\ndata: /messages\n\n"));
        },
      }), { headers: { "content-type": "text/event-stream" } });
    }
    const { id } = await req.json();
    const result = { protocolVersion: "2025-06-18", capabilities: {}, serverInfo: { name: "legacy", version: "1" } };
    events.enqueue(bytes.encode(`event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", id, result })}\n\n`));
    return new Response(null, { status: 202 });
  });
  const proxy = proxyFor({ demo: {
    ...http, transport: "sse", targetUrl: origin + "/events", headers: { authorization: "Bearer app" }, timeoutMs: 2_000,
  } });
  const initHeaders = new Headers(headers);
  initHeaders.delete("mcp-session-id");
  initHeaders.delete("last-event-id");
  const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {
    protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "mock", version: "1" },
  } });
  const res = await proxy.forward("demo", new Request(clientUrl, { method: "POST", headers: initHeaders, body }));
  const session = res.headers.get("mcp-session-id");
  expect(session).toBeTruthy();
  expect(await res.text()).toContain(`"name":"legacy"`);
  expect(calls).toEqual([["GET", "/events", "Bearer app", null], ["POST", "/messages", "Bearer app", null]]);
  initHeaders.set("mcp-session-id", session!);
  const remove = () => proxy.forward("demo", new Request(clientUrl, { method: "DELETE", headers: initHeaders }));
  expect((await remove()).ok).toBeTrue();
  expect((await remove()).status).toBe(404);
});
