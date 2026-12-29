import { expect, spyOn, test } from "bun:test";
import { createMcp } from "../src/gateway/virtual-mcp";
import { failure } from "../src/bridge/session";
import type { Policy, Principal, Registry, ServerConfig } from "../src/shared/types";

const version = "2025-06-18";
const issuer = "https://hub.example";
const initialize = { jsonrpc: "2.0", id: 1, method: "initialize", params: {
  protocolVersion: version, capabilities: {}, clientInfo: { name: "test", version: "1" },
} };
const initialized = { jsonrpc: "2.0", method: "notifications/initialized" };
const list = { jsonrpc: "2.0", id: 2, method: "tools/list" };
const call = (name: unknown) => ({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name, arguments: { q: "private" } } });
const tool = (name: string) => ({ name, inputSchema: { type: "object" } });
const expiredSession = () => failure(404, "Session not found");

interface Hit {
  source: string;
  method: string;
  sid: string | null;
  version: string | null;
  params?: Record<string, unknown>;
}

function fixture(slug: string, geminiDcr = false) {
  const events: Hit[] = [];
  const audit: Parameters<Policy["record"]>[] = [];
  const writes = new Set<string>();
  const blocked = new Set<string>();
  const disabled = new Set<string>();
  const offline = new Set<string>();
  const expired = new Set<string>();
  const hang = new Set<string>();
  const live = new Set<string>();
  const customInitSseDelay = new Map<string, number>();
  const intercept = new Map<string, (req: Request) => Promise<void> | void>();
  const respond = new Map<string, (req: Request, rpc?: Record<string, unknown>) => Promise<Response | undefined> | Response | undefined>();
  const upstream = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    async fetch(req) {
      const source = new URL(req.url).pathname.split("/").at(-1)!;
      const sid = req.headers.get("mcp-session-id");
      const rpc = req.method === "POST" ? await req.json() as { id: string | number; method: string; params?: Record<string, unknown> } : undefined;
      const method = rpc?.method ?? req.method;
      events.push({ source, method, sid, version: req.headers.get("mcp-protocol-version"), params: rpc?.params });
      await intercept.get(`${source}:${method}`)?.(req);
      if (req.signal.aborted) return new Response(null, { status: 499 });
      const override = await respond.get(`${source}:${method}`)?.(req, rpc);
      if (override) return override;
      if (offline.has(source)) return new Response(null, { status: 503 });
      if (sid && (!live.has(sid) || expired.has(sid))) return expiredSession();
      if (method === "DELETE") {
        live.delete(sid!);
        return new Response(null, { status: 204 });
      }
      if (method === "GET") return new Response(": subscribed\n\n", { headers: { "content-type": "text/event-stream" } });
      if (method === "notifications/initialized") return new Response(null, { status: 202 });
      const session = sid ?? crypto.randomUUID();
      const headers = new Headers({ "mcp-session-id": session, "mcp-protocol-version": version });
      const reply = (result: unknown) => ({ jsonrpc: "2.0", id: rpc?.id, result });
      if (method === "initialize") {
        live.add(session);
        const delayMs = customInitSseDelay.get(source);
        if (delayMs !== undefined) {
          headers.set("content-type", "text/event-stream; charset=utf-8");
          const body = reply({ protocolVersion: version, capabilities: { tools: {} }, serverInfo: { name: source, version: "1" } });
          return new Response(new ReadableStream({
            start(controller) {
              controller.enqueue(new TextEncoder().encode(": init-open\r\n\r\n"));
              const timer = setTimeout(() => {
                try {
                  controller.enqueue(new TextEncoder().encode(`event: message\r\ndata: ${JSON.stringify(body)}\r\n\r\n`));
                  controller.close();
                } catch {}
              }, delayMs);
              req.signal.addEventListener("abort", () => clearTimeout(timer), { once: true });
            },
          }), { headers });
        }
        return Response.json(reply({ protocolVersion: version, capabilities: { tools: {} }, serverInfo: { name: source, version: "1" } }), { headers });
      }
      if (method === "tools/list") {
        if (rpc?.params?.cursor === "second") return Response.json(reply({ tools: [tool("later")] }), { headers });
        headers.set("content-type", "text/event-stream; charset=utf-8");
        const page = reply({ tools: [tool("read"), tool("write"), tool("hidden")], nextCursor: "second" });
        return new Response(new ReadableStream({ start(controller) {
          controller.enqueue(new TextEncoder().encode(": heartbeat\r\n\r\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\r\n\r\n"));
          if (hang.has(source)) return;
          controller.enqueue(new TextEncoder().encode(`id: event-1\r\nevent: message\r\nda`));
          controller.enqueue(new TextEncoder().encode(`ta: ${JSON.stringify(page)}\r\n\r\n`));
          controller.close();
        } }), { headers });
      }
      return Response.json(reply({ content: [{ type: "text", text: source }] }), { headers });
    },
  });
  const config = (source: string): ServerConfig => ({
    label: source, location: "cloud", transport: "streamable-http", targetUrl: new URL(source, upstream.url).href,
    writeTools: ["write"], allowedTools: ["read", "write", "later"], timeoutMs: 1500,
  });
  const registry: Registry = {
    servers: { direct: { ...config("direct"), mode: "passthrough" }, a: config("a"), b: config("b") },
    bundles: { pack: { label: "Test", include: [
      { server: "a", prefix: "a_", tools: ["read", "write", "later", "hidden"] },
      { server: "b", prefix: "b_", tools: ["read"] },
    ] } },
  };
  if (slug === "mobile") {
    registry.servers.mobile = {
      label: slug, location: "bridge", transport: "stdio", mode: "virtual", idleTimeoutMs: 300_000,
      writeTools: ["write"], allowedTools: ["read", "write", "later"], timeoutMs: 1500,
    };
  }
  const admin: Policy = {
    isEnabled: (s) => !disabled.has(s), canWrite: (s) => writes.has(s),
    allowsTool: (s, name) => !blocked.has(`${s}:${name}`), record: (...event) => audit.push(event),
  };
  const gateway = createMcp({
    publicOrigin: issuer, adminPassword: "test", dbPath: ":memory:", registry: () => registry,
    bridgeUrl: upstream.url.origin, bridgeToken: "fixture",
  }, admin);
  const target = { slug, issuer, resource: `${issuer}/mcp/${slug}` };
  const auth: Principal = { resource: target.resource, grantId: "grant", clientId: "client", scopes: ["mcp:read"], geminiDcr };
  async function send(message: unknown, sid?: string, principal = auth, signal?: AbortSignal) {
    const headers = new Headers({ "content-type": "application/json", accept: "application/json, text/event-stream" });
    if (sid) headers.set("mcp-session-id", sid);
    if (sid || slug === "mobile") headers.set("mcp-protocol-version", version);
    const method = message === "GET" || message === "DELETE" ? message : "POST";
    const body = method !== "POST" ? undefined : typeof message === "string" ? message : JSON.stringify(message);
    return gateway.handle(new Request(target.resource, { method, body, headers, signal }), target, principal);
  }
  async function open() {
    const init = await send(initialize);
    expect(init.status).toBe(200);
    const id = init.headers.get("mcp-session-id")!;
    expect(id).toBeTruthy();
    await init.text();
    expect((await send(initialized, id)).status).toBe(202);
    return id;
  }
  return { send, open, auth, events, audit, writes, disabled, blocked, registry, offline, expired, live, hang, intercept, respond, customInitSseDelay,
    [Symbol.dispose]() { gateway.close(); void upstream.stop(true); },
  };
}

test("passthrough validates one canonical call before sending any request", async () => {
  using f = fixture("direct");
  for (const message of ["{", [call("read"), call("write")], call(["read"]), call("read "),
    { ...call("read"), method: "TOOLS/CALL" }, { ...call("read"), id: undefined },
    { ...call("read"), params: { name: "read", Name: "write" } }]) {
    expect((await f.send(message)).status).toBe(400);
  }
  expect((await f.send(call("hidden"))).status).toBe(403);
  expect((await f.send(call("write"))).status).toBe(403);
  expect((await f.send(call("read"), undefined, { ...f.auth, resource: issuer })).status).toBe(403);
  expect((await f.send(call("read"), undefined, { ...f.auth, scopes: ["mcp:write"] })).status).toBe(403);
  f.blocked.add("direct:read");
  expect((await f.send(call("read"))).status).toBe(403);
  expect(f.events).toHaveLength(0);
  expect(JSON.stringify(f.audit)).not.toContain("private");
  expect(f.audit.at(-1)).toEqual(["direct", 403, "tools/call"]);
});

test("passthrough filters SSE pages and preserves session, GET, DELETE, 404 and 503", async () => {
  using f = fixture("direct");
  const sid = await f.open();
  expect(f.live.has(sid)).toBe(true);
  const response = await f.send(list, sid);
  expect(response.headers.get("mcp-session-id")).toBe(sid);
  const data = await response.text();
  for (const part of ["heartbeat", "notifications/message", "id: event-1", "read", "second"]) expect(data).toContain(part);
  for (const part of ["write", "hidden"]) expect(data).not.toContain(part);
  expect(await (await f.send("GET", sid)).text()).toContain("subscribed");
  expect(f.events.at(-1)).toMatchObject({ method: "GET", version, sid });
  expect((await f.send("DELETE", sid, { ...f.auth, clientId: "other" })).status).toBe(404);
  expect((await f.send("GET", sid, { ...f.auth, grantId: "other" })).status).toBe(404);
  expect(f.events.at(-1)?.method).toBe("GET");
  f.offline.add("direct");
  expect((await f.send(call("read"), sid)).status).toBe(503);
  f.offline.clear();
  expect((await f.send("DELETE", sid)).status).toBe(204);
  expect((await f.send(list, sid)).status).toBe(404);
  const next = await f.open();
  f.expired.add(next);
  expect((await f.send(list, next)).status).toBe(404);
  expect(f.events.at(-1)).toMatchObject({ method: "tools/list", sid: next });
});

test("an open passthrough SSE delivers comments without waiting for the result", async () => {
  using f = fixture("direct");
  f.hang.add("direct");
  const response = await f.send(list, await f.open());
  const reader = response.body!.getReader();
  expect(new TextDecoder().decode((await reader.read()).value)).toContain("heartbeat");
  await reader.cancel();
});

test("bundle initializes sources once, follows cursors and dispatches exact prefixed names", async () => {
  using f = fixture("pack");
  const sid = await f.open();
  expect((await f.send("GET", sid)).status).toBe(405);
  const pages = await Promise.all([f.send(list, sid), f.send({ ...list, id: 4 }, sid)]);
  for (const page of pages) expect(await page.json()).toMatchObject({
    result: { tools: [tool("a_read"), tool("a_later"), tool("b_read")] },
  });
  for (const source of ["a", "b"]) {
    const hits = f.events.filter((hit) => hit.source === source);
    expect(hits.map((hit) => hit.method).slice(0, 2)).toEqual(["initialize", "notifications/initialized"]);
    expect(hits.filter((hit) => hit.method === "initialize")).toHaveLength(1);
    expect(hits.filter((hit) => hit.params?.cursor === "second")).toHaveLength(2);
    expect(hits.slice(1).every((hit) => hit.sid !== sid && hit.sid === hits[1].sid && hit.version === version)).toBe(true);
  }
  const response = await f.send(call("b_read"), sid);
  expect(response.headers.has("mcp-session-id")).toBe(false);
  expect(await response.json()).toMatchObject({ id: 3, result: { content: [{ type: "text", text: "b" }] } });
  expect(f.events.at(-1)).toMatchObject({ source: "b", params: { name: "read", arguments: { q: "private" } } });
  expect((await f.send("DELETE", sid)).status).toBe(200);
  expect(f.live.size).toBe(0);
  expect((await f.send(list, sid)).status).toBe(404);
});

test("both the source and the bundle must allow a write, including after hot changes", async () => {
  using f = fixture("pack");
  const sid = await f.open();
  const writer = { ...f.auth, scopes: ["mcp:read", "mcp:write"] };
  for (const name of ["write", "a_hidden", "a_a_write", "b_later"]) {
    expect((await f.send(call(name), sid, writer)).status).toBe(403);
  }
  f.writes.add("pack");
  expect((await f.send(call("a_write"), sid, writer)).status).toBe(403);
  f.writes.add("a");
  f.writes.delete("pack");
  expect((await f.send(call("a_write"), sid, writer)).status).toBe(403);
  f.writes.add("pack");
  expect((await f.send(call("a_write"), sid)).status).toBe(403);
  for (const key of ["pack:a_write", "a:write"]) {
    f.blocked.add(key);
    expect((await f.send(call("a_write"), sid, writer)).status).toBe(403);
    f.blocked.clear();
  }
  f.disabled.add("a");
  expect((await f.send(call("a_write"), sid, writer)).status).toBe(403);
  f.disabled.clear();
  expect(f.events).toHaveLength(0);
  const result = await f.send(call("a_write"), sid, writer);
  expect(result.status).toBe(200);
  await result.text();
  expect(f.events.at(-1)).toMatchObject({ source: "a", params: { name: "write" } });
  f.registry.servers.a.allowedTools = [];
  expect((await f.send(call("a_write"), sid, writer)).status).toBe(403);
  expect(f.events.filter((hit) => hit.method === "tools/call")).toHaveLength(1);
  await f.send("DELETE", sid);
});

test("trimmed sessions reject foreign grants, preserve 404 and rebuild without replay", async () => {
  using f = fixture("a");
  const sid = await f.open();
  expect((await f.send(list, sid, { ...f.auth, grantId: "other" })).status).toBe(404);
  expect((await f.send(list)).status).toBe(400);
  expect((await f.send(call("hidden"), sid)).status).toBe(403);
  expect(f.events).toHaveLength(0);
  expect(await (await f.send(list, sid)).json()).toMatchObject({ result: { tools: [tool("read"), tool("later")] } });
  const old = f.events.at(-1)!.sid!;
  f.expired.add(old);
  expect((await f.send(call("read"), sid)).status).toBe(404);
  expect(f.events.filter((hit) => hit.method === "tools/call")).toHaveLength(1);
  expect((await f.send(list, sid)).status).toBe(200);
  expect(f.events.at(-1)?.sid).not.toBe(old);
  expect(f.events.filter((hit) => hit.method === "initialize")).toHaveLength(2);
  await f.send("DELETE", sid);
});

test("Gemini mobile discovery isolates grants, tools and upstream sessions, even without a SID", async () => {
  using f = fixture("mobile", true);
  f.writes.add("mobile");
  const old = await f.open();
  const writer = { ...f.auth, scopes: ["mcp:read", "mcp:write"] };
  const reader = { ...f.auth, grantId: "new" };
  const all = { result: { tools: [tool("read"), tool("write"), tool("later")] } };
  expect(await (await f.send(list, old, writer)).json()).toMatchObject(all);
  const oldUpstream = f.events.at(-1)!.sid;
  const before = f.events.length;
  for (const method of [call("read"), "GET", "DELETE"]) expect((await f.send(method, old, reader)).status).toBe(404);
  expect((await f.send(list, old, { ...reader, scopes: ["mcp:write"] })).status).toBe(403);
  expect((await f.send({ jsonrpc: "2.0", method: "tools/list" }, old, reader)).status).toBe(400);
  expect(f.events).toHaveLength(before);
  const result = await f.send({ ...list, id: 0 }, old, reader);
  const fresh = result.headers.get("mcp-session-id")!;
  expect(fresh).toMatch(/^[a-f0-9-]{36}$/);
  expect(fresh).not.toBe(old);
  expect(await result.json()).toEqual({ jsonrpc: "2.0", id: 0, result: { tools: [tool("read"), tool("later")] } });
  expect(f.events.slice(before).some(e => e.sid === oldUpstream)).toBe(false);
  const inner = f.events.at(-1)!.sid;
  expect(inner).not.toBe(fresh);
  expect((await f.send(call("write"), fresh, reader)).status).toBe(403);
  expect((await f.send(call("read"), fresh, reader)).status).toBe(200);
  expect(f.events.at(-1)!.sid).toBe(inner);
  expect(await (await f.send(list, old, writer)).json()).toMatchObject(all);
  expect(f.events.at(-1)!.sid).toBe(oldUpstream);
  const missing = await f.send(list);
  expect(missing.status).toBe(200);
  const sid = missing.headers.get("mcp-session-id")!;
  expect(sid).toBeTruthy();
  expect([fresh, old]).not.toContain(sid);
  await f.send("DELETE", fresh, reader);
  await f.send("DELETE", old);
  await f.send("DELETE", sid);
  expect(f.live.size).toBe(0);
});

test("Gemini mobile expires the old outer SID and reconnects a stale inner SID once, without replaying calls", async () => {
  using f = fixture("mobile", true);
  const t = Date.now();
  using now = spyOn(Date, "now").mockReturnValue(t);
  const old = await f.open();
  expect((await f.send(list, old)).status).toBe(200);
  const previous = f.events.at(-1)!.sid!;
  now.mockReturnValue(t + 300_001);
  const renewed = await f.send(list, old);
  expect(renewed.status).toBe(200);
  const sid = renewed.headers.get("mcp-session-id")!;
  expect(sid).not.toBe(old);
  expect(f.live.has(previous)).toBe(false);
  for (const method of [call("read"), "GET", "DELETE"]) expect((await f.send(method, old)).status).toBe(404);
  const expired = f.events.at(-1)!.sid!;
  f.live.delete(expired);
  expect((await f.send(list, sid)).status).toBe(200);
  expect(f.events.at(-1)!.sid).not.toBe(expired);
  expect(f.events.filter(e => e.method === "initialize")).toHaveLength(3);
  f.live.clear();
  expect((await f.send(call("read"), sid)).status).toBe(404);
  expect(f.events.filter(e => e.method === "tools/call")).toHaveLength(1);
  expect(f.events.filter(e => e.method === "initialize")).toHaveLength(3);
  await f.send("DELETE", sid);
});

test("Gemini mobile does not retry initialization, non-session failures or a second list 404", async () => {
  using f = fixture("mobile", true);
  const sid = await f.open();
  const missing = () => new Response(null, { status: 404 });
  const count = (method: string) => f.events.filter(e => e.method === method).length;
  f.respond.set("mobile:initialize", expiredSession);
  expect((await f.send(list, sid)).status).toBe(404);
  expect(count("initialize")).toBe(1);
  f.respond.clear();
  expect((await f.send(list, sid)).status).toBe(200);
  f.offline.add("mobile");
  expect((await f.send(list, sid)).status).toBe(503);
  expect(count("initialize")).toBe(2);
  f.offline.clear();
  expect((await f.send(list, sid)).status).toBe(200);
  f.respond.set("mobile:tools/list", missing);
  expect((await f.send(list, sid)).status).toBe(404);
  expect(count("initialize")).toBe(3);
  f.respond.clear();
  expect((await f.send(list, sid)).status).toBe(200);
  f.respond.set("mobile:tools/list", expiredSession);
  const calls = count("tools/list");
  expect((await f.send(list, sid)).status).toBe(404);
  expect(count("initialize")).toBe(5);
  expect(count("tools/list")).toBe(calls + 2);
  await f.send("DELETE", sid);
});

test("Gemini mobile cleans up failed or aborted implicit discoveries and never retries a fresh list", async () => {
  for (const abort of [false, true]) {
    using f = fixture("mobile", true);
    const deleted = Promise.withResolvers<void>();
    const controller = new AbortController();
    f.respond.set("mobile:tools/list", () => {
      if (abort) controller.abort();
      return expiredSession();
    });
    f.intercept.set("mobile:DELETE", () => deleted.resolve());
    const response = await f.send(list, "unknown", f.auth, controller.signal);
    expect(response.status).toBe(abort ? 499 : 404);
    expect(response.headers.has("mcp-session-id")).toBe(false);
    await deleted.promise;
    expect(f.events.filter(e => e.method === "initialize")).toHaveLength(1);
    expect(f.events.filter(e => e.method === "tools/list")).toHaveLength(1);
    expect((await f.send(call("read"), "unknown")).status).toBe(404);
  }
});

test("Gemini mobile refuses to rebuild after configuration changes or concurrent DELETE", async () => {
  for (const remove of [false, true]) {
    using f = fixture("mobile", true);
    const sid = await f.open();
    expect((await f.send(list, sid)).status).toBe(200);
    f.respond.set("mobile:tools/list", async () => {
      if (remove) await f.send("DELETE", sid);
      else f.registry.servers.mobile.allowedTools = [];
      return expiredSession();
    });
    expect((await f.send(list, sid)).ok).toBe(false);
    expect(f.events.filter(e => e.method === "initialize")).toHaveLength(1);
  }
});

test("Gemini mobile private recovery obeys the original timeout and outer DELETE", async () => {
  for (const remove of [true, false]) {
    using f = fixture("mobile", true);
    const sid = await f.open();
    expect((await f.send(list, sid)).status).toBe(200);
    f.live.clear();
    const started = Promise.withResolvers<void>();
    const deleted = Promise.withResolvers<void>();
    const timeout = AbortSignal.timeout.bind(AbortSignal);
    const deadline = new AbortController();
    let budgets = 0;
    using clock = spyOn(AbortSignal, "timeout").mockImplementation(ms => {
      if (ms === 1500 && ++budgets === 1) return deadline.signal;
      return timeout(ms);
    });
    f.intercept.set("mobile:tools/list", async req => {
      if (!f.live.has(req.headers.get("mcp-session-id")!)) return;
      started.resolve();
      await new Promise<void>(resolve => req.signal.addEventListener("abort", () => resolve(), { once: true }));
    });
    f.intercept.set("mobile:DELETE", req => {
      if (f.live.has(req.headers.get("mcp-session-id")!)) deleted.resolve();
    });
    const response = f.send(list, sid);
    await started.promise;
    if (remove) expect((await f.send("DELETE", sid)).status).toBe(200);
    else deadline.abort();
    expect((await response).ok).toBe(false);
    await deleted.promise;
    expect(budgets).toBe(1);
    expect(f.events.filter(e => e.method === "initialize")).toHaveLength(2);
    if (remove) expect((await f.send(call("read"), sid)).status).toBe(404);
  }
});

test("Gemini mobile cancelling a reconnect never interrupts a concurrent streaming call", async () => {
  using f = fixture("mobile", true);
  const sid = await f.open();
  expect((await f.send(list, sid)).status).toBe(200);
  f.live.clear();
  const started = Promise.withResolvers<void>();
  const deleted = Promise.withResolvers<void>();
  let pending: string | null;
  f.intercept.set("mobile:tools/list", async req => {
    if (!f.live.has(req.headers.get("mcp-session-id")!)) return;
    pending = req.headers.get("mcp-session-id");
    started.resolve();
    await new Promise<void>(resolve => req.signal.addEventListener("abort", () => resolve(), { once: true }));
  });
  f.intercept.set("mobile:DELETE", req => {
    if (req.headers.get("mcp-session-id") === pending) deleted.resolve();
  });
  const abort = new AbortController();
  const discover = f.send(list, sid, f.auth, abort.signal);
  await started.promise;
  let finish!: () => void;
  f.respond.set("mobile:tools/call", () => new Response(new ReadableStream({
    start(controller) {
      const send = (msg: object) => controller.enqueue(new TextEncoder().encode(`data: ${JSON.stringify(msg)}\n\n`));
      send({ jsonrpc: "2.0", method: "notifications/progress", params: { progressToken: 1, progress: 1 } });
      finish = () => {
        send({ jsonrpc: "2.0", id: 3, result: { content: [{ type: "text", text: "complete" }] } });
        controller.close();
      };
    },
  }), { headers: { "content-type": "text/event-stream" } }));
  const callResponse = await f.send(call("read"), sid);
  const reader = callResponse.body!.pipeThrough(new TextDecoderStream()).getReader();
  expect((await reader.read()).value).toContain("notifications/progress");
  abort.abort();
  expect((await discover).status).toBe(499);
  await deleted.promise;
  expect(f.events.filter(e => e.method === "tools/call")).toHaveLength(1);
  expect(f.events.find(e => e.method === "tools/call")!.sid).not.toBe(pending!);
  finish();
  expect((await reader.read()).value).toContain("complete");
  await f.send("DELETE", sid);
  expect(f.live.size).toBe(0);
});

test("partial failure retains healthy tools and missing or ambiguous routes fail closed", async () => {
  using f = fixture("pack");
  const sid = await f.open();
  f.offline.add("a");
  expect(await (await f.send(list, sid)).json()).toMatchObject({ result: { tools: [tool("b_read")] } });
  expect(f.audit).toContainEqual(["a", 503, "tools/list"]);
  expect((await f.send(call("a_read"), sid)).status).toBe(503);
  const before = f.events.length;
  const entry = { server: "b", prefix: "a_", tools: ["read"] };
  f.registry.bundles.pack.include.push(entry);
  expect((await f.send(call("a_read"), sid)).status).toBe(503);
  entry.server = "unknown";
  expect((await f.send(list, sid)).status).toBe(503);
  expect(f.events).toHaveLength(before);
  f.registry.bundles.pack.include.pop();
  await f.send("DELETE", sid);
});

test("trimmed list times out if SSE never supplies its matching response", async () => {
  using f = fixture("a");
  f.registry.servers.a.timeoutMs = 150;
  f.hang.add("a");
  const sid = await f.open();
  expect((await f.send(list, sid)).status).toBe(503);
  expect(f.events.some((hit) => hit.method === "tools/list")).toBe(true);
  await f.send("DELETE", sid);
}, 3000);

test("concurrent initialize survives single-caller cancellation whether initiator or joiner aborts", async () => {
  for (const abortFirst of [true, false]) {
    using f = fixture("a");
    const sid = await f.open();
    let entered!: () => void;
    const seen = new Promise<void>((resolve) => { entered = resolve; });
    let releaseInit!: () => void;
    const gate = new Promise<void>((resolve) => { releaseInit = resolve; });
    let initSignalAborted = false;

    f.intercept.set("a:initialize", async (req) => {
      req.signal.addEventListener("abort", () => { initSignalAborted = true; }, { once: true });
      entered();
      await gate;
    });

    const first = new AbortController();
    const second = new AbortController();
    const p1 = f.send(list, sid, f.auth, first.signal);
    await seen;
    const p2 = f.send({ ...list, id: 9 }, sid, f.auth, second.signal);
    await Bun.sleep(15);

    if (abortFirst) {
      first.abort();
      expect((await p1).status).toBe(499);
      expect(initSignalAborted).toBe(false);
      releaseInit();
      const r2 = await p2;
      expect(r2.status).toBe(200);
      expect(await r2.json()).toMatchObject({ result: { tools: [tool("read"), tool("later")] } });
    } else {
      second.abort();
      expect((await p2).status).toBe(499);
      expect(initSignalAborted).toBe(false);
      releaseInit();
      const r1 = await p1;
      expect(r1.status).toBe(200);
      expect(await r1.json()).toMatchObject({ result: { tools: [tool("read"), tool("later")] } });
    }

    expect(f.events.filter((hit) => hit.method === "initialize")).toHaveLength(1);
    expect(f.events.filter((hit) => hit.method === "DELETE")).toHaveLength(0);
    expect(f.live.size).toBe(1);
    await f.send("DELETE", sid);
    expect(f.live.size).toBe(0);
  }
});

test("aborting all concurrent initializers cancels upstream handshake, cleans up orphan session and recovers", async () => {
  using f = fixture("a");
  const sid = await f.open();

  let enteredInit!: () => void;
  const seenInit = new Promise<void>((resolve) => { enteredInit = resolve; });
  let upstreamAborted!: () => void;
  const abortedInit = new Promise<void>((resolve) => { upstreamAborted = resolve; });

  f.intercept.set("a:initialize", async (req) => {
    enteredInit();
    await new Promise<void>((resolve) => {
      req.signal.addEventListener("abort", () => { upstreamAborted(); resolve(); }, { once: true });
    });
  });

  const c1 = new AbortController();
  const c2 = new AbortController();
  const r1 = f.send(list, sid, f.auth, c1.signal);
  await seenInit;
  const r2 = f.send({ ...list, id: 10 }, sid, f.auth, c2.signal);
  await Bun.sleep(15);

  c1.abort();
  expect((await r1).status).toBe(499);
  c2.abort();
  expect((await r2).status).toBe(499);
  await abortedInit;
  f.intercept.delete("a:initialize");

  let enteredAck!: () => void;
  const seenAck = new Promise<void>((resolve) => { enteredAck = resolve; });
  f.intercept.set("a:notifications/initialized", async (req) => {
    enteredAck();
    await new Promise<void>((resolve) => {
      req.signal.addEventListener("abort", () => resolve(), { once: true });
    });
  });

  const c3 = new AbortController();
  const r3 = f.send(list, sid, f.auth, c3.signal);
  await seenAck;
  expect(f.live.size).toBe(1);
  c3.abort();
  expect((await r3).status).toBe(499);
  await Bun.sleep(30);
  expect(f.live.size).toBe(0);
  expect(f.events.some((hit) => hit.method === "DELETE")).toBe(true);
  f.intercept.delete("a:notifications/initialized");

  const ok = await f.send(list, sid);
  expect(ok.status).toBe(200);
  expect(await ok.json()).toMatchObject({ result: { tools: [tool("read"), tool("later")] } });
  expect(f.live.size).toBe(1);
  await f.send("DELETE", sid);
  expect(f.live.size).toBe(0);
});

test("staggered caller timeout (A@0ms 400ms, B@250ms 400ms, init@500ms) fails A with 503 while B succeeds with 200", async () => {
  using f = fixture("a");
  f.registry.servers.a.timeoutMs = 400;
  f.customInitSseDelay.set("a", 500);
  const sid = await f.open();

  const startedAt = performance.now();
  const reqA = f.send(list, sid);
  await Bun.sleep(250);
  const reqB = f.send({ ...list, id: 12 }, sid);

  const resA = await reqA;
  const elapsedA = performance.now() - startedAt;
  expect(resA.status).toBe(503);
  expect(elapsedA).toBeLessThan(490);

  const resB = await reqB;
  expect(resB.status).toBe(200);
  expect(await resB.json()).toMatchObject({ result: { tools: [tool("read"), tool("later")] } });
  expect(f.events.filter((hit) => hit.method === "initialize")).toHaveLength(1);
  expect(f.events.filter((hit) => hit.method === "DELETE")).toHaveLength(0);

  // Subsequent request reuses the healthy initialized upstream without re-initializing
  const resC = await f.send({ ...list, id: 13 }, sid);
  expect(resC.status).toBe(200);
  expect(f.events.filter((hit) => hit.method === "initialize")).toHaveLength(1);
  await f.send("DELETE", sid);
}, 5000);

test("concurrent tool call timeout on an active session does not abort sibling in-flight calls", async () => {
  using f = fixture("a");
  f.registry.servers.a.timeoutMs = 220;
  const sid = await f.open();
  expect((await f.send(list, sid)).status).toBe(200);

  f.respond.set("a:tools/call", async (req, rpc) => {
    const q = (rpc?.params as { arguments?: { q?: string } } | undefined)?.arguments?.q;
    const waitMs = q === "slow" ? 400 : 180;
    await new Promise<void>((resolve) => {
      const t = setTimeout(resolve, waitMs);
      req.signal.addEventListener("abort", () => { clearTimeout(t); resolve(); }, { once: true });
    });
    if (req.signal.aborted) return new Response(null, { status: 499 });
    return Response.json({ jsonrpc: "2.0", id: rpc?.id, result: { content: [{ type: "text", text: q }] } });
  });

  const pSlow = f.send({ jsonrpc: "2.0", id: 21, method: "tools/call", params: { name: "read", arguments: { q: "slow" } } }, sid);
  await Bun.sleep(100);
  const pFast = f.send({ jsonrpc: "2.0", id: 22, method: "tools/call", params: { name: "read", arguments: { q: "fast" } } }, sid);

  expect((await pSlow).status).toBe(503);
  const rFast = await pFast;
  expect(rFast.status).toBe(200);
  expect(await rFast.json()).toMatchObject({ id: 22, result: { content: [{ type: "text", text: "fast" }] } });
  expect(f.events.filter((hit) => hit.method === "DELETE")).toHaveLength(0);
  await f.send("DELETE", sid);
}, 5000);

test("slow or hanging orphan session cleanup never masks upstream 404 or 502 status codes", async () => {
  using f = fixture("a");
  f.registry.servers.a.timeoutMs = 250;
  const sid = await f.open();

  // Make DELETE hang for 800ms (> timeoutMs 250ms) and make notifications/initialized return 404 (and then 502)
  f.respond.set("a:DELETE", async () => {
    await Bun.sleep(800);
    return new Response(null, { status: 204 });
  });
  f.respond.set("a:notifications/initialized", () => new Response(null, { status: 404 }));

  const t0 = performance.now();
  const r404 = await f.send(list, sid);
  const dt404 = performance.now() - t0;
  expect(r404.status).toBe(404);
  expect(dt404).toBeLessThan(200);

  // Also check non-404 error where orphan DELETE IS scheduled in background: original 503 returns immediately without waiting 800ms
  f.respond.set("a:notifications/initialized", () => new Response(null, { status: 500 }));
  const t1 = performance.now();
  const r503 = await f.send(list, sid);
  const dt503 = performance.now() - t1;
  expect(r503.status).toBe(503);
  expect(dt503).toBeLessThan(200);

  f.respond.clear();
  expect((await f.send(list, sid)).status).toBe(200);
  await f.send("DELETE", sid);
}, 5000);
