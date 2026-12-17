import { afterEach, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createBridge } from "../src/bridge/bridge-server";
import type { ServerConfig } from "../src/shared/types";

const ip = "10.8.0.1";
const token = "fixture-only-token";
const version = "2025-06-18";
const initialize = { jsonrpc: "2.0", id: 0, method: "initialize", params: {
  protocolVersion: version, capabilities: {}, clientInfo: { name: "fixture", version: "1" },
} };
const list = { jsonrpc: "2.0", id: 1, method: "tools/list" };
const call = (id: number, args: object = {}) => ({
  jsonrpc: "2.0", id, method: "tools/call",
  params: { name: "echo", arguments: args, _meta: { progressToken: `progress-${id}` } },
});
const fixture: ServerConfig = {
  label: "fixture", transport: "stdio", location: "bridge", command: process.execPath,
  args: [join(import.meta.dir, "fixtures", "bridge-stdio.ts")], timeoutMs: 15_000,
  env: { FIXTURE_MARKER: "ok", HUB_BRIDGE_TOKEN: token, HUB_ADMIN_PASSWORD: "never" },
};

const cleanup: Array<() => Promise<unknown>> = [];
afterEach(async () => {
  while (cleanup.length) await cleanup.pop()!();
});

function setup(config: ServerConfig = fixture) {
  const logDir = mkdtempSync(join(tmpdir(), "hub-bridge-test-"));
  const servers = { demo: config, other: config, disabled: { ...config, enabled: false }, cloud: { ...config, location: "cloud" as const } };
  const bridge = createBridge({ registry: () => ({ servers, bundles: {} }), token, allowedIps: [ip], logDir });
  cleanup.push(async () => {
    await bridge.close();
    rmSync(logDir, { recursive: true, force: true, maxRetries: 3 });
  });
  function send(data: object | "DELETE" | "GET", session?: string, signal?: AbortSignal, slug = "demo") {
    const headers = new Headers({
      accept: "application/json, text/event-stream", "content-type": "application/json",
      authorization: `Bearer ${token}`, "mcp-protocol-version": version,
    });
    if (session) headers.set("mcp-session-id", session);
    return bridge.fetch(new Request(`http://bridge/mcp/${slug}`, {
      method: typeof data === "string" ? data : "POST", headers, signal,
      body: typeof data === "string" ? undefined : JSON.stringify(data),
    }), ip);
  }
  async function open() {
    const response = await send(initialize);
    const session = response.headers.get("mcp-session-id")!;
    expect(session).toBeTruthy();
    expect((await events(response))[0]).toMatchObject({ result: { protocolVersion: version } });
    expect((await send({ jsonrpc: "2.0", method: "notifications/initialized" }, session)).status).toBe(202);
    return session;
  }
  return { bridge, send, open, logDir };
}

async function events(response: Response) {
  expect(response.status).toBe(200);
  return (await response.text()).split("\n").filter(line => line.startsWith("data: ")).map(line => JSON.parse(line.slice(6)));
}

async function result(response: Response) {
  const frames = await events(response);
  expect(frames[0].method).toBe("notifications/progress");
  return JSON.parse(frames.at(-1).result.content[0].text);
}

test("requires the real peer address and token before routing an enabled bridge slug", async () => {
  const { bridge, send } = setup();
  const request = (auth: string) => new Request("http://bridge/mcp/demo", {
    headers: { authorization: auth, "x-forwarded-for": ip, "cf-connecting-ip": ip },
  });
  expect((await bridge.fetch(request(`Bearer ${token}`), "127.0.0.1")).status).toBe(403);
  expect((await bridge.fetch(request("Bearer invalid"), ip)).status).toBe(401);
  expect((await bridge.fetch(request(`Bearer ${token}`), `::ffff:${ip}`)).status).toBe(400);
  for (const slug of ["missing", "cloud", "disabled", "constructor", "demo/another"]) {
    expect((await send(initialize, undefined, undefined, slug)).status).toBe(404);
  }
  expect((await send(list)).status).toBe(400);
});

test("stdio preserves initialization, progress, GET notifications and process identity until DELETE", async () => {
  const { send, open, logDir } = setup();
  const sid = await open();
  expect((await send(list, sid, undefined, "other")).status).toBe(404);
  expect((await events(await send(list, sid)))[0].result.tools[0].name).toBe("echo");
  const stream = (await send("GET", sid)).body!.getReader();
  const first = await result(await send(call(2, { value: "Hello", notify: true }), sid));
  expect(new TextDecoder().decode((await stream.read()).value)).toContain("notifications/tools/list_changed");
  expect(first).toMatchObject({ value: "Hello", initialized: true, marker: "ok", hasSecret: false, dirsMatch: true });
  expect(existsSync(first.temp)).toBeTrue();
  expect((await result(await send(call(3), sid))).pid).toBe(first.pid);
  expect((await send("DELETE", sid)).status).toBe(200);
  expect((await stream.read()).done).toBeTrue();
  expect((await send(list, sid)).status).toBe(404);
  expect(existsSync(first.temp)).toBeFalse();
  expect(readFileSync(join(logDir, "demo.stderr.log"), "utf8")).toContain("bridge fixture started");
}, 25_000);
