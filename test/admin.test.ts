import { afterEach, describe, expect, setSystemTime, test } from "bun:test";
import { Database } from "bun:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createAdmin, type Admin, type AdminOAuth, type AdminProber } from "../src/gateway/admin";
import { createEndpointProbe, type EndpointProbe } from "../src/gateway/endpoint-probe";
import { createGateway } from "../src/gateway/server";
import { UpstreamError } from "../src/gateway/virtual-upstream";
import type { GatewayOptions, GrantSummary, Registry } from "../src/shared/types";

const HTTPS_ORIGIN = "https://hub.example";
const HTTP_ORIGIN = "http://hub.example";

function makeRegistry(): Registry {
  const base = {
    location: "cloud" as const,
    transport: "streamable-http" as const,
    targetUrl: "https://upstream.invalid/mcp",
    headers: { Authorization: "Bearer SUPERSECRET" },
  };
  return {
    servers: {
      xhs: {
        ...base,
        label: "小红书<script>alert(1)</script>",
        mode: "passthrough",
        allowedTools: ["read", "search"],
        writeTools: ["publish"],
      },
      limited: {
        ...base,
        label: "受限服务",
        allowedTools: ["search"],
        writeTools: ["publish"],
      },
      disabled: {
        ...base,
        label: "配置禁用",
        enabled: false,
        allowedTools: ["read"],
      },
      paper: {
        label: "论文",
        location: "bridge",
        transport: "stdio",
        command: "uv",
        args: ["run", "--token", "ARGSSECRET"],
        env: { API_KEY: "ENVSECRET" },
        writeTools: ["publish"],
      },
    },
    bundles: {
      research: {
        label: "科研包",
        include: [
          { server: "paper", prefix: "paper_", tools: ["search", "publish"] },
          { server: "limited", prefix: "lim_", tools: ["search", "secret"] },
        ],
      },
      legacy: {
        label: "旧包",
        include: [{ server: "disabled", prefix: "old_", tools: ["read"] }],
      },
    },
  };
}

function setCookies(res: Response): string[] {
  const headers = res.headers as Headers & { getSetCookie?: () => string[] };
  if (typeof headers.getSetCookie === "function") return headers.getSetCookie();
  const single = res.headers.get("set-cookie");
  return single ? [single] : [];
}

function cookieValue(res: Response, name: string): string | null {
  for (const header of setCookies(res)) {
    const first = header.split(";")[0] ?? "";
    if (first.startsWith(`${name}=`)) return first.slice(name.length + 1);
  }
  return null;
}

function cookieHeader(name: string, value: string): string {
  return `${name}=${value}`;
}

function hiddenCsrf(html: string): string {
  const match = /name="csrf" value="([^"]+)"/.exec(html);
  if (!match) throw new Error("csrf field not found");
  return match[1]!;
}

function request(origin: string, path: string, init: RequestInit = {}): Request {
  return new Request(`${origin}${path}`, init);
}

function form(fields: Record<string, string>): string {
  return new URLSearchParams(fields).toString();
}

const FORM_HEADERS = { "Content-Type": "application/x-www-form-urlencoded" };

interface Fixture {
  admin: Admin;
  registry: Registry;
  grants: GrantSummary[];
  revoked: string[];
  oauth: AdminOAuth;
}

const bothReady: EndpointProbe = async () => ({
  subdomain: { oauth: "ok", team: "ok" }, path: { oauth: "ok", team: "ok" },
});

function makeFixture(overrides: Partial<GatewayOptions> = {}, prober?: AdminProber, endpointProbe?: EndpointProbe): Fixture {
  const registry = makeRegistry();
  const grants: GrantSummary[] = [
    { id: "grant-1", clientId: "client<1>", resource: "https://hub.example/mcp/xhs", scopes: ["mcp:read", "mcp:write"] },
  ];
  const revoked: string[] = [];
  const oauth: AdminOAuth = {
    listGrants: () => grants,
    revokeGrant: (id) => {
      const index = grants.findIndex((item) => item.id === id);
      if (index < 0) return false;
      grants.splice(index, 1);
      revoked.push(id);
      return true;
    },
  };
  const options: GatewayOptions = {
    publicOrigin: HTTPS_ORIGIN,
    adminPassword: "correct horse battery staple",
    dbPath: ":memory:",
    registry: () => registry,
    ...overrides,
  };
  const admin = createAdmin(options, oauth, prober, endpointProbe);
  return { admin, registry, grants, revoked, oauth };
}

async function login(admin: Admin, origin = HTTPS_ORIGIN, password = "correct horse battery staple") {
  const prefix = new URL(origin).protocol === "https:" ? "__Host-" : "";
  const page = await admin.handle(request(origin, "/admin"));
  expect(page.status).toBe(200);
  const html = await page.text();
  const csrf = hiddenCsrf(html);
  const csrfCookie = cookieValue(page, `${prefix}hub-admin-csrf`);
  expect(csrfCookie).toBe(csrf);
  const res = await admin.handle(
    request(origin, "/admin/login", {
      method: "POST",
      headers: { ...FORM_HEADERS, Origin: origin, Cookie: cookieHeader(`${prefix}hub-admin-csrf`, csrfCookie!) },
      body: form({ password, csrf }),
    }),
  );
  return { page, csrf, csrfCookie: csrfCookie!, res, prefix };
}

async function session(admin: Admin, origin = HTTPS_ORIGIN) {
  const { res, prefix } = await login(admin, origin);
  expect(res.status).toBe(303);
  expect(res.headers.get("location")).toBe("/admin");
  const cookie = cookieValue(res, `${prefix}hub-admin`);
  expect(cookie).toBeTruthy();
  const dash = await admin.handle(
    request(origin, "/admin", { headers: { Cookie: cookieHeader(`${prefix}hub-admin`, cookie!) } }),
  );
  expect(dash.status).toBe(200);
  const html = await dash.text();
  return {
    cookie: cookieHeader(`${prefix}hub-admin`, cookie!),
    csrf: hiddenCsrf(html),
    html,
    cookieName: `${prefix}hub-admin`,
    rawCookie: cookie!,
  };
}

describe("createAdmin validation", () => {
  test("rejects empty admin password and invalid dependencies", () => {
    const registry = () => makeRegistry();
    const oauth = { listGrants: () => [], revokeGrant: () => false };
    expect(() => createAdmin({ publicOrigin: HTTPS_ORIGIN, adminPassword: "", dbPath: ":memory:", registry }, oauth)).toThrow();
    expect(() => createAdmin({ publicOrigin: HTTPS_ORIGIN, adminPassword: "   ", dbPath: ":memory:", registry }, oauth)).toThrow();
    expect(() => createAdmin({ publicOrigin: "https://hub.example/path", adminPassword: "x", dbPath: ":memory:", registry }, oauth)).toThrow();
  });
});

describe("admin console routes and auth", () => {
  test("unauthenticated GET /admin serves the login page with csrf cookie and CSP", async () => {
    const { admin } = makeFixture();
    const res = await admin.handle(request(HTTPS_ORIGIN, "/admin"));
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/html");
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("referrer-policy")).toBe("same-origin");
    expect(res.headers.get("content-security-policy")).toContain("default-src 'none'");
    expect(res.headers.get("content-security-policy")).toContain("form-action 'self'");
    expect(res.headers.get("x-frame-options")).toBe("DENY");
    const html = await res.text();
    expect(html).toContain('action="/admin/login"');
    expect(html).toContain('name="password"');
    expect(html).toContain('lang="zh-CN"');
    const cookie = cookieValue(res, "__Host-hub-admin-csrf");
    expect(cookie).toBeTruthy();
    const raw = setCookies(res).join("\n");
    expect(raw).toContain("HttpOnly");
    expect(raw).toContain("SameSite=Strict");
    expect(raw).toContain("Secure");
    expect(raw).toContain("Path=/");
    expect(html).not.toContain("SUPERSECRET");
  });

  test("http publicOrigin uses hostless cookie names without Secure", async () => {
    const { admin } = makeFixture({ publicOrigin: HTTP_ORIGIN });
    const page = await admin.handle(request(HTTP_ORIGIN, "/admin"));
    const raw = setCookies(page).join("\n");
    expect(raw).toContain("hub-admin-csrf=");
    expect(raw).not.toContain("__Host-");
    expect(raw).not.toContain("Secure");
  });

  test("login rejects wrong password, bad csrf and cross-origin requests", async () => {
    const { admin } = makeFixture();
    const page = await admin.handle(request(HTTPS_ORIGIN, "/admin"));
    const csrf = hiddenCsrf(await page.text());
    const csrfCookie = cookieValue(page, "__Host-hub-admin-csrf")!;

    const wrong = await admin.handle(
      request(HTTPS_ORIGIN, "/admin/login", {
        method: "POST",
        headers: { ...FORM_HEADERS, Origin: HTTPS_ORIGIN, Cookie: cookieHeader("__Host-hub-admin-csrf", csrfCookie) },
        body: form({ password: "wrong", csrf }),
      }),
    );
    expect(wrong.status).toBe(401);
    expect(wrong.headers.get("referrer-policy")).toBe("same-origin");
    expect(cookieValue(wrong, "__Host-hub-admin")).toBeNull();

    const badCsrf = await admin.handle(
      request(HTTPS_ORIGIN, "/admin/login", {
        method: "POST",
        headers: { ...FORM_HEADERS, Origin: HTTPS_ORIGIN, Cookie: cookieHeader("__Host-hub-admin-csrf", csrfCookie) },
        body: form({ password: "correct horse battery staple", csrf: "forged" }),
      }),
    );
    expect(badCsrf.status).toBe(403);

    for (const origin of ["https://evil.example", "null"]) {
      const crossOrigin = await admin.handle(
        request(HTTPS_ORIGIN, "/admin/login", {
          method: "POST",
          headers: { ...FORM_HEADERS, Origin: origin, Cookie: cookieHeader("__Host-hub-admin-csrf", csrfCookie) },
          body: form({ password: "correct horse battery staple", csrf }),
        }),
      );
      expect(crossOrigin.status).toBe(403);
    }

    const noOrigin = await admin.handle(
      request(HTTPS_ORIGIN, "/admin/login", {
        method: "POST",
        headers: { ...FORM_HEADERS, Cookie: cookieHeader("__Host-hub-admin-csrf", csrfCookie) },
        body: form({ password: "correct horse battery staple", csrf }),
      }),
    );
    expect(noOrigin.status).toBe(403);

    const extra = await admin.handle(
      request(HTTPS_ORIGIN, "/admin/login", {
        method: "POST",
        headers: { ...FORM_HEADERS, Origin: HTTPS_ORIGIN, Cookie: cookieHeader("__Host-hub-admin-csrf", csrfCookie) },
        body: form({ password: "correct horse battery staple", csrf, redirect: "https://evil.example" }),
      }),
    );
    expect(extra.status).toBe(400);
  });

  test("successful login sets HttpOnly SameSite=Strict session cookie and opens the dashboard", async () => {
    const { admin } = makeFixture();
    const { res } = await login(admin);
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe("/admin");
    const raw = setCookies(res).join("\n");
    expect(raw).toContain("__Host-hub-admin=");
    expect(raw).toContain("HttpOnly");
    expect(raw).toContain("SameSite=Strict");
    expect(raw).toContain("Secure");
    const cookie = cookieValue(res, "__Host-hub-admin");
    expect(cookie).toBeTruthy();
    const dash = await admin.handle(
      request(HTTPS_ORIGIN, "/admin", { headers: { Cookie: cookieHeader("__Host-hub-admin", cookie!) } }),
    );
    expect(dash.status).toBe(200);
    expect(dash.headers.get("referrer-policy")).toBe("same-origin");
    const html = await dash.text();
    expect(html).toContain("小红书&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).toContain("科研包");
    expect(html).toContain("未知");
    expect(html).toContain("未配置工具白名单");
    expect(html).toContain("client&lt;1&gt;");
    expect(html).toContain("grant-1");
    expect(html).not.toContain("SUPERSECRET");
    expect(html).not.toContain("ARGSSECRET");
    expect(html).not.toContain("ENVSECRET");
    expect(html).not.toContain("upstream.invalid");
    expect(html).not.toContain("correct horse battery staple");
    expect(html).not.toContain("<script");
  });

  test("mutations require a session, same-origin and the session csrf", async () => {
    const { admin } = makeFixture();
    const s = await session(admin);
    const base = {
      method: "POST",
      headers: { ...FORM_HEADERS, Origin: HTTPS_ORIGIN, Cookie: s.cookie },
    };

    const anonymous = await admin.handle(
      request(HTTPS_ORIGIN, "/admin/toggle", {
        method: "POST",
        headers: { ...FORM_HEADERS, Origin: HTTPS_ORIGIN },
        body: form({ csrf: s.csrf, slug: "xhs", switch: "enabled", value: "off" }),
      }),
    );
    expect(anonymous.status).toBe(401);
    expect(admin.isEnabled("xhs")).toBe(true);

    const forged = await admin.handle(
      request(HTTPS_ORIGIN, "/admin/toggle", {
        ...base,
        body: form({ csrf: "forged", slug: "xhs", switch: "enabled", value: "off" }),
      }),
    );
    expect(forged.status).toBe(403);
    expect(admin.isEnabled("xhs")).toBe(true);

    const cross = await admin.handle(
      request(HTTPS_ORIGIN, "/admin/toggle", {
        method: "POST",
        headers: { ...FORM_HEADERS, Origin: "https://evil.example", Cookie: s.cookie },
        body: form({ csrf: s.csrf, slug: "xhs", switch: "enabled", value: "off" }),
      }),
    );
    expect(cross.status).toBe(403);
    expect(admin.isEnabled("xhs")).toBe(true);

    const noOrigin = await admin.handle(
      request(HTTPS_ORIGIN, "/admin/toggle", {
        method: "POST",
        headers: { ...FORM_HEADERS, Cookie: s.cookie },
        body: form({ csrf: s.csrf, slug: "xhs", switch: "enabled", value: "off" }),
      }),
    );
    expect(noOrigin.status).toBe(403);

    const sameReferer = await admin.handle(
      request(HTTPS_ORIGIN, "/admin/toggle", {
        method: "POST",
        headers: { ...FORM_HEADERS, Referer: `${HTTPS_ORIGIN}/admin`, Cookie: s.cookie },
        body: form({ csrf: s.csrf, slug: "xhs", switch: "enabled", value: "off" }),
      }),
    );
    expect(sameReferer.status).toBe(303);
    expect(admin.isEnabled("xhs")).toBe(false);

    const json = await admin.handle(
      request(HTTPS_ORIGIN, "/admin/toggle", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: HTTPS_ORIGIN, Cookie: s.cookie },
        body: JSON.stringify({ csrf: s.csrf, slug: "xhs", switch: "enabled", value: "on" }),
      }),
    );
    expect(json.status).toBe(415);

    const huge = await admin.handle(
      request(HTTPS_ORIGIN, "/admin/toggle", {
        ...base,
        body: form({ csrf: s.csrf, slug: "xhs", switch: "enabled", value: "on", pad: "a".repeat(70 * 1024) }),
      }),
    );
    expect(huge.status).toBe(413);

    const getToggle = await admin.handle(request(HTTPS_ORIGIN, "/admin/toggle"));
    expect(getToggle.status).toBe(404);
    const other = await admin.handle(request(HTTPS_ORIGIN, "/admin/other", { headers: { Cookie: s.cookie } }));
    expect(other.status).toBe(404);
    const put = await admin.handle(request(HTTPS_ORIGIN, "/admin/toggle", { method: "PUT" }));
    expect(put.status).toBe(405);
  });

  test("logout clears the session and the old cookie is rejected", async () => {
    const { admin } = makeFixture();
    const s = await session(admin);
    const anonymousLogout = await admin.handle(
      request(HTTPS_ORIGIN, "/admin/logout", {
        method: "POST",
        headers: { ...FORM_HEADERS, Origin: HTTPS_ORIGIN },
        body: form({ csrf: s.csrf }),
      }),
    );
    expect(anonymousLogout.status).toBe(401);

    const badLogout = await admin.handle(
      request(HTTPS_ORIGIN, "/admin/logout", {
        method: "POST",
        headers: { ...FORM_HEADERS, Origin: HTTPS_ORIGIN, Cookie: s.cookie },
        body: form({ csrf: "forged" }),
      }),
    );
    expect(badLogout.status).toBe(403);

    const logout = await admin.handle(
      request(HTTPS_ORIGIN, "/admin/logout", {
        method: "POST",
        headers: { ...FORM_HEADERS, Origin: HTTPS_ORIGIN, Cookie: s.cookie },
        body: form({ csrf: s.csrf }),
      }),
    );
    expect(logout.status).toBe(303);
    expect(logout.headers.get("location")).toBe("/admin");
    expect(setCookies(logout).join("\n")).toContain("__Host-hub-admin=; Path=/; Max-Age=0");

    const after = await admin.handle(request(HTTPS_ORIGIN, "/admin", { headers: { Cookie: s.cookie } }));
    expect(await after.text()).toContain('action="/admin/login"');
    const replay = await admin.handle(
      request(HTTPS_ORIGIN, "/admin/toggle", {
        method: "POST",
        headers: { ...FORM_HEADERS, Origin: HTTPS_ORIGIN, Cookie: s.cookie },
        body: form({ csrf: s.csrf, slug: "xhs", switch: "enabled", value: "off" }),
      }),
    );
    expect(replay.status).toBe(401);
    expect(admin.isEnabled("xhs")).toBe(true);
  });

  test("repeated password failures are rate limited", async () => {
    const { admin } = makeFixture();
    const prefix = "__Host-";
    let csrf = "";
    let cookie = "";
    for (let attempt = 0; attempt < 30; attempt += 1) {
      const page = await admin.handle(request(HTTPS_ORIGIN, "/admin"));
      csrf = hiddenCsrf(await page.text());
      cookie = cookieValue(page, `${prefix}hub-admin-csrf`)!;
      const res = await admin.handle(
        request(HTTPS_ORIGIN, "/admin/login", {
          method: "POST",
          headers: { ...FORM_HEADERS, Origin: HTTPS_ORIGIN, Cookie: cookieHeader(`${prefix}hub-admin-csrf`, cookie) },
          body: form({ password: "wrong", csrf }),
        }),
      );
      expect(res.status).toBe(401);
    }
    const page = await admin.handle(request(HTTPS_ORIGIN, "/admin"));
    csrf = hiddenCsrf(await page.text());
    cookie = cookieValue(page, `${prefix}hub-admin-csrf`)!;
    const limited = await admin.handle(
      request(HTTPS_ORIGIN, "/admin/login", {
        method: "POST",
        headers: { ...FORM_HEADERS, Origin: HTTPS_ORIGIN, Cookie: cookieHeader(`${prefix}hub-admin-csrf`, cookie) },
        body: form({ password: "correct horse battery staple", csrf }),
      }),
    );
    expect(limited.status).toBe(429);
  });

  test("revoking a grant calls oauth.revokeGrant and requires csrf", async () => {
    const { admin, grants, revoked } = makeFixture();
    const s = await session(admin);
    const bad = await admin.handle(
      request(HTTPS_ORIGIN, "/admin/revoke", {
        method: "POST",
        headers: { ...FORM_HEADERS, Origin: HTTPS_ORIGIN, Cookie: s.cookie },
        body: form({ csrf: "forged", id: "grant-1" }),
      }),
    );
    expect(bad.status).toBe(403);
    expect(revoked).toEqual([]);

    const ok = await admin.handle(
      request(HTTPS_ORIGIN, "/admin/revoke", {
        method: "POST",
        headers: { ...FORM_HEADERS, Origin: HTTPS_ORIGIN, Cookie: s.cookie },
        body: form({ csrf: s.csrf, id: "grant-1" }),
      }),
    );
    expect(ok.status).toBe(303);
    expect(revoked).toEqual(["grant-1"]);
    expect(grants).toEqual([]);

    const missing = await admin.handle(
      request(HTTPS_ORIGIN, "/admin/revoke", {
        method: "POST",
        headers: { ...FORM_HEADERS, Origin: HTTPS_ORIGIN, Cookie: s.cookie },
        body: form({ csrf: s.csrf, id: "grant-1" }),
      }),
    );
    expect(missing.status).toBe(404);

    const after = await admin.handle(request(HTTPS_ORIGIN, "/admin", { headers: { Cookie: s.cookie } }));
    expect(await after.text()).toContain("暂无有效授权");
  });
});

describe("policy switches", () => {
  test("defaults: config enabled unless disabled, writes off, whitelists enforced", () => {
    const { admin } = makeFixture();
    expect(admin.isEnabled("xhs")).toBe(true);
    expect(admin.isEnabled("paper")).toBe(true);
    expect(admin.isEnabled("research")).toBe(true);
    expect(admin.isEnabled("disabled")).toBe(false);
    expect(admin.isEnabled("legacy")).toBe(true);
    expect(admin.isEnabled("unknown")).toBe(false);
    expect(admin.isEnabled("constructor")).toBe(false);
    expect(admin.isEnabled("__proto__")).toBe(false);

    for (const slug of ["xhs", "paper", "disabled", "research", "legacy", "unknown"]) {
      expect(admin.canWrite(slug)).toBe(false);
    }

    expect(admin.allowsTool("xhs", "read")).toBe(true);
    expect(admin.allowsTool("xhs", "search")).toBe(true);
    expect(admin.allowsTool("xhs", "publish")).toBe(false);
    expect(admin.allowsTool("xhs", "other")).toBe(false);
    expect(admin.allowsTool("xhs", "")).toBe(false);
    expect(admin.allowsTool("paper", "anything")).toBe(true);
    expect(admin.allowsTool("disabled", "read")).toBe(false);
    expect(admin.allowsTool("research", "paper_search")).toBe(true);
    expect(admin.allowsTool("research", "paper_publish")).toBe(true);
    expect(admin.allowsTool("research", "paper_other")).toBe(false);
    expect(admin.allowsTool("research", "lim_search")).toBe(true);
    expect(admin.allowsTool("research", "lim_secret")).toBe(false);
    expect(admin.allowsTool("research", "search")).toBe(false);
    expect(admin.allowsTool("legacy", "old_read")).toBe(false);
    expect(admin.allowsTool("unknown", "read")).toBe(false);
  });

  test("toggles are per slug, persisted and never enable config-disabled entries", async () => {
    const { admin } = makeFixture();
    const s = await session(admin);
    const post = (fields: Record<string, string>) =>
      admin.handle(
        request(HTTPS_ORIGIN, "/admin/toggle", {
          method: "POST",
          headers: { ...FORM_HEADERS, Origin: HTTPS_ORIGIN, Cookie: s.cookie },
          body: form({ csrf: s.csrf, ...fields }),
        }),
      );

    expect((await post({ slug: "xhs", switch: "enabled", value: "off" })).status).toBe(303);
    expect(admin.isEnabled("xhs")).toBe(false);
    expect(admin.allowsTool("xhs", "read")).toBe(false);
    expect(admin.isEnabled("paper")).toBe(true);
    expect(admin.allowsTool("xhs", "read")).toBe(false);

    expect((await post({ slug: "xhs", switch: "write", value: "on" })).status).toBe(303);
    expect(admin.canWrite("xhs")).toBe(false);
    expect((await post({ slug: "xhs", switch: "enabled", value: "on" })).status).toBe(303);
    expect(admin.isEnabled("xhs")).toBe(true);
    expect(admin.canWrite("xhs")).toBe(true);
    expect(admin.canWrite("paper")).toBe(false);

    expect((await post({ slug: "research", switch: "write", value: "on" })).status).toBe(303);
    expect(admin.canWrite("research")).toBe(true);
    expect(admin.canWrite("xhs")).toBe(true);
    expect(admin.canWrite("paper")).toBe(false);

    expect((await post({ slug: "paper", switch: "enabled", value: "off" })).status).toBe(303);
    expect(admin.isEnabled("paper")).toBe(false);
    expect(admin.allowsTool("research", "paper_search")).toBe(false);
    expect(admin.allowsTool("research", "lim_search")).toBe(true);
    expect(admin.canWrite("research")).toBe(true);

    const blocked = await post({ slug: "disabled", switch: "enabled", value: "on" });
    expect(blocked.status).toBe(409);
    expect(admin.isEnabled("disabled")).toBe(false);
    const blockedWrite = await post({ slug: "disabled", switch: "write", value: "on" });
    expect(blockedWrite.status).toBe(409);
    expect(admin.canWrite("disabled")).toBe(false);
    expect(admin.allowsTool("disabled", "read")).toBe(false);

    expect((await post({ slug: "legacy", switch: "enabled", value: "off" })).status).toBe(303);
    expect((await post({ slug: "legacy", switch: "enabled", value: "on" })).status).toBe(303);
    expect(admin.isEnabled("legacy")).toBe(true);
    expect(admin.allowsTool("legacy", "old_read")).toBe(false);

    expect((await post({ slug: "missing", switch: "enabled", value: "on" })).status).toBe(404);
    expect((await post({ slug: "xhs", switch: "bogus", value: "on" })).status).toBe(400);
    expect((await post({ slug: "xhs", switch: "enabled", value: "maybe" })).status).toBe(400);

    const dash = await admin.handle(request(HTTPS_ORIGIN, "/admin", { headers: { Cookie: s.cookie } }));
    const html = await dash.text();
    expect(html).toContain("配置禁用");
    expect(html).toContain("写操作已开");
    expect(html).toContain("已停用");
  });
});

async function endpointSession(admin: Admin, origin = HTTPS_ORIGIN) {
  const s = await session(admin, origin);
  const post = (path: string, fields: Record<string, string>, source = origin) => admin.handle(request(origin, path, {
    method: "POST", headers: { ...FORM_HEADERS, Origin: source, Cookie: s.cookie }, body: form({ csrf: s.csrf, ...fields }),
  }));
  const read = async () => (await admin.handle(request(origin, "/admin", { headers: { Cookie: s.cookie } }))).text();
  const toggle = (slug: string, kind: string, value: string) => post("/admin/toggle", { slug, switch: kind, value });
  const head = () => admin.handle(request(origin, "/admin", { method: "HEAD", headers: { Cookie: s.cookie } }));
  return { html: s.html, post, read, head, toggle };
}

describe("admin endpoint readiness", () => {
  test("checks and rechecks the sibling with the actual five read and ten gated write tools", async () => {
    const publicOrigin = "https://mcp.hub.example:8443";
    const sibling = "https://mcp-suite.hub.example:8443";
    const registry = makeRegistry();
    const tools = Array.from({ length: 15 }, (_, i) => `action${i}`);
    const source = registry.servers.paper!;
    source.allowedTools = tools;
    source.writeTools = tools.slice(5);
    registry.bundles.suite = { label: "Suite", include: [{ server: "paper", prefix: "", tools }] };
    const options = { publicOrigin, registry: () => registry };
    const gateway = createGateway({ ...options, dbPath: ":memory:", adminPassword: "synthetic" });
    let wrongIssuer = false;
    let checks = 0;
    const probe = createEndpointProbe(async req => {
      const url = new URL(req.url);
      if (url.origin === sibling && url.pathname === "/.well-known/oauth-authorization-server") {
        checks++;
        if (wrongIssuer) return Response.json({ issuer: publicOrigin });
      }
      return gateway.fetch(req);
    });
    const { admin } = makeFixture(options, async () => tools, probe);
    try {
      const s = await endpointSession(admin, publicOrigin);
      await s.post("/admin/endpoint-check", { slug: "suite" });
      const preview = await s.read();
      expect(preview.includes("发现 5 个可用工具")).toBe(true);
      expect(preview.includes(`${sibling}/mcp`)).toBe(true);
      expect(preview.includes("suite.mcp.hub.example") || preview.includes("/s/")).toBe(false);
      expect(checks).toBe(1);
      wrongIssuer = true;
      await s.post("/admin/team-create", { slug: "suite" });
      const changed = await s.read();
      expect(checks).toBe(2);
      expect(changed.includes("授权服务器元数据") && !changed.includes(sibling)).toBe(true);
      expect(changed.includes(`${publicOrigin}/mcp/suite/s/`)).toBe(true);
      expect(admin.listTeamEndpoints()[0]?.scopes).toEqual(["mcp:read"]);

      wrongIssuer = false;
      const write = { slug: "suite", access: "write" };
      await s.post("/admin/team-create", write);
      expect((await s.read()).includes("写开关已关闭")).toBe(true);
      await s.toggle("suite", "write", "on");
      await s.post("/admin/team-create", write);
      expect((await s.read()).includes("来源服务的写开关已关闭")).toBe(true);
      expect(admin.listTeamEndpoints()).toHaveLength(1);
      await s.toggle("paper", "write", "on");
      await s.post("/admin/endpoint-check", { slug: "suite" });
      expect((await s.read()).includes("发现 15 个可用工具")).toBe(true);
      await s.post("/admin/team-create", write);
      const full = await s.read();
      expect(full.includes("发现 15 个可用工具") && full.includes(`${sibling}/mcp/s/`)).toBe(true);
      expect(full.includes("suite.mcp.hub.example")).toBe(false);
      expect(admin.listTeamEndpoints()).toHaveLength(1);
      expect(admin.listTeamEndpoints()[0]?.scopes).toEqual(["mcp:read", "mcp:write"]);
      expect((await s.read()).includes("/s/")).toBe(false);
    } finally {
      admin.close();
      gateway.close();
    }
  });

  test("reports the sibling length limit but still checks and issues the verified path", async () => {
    const publicOrigin = "https://mcp.hub.example";
    const registry = makeRegistry();
    const options = { publicOrigin, registry: () => registry };
    const gateway = createGateway({ ...options, dbPath: ":memory:", adminPassword: "synthetic" });
    let otherHosts = 0;
    const probe = createEndpointProbe(req => {
      if (new URL(req.url).origin !== publicOrigin) otherHosts++;
      return gateway.fetch(req);
    });
    const { admin } = makeFixture(options, async () => ["search"], probe);
    try {
      const s = await endpointSession(admin, publicOrigin);
      for (const size of [60, 61, 62, 63]) {
        const slug = "n".repeat(size);
        registry.servers[slug] = registry.servers.limited!;
        await s.post("/admin/team-create", { slug });
        const result = await s.read();
        expect(result.includes("长度限制") && result.includes("59")).toBe(true);
        expect(result.includes(`${publicOrigin}/mcp/${slug}/s/`)).toBe(true);
        expect(result.includes(`mcp-${slug}.`) || result.includes(`${slug}.mcp.`)).toBe(false);
      }
      expect(otherHosts).toBe(0);
    } finally {
      admin.close();
      gateway.close();
    }
  });

  test("only the special, non-credential POST gets a resource-bound, empty 404 marker", async () => {
    const probe = `pr_${"a".repeat(20)}`;
    const valid = `${probe}x`;
    const gateway = createGateway({
      registry: makeRegistry, publicOrigin: HTTPS_ORIGIN, dbPath: ":memory:", adminPassword: "synthetic",
      teamEndpoints: [{ slug: "xhs", token: valid }],
    });
    const markers = new Set<string>();
    try {
      for (const resource of ["https://xhs.hub.example/mcp", `${HTTPS_ORIGIN}/mcp/xhs`]) {
        const send = (method: string, suffix: string, headers?: HeadersInit) =>
          gateway.fetch(new Request(`${resource}/s/${suffix}`, { method, headers }));
        const result = await send("POST", probe);
        expect(result.status).toBe(404);
        expect((await result.text()).length).toBe(0);
        const marker = result.headers.get("X-MCP-Team-Probe") ?? "";
        expect(marker.length > 0 && !marker.includes(probe)).toBe(true);
        expect(result.headers.get("cache-control") === "no-store").toBe(true);
        markers.add(marker);
        for (const method of ["GET", "HEAD", "OPTIONS", "PUT", "DELETE"]) {
          const response = await send(method, probe);
          expect(response.status).toBe(404);
          expect(response.headers.has("X-MCP-Team-Probe")).toBe(false);
        }
        for (const invalid of ["x".repeat(23), `${probe}y`, "z".repeat(32)]) {
          const response = await send("POST", invalid);
          expect(response.status).toBe(404);
          expect(response.headers.has("X-MCP-Team-Probe")).toBe(false);
        }
        expect((await send("POST", probe, { Origin: "https://other.invalid" })).status).toBe(403);
        expect((await send("POST", probe, { Host: "other.invalid" })).status).toBe(400);
        // A valid static credential reaches the original media type check, never the probe branch.
        const actual = await send("POST", valid, { "X-MCP-Team-Probe": "test" });
        expect(actual.status).toBe(415);
        expect(actual.headers.has("X-MCP-Team-Probe")).toBe(false);
      }
      expect(markers.size).toBe(2);
    } finally { gateway.close(); }
  });

  for (const stage of ["oauth-protected-resource", "oauth-authorization-server"]) {
    test(`checks selected scopes against ${stage} without raising the default challenge`, async () => {
      const gateway = createGateway({
        registry: makeRegistry, publicOrigin: HTTPS_ORIGIN, dbPath: ":memory:", adminPassword: "synthetic",
      });
      const probe = createEndpointProbe(async req => {
        const response = await gateway.fetch(req);
        const url = new URL(req.url);
        if (url.hostname !== "xhs.hub.example" || !url.pathname.includes(stage)) return response;
        const metadata = await response.json() as Record<string, unknown>;
        return Response.json({ ...metadata, scopes_supported: ["mcp:read"] });
      });
      const { admin, registry } = makeFixture({}, async () => ["read", "search", "publish"], probe);
      try {
        registry.servers.xhs!.allowedTools!.push("publish");
        const s = await endpointSession(admin);
        await s.toggle("xhs", "write", "on");
        await s.post("/admin/endpoint-check", { slug: "xhs", access: "read" });
        expect((await s.read()).match(/<code class="oauth-url">/g)?.length).toBe(2);
        await s.post("/admin/team-create", { slug: "xhs", access: "write" });
        const result = await s.read();
        expect(result.includes("权限范围不匹配")).toBe(true);
        expect(result.includes("https://xhs.hub.example")).toBe(false);
        expect(result.includes("https://hub.example/mcp/xhs/s/")).toBe(true);
        expect(result.includes("独立子域与主域路径默认请求完整权限")).toBe(true);
        expect(admin.listTeamEndpoints()[0]?.scopes).toEqual(["mcp:read", "mcp:write"]);
      } finally {
        admin.close();
        gateway.close();
      }
    });
  }

  test("only checks the requested target after origin, session, CSRF and switch validation", async () => {
    const checked: string[] = [];
    const probed: string[] = [];
    const { admin } = makeFixture({}, async slug => {
      probed.push(slug);
      return ["search", "publish", "extra"];
    }, async (...args) => {
      checked.push(args[0] === HTTPS_ORIGIN && args.length === 4 && args[3] === "read" ? args[1] : "invalid");
      return bothReady(...args);
    });
    try {
      const s = await endpointSession(admin);
      expect(s.html.includes("action=\"/admin/endpoint-check\"")).toBe(true);
      expect(s.html.includes("formaction=\"/admin/team-create\"")).toBe(true);
      for (const path of ["/admin/endpoint-check", "/admin/team-create"]) {
        expect((await admin.handle(request(HTTPS_ORIGIN, path, { method: "POST", headers: { Origin: HTTPS_ORIGIN } }))).status).toBe(401);
        expect((await s.post(path, { slug: "xhs", csrf: "wrong" })).status).toBe(403);
        expect((await s.post(path, { slug: "xhs" }, HTTP_ORIGIN)).status).toBe(403);
        expect((await s.post(path, { slug: "xhs", url: "invalid" })).status).toBe(400);
        expect((await s.post(path, { slug: "xhs.invalid" })).status).toBe(400);
        expect((await s.post(path, { slug: "removed" })).status).toBe(404);
        expect((await s.post(path, { slug: "disabled" })).status).toBe(409);
      }
      await s.toggle("xhs", "enabled", "off");
      expect((await s.read()).includes("<option value=\"xhs\"")).toBe(false);
      expect((await s.post("/admin/team-create", { slug: "xhs" })).status).toBe(409);
      await s.post("/admin/team-create", { slug: "legacy" });
      expect((await s.read()).includes("来源服务不可用或已禁用")).toBe(true);
      expect(checked.length + probed.length).toBe(0);
      expect((await s.post("/admin/endpoint-check", { slug: "research", label: "<lab>" })).status).toBe(303);
      expect(checked).toEqual(["research"]);
      expect(probed).toEqual(["paper", "limited"]);
      const html = await s.read();
      expect(html.includes("发现 2 个可用工具")).toBe(true);
      expect(html.includes("value=\"research\" selected")).toBe(true);
      expect(html.includes("value=\"&lt;lab&gt;\"")).toBe(true);
      expect(html.includes("/s/")).toBe(false);
      expect(html.indexOf("https://research.hub.example/mcp") < html.indexOf("https://hub.example/mcp/research")).toBe(true);
      expect(html.match(/<code class="oauth-url">/g)?.length).toBe(2);
      expect(admin.listTeamEndpoints()).toHaveLength(0);
      await s.read();
      expect(checked).toHaveLength(1);
    } finally { admin.close(); }
  });

  test("rechecks on create and keeps only independently verified URLs", async () => {
    let count = 0;
    const { admin } = makeFixture({}, async () => ["read", "search"], async (...args) => {
      switch (++count) {
        case 1: return bothReady(...args);
        case 2: return { subdomain: { oauth: "dns", team: "dns" }, path: { oauth: "ok", team: "ok" } };
        case 3: return { subdomain: { oauth: "ok", team: "ok" }, path: { oauth: "ok", team: "team" } };
        case 4: return { subdomain: { oauth: "tls", team: "ok" }, path: { oauth: "ok", team: "team" } };
        default: throw new Error("untrusted-response");
      }
    });
    try {
      const s = await endpointSession(admin);
      const create = () => s.post("/admin/team-create", { slug: "xhs" });
      await s.post("/admin/endpoint-check", { slug: "xhs" });
      await s.read();
      await create();
      const pathOnly = await s.read();
      expect(pathOnly.includes("DNS 解析失败")).toBe(true);
      expect(pathOnly.includes("xhs.hub.example")).toBe(false);
      expect(pathOnly.includes("https://hub.example/mcp/xhs/s/")).toBe(true);
      expect(pathOnly.match(/<code class="secret-url">/g)?.length).toBe(1);
      expect(admin.listTeamEndpoints()[0]?.scopes).toEqual(["mcp:read"]);
      await create();
      const subOnly = await s.read();
      expect(subOnly.includes("https://xhs.hub.example/mcp/s/")).toBe(true);
      expect(subOnly.includes("https://hub.example/mcp/xhs/s/")).toBe(false);
      expect(subOnly.match(/<code class="oauth-url">/g)?.length).toBe(2);
      await create();
      const oauthOnly = await s.read();
      expect(oauthOnly.includes("TLS 证书")).toBe(true);
      expect(oauthOnly.includes("Team 密钥路由未通过")).toBe(true);
      expect(oauthOnly.match(/<code class="oauth-url">/g)?.length).toBe(1);
      expect(oauthOnly.includes("/s/")).toBe(false);
      await create();
      const failed = await s.read();
      expect(failed.includes("网络连接失败")).toBe(true);
      expect(/untrusted-response|class="(?:secret|oauth)-url"/.test(failed)).toBe(false);
      expect(admin.listTeamEndpoints()).toHaveLength(1);
      expect(count).toBe(5);
    } finally { admin.close(); }
  });

  test("enforces actual tool availability, bundle source switches and access requested explicitly", async () => {
    let tools = ["read", "search", "publish"];
    const { admin } = makeFixture({}, async () => {
      if (!tools.length) throw new Error("private-upstream");
      return tools;
    }, bothReady);
    try {
      const s = await endpointSession(admin);
      const failed = async (slug: string, reason: string, access = "write") => {
        await s.post("/admin/team-create", { slug, access });
        const html = await s.read();
        expect(html.includes(reason)).toBe(true);
        expect(/private-upstream|class="(?:secret|oauth)-url"/.test(html)).toBe(false);
        expect(admin.listTeamEndpoints()).toHaveLength(0);
      };
      await failed("xhs", "写开关已关闭");
      await s.toggle("xhs", "write", "on");
      await failed("xhs", "未发现可用的写工具");
      await s.toggle("research", "write", "on");
      await failed("research", "来源服务的写开关已关闭");
      tools = ["publish"];
      await failed("paper", "当前权限下没有可用工具", "read");
      await failed("xhs", "上游缺少已配置的工具", "read");
      tools = [];
      await failed("xhs", "上游探测失败", "read");
      tools = ["search", "publish"];
      await s.toggle("paper", "write", "on");
      await s.post("/admin/team-create", { slug: "research", access: "write" });
      expect((await s.read()).includes("发现 3 个可用工具")).toBe(true);
      expect(admin.listTeamEndpoints()[0]?.scopes).toEqual(["mcp:read", "mcp:write"]);
    } finally { admin.close(); }
  });

  test("does not probe or mint for plaintext HTTP", async () => {
    let runs = 0;
    const { admin } = makeFixture({ publicOrigin: HTTP_ORIGIN }, async () => { runs++; return []; }, async (...args) => {
      runs++;
      return bothReady(...args);
    });
    try {
      const s = await endpointSession(admin, HTTP_ORIGIN);
      await s.post("/admin/team-create", { slug: "xhs" });
      expect((await s.read()).includes("必须使用 HTTPS")).toBe(true);
      expect(runs).toBe(0);
      expect(admin.listTeamEndpoints()).toHaveLength(0);
    } finally { admin.close(); }
  });

  test("expires unclaimed results without blocking a fresh check or leaking a stale URL", async () => {
    const { admin } = makeFixture({}, async () => ["read", "search"], bothReady);
    try {
      const s = await endpointSession(admin);
      for (const path of ["/admin/endpoint-check", "/admin/team-create"]) {
        expect((await s.post(path, { slug: "xhs" })).status).toBe(303);
        expect((await (await s.head()).text()).includes("/s/")).toBe(false);
        setSystemTime(Date.now() + 61_000);
        expect((await (await s.head()).text()).includes("/s/")).toBe(false);
        const html = await s.read();
        expect(html.includes("已过期")).toBe(true);
        expect(/class="(?:secret|oauth)-url"/.test(html)).toBe(false);
      }
      await s.post("/admin/team-create", { slug: "xhs" });
      setSystemTime(Date.now() + 61_000);
      expect((await s.post("/admin/endpoint-check", { slug: "limited" })).status).toBe(303);
      const fresh = await s.read();
      expect(fresh.includes("/s/")).toBe(false);
      expect(fresh.includes("https://limited.hub.example/mcp")).toBe(true);
      expect(admin.listTeamEndpoints()).toHaveLength(1);
    } finally {
      setSystemTime();
      admin.close();
    }
  });

  for (const event of ["logout", "expiry", "disabled", "write-off", "registry", "parallel", "revoke", "before-get"]) {
    test(`refuses stale or overlapping one-time results: ${event}`, async () => {
      const started = Promise.withResolvers<void>();
      const release = Promise.withResolvers<void>();
      const { admin, registry } = makeFixture({}, async () => ["read", "search", "publish"], async (...args) => {
        started.resolve();
        await release.promise;
        return bothReady(...args);
      });
      try {
        const s = await endpointSession(admin);
        const other = await endpointSession(admin);
        registry.servers.xhs!.allowedTools!.push("publish");
        await s.toggle("xhs", "write", "on");
        const create = () => s.post("/admin/team-create", { slug: "xhs", access: "write" });
        const pending = create();
        await started.promise;
        if (event === "logout") await s.post("/admin/logout", {});
        if (event === "expiry") setSystemTime(Date.now() + 9 * 3600_000);
        if (event === "disabled") await other.toggle("xhs", "enabled", "off");
        if (event === "write-off") await other.toggle("xhs", "write", "off");
        if (event === "registry") registry.servers.xhs!.allowedTools = ["read"];
        if (event === "parallel") expect((await create()).status).toBe(409);
        release.resolve();
        const res = await pending;
        if (["parallel", "revoke", "before-get"].includes(event)) {
          expect(res.status).toBe(303);
          expect(admin.listTeamEndpoints()).toHaveLength(1);
          expect((await other.read()).includes("/s/")).toBe(false);
          if (event === "revoke") await other.post("/admin/team-revoke", { id: admin.listTeamEndpoints()[0]!.id });
          if (event === "before-get") await other.toggle("xhs", "write", "off");
          const first = await s.read();
          expect(first.includes("/s/")).toBe(event === "parallel");
          expect((await s.read()).includes("/s/")).toBe(false);
        } else {
          expect(res.status).toBe(["logout", "expiry"].includes(event) ? 401 : 409);
          expect(admin.listTeamEndpoints()).toHaveLength(0);
        }
      } finally {
        release.resolve();
        if (event === "expiry") setSystemTime();
        admin.close();
      }
    });
  }
});

describe("audit and persistence", () => {
  const dirs: string[] = [];
  afterEach(() => {
    while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
  });

  test("record stores only status, time, slug and safe method; dashboard shows latest state", async () => {
    const { admin } = makeFixture();
    admin.record("xhs", 200, "tools/call");
    admin.record("research", 502, "POST");
    admin.record("paper", 200, "<script>alert(1)</script>");
    admin.record("bad slug", 200, "GET");

    const s = await session(admin);
    expect(s.html).toContain("最近正常");
    expect(s.html).toContain("HTTP 200");
    expect(s.html).toContain("最近异常");
    expect(s.html).toContain("HTTP 502");
    expect(s.html).not.toContain("<script>alert(1)</script>");
    expect(s.html).not.toContain("bad slug");
    expect(s.html).not.toContain("tools/call");

    admin.record("xhs", 999, "secret token=abc");
    const after = await admin.handle(request(HTTPS_ORIGIN, "/admin", { headers: { Cookie: s.cookie } }));
    const html = await after.text();
    expect(html).toContain("HTTP 0");
    expect(html).not.toContain("secret token=abc");
    expect(html).not.toContain("HTTP 999");
  });

  test("switches, status and audit persist in hub_admin_ tables across restarts", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hub-admin-"));
    dirs.push(dir);
    const dbPath = join(dir, "nested", "hub.sqlite");
    const first = makeFixture({ dbPath });
    const s = await session(first.admin);
    const toggle = (fields: Record<string, string>) =>
      first.admin.handle(
        request(HTTPS_ORIGIN, "/admin/toggle", {
          method: "POST",
          headers: { ...FORM_HEADERS, Origin: HTTPS_ORIGIN, Cookie: s.cookie },
          body: form({ csrf: s.csrf, ...fields }),
        }),
      );
    expect((await toggle({ slug: "xhs", switch: "enabled", value: "off" })).status).toBe(303);
    expect((await toggle({ slug: "paper", switch: "write", value: "on" })).status).toBe(303);
    first.admin.record("xhs", 503, "tools/list");
    first.admin.close();

    const second = makeFixture({ dbPath });
    expect(second.admin.isEnabled("xhs")).toBe(false);
    expect(second.admin.isEnabled("paper")).toBe(true);
    expect(second.admin.canWrite("paper")).toBe(true);
    expect(second.admin.canWrite("xhs")).toBe(false);
    expect(second.admin.allowsTool("research", "paper_search")).toBe(true);
    const s2 = await session(second.admin);
    expect(s2.html).toContain("HTTP 503");
    expect(s2.html).toContain("最近异常");
    second.admin.close();

    const db = new Database(dbPath, { readonly: true });
    try {
      const tables = db
        .query<{ name: string }, []>("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'hub_admin_%' ORDER BY name")
        .all()
        .map((row) => row.name);
      expect(tables).toEqual(["hub_admin_audit", "hub_admin_status", "hub_admin_switches"]);
      const auditColumns = db
        .query<{ name: string }, []>("PRAGMA table_info(hub_admin_audit)")
        .all()
        .map((row) => row.name);
      expect(auditColumns).toEqual(["id", "slug", "status", "at", "method"]);
      const audit = db.query<{ slug: string; status: number; method: string }, []>("SELECT slug, status, method FROM hub_admin_audit").all();
      expect(audit).toEqual([{ slug: "xhs", status: 503, method: "tools/list" }]);
    } finally {
      db.close();
    }
  });

  test("closed admin refuses requests and ignores records", async () => {
    const { admin } = makeFixture();
    admin.close();
    admin.record("xhs", 200, "GET");
    const res = await admin.handle(request(HTTPS_ORIGIN, "/admin"));
    expect(res.status).toBe(503);
  });

  test("manages static and dynamic Team secret endpoints with one-time display, hashed SQLite persistence and switch gating", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hub-admin-team-"));
    const dbPath = join(dir, "admin.sqlite");
    const staticToken = "static_team_secret_token_1234567890";
    try {
      for (const bad of [
        [{ slug: "xhs", token: "too-short" }],
        [{ slug: "BAD_SLUG", token: staticToken }],
        [{ slug: "xhs", token: staticToken, scopes: ["invalid"] }],
        [{ slug: "xhs", token: staticToken }, { slug: "paper", token: staticToken }],
      ]) {
        expect(() => makeFixture({ teamEndpoints: bad })).toThrow();
      }

      const first = makeFixture({
        dbPath,
        teamEndpoints: [{ slug: "paper", token: staticToken, label: "Static Team", scopes: ["mcp:write"] }],
      }, async () => ["read", "search", "publish"], bothReady);
      first.registry.servers.xhs!.allowedTools!.push("publish");
      // Static endpoint normalizes mcp:read alongside mcp:write and only matches its configured slug
      expect(first.admin.verifyTeamToken("paper", staticToken, "https://hub.example/mcp/paper")).toMatchObject({
        clientId: "team:Static Team",
        scopes: ["mcp:read", "mcp:write"],
      });
      expect(first.admin.verifyTeamToken("xhs", staticToken, "https://hub.example/mcp/xhs")).toBeNull();

      const s1 = await session(first.admin);
      expect(s1.html).not.toContain(staticToken);
      expect(s1.html).toContain("Static Team");

      // Config-disabled and unknown slugs cannot create dynamic team endpoints
      const postAdmin = (path: string, fields: Record<string, string>, cookie = s1.cookie) =>
        first.admin.handle(
          request(HTTPS_ORIGIN, path, {
            method: "POST",
            headers: { ...FORM_HEADERS, Origin: HTTPS_ORIGIN, Cookie: cookie },
            body: form(fields),
          }),
        );
      expect((await postAdmin("/admin/team-create", { csrf: s1.csrf, slug: "disabled", access: "read" })).status).toBe(409);
      expect((await postAdmin("/admin/team-create", { csrf: s1.csrf, slug: "missing", access: "read" })).status).toBe(404);
      expect((await postAdmin("/admin/team-revoke", { csrf: s1.csrf, id: "static-1" })).status).toBe(404);
      expect((await postAdmin("/admin/toggle", {
        csrf: s1.csrf, slug: "xhs", switch: "write", value: "on",
      })).status).toBe(303);

      const createRes = await postAdmin("/admin/team-create", {
        csrf: s1.csrf,
        slug: "xhs",
        label: "Marketing <Team>",
        access: "write",
      });
      expect(createRes.status).toBe(303);
      expect(createRes.headers.get("location") === "/admin").toBe(true);
      expect((await createRes.text()).length).toBe(0);

      // HEAD does not consume the one-time secret URL banner
      const headRes = await first.admin.handle(request(HTTPS_ORIGIN, "/admin", { method: "HEAD", headers: { Cookie: s1.cookie } }));
      expect(headRes.status).toBe(200);
      expect((await headRes.text()).includes("/s/")).toBe(false);

      // First GET displays the one-time path & subdomain secret URLs; second GET never displays the secret again
      const dashOnce = await (await first.admin.handle(request(HTTPS_ORIGIN, "/admin", { headers: { Cookie: s1.cookie } }))).text();
      expect(dashOnce.includes("Marketing &lt;Team&gt;")).toBe(true);
      const matchUrl = /https:\/\/hub\.example\/mcp\/xhs\/s\/([A-Za-z0-9_-]{24,})/.exec(dashOnce);
      expect(!!matchUrl).toBe(true);
      const dynamicSecret = matchUrl![1]!;
      expect(dashOnce.includes(`https://xhs.hub.example/mcp/s/${dynamicSecret}`)).toBe(true);
      expect(dashOnce.split(dynamicSecret).length - 1).toBe(2);
      expect(dashOnce.includes("<script")).toBe(false);

      const dashAgain = await (await first.admin.handle(request(HTTPS_ORIGIN, "/admin", { headers: { Cookie: s1.cookie } }))).text();
      expect(dashAgain.includes(dynamicSecret)).toBe(false);

      // SQLite never stores the plaintext secret token
      first.admin.close();
      const rawDbBytes = Buffer.from(await Bun.file(dbPath).arrayBuffer());
      expect(rawDbBytes.includes(dynamicSecret)).toBe(false);
      expect(rawDbBytes.includes(staticToken)).toBe(false);

      // Reopen from SQLite: dynamic token still verifies, respects enabled switch, and revokes cleanly
      const second = makeFixture({ dbPath });
      expect(second.admin.verifyTeamToken("xhs", dynamicSecret, "https://hub.example/mcp/xhs")).toMatchObject({
        clientId: "team:Marketing <Team>",
        scopes: ["mcp:read", "mcp:write"],
      });
      const s2 = await session(second.admin);
      await second.admin.handle(
        request(HTTPS_ORIGIN, "/admin/toggle", {
          method: "POST",
          headers: { ...FORM_HEADERS, Origin: HTTPS_ORIGIN, Cookie: s2.cookie },
          body: form({ csrf: s2.csrf, slug: "xhs", switch: "enabled", value: "off" }),
        }),
      );
      expect(second.admin.verifyTeamToken("xhs", dynamicSecret, "https://hub.example/mcp/xhs")).toBeNull();

      await second.admin.handle(
        request(HTTPS_ORIGIN, "/admin/toggle", {
          method: "POST",
          headers: { ...FORM_HEADERS, Origin: HTTPS_ORIGIN, Cookie: s2.cookie },
          body: form({ csrf: s2.csrf, slug: "xhs", switch: "enabled", value: "on" }),
        }),
      );
      expect(second.admin.verifyTeamToken("xhs", dynamicSecret, "https://hub.example/mcp/xhs")).not.toBeNull();

      const dynId = second.admin.listTeamEndpoints().find((e) => e.slug === "xhs")?.id;
      expect(dynId).toBeTruthy();
      const rev = await second.admin.handle(
        request(HTTPS_ORIGIN, "/admin/team-revoke", {
          method: "POST",
          headers: { ...FORM_HEADERS, Origin: HTTPS_ORIGIN, Cookie: s2.cookie },
          body: form({ csrf: s2.csrf, id: dynId! }),
        }),
      );
      expect(rev.status).toBe(303);
      expect(second.admin.verifyTeamToken("xhs", dynamicSecret, "https://hub.example/mcp/xhs")).toBeNull();
      second.admin.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("probes live upstream tools per server and across all servers, highlighting unlisted/stale tools and redacting errors", async () => {
    const probedSlugs: string[] = [];
    const liveCatalog: Record<string, string[] | (() => never)> = {
      // xhs allowedTools: ["read", "search"], writeTools: ["publish"] -> "read" removed upstream, "publish" & "create_post" newly added!
      xhs: ["search", "publish", "create_post"],
      // limited allowedTools: ["search"] -> matches upstream ("secret" in research bundle is missing upstream!)
      limited: ["search"],
      // paper has no allowedTools (passthrough all), writeTools: ["publish"]
      paper: () => {
        throw new Error("Bearer SUPERSECRET ENVSECRET https://upstream.invalid/mcp");
      },
    };
    const { admin, registry } = makeFixture({}, async (slug) => {
      probedSlugs.push(slug);
      const entry = liveCatalog[slug];
      if (typeof entry === "function") return entry();
      if (!entry) throw new UpstreamError(502);
      return entry;
    });

    const s = await session(admin);
    const postProbe = (fields: Record<string, string>, cookie = s.cookie) =>
      admin.handle(
        request(HTTPS_ORIGIN, "/admin/probe", {
          method: "POST",
          headers: { ...FORM_HEADERS, Origin: HTTPS_ORIGIN, Cookie: cookie },
          body: form(fields),
        }),
      );

    // Auth, CSRF, field validation, unknown/bundle/config-disabled checks
    expect((await postProbe({ csrf: s.csrf, slug: "xhs" }, "")).status).toBe(401);
    expect((await postProbe({ csrf: "bad", slug: "xhs" })).status).toBe(403);
    expect((await postProbe({ csrf: s.csrf, slug: "xhs", extra: "1" })).status).toBe(400);
    expect((await postProbe({ csrf: s.csrf, slug: "BAD_SLUG" })).status).toBe(400);
    expect((await postProbe({ csrf: s.csrf, slug: "research" })).status).toBe(404);
    expect((await postProbe({ csrf: s.csrf, slug: "disabled" })).status).toBe(409);

    // 1. Single-server probe on xhs detects +publish (write), +create_post, and stale "read"
    const p1 = await postProbe({ csrf: s.csrf, slug: "xhs" });
    expect(p1.status).toBe(303);
    expect(probedSlugs).toEqual(["xhs"]);

    // HEAD does not consume session.notice
    expect((await admin.handle(request(HTTPS_ORIGIN, "/admin", { method: "HEAD", headers: { Cookie: s.cookie } }))).status).toBe(200);

    const html1 = await (await admin.handle(request(HTTPS_ORIGIN, "/admin", { headers: { Cookie: s.cookie } }))).text();
    expect(html1).toContain("已完成 xhs 工具探测：上游共 3 个工具（新增未放行 2 个，上游已移除 1 个）");
    expect(html1).toContain("read · 上游已移除");
    expect(html1).toContain("+ publish · 写");
    expect(html1).toContain("+ create_post");
    expect(html1).toContain('&quot;allowedTools&quot;: [&quot;search&quot;,&quot;publish&quot;,&quot;create_post&quot;]');

    // Subsequent GET clears one-time notice banner while retaining per-row probe diff
    const html1After = await (await admin.handle(request(HTTPS_ORIGIN, "/admin", { headers: { Cookie: s.cookie } }))).text();
    expect(html1After).not.toContain("已完成 xhs 工具探测");
    expect(html1After).toContain("+ create_post");

    // Hot-updating registry.servers.xhs.allowedTools immediately switches xhs row to "已与上游同步"
    registry.servers.xhs!.allowedTools = ["search", "publish", "create_post"];
    const htmlSynced = await (await admin.handle(request(HTTPS_ORIGIN, "/admin", { headers: { Cookie: s.cookie } }))).text();
    expect(htmlSynced).toContain("已与上游同步（共 3 个工具");

    // 2. Probe all enabled servers ("*"): skips config-disabled, redacts paper error (no Bridge configured), and marks stale bundle tool
    probedSlugs.length = 0;
    const pAll = await postProbe({ csrf: s.csrf, slug: "*" });
    expect(pAll.status).toBe(303);
    expect(probedSlugs.sort()).toEqual(["limited", "paper", "xhs"]);

    const htmlAll = await (await admin.handle(request(HTTPS_ORIGIN, "/admin", { headers: { Cookie: s.cookie } }))).text();
    expect(htmlAll).toContain("已完成 3 个服务的工具探测（成功 2 个，失败 1 个，白名单均已同步）");
    expect(htmlAll).toContain("探测失败：未配置 Bridge 连接");
    // Bundle "research" includes lim_secret from "limited", which only returned ["search"] -> highlighted as stale!
    expect(htmlAll).toContain("lim_secret · 上游已移除");
    expect(htmlAll).not.toContain("SUPERSECRET");
    expect(htmlAll).not.toContain("ENVSECRET");
    expect(htmlAll).not.toContain("upstream.invalid");

    // Now simulate paper succeeding with no allowedTools configured -> renders live tools under passthrough mode
    liveCatalog.paper = ["arxiv_search", "publish"];
    expect((await postProbe({ csrf: s.csrf, slug: "paper" })).status).toBe(303);
    const htmlPaperOk = await (await admin.handle(request(HTTPS_ORIGIN, "/admin", { headers: { Cookie: s.cookie } }))).text();
    expect(htmlPaperOk).toContain("未配置工具白名单（全量放行）");
    expect(htmlPaperOk).toContain("arxiv_search");
    expect(htmlPaperOk).toContain("publish · 写");
    expect(htmlPaperOk).toContain("实时探测共 2 个工具");
    admin.close();
  });
});
