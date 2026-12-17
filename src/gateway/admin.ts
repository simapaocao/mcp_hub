import { Database } from "bun:sqlite";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import type { GatewayOptions, GrantSummary, Policy } from "../shared/types";
import {
  renderDashboard,
  renderLoginPage,
  type BundleRow,
  type DashboardData,
  type ServerRow,
  type StatusInfo,
} from "./admin-ui";

export interface AdminOAuth {
  listGrants(): GrantSummary[];
  revokeGrant(id: string): boolean;
}

export interface Admin extends Policy {
  handle(req: Request): Promise<Response>;
  close(): void;
}

const BODY_LIMIT = 64 * 1024;
const SESSION_MS = 8 * 60 * 60 * 1000;
const LOGIN_WINDOW_MS = 60_000;
const LOGIN_MAX_FAILURES = 30;
const AUDIT_KEEP = 1000;
const SLUG = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const HTML_HEADERS: Record<string, string> = {
  "Content-Type": "text/html; charset=utf-8",
  "Cache-Control": "no-store",
  Pragma: "no-cache",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Content-Security-Policy":
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
};

interface Session {
  expiresAt: number;
  csrf: string;
}

interface SwitchRow {
  slug: string;
  kind: string;
  value: number;
}

interface StatusRow {
  slug: string;
  status: number;
  at: number;
  method: string;
}

const token = () => randomBytes(32).toString("base64url");
const hash = (value: string) => createHash("sha256").update(value, "utf8").digest("base64url");
const digestBuffer = (value: string) => createHash("sha256").update(value, "utf8").digest();

function safeEqual(a: string, b: string): boolean {
  return timingSafeEqual(digestBuffer(a), digestBuffer(b));
}

function safeMethod(method: unknown): string {
  if (typeof method !== "string") return "UNKNOWN";
  if (/^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/.test(method)) return method;
  if (/^[a-z][a-zA-Z0-9_-]{0,31}(?:\/[a-z][a-zA-Z0-9_-]{0,31})?$/.test(method)) return method;
  return "UNKNOWN";
}

function cookies(req: Request, name: string): string[] {
  const raw = req.headers.get("cookie");
  if (!raw) return [];
  const prefix = `${name}=`;
  const found: string[] = [];
  for (const part of raw.split(";")) {
    const item = part.trim();
    if (item.startsWith(prefix)) found.push(item.slice(prefix.length));
  }
  return found;
}

function parseOrigin(value: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error("Invalid publicOrigin");
  }
  if (!/^https?:$/.test(url.protocol) || url.href !== `${url.origin}/`) {
    throw new Error("Invalid publicOrigin");
  }
  return url;
}

async function readForm(req: Request): Promise<URLSearchParams | Response> {
  const type = req.headers.get("content-type") ?? "";
  if (!/^application\/x-www-form-urlencoded(?:\s*;|$)/i.test(type)) {
    return plain(415, "不支持的请求格式");
  }
  const declared = Number(req.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > BODY_LIMIT) return plain(413, "请求过大");
  if (!req.body) return new URLSearchParams();
  const chunks: Uint8Array[] = [];
  let size = 0;
  const reader = req.body.getReader();
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > BODY_LIMIT) {
        void reader.cancel().catch(() => {});
        return plain(413, "请求过大");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const form = new URLSearchParams(Buffer.concat(chunks, size).toString("utf8"));
  if (new Set(form.keys()).size !== form.size) return plain(400, "表单字段重复");
  return form;
}

function plain(status: number, message: string, extra: Record<string, string> = {}): Response {
  return new Response(message, {
    status,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
      ...extra,
    },
  });
}

export function createAdmin(options: GatewayOptions, oauth: AdminOAuth): Admin {
  if (typeof options.adminPassword !== "string" || !options.adminPassword.trim()) {
    throw new Error("HUB_ADMIN_PASSWORD is required");
  }
  if (typeof options.dbPath !== "string" || !options.dbPath) throw new Error("Invalid dbPath");
  if (typeof options.registry !== "function") throw new Error("Invalid registry");
  if (!oauth || typeof oauth.listGrants !== "function" || typeof oauth.revokeGrant !== "function") {
    throw new Error("Invalid OAuth provider");
  }
  const base = parseOrigin(options.publicOrigin);
  const secure = base.protocol === "https:";
  const prefix = secure ? "__Host-" : "";
  const sessionCookie = `${prefix}hub-admin`;
  const csrfCookie = `${prefix}hub-admin-csrf`;
  const passwordDigest = digestBuffer(options.adminPassword);

  if (options.dbPath !== ":memory:") mkdirSync(dirname(options.dbPath), { recursive: true });
  const db = new Database(options.dbPath, { create: true, strict: true });
  db.exec(`
    PRAGMA busy_timeout = 3000;
    CREATE TABLE IF NOT EXISTS hub_admin_switches (
      slug TEXT NOT NULL, kind TEXT NOT NULL, value INTEGER NOT NULL,
      PRIMARY KEY (slug, kind)
    );
    CREATE TABLE IF NOT EXISTS hub_admin_status (
      slug TEXT PRIMARY KEY, status INTEGER NOT NULL, at INTEGER NOT NULL, method TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS hub_admin_audit (
      id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL, status INTEGER NOT NULL,
      at INTEGER NOT NULL, method TEXT NOT NULL
    );
  `);

  const switches = new Map<string, boolean>();
  for (const row of db.query<SwitchRow, []>("SELECT slug, kind, value FROM hub_admin_switches").all()) {
    if (row.kind === "enabled" || row.kind === "write") switches.set(`${row.kind}:${row.slug}`, row.value === 1);
  }
  const statuses = new Map<string, StatusInfo>();
  for (const row of db.query<StatusRow, []>("SELECT slug, status, at, method FROM hub_admin_status").all()) {
    statuses.set(row.slug, { status: row.status, at: row.at, method: row.method });
  }
  const countRow = db.query<{ n: number }, []>("SELECT COUNT(*) AS n FROM hub_admin_audit").get();
  let auditRows = countRow?.n ?? 0;

  const sessions = new Map<string, Session>();
  let closed = false;
  let failureCount = 0;
  let failureWindow = 0;

  function findConfig(slug: string): { config: { enabled?: boolean; allowedTools?: string[] } } | null {
    if (typeof slug !== "string" || !slug) return null;
    const registry = options.registry();
    if (Object.hasOwn(registry.servers, slug)) return { config: registry.servers[slug]! };
    if (Object.hasOwn(registry.bundles, slug)) return { config: registry.bundles[slug]! };
    return null;
  }

  function isEnabled(slug: string): boolean {
    const found = findConfig(slug);
    if (!found || found.config.enabled === false) return false;
    return switches.get(`enabled:${slug}`) !== false;
  }

  function canWrite(slug: string): boolean {
    const found = findConfig(slug);
    if (!found || found.config.enabled === false) return false;
    if (!isEnabled(slug)) return false;
    return switches.get(`write:${slug}`) === true;
  }

  function allowsTool(slug: string, tool: string): boolean {
    if (typeof tool !== "string" || !tool) return false;
    const registry = options.registry();
    if (Object.hasOwn(registry.servers, slug)) {
      const config = registry.servers[slug]!;
      if (config.enabled === false || !isEnabled(slug)) return false;
      if (config.allowedTools && !config.allowedTools.includes(tool)) return false;
      return true;
    }
    if (Object.hasOwn(registry.bundles, slug)) {
      const bundle = registry.bundles[slug]!;
      if (bundle.enabled === false || !isEnabled(slug)) return false;
      for (const include of bundle.include) {
        if (typeof include.prefix !== "string" || !tool.startsWith(include.prefix)) continue;
        const raw = tool.slice(include.prefix.length);
        if (!include.tools.includes(raw)) continue;
        const source = Object.hasOwn(registry.servers, include.server) ? registry.servers[include.server] : undefined;
        if (!source || source.enabled === false || !isEnabled(include.server)) continue;
        if (source.allowedTools && !source.allowedTools.includes(raw)) continue;
        return true;
      }
      return false;
    }
    return false;
  }

  function record(slug: string, status: number, method?: string): void {
    if (closed || typeof slug !== "string" || !SLUG.test(slug)) return;
    const code = Number.isInteger(status) && status >= 100 && status <= 599 ? status : 0;
    const safe = safeMethod(method);
    const at = Date.now();
    statuses.set(slug, { status: code, at, method: safe });
    db.query("INSERT INTO hub_admin_status (slug, status, at, method) VALUES (?, ?, ?, ?) ON CONFLICT(slug) DO UPDATE SET status=excluded.status, at=excluded.at, method=excluded.method").run(slug, code, at, safe);
    db.query("INSERT INTO hub_admin_audit (slug, status, at, method) VALUES (?, ?, ?, ?)").run(slug, code, at, safe);
    auditRows += 1;
    if (auditRows > AUDIT_KEEP) {
      db.query("DELETE FROM hub_admin_audit WHERE id IN (SELECT id FROM hub_admin_audit ORDER BY id ASC LIMIT ?)").run(auditRows - AUDIT_KEEP);
      auditRows = AUDIT_KEEP;
    }
  }

  function serializeCookie(name: string, value: string, maxAge: number): string {
    return `${name}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=Strict${secure ? "; Secure" : ""}`;
  }

  function html(status: number, body: string, setCookies: string[] = []): Response {
    const headers = new Headers(HTML_HEADERS);
    for (const cookie of setCookies) headers.append("Set-Cookie", cookie);
    return new Response(body, { status, headers });
  }

  function redirect(location: string, setCookies: string[] = []): Response {
    const headers = new Headers({
      Location: location,
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    });
    for (const cookie of setCookies) headers.append("Set-Cookie", cookie);
    return new Response(null, { status: 303, headers });
  }

  function sessionOf(req: Request): Session | undefined {
    const values = cookies(req, sessionCookie);
    if (values.length !== 1 || !values[0]) return undefined;
    const key = hash(values[0]);
    const session = sessions.get(key);
    if (!session) return undefined;
    if (session.expiresAt <= Date.now()) {
      sessions.delete(key);
      return undefined;
    }
    return session;
  }

  function sameOrigin(req: Request): boolean {
    const origin = req.headers.get("origin");
    if (origin !== null) return origin === base.origin;
    const referer = req.headers.get("referer");
    if (referer === null) return false;
    try {
      return new URL(referer).origin === base.origin;
    } catch {
      return false;
    }
  }

  function passwordMatches(input: unknown): boolean {
    if (typeof input !== "string") return false;
    return timingSafeEqual(digestBuffer(input), passwordDigest);
  }

  function loginPage(req: Request, error?: string): Response {
    const csrf = token();
    return html(
      200,
      renderLoginPage({ csrf, error }),
      [serializeCookie(csrfCookie, csrf, 3600)],
    );
  }

  function dashboard(req: Request): Response {
    const session = sessionOf(req);
    if (!session) return loginPage(req);
    const registry = options.registry();
    const servers: ServerRow[] = Object.entries(registry.servers).map(([slug, config]) => ({
      slug,
      label: config.label,
      transport: config.transport,
      location: config.location,
      configEnabled: config.enabled !== false,
      enabled: isEnabled(slug),
      writable: canWrite(slug),
      allowedTools: config.allowedTools ? [...config.allowedTools] : null,
      writeTools: config.writeTools ? [...config.writeTools] : [],
      status: statuses.get(slug),
    }));
    const bundles: BundleRow[] = Object.entries(registry.bundles).map(([slug, config]) => ({
      slug,
      label: config.label,
      configEnabled: config.enabled !== false,
      enabled: isEnabled(slug),
      writable: canWrite(slug),
      includes: config.include.map((item) => {
        const source = Object.hasOwn(registry.servers, item.server) ? registry.servers[item.server] : undefined;
        return {
          server: item.server,
          prefix: item.prefix,
          tools: [...item.tools],
          writeTools: source?.writeTools ? [...source.writeTools] : [],
        };
      }),
      status: statuses.get(slug),
    }));
    let grants: GrantSummary[] = [];
    try {
      grants = oauth.listGrants();
    } catch {
      grants = [];
    }
    const data: DashboardData = {
      csrf: session.csrf,
      servers,
      bundles,
      grants,
    };
    return html(200, renderDashboard(data));
  }

  async function handleLogin(req: Request): Promise<Response> {
    const form = await readForm(req);
    if (form instanceof Response) return form;
    const keys = [...form.keys()];
    if (keys.some((key) => key !== "csrf" && key !== "password")) return plain(400, "无效的登录表单");
    const csrfValues = cookies(req, csrfCookie);
    const submitted = form.get("csrf") ?? "";
    if (csrfValues.length !== 1 || !csrfValues[0] || !safeEqual(submitted, csrfValues[0])) {
      return plain(403, "登录请求已失效，请刷新页面后重试");
    }
    const now = Date.now();
    if (now - failureWindow > LOGIN_WINDOW_MS) {
      failureWindow = now;
      failureCount = 0;
    }
    if (failureCount >= LOGIN_MAX_FAILURES) {
      return plain(429, "尝试次数过多，请稍后再试");
    }
    if (!passwordMatches(form.get("password") ?? "")) {
      failureCount += 1;
      const csrf = token();
      return html(
        401,
        renderLoginPage({ csrf, error: "密码错误" }),
        [serializeCookie(csrfCookie, csrf, 3600)],
      );
    }
    failureCount = 0;
    const raw = token();
    sessions.set(hash(raw), { expiresAt: now + SESSION_MS, csrf: token() });
    return redirect("/admin", [
      serializeCookie(sessionCookie, raw, Math.floor(SESSION_MS / 1000)),
      serializeCookie(csrfCookie, "", 0),
    ]);
  }

  async function handleLogout(req: Request): Promise<Response> {
    const session = sessionOf(req);
    if (!session) return plain(401, "未登录");
    const form = await readForm(req);
    if (form instanceof Response) return form;
    if ([...form.keys()].some((key) => key !== "csrf")) return plain(400, "无效的登出表单");
    if (!safeEqual(form.get("csrf") ?? "", session.csrf)) return plain(403, "CSRF 校验失败");
    const values = cookies(req, sessionCookie);
    if (values.length === 1 && values[0]) sessions.delete(hash(values[0]));
    return redirect("/admin", [serializeCookie(sessionCookie, "", 0)]);
  }

  function toggleSwitch(session: Session, form: URLSearchParams): Response {
    if ([...form.keys()].some((key) => !["csrf", "slug", "switch", "value"].includes(key))) {
      return plain(400, "无效的操作表单");
    }
    if (!safeEqual(form.get("csrf") ?? "", session.csrf)) return plain(403, "CSRF 校验失败");
    const slug = form.get("slug") ?? "";
    const kind = form.get("switch") ?? "";
    const rawValue = form.get("value") ?? "";
    if (kind !== "enabled" && kind !== "write") return plain(400, "未知的开关");
    let value: boolean;
    if (rawValue === "on" || rawValue === "1" || rawValue === "true") value = true;
    else if (rawValue === "off" || rawValue === "0" || rawValue === "false") value = false;
    else return plain(400, "无效的开关值");
    const registry = options.registry();
    const server = Object.hasOwn(registry.servers, slug) ? registry.servers[slug] : undefined;
    const bundle = Object.hasOwn(registry.bundles, slug) ? registry.bundles[slug] : undefined;
    if (!server && !bundle) return plain(404, "未知的服务或组合包");
    const config = server ?? bundle!;
    if (config.enabled === false) return plain(409, "配置中已禁用，后台不能启用");
    switches.set(`${kind}:${slug}`, value);
    db.query("INSERT INTO hub_admin_switches (slug, kind, value) VALUES (?, ?, ?) ON CONFLICT(slug, kind) DO UPDATE SET value=excluded.value").run(slug, kind, value ? 1 : 0);
    return redirect("/admin");
  }

  function revokeGrant(session: Session, form: URLSearchParams): Response {
    if ([...form.keys()].some((key) => key !== "csrf" && key !== "id")) {
      return plain(400, "无效的操作表单");
    }
    if (!safeEqual(form.get("csrf") ?? "", session.csrf)) return plain(403, "CSRF 校验失败");
    const id = form.get("id") ?? "";
    if (!id || id.length > 256) return plain(400, "无效的授权");
    if (!oauth.revokeGrant(id)) return plain(404, "授权不存在或已失效");
    return redirect("/admin");
  }

  async function handle(req: Request): Promise<Response> {
    if (closed) return plain(503, "管理后台不可用");
    let url: URL;
    try {
      url = new URL(req.url);
    } catch {
      return plain(400, "无效的请求地址");
    }
    const path = url.pathname;
    if (path !== "/admin" && !path.startsWith("/admin/")) return plain(404, "Not Found");
    const method = req.method.toUpperCase();
    if (method === "OPTIONS") return new Response(null, { status: 204 });
    if (method === "GET" || method === "HEAD") {
      if (path === "/admin" || path === "/admin/") return dashboard(req);
      return plain(404, "Not Found");
    }
    if (method !== "POST") return plain(405, "Method Not Allowed", { Allow: "GET, HEAD, POST, OPTIONS" });
    if (!sameOrigin(req)) return plain(403, "禁止跨站请求");

    if (path === "/admin/login") return handleLogin(req);
    if (path === "/admin/logout") return handleLogout(req);
    if (path === "/admin/toggle" || path === "/admin/revoke") {
      const session = sessionOf(req);
      if (!session) return plain(401, "未登录");
      const form = await readForm(req);
      if (form instanceof Response) return form;
      return path === "/admin/toggle" ? toggleSwitch(session, form) : revokeGrant(session, form);
    }
    return plain(404, "Not Found");
  }

  function close(): void {
    if (closed) return;
    closed = true;
    sessions.clear();
    db.close();
  }

  return { handle, isEnabled, canWrite, allowsTool, record, close };
}
