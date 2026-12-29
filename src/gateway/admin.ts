import { Database } from "bun:sqlite";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import type { GatewayOptions, GrantSummary, Policy, Principal, ServerConfig, TeamEndpointSummary } from "../shared/types";
import {
  renderDashboard,
  renderLoginPage,
  type BundleRow,
  type DashboardData,
  type EndpointCheck,
  type ProbeInfo,
  type ServerRow,
  type StatusInfo,
} from "./admin-ui";
import { registeredTarget, serviceOrigins, SLUG } from "./authority";
import { probeEndpoints, type EndpointProbe } from "./endpoint-probe";
import { createProxy } from "./proxy-http";
import { probeUpstreamTools, UpstreamError } from "./virtual-upstream";

export interface AdminOAuth {
  listGrants(): GrantSummary[];
  revokeGrant(id: string): boolean;
}

export type AdminProber = (slug: string, signal?: AbortSignal) => Promise<string[]>;

export interface Admin extends Policy {
  handle(req: Request): Promise<Response>;
  verifyTeamToken(slug: string, rawToken: string, resource: string): Principal | null;
  listTeamEndpoints(): TeamEndpointSummary[];
  close(): void;
}

const BODY_LIMIT = 64 * 1024;
const SESSION_MS = 8 * 60 * 60 * 1000;
const ENDPOINT_RESULT_MS = 60_000;
const LOGIN_WINDOW_MS = 60_000;
const LOGIN_MAX_FAILURES = 30;
const AUDIT_KEEP = 1000;
const HTML_HEADERS: Record<string, string> = {
  "Content-Type": "text/html; charset=utf-8",
  "Cache-Control": "no-store",
  Pragma: "no-cache",
  "Referrer-Policy": "same-origin",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Content-Security-Policy":
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
};

interface Session {
  expiresAt: number;
  csrf: string;
  checking?: boolean;
  endpoint?: {
    key: string;
    check: EndpointCheck;
    created?: { id: string; secret: string };
    timer: ReturnType<typeof setTimeout>;
  };
  notice?: string;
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

interface TeamEndpointRow {
  id: string;
  slug: string;
  label: string;
  tokenHash: string;
  scopes: string;
  createdAt: number;
}

interface TeamEndpointRecord {
  id: string;
  slug: string;
  label: string;
  tokenHash: string;
  tokenDigest: Buffer;
  scopes: string[];
  source: "admin" | "static";
  createdAt?: number;
}

const TEAM_TOKEN_PATTERN = /^[A-Za-z0-9_-]{24,256}$/;
const TEAM_SCOPES = ["mcp:read", "mcp:write"];

const token = () => randomBytes(32).toString("base64url");
const hash = (value: string) => createHash("sha256").update(value, "utf8").digest("base64url");
const digestBuffer = (value: string) => createHash("sha256").update(value, "utf8").digest();

function safeEqual(a: string, b: string): boolean {
  return timingSafeEqual(digestBuffer(a), digestBuffer(b));
}

function clearEndpoint(session: Session): void {
  if (!session.endpoint) return;
  clearTimeout(session.endpoint.timer);
  session.endpoint = undefined;
}

function expireEndpoint(session: Session): void {
  session.notice = session.endpoint?.created
    ? "Team 密钥显示已过期，请吊销未领取的入口并重新生成"
    : "入口检查结果已过期，请重新检查";
  clearEndpoint(session);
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

function probeErrorText(cause: unknown, config: ServerConfig, options: GatewayOptions): string {
  if (config.location === "bridge" && (!options.bridgeUrl || !options.bridgeToken?.trim())) {
    return "未配置 Bridge 连接";
  }
  const name = (cause as { name?: unknown })?.name;
  if (name === "TimeoutError" || name === "AbortError") {
    return "探测超时";
  }
  if (cause instanceof UpstreamError) {
    if (cause.status === 404) return "上游返回 HTTP 404";
    if (cause.status === 502) return "上游协议响应无效 (HTTP 502)";
    if (cause.status === 503) return "上游不可达或连接失败 (HTTP 503)";
  }
  return "上游探测失败";
}

export function createAdmin(
  options: GatewayOptions, oauth: AdminOAuth, prober?: AdminProber, endpointProbe: EndpointProbe = probeEndpoints,
): Admin {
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

  const staticEndpoints: TeamEndpointRecord[] = [];
  const seenStaticHashes = new Set<string>();
  for (const [idx, item] of (options.teamEndpoints ?? []).entries()) {
    if (!SLUG.test(item.slug) || !TEAM_TOKEN_PATTERN.test(item.token)) {
      throw new Error("Invalid static team endpoint");
    }
    const rawScopes = item.scopes ? [...new Set(item.scopes)] : ["mcp:read"];
    if (!rawScopes.length || rawScopes.some((s) => !TEAM_SCOPES.includes(s))) {
      throw new Error("Invalid static team endpoint scopes");
    }
    const normalizedScopes = rawScopes.includes("mcp:read") ? rawScopes : ["mcp:read", ...rawScopes];
    const label = item.label?.trim() || "Gemini Team";
    if (label.length > 64) throw new Error("Invalid static team endpoint label");
    const tokenHash = hash(item.token);
    if (seenStaticHashes.has(tokenHash)) throw new Error("Duplicate static team endpoint token");
    seenStaticHashes.add(tokenHash);
    staticEndpoints.push({
      id: `static-${idx + 1}`,
      slug: item.slug,
      label,
      tokenHash,
      tokenDigest: Buffer.from(tokenHash, "utf8"),
      scopes: normalizedScopes,
      source: "static",
    });
  }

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
    CREATE TABLE IF NOT EXISTS hub_team_endpoints (
      id TEXT PRIMARY KEY,
      slug TEXT NOT NULL,
      label TEXT NOT NULL,
      tokenHash TEXT NOT NULL UNIQUE,
      scopes TEXT NOT NULL,
      createdAt INTEGER NOT NULL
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
  const dynamicEndpoints = new Map<string, TeamEndpointRecord>();
  for (const row of db.query<TeamEndpointRow, []>(
    "SELECT id, slug, label, tokenHash, scopes, createdAt FROM hub_team_endpoints ORDER BY createdAt DESC",
  ).all()) {
    dynamicEndpoints.set(row.id, {
      id: row.id,
      slug: row.slug,
      label: row.label,
      tokenHash: row.tokenHash,
      tokenDigest: Buffer.from(row.tokenHash, "utf8"),
      scopes: row.scopes.split(" ").filter(Boolean),
      source: "admin",
      createdAt: row.createdAt,
    });
  }
  const countRow = db.query<{ n: number }, []>("SELECT COUNT(*) AS n FROM hub_admin_audit").get();
  let auditRows = countRow?.n ?? 0;

  const sessions = new Map<string, Session>();
  const probes = new Map<string, ProbeInfo>();
  let fallbackProxy: ReturnType<typeof createProxy> | undefined;
  let closed = false;
  let failureCount = 0;
  let failureWindow = 0;

  const executeProbe: AdminProber = prober ?? ((slug, signal) => {
    if (closed) throw new UpstreamError(503);
    fallbackProxy ??= createProxy(options);
    return probeUpstreamTools(options, fallbackProxy, slug, signal);
  });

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
      clearEndpoint(session);
      sessions.delete(key);
      return undefined;
    }
    if (session.endpoint && Date.now() - session.endpoint.check.at >= ENDPOINT_RESULT_MS) expireEndpoint(session);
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

  function listTeamEndpoints(): TeamEndpointSummary[] {
    const items: TeamEndpointSummary[] = [];
    for (const ep of staticEndpoints) {
      items.push({ id: ep.id, slug: ep.slug, label: ep.label, scopes: [...ep.scopes], source: "static" });
    }
    for (const ep of dynamicEndpoints.values()) {
      items.push({
        id: ep.id,
        slug: ep.slug,
        label: ep.label,
        scopes: [...ep.scopes],
        source: "admin",
        createdAt: ep.createdAt,
      });
    }
    return items;
  }

  function verifyTeamToken(slug: string, rawToken: string, resource: string): Principal | null {
    if (closed || !SLUG.test(slug) || !TEAM_TOKEN_PATTERN.test(rawToken)) return null;
    if (!isEnabled(slug)) return null;
    const candidate = Buffer.from(hash(rawToken), "utf8");
    let matched: TeamEndpointRecord | undefined;
    for (const ep of staticEndpoints) {
      if (ep.slug === slug && ep.tokenDigest.byteLength === candidate.byteLength && timingSafeEqual(ep.tokenDigest, candidate)) {
        matched = ep;
      }
    }
    for (const ep of dynamicEndpoints.values()) {
      if (ep.slug === slug && ep.tokenDigest.byteLength === candidate.byteLength && timingSafeEqual(ep.tokenDigest, candidate)) {
        matched = ep;
      }
    }
    if (!matched) return null;
    return {
      grantId: `team:${matched.id}`,
      clientId: `team:${matched.label}`,
      resource,
      scopes: [...matched.scopes],
    };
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
      probe: probes.get(slug),
    }));
    const bundles: BundleRow[] = Object.entries(registry.bundles).map(([slug, config]) => ({
      slug,
      label: config.label,
      configEnabled: config.enabled !== false,
      enabled: isEnabled(slug),
      writable: canWrite(slug),
      includes: config.include.map((item) => {
        const source = Object.hasOwn(registry.servers, item.server) ? registry.servers[item.server] : undefined;
        const sourceProbe = probes.get(item.server);
        return {
          server: item.server,
          prefix: item.prefix,
          tools: [...item.tools],
          writeTools: source?.writeTools ? [...source.writeTools] : [],
          upstreamTools: sourceProbe?.ok ? [...sourceProbe.upstreamTools] : undefined,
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
    const isHead = req.method.toUpperCase() === "HEAD";
    let endpointCheck: EndpointCheck | undefined;
    let notice = isHead ? undefined : session.notice;
    if (!isHead) {
      const pending = session.endpoint;
      clearEndpoint(session);
      session.notice = undefined;
      if (pending) {
        const { key, check, created } = pending;
        if (endpointState(check.slug)?.key !== key) {
          notice = created ? "配置或开关已变化，请吊销未领取的入口并重新生成" : "入口配置或开关已变化，请重新检查";
        } else {
          endpointCheck = check;
          const preferred = serviceOrigins(base, check.slug)?.preferred;
          // Only the first authenticated GET can construct URLs for verified routes.
          for (const route of check.routes) {
            if (check.error || route.oauth !== "ok") continue;
            if (route.kind === "subdomain" && !preferred) continue;
            route.oauthUrl = route.kind === "subdomain" ? `${preferred}/mcp` : `${base.origin}/mcp/${check.slug}`;
            if (created && route.team === "ok") route.teamUrl = `${route.oauthUrl}/s/${created.secret}`;
          }
        }
      }
    }
    const data: DashboardData = {
      csrf: session.csrf,
      servers,
      bundles,
      grants,
      teamEndpoints: listTeamEndpoints(),
      endpointCheck,
      notice,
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
    clearEndpoint(session);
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

  // Bind each check to its target and sources without saving upstream credentials.
  function endpointState(slug: string) {
    const registry = options.registry();
    const target = registeredTarget(registry, slug);
    if (!target) return;
    const { servers } = registry;
    const bundle = "include" in target ? target : undefined;
    const names = bundle ? [...new Set(bundle.include.map(item => item.server))] : [slug];
    const enabled = isEnabled(slug);
    const writable = canWrite(slug);
    const sources = names.map(name => ({
      name,
      config: Object.hasOwn(servers, name) ? servers[name] : undefined,
      enabled: isEnabled(name),
      writable: canWrite(name),
      tools: bundle?.include.filter(item => item.server === name).flatMap(item => item.tools),
    }));
    const key = hash(JSON.stringify({ bundle, enabled, writable, sources }));
    return { key, enabled, writable, sources };
  }

  async function discoverTools(
    sources: NonNullable<ReturnType<typeof endpointState>>["sources"], write: boolean, signal: AbortSignal,
  ): Promise<{ error?: string; toolCount?: number }> {
    const results = await Promise.all(sources.map(async ({ name, config, tools, writable }) => {
      if (!config) return { error: "组合包缺少来源服务" };
      const isWrite = (tool: string) => config.writeTools?.includes(tool) ?? false;
      const expected = (tools ?? config.allowedTools)?.filter(tool =>
        (!config.allowedTools || config.allowedTools.includes(tool)) && (write || !isWrite(tool)));
      if (expected?.length === 0) return { count: 0, writes: 0 };
      try {
        const upstream = new Set(await executeProbe(name, signal));
        const visible = expected ?? [...upstream].filter(tool => write || !isWrite(tool));
        if (visible.some(tool => !upstream.has(tool))) return { error: `${name}：上游缺少已配置的工具` };
        const writes = visible.filter(isWrite).length;
        if (writes && !writable) return { error: `${name}：来源服务的写开关已关闭` };
        return { count: visible.length, writes };
      } catch (cause) {
        return { error: `${name}：${probeErrorText(cause, config, options)}` };
      }
    }));
    const error = results.find(result => result.error)?.error;
    if (error) return { error };
    const toolCount = results.reduce((total, result) => total + (result.count ?? 0), 0);
    if (!toolCount) return { error: "当前权限下没有可用工具" };
    if (write && !results.some(result => result.writes)) return { error: "未发现可用的写工具" };
    return { toolCount };
  }

  async function checkEndpoint(req: Request, session: Session, form: URLSearchParams, create: boolean): Promise<Response> {
    if ([...form.keys()].some((key) => !["csrf", "slug", "label", "access"].includes(key))) {
      return plain(400, "无效的操作表单");
    }
    if (!safeEqual(form.get("csrf") ?? "", session.csrf)) return plain(403, "CSRF 校验失败");
    const slug = form.get("slug") ?? "";
    if (!SLUG.test(slug)) return plain(400, "无效的端点标识");
    const state = endpointState(slug);
    if (!state) return plain(404, "未知的服务或组合包");
    if (!state.enabled) return plain(409, "服务或组合包已禁用，无法检查或生成入口");
    const rawLabel = (form.get("label") ?? "").trim();
    if (rawLabel.length > 64 || /[\x00-\x1f\x7f]/.test(rawLabel)) return plain(400, "无效的备注名称");
    const label = create ? rawLabel || "Gemini Team" : rawLabel;
    const access = form.get("access") ?? (state.writable ? "write" : "read");
    if (access !== "read" && access !== "write") return plain(400, "无效的权限范围");
    if (session.checking) return plain(409, "已有检查或生成操作进行中，请稍候");
    if (req.signal.aborted) return plain(409, "请求已取消");

    session.checking = true;
    clearEndpoint(session);
    try {
      const { key, enabled, writable, sources } = state;
      const check: EndpointCheck = { slug, label, access, enabled, writable, create, at: Date.now(), routes: [] };
      const disabled = sources.find(source => !source.enabled || !source.config);
      if (!secure) check.error = "公网入口必须使用 HTTPS";
      else if (disabled) check.error = `${disabled.name}：组合包来源服务不可用或已禁用`;
      else if (access === "write" && !writable) check.error = "写开关已关闭，无法申请读写权限";
      else {
        const [network, tools] = await Promise.allSettled([
          endpointProbe(base.origin, slug, req.signal, access),
          discoverTools(sources, access === "write", req.signal),
        ]);
        if (closed || sessionOf(req) !== session) return plain(401, "登录已失效");
        if (req.signal.aborted) return plain(409, "请求已取消");
        if (endpointState(slug)?.key !== key) return plain(409, "入口配置或开关已变化，请重新检查");
        check.at = Date.now();
        if (tools.status === "fulfilled") Object.assign(check, tools.value);
        else check.error = "上游探测失败";
        for (const kind of ["subdomain", "path"] as const) {
          const route = network.status === "fulfilled" ? network.value[kind] : undefined;
          check.routes.push({ kind, oauth: route?.oauth ?? "network", team: route?.team ?? "network" });
        }
      }

      const ready = !check.error && check.routes.some(route => route.oauth === "ok" && route.team === "ok");
      const created = create && ready ? createTeamEndpoint(slug, label, access) : undefined;
      if (created?.replacedCount) check.replacedCount = created.replacedCount;
      const timer = setTimeout(expireEndpoint, Math.min(ENDPOINT_RESULT_MS, session.expiresAt - Date.now()), session);
      timer.unref();
      session.endpoint = { key, check, created, timer };
      return redirect("/admin");
    } finally {
      session.checking = false;
    }
  }

  function createTeamEndpoint(slug: string, label: string, access: "read" | "write") {
    const scopes = access === "write" ? ["mcp:read", "mcp:write"] : ["mcp:read"];

    const id = randomBytes(12).toString("base64url");
    const rawSecret = randomBytes(24).toString("base64url");
    const tokenHash = hash(rawSecret);
    const createdAt = Date.now();
    const replacedIds: string[] = [];
    for (const existing of dynamicEndpoints.values()) {
      if (existing.slug === slug && existing.label === label) replacedIds.push(existing.id);
    }
    db.transaction(() => {
      for (const oldId of replacedIds) {
        db.query("DELETE FROM hub_team_endpoints WHERE id=?").run(oldId);
      }
      db.query("INSERT INTO hub_team_endpoints (id, slug, label, tokenHash, scopes, createdAt) VALUES (?, ?, ?, ?, ?, ?)")
        .run(id, slug, label, tokenHash, scopes.join(" "), createdAt);
    })();
    for (const oldId of replacedIds) dynamicEndpoints.delete(oldId);
    dynamicEndpoints.set(id, {
      id,
      slug,
      label,
      tokenHash,
      tokenDigest: Buffer.from(tokenHash, "utf8"),
      scopes,
      source: "admin",
      createdAt,
    });
    return { id, secret: rawSecret, replacedCount: replacedIds.length };
  }

  function revokeTeamEndpoint(session: Session, form: URLSearchParams): Response {
    if ([...form.keys()].some((key) => key !== "csrf" && key !== "id")) {
      return plain(400, "无效的操作表单");
    }
    if (!safeEqual(form.get("csrf") ?? "", session.csrf)) return plain(403, "CSRF 校验失败");
    const id = form.get("id") ?? "";
    if (!id || id.length > 256) return plain(400, "无效的入口 ID");
    if (!dynamicEndpoints.has(id)) return plain(404, "入口不存在或不可删除");
    db.query("DELETE FROM hub_team_endpoints WHERE id=?").run(id);
    dynamicEndpoints.delete(id);
    for (const owner of sessions.values()) {
      if (owner.endpoint?.created?.id !== id) continue;
      clearEndpoint(owner);
      owner.notice = "Team 密钥已吊销";
    }
    return redirect("/admin");
  }

  async function probeOne(slug: string, config: ServerConfig, signal: AbortSignal): Promise<ProbeInfo> {
    const started = Date.now();
    try {
      const upstreamTools = await executeProbe(slug, signal);
      const info: ProbeInfo = {
        ok: true,
        at: Date.now(),
        durationMs: Math.max(0, Date.now() - started),
        upstreamTools,
      };
      if (!closed) probes.set(slug, info);
      return info;
    } catch (cause) {
      if (signal.aborted) throw cause;
      const info: ProbeInfo = {
        ok: false,
        at: Date.now(),
        durationMs: Math.max(0, Date.now() - started),
        upstreamTools: [],
        error: probeErrorText(cause, config, options),
      };
      if (!closed) probes.set(slug, info);
      return info;
    }
  }

  function hasToolDiff(config: ServerConfig, info: ProbeInfo): { unlisted: number; stale: number } {
    if (!info.ok || !config.allowedTools) return { unlisted: 0, stale: 0 };
    const allowedSet = new Set(config.allowedTools);
    const upstreamSet = new Set(info.upstreamTools);
    const unlisted = info.upstreamTools.filter((t) => !allowedSet.has(t)).length;
    const stale = config.allowedTools.filter((t) => !upstreamSet.has(t)).length;
    return { unlisted, stale };
  }

  async function probeTools(req: Request, session: Session, form: URLSearchParams): Promise<Response> {
    if ([...form.keys()].some((key) => key !== "csrf" && key !== "slug")) {
      return plain(400, "无效的操作表单");
    }
    if (!safeEqual(form.get("csrf") ?? "", session.csrf)) return plain(403, "CSRF 校验失败");
    const slug = form.get("slug") ?? "";
    const registry = options.registry();
    for (const key of probes.keys()) {
      if (!Object.hasOwn(registry.servers, key)) probes.delete(key);
    }

    if (slug === "*") {
      const entries = Object.entries(registry.servers).filter(([, cfg]) => cfg.enabled !== false);
      if (!entries.length) {
        session.notice = "当前没有可探测的启用服务";
        return redirect("/admin");
      }
      const results: Array<[ServerConfig, ProbeInfo]> = [];
      let cursor = 0;
      const workerCount = Math.min(entries.length, 6);
      await Promise.all(
        Array.from({ length: workerCount }, async () => {
          while (cursor < entries.length) {
            const index = cursor++;
            const [s, cfg] = entries[index]!;
            const info = await probeOne(s, cfg, req.signal);
            results.push([cfg, info]);
          }
        }),
      );
      let okCount = 0;
      let diffCount = 0;
      for (const [cfg, info] of results) {
        if (info.ok) {
          okCount += 1;
          const diff = hasToolDiff(cfg, info);
          if (diff.unlisted > 0 || diff.stale > 0) diffCount += 1;
        }
      }
      const failCount = results.length - okCount;
      const parts = [`成功 ${okCount} 个`];
      if (failCount > 0) parts.push(`失败 ${failCount} 个`);
      if (okCount > 0) parts.push(diffCount > 0 ? `${diffCount} 个服务存在白名单差异` : "白名单均已同步");
      session.notice = `已完成 ${results.length} 个服务的工具探测（${parts.join("，")}）`;
      return redirect("/admin");
    }

    if (!SLUG.test(slug)) return plain(400, "无效的服务标识");
    const server = Object.hasOwn(registry.servers, slug) ? registry.servers[slug] : undefined;
    if (!server) return plain(404, "未知的服务");
    if (server.enabled === false) return plain(409, "配置中已禁用，无法探测");

    const info = await probeOne(slug, server, req.signal);
    if (!info.ok) {
      session.notice = `探测 ${slug} 失败：${info.error}`;
    } else if (!server.allowedTools) {
      session.notice = `已完成 ${slug} 工具探测：上游共 ${info.upstreamTools.length} 个工具（全量放行）`;
    } else {
      const diff = hasToolDiff(server, info);
      if (!diff.unlisted && !diff.stale) {
        session.notice = `已完成 ${slug} 工具探测：上游共 ${info.upstreamTools.length} 个工具，与当前白名单完全一致`;
      } else {
        const parts: string[] = [];
        if (diff.unlisted) parts.push(`新增未放行 ${diff.unlisted} 个`);
        if (diff.stale) parts.push(`上游已移除 ${diff.stale} 个`);
        session.notice = `已完成 ${slug} 工具探测：上游共 ${info.upstreamTools.length} 个工具（${parts.join("，")}）`;
      }
    }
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
    if (
      path === "/admin/toggle" ||
      path === "/admin/revoke" ||
      path === "/admin/endpoint-check" ||
      path === "/admin/team-create" ||
      path === "/admin/team-revoke" ||
      path === "/admin/probe"
    ) {
      const session = sessionOf(req);
      if (!session) return plain(401, "未登录");
      const form = await readForm(req);
      if (form instanceof Response) return form;
      if (sessionOf(req) !== session) return plain(401, "登录已失效");
      if (path === "/admin/toggle") return toggleSwitch(session, form);
      if (path === "/admin/revoke") return revokeGrant(session, form);
      if (path === "/admin/endpoint-check" || path === "/admin/team-create") {
        return checkEndpoint(req, session, form, path === "/admin/team-create");
      }
      if (path === "/admin/team-revoke") return revokeTeamEndpoint(session, form);
      return probeTools(req, session, form);
    }
    return plain(404, "Not Found");
  }

  function close(): void {
    if (closed) return;
    closed = true;
    for (const session of sessions.values()) clearEndpoint(session);
    sessions.clear();
    probes.clear();
    fallbackProxy?.close();
    db.close();
  }

  return { handle, isEnabled, canWrite, allowsTool, record, verifyTeamToken, listTeamEndpoints, close };
}
