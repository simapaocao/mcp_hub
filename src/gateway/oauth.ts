import { Check, X } from "lucide";
import type { GatewayOptions, GrantSummary, OAuthGrantType, Principal, Target } from "../shared/types";
import { registeredTarget, serviceOrigins } from "./authority";
import { digest, matchesDigest, OAuthStore, randomToken, type Authorization, type OAuthClient } from "./store";

const SCOPES = ["mcp:read", "mcp:write"];
const METHODS = ["none", "client_secret_basic", "client_secret_post"];
const DCR_GRANTS: OAuthGrantType[] = ["authorization_code", "refresh_token"];
const ALL_GRANTS: OAuthGrantType[] = ["authorization_code", "refresh_token", "client_credentials"];
const GEMINI_REDIRECT = /^https:\/\/oauth-redirect\.googleusercontent\.com\/r\/user_bound_custom-mcp-[a-f0-9]{24}$/;
const PROTECTED = "/.well-known/oauth-protected-resource";
const METADATA = [PROTECTED, "/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"];
const NO_STORE = { "Cache-Control": "no-store", Pragma: "no-cache", "Referrer-Policy": "no-referrer" };

function json(body: unknown, status = 200, headers: Record<string, string> = {}) {
  return Response.json(body, { status, headers: { ...NO_STORE, ...headers } });
}

function error(code: string, status = 400) {
  return json({ error: code }, status);
}

function metadata(issuer: string, endpointBase = issuer) {
  return {
    issuer,
    authorization_endpoint: `${endpointBase}/oauth/authorize`,
    registration_endpoint: `${endpointBase}/oauth/register`,
    token_endpoint: `${endpointBase}/oauth/token`,
    revocation_endpoint: `${endpointBase}/oauth/revoke`,
    token_endpoint_auth_methods_supported: METHODS,
    revocation_endpoint_auth_methods_supported: METHODS,
    grant_types_supported: ALL_GRANTS,
    response_types_supported: ["code"],
    response_modes_supported: ["query"],
    scopes_supported: SCOPES,
    code_challenge_methods_supported: ["S256"],
    authorization_response_iss_parameter_supported: true,
  };
}

function challenge(target: Target, writable = true) {
  const url = target.issuer + PROTECTED + new URL(target.resource).pathname;
  const scope = writable ? "mcp:read mcp:write" : "mcp:read";
  return json({ error: "invalid_token" }, 401, {
    "WWW-Authenticate": `Bearer resource_metadata="${url}", scope="${scope}"`,
  });
}

function validRedirect(raw: unknown): raw is string {
  if (typeof raw !== "string" || raw.length > 2048 || !/^https?:\/\/[^/]/i.test(raw) || /[\s#\x5c\x00-\x1f\x7f]/.test(raw)) return false;
  try {
    const url = new URL(raw);
    if (url.username || url.password || ["code", "state", "error", "iss"].some(key => url.searchParams.has(key))) return false;
    return url.protocol === "https:" || ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  } catch {
    return false;
  }
}

function validRedirectHost(raw: unknown): raw is string {
  if (typeof raw !== "string" || !raw.trim() || raw.length > 253 || /[\s/:?#\\@\x00-\x1f\x7f]/.test(raw)) {
    return false;
  }
  try {
    const host = raw.toLowerCase();
    const url = new URL(`https://${host}`);
    return url.host === host && (host.includes(".") || host === "localhost" || host === "[::1]");
  } catch {
    return false;
  }
}

function redirectAllowed(app: OAuthClient, raw: unknown): raw is string {
  if (!validRedirect(raw)) return false;
  if (app.redirectUris.includes(raw)) return true;
  if (!app.allowedRedirectHosts?.length) return false;
  return app.allowedRedirectHosts.includes(new URL(raw).hostname.toLowerCase());
}

function clientAllowsGrant(app: OAuthClient, grant: OAuthGrantType): boolean {
  if (!app.grantTypes) return grant === "authorization_code" || (grant === "refresh_token" && app.allowRefresh);
  return app.grantTypes.includes(grant);
}

function scopes(raw: string, allowed = SCOPES): string[] | null {
  const result = [...new Set(raw.split(" "))];
  return result.every(s => allowed.includes(s)) ? result : null;
}

function hasDuplicates(params: URLSearchParams) {
  return new Set(params.keys()).size !== params.size;
}

function staticClients(options: GatewayOptions) {
  const clients = new Map<string, OAuthClient>();
  for (const item of options.staticClients ?? []) {
    const {
      clientId,
      clientSecret,
      clientName,
      redirectUris = [],
      allowedRedirectHosts = [],
      grantTypes,
      allowNoPkce,
      scopes: configuredScopes,
    } = item;
    const confidential = clientSecret !== undefined;
    const grants: OAuthGrantType[] = grantTypes ?? (confidential
      ? ["authorization_code", "refresh_token", "client_credentials"]
      : ["authorization_code", "refresh_token"]);
    const clientScopes = configuredScopes ? [...new Set(configuredScopes)] : SCOPES;
    const needsRedirect = grants.includes("authorization_code");
    if (
      !clientId?.trim() ||
      clients.has(clientId) ||
      (confidential && !clientSecret.trim()) ||
      (clientName !== undefined && (!clientName.trim() || clientName.length > 120)) ||
      !redirectUris.every(validRedirect) ||
      !allowedRedirectHosts.every(validRedirectHost) ||
      (needsRedirect && !redirectUris.length && !allowedRedirectHosts.length) ||
      !grants.length ||
      grants.some((g) => !ALL_GRANTS.includes(g)) ||
      (!confidential && (grants.includes("client_credentials") || allowNoPkce === true)) ||
      !clientScopes.length ||
      clientScopes.some((s) => !SCOPES.includes(s))
    ) {
      throw new Error("Invalid static OAuth client");
    }
    clients.set(clientId, {
      clientId,
      name: clientName?.trim() || clientId,
      redirectUris: [...redirectUris],
      allowedRedirectHosts: allowedRedirectHosts.map((h) => h.toLowerCase()),
      grantTypes: [...grants],
      allowNoPkce: confidential ? (allowNoPkce ?? true) : false,
      scopes: clientScopes,
      allowRefresh: grants.includes("refresh_token"),
      authMethod: confidential ? "static_secret" : "none",
      secretHash: confidential ? digest(clientSecret) : null,
    });
  }
  return clients;
}

async function register(req: Request, issuer: string, store: OAuthStore) {
  if (mediaType(req) !== "application/json") return error("invalid_client_metadata");
  const body = await req.json().catch(() => null);
  if (!body || typeof body !== "object" || Array.isArray(body)) return error("invalid_client_metadata");
  const { redirect_uris: uris, token_endpoint_auth_method: method = "none", grant_types: grants = DCR_GRANTS,
    response_types: responses = ["code"], client_name: name = "MCP Client", scope } = body as Record<string, unknown>;
  if (!Array.isArray(uris) || !uris.length || uris.length > 12 || !uris.every(validRedirect)) return error("invalid_redirect_uri");
  const allowed = scope === undefined ? SCOPES : typeof scope === "string" && scopes(scope);
  if (!allowed || (method !== "none" && method !== "client_secret_basic" && method !== "client_secret_post") ||
      typeof name !== "string" || !name.trim() || name.length > 120 ||
      !Array.isArray(grants) || !grants.includes("authorization_code") || !grants.every(g => DCR_GRANTS.includes(g as OAuthGrantType)) ||
      !Array.isArray(responses) || responses.length !== 1 || responses[0] !== "code") return error("invalid_client_metadata");

  const clientId = `hub_${randomToken()}`;
  const secret = method === "none" ? null : randomToken();
  store.register(issuer, {
    clientId,
    redirectUris: uris,
    grantTypes: grants as OAuthGrantType[],
    allowNoPkce: false,
    name,
    scopes: allowed,
    authMethod: method,
    secretHash: secret ? digest(secret) : null,
    allowRefresh: grants.includes("refresh_token"),
  });
  return json({
    client_id: clientId, client_id_issued_at: Math.floor(Date.now() / 1000), client_name: name, redirect_uris: uris,
    grant_types: grants, response_types: responses, token_endpoint_auth_method: method, scope: allowed.join(" "),
    ...(secret ? { client_secret: secret, client_secret_expires_at: 0 } : {}),
  }, 201);
}

function mediaType(req: Request) {
  return req.headers.get("content-type")?.split(";", 1)[0]?.trim().toLowerCase();
}

function authenticate(req: Request, form: URLSearchParams, lookup: (id: string) => OAuthClient | null) {
  let id = form.get("client_id");
  let secret = form.get("client_secret");
  const header = req.headers.get("authorization");
  if (header !== null) {
    const basic = /^Basic +([\w+/]+=*)$/i.exec(header);
    if (!basic || secret !== null) return null;
    try {
      const value = atob(basic[1]!);
      const colon = value.indexOf(":");
      if (colon <= 0) return null;
      const decode = (s: string) => decodeURIComponent(s.replace(/\+/g, " "));
      const username = decode(value.slice(0, colon));
      if (id !== null && username !== id) return null;
      id = username;
      secret = decode(value.slice(colon + 1));
    } catch {
      return null;
    }
  }
  if (!id) return null;
  const client = lookup(id);
  if (!client) return null;
  if (!client.secretHash) return secret === null ? client : null;
  const method = header ? "client_secret_basic" : "client_secret_post";
  if (client.authMethod !== "static_secret" && client.authMethod !== method) return null;
  return secret && matchesDigest(secret, client.secretHash) ? client : null;
}

interface Pending extends Omit<Authorization, "resource"> {
  resource: string | null; // Only the administrator can complete a Gemini origin-only request.
  actionPath: string;
  state: string | null;
  expiresAt: number;
  cookieHash: string;
}

function consent(item: Pending, name: string, csrf: string, cookie?: string) {
  const escape = Bun.escapeHTML;
  const icon = (paths: typeof Check) => `<svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24"
    fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
    ${paths.map(([, attrs]) => `<path d="${attrs.d}"/>`).join("")}</svg>`;
  const permissions = item.scope.split(" ").map(s => s === "mcp:write" ? "写入" : "读取").join("、");
  const html = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>授权访问 | MCP Hub</title><style>
    *{box-sizing:border-box}body{margin:0;color:#162322;font:16px/1.55 system-ui,sans-serif}
    main{width:min(100%,31rem);margin:8vh auto;padding:1.5rem;overflow-wrap:anywhere}
    h1{font-size:1.45rem;margin:.5rem 0 1rem}strong{color:#086654}dl{margin:1.5rem 0}
    dt{font-size:.85rem;color:#566462}dd{margin:0 0 .75rem}bdi{font-weight:600}
    input,button{font:inherit;border:1px solid #b1c0be;border-radius:6px;padding:.55rem .8rem}
    input{width:100%;margin:.35rem 0}div{display:flex;gap:.7rem;margin-top:1.2rem;flex-wrap:wrap}
    button{display:flex;align-items:center;justify-content:center;gap:.4rem;background:white;color:inherit;cursor:pointer}
    button:first-child{flex:1;background:#086654;color:white;border-color:#086654}button:hover{filter:brightness(.94)}
    :focus-visible{outline:3px solid #ae6d10;outline-offset:2px}p[role]{color:#a52621}
    </style></head><body><main><strong>MCP Hub</strong><h1>授权访问</h1>
    <p><bdi>${escape(name)}</bdi> 请求访问以下资源。</p>
    <dl><dt>资源</dt><dd>${escape(item.resource ?? `${item.issuer}/mcp/`)}${item.resource === null ? "<em>服务标识</em>" : ""}</dd>
    <dt>权限</dt><dd>${permissions} (${escape(item.scope)})</dd>
    <dt>回调地址</dt><dd><bdi>${escape(item.redirectUri)}</bdi></dd></dl>
    <form method="post" action="${escape(item.actionPath)}"><input type="hidden" name="csrf" value="${escape(csrf)}">
    ${item.resource === null ? `<label>服务标识<input name="slug" type="text" maxlength="63" autocomplete="off" autocapitalize="none" spellcheck="false" required></label>` : ""}
    <label>管理员密码<input name="password" type="password" autocomplete="current-password" required></label>
    ${cookie ? "" : `<p role="alert">密码错误，请重试。</p>`}
    <div><button name="decision" value="approve">${icon(Check)}允许访问</button>
    <button name="decision" value="deny" formnovalidate>${icon(X)}拒绝</button></div></form></main></body></html>`;
  return new Response(html, {
    status: cookie ? 200 : 403,
    headers: {
      ...NO_STORE, "Referrer-Policy": "same-origin", "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": "default-src \x27none\x27; style-src \x27unsafe-inline\x27; frame-ancestors \x27none\x27; base-uri \x27none\x27",
      "X-Frame-Options": "DENY", ...(cookie ? { "Set-Cookie": cookie } : {}),
    },
  });
}

function limitPerMinute(max: number) {
  let end = 0;
  let count = 0;
  return () => {
    const now = Date.now();
    if (now >= end) {
      end = now + 60_000;
      count = 0;
    }
    return ++count <= max;
  };
}

export function createOAuth(options: GatewayOptions, isEnabled?: (slug: string) => boolean) {
  if (!options.adminPassword?.trim()) throw new Error("HUB_ADMIN_PASSWORD is required");
  const passwordHash = digest(options.adminPassword);
  const base = new URL(options.publicOrigin);
  const fixed = staticClients(options);
  const store = new OAuthStore(options.dbPath);
  const pending = new Map<string, Pending>();
  const canRegister = limitPerMinute(30);
  const canAttemptPassword = limitPerMinute(20);
  const secure = base.protocol === "https:";
  const cookieName = secure ? "__Host-hub-oauth" : "hub-oauth";

  function client(issuer: string, id: string) {
    return fixed.get(id) ?? store.client(issuer, id);
  }

  function geminiDcr(issuer: string, target: Target | undefined, app: OAuthClient, redirect: string | null) {
    if (fixed.has(app.clientId)) return false;
    if (target) {
      if (issuer !== serviceOrigins(base, target.slug)?.sibling || !validTarget(issuer, target)) return false;
    } else if (issuer !== base.origin) return false;
    return app.redirectUris.some(uri => (redirect === null || uri === redirect) && GEMINI_REDIRECT.test(uri));
  }

  function registered(slug: string, requireEnabled = false) {
    const config = registeredTarget(options.registry(), slug);
    return !!config && (!requireEnabled || (config.enabled !== false && (isEnabled?.(slug) ?? true)));
  }

  function validTarget(issuer: string, target: Target) {
    if (issuer !== target.issuer) return false;
    if (issuer === base.origin) return target.resource === `${issuer}/mcp/${target.slug}` && registered(target.slug);
    const origins = serviceOrigins(base, target.slug);
    return target.resource === `${issuer}/mcp` && (issuer === origins?.legacy || issuer === origins?.sibling) &&
      registered(target.slug, issuer === origins?.sibling);
  }

  // Match literal URLs. Parsing or normalising an untrusted URL could collapse distinct audiences.
  function validResource(issuer: string, target: Target | undefined, resource: string) {
    if (target) return resource === target.resource && validTarget(issuer, target);
    const prefix = `${base.origin}/mcp/`;
    return issuer === base.origin && resource.startsWith(prefix) && registered(resource.slice(prefix.length));
  }

  function discovery(path: string, issuer: string, scopedPrefix: string, target?: Target) {
    const match = METADATA.find(endpoint => path === endpoint || path.startsWith(endpoint + "/"));
    if (!match) return null;
    const suffix = path.slice(match.length);
    const resource = suffix ? issuer + suffix : target?.resource ?? issuer;
    if (suffix && !validResource(issuer, target, resource)) return error("invalid_target", 404);
    if (match !== PROTECTED) return json(metadata(issuer, scopedPrefix ? issuer + scopedPrefix : issuer));
    return json({ resource, authorization_servers: [issuer], scopes_supported: SCOPES, bearer_methods_supported: ["header"] });
  }

  function cookie(value: string, age: number) {
    return `${cookieName}=${value}; Max-Age=${age}; Path=/; HttpOnly; SameSite=Lax${secure ? "; Secure" : ""}`;
  }

  function begin(params: URLSearchParams, issuer: string, actionPath: string, target?: Target) {
    const app = client(issuer, params.get("client_id") ?? "");
    const redirectUri = params.get("redirect_uri") ?? "";
    if (hasDuplicates(params) || !app || !clientAllowsGrant(app, "authorization_code") || !redirectAllowed(app, redirectUri)) {
      return error("invalid_request");
    }
    if (params.get("response_type") !== "code") return error("invalid_request");
    const rawChallenge = params.get("code_challenge");
    const rawMethod = params.get("code_challenge_method");
    let challenge = "";
    if (rawChallenge === null && rawMethod === null) {
      if (!app.secretHash || !app.allowNoPkce) return error("invalid_request");
    } else {
      if (rawMethod !== "S256" || !rawChallenge || !/^[A-Za-z0-9_-]{43}$/.test(rawChallenge)) {
        return error("invalid_request");
      }
      challenge = rawChallenge;
    }
    const requested = params.get("resource") ?? target?.resource;
    if (!requested) return error("invalid_target");
    const resource = requested === issuer && challenge && geminiDcr(issuer, target, app, redirectUri)
      ? target?.resource ?? null : requested;
    if (resource !== null && !validResource(issuer, target, resource)) return error("invalid_target");
    if (resource !== null && params.has("slug")) return error("invalid_request");
    const granted = scopes(params.get("scope") ?? app.scopes.join(" "), app.scopes);
    if (!granted) return error("invalid_scope");

    const now = Date.now();
    for (const [key, item] of pending) if (item.expiresAt <= now) pending.delete(key);
    if (pending.size >= 512) return error("temporarily_unavailable", 429);
    const csrf = randomToken();
    const session = randomToken();
    const item: Pending = {
      actionPath,
      clientId: app.clientId, issuer, resource, redirectUri, challenge, scope: granted.join(" "),
      cookieHash: digest(session), expiresAt: now + 600_000, state: params.get("state"),
    };
    pending.set(digest(csrf), item);
    return consent(item, app.name, csrf, cookie(session, 600));
  }

  function confirm(req: Request, form: URLSearchParams, issuer: string, actionPath: string, target?: Target) {
    const origin = req.headers.get("origin");
    if (origin !== null && origin !== issuer) return error("access_denied", 403);
    const prefix = `${cookieName}=`;
    const cookies = req.headers.get("cookie")?.split(";").map(part => part.trim()).filter(part => part.startsWith(prefix));
    const key = digest(form.get("csrf") ?? "");
    const item = pending.get(key);
    if (!item || item.issuer !== issuer || item.actionPath !== actionPath || item.expiresAt <= Date.now() || cookies?.length !== 1 ||
        !matchesDigest(cookies[0]!.slice(prefix.length), item.cookieHash)) return error("access_denied", 403);
    const app = client(issuer, item.clientId);
    if (!app || !redirectAllowed(app, item.redirectUri)) return error("invalid_request");
    if (item.resource === null ? !geminiDcr(issuer, target, app, item.redirectUri) : !validResource(issuer, target, item.resource)) {
      return error("invalid_target");
    }
    const decision = form.get("decision") ?? (item.resource === null ? null : "approve");
    const allowed = ["decision", "password", "csrf"];
    if (item.resource === null) allowed.push("slug");
    if ((decision !== "approve" && decision !== "deny") ||
        [...form.keys()].some(k => !allowed.includes(k))) return error("invalid_request");

    const response = new URLSearchParams();
    if (decision === "deny") {
      response.set("error", "access_denied");
    } else {
      if (!canAttemptPassword()) return error("slow_down", 429);
      if (!matchesDigest(form.get("password") ?? "", passwordHash)) return consent(item, app.name, form.get("csrf")!);
      let resource = item.resource;
      if (resource === null) {
        const slug = form.get("slug");
        if (!slug || !registered(slug, true)) return error("invalid_target");
        resource = `${issuer}/mcp/${slug}`;
      }
      response.set("code", store.issueCode({ ...item, resource }));
    }
    pending.delete(key);
    if (item.state !== null) response.set("state", item.state);
    response.set("iss", issuer);
    // Do not re-encode the pre-registered query when appending the OAuth response.
    const callback = new URL(item.redirectUri).href;
    const location = callback + (callback.includes("?") ? "&" : "?") + response;
    return new Response(null, {
      status: 302, headers: { ...NO_STORE, Location: location, "Set-Cookie": cookie("", 0) },
    });
  }

  function token(req: Request, form: URLSearchParams, issuer: string, revoke: boolean, target?: Target) {
    const app = authenticate(req, form, id => client(issuer, id));
    if (!app) return json({ error: "invalid_client" }, 401, { "WWW-Authenticate": `Basic realm="mcp-hub"` });
    const grant = form.get("grant_type");
    let resource = form.get("resource");
    // A multi-redirect DCR may omit redirect_uri on refresh. This is only a resource alias;
    // the code or refresh grant still pins the issuer, client and exact audience.
    if (!revoke && resource === issuer && (grant === "authorization_code" || grant === "refresh_token") &&
        geminiDcr(issuer, target, app, form.get("redirect_uri"))) resource = target?.resource ?? null;
    if (resource !== null && !validResource(issuer, target, resource)) return error("invalid_target");
    const binding = {
      issuer, clientId: app.clientId,
      matchesResource: (bound: string) => (resource === null || bound === resource) && validResource(issuer, target, bound),
    };
    if (revoke) {
      const value = form.get("token");
      if (!value) return error("invalid_request");
      store.revokeToken(binding, value);
      return new Response(null, { status: 200, headers: NO_STORE });
    }

    switch (grant) {
      case "authorization_code": {
        if (!clientAllowsGrant(app, "authorization_code")) return error("unauthorized_client");
        const code = form.get("code");
        const redirect = form.get("redirect_uri");
        const verifier = form.get("code_verifier");
        const allowNoPkce = Boolean(app.secretHash && app.allowNoPkce);
        if (!code || !redirect || (verifier === null && !allowNoPkce)) return error("invalid_request");
        if (!redirectAllowed(app, redirect) || (verifier !== null && !/^[A-Za-z0-9._~-]{43,128}$/.test(verifier))) {
          return error("invalid_grant");
        }
        const result = store.exchange(binding, code, redirect, verifier, allowNoPkce, app.allowRefresh);
        if (result === "missing_verifier") return error("invalid_request");
        return result ? json(result) : error("invalid_grant");
      }
      case "refresh_token": {
        const value = form.get("refresh_token");
        if (!value || !app.allowRefresh || !clientAllowsGrant(app, "refresh_token")) return error("invalid_request");
        const requested = form.get("scope");
        const granted = requested === null ? null : scopes(requested, app.scopes);
        if (requested !== null && !granted) return error("invalid_scope");
        const result = store.rotate(binding, value, granted?.join(" ") ?? null);
        return result ? json(result) : error("invalid_grant");
      }
      case "client_credentials": {
        if (!app.secretHash || !clientAllowsGrant(app, "client_credentials")) return error("unauthorized_client");
        const targetResource = resource ?? target?.resource;
        if (!targetResource || !validResource(issuer, target, targetResource)) return error("invalid_target");
        const requested = form.get("scope");
        const granted = requested === null ? app.scopes : scopes(requested, app.scopes);
        if (!granted) return error("invalid_scope");
        return json(store.issueClientCredentials(issuer, app.clientId, targetResource, granted.join(" ")));
      }
      default:
        return error("unsupported_grant_type");
    }
  }

  async function handle(req: Request, issuer: string, target?: Target): Promise<Response | null> {
    const { pathname, searchParams } = new URL(req.url);
    if (target ? !validTarget(issuer, target) : issuer !== base.origin) return error("invalid_target", 404);
    const scopedPrefix = target && issuer === base.origin && pathname.startsWith(`/mcp/${target.slug}/`)
      ? `/mcp/${target.slug}`
      : "";
    const path = scopedPrefix ? pathname.slice(scopedPrefix.length) : pathname;
    const actionPath = `${scopedPrefix}/oauth/authorize`;
    if (req.method === "GET") {
      if (path === "/oauth/authorize") return begin(searchParams, issuer, actionPath, target);
      if (target && (path === PROTECTED || path.startsWith(PROTECTED + "/")) && searchParams.has("resource") &&
          (searchParams.getAll("resource").length !== 1 || searchParams.get("resource") !== target.resource)) {
        return error("invalid_target", 404);
      }
      return discovery(path, issuer, scopedPrefix, target);
    }
    if (req.method !== "POST") return null;
    if (path === "/oauth/register") return canRegister() ? register(req, issuer, store) : error("slow_down", 429);
    if (!["/oauth/authorize", "/oauth/token", "/oauth/revoke"].includes(path)) return null;
    if (searchParams.size || mediaType(req) !== "application/x-www-form-urlencoded") return error("invalid_request");
    const form = new URLSearchParams(await req.text());
    if (hasDuplicates(form)) return error("invalid_request");
    if (path === "/oauth/authorize") return confirm(req, form, issuer, actionPath, target);
    return token(req, form, issuer, path === "/oauth/revoke", target);
  }

  function verifyBearer(req: Request, target: Target): Principal | null {
    const value = /^Bearer +([\w-]{43})$/i.exec(req.headers.get("authorization") ?? "")?.[1];
    if (!value || !validTarget(target.issuer, target)) return null;
    const principal = store.verify(value, target);
    if (principal && target.slug === "mobile" && target.issuer === base.origin) {
      // Registered metadata selects discovery behavior only, never identity or scopes.
      const app = client(target.issuer, principal.clientId);
      if (app && geminiDcr(target.issuer, undefined, app, null)) principal.geminiDcr = true;
    }
    return principal;
  }

  return {
    handle, verifyBearer, challenge,
    listGrants: (): GrantSummary[] => store.listGrants(),
    revokeGrant: (id: string): boolean => store.revokeGrant(id),
    close() { pending.clear(); store.close(); },
  };
}
