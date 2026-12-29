import { afterEach, beforeEach, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createOAuth } from "../src/gateway/oauth";
import type { GatewayOptions, Target } from "../src/shared/types";

const issuer = "https://hub.test";
const password = "local-test-password";
const callback = "https://client.test/oauth?keep=1&signature=a%20b~";
const gemini = "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-0123456789abcdef01234567";
const verifier = "v".repeat(64);
const challenge = createHash("sha256").update(verifier).digest("base64url");
const paper = { issuer, resource: issuer + "/mcp/paper", slug: "paper" };
const pack = { issuer, resource: issuer + "/mcp/pack", slug: "pack" };
const sub = { issuer: "https://paper.hub.test", resource: "https://paper.hub.test/mcp", slug: "paper" };
const options: GatewayOptions = {
  publicOrigin: issuer, adminPassword: password, dbPath: ":memory:",
  registry: () => ({
    servers: { paper: { label: "Paper", transport: "stdio", location: "bridge", command: "unused" } },
    bundles: { pack: { label: "Pack", include: [] } },
  }),
  staticClients: [
    { clientId: "public", redirectUris: [callback] },
    { clientId: "other", redirectUris: [callback] },
    { clientId: "private", clientSecret: "test-secret", redirectUris: [callback] },
  ],
};

let oauth: ReturnType<typeof createOAuth>;
beforeEach(() => { oauth = createOAuth(options); });
afterEach(() => { oauth.close(); });

async function send(path: string, init: RequestInit = {}, target?: Target) {
  const host = target?.issuer ?? issuer;
  const result = await oauth.handle(new Request(host + path, init), host, target);
  if (!result) throw new Error(`Unhandled path: ${path}`);
  return result;
}

function post(path: string, values: Record<string, string>, headers: Record<string, string> = {}, target?: Target) {
  return send(path, { method: "POST", body: new URLSearchParams(values), headers }, target);
}

function register(metadata: object, target?: Target) {
  return send("/oauth/register", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ redirect_uris: [callback], ...metadata }),
  }, target);
}

function begin(fields: Record<string, string> = {}, target?: Target) {
  const params = new URLSearchParams({
    client_id: "public", redirect_uri: callback, response_type: "code", code_challenge_method: "S256",
    code_challenge: challenge, state: "return here&now", ...(!target && { resource: paper.resource }), ...fields,
  });
  return send(`/oauth/authorize?${params}`, {}, target);
}

async function prompt(fields: Record<string, string> = {}, target?: Target) {
  const res = await begin(fields, target);
  expect(res.status).toBe(200);
  const html = await res.text();
  const csrf = /name="csrf" value="([\w-]+)"/.exec(html)?.[1];
  const cookie = res.headers.get("set-cookie")?.split(";")[0];
  if (!csrf || !cookie) throw new Error("Missing consent parameters");
  return { cookie, csrf, html };
}

async function authorize(fields: Record<string, string> = {}, target?: Target) {
  const { cookie, csrf } = await prompt(fields, target);
  const origin = target?.issuer ?? issuer;
  const res = await post("/oauth/authorize", { csrf, password }, { cookie, origin }, target);
  expect(res.status).toBe(302);
  expect(res.headers.get("location")).toStartWith(callback + "&");
  const dest = new URL(res.headers.get("location")!);
  expect(dest.origin + dest.pathname).toBe("https://client.test/oauth");
  expect(dest.searchParams.get("keep")).toBe("1");
  expect(dest.searchParams.get("iss")).toBe(origin);
  expect(dest.searchParams.get("state")).toBe("return here&now");
  return dest.searchParams.get("code")!;
}

const exchange = (code: string) => ({
  client_id: "public", grant_type: "authorization_code", code, code_verifier: verifier, redirect_uri: callback,
});
const refresh = (refresh_token: string) => ({ client_id: "public", grant_type: "refresh_token", refresh_token });

function verify(access: string, target = paper) {
  const req = new Request(target.resource, { headers: { Authorization: `Bearer ${access}` } });
  return oauth.verifyBearer(req, target);
}

async function tokens(res: Response) {
  expect(res.status).toBe(200);
  expect(res.headers.get("cache-control")).toBe("no-store");
  return await res.json() as { access_token: string; refresh_token: string; scope: string };
}

test("discovery advertises only the selected issuer and resource", async () => {
  for (const target of [paper, pack, sub]) {
    const res = oauth.challenge(target);
    expect(res.status).toBe(401);
    const path = "/.well-known/oauth-protected-resource" + new URL(target.resource).pathname;
    expect(res.headers.get("www-authenticate")).toContain(`resource_metadata="${target.issuer + path}"`);
    for (const endpoint of [path, "/.well-known/oauth-protected-resource"]) {
      expect(await (await send(endpoint, {}, target)).json()).toMatchObject({
        resource: target.resource, authorization_servers: [target.issuer], scopes_supported: ["mcp:read", "mcp:write"],
      });
    }
    for (const alias of ["oauth-authorization-server", "openid-configuration"]) {
      for (const suffix of ["", new URL(target.resource).pathname]) {
        const meta = await send(`/.well-known/${alias}${suffix}`, {}, target);
        expect(await meta.json()).toMatchObject({
          issuer: target.issuer, code_challenge_methods_supported: ["S256"], token_endpoint: target.issuer + "/oauth/token",
        });
      }
    }
  }
  expect((await send("/.well-known/oauth-protected-resource/mcp/unknown")).status).toBe(404);
  expect((await send("/.well-known/oauth-protected-resource/mcp/pack", {}, paper)).status).toBe(404);
});

test("failed client, resource, issuer, redirect and PKCE checks do not spend the code", async () => {
  const form = exchange(await authorize());
  const changes: Record<string, string>[] = [
    { client_id: "other" }, { resource: pack.resource }, { resource: sub.resource },
    { redirect_uri: callback + "2" }, { code_verifier: "wrong" }, { code_verifier: "x".repeat(64) },
  ];
  for (const change of changes) {
    const res = await post("/oauth/token", { ...form, ...change });
    expect(res.status).toBe(400);
  }
  expect((await post("/oauth/token", form, {}, sub)).status).toBe(400);
  expect(oauth.listGrants()).toEqual([]);
  const issued = await tokens(await post("/oauth/token", form));
  expect(issued.scope).toBe("mcp:read mcp:write");
  expect(verify(issued.access_token)).toMatchObject({ resource: paper.resource, scopes: ["mcp:read", "mcp:write"] });
  expect(verify(issued.access_token, pack)).toBeNull();
  expect(verify(issued.access_token, sub)).toBeNull();
  expect(verify(issued.refresh_token)).toBeNull();
  expect((await post("/oauth/token", form)).status).toBe(400);
});

test("CSRF and password are checked against the original browser and issuer", async () => {
  expect(() => createOAuth({ ...options, adminPassword: "  " })).toThrow();
  const { cookie, csrf, html } = await prompt();
  expect(html).not.toContain(password);
  const url = "/oauth/authorize";
  expect((await post(url, { csrf, password })).status).toBe(403);
  expect((await post(url, { csrf: "wrong", password }, { cookie })).status).toBe(403);
  expect((await post(url, { csrf, password }, { cookie: (await prompt()).cookie })).status).toBe(403);
  expect((await post(url, { csrf, password }, { cookie, origin: sub.issuer })).status).toBe(403);
  expect((await post(url, { csrf, password }, { cookie }, sub)).status).toBe(403);
  expect((await post(url, { csrf, password: "fail" }, { cookie })).status).toBe(403);
  expect((await post(url, { csrf, password, resource: pack.resource }, { cookie })).status).toBe(400);
  expect((await post(url, { csrf, password, redirect_uri: "https://bad.test" }, { cookie })).status).toBe(400);
  expect((await post(url, { csrf, password }, { cookie })).status).toBe(302);
  expect((await post(url, { csrf, password }, { cookie })).status).toBe(403);
});

test("reject malformed redirects, missing S256 and unregistered resources", async () => {
  for (const uri of ["https://test/cb#", "http://test/cb", "https://test@bad.test", "https://test\x5c@bad.test", "javascript:void(0)"]) {
    expect((await register({ redirect_uris: [uri] })).status).toBe(400);
  }
  expect((await register({ redirect_uris: ["http://127.0.0.1:9900/cb"] })).status).toBe(201);
  for (const resource of ["", issuer, issuer + "/mcp/missing", paper.resource + "/", paper.resource + "?x", sub.resource]) {
    expect((await begin({ resource })).status).toBe(400);
  }
  expect((await begin({ code_challenge_method: "plain" })).status).toBe(400);
  expect((await begin({ code_challenge: "short" })).status).toBe(400);
  expect((await begin({ scope: "admin" })).status).toBe(400);
  expect((await begin({ redirect_uri: callback + "&extra=1" })).headers.has("location")).toBe(false);
  expect((await begin({ resource: paper.resource }, sub)).status).toBe(400);
});

test("refresh preserves its binding, restricts scope and detects replay", async () => {
  const code = await authorize({ resource: pack.resource, scope: "mcp:read mcp:write" });
  const original = await tokens(await post("/oauth/token", { ...exchange(code), resource: pack.resource }));
  expect(verify(original.access_token, pack)?.scopes).toEqual(["mcp:read", "mcp:write"]);
  const form = refresh(original.refresh_token);
  expect((await post("/oauth/token", { ...form, resource: paper.resource })).status).toBe(400);
  expect((await post("/oauth/token", { ...form, client_id: "other" })).status).toBe(400);
  expect((await post("/oauth/token", form, {}, sub)).status).toBe(400);
  const next = await tokens(await post("/oauth/token", { ...form, scope: "mcp:read" }));
  expect(next.refresh_token).not.toBe(original.refresh_token);
  expect(verify(next.access_token, pack)?.scopes).toEqual(["mcp:read"]);
  expect((await post("/oauth/token", { ...refresh(next.refresh_token), scope: "mcp:write" })).status).toBe(400);
  expect((await post("/oauth/token", { ...form, resource: paper.resource })).status).toBe(400);
  expect(verify(next.access_token, pack)).not.toBeNull();
  expect((await post("/oauth/token", form)).status).toBe(400);
  expect(verify(next.access_token, pack)).toBeNull();
  expect(verify(original.access_token, pack)).toBeNull();
  expect((await post("/oauth/token", refresh(next.refresh_token))).status).toBe(400);
  expect(oauth.listGrants()).toHaveLength(0);
});

test("revocation checks the client and issuer, admin revokes only the selected grant", async () => {
  const a = await tokens(await post("/oauth/token", exchange(await authorize())));
  const b = await tokens(await post("/oauth/token", exchange(await authorize({}, sub)), {}, sub));
  const current = verify(b.access_token, sub)!;
  expect(verify(b.access_token, paper)).toBeNull();
  expect(oauth.listGrants()).toContainEqual({ id: current.grantId, resource: sub.resource, clientId: "public", scopes: ["mcp:read", "mcp:write"] });
  const body = { client_id: "public", token: a.refresh_token };
  expect((await post("/oauth/revoke", { ...body, client_id: "other" })).status).toBe(200);
  expect((await post("/oauth/revoke", body, {}, sub)).status).toBe(200);
  expect(verify(a.access_token)).not.toBeNull();
  expect((await post("/oauth/revoke", body)).status).toBe(200);
  expect((await post("/oauth/revoke", body)).status).toBe(200);
  expect(verify(a.access_token)).toBeNull();
  expect((await post("/oauth/token", refresh(a.refresh_token))).status).toBe(400);
  expect(verify(b.access_token, sub)).not.toBeNull();
  expect(oauth.revokeGrant(current.grantId)).toBe(true);
  expect(oauth.revokeGrant(current.grantId)).toBe(false);
  expect(verify(b.access_token, sub)).toBeNull();
  expect((await post("/oauth/token", refresh(b.refresh_token), {}, sub)).status).toBe(400);
});

test("public and confidential dynamic registrations stay on their issuer and auth method", async () => {
  for (const method of ["none", "client_secret_basic", "client_secret_post"]) {
    const registered = await register({ client_name: "<unsafe>", token_endpoint_auth_method: method }, sub);
    expect(registered.status).toBe(201);
    const { client_id, client_secret } = await registered.json() as { client_id: string; client_secret?: string };
    expect(Boolean(client_secret)).toBe(method !== "none");
    expect((await begin({ client_id })).status).toBe(400);
    expect((await prompt({ client_id }, sub)).html).toContain("&lt;unsafe&gt;");
    const form = { ...exchange(await authorize({ client_id }, sub)), client_id };
    const basic = { authorization: "Basic " + btoa(`${client_id}:${client_secret}`) };
    const secretForm = { ...form, client_secret: client_secret ?? "bad" };
    if (method !== "none") expect((await post("/oauth/token", form, {}, sub)).status).toBe(401);
    if (method !== "client_secret_basic") expect((await post("/oauth/token", form, basic, sub)).status).toBe(401);
    if (method !== "client_secret_post") expect((await post("/oauth/token", secretForm, {}, sub)).status).toBe(401);
    const issued = await tokens(await post("/oauth/token", method === "client_secret_post" ? secretForm : form,
      method === "client_secret_basic" ? basic : {}, sub));
    expect(verify(issued.access_token, sub)?.clientId).toBe(client_id);
  }
});

test("Gemini DCR binds an origin-only request to one manually entered service across exchange and refresh", async () => {
  const registration = await register({ redirect_uris: [callback, gemini], token_endpoint_auth_method: "client_secret_post" });
  expect(registration.status).toBe(201);
  const { client_id, client_secret } = await registration.json() as { client_id: string; client_secret: string };
  const fields = { client_id, redirect_uri: gemini, resource: issuer, scope: "mcp:read mcp:write" };
  const { html, csrf, cookie } = await prompt({ ...fields, slug: "pack" });
  expect(html).toContain(`<label>服务标识<input name="slug"`);
  expect(html).toContain(`${issuer}/mcp/`);
  expect(html).toContain("读取、写入 (mcp:read mcp:write)");
  expect(html).not.toMatch(/<input[^>]*name="slug"[^>]*value=|<select|<datalist|\b(?:paper|pack)\b/i);
  const headers = { cookie, origin: issuer };
  const approval = { csrf, password, decision: "approve", slug: "paper" };
  const retry = await post("/oauth/authorize", { ...approval, password: "wrong" }, headers);
  expect(retry.status).toBe(403);
  expect(await retry.text()).toContain(`name="slug"`);
  const res = await post("/oauth/authorize", approval, headers);
  expect(res.status).toBe(302);
  const dest = new URL(res.headers.get("location")!);
  expect(dest.origin + dest.pathname).toBe(gemini);
  expect(dest.searchParams.get("state")).toBe("return here&now");
  expect(dest.searchParams.get("iss")).toBe(issuer);
  const form = { ...exchange(dest.searchParams.get("code")!), client_id, client_secret, redirect_uri: gemini, resource: issuer };
  expect((await post("/oauth/token", { ...form, client_secret: "wrong" })).status).toBe(401);
  for (const change of [{ resource: pack.resource }, { resource: issuer + "/" }, { resource: sub.resource },
    { redirect_uri: callback }, { code_verifier: "x".repeat(64) }]) {
    expect((await post("/oauth/token", { ...form, ...change })).status).toBe(400);
  }
  expect((await post("/mcp/paper/oauth/token", form, {}, paper)).status).toBe(400);
  expect(oauth.listGrants()).toHaveLength(0);
  const first = await tokens(await post("/oauth/token", form));
  expect(verify(first.access_token)?.resource).toBe(paper.resource);
  expect(verify(first.access_token, pack)).toBeNull();
  expect(oauth.listGrants().map(g => g.resource)).toEqual([paper.resource]);
  const rotate = { ...refresh(first.refresh_token), client_id, client_secret, resource: issuer, scope: "mcp:read" };
  expect((await post("/oauth/token", { ...rotate, resource: pack.resource })).status).toBe(400);
  expect((await post("/oauth/token", { ...rotate, redirect_uri: callback })).status).toBe(400);
  const next = await tokens(await post("/oauth/token", rotate));
  expect(verify(next.access_token)).toMatchObject({ resource: paper.resource, scopes: ["mcp:read"] });
  expect(verify(next.access_token, pack)).toBeNull();
  expect((await post("/oauth/revoke", { client_id, client_secret, token: next.access_token, resource: issuer })).status).toBe(400);
});

test("Gemini consent checks a single enabled slug only after approval and password verification", async () => {
  const registry = options.registry();
  registry.bundles.pack!.enabled = false;
  let lookups = 0;
  oauth.close();
  oauth = createOAuth({ ...options, registry: () => { lookups++; return registry; } });
  const { client_id } = await (await register({ redirect_uris: [gemini] })).json() as { client_id: string };
  const fields = { client_id, redirect_uri: gemini, resource: issuer };
  const { cookie, csrf } = await prompt(fields);
  const headers = { cookie, origin: issuer };
  const approve = { csrf, decision: "approve", password };
  const path = "/oauth/authorize";
  expect((await post(path, { ...approve, slug: "paper" }, { ...headers, origin: sub.issuer })).status).toBe(403);
  expect((await post(path, { ...approve, csrf: "bad", slug: "paper" }, headers)).status).toBe(403);
  for (const slug of ["paper", "pack", "missing", ""]) {
    expect((await post(path, { ...approve, slug, password: "wrong" }, headers)).status).toBe(403);
  }
  const denied = await post(path, { csrf, decision: "deny", slug: "missing" }, headers);
  expect(denied.status).toBe(302);
  const params = new URL(denied.headers.get("location")!).searchParams;
  expect(params.get("error")).toBe("access_denied");
  expect(params.get("state")).toBe("return here&now");
  expect(params.has("code")).toBe(false);
  expect((await post(path, { ...approve, slug: "paper" }, headers)).status).toBe(403);
  expect(lookups).toBe(0);

  const retry = await prompt(fields);
  const auth = { ...approve, csrf: retry.csrf };
  const browser = { ...headers, cookie: retry.cookie };
  const duplicate = new URLSearchParams({ ...auth, slug: "paper" });
  duplicate.append("slug", "pack");
  expect((await send(path, { method: "POST", headers: browser, body: duplicate })).status).toBe(400);
  expect((await post(path, auth, browser)).status).toBe(400);
  for (const slug of ["", " paper", "Paper", "paper/", "paper?x", "../paper", "missing", "pack"]) {
    expect(await (await post(path, { ...auth, slug }, browser)).json()).toEqual({ error: "invalid_target" });
  }
  registry.bundles.pack!.enabled = true;
  expect((await post(path, { ...auth, slug: "pack" }, browser)).status).toBe(302);
});

test("only an exact Google DCR callback and literal main issuer allow manual target selection", async () => {
  oauth.close();
  oauth = createOAuth({ ...options, staticClients: [{ clientId: "hub_static", redirectUris: [gemini] }] });
  const near = [callback, gemini + "?x=1", gemini + "/", gemini + "0", gemini.slice(0, -1),
    gemini.replace(".com/", ".com.evil.test/"), gemini.replace(".com/", ".com:443/"), gemini.replace("/r/", "/other/")];
  const { client_id } = await (await register({ redirect_uris: [...near, gemini] })).json() as { client_id: string };
  const fields = { client_id, redirect_uri: gemini, resource: issuer };
  for (const redirect_uri of near) expect((await begin({ ...fields, redirect_uri })).status).toBe(400);
  for (const resource of [issuer + "/", issuer + "/mcp", issuer + "?x", sub.issuer, ""]) {
    expect((await begin({ ...fields, resource })).status).toBe(400);
  }
  expect((await begin({ ...fields, client_id: "hub_static" })).status).toBe(400);
  expect((await begin({ ...fields, code_challenge_method: "plain" })).status).toBe(400);
  const qs = new URLSearchParams({ ...fields, response_type: "code" });
  expect((await send(`/oauth/authorize?${qs}`)).status).toBe(400);
  qs.set("code_challenge_method", "S256");
  qs.set("code_challenge", challenge);
  expect((await send(`/mcp/paper/oauth/authorize?${qs}`, {}, paper)).status).toBe(400);
  qs.delete("resource");
  expect((await send(`/oauth/authorize?${qs}`)).status).toBe(400);
  const other = await (await register({ redirect_uris: [gemini] }, sub)).json() as { client_id: string };
  expect((await begin({ ...fields, client_id: other.client_id, resource: sub.issuer }, sub)).status).toBe(400);
  const exact = { ...fields, resource: paper.resource };
  expect((await begin({ ...exact, slug: "pack" })).status).toBe(400);
  const { html, cookie, csrf } = await prompt(exact);
  expect(html).not.toContain(`name="slug"`);
  expect((await post("/oauth/authorize", { password, csrf, slug: "pack" }, { cookie })).status).toBe(400);
});

const base = "https://mcp.hub.test:9443";
const main = { issuer: base, slug: "paper", resource: `${base}/mcp/paper` };
function dedicated(host: string, slug = "paper"): Target {
  const issuer = `https://${host}.hub.test:9443`;
  return { issuer, slug, resource: `${issuer}/mcp` };
}
const sibling = dedicated("mcp-paper");
const legacy = dedicated("paper.mcp");
const other = dedicated("mcp-pack", "pack");

function singleLabelGateway(enabled?: (slug: string) => boolean) {
  oauth.close();
  oauth = createOAuth({ ...options, publicOrigin: base }, enabled);
}

test("dedicated issuers must name the registered target with the configured authority", async () => {
  singleLabelGateway();
  const metadata = "/.well-known/oauth-protected-resource";
  for (const target of [main, sibling, legacy, other]) {
    const path = metadata + new URL(target.resource).pathname;
    expect(oauth.challenge(target).headers.get("www-authenticate")).toContain(`resource_metadata="${target.issuer}${path}"`);
    expect(await (await send(path, {}, target)).json()).toMatchObject({
      resource: target.resource, authorization_servers: [target.issuer],
    });
  }
  for (const target of [
    { ...sibling, slug: "pack" }, { ...sibling, resource: legacy.resource },
    { ...sibling, resource: sibling.resource + "/" }, dedicated("mcp-paper.extra"), dedicated("paper"),
    dedicated("mcp-paper", "missing"), dedicated("mcp-other", "other"),
    { ...sibling, issuer: sibling.issuer.replace(":9443", ""), resource: sibling.resource.replace(":9443", "") },
  ]) expect((await send(metadata, {}, target)).status).toBe(404);
});

test("same-slug path, legacy and sibling codes, bearer tokens and refresh grants cannot migrate", async () => {
  singleLabelGateway();
  for (const target of [main, legacy, sibling]) {
    const code = await authorize({ scope: "mcp:read" }, target);
    const others = [main, legacy, sibling, other].filter(item => item !== target);
    for (const wrong of others) {
      expect((await post("/oauth/token", exchange(code), {}, wrong)).status).toBe(400);
      expect((await post("/oauth/token", { ...exchange(code), resource: wrong.resource }, {}, target)).status).toBe(400);
    }
    const first = await tokens(await post("/oauth/token", exchange(code), {}, target));
    expect(verify(first.access_token, target)?.scopes).toEqual(["mcp:read"]);
    const form = refresh(first.refresh_token);
    for (const wrong of others) {
      expect(verify(first.access_token, wrong) === null).toBe(true);
      expect((await post("/oauth/token", form, {}, wrong)).status).toBe(400);
      expect((await post("/oauth/revoke", { client_id: "public", token: first.access_token }, {}, wrong)).status).toBe(200);
    }
    expect(verify(first.access_token, target)?.resource).toBe(target.resource);
    expect((await post("/oauth/token", { ...form, scope: "mcp:read mcp:write" }, {}, target)).status).toBe(400);
    const next = await tokens(await post("/oauth/token", form, {}, target));
    expect(verify(next.access_token, target)?.scopes).toEqual(["mcp:read"]);
    expect((await post("/oauth/revoke", { client_id: "public", token: next.refresh_token }, {}, target)).status).toBe(200);
    expect(verify(next.access_token, target) === null).toBe(true);
    expect((await post("/oauth/token", refresh(next.refresh_token), {}, target)).status).toBe(400);
  }
});

test("a dedicated service grants write only when explicitly requested and cannot re-escalate on refresh", async () => {
  singleLabelGateway();
  expect((await begin({ resource: sibling.issuer }, sibling)).status).toBe(400);
  const scope = "mcp:read mcp:write";
  const code = await authorize({ resource: sibling.resource, scope }, sibling);
  const form = { ...exchange(code), resource: sibling.resource };
  const first = await tokens(await post("/oauth/token", form, {}, sibling));
  expect(verify(first.access_token, sibling)?.scopes).toEqual(["mcp:read", "mcp:write"]);
  const reduced = await tokens(await post("/oauth/token", { ...refresh(first.refresh_token), scope: "mcp:read" }, {}, sibling));
  expect(verify(reduced.access_token, sibling)?.scopes).toEqual(["mcp:read"]);
  expect((await post("/oauth/token", { ...refresh(reduced.refresh_token), scope }, {}, sibling)).status).toBe(400);
});

test("a six-callback Gemini DCR uses secret POST, S256 and one enabled sibling audience", async () => {
  let enabled = true;
  singleLabelGateway(() => enabled);
  const redirects = {
    redirect_uris: [callback, gemini + "/", gemini, gemini + "?x=1", gemini + "0", gemini.replace("/r/", "/other/")],
    token_endpoint_auth_method: "client_secret_post",
  };
  const registration = await register(redirects, sibling);
  expect(registration.status).toBe(201);
  const { client_id, client_secret } = await registration.json() as { client_id: string; client_secret: string };
  const fields = { client_id, redirect_uri: gemini, resource: sibling.issuer };
  const invalid: Record<string, string>[] = [
    { resource: sibling.issuer + "/" }, { resource: legacy.issuer }, { resource: other.issuer },
    { resource: other.resource }, { resource: main.resource }, { code_challenge_method: "plain" }, { slug: other.slug },
    ...redirects.redirect_uris.filter(uri => uri !== gemini).map(redirect_uri => ({ redirect_uri })),
  ];
  for (const change of invalid) expect((await begin({ ...fields, ...change }, sibling)).status).toBe(400);
  const noPkce = new URLSearchParams({ ...fields, response_type: "code" });
  expect((await send(`/oauth/authorize?${noPkce}`, {}, sibling)).status).toBe(400);
  const old = await (await register(redirects, legacy)).json() as { client_id: string };
  expect((await begin({ ...fields, client_id: old.client_id, resource: legacy.issuer }, legacy)).status).toBe(400);
  expect((await begin({ ...fields, client_id: old.client_id }, sibling)).status).toBe(400);
  enabled = false;
  expect([400, 404]).toContain((await begin(fields, sibling)).status);
  enabled = true;

  const { html, cookie, csrf } = await prompt(fields, sibling);
  expect(html.includes(sibling.resource) && !html.includes(`name="slug"`)).toBe(true);
  const approve = { csrf, password, decision: "approve" };
  const headers = { cookie, origin: sibling.issuer };
  expect((await post("/oauth/authorize", { ...approve, slug: other.slug }, headers, sibling)).status).toBe(400);
  const consent = await post("/oauth/authorize", approve, headers, sibling);
  expect(consent.status).toBe(302);
  const destination = new URL(consent.headers.get("location")!);
  expect(destination.searchParams.get("iss")).toBe(sibling.issuer);
  const form = { ...exchange(destination.searchParams.get("code")!), ...fields, client_secret };
  expect((await post("/oauth/token", { ...form, client_secret: "" }, {}, sibling)).status).toBe(401);
  for (const change of [
    { code_verifier: "x".repeat(64) }, { redirect_uri: callback }, { resource: other.resource },
    { resource: legacy.resource }, { resource: sibling.issuer + "/" },
  ]) expect((await post("/oauth/token", { ...form, ...change }, {}, sibling)).status).toBe(400);
  expect((await post("/oauth/token", form, {}, other)).status).toBe(401);
  const first = await tokens(await post("/oauth/token", form, {}, sibling));
  expect(verify(first.access_token, sibling)?.resource).toBe(sibling.resource);
  expect(verify(first.access_token, sibling)?.scopes).toEqual(["mcp:read", "mcp:write"]);
  expect(oauth.listGrants().map(grant => grant.resource)).toEqual([sibling.resource]);
  const credentials = { client_id, client_secret };
  const clientGrant = { ...credentials, grant_type: "client_credentials", resource: sibling.issuer };
  expect((await post("/oauth/token", clientGrant, {}, sibling)).status).toBe(400);
  const rotate = { ...refresh(first.refresh_token), ...credentials, resource: sibling.issuer };
  const rejected: Record<string, string>[] = [
    { resource: other.resource }, { resource: legacy.issuer }, { resource: sibling.issuer + "/" },
    { redirect_uri: callback }, { redirect_uri: gemini + "/" }, { scope: "admin" },
  ];
  for (const change of rejected) expect((await post("/oauth/token", { ...rotate, ...change }, {}, sibling)).status).toBe(400);
  expect((await post("/oauth/token", rotate, {}, legacy)).status).toBe(401);
  const next = await tokens(await post("/oauth/token", rotate, {}, sibling));
  expect(verify(next.access_token, sibling)?.resource).toBe(sibling.resource);
  expect(verify(next.access_token, sibling)?.scopes).toEqual(["mcp:read", "mcp:write"]);
  for (const wrong of [main, legacy, other]) expect(verify(next.access_token, wrong) === null).toBe(true);
  const revoke = { token: next.access_token, ...credentials };
  expect((await post("/oauth/revoke", { ...revoke, resource: sibling.issuer }, {}, sibling)).status).toBe(400);
  expect((await post("/oauth/revoke", { ...revoke, resource: sibling.resource }, {}, sibling)).status).toBe(200);
  expect(verify(next.access_token, sibling) === null).toBe(true);
});

test("a Google-only sibling registration may repeat the bare issuer on refresh, never change audience or scopes", async () => {
  singleLabelGateway();
  const registration = await register({ redirect_uris: [gemini] }, sibling);
  expect(registration.status).toBe(201);
  const { client_id } = await registration.json() as { client_id: string };
  const fields = { client_id, redirect_uri: gemini, resource: sibling.issuer };
  const { csrf, cookie } = await prompt(fields, sibling);
  const consent = await post("/oauth/authorize", { csrf, password, decision: "approve" },
    { cookie, origin: sibling.issuer }, sibling);
  expect(consent.status).toBe(302);
  const code = new URL(consent.headers.get("location")!).searchParams.get("code")!;
  const first = await tokens(await post("/oauth/token", { ...exchange(code), ...fields }, {}, sibling));
  const rotate = { ...refresh(first.refresh_token), client_id, resource: sibling.issuer };
  const next = await tokens(await post("/oauth/token", { ...rotate, redirect_uri: gemini }, {}, sibling));
  expect(verify(next.access_token, sibling)?.resource).toBe(sibling.resource);
  expect(verify(next.access_token, sibling)?.scopes).toEqual(["mcp:read", "mcp:write"]);
  expect(verify(next.access_token, legacy) === null).toBe(true);
});

test("without a registered exact Google callback a sibling DCR must use the bound resource", async () => {
  singleLabelGateway();
  const registration = await register({ redirect_uris: [callback, gemini + "/"] }, sibling);
  const { client_id } = await registration.json() as { client_id: string };
  const alias = { client_id, resource: sibling.issuer };
  expect((await begin(alias, sibling)).status).toBe(400);
  const code = await authorize({ client_id, resource: sibling.resource }, sibling);
  expect((await post("/oauth/token", { ...exchange(code), ...alias }, {}, sibling)).status).toBe(400);
  const first = await tokens(await post("/oauth/token", { ...exchange(code), client_id }, {}, sibling));
  const rotate = { ...refresh(first.refresh_token), ...alias };
  expect((await post("/oauth/token", rotate, {}, sibling)).status).toBe(400);
  const next = await tokens(await post("/oauth/token", { ...rotate, resource: sibling.resource }, {}, sibling));
  expect(verify(next.access_token, sibling)?.resource).toBe(sibling.resource);
});

test("static credentials accept either Basic or Post, never both", async () => {
  const code = await authorize({ client_id: "private" });
  const form = { ...exchange(code), client_id: "private" };
  const basic = { authorization: `Basic ${btoa("private:test-secret")}` };
  expect((await post("/oauth/token", form)).status).toBe(401);
  expect((await post("/oauth/token", { ...form, client_secret: "wrong" })).status).toBe(401);
  expect((await post("/oauth/token", { ...form, client_secret: "test-secret" }, basic)).status).toBe(401);
  const issued = await tokens(await post("/oauth/token", form, basic));
  const body = { client_id: "private", token: issued.access_token };
  expect((await post("/oauth/revoke", body)).status).toBe(401);
  expect(verify(issued.access_token)?.clientId).toBe("private");
  expect((await post("/oauth/revoke", { ...body, client_secret: "test-secret" })).status).toBe(200);
  expect(verify(issued.access_token)).toBeNull();
});

test("SQLite persists codes, clients and grants without storing plaintext credentials", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "hub-oauth-"));
  const dbPath = join(tmp, "oauth.sqlite");
  const memory = oauth;
  try {
    oauth = createOAuth({ ...options, dbPath });
    const registered = await register({ token_endpoint_auth_method: "client_secret_post" });
    const credentials = await registered.json() as { client_id: string; client_secret: string };
    const { client_id, client_secret } = credentials;
    const code = await authorize({ client_id });
    oauth.close();
    const stored = readFileSync(dbPath);
    expect(stored.includes(client_id)).toBe(true);
    for (const secret of [client_secret, password, code, verifier]) expect(stored.includes(secret)).toBe(false);

    oauth = createOAuth({ ...options, dbPath });
    const issued = await tokens(await post("/oauth/token", { ...exchange(code), client_id, client_secret }));
    oauth.close();
    const data = readFileSync(dbPath);
    for (const secret of [issued.access_token, issued.refresh_token]) expect(data.includes(secret)).toBe(false);
    oauth = createOAuth({ ...options, dbPath });
    expect(verify(issued.access_token)?.clientId).toBe(client_id);
    await tokens(await post("/oauth/token", { ...refresh(issued.refresh_token), client_id, client_secret }));
  } finally {
    if (oauth !== memory) oauth.close();
    oauth = memory;
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("supports Gemini Team OAuth 2.0 client_credentials, allowedRedirectHosts, scoped routes and optional confidential non-PKCE without downgrade", async () => {
  for (const badClient of [
    { clientId: "bad1", redirectUris: [callback], grantTypes: ["authorization_code" as const, "client_credentials" as const] },
    { clientId: "bad2", redirectUris: [callback], allowNoPkce: true },
    { clientId: "bad3", clientSecret: "sec", redirectUris: [] },
    { clientId: "bad4", clientSecret: "sec", allowedRedirectHosts: ["https://business.gemini.google"] },
    { clientId: "bad5", clientSecret: "sec", allowedRedirectHosts: ["business.gemini.google:8443"] },
  ]) {
    expect(() => createOAuth({ ...options, staticClients: [badClient] })).toThrow();
  }

  oauth.close();
  oauth = createOAuth({
    ...options,
    staticClients: [
      ...options.staticClients!,
      {
        clientId: "team-confidential",
        clientSecret: "team-secret-value",
        clientName: "Gemini Team",
        allowedRedirectHosts: ["business.gemini.google", "vertexaisearch.cloud.google.com"],
        grantTypes: ["authorization_code", "refresh_token", "client_credentials"],
        allowNoPkce: true,
        scopes: ["mcp:read", "mcp:write"],
      },
      {
        clientId: "strict-confidential",
        clientSecret: "strict-secret-value",
        redirectUris: [callback],
        allowNoPkce: false,
      },
    ],
  });

  // DCR must never permit self-registering client_credentials
  expect((await register({ grant_types: ["authorization_code", "client_credentials"] })).status).toBe(400);

  // Scoped metadata advertises /mcp/paper/oauth/* while root metadata stays at /oauth/*
  const scopedMeta = await (await send("/mcp/paper/.well-known/oauth-authorization-server", {}, paper)).json() as Record<string, unknown>;
  expect(scopedMeta).toMatchObject({
    issuer,
    authorization_endpoint: `${issuer}/mcp/paper/oauth/authorize`,
    token_endpoint: `${issuer}/mcp/paper/oauth/token`,
  });

  // 1. client_credentials works via Basic or Post on scoped /mcp/paper/oauth/token without resource param and omits refresh_token
  const teamBasic = { authorization: `Basic ${btoa("team-confidential:team-secret-value")}` };
  expect((await post("/oauth/token", { grant_type: "client_credentials", client_id: "public", resource: paper.resource })).status).toBe(400);
  expect((await post("/oauth/token", { grant_type: "client_credentials" }, teamBasic)).status).toBe(400); // root requires resource

  const ccRes = await post("/mcp/paper/oauth/token", { grant_type: "client_credentials", scope: "mcp:read" }, teamBasic, paper);
  expect(ccRes.status).toBe(200);
  const ccJson = await ccRes.json() as Record<string, unknown>;
  expect(ccJson.refresh_token).toBeUndefined();
  expect(ccJson.scope).toBe("mcp:read");
  expect(verify(String(ccJson.access_token), paper)).toMatchObject({ clientId: "team-confidential", scopes: ["mcp:read"] });
  expect(verify(String(ccJson.access_token), pack)).toBeNull();

  // 2. allowedRedirectHosts accepts dynamic HTTPS paths on exact host, rejects HTTP or spoofed subdomains
  const teamCb = "https://business.gemini.google/cid/org-99/oauth/callback";
  for (const rejectedCb of [
    "http://business.gemini.google/cid/org-99/oauth/callback",
    "https://evil.business.gemini.google/oauth/callback",
    "https://business.gemini.google.evil.test/oauth/callback",
  ]) {
    const qs = new URLSearchParams({ client_id: "team-confidential", redirect_uri: rejectedCb, response_type: "code" });
    expect((await send(`/mcp/paper/oauth/authorize?${qs}`, {}, paper)).status).toBe(400);
  }

  // Public, DCR confidential, and allowNoPkce=false static clients still strictly require PKCE S256
  for (const cid of ["public", "strict-confidential"]) {
    const qs = new URLSearchParams({ client_id: cid, redirect_uri: callback, response_type: "code" });
    expect((await send(`/mcp/paper/oauth/authorize?${qs}`, {}, paper)).status).toBe(400);
  }

  // 3. Confidential non-PKCE authorization_code on scoped /mcp/paper/oauth/* without resource param
  const noPkceQs = new URLSearchParams({
    client_id: "team-confidential",
    redirect_uri: teamCb,
    response_type: "code",
    state: "team-st",
  });
  const consentGet = await send(`/mcp/paper/oauth/authorize?${noPkceQs}`, {}, paper);
  expect(consentGet.status).toBe(200);
  const consentCookie = consentGet.headers.get("set-cookie")!.split(";")[0]!;
  const consentHtml = await consentGet.text();
  expect(consentHtml).toContain('action="/mcp/paper/oauth/authorize"');
  const consentCsrf = /name="csrf" value="([\w-]+)"/.exec(consentHtml)![1]!;

  // Posting consent to root /oauth/authorize instead of /mcp/paper/oauth/authorize is rejected (actionPath binding)
  expect((await post("/oauth/authorize", { csrf: consentCsrf, password }, { cookie: consentCookie, origin: issuer })).status).toBe(403);

  const consentPost = await post("/mcp/paper/oauth/authorize", { csrf: consentCsrf, password }, { cookie: consentCookie, origin: issuer }, paper);
  expect(consentPost.status).toBe(302);
  const noPkceCode = new URL(consentPost.headers.get("location")!).searchParams.get("code")!;

  const noPkceTok = await tokens(await post(
    "/mcp/paper/oauth/token",
    { grant_type: "authorization_code", code: noPkceCode, redirect_uri: teamCb },
    teamBasic,
    paper,
  ));
  expect(verify(noPkceTok.access_token, paper)).toMatchObject({ clientId: "team-confidential", scopes: ["mcp:read", "mcp:write"] });
  expect(verify(noPkceTok.access_token, pack)).toBeNull();

  // 4. Anti-downgrade: if team-confidential DOES send code_challenge, omitting or forging code_verifier fails without spending the code
  const pkceQs = new URLSearchParams({
    client_id: "team-confidential",
    redirect_uri: teamCb,
    response_type: "code",
    code_challenge_method: "S256",
    code_challenge: challenge,
  });
  const pkceGet = await send(`/mcp/paper/oauth/authorize?${pkceQs}`, {}, paper);
  const pkceCookie = pkceGet.headers.get("set-cookie")!.split(";")[0]!;
  const pkceCsrf = /name="csrf" value="([\w-]+)"/.exec(await pkceGet.text())![1]!;
  const pkceApprove = await post("/mcp/paper/oauth/authorize", { csrf: pkceCsrf, password }, { cookie: pkceCookie, origin: issuer }, paper);
  const pkceCode = new URL(pkceApprove.headers.get("location")!).searchParams.get("code")!;

  // Missing verifier -> 400 invalid_request, wrong verifier -> 400 invalid_grant, then real verifier succeeds!
  expect((await post("/mcp/paper/oauth/token", { grant_type: "authorization_code", code: pkceCode, redirect_uri: teamCb }, teamBasic, paper)).status).toBe(400);
  expect((await post("/mcp/paper/oauth/token", { grant_type: "authorization_code", code: pkceCode, redirect_uri: teamCb, code_verifier: "x".repeat(64) }, teamBasic, paper)).status).toBe(400);
  const pkceTok = await tokens(await post(
    "/mcp/paper/oauth/token",
    { grant_type: "authorization_code", code: pkceCode, redirect_uri: teamCb, code_verifier: verifier },
    teamBasic,
    paper,
  ));
  expect(verify(pkceTok.access_token, paper)?.clientId).toBe("team-confidential");
});
