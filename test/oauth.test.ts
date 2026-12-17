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
  expect(issued.scope).toBe("mcp:read");
  expect(verify(issued.access_token)).toMatchObject({ resource: paper.resource, scopes: ["mcp:read"] });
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
  expect(oauth.listGrants()).toContainEqual({ id: current.grantId, resource: sub.resource, clientId: "public", scopes: ["mcp:read"] });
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
