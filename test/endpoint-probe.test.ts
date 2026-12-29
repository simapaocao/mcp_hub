import { expect, test } from "bun:test";
import { createSecureServer } from "node:http2";
import { createServer as createHttpsServer } from "node:https";
import { createServer } from "node:tls";
import { createEndpointProbe, teamProbeMarker } from "../src/gateway/endpoint-probe";

const host = "mcp.hub.invalid";
const origin = `https://${host}:9443`;
const slug = "sample";
const sibling = `mcp-${slug}.hub.invalid`;
const ok = { oauth: "ok", team: "ok" } as const;
const signal = () => new AbortController().signal;
const prm = "/.well-known/oauth-protected-resource";
const as = "/.well-known/oauth-authorization-server";

function answer(url: URL, baseHost = host, service = slug): Response {
  const issuer = url.origin;
  const path = url.hostname === baseHost ? `/mcp/${service}` : "/mcp";
  const resource = issuer + path;
  if (url.pathname.startsWith(`${path}/s/`)) {
    const marker = teamProbeMarker(url.pathname.split("/").at(-1)!, resource);
    return new Response(null, { status: 404, headers: marker ? { "X-MCP-Team-Probe": marker } : {} });
  }
  if (url.pathname === path) return Response.json({ error: "invalid_token" }, {
    status: 401, headers: { "WWW-Authenticate": `Bearer resource_metadata="${issuer}${prm}${path}", scope="mcp:read"` },
  });
  if (url.pathname === prm + path || (path === "/mcp" && url.pathname === prm)) {
    return Response.json({ resource, authorization_servers: [issuer],
      scopes_supported: ["mcp:read"], bearer_methods_supported: ["header"] });
  }
  if (url.pathname === as) return Response.json({
    issuer, authorization_endpoint: `${issuer}/oauth/authorize`, registration_endpoint: `${issuer}/oauth/register`,
    token_endpoint: `${issuer}/oauth/token`, revocation_endpoint: `${issuer}/oauth/revoke`,
    scopes_supported: ["mcp:read"], response_types_supported: ["code"], grant_types_supported: ["authorization_code"],
    code_challenge_methods_supported: ["S256"], token_endpoint_auth_methods_supported: ["none"],
  });
  return new Response(null, { status: 400 });
}

test("probes both trusted origins independently without credentials or redirects", async () => {
  let clean = true;
  let count = 0;
  const nonces = new Set<string>();
  const probe = createEndpointProbe(async (request, options) => {
    const url = new URL(request.url);
    count++;
    clean &&= [origin, `https://${sibling}:9443`].includes(url.origin) && !url.search && !url.hash &&
      request.method === (url.pathname.startsWith("/mcp") ? "POST" : "GET") && !request.body &&
      request.headers.get("host") === url.host && !request.headers.has("cookie") &&
      !request.headers.has("authorization") && !request.headers.has("proxy-authorization") &&
      options.redirect === "manual" && options.credentials === "omit" && options.tls?.rejectUnauthorized === true &&
      options.proxy === false && options.protocol === "http2" && options.decompress === false;
    if (url.pathname.includes("/s/")) nonces.add(url.pathname.split("/").at(-1)!);
    return answer(url);
  });
  expect(await probe(origin, slug, signal())).toEqual({ path: ok, subdomain: ok });
  expect(clean).toBe(true);
  expect(count).toBe(9);
  expect(nonces.size).toBe(2);
  expect([...nonces].every(nonce => /^pr_[A-Za-z0-9_-]{20}$/.test(nonce))).toBe(true);
  expect(teamProbeMarker(`pr_${"x".repeat(21)}`, origin)).toBeNull();
  expect(teamProbeMarker("x".repeat(32), origin)).toBeNull();
});

test("non-mcp origins retain the old child domain and never claim siblings", async () => {
  for (const base of ["hub.invalid", "other.hub.invalid", "mcp.invalid"]) {
    const contacted = new Set<string>();
    const probe = createEndpointProbe(async req => {
      const url = new URL(req.url);
      contacted.add(url.host);
      return answer(url, base);
    });
    expect(await probe(`https://${base}:9443`, slug, signal())).toEqual({ path: ok, subdomain: ok });
    expect(contacted).toEqual(new Set([`${base}:9443`, `${slug}.${base}:9443`]));
  }
});

test("a sibling has room for 59 slug characters; longer services only probe the path", async () => {
  for (const size of [1, 59, 60, 63]) {
    const service = "a".repeat(size);
    const contacted = new Set<string>();
    const probe = createEndpointProbe(async req => {
      const url = new URL(req.url);
      contacted.add(url.hostname);
      return answer(url, host, service);
    });
    const result = await probe(origin, service, signal());
    expect(result.path).toEqual(ok);
    if (size <= 59) {
      expect(result.subdomain).toEqual(ok);
      expect(contacted).toEqual(new Set([host, `mcp-${service}.hub.invalid`]));
    } else {
      expect(result.subdomain).toEqual({ oauth: "length", team: "length" });
      expect(contacted).toEqual(new Set([host]));
    }
  }
});

test("rejects an invalid origin or slug before any network request", async () => {
  let count = 0;
  const probe = createEndpointProbe(async () => { count++; return new Response(); });
  for (const [base, name] of [
    [origin.replace("https", "http"), slug], [origin + "/other", slug], [origin + "?x", slug],
    [origin.replace(host, `name@${host}`), slug], [origin, "a.b"], [origin, "a/other"], [origin, "x".repeat(64)],
    [origin.replace(host, "mcp.bad_label.invalid"), slug], [origin.replace(host, "mcp..invalid"), slug],
    [origin.replace(host, "mcp.-hub.invalid"), slug], [origin, "-bad"], [origin, "bad-"],
  ]) {
    const result = await probe(base, name, signal());
    expect(result.path.oauth).toBe("origin");
    expect(result.subdomain.team).toBe("origin");
  }
  expect(count).toBe(0);
});

test("rejects false positives at each OAuth stage without failing the other routes", async () => {
  const path = `/mcp/${slug}`;
  const validPrm = await answer(new URL(origin + prm + path)).json();
  const validAs = await answer(new URL(origin + as)).json();
  const failures = [
    [path, new Response(null, { status: 401 }), "challenge"],
    [path, Response.json({ error: "invalid_token" }, {
      status: 401, headers: { "WWW-Authenticate": `Bearer resource_metadata="${origin}${prm}/other"` },
    }), "challenge"],
    [path, Response.json({ resource: origin + path, authorization_servers: [origin] }), "status"],
    [prm + path, new Response("<html/>", { headers: { "Content-Type": "application/json" } }), "prm"],
    [prm + path, Response.json({ ...validPrm, resource: origin }), "prm"],
    [prm + path, Response.json({ ...validPrm, authorization_servers: [origin, origin] }), "prm"],
    [prm + path, Response.json({ ...validPrm, bearer_methods_supported: ["query"] }), "prm"],
    [prm + path, Response.json({ ...validPrm, scopes_supported: [] }), "prm"],
    [as, Response.json({ ...validAs, issuer: origin + "/other" }), "as"],
    [as, Response.json({ ...validAs, token_endpoint: origin }), "as"],
    [as, Response.json({ ...validAs, grant_types_supported: ["client_credentials"] }), "as"],
    [as, Response.json({ ...validAs, code_challenge_methods_supported: ["plain"] }), "as"],
    [as, Response.json({ ...validAs, response_types_supported: undefined }), "as"],
    [as, Response.json({ ...validAs, token_endpoint_auth_methods_supported: ["private_key_jwt"] }), "as"],
    [as, new Response("x".repeat(16385)), "protocol"],
    [as, new Response(null, { headers: { "content-length": "65536" } }), "protocol"],
  ] as const;
  for (const [suffix, bad, status] of failures) {
    const probe = createEndpointProbe(async req => req.url === origin + suffix ? bad : answer(new URL(req.url)));
    expect(await probe(origin, slug, signal())).toEqual({ path: { oauth: status, team: "ok" }, subdomain: ok });
  }
});

test("write access requires both scopes at each PRM and AS, not in the challenge hint", async () => {
  for (const endpoint of [prm + "/mcp", prm, as]) {
    const probe = createEndpointProbe(async req => {
      const url = new URL(req.url);
      const response = answer(url);
      if (req.method !== "GET" || (url.origin !== origin && url.pathname === endpoint)) return response;
      return Response.json({ ...await response.json(), scopes_supported: ["mcp:read", "mcp:write"] });
    });
    expect(await probe(origin, slug, signal(), "read")).toEqual({ path: ok, subdomain: ok });
    expect(await probe(origin, slug, signal(), "write")).toEqual({
      path: ok, subdomain: { ...ok, oauth: endpoint === as ? "as" : "prm" },
    });
  }
});

test("rejects generic 404s and Team markers for a rewritten Host", async () => {
  const probe = createEndpointProbe(async req => {
    const url = new URL(req.url);
    if (!url.pathname.includes("/s/")) return answer(url);
    if (url.origin === origin) return new Response(null, { status: 404 });
    const wrong = teamProbeMarker(url.pathname.split("/").at(-1)!, origin + "/mcp");
    return new Response(null, { status: 404, headers: { "X-MCP-Team-Probe": wrong! } });
  });
  const failed = { ...ok, team: "team" } as const;
  expect(await probe(origin, slug, signal())).toEqual({ path: failed, subdomain: failed });
});

test("detects subdomain metadata served for the main host", async () => {
  const probe = createEndpointProbe(async req => {
    const url = new URL(req.url);
    if (url.pathname === prm) return Response.json({ resource: origin, authorization_servers: [origin] });
    return answer(url);
  });
  expect(await probe(origin, slug, signal())).toEqual({ path: ok, subdomain: { ...ok, oauth: "prm" } });
});

test("sibling discovery cannot silently advertise a matching slug on the old issuer", async () => {
  for (const path of [prm + "/mcp", prm, as]) {
    const probe = createEndpointProbe(async req => {
      const url = new URL(req.url);
      if (url.hostname === sibling && url.pathname === path) url.hostname = `${slug}.${host}`;
      return answer(url);
    });
    expect(await probe(origin, slug, signal())).toEqual({
      path: ok, subdomain: { ...ok, oauth: path === as ? "as" : "prm" },
    });
  }
});

test("stops on redirects and never trusts a different final URL", async () => {
  let calls = 0;
  const probe = createEndpointProbe(async req => {
    calls++;
    const url = new URL(req.url);
    if (url.origin === origin) return Response.redirect(`${origin}/other`, 307);
    return Object.defineProperty(answer(url), "url", { value: origin });
  });
  expect(await probe(origin, slug, signal())).toEqual({
    path: { oauth: "redirect", team: "redirect" }, subdomain: { oauth: "origin", team: "origin" },
  });
  expect(calls).toBe(4);
});

test("classifies independent failures without exposing transport details or retrying errors", async () => {
  let calls = 0;
  const probe = createEndpointProbe(async req => {
    calls++;
    const url = new URL(req.url);
    const team = url.pathname.includes("/s/");
    const code = url.origin === origin ? (team ? "ENOTFOUND" : "HTTP2ProtocolError")
      : (team ? "ECONNRESET" : "ERR_TLS_CERT_ALTNAME_INVALID");
    throw Object.assign(new Error("sensitive diagnostic"), { code });
  });
  expect(await probe(origin, slug, signal())).toEqual({
    path: { oauth: "protocol", team: "dns" }, subdomain: { oauth: "tls", team: "network" },
  });
  expect(calls).toBe(4);
});

test("a sibling cannot be marked ready after an HTTP/1.1 fallback", async () => {
  let downgraded = false;
  const probe = createEndpointProbe(async (req, options) => {
    const url = new URL(req.url);
    if (url.hostname === sibling) {
      if (options.protocol === "http2") throw Object.assign(new Error(), { code: "HTTP2Unsupported" });
      downgraded = true;
    }
    return answer(url);
  });
  expect(await probe(origin, slug, signal())).toEqual({ path: ok, subdomain: { oauth: "protocol", team: "protocol" } });
  expect(downgraded).toBe(false);
});

test("a stalled response and a stuck transport honor cancellation independently", async () => {
  let cancelled = false;
  const probe = createEndpointProbe(async req => {
    const url = new URL(req.url);
    if (url.origin !== origin) return answer(url);
    if (url.pathname.includes("/s/")) return new Promise<Response>(() => {});
    return new Response(new ReadableStream({ cancel() { cancelled = true; } }), { status: 401 });
  });
  const result = await probe(origin, slug, AbortSignal.timeout(80));
  expect(result).toEqual({ path: { oauth: "timeout", team: "timeout" }, subdomain: ok });
  expect(cancelled).toBe(true);
});

// Keep fresh TLS material in memory and trust it on individual loopback
// requests only. Never send a simulated public hostname to DNS.
const openssl = Bun.which("openssl");
function certificate(base = host, service = sibling) {
  const output = Bun.spawnSync([openssl!, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
    "-keyout", "-", "-subj", `/CN=${base}`, "-addext", `subjectAltName=DNS:${base},DNS:${service}`],
    { stdout: "pipe", stderr: "pipe" });
  if (!output.success) throw new Error("Failed to create a temporary test certificate");
  const pem = output.stdout.toString();
  const index = pem.indexOf("-----BEGIN CERTIFICATE");
  return { key: pem.slice(0, index), cert: pem.slice(index) };
}

function loopback(port: number, ca?: string, observe?: (protocol: string) => void) {
  return createEndpointProbe(async (request, options) => {
    const url = new URL(request.url);
    observe?.(options.protocol!);
    const response = await fetch(`https://127.0.0.1:${port}${url.pathname}`, {
      ...options, method: request.method, headers: request.headers,
      tls: { ...options.tls, ca, serverName: url.hostname },
    });
    return new Response(response.body, response);
  });
}

test.skipIf(!openssl)("verified HTTP/2 preserves both authorities; untrusted TLS is never retried", async () => {
  const tls = certificate();
  let requests = 0;
  let onlyH2 = true;
  const server = createSecureServer(tls, async (req, res) => {
    requests++;
    onlyH2 &&= req.httpVersionMajor === 2;
    const response = answer(new URL(`https://${req.headers[":authority"]}${req.url}`));
    res.writeHead(response.status, Object.fromEntries(response.headers));
    res.end(await response.text());
  });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  try {
    const port = (server.address() as { port: number }).port;
    let retries = 0;
    const observe = (protocol: string) => { if (protocol !== "http2") retries++; };
    const untrusted = await loopback(port, undefined, observe)(origin, slug, signal());
    const failed = { oauth: "tls", team: "tls" } as const;
    expect(untrusted).toEqual({ path: failed, subdomain: failed });
    expect(requests).toBe(0);
    const trusted = await loopback(port, tls.cert, observe)(origin, slug, signal());
    expect(trusted).toEqual({ path: ok, subdomain: ok });
    expect(requests).toBe(9);
    expect(onlyH2).toBe(true);
    expect(retries).toBe(0);
  } finally {
    server.close();
  }
});

test.skipIf(!openssl)("a broken negotiated h2 connection cannot pass via HTTPS/1.1", async () => {
  const tls = certificate();
  let retries = 0;
  const server = createServer({ ...tls, ALPNProtocols: ["h2"] }, socket => {
    socket.on("error", () => {});
    socket.once("data", () => socket.end("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
  });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  try {
    const port = (server.address() as { port: number }).port;
    const probe = loopback(port, tls.cert, protocol => { if (protocol !== "http2") retries++; });
    const failed = { oauth: "protocol", team: "protocol" } as const;
    expect(await probe(origin, slug, signal())).toEqual({ path: failed, subdomain: failed });
    expect(retries).toBe(0);
  } finally {
    server.close();
  }
});

test.skipIf(!openssl)("HTTPS/1.1 is used only after explicit non-negotiation", async () => {
  const legacy = "hub.invalid";
  const tls = certificate(legacy, `${slug}.${legacy}`);
  let attempts = 0;
  let h1 = 0;
  const server = createHttpsServer(tls, async (req, res) => {
    const response = answer(new URL(`https://${req.headers.host}${req.url}`), legacy);
    res.writeHead(response.status, Object.fromEntries(response.headers));
    res.end(await response.text());
  });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  try {
    const port = (server.address() as { port: number }).port;
    const probe = loopback(port, tls.cert, protocol => {
      attempts++;
      if (protocol === "http1.1") h1++;
    });
    expect(await probe(`https://${legacy}:9443`, slug, signal())).toEqual({ path: ok, subdomain: ok });
    expect(h1).toBe(9);
    expect(attempts).toBe(18);
  } finally {
    server.close();
  }
});

test.skipIf(!openssl)("an H1-only TLS origin keeps the main path but cannot certify a new sibling", async () => {
  const tls = certificate();
  const contacted = new Set<string>();
  const server = createHttpsServer(tls, async (req, res) => {
    const url = new URL(`https://${req.headers.host}${req.url}`);
    contacted.add(url.hostname);
    const response = answer(url);
    res.writeHead(response.status, Object.fromEntries(response.headers));
    res.end(await response.text());
  });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  try {
    const port = (server.address() as { port: number }).port;
    const result = await loopback(port, tls.cert)(origin, slug, signal());
    expect(result).toEqual({ path: ok, subdomain: { oauth: "protocol", team: "protocol" } });
    expect(contacted).toEqual(new Set([host]));
  } finally {
    server.close();
  }
});
