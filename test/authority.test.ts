import { expect, test } from "bun:test";
import { authority, serviceOrigins } from "../src/gateway/authority";
import { createGateway } from "../src/gateway/server";
import type { Registry } from "../src/shared/types";

test("only an mcp prefix with a DNS parent can select a sibling issuer", () => {
  for (const host of ["hub.example", "mcp.example", "mcp.localhost", "mcp.foo.localhost", "localhost", "api.hub.example"]) {
    const base = new URL(`https://${host}:8443`);
    const origins = serviceOrigins(base, "a");
    expect(origins?.sibling).toBeUndefined();
    expect(origins?.preferred === `https://a.${host}:8443`).toBe(true);
  }
  for (const host of ["127.0.0.1", "[::1]", "mcp.bad-.example", "mcp.bad_label.test", "mcp..example", "mcp.example.test."]) {
    expect(serviceOrigins(new URL(`https://${host}`), "a")).toBeUndefined();
  }
  const base = new URL("https://mcp.dept.hub.example:8443");
  for (const slug of ["a", "a-b", "mcp-a", "9".repeat(59)]) {
    const origins = serviceOrigins(base, slug);
    expect(origins?.preferred === `https://mcp-${slug}.dept.hub.example:8443`).toBe(true);
    for (const issuer of [origins!.legacy!, origins!.sibling!]) {
      const url = new URL(issuer);
      const result = authority(base, url, url.host.toUpperCase());
      expect(result?.issuer === issuer && result.subdomain === slug).toBe(true);
    }
  }
  for (const slug of ["", "a.", "-a", "a-", "a_b", "A", "a".repeat(64)]) {
    expect(serviceOrigins(base, slug)).toBeUndefined();
  }
});

test("authority requires a literal approved hostname, matching port and request URL", () => {
  const base = new URL("https://mcp.hub.example");
  const issuer = "https://mcp-a.hub.example";
  const url = new URL(issuer);
  expect(authority(base, url, "MCP-A.Hub.Example:443")?.issuer === issuer).toBe(true);
  expect(authority(base, new URL("http://mcp-a.hub.example:443"), url.host)?.issuer === issuer).toBe(true);
  for (const host of [base.host, "a.mcp.hub.example", "mcp-b.hub.example", `${url.host}:80`, `${url.host}:0443`,
    `${url.host}.`, `${url.host}.invalid`, `${url.host},${url.host}`, "mcp-%61.hub.example", "mcp-a.hub.example@evil.example"]) {
    expect(authority(base, url, host)).toBeNull();
  }
  for (const host of ["mcp-a-.hub.example", "mcp--a.hub.example", "mcp-a.b.hub.example", "mcp-.hub.example",
    "mcp-a.hub.example.invalid", "mcp-a.hub.example:444", "mcp-a.hub.example.", "a.b.mcp.hub.example"]) {
    expect(authority(base, new URL(`https://${host}`), host)).toBeNull();
  }
  const custom = new URL("https://mcp.hub.example:8443");
  expect(authority(custom, url, url.host)).toBeNull();
});

test("a public non-default port remains mandatory even if the origin hop elides it", async () => {
  const registry: Registry = {
    servers: { a: { label: "Demo", transport: "stdio", location: "bridge", command: "unused" } }, bundles: {},
  };
  const publicOrigin = "https://mcp.hub.example:80";
  const gateway = createGateway({ publicOrigin, registry: () => registry, adminPassword: "synthetic", dbPath: ":memory:" });
  try {
    for (const hostname of ["mcp.hub.example", "a.mcp.hub.example", "mcp-a.hub.example"]) {
      const path = hostname === "mcp.hub.example" ? "/mcp/a" : "/mcp";
      const url = `http://${hostname}${path}`;
      const host = `${hostname}:80`;
      const response = await gateway.fetch(new Request(url, { headers: { Host: host, "X-Forwarded-Host": "other.invalid" } }));
      expect(response.status).toBe(401);
      expect(response.headers.get("www-authenticate")?.includes(`https://${host}/.well-known/oauth-protected-resource${path}`)).toBe(true);
      for (const invalid of [hostname, `${hostname}:443`, `${hostname}:080`, "other.invalid:80",
        hostname === "mcp.hub.example" ? "mcp-a.hub.example:80" : "mcp.hub.example:80"]) {
        const headers = { Host: invalid, "X-Forwarded-Host": host };
        expect((await gateway.fetch(new Request(url, { headers }))).status).toBe(400);
      }
      expect((await gateway.fetch(new Request(url))).status).toBe(400);
    }
  } finally {
    gateway.close();
  }
});

test("new authorities reject unknown, disabled and ambiguous targets before metadata or admin", async () => {
  const server = { label: "Demo", transport: "stdio", location: "bridge", command: "unused" } as const;
  const registry: Registry = { servers: { a: server, off: { ...server, enabled: false }, both: server },
    bundles: { both: { label: "Duplicate", include: [{ server: "a", prefix: "", tools: ["read"] }] } } };
  const publicOrigin = "https://mcp.hub.example";
  const gateway = createGateway({ publicOrigin, registry: () => registry, adminPassword: "synthetic", dbPath: ":memory:" });
  const send = (origin: string, path = "/mcp") => gateway.fetch(new Request(origin + path));
  try {
    for (const slug of ["unknown", "off", "both"]) {
      for (const path of ["/mcp", "/.well-known/oauth-protected-resource", "/.well-known/oauth-authorization-server", "/oauth/register"]) {
        expect((await send(`https://mcp-${slug}.hub.example`, path)).status).toBe(404);
      }
    }
    const origin = "https://mcp-a.hub.example";
    expect((await send(origin)).status).toBe(401);
    for (const path of ["/", "/admin", "/admin/login", "/mcp/a", "/.well-known/oauth-protected-resource/mcp/a",
      "/.well-known/oauth-protected-resource?resource=other", "/.well-known/oauth-protected-resource/mcp?resource=other"]) {
      expect((await send(origin, path)).status).toBe(404);
    }
    for (const size of [59, 60, 63]) {
      const slug = "x".repeat(size);
      registry.servers[slug] = server;
      expect((await send(`https://mcp-${slug}.hub.example`)).status).toBe(size === 59 ? 401 : 400);
      expect((await send(`https://${slug}.mcp.hub.example`)).status).toBe(401);
      expect((await send(publicOrigin, `/mcp/${slug}`)).status).toBe(401);
    }
  } finally {
    gateway.close();
  }
});
