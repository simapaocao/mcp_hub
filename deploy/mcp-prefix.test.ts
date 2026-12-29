import { expect, test } from "bun:test";

const snippet = await Bun.file(new URL("./mcp-prefix.caddy", import.meta.url)).text();
const lines = snippet.split(/\r?\n/).map(line => line.trim()).filter(line => line && !line.startsWith("#"));

// Exercise the literal ASCII regexes, not a second copy of the slug policy.
function matcher(name: string) {
  const marker = `vars_regexp ${name} {http.request.hostport} `;
  const pattern = lines.find(line => line.includes(marker))?.split(marker)[1];
  if (!pattern) throw new Error(`Missing ${name} matcher`);
  return new RegExp(pattern);
}

const prefix = matcher("mcpPrefix");
const authority = matcher("mcpAuthority");

test("only the reserved prefix intercepts existing wildcard traffic", () => {
  for (const host of ["mcp.smpc.asia", "app.smpc.asia", "nf-mcp-a.smpc.asia", "mcp2.smpc.asia"]) {
    expect(prefix.test(host)).toBe(false);
    expect(authority.test(host)).toBe(false);
  }
  for (const slug of ["", "-a", "a-", "a_b", "a".repeat(60), "\u212a"]) {
    const host = `mcp-${slug}.smpc.asia`;
    expect(prefix.test(host)).toBe(true);
    expect(authority.test(host)).toBe(false);
  }
});

test("match a single DNS label and optional external HTTPS port, never a partial authority", () => {
  for (const host of ["mcp-a.smpc.asia", "MCP-0--Z.SmPc.AsIa:443", `mcp-${"b".repeat(59)}.smpc.asia`]) {
    expect(prefix.test(host)).toBe(true);
    expect(authority.test(host)).toBe(true);
  }
  for (const suffix of [":", ":80", ":8443", ":0443", ":443:443", ".", ".example.org", "@example.org", ",app.smpc.asia"]) {
    expect(authority.test(`mcp-a.smpc.asia${suffix}`)).toBe(false);
  }
  expect(authority.test("mcp-a.nested.smpc.asia")).toBe(false);
});

test("public path patterns include OAuth discovery, not admin or internal routes", () => {
  const paths = lines.find(line => line.startsWith("path "))!.split(" ").slice(1);
  const matches = (path: string) => paths.some(pattern =>
    pattern.endsWith("*") ? path.startsWith(pattern.slice(0, -1)) : path === pattern,
  );
  for (const path of [
    "/mcp", `/mcp/s/${"x".repeat(24)}`, "/oauth/authorize", "/oauth/register", "/oauth/token", "/oauth/revoke",
    "/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-authorization-server", "/.well-known/openid-configuration",
  ]) expect(matches(path)).toBe(true);
  for (const path of ["/", "/admin", "/admin/login", "/_internal", "/_internal/api", "/mcp/admin", "/oauthX"]) {
    expect(matches(path)).toBe(false);
  }
});

test("one proxy without Host or URI rewrites, followed by a terminal 404", () => {
  expect(lines).toEqual([
    `@mcpReserved vars_regexp mcpPrefix {http.request.hostport} ${prefix.source}`,
    "route @mcpReserved {",
    "log_skip",
    "@mcpPublic {",
    `vars_regexp mcpAuthority {http.request.hostport} ${authority.source}`,
    "not host mcp-constructor.smpc.asia",
    "path /mcp /mcp/s/* /oauth/* /.well-known/*",
    "}",
    "reverse_proxy @mcpPublic mcp-hub-ingress:17930 {",
    "flush_interval -1",
    "}",
    "respond 404",
    "}",
  ]);
});
