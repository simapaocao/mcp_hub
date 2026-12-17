import { expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadRegistry, parseRegistry } from "../src/shared/config";
import type { Registry, ServerConfig } from "../src/shared/types";

const http: ServerConfig = {
  label: "News",
  location: "cloud",
  transport: "streamable-http",
  targetUrl: "https://news.example/mcp",
  mode: "passthrough",
  headers: { Authorization: "Bearer example" },
  writeTools: ["publish"],
};
const stdio: ServerConfig = {
  label: "Paper",
  location: "bridge",
  transport: "stdio",
  command: "uv",
  args: ["run", "paper"],
  env: { LANG: "en" },
  allowedTools: ["search"],
  concurrency: 1,
  timeoutMs: 60000,
};
const include = { server: "paper", prefix: "paper_", tools: ["search"] };
const bundle = { label: "Research", include: [include] };
const registry: Registry = {
  servers: { news: http, paper: stdio, "old-news": { ...http, transport: "sse", mode: "virtual" } },
  bundles: { research: bundle },
};

test("parses servers and bundles without losing policy fields", () => {
  expect(parseRegistry(registry)).toEqual(registry);
  expect(parseRegistry({ servers: {} }).bundles).toEqual({});
});

test("rejects malformed registries and invalid DNS labels", () => {
  for (const bad of [null, {}, [], { servers: [] }, { servers: {}, bundles: null }]) {
    expect(() => parseRegistry(bad)).toThrow();
  }
  for (const slug of ["", "-a", "a-", "A", "a.b", "a/b", "a".repeat(64), "__proto__", "constructor"]) {
    expect(() => parseRegistry({ servers: { [slug]: http } })).toThrow();
    expect(() => parseRegistry({ servers: registry.servers, bundles: { [slug]: bundle } })).toThrow();
  }
});

test("rejects incompatible transports, cloud commands and malformed policy fields", () => {
  for (const bad of [
    { ...stdio, location: "cloud" },
    { ...stdio, command: "" },
    { ...stdio, args: [true] },
    { ...stdio, env: { LANG: 1 } },
    { ...stdio, targetUrl: http.targetUrl },
    { ...http, command: "uv" },
    { ...http, targetUrl: "file:///etc/passwd" },
    { ...http, targetUrl: "https://user:pass@example.org" },
    { ...http, headers: { X: "a\r\nb" } },
    { ...http, location: "local" },
    { ...http, transport: "http" },
    { ...http, mode: "proxy" },
    { ...http, concurrency: 0 },
    { ...http, timeoutMs: -10 },
    { ...http, idleTimeoutMs: 0.5 },
    { ...http, enabled: "false" },
    { ...http, allowTools: ["typo"] },
    { ...http, allowedTools: ["read", "read"] },
    { ...http, writeTools: [""] },
  ]) {
    expect(() => parseRegistry({ servers: { test: bad } })).toThrow();
  }
});

test("rejects conflicting slugs, missing servers and overlapping public tool names", () => {
  for (const bundles of [
    { news: bundle },
    { research: { ...bundle, include: [] } },
    { research: { ...bundle, include: [{ ...include, server: "missing" }] } },
    { research: { ...bundle, include: [{ ...include, tools: [] }] } },
    { research: { ...bundle, include: [include, { server: "news", prefix: "pa", tools: ["per_search"] }] } },
  ]) {
    expect(() => parseRegistry({ ...registry, bundles })).toThrow();
  }
});

test("rejects invalid startup and reloads, then accepts corrected same-length edits", () => {
  const dir = mkdtempSync(join(tmpdir(), "hub-config-"));
  const path = join(dir, "servers.json");
  try {
    writeFileSync(path, "{");
    expect(() => loadRegistry(path)).toThrow();
    writeFileSync(path, JSON.stringify(registry));
    const read = loadRegistry(path);
    expect(read().servers.news?.label).toBe("News");
    writeFileSync(path, JSON.stringify(registry).replace("News", "Post"));
    expect(read().servers.news?.label).toBe("Post");
    writeFileSync(path, JSON.stringify({ servers: { news: { ...http, location: 1 } } }));
    expect(read).toThrow();
    expect(read).toThrow();
    writeFileSync(path, JSON.stringify(registry));
    expect(read().servers.news?.label).toBe("News");
    rmSync(path);
    expect(read).toThrow();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
