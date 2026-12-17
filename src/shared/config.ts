import { readFileSync } from "node:fs";
import { validateHeaderName, validateHeaderValue } from "node:http";
import { z } from "zod";
import type { Registry } from "./types";

const slug = z.string().regex(/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/)
  .refine((value) => value !== "constructor");
const text = z.string().regex(/^[^\0]*$/).refine((value) => value.trim().length > 0);
const tool = z.string().regex(/^[A-Za-z0-9_.-]{1,128}$/);
const tools = z.array(tool).refine((names) => new Set(names).size === names.length);
const positiveInt = z.int().positive().max(2_147_483_647);

// Zod records silently drop __proto__; reject it rather than changing the configuration.
function dictionary<T extends z.ZodType>(key: z.ZodString, value: T) {
  return z.preprocess((raw) => {
    if (raw && typeof raw === "object" && Object.hasOwn(raw, "__proto__")) return null;
    return raw;
  }, z.record(key, value));
}

const headers = dictionary(z.string(), z.string()).refine((values) => {
  try {
    for (const [name, value] of Object.entries(values)) {
      validateHeaderName(name);
      validateHeaderValue(name, value);
    }
    return true;
  } catch {
    return false;
  }
});
const targetUrl = z.string().refine((value) => {
  if (!/^https?:\/\//i.test(value) || !URL.canParse(value)) return false;
  const url = new URL(value);
  return !url.username && !url.password && !value.includes("#") && !/\s/.test(value);
});
const common = {
  label: text,
  enabled: z.boolean().optional(),
  mode: z.enum(["passthrough", "virtual"]).optional(),
  timeoutMs: positiveInt.optional(),
  idleTimeoutMs: positiveInt.optional(),
  concurrency: positiveInt.optional(),
  allowedTools: tools.optional(),
  writeTools: tools.optional(),
};
const server = z.discriminatedUnion("transport", [
  z.strictObject({
    ...common,
    transport: z.enum(["streamable-http", "sse"]),
    location: z.enum(["bridge", "cloud"]),
    targetUrl,
    headers: headers.optional(),
  }),
  z.strictObject({
    ...common,
    transport: z.literal("stdio"),
    location: z.literal("bridge"),
    command: text,
    args: z.array(z.string().regex(/^[^\0]*$/)).optional(),
    cwd: text.optional(),
    env: dictionary(z.string().regex(/^[^=\0]+$/), z.string().regex(/^[^\0]*$/)).optional(),
  }),
]);
const bundle = z.strictObject({
  label: text,
  enabled: z.boolean().optional(),
  include: z.array(z.strictObject({
    server: slug,
    prefix: z.string().regex(/^[A-Za-z0-9_.-]{0,127}$/),
    tools: tools.min(1),
  })).min(1),
});
const registry = z.strictObject({
  servers: dictionary(slug, server),
  bundles: dictionary(slug, bundle).default({}),
});

export function parseRegistry(raw: unknown): Registry {
  const parsed = registry.safeParse(raw);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new Error(`Invalid registry at ${issue?.path.join(".") || "root"}: ${issue?.message}`);
  }
  const { servers, bundles } = parsed.data;
  for (const [name, config] of Object.entries(bundles)) {
    if (Object.hasOwn(servers, name)) throw new Error(`Duplicate slug: ${name}`);
    const exposed = new Set<string>();
    for (const entry of config.include) {
      if (!Object.hasOwn(servers, entry.server)) throw new Error(`Unknown server in bundle ${name}`);
      for (const original of entry.tools) {
        const key = entry.prefix + original;
        if (key.length > 128 || exposed.has(key)) throw new Error(`Invalid or duplicate tool in bundle ${name}: ${key}`);
        exposed.add(key);
      }
    }
  }
  return parsed.data;
}

export function loadRegistry(path: string): () => Registry {
  let previous: string;
  let current: Registry;
  function read(): Registry {
    const source = readFileSync(path, "utf8");
    if (source !== previous) {
      // Advance the cache only after validation, so a broken edit keeps failing closed.
      current = parseRegistry(JSON.parse(source));
      previous = source;
    }
    return current;
  }
  read();
  return read;
}
