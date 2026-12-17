import { z } from "zod";
import { loadRegistry } from "../shared/config";
import { createGateway } from "./server";

const env = process.env;
const hostname = env.HUB_HOST ?? "127.0.0.1";
const port = Number(env.HUB_PORT ?? 17930);
if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid HUB_PORT");
if (!env.HUB_PUBLIC_ORIGIN) throw new Error("HUB_PUBLIC_ORIGIN is required");
if (!env.HUB_ADMIN_PASSWORD?.trim()) throw new Error("HUB_ADMIN_PASSWORD is required");

const staticClients = z.array(z.strictObject({
  clientId: z.string().min(1),
  clientSecret: z.string().min(1).optional(),
  redirectUris: z.array(z.string().min(1)).min(1),
}));
function readClients(value: string) {
  try {
    return staticClients.parse(JSON.parse(value));
  } catch {
    throw new Error("Invalid HUB_STATIC_CLIENTS");
  }
}

const gateway = createGateway({
  publicOrigin: env.HUB_PUBLIC_ORIGIN,
  adminPassword: env.HUB_ADMIN_PASSWORD,
  dbPath: env.HUB_DB_PATH ?? "./data/hub.sqlite",
  registry: loadRegistry(env.HUB_CONFIG ?? "config/servers.json"),
  bridgeUrl: env.HUB_BRIDGE_URL,
  bridgeToken: env.HUB_BRIDGE_TOKEN,
  allowedOrigins: env.HUB_ALLOWED_ORIGINS?.split(",").map((item) => item.trim()).filter(Boolean),
  staticClients: env.HUB_STATIC_CLIENTS ? readClients(env.HUB_STATIC_CLIENTS) : [],
});
const server = Bun.serve({
  hostname,
  port,
  idleTimeout: 0,
  maxRequestBodySize: 1024 * 1024,
  fetch: gateway.fetch,
  error: () => new Response("Gateway unavailable", { status: 503 }),
});

async function stop() {
  await server.stop(true);
  gateway.close();
}
process.once("SIGINT", stop);
process.once("SIGTERM", stop);
