import { isIPv4 } from "node:net";
import { loadRegistry } from "../shared/config";
import { createBridge } from "./bridge-server";

const env = process.env;
const hostname = env.BRIDGE_HOST ?? "10.8.0.2";
const port = Number(env.BRIDGE_PORT ?? 17930);
if (hostname !== "::1" && !(isIPv4(hostname) && /^(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(hostname))) {
  throw new Error("BRIDGE_HOST must be a private IPv4 or loopback address");
}
if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid BRIDGE_PORT");
if (!env.HUB_BRIDGE_TOKEN) throw new Error("HUB_BRIDGE_TOKEN is required");

const bridge = createBridge({
  registry: loadRegistry(env.HUB_CONFIG ?? "config/servers.json"),
  token: env.HUB_BRIDGE_TOKEN,
  allowedIps: (env.BRIDGE_ALLOWED_IPS ?? "10.8.0.1").split(","),
  logDir: env.BRIDGE_LOG_DIR,
});
const server = Bun.serve({
  hostname,
  port,
  idleTimeout: 0,
  fetch(req, server) {
    return bridge.fetch(req, server.requestIP(req)?.address ?? "");
  },
  error: () => new Response("Bridge unavailable", { status: 503 }),
});

async function stop() {
  await Promise.all([server.stop(true), bridge.close()]);
}
process.once("SIGINT", stop);
process.once("SIGTERM", stop);
