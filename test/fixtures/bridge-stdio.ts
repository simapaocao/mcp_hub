import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";

const server = new Server({ name: "bridge-fixture", version: "1" }, { capabilities: { tools: { listChanged: true } } });
const state = {
  pid: process.pid,
  temp: process.env.TEMP,
  dirsMatch: process.env.TEMP === process.env.TMP && process.env.TMP === process.env.TMPDIR,
  marker: process.env.FIXTURE_MARKER,
  hasSecret: Boolean(process.env.HUB_BRIDGE_TOKEN || process.env.HUB_ADMIN_PASSWORD),
  initialized: false,
  cancelled: 0,
};
server.oninitialized = () => { state.initialized = true; };
server.setRequestHandler(ListToolsRequestSchema, () => ({
  tools: [{ name: "echo", inputSchema: { type: "object" } }],
}));
server.setRequestHandler(CallToolRequestSchema, async ({ params }, extra) => {
  const args = params.arguments;
  const start = Date.now();
  if (args?.crash) process.exit(42);
  if (args?.notify) await server.sendToolListChanged();
  if (params._meta?.progressToken != null) {
    await extra.sendNotification({
      method: "notifications/progress", params: { progressToken: params._meta.progressToken, progress: 1 },
    });
  }
  if (typeof args?.delay === "number") {
    await new Promise<void>(resolve => {
      const timer = setTimeout(resolve, Number(args.delay));
      extra.signal.addEventListener("abort", () => {
        state.cancelled++;
        clearTimeout(timer);
        resolve();
      }, { once: true });
    });
  }
  const text = JSON.stringify({ ...state, start, end: Date.now(), value: args?.value });
  return { content: [{ type: "text", text }] };
});
console.error("bridge fixture started");
process.stdin.on("end", () => process.exit(0));
await server.connect(new StdioServerTransport());
