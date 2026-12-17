import { JSONRPCMessageSchema, type JSONRPCMessage } from "@modelcontextprotocol/sdk/types.js";
import { createParser } from "eventsource-parser";

export type Fields = Record<string, unknown>;
export type RpcId = string | number;

const methods = new Set([
  "initialize", "ping", "tools/list", "tools/call", "prompts/list", "prompts/get",
  "resources/list", "resources/templates/list", "resources/read", "resources/subscribe", "resources/unsubscribe",
  "logging/setLevel", "completion/complete", "tasks/list", "tasks/get", "tasks/result", "tasks/cancel",
]);

export function object(value: unknown): value is Fields {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function toolName(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9_.-]{1,128}$/.test(value);
}

export function error(status: number, message: string, id: RpcId | null = null, code = -32000) {
  return Response.json({ jsonrpc: "2.0", id, error: { code, message } }, { status });
}

export async function readMessage(req: Request): Promise<JSONRPCMessage | Response> {
  if (req.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() !== "application/json") {
    return error(415, "Expected application/json");
  }
  let raw: unknown;
  try {
    raw = await req.json();
  } catch {
    return error(400, "Parse error", null, -32700);
  }
  const parsed = JSONRPCMessageSchema.safeParse(raw);
  if (!parsed.success) return error(400, "Invalid single JSON-RPC message", null, -32600);
  const rpc = parsed.data;
  if ("method" in rpc) {
    if ("id" in rpc ? !methods.has(rpc.method) : !rpc.method.startsWith("notifications/")) {
      return error(400, "Invalid request or notification", null, -32600);
    }
    if (rpc.method === "tools/call") {
      // Only pass canonical keys: other JSON decoders may match fields case-insensitively.
      const params = rpc.params;
      if (!params || !toolName(params.name) ||
          (params.arguments !== undefined && !object(params.arguments)) ||
          Object.keys(params).some((key) => !["name", "arguments", "_meta", "task"].includes(key))) {
        return error(400, "Invalid tool parameters", "id" in rpc ? rpc.id : null, -32602);
      }
    }
  }
  return rpc;
}

export function isSse(response: Response) {
  return response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() === "text/event-stream";
}

// A single POST can carry notifications before its result. Transform complete events,
// never the whole stream or individual TCP chunks. Backpressure and cancellation propagate.
export async function filterList(response: Response, visible: (name: string) => boolean) {
  const headers = new Headers(response.headers);
  headers.delete("content-length");
  headers.delete("content-encoding");
  const init = { status: response.status, headers };
  function filter(value: unknown) {
    if (!object(value)) throw new Error("Invalid JSON-RPC response");
    if (object(value.result) && Array.isArray(value.result.tools)) {
      value.result.tools = value.result.tools.filter((t) => object(t) && toolName(t.name) && visible(t.name));
    }
    return value;
  }
  if (!response.body || !response.ok) return response;
  if (!isSse(response)) return Response.json(filter(await response.json()), init);
  let parser: ReturnType<typeof createParser>;
  const stream = response.body.pipeThrough(new TextDecoderStream()).pipeThrough(new TransformStream<string, string>({
    start(controller) {
      parser = createParser({
        onComment(comment) { controller.enqueue(`: ${comment}\n\n`); },
        onRetry(ms) { controller.enqueue(`retry: ${ms}\n\n`); },
        onEvent({ data, id, event }) {
          const meta = (id !== undefined ? `id: ${id}\n` : "") + (event ? `event: ${event}\n` : "");
          controller.enqueue(`${meta}data: ${data ? JSON.stringify(filter(JSON.parse(data))) : ""}\n\n`);
        },
      });
    },
    transform(chunk) { parser.feed(chunk); },
  })).pipeThrough(new TextEncoderStream());
  return new Response(stream, init);
}
