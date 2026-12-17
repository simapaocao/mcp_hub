import { AsyncLocalStorage } from "node:async_hooks";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import {
  isJSONRPCRequest, isJSONRPCResultResponse, isJSONRPCErrorResponse,
  type JSONRPCMessage, type JSONRPCRequest, type RequestId,
} from "@modelcontextprotocol/sdk/types.js";
import type { ServerConfig } from "../shared/types";
import { createUpstream } from "./upstream";

// One SDK transport handles concurrent POSTs. Bind each HTTP request to its
// own validated messages and cancellation signal without parsing frames.
const inbox = new AsyncLocalStorage<JSONRPCMessage[]>();

export function failure(status: number, message: string) {
  return Response.json({ jsonrpc: "2.0", id: null, error: { code: -32000, message } }, { status });
}

interface Pending {
  request: JSONRPCRequest;
  sent: boolean;
  finish: (reply: JSONRPCMessage) => void;
  cancel: (timeout?: boolean) => void;
}

export class Session {
  readonly id = crypto.randomUUID();
  private http = new WebStandardStreamableHTTPServerTransport({ sessionIdGenerator: () => this.id });
  private upstream?: Transport;
  private ready = false;
  private pending = new Map<RequestId, Pending>();
  private idle?: ReturnType<typeof setTimeout>;
  private closing?: Promise<void>;

  constructor(
    readonly slug: string,
    readonly config: ServerConfig,
    private schedule: (start: () => void) => () => void,
    private logDir: string,
    private unregister: (session: Session, cleanup: Promise<void>) => void,
  ) {
    this.http.onmessage = message => inbox.getStore()!.push(message);
  }

  private touch() {
    clearTimeout(this.idle);
    if (!this.pending.size && !this.closing) {
      this.idle = setTimeout(() => void this.close(), this.config.idleTimeoutMs ?? 300_000);
      this.idle.unref();
    }
  }

  async handle(req: Request): Promise<Response> {
    if (!this.http.sessionId) await this.http.start();
    else if (!this.ready && req.method !== "DELETE") return failure(400, "Initialization pending");
    const messages: JSONRPCMessage[] = [];
    const response = await inbox.run(messages, () => this.http.handleRequest(req));
    if (!this.http.sessionId || (req.method === "DELETE" && response.ok)) {
      await this.close();
      return response;
    }
    if (!response.ok) return response;
    if (this.closing) return failure(404, "Session not found");
    this.touch();

    const disconnect = new AbortController();
    for (const message of messages) {
      if (isJSONRPCRequest(message)) {
        if (this.pending.has(message.id)) {
          // The duplicate id has already overwritten an SDK stream association.
          await this.close();
          return failure(400, "Duplicate request id");
        }
        this.submit(message, disconnect.signal);
      } else if ("method" in message && message.method === "notifications/cancelled") {
        this.pending.get(message.params?.requestId as RequestId)?.cancel();
      } else {
        // Control messages bypass the queue: a tool may be waiting for them.
        await this.sendControl(message);
      }
    }
    if (!response.body) return response;
    const stream = new TransformStream<Uint8Array, Uint8Array>();
    void response.body.pipeTo(stream.writable, { signal: req.signal }).catch(() => disconnect.abort());
    return new Response(stream.readable, { headers: response.headers, status: response.status });
  }

  private async sendControl(message: JSONRPCMessage) {
    if (!this.upstream) return;
    const timer = setTimeout(() => void this.close(), this.config.timeoutMs ?? 60_000);
    try {
      await this.upstream.send(message);
    } catch {
      void this.close();
    } finally {
      clearTimeout(timer);
    }
  }

  private submit(request: JSONRPCRequest, signal: AbortSignal) {
    clearTimeout(this.idle);
    const { id } = request;
    const timer = setTimeout(() => job.cancel(true), this.config.timeoutMs ?? 60_000);
    const abort = () => job.cancel();
    const job: Pending = {
      request,
      sent: false,
      finish: reply => {
        this.pending.delete(id);
        clearTimeout(timer);
        signal.removeEventListener("abort", abort);
        void this.http.send(reply).catch(() => {}); // The HTTP consumer may already be gone.
        release();
        this.touch();
      },
      cancel: timeout => {
        if (job.sent) {
          void this.sendControl({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: id } });
        }
        const error = timeout ? { code: -32001, message: "Upstream timed out" } : { code: -32800, message: "Request cancelled" };
        job.finish({ jsonrpc: "2.0", id, error });
        if (!this.ready || (timeout && job.sent)) void this.close();
      },
    };
    this.pending.set(id, job);
    signal.addEventListener("abort", abort, { once: true });
    const release = this.schedule(() => {
      if (this.pending.get(id) === job) void this.dispatch(job).catch(() => this.close());
    });
  }

  private async dispatch(job: Pending) {
    if (!this.upstream) {
      const upstream = this.upstream = createUpstream(this.slug, this.config, this.logDir);
      upstream.onmessage = message => this.receive(message);
      upstream.onclose = upstream.onerror = () => void this.close();
      await upstream.start();
      if (this.closing) return;
    }
    job.sent = true;
    await this.upstream.send(job.request);
  }

  private receive(message: JSONRPCMessage) {
    if (isJSONRPCResultResponse(message) || isJSONRPCErrorResponse(message)) {
      if (message.id == null) return;
      const job = this.pending.get(message.id);
      if (!job?.sent) return;
      if (job.request.method === "initialize" && "result" in message && typeof message.result.protocolVersion === "string") {
        this.upstream?.setProtocolVersion?.(message.result.protocolVersion);
        this.ready = true;
      }
      job.finish(message);
      if (!this.ready) void this.close();
      return;
    }
    let relatedRequestId: RequestId | undefined;
    if (message.method === "notifications/progress" && message.params?.progressToken != null) {
      for (const job of this.pending.values()) {
        if (job.sent && job.request.params?._meta?.progressToken === message.params.progressToken) {
          relatedRequestId = job.request.id;
          break;
        }
      }
    }
    void this.http.send(message, { relatedRequestId }).catch(() => {});
  }

  close(): Promise<void> {
    if (this.closing) return this.closing;
    this.closing = Promise.resolve().then(async () => {
      await Promise.allSettled([this.http.close(), this.upstream?.close()]);
    });
    this.unregister(this, this.closing);
    clearTimeout(this.idle);
    for (const [id, job] of this.pending) {
      job.finish({ jsonrpc: "2.0", id, error: { code: -32000, message: "Upstream disconnected" } });
    }
    return this.closing;
  }
}
