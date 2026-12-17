import type { ServerConfig } from "../shared/types";
import { Session, failure } from "./session";

// Slots belong to a service, not to an individual client session.
class Queue {
  private active = 0;
  private waiting = new Set<() => void>();
  limit = Infinity;

  schedule(start: () => void) {
    this.waiting.add(start);
    this.next();
    return () => {
      if (!this.waiting.delete(start)) this.active--;
      this.next();
    };
  }

  private next() {
    if (this.active >= this.limit) return;
    const start = this.waiting.values().next().value;
    if (start) {
      this.waiting.delete(start);
      this.active++;
      queueMicrotask(start);
    }
  }
}

export function createAdapter(logDir = "logs/bridge") {
  const sessions = new Map<string, Session>();
  const queues = new Map<string, Queue>();
  const draining = new Set<Promise<void>>();
  let closed = false;
  function unregister(session: Session, cleanup: Promise<void>) {
    sessions.delete(session.id);
    draining.add(cleanup);
    void cleanup.finally(() => draining.delete(cleanup));
  }
  return {
    async fetch(req: Request, slug: string, config: ServerConfig): Promise<Response> {
      if (closed) return failure(503, "Adapter unavailable");
      const id = req.headers.get("mcp-session-id");
      let session = id ? sessions.get(id) : undefined;
      if (id !== null) {
        if (!session || session.slug !== slug) return failure(404, "Session not found");
        if (JSON.stringify(session.config) !== JSON.stringify(config)) {
          await session.close();
          return failure(404, "Session not found");
        }
      } else {
        if (req.method !== "POST") return failure(400, "Session id required");
        let queue = queues.get(slug);
        if (!queue) queues.set(slug, queue = new Queue());
        queue.limit = config.concurrency ?? Infinity;
        session = new Session(slug, config, queue.schedule.bind(queue), logDir, unregister);
        sessions.set(session.id, session);
      }
      try {
        return await session.handle(req);
      } catch {
        await session.close();
        return failure(502, "Upstream unavailable");
      }
    },
    async close() {
      closed = true;
      for (const session of sessions.values()) void session.close();
      await Promise.all(draining);
    },
  };
}
