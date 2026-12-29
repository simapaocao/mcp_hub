import { LATEST_PROTOCOL_VERSION, SUPPORTED_PROTOCOL_VERSIONS, type JSONRPCMessage } from "@modelcontextprotocol/sdk/types.js";
import type { GatewayOptions, Policy, Principal, Registry, Target } from "../shared/types";
import { createProxy } from "./proxy-http";
import { error, filterList, readMessage, toolName, type Fields, type RpcId } from "./virtual-protocol";
import { connectionKey, probeUpstreamTools, Upstream, UpstreamError } from "./virtual-upstream";

interface Route {
  source: string;
  raw: string;
}

interface Session {
  owner: string;
  expires: number;
  directKey?: string;
  version: string;
  sources: Map<string, Upstream>;
  recovery?: Upstream;
}

// Resolve exact public names once. Never infer a route by stripping a matching prefix.
function routing(registry: Registry, slug: string, principal: Principal, admin: Policy) {
  const { servers, bundles } = registry;
  const server = Object.hasOwn(servers, slug) ? servers[slug] : undefined;
  const bundle = Object.hasOwn(bundles, slug) ? bundles[slug] : undefined;
  if (!server && !bundle) return error(404, "Unknown MCP endpoint");
  if (server && bundle) return error(503, "Ambiguous MCP endpoint");
  if ((server ?? bundle)?.enabled === false || !admin.isEnabled(slug)) return error(403, "Endpoint disabled");

  const routes = new Map<string, Route>();
  if (bundle) {
    for (const { server: source, prefix, tools } of bundle.include) {
      if (!Object.hasOwn(servers, source) || typeof prefix !== "string" || !tools.length) {
        return error(503, "Missing bundle route");
      }
      for (const raw of tools) {
        const name = prefix + raw;
        if (!toolName(raw) || !toolName(name) || routes.has(name)) return error(503, "Invalid bundle route");
        routes.set(name, { source, raw });
      }
    }
    if (!routes.size) return error(503, "Empty bundle");
  }

  function allowed(name: string) {
    const route = bundle ? routes.get(name) : { source: slug, raw: name };
    if (!route) return;
    const { source, raw } = route;
    const config = servers[source];
    if (!config || config.enabled === false || !admin.isEnabled(source) ||
        (config.allowedTools && !config.allowedTools.includes(raw)) || !admin.allowsTool(source, raw) ||
        (bundle && !admin.allowsTool(slug, name))) return;
    if (config.writeTools?.includes(raw) && (!principal.scopes.includes("mcp:write") ||
        !admin.canWrite(source) || (bundle && !admin.canWrite(slug)))) return;
    return route;
  }

  const direct = server && (server.mode === "passthrough" || (!server.mode && !server.allowedTools));
  return { server, bundle, routes, allowed, directKey: direct ? connectionKey(server) : undefined };
}

export function createMcp(options: GatewayOptions, admin: Policy) {
  const proxy = createProxy(options);
  const sessions = new Map<string, Session>();
  let closed = false;

  async function release(key: string) {
    const session = sessions.get(key);
    if (!session) return;
    sessions.delete(key);
    await Promise.all([...session.sources.values(), session.recovery].map((source) => source?.close()));
  }
  const sweep = setInterval(() => {
    for (const [key, session] of sessions) if (session.expires <= Date.now()) void release(key);
  }, 60_000);
  sweep.unref();

  async function dispatch(req: Request, { issuer, slug, resource }: Target, principal: Principal, rpc?: JSONRPCMessage) {
    const registry = options.registry();
    const rules = routing(registry, slug, principal, admin);
    if (rules instanceof Response) return rules;
    const { directKey, server, bundle, routes, allowed } = rules;
    const request = rpc && "method" in rpc ? rpc : undefined;
    const method = request?.method;
    const id = rpc && "id" in rpc ? rpc.id ?? null : null;
    const sid = req.headers.get("mcp-session-id");
    let key = `${slug}:${sid}`;
    const owner = JSON.stringify([resource, principal.grantId, principal.clientId]);
    const expires = Date.now() + (server?.idleTimeoutMs ?? 30 * 60_000);
    const discovery = principal.geminiDcr && issuer === options.publicOrigin && slug === "mobile" &&
      server?.transport === "stdio" && server.location === "bridge" && directKey === undefined &&
      method === "tools/list" && id !== null;
    const candidate = sid ? sessions.get(key) : undefined;
    let session = candidate?.owner === owner ? candidate : undefined;
    if (session && (session.expires <= Date.now() || session.directKey !== directKey)) {
      void release(key);
      session = undefined;
    }
    if (session) {
      if (method === "initialize") return error(400, "Session already initialized", id);
      session.expires = expires;
    } else if (sid !== null && !discovery) return error(404, "Session not found", id);

    const name = request?.params?.name;
    const route = method === "tools/call" && toolName(name) ? allowed(name) : undefined;
    if (method === "tools/call" && !route) return error(403, "Tool not permitted", id);
    if (directKey !== undefined) {
      // Serialize exactly the object that passed policy checks, including when keys were duplicated.
      const headers = new Headers(req.headers);
      headers.delete("content-length");
      const forwarded = new Request(req.url, {
        method: req.method, signal: req.signal, headers, body: rpc ? JSON.stringify(rpc) : undefined,
      });
      const response = await proxy.forward(slug, forwarded);
      if (session && (response.status === 404 || (req.method === "DELETE" && response.ok))) void release(key);
      const assigned = response.headers.get("mcp-session-id");
      if (response.ok && assigned && method === "initialize") {
        const newKey = `${slug}:${assigned}`;
        if (closed || sessions.has(newKey)) {
          await response.body?.cancel();
          return error(503, "Session unavailable", id);
        }
        sessions.set(newKey, { owner, expires, directKey, version: "", sources: new Map() });
      }
      if (method === "tools/list") return filterList(response, (tool) => !!allowed(tool));
      return response;
    }

    if (method === "initialize") {
      const requested = request?.params?.protocolVersion;
      const version = typeof requested === "string" && SUPPORTED_PROTOCOL_VERSIONS.includes(requested)
        ? requested : LATEST_PROTOCOL_VERSION;
      const assigned = crypto.randomUUID();
      sessions.set(`${slug}:${assigned}`, { owner, expires, version, sources: new Map() });
      return Response.json({ jsonrpc: "2.0", id, result: {
        protocolVersion: version, capabilities: { tools: {} }, serverInfo: { name: slug, version: "1.0" },
      } }, { headers: { "mcp-session-id": assigned, "mcp-protocol-version": version } });
    }
    const protocol = req.headers.get("mcp-protocol-version");
    let assigned: string | undefined;
    if (!session && discovery) {
      // A fresh grant can arrive with a stale SID. Never adopt it or borrow its upstream.
      req.signal.throwIfAborted();
      if (closed) return error(503, "Gateway closed", id);
      const version = protocol ?? LATEST_PROTOCOL_VERSION;
      if (!SUPPORTED_PROTOCOL_VERSIONS.includes(version)) return error(400, "Unexpected MCP version", id);
      assigned = crypto.randomUUID();
      key = `${slug}:${assigned}`;
      session = { owner, expires, version, sources: new Map() };
      sessions.set(key, session);
    }
    if (!session) return error(400, "Missing Mcp-Session-Id", id);
    if (req.method === "DELETE") {
      await release(key);
      return new Response(null, { status: 200 });
    }
    if (req.method === "GET") return new Response(null, { status: 405, headers: { allow: "POST, DELETE" } });
    if (protocol !== null && protocol !== session.version) return error(400, "Unexpected MCP version", id);
    if (!request || id === null) return new Response(null, { status: 202 });
    if (method === "ping") return Response.json({ jsonrpc: "2.0", id, result: {} });
    if (method !== "tools/list" && method !== "tools/call") return error(200, "Method not found", id, -32601);

    const { sources, version } = session;
    const deadline = discovery ? AbortSignal.timeout(server.timeoutMs ?? 60_000) : undefined;
    async function run<T>(source: string, action: (client: Upstream, signal: AbortSignal) => Promise<T>) {
      const config = registry.servers[source]!;
      let client = sources.get(source);
      if (!client || client.key !== connectionKey(config)) {
        void client?.close();
        client = new Upstream(options, proxy, source, version, config);
        sources.set(source, client);
      }
      const timeout = deadline ?? AbortSignal.timeout(config.timeoutMs ?? 60_000);
      client.enter();
      let left = false;
      try {
        const signal = await client.connect(req, timeout);
        const result = await action(client, signal);
        if (bundle) admin.record(source, result instanceof Response ? result.status : 200, method);
        return result;
      } catch (cause) {
        const remaining = client.leave();
        left = true;
        if (req.signal.aborted) throw cause;
        if (!(timeout.aborted && remaining > 0)) {
          if (sources.get(source) === client) sources.delete(source);
          void client.close();
        }
        const failure = cause instanceof UpstreamError ? cause : new UpstreamError(503);
        if (bundle) admin.record(source, failure.status, method);
        throw failure;
      } finally {
        if (!left) client.leave();
      }
    }

    if (route && toolName(name)) {
      return run(route.source, (client, signal) => {
        // Recheck after the asynchronous handshake: a reload may have removed or reassigned a tool.
        const current = routing(options.registry(), slug, principal, admin);
        const fresh = current instanceof Response ? undefined : current.allowed(name);
        if (fresh?.source !== route.source || fresh.raw !== route.raw) {
          return Promise.resolve(error(403, "Tool not permitted", id));
        }
        return client.call(signal, id, { ...request.params, name: route.raw });
      });
    }

    if (!bundle) {
      const previous = sources.get(slug);
      const retryable = discovery && previous?.hasSession;
      const snapshot = discovery && JSON.stringify(server);
      const checkDiscovery = () => {
        req.signal.throwIfAborted();
        deadline?.throwIfAborted();
        if (closed || sessions.get(key) !== session || session.expires <= Date.now() || !admin.isEnabled(slug) ||
            JSON.stringify(options.registry().servers[slug]) !== snapshot) throw new UpstreamError(404);
      };
      let replacement: Upstream | undefined;
      try {
        let catalog;
        try {
          catalog = await run(slug, (client, signal) => client.list(signal, retryable && client === previous));
        } catch (cause) {
          if (!(cause instanceof UpstreamError && cause.missingSession) || sources.has(slug) || session.recovery) throw cause;
          checkDiscovery();
          // Do not expose a cancellable reconnect to concurrent calls until discovery succeeds.
          replacement = session.recovery = new Upstream(options, proxy, slug, version, server!);
          const signal = await replacement.connect(req, deadline);
          catalog = await replacement.list(signal);
        }
        if (discovery) checkDiscovery();
        else req.signal.throwIfAborted();
        const tools: Fields[] = [];
        for (const [name, tool] of catalog) if (allowed(name)) tools.push(tool);
        const headers = assigned ? { "mcp-session-id": assigned, "mcp-protocol-version": version } : undefined;
        const response = Response.json({ jsonrpc: "2.0", id, result: { tools } }, { headers });
        if (replacement && !sources.has(slug)) sources.set(slug, replacement);
        return response;
      } catch (cause) {
        if (assigned) void release(key);
        throw cause;
      } finally {
        if (replacement) {
          session.recovery = undefined;
          if (sources.get(slug) !== replacement) void replacement.close();
        }
      }
    }

    const names = new Set([...routes.keys()].flatMap((name) => {
      const route = allowed(name);
      return route ? [route.source] : [];
    }));
    const results = await Promise.allSettled([...names].map(async (source) => {
      const tools = await run(source, (client, signal) => client.list(signal));
      return [source, tools] as const;
    }));
    req.signal.throwIfAborted();
    const catalogs = new Map<string, Map<string, Fields>>();
    for (const item of results) if (item.status === "fulfilled") catalogs.set(...item.value);
    // A partially offline bundle still serves its other members. Never replay failed tool calls.
    if (!catalogs.size && results[0]?.status === "rejected") throw results[0].reason;
    const tools: Fields[] = [];
    for (const [name, { source, raw }] of routes) {
      const tool = catalogs.get(source)?.get(raw);
      if (tool && allowed(name)) tools.push({ ...tool, name });
    }
    return Response.json({ jsonrpc: "2.0", id, result: { tools } });
  }

  async function handle(req: Request, target: Target, principal: Principal): Promise<Response> {
    let method = "HTTP";
    let id: RpcId | null = null;
    let response: Response;
    try {
      if (closed) response = error(503, "Gateway closed");
      else if (principal.resource !== target.resource || !principal.scopes.includes("mcp:read")) {
        response = error(403, "Access denied");
      } else if (req.method === "POST") {
        method = "POST";
        const rpc = await readMessage(req);
        if (rpc instanceof Response) response = rpc;
        else {
          if ("id" in rpc && rpc.id !== undefined) id = rpc.id;
          if ("method" in rpc && ["initialize", "notifications/initialized", "ping", "tools/list", "tools/call"].includes(rpc.method)) {
            method = rpc.method;
          }
          response = await dispatch(req, target, principal, rpc);
        }
      } else if (req.method === "GET" || req.method === "DELETE") {
        method = req.method;
        response = await dispatch(req, target, principal);
      } else response = error(405, "Method not allowed");
    } catch (cause) {
      if (req.signal.aborted) response = new Response(null, { status: 499 });
      else {
        const failure = cause instanceof UpstreamError ? cause : new UpstreamError(503);
        response = error(failure.status, failure.message, id);
      }
    }
    admin.record(target.slug, response.status, method);
    return response;
  }

  async function probe(slug: string, signal?: AbortSignal): Promise<string[]> {
    if (closed) throw new UpstreamError(503);
    return probeUpstreamTools(options, proxy, slug, signal);
  }

  function close() {
    if (closed) return;
    closed = true;
    clearInterval(sweep);
    void Promise.all([...sessions.keys()].map(release)).finally(() => proxy.close());
  }
  return { handle, probe, close };
}
