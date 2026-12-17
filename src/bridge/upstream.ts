import { closeSync, mkdirSync, mkdtempSync, openSync } from "node:fs";
import { rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SSEClientTransport } from "@modelcontextprotocol/sdk/client/sse.js";
import { getDefaultEnvironment } from "@modelcontextprotocol/sdk/client/stdio.js";
import { ReadBuffer, serializeMessage } from "@modelcontextprotocol/sdk/shared/stdio.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import type { ServerConfig } from "../shared/types";

export function createUpstream(slug: string, config: ServerConfig, logDir: string): Transport {
  if (config.transport === "sse" && config.targetUrl) {
    const url = new URL(config.targetUrl);
    return new SSEClientTransport(url, {
      requestInit: { headers: config.headers },
      // The SDK checks the advertised endpoint origin. Also disallow redirects
      // of either the event stream or subsequent messages carrying credentials.
      fetch: (input, init) => fetch(input, { ...init, redirect: "error" }),
    });
  }
  if (config.transport !== "stdio" || config.location !== "bridge" || !config.command) {
    throw new Error("Unsupported MCP transport");
  }

  mkdirSync(logDir, { recursive: true, mode: 0o700 });
  const temp = mkdtempSync(join(tmpdir(), `mcp-${slug}-`));
  // Use the same platform allowlist as the SDK. Never merge the hub environment.
  const env = Object.fromEntries(Object.entries(config.env ?? {}).filter(([name]) =>
    !/^(?:(?:HUB|BRIDGE|GATEWAY)_|TEMP$|TMP$|TMPDIR$)/i.test(name)));
  // Use native Bun pipes on Windows with the SDK codec, explicitly flushing
  // each message before waiting for its reply.
  const cmd = [config.command, ...config.args ?? []];
  let child: Bun.Subprocess<"pipe", "pipe", number> | undefined;
  const transport: Transport = {
    async start() {
      const fd = openSync(join(logDir, `${slug}.stderr.log`), "a", 0o600);
      try {
        child = Bun.spawn(cmd, {
          cwd: config.cwd ?? temp,
          env: { ...getDefaultEnvironment(), ...env, TEMP: temp, TMP: temp, TMPDIR: temp },
          stdin: "pipe", stdout: "pipe", stderr: fd, windowsHide: true,
        });
      } finally {
        closeSync(fd);
      }
      void read(child.stdout).catch(error => transport.onerror?.(error));
    },
    async send(message) {
      if (!child) throw new Error("Not connected");
      child.stdin.write(serializeMessage(message));
      await child.stdin.flush();
    },
    async close() {
      try {
        if (child && child.exitCode === null) {
          const timer = setTimeout(() => child?.kill("SIGKILL"), 1000);
          try {
            child.stdin.end();
            await child.exited;
          } finally {
            clearTimeout(timer);
          }
        }
      } finally {
        await rm(temp, { recursive: true, force: true, maxRetries: 3 });
      }
    },
  };
  async function read(stdout: ReadableStream<Uint8Array>) {
    const buffer = new ReadBuffer();
    const reader = stdout.getReader();
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer.append(Buffer.from(value));
        for (let message = buffer.readMessage(); message; message = buffer.readMessage()) {
          transport.onmessage?.(message);
        }
      }
    } finally {
      reader.releaseLock();
    }
    transport.onclose?.();
  }
  return transport;
}
