import { isIP } from "node:net";
import type { Registry } from "../shared/types";

export const SLUG = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function registeredTarget(registry: Registry, slug: string) {
  if (!SLUG.test(slug) || slug === "constructor") return;
  const server = Object.hasOwn(registry.servers, slug);
  if (server === Object.hasOwn(registry.bundles, slug)) return;
  return server ? registry.servers[slug] : registry.bundles[slug];
}

// A sibling is safe to derive only from a configured mcp.<parent> origin.
// A long slug must not fall back to a different issuer on those deployments.
export function serviceOrigins(base: URL, slug: string) {
  const { hostname, host, protocol } = base;
  if (!SLUG.test(slug) || slug === "constructor" || hostname.length > 253 || isIP(hostname) ||
      !hostname.split(".").every(label => SLUG.test(label))) return;
  const parent = hostname.slice(4);
  const useSibling = hostname.startsWith("mcp.") && parent.includes(".") && !isIP(parent) && !parent.endsWith(".localhost");
  const fits = hostname.length + 1 + slug.length <= 253;
  const legacy = fits ? `${protocol}//${slug}.${host}` : undefined;
  const sibling = useSibling && fits && slug.length <= 59 ? `${protocol}//mcp-${slug}.${host.slice(4)}` : undefined;
  return { legacy, sibling, preferred: useSibling ? sibling : legacy };
}

export function authority(base: URL, url: URL, header: string | null) {
  const raw = header ?? url.host;
  if (/[^\x00-\x7f]/.test(raw) || url.username || url.password) return null;
  const port = base.protocol === "https:" ? ":443" : ":80";
  const normalize = (value: string) => !base.port && value.endsWith(port) ? value.slice(0, -port.length) : value;
  const host = normalize(raw.toLowerCase());
  // The origin hop can elide its own default port from the URL, never from the public Host.
  const hopPort = url.protocol === "http:" ? "80" : "443";
  const urlHost = !url.port && base.port === hopPort ? `${url.hostname}:${hopPort}` : url.host;
  if (host !== normalize(urlHost)) return null;
  if (host === base.host) return { issuer: base.origin, subdomain: undefined };

  const legacy = host.endsWith(`.${base.host}`);
  if (!legacy && !host.startsWith("mcp-")) return null;
  const slug = legacy ? host.slice(0, -base.host.length - 1) : host.slice(4).split(".", 1)[0]!;
  const origins = serviceOrigins(base, slug);
  const issuer = legacy ? origins?.legacy : origins?.sibling;
  if (!issuer || issuer !== `${base.protocol}//${host}`) return null;
  return { issuer, subdomain: slug };
}
