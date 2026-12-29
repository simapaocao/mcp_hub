export interface ServerConfig {
  label: string;
  transport: "streamable-http" | "sse" | "stdio";
  location: "bridge" | "cloud";
  targetUrl?: string;
  command?: string;
  args?: string[];
  cwd?: string;
  env?: Record<string, string>;
  mode?: "passthrough" | "virtual";
  timeoutMs?: number;
  idleTimeoutMs?: number;
  concurrency?: number;
  allowedTools?: string[];
  writeTools?: string[];
  enabled?: boolean;
  headers?: Record<string, string>;
}

export interface BundleConfig {
  label: string;
  include: { server: string; prefix: string; tools: string[] }[];
  enabled?: boolean;
}

export interface Registry {
  servers: Record<string, ServerConfig>;
  bundles: Record<string, BundleConfig>;
}

export interface Target {
  issuer: string;
  resource: string;
  slug: string;
}

export interface Principal {
  grantId: string;
  clientId: string;
  resource: string;
  scopes: string[];
  geminiDcr?: boolean;
}

export interface Policy {
  isEnabled(slug: string): boolean;
  canWrite(slug: string): boolean;
  allowsTool(slug: string, tool: string): boolean;
  record(slug: string, status: number, method?: string): void;
}

export interface GrantSummary {
  id: string;
  clientId: string;
  resource: string;
  scopes: string[];
}

export type OAuthGrantType = "authorization_code" | "refresh_token" | "client_credentials";

export interface StaticClientConfig {
  clientId: string;
  clientSecret?: string;
  clientName?: string;
  redirectUris?: string[];
  allowedRedirectHosts?: string[];
  grantTypes?: OAuthGrantType[];
  allowNoPkce?: boolean;
  scopes?: string[];
}

export interface TeamEndpointConfig {
  slug: string;
  token: string;
  label?: string;
  scopes?: string[];
}

export interface TeamEndpointSummary {
  id: string;
  slug: string;
  label: string;
  scopes: string[];
  source: "admin" | "static";
  createdAt?: number;
}

export interface GatewayOptions {
  publicOrigin: string;
  adminPassword: string;
  dbPath: string;
  registry: () => Registry;
  bridgeUrl?: string;
  bridgeToken?: string;
  allowedOrigins?: string[];
  staticClients?: StaticClientConfig[];
  teamEndpoints?: TeamEndpointConfig[];
}
