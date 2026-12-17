import { Database } from "bun:sqlite";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import type { GrantSummary, OAuthGrantType, Principal, Target } from "../shared/types";

const CODE_MS = 5 * 60_000;
const ACCESS_SECONDS = 3600;
const REFRESH_MS = 30 * 86_400_000;

export const randomToken = () => randomBytes(32).toString("base64url");
export const digest = (text: string) => createHash("sha256").update(text).digest("base64url");

export function matchesDigest(text: string, expected: string): boolean {
  return timingSafeEqual(Buffer.from(digest(text)), Buffer.from(expected));
}

export interface OAuthClient {
  clientId: string;
  name: string;
  redirectUris: string[];
  allowedRedirectHosts?: string[];
  grantTypes?: OAuthGrantType[];
  allowNoPkce?: boolean;
  authMethod: "none" | "client_secret_basic" | "client_secret_post" | "static_secret";
  secretHash: string | null;
  allowRefresh: boolean;
  scopes: string[];
}

export interface Authorization {
  issuer: string;
  clientId: string;
  resource: string;
  scope: string;
  redirectUri: string;
  challenge: string;
}

interface Binding {
  issuer: string;
  clientId: string;
  matchesResource: (resource: string) => boolean;
}

interface GrantRow {
  id: string;
  clientId: string;
  resource: string;
  scope: string;
}

export class OAuthStore {
  private readonly db: Database;

  constructor(path: string) {
    if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true });
    this.db = new Database(path, { create: true, strict: true });
    this.db.exec(`
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 3000;
      CREATE TABLE IF NOT EXISTS oauth_clients (
        issuer TEXT NOT NULL, clientId TEXT NOT NULL, metadata TEXT NOT NULL,
        PRIMARY KEY (issuer, clientId)
      );
      CREATE TABLE IF NOT EXISTS oauth_codes (
        hash TEXT PRIMARY KEY, issuer TEXT NOT NULL, clientId TEXT NOT NULL,
        resource TEXT NOT NULL, scope TEXT NOT NULL, redirectUri TEXT NOT NULL,
        challenge TEXT NOT NULL, expiresAt INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS oauth_grants (
        id TEXT PRIMARY KEY, issuer TEXT NOT NULL, clientId TEXT NOT NULL,
        resource TEXT NOT NULL, scope TEXT NOT NULL, expiresAt INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS oauth_tokens (
        hash TEXT PRIMARY KEY, grantId TEXT NOT NULL REFERENCES oauth_grants(id) ON DELETE CASCADE,
        kind TEXT NOT NULL, scope TEXT NOT NULL, expiresAt INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS oauth_tokens_by_grant ON oauth_tokens(grantId);
      CREATE INDEX IF NOT EXISTS oauth_tokens_by_expiry ON oauth_tokens(expiresAt);
    `);
  }

  register(issuer: string, client: OAuthClient) {
    this.db.query("INSERT INTO oauth_clients VALUES (?, ?, ?)").run(issuer, client.clientId, JSON.stringify(client));
  }

  client(issuer: string, clientId: string): OAuthClient | null {
    const row = this.db.query<{ metadata: string }, [string, string]>(
      "SELECT metadata FROM oauth_clients WHERE issuer=? AND clientId=?",
    ).get(issuer, clientId);
    return row ? JSON.parse(row.metadata) : null;
  }

  issueCode(auth: Authorization): string {
    const code = randomToken();
    const now = Date.now();
    this.db.query("DELETE FROM oauth_codes WHERE expiresAt<=?").run(now);
    this.db.query("INSERT INTO oauth_codes VALUES (?, ?, ?, ?, ?, ?, ?, ?)").run(
      digest(code), auth.issuer, auth.clientId, auth.resource, auth.scope, auth.redirectUri, auth.challenge, now + CODE_MS,
    );
    return code;
  }

  private mint(grantId: string, scope: string, refresh: boolean, now: number) {
    const access = randomToken();
    const insert = this.db.query("INSERT INTO oauth_tokens VALUES (?, ?, ?, ?, ?)");
    insert.run(digest(access), grantId, "access", scope, now + ACCESS_SECONDS * 1000);
    const next = refresh ? randomToken() : undefined;
    if (next) insert.run(digest(next), grantId, "refresh", scope, now + REFRESH_MS);
    this.db.query("DELETE FROM oauth_tokens WHERE expiresAt<=?").run(now);
    this.db.query("DELETE FROM oauth_grants WHERE expiresAt<=?").run(now);
    return {
      access_token: access,
      ...(next ? { refresh_token: next } : {}),
      token_type: "Bearer",
      expires_in: ACCESS_SECONDS,
      scope,
    };
  }

  issueClientCredentials(issuer: string, clientId: string, resource: string, scope: string) {
    return this.db.transaction(() => {
      const now = Date.now();
      const id = randomToken();
      this.db.query("INSERT INTO oauth_grants VALUES (?, ?, ?, ?, ?, ?)").run(
        id, issuer, clientId, resource, scope, now + ACCESS_SECONDS * 1000,
      );
      return this.mint(id, scope, false, now);
    }).immediate();
  }

  exchange(
    binding: Binding,
    code: string,
    redirectUri: string,
    verifier: string | null,
    allowNoPkce: boolean,
    refresh: boolean,
  ) {
    return this.db.transaction(() => {
      const now = Date.now();
      const hash = digest(code);
      const auth = this.db.query<Authorization, [string, string, string, number]>(
        "SELECT * FROM oauth_codes WHERE hash=? AND issuer=? AND clientId=? AND expiresAt>?",
      ).get(hash, binding.issuer, binding.clientId, now);
      if (!auth || auth.redirectUri !== redirectUri || !binding.matchesResource(auth.resource)) {
        return null;
      }
      if (auth.challenge) {
        if (verifier === null) return "missing_verifier" as const;
        if (!matchesDigest(verifier, auth.challenge)) return null;
      } else {
        if (!allowNoPkce || verifier !== null) return null;
      }

      // Consume only after validating all bindings. A failed mint rolls back the deletion too.
      this.db.query("DELETE FROM oauth_codes WHERE hash=?").run(hash);
      const id = randomToken();
      this.db.query("INSERT INTO oauth_grants VALUES (?, ?, ?, ?, ?, ?)").run(
        id, auth.issuer, auth.clientId, auth.resource, auth.scope, now + (refresh ? REFRESH_MS : ACCESS_SECONDS * 1000),
      );
      return this.mint(id, auth.scope, refresh, now);
    }).immediate();
  }

  private token(binding: Binding, hash: string, now: number) {
    const row = this.db.query<GrantRow & { kind: string }, [string, string, string, number, number]>(`
      SELECT g.id, g.clientId, g.resource, t.scope, t.kind
      FROM oauth_tokens t JOIN oauth_grants g ON g.id=t.grantId
      WHERE t.hash=? AND g.issuer=? AND g.clientId=? AND g.expiresAt>? AND t.expiresAt>?
    `).get(hash, binding.issuer, binding.clientId, now, now);
    return row && binding.matchesResource(row.resource) ? row : null;
  }

  rotate(binding: Binding, token: string, requested: string | null) {
    return this.db.transaction(() => {
      const now = Date.now();
      const hash = digest(token);
      const row = this.token(binding, hash, now);
      if (!row || row.kind === "access") return null;
      if (row.kind === "spent") {
        // Only a replay by the bound client on the same resource can revoke the family.
        this.revokeGrant(row.id);
        return null;
      }
      const scope = requested ?? row.scope;
      const previous = row.scope.split(" ");
      if (scope.split(" ").some(s => !previous.includes(s))) return null;
      this.db.query("UPDATE oauth_tokens SET kind=? WHERE hash=?").run("spent", hash);
      this.db.query("UPDATE oauth_grants SET expiresAt=? WHERE id=?").run(now + REFRESH_MS, row.id);
      return this.mint(row.id, scope, true, now);
    }).immediate();
  }

  verify(token: string, target: Target): Principal | null {
    const now = Date.now();
    const row = this.db.query<GrantRow, [string, string, string, string, number, number]>(`
      SELECT g.id, g.clientId, g.resource, t.scope
      FROM oauth_tokens t JOIN oauth_grants g ON g.id=t.grantId
      WHERE t.hash=? AND t.kind=? AND g.issuer=? AND g.resource=? AND t.expiresAt>? AND g.expiresAt>?
    `).get(digest(token), "access", target.issuer, target.resource, now, now);
    return row && { grantId: row.id, clientId: row.clientId, resource: row.resource, scopes: row.scope.split(" ") };
  }

  revokeToken(binding: Binding, token: string) {
    this.db.transaction(() => {
      const row = this.token(binding, digest(token), Date.now());
      if (row) this.revokeGrant(row.id);
    }).immediate();
  }

  listGrants(): GrantSummary[] {
    const rows = this.db.query<GrantRow, [number]>(
      "SELECT id, clientId, resource, scope FROM oauth_grants WHERE expiresAt>? ORDER BY rowid DESC",
    ).all(Date.now());
    return rows.map(({ scope, ...row }) => ({ ...row, scopes: scope.split(" ") }));
  }

  revokeGrant(id: string): boolean {
    return this.db.query("DELETE FROM oauth_grants WHERE id=?").run(id).changes > 0;
  }

  close() {
    this.db.close();
  }
}
