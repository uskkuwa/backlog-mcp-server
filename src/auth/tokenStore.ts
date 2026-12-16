import { randomBytes, randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { createSecretBox, hashToken } from './secretBox.js';

export type BacklogTokenData = {
  access_token: string;
  token_type: string;
  expires_in: number;
  refresh_token: string;
};

export type OAuthClientInfo = {
  client_id: string;
  client_secret?: string;
  client_id_issued_at: number;
  client_secret_expires_at: number;
  redirect_uris: string[];
  client_name?: string;
  token_endpoint_auth_method?: string;
  grant_types?: string[];
  response_types?: string[];
};

type PendingAuthorization = {
  mcpClientId: string;
  codeChallenge: string;
  redirectUri: string;
  resource?: string;
  scopes: string[];
  state?: string;
  createdAt: number;
};

type AuthCodeEntry = {
  mcpClientId: string;
  backlogTokens: BacklogTokenData;
  // Resolved at `/callback`: re-basing `expires_in` at `/token` would push the
  // expiry past the real one by however long the code waited to be redeemed.
  backlogAccessTokenExpiresAt: number;
  codeChallenge: string;
  redirectUri: string;
  resource?: string;
  expiresAt: number;
};

export type Grant = {
  clientId: string;
  backlogAccessToken: string;
  backlogRefreshToken: string;
  backlogAccessTokenExpiresAt: number;
};

export type McpTokenEntry = {
  grantId: string;
  clientId: string;
  expiresAt: number;
};

export type RefreshRedemption =
  | { status: 'valid'; grantId: string }
  | { status: 'replayed'; grantId: string }
  | { status: 'wrong_client' };

type TokenStoreOptions = {
  // SQLite file; omitted, everything lives in memory and is lost on restart.
  path?: string;
  secret?: string | Buffer;
};

const PENDING_AUTH_TTL_MS = 10 * 60 * 1000;
const CLIENT_IDLE_TTL_MS = 90 * 24 * 60 * 60 * 1000;
const MAX_CLIENTS = 1000;
// RFC 9700 §4.14.2 — a rotated refresh token stays usable briefly so that a lost
// response or two concurrent refreshes do not lock the client out.
export const REFRESH_REUSE_GRACE_MS = 2 * 60 * 1000;

const SCHEMA = `
  CREATE TABLE IF NOT EXISTS clients (
    client_id TEXT PRIMARY KEY,
    sealed TEXT NOT NULL,
    last_used_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS pending_authorizations (
    state TEXT PRIMARY KEY,
    data TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS authorization_codes (
    code_hash TEXT PRIMARY KEY,
    sealed TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS grants (
    grant_id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    sealed TEXT NOT NULL,
    backlog_expires_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS access_tokens (
    token_hash TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL REFERENCES grants(grant_id) ON DELETE CASCADE,
    client_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS refresh_tokens (
    token_hash TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL REFERENCES grants(grant_id) ON DELETE CASCADE,
    client_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    rotated_at INTEGER
  );
  CREATE INDEX IF NOT EXISTS access_tokens_grant ON access_tokens(grant_id);
  CREATE INDEX IF NOT EXISTS refresh_tokens_grant ON refresh_tokens(grant_id);
`;

type Row = Record<string, string | number | null>;

export type TokenStore = ReturnType<typeof createTokenStore>;

export function createTokenStore(options: TokenStoreOptions = {}) {
  const { path = ':memory:' } = options;
  if (path !== ':memory:' && !options.secret) {
    throw new Error('A persistent token store needs a secret to seal tokens.');
  }
  const box = createSecretBox(options.secret ?? randomBytes(32));

  const db = new DatabaseSync(path);
  db.exec('PRAGMA foreign_keys = ON');
  if (path !== ':memory:') {
    db.exec('PRAGMA journal_mode = WAL');
  }
  db.exec(SCHEMA);

  const sql = (query: string) => db.prepare(query);
  const one = (query: string, ...params: (string | number)[]) =>
    sql(query).get(...params) as Row | undefined;

  const openJson = <T>(sealed: unknown): T | undefined => {
    if (typeof sealed !== 'string') return undefined;
    const plain = box.open(sealed);
    return plain === undefined ? undefined : (JSON.parse(plain) as T);
  };

  const sealGrant = (accessToken: string, refreshToken: string) =>
    box.seal(JSON.stringify({ accessToken, refreshToken }));

  const evictIdleClient = (): void => {
    sql(
      `DELETE FROM clients WHERE client_id IN (
         SELECT client_id FROM clients WHERE last_used_at < ?
         ORDER BY last_used_at LIMIT 1)`
    ).run(Date.now() - CLIENT_IDLE_TTL_MS);
  };

  return {
    storePendingAuth(
      backlogState: string,
      pending: PendingAuthorization
    ): void {
      sql('INSERT OR REPLACE INTO pending_authorizations VALUES (?, ?, ?)').run(
        backlogState,
        JSON.stringify(pending),
        pending.createdAt
      );
    },

    consumePendingAuth(backlogState: string): PendingAuthorization | undefined {
      const row = one(
        'DELETE FROM pending_authorizations WHERE state = ? RETURNING data',
        backlogState
      );
      if (!row) return undefined;
      const entry = JSON.parse(String(row.data)) as PendingAuthorization;
      if (Date.now() - entry.createdAt > PENDING_AUTH_TTL_MS) return undefined;
      return entry;
    },

    storeAuthCode(code: string, entry: AuthCodeEntry): void {
      sql('INSERT OR REPLACE INTO authorization_codes VALUES (?, ?, ?)').run(
        hashToken(code),
        box.seal(JSON.stringify(entry)),
        entry.expiresAt
      );
    },

    consumeAuthCode(code: string): AuthCodeEntry | undefined {
      const row = one(
        'DELETE FROM authorization_codes WHERE code_hash = ? RETURNING sealed, expires_at',
        hashToken(code)
      );
      if (!row || Date.now() > Number(row.expires_at)) return undefined;
      return openJson<AuthCodeEntry>(row.sealed);
    },

    getClient(clientId: string): OAuthClientInfo | undefined {
      const row = one(
        'SELECT sealed FROM clients WHERE client_id = ?',
        clientId
      );
      return row ? openJson<OAuthClientInfo>(row.sealed) : undefined;
    },

    registerClient(client: OAuthClientInfo): boolean {
      const count = () =>
        Number(one('SELECT COUNT(*) AS n FROM clients')?.n ?? 0);
      if (count() >= MAX_CLIENTS) {
        evictIdleClient();
        if (count() >= MAX_CLIENTS) return false;
      }
      sql('INSERT OR REPLACE INTO clients VALUES (?, ?, ?)').run(
        client.client_id,
        box.seal(JSON.stringify(client)),
        Date.now()
      );
      return true;
    },

    // Idle time, not age, retires a client: a fixed age would cut off one in daily use.
    touchClient(clientId: string): void {
      sql('UPDATE clients SET last_used_at = ? WHERE client_id = ?').run(
        Date.now(),
        clientId
      );
    },

    createGrant(
      clientId: string,
      backlogTokens: BacklogTokenData,
      backlogAccessTokenExpiresAt: number
    ): string {
      const grantId = randomUUID();
      sql('INSERT INTO grants VALUES (?, ?, ?, ?)').run(
        grantId,
        clientId,
        sealGrant(backlogTokens.access_token, backlogTokens.refresh_token),
        backlogAccessTokenExpiresAt
      );
      return grantId;
    },

    getGrant(grantId: string): Grant | undefined {
      const row = one(
        'SELECT client_id, sealed, backlog_expires_at FROM grants WHERE grant_id = ?',
        grantId
      );
      if (!row) return undefined;
      const tokens = openJson<{ accessToken: string; refreshToken: string }>(
        row.sealed
      );
      if (!tokens) return undefined;
      return {
        clientId: String(row.client_id),
        backlogAccessToken: tokens.accessToken,
        backlogRefreshToken: tokens.refreshToken,
        backlogAccessTokenExpiresAt: Number(row.backlog_expires_at),
      };
    },

    updateGrantBacklogTokens(
      grantId: string,
      accessToken: string,
      refreshToken: string,
      expiresAt: number
    ): void {
      sql(
        'UPDATE grants SET sealed = ?, backlog_expires_at = ? WHERE grant_id = ?'
      ).run(sealGrant(accessToken, refreshToken), expiresAt, grantId);
    },

    // Forces a Backlog refresh on next use, for a token Backlog rejected before its expiry.
    expireGrantBacklogToken(grantId: string): void {
      sql('UPDATE grants SET backlog_expires_at = 0 WHERE grant_id = ?').run(
        grantId
      );
    },

    deleteGrant(grantId: string): void {
      sql('DELETE FROM grants WHERE grant_id = ?').run(grantId);
    },

    storeMcpToken(mcpToken: string, entry: McpTokenEntry): void {
      sql('INSERT INTO access_tokens VALUES (?, ?, ?, ?)').run(
        hashToken(mcpToken),
        entry.grantId,
        entry.clientId,
        entry.expiresAt
      );
    },

    getMcpToken(mcpToken: string): McpTokenEntry | undefined {
      const row = one(
        'SELECT grant_id, client_id, expires_at FROM access_tokens WHERE token_hash = ?',
        hashToken(mcpToken)
      );
      if (!row || Date.now() > Number(row.expires_at)) return undefined;
      return {
        grantId: String(row.grant_id),
        clientId: String(row.client_id),
        expiresAt: Number(row.expires_at),
      };
    },

    revokeMcpToken(mcpToken: string): void {
      sql('DELETE FROM access_tokens WHERE token_hash = ?').run(
        hashToken(mcpToken)
      );
    },

    storeMcpRefreshToken(mcpRefreshToken: string, entry: McpTokenEntry): void {
      sql('INSERT INTO refresh_tokens VALUES (?, ?, ?, ?, NULL)').run(
        hashToken(mcpRefreshToken),
        entry.grantId,
        entry.clientId,
        entry.expiresAt
      );
    },

    redeemMcpRefreshToken(
      mcpRefreshToken: string,
      clientId: string
    ): RefreshRedemption | undefined {
      const tokenHash = hashToken(mcpRefreshToken);
      const row = one(
        'SELECT grant_id, client_id, expires_at, rotated_at FROM refresh_tokens WHERE token_hash = ?',
        tokenHash
      );
      const now = Date.now();
      if (!row || now > Number(row.expires_at)) return undefined;
      // Checked before rotating, or another client could spend this one's token.
      if (row.client_id !== clientId) return { status: 'wrong_client' };

      const grantId = String(row.grant_id);
      if (row.rotated_at === null) {
        sql(
          'UPDATE refresh_tokens SET rotated_at = ? WHERE token_hash = ?'
        ).run(now, tokenHash);
      } else if (now - Number(row.rotated_at) > REFRESH_REUSE_GRACE_MS) {
        return { status: 'replayed', grantId };
      }
      return { status: 'valid', grantId };
    },

    cleanup(): void {
      const now = Date.now();
      sql('DELETE FROM pending_authorizations WHERE created_at < ?').run(
        now - PENDING_AUTH_TTL_MS
      );
      sql('DELETE FROM authorization_codes WHERE expires_at < ?').run(now);
      sql('DELETE FROM access_tokens WHERE expires_at < ?').run(now);
      sql('DELETE FROM refresh_tokens WHERE expires_at < ?').run(now);
      sql(
        `DELETE FROM grants
         WHERE grant_id NOT IN (SELECT grant_id FROM refresh_tokens)
           AND grant_id NOT IN (SELECT grant_id FROM access_tokens)`
      ).run();
      sql('DELETE FROM clients WHERE last_used_at < ?').run(
        now - CLIENT_IDLE_TTL_MS
      );
    },

    close(): void {
      db.close();
    },
  };
}
