import {
  describe,
  it,
  expect,
  vi,
  beforeEach,
  afterEach,
} from 'vite-plus/test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  createTokenStore,
  REFRESH_REUSE_GRACE_MS,
  type TokenStore,
} from './tokenStore.js';

const DAY_MS = 24 * 60 * 60 * 1000;

const backlogTokens = {
  access_token: 'bl-at',
  token_type: 'bearer',
  expires_in: 3600,
  refresh_token: 'bl-rt',
};

describe('createTokenStore', () => {
  let store: TokenStore;

  beforeEach(() => {
    store = createTokenStore();
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  describe('pendingAuth', () => {
    it('stores and consumes a pending authorization', () => {
      const pending = {
        mcpClientId: 'client-1',
        codeChallenge: 'challenge',
        redirectUri: 'http://localhost/callback',
        scopes: [],
        createdAt: Date.now(),
      };
      store.storePendingAuth('state-1', pending);
      const result = store.consumePendingAuth('state-1');
      expect(result).toEqual(pending);
    });

    it('returns undefined for unknown state', () => {
      expect(store.consumePendingAuth('unknown')).toBeUndefined();
    });

    it('consumes only once', () => {
      store.storePendingAuth('state-1', {
        mcpClientId: 'c',
        codeChallenge: 'ch',
        redirectUri: 'http://localhost',
        scopes: [],
        createdAt: Date.now(),
      });
      store.consumePendingAuth('state-1');
      expect(store.consumePendingAuth('state-1')).toBeUndefined();
    });

    it('returns undefined for expired pending auth', () => {
      store.storePendingAuth('state-1', {
        mcpClientId: 'c',
        codeChallenge: 'ch',
        redirectUri: 'http://localhost',
        scopes: [],
        createdAt: Date.now(),
      });
      vi.advanceTimersByTime(11 * 60 * 1000);
      expect(store.consumePendingAuth('state-1')).toBeUndefined();
    });
  });

  describe('authCode', () => {
    it('stores and consumes an authorization code', () => {
      const entry = {
        mcpClientId: 'c',
        backlogTokens,
        backlogAccessTokenExpiresAt: Date.now() + 3600 * 1000,
        codeChallenge: 'ch',
        redirectUri: 'http://localhost',
        expiresAt: Date.now() + 600_000,
      };
      store.storeAuthCode('code-1', entry);
      expect(store.consumeAuthCode('code-1')).toEqual(entry);
    });

    it('returns undefined for expired code', () => {
      store.storeAuthCode('code-1', {
        mcpClientId: 'c',
        backlogTokens,
        backlogAccessTokenExpiresAt: Date.now() + 3600 * 1000,
        codeChallenge: 'ch',
        redirectUri: 'http://localhost',
        expiresAt: Date.now() + 600_000,
      });
      vi.advanceTimersByTime(11 * 60 * 1000);
      expect(store.consumeAuthCode('code-1')).toBeUndefined();
    });
  });

  describe('clients', () => {
    const client = (id: string) => ({
      client_id: id,
      client_id_issued_at: 0,
      client_secret_expires_at: 0,
      redirect_uris: ['http://localhost'],
    });

    it('registers and retrieves a client', () => {
      expect(store.registerClient(client('c1'))).toBe(true);
      expect(store.getClient('c1')).toEqual(client('c1'));
    });

    it('returns undefined for unknown client', () => {
      expect(store.getClient('unknown')).toBeUndefined();
    });

    it('evicts an idle client when max clients reached', () => {
      store.registerClient(client('old'));
      vi.advanceTimersByTime(91 * DAY_MS);
      for (let i = 1; i < 1000; i++) store.registerClient(client(`c${i}`));

      expect(store.registerClient(client('overflow'))).toBe(true);
      expect(store.getClient('old')).toBeUndefined();
      expect(store.getClient('overflow')).toBeDefined();
    });

    it('rejects registration when max clients reached and none idle', () => {
      for (let i = 0; i < 1000; i++) store.registerClient(client(`c${i}`));
      expect(store.registerClient(client('overflow'))).toBe(false);
    });

    it('keeps a client in use past the idle limit', () => {
      store.registerClient(client('daily'));
      for (let day = 0; day < 120; day += 30) {
        vi.advanceTimersByTime(30 * DAY_MS);
        store.touchClient('daily');
      }
      store.cleanup();

      expect(store.getClient('daily')).toBeDefined();
    });
  });

  describe('grants', () => {
    it('keeps the Backlog tokens and their expiry', () => {
      const expiresAt = Date.now() + 3600_000;
      const grantId = store.createGrant('c1', backlogTokens, expiresAt);

      expect(store.getGrant(grantId)).toEqual({
        clientId: 'c1',
        backlogAccessToken: 'bl-at',
        backlogRefreshToken: 'bl-rt',
        backlogAccessTokenExpiresAt: expiresAt,
      });
    });

    it('replaces the Backlog tokens after a refresh', () => {
      const grantId = store.createGrant('c1', backlogTokens, 0);
      store.updateGrantBacklogTokens(grantId, 'bl-at-2', 'bl-rt-2', 123);

      expect(store.getGrant(grantId)).toMatchObject({
        backlogAccessToken: 'bl-at-2',
        backlogRefreshToken: 'bl-rt-2',
        backlogAccessTokenExpiresAt: 123,
      });
    });

    it('marks the Backlog token expired without dropping the grant', () => {
      const grantId = store.createGrant('c1', backlogTokens, Date.now() + 1e6);
      store.expireGrantBacklogToken(grantId);

      expect(store.getGrant(grantId)).toMatchObject({
        backlogRefreshToken: 'bl-rt',
        backlogAccessTokenExpiresAt: 0,
      });
    });

    it('takes its MCP tokens with it when deleted', () => {
      const grantId = store.createGrant('c1', backlogTokens, 0);
      const entry = { grantId, clientId: 'c1', expiresAt: Date.now() + 1e6 };
      store.storeMcpToken('mcp-at', entry);
      store.storeMcpRefreshToken('mcp-rt', entry);

      store.deleteGrant(grantId);

      expect(store.getGrant(grantId)).toBeUndefined();
      expect(store.getMcpToken('mcp-at')).toBeUndefined();
      expect(store.redeemMcpRefreshToken('mcp-rt', 'c1')).toBeUndefined();
    });
  });

  describe('MCP tokens', () => {
    let grantId: string;

    beforeEach(() => {
      grantId = store.createGrant('c1', backlogTokens, Date.now() + 3600_000);
    });

    it('stores and retrieves an access token', () => {
      const entry = { grantId, clientId: 'c1', expiresAt: Date.now() + 1e6 };
      store.storeMcpToken('mcp-at', entry);
      expect(store.getMcpToken('mcp-at')).toEqual(entry);
    });

    it('returns undefined for an expired access token', () => {
      store.storeMcpToken('mcp-at', {
        grantId,
        clientId: 'c1',
        expiresAt: Date.now() + 1000,
      });
      vi.advanceTimersByTime(2000);
      expect(store.getMcpToken('mcp-at')).toBeUndefined();
    });

    it('revokes an access token but leaves the refresh token usable', () => {
      const entry = { grantId, clientId: 'c1', expiresAt: Date.now() + 1e6 };
      store.storeMcpToken('mcp-at', entry);
      store.storeMcpRefreshToken('mcp-rt', entry);

      store.revokeMcpToken('mcp-at');

      expect(store.getMcpToken('mcp-at')).toBeUndefined();
      expect(store.redeemMcpRefreshToken('mcp-rt', 'c1')).toEqual({
        status: 'valid',
        grantId,
      });
    });

    describe('refresh token redemption', () => {
      beforeEach(() => {
        store.storeMcpRefreshToken('mcp-rt', {
          grantId,
          clientId: 'c1',
          expiresAt: Date.now() + 90 * DAY_MS,
        });
      });

      it('redeems an unused refresh token', () => {
        expect(store.redeemMcpRefreshToken('mcp-rt', 'c1')).toEqual({
          status: 'valid',
          grantId,
        });
      });

      it('redeems it again within the grace period', () => {
        store.redeemMcpRefreshToken('mcp-rt', 'c1');
        vi.advanceTimersByTime(REFRESH_REUSE_GRACE_MS - 1000);

        expect(store.redeemMcpRefreshToken('mcp-rt', 'c1')).toEqual({
          status: 'valid',
          grantId,
        });
      });

      it('reports a replay after the grace period', () => {
        store.redeemMcpRefreshToken('mcp-rt', 'c1');
        vi.advanceTimersByTime(REFRESH_REUSE_GRACE_MS + 1000);

        expect(store.redeemMcpRefreshToken('mcp-rt', 'c1')).toEqual({
          status: 'replayed',
          grantId,
        });
      });

      it('does not spend the token when another client presents it', () => {
        expect(store.redeemMcpRefreshToken('mcp-rt', 'c2')).toEqual({
          status: 'wrong_client',
        });
        vi.advanceTimersByTime(REFRESH_REUSE_GRACE_MS + 1000);

        expect(store.redeemMcpRefreshToken('mcp-rt', 'c1')).toMatchObject({
          status: 'valid',
        });
      });

      it('returns undefined for an expired refresh token', () => {
        vi.advanceTimersByTime(91 * DAY_MS);
        expect(store.redeemMcpRefreshToken('mcp-rt', 'c1')).toBeUndefined();
      });

      it('returns undefined for an unknown refresh token', () => {
        expect(store.redeemMcpRefreshToken('unknown', 'c1')).toBeUndefined();
      });
    });
  });

  describe('cleanup', () => {
    it('removes expired entries and grants left without tokens', () => {
      store.storePendingAuth('s1', {
        mcpClientId: 'c',
        codeChallenge: 'ch',
        redirectUri: 'http://localhost',
        scopes: [],
        createdAt: Date.now(),
      });
      store.storeAuthCode('code-1', {
        mcpClientId: 'c',
        backlogTokens,
        backlogAccessTokenExpiresAt: Date.now() + 3600 * 1000,
        codeChallenge: 'ch',
        redirectUri: 'http://localhost',
        expiresAt: Date.now() + 600_000,
      });
      const grantId = store.createGrant('c1', backlogTokens, 0);
      const entry = { grantId, clientId: 'c1', expiresAt: Date.now() + 1e6 };
      store.storeMcpToken('mcp-t1', entry);
      store.storeMcpRefreshToken('mcp-rt1', entry);
      store.registerClient({
        client_id: 'old-client',
        client_id_issued_at: 0,
        client_secret_expires_at: 0,
        redirect_uris: ['http://localhost'],
      });

      vi.advanceTimersByTime(91 * DAY_MS);
      store.cleanup();

      expect(store.consumePendingAuth('s1')).toBeUndefined();
      expect(store.consumeAuthCode('code-1')).toBeUndefined();
      expect(store.getMcpToken('mcp-t1')).toBeUndefined();
      expect(store.redeemMcpRefreshToken('mcp-rt1', 'c1')).toBeUndefined();
      expect(store.getGrant(grantId)).toBeUndefined();
      expect(store.getClient('old-client')).toBeUndefined();
    });
  });
});

describe('a persistent token store', () => {
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'token-store-'));
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('serves the same tokens after a restart', () => {
    const path = join(dir, 'oauth.db');
    const before = createTokenStore({ path, secret: 'server-secret' });
    before.registerClient({
      client_id: 'c1',
      client_secret: 's1',
      client_id_issued_at: 0,
      client_secret_expires_at: 0,
      redirect_uris: ['https://client.example.com/cb'],
    });
    const grantId = before.createGrant('c1', backlogTokens, 42);
    const entry = { grantId, clientId: 'c1', expiresAt: Date.now() + 1e6 };
    before.storeMcpToken('mcp-at', entry);
    before.storeMcpRefreshToken('mcp-rt', entry);
    before.close();

    const after = createTokenStore({ path, secret: 'server-secret' });

    expect(after.getClient('c1')?.client_secret).toBe('s1');
    expect(after.getMcpToken('mcp-at')).toEqual(entry);
    expect(after.getGrant(grantId)?.backlogRefreshToken).toBe('bl-rt');
    expect(after.redeemMcpRefreshToken('mcp-rt', 'c1')).toEqual({
      status: 'valid',
      grantId,
    });
    after.close();
  });

  // Security: the file alone must not hand out Backlog credentials or usable bearer tokens.
  it('keeps no token in the file in the clear', async () => {
    const path = join(dir, 'oauth.db');
    const store = createTokenStore({ path, secret: 'server-secret' });
    const grantId = store.createGrant('c1', backlogTokens, 42);
    const entry = { grantId, clientId: 'c1', expiresAt: Date.now() + 1e6 };
    store.storeMcpToken('mcp-access-token-value', entry);
    store.storeMcpRefreshToken('mcp-refresh-token-value', entry);
    store.close();

    const { readFileSync } = await import('node:fs');
    const bytes = [path, `${path}-wal`]
      .map((file) => {
        try {
          return readFileSync(file).toString('latin1');
        } catch {
          return '';
        }
      })
      .join('');
    for (const secret of [
      'bl-at',
      'bl-rt',
      'mcp-access-token-value',
      'mcp-refresh-token-value',
    ]) {
      expect(bytes).not.toContain(secret);
    }
  });

  it('treats tokens sealed under another secret as absent', () => {
    const path = join(dir, 'oauth.db');
    const before = createTokenStore({ path, secret: 'old-secret' });
    const grantId = before.createGrant('c1', backlogTokens, 42);
    before.close();

    const after = createTokenStore({ path, secret: 'new-secret' });
    expect(after.getGrant(grantId)).toBeUndefined();
    after.close();
  });

  it('refuses a file without a secret', () => {
    expect(() => createTokenStore({ path: join(dir, 'oauth.db') })).toThrow();
  });
});
