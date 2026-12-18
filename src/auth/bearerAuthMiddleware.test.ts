import { describe, it, expect, vi, beforeEach } from 'vite-plus/test';
import { Hono } from 'hono';
import { createBearerAuthMiddleware } from './bearerAuthMiddleware.js';
import {
  getCurrentAccessToken,
  reportBacklogAuthError,
} from './backlogAuthContext.js';
import { createTokenStore, type TokenStore } from './tokenStore.js';
import type { BacklogOAuthConfig } from './backlogOAuthConfig.js';

// Only network calls are mocked: the middleware branches on the real error class and predicates.
vi.mock('./backlogOAuthClient.js', async (importOriginal) => {
  const { BacklogTokenError, isTokenRejected, isGrantGone } =
    await importOriginal<typeof import('./backlogOAuthClient.js')>();
  return {
    BacklogTokenError,
    isTokenRejected,
    isGrantGone,
    verifyBacklogToken: vi.fn(),
    refreshBacklogToken: vi.fn(),
  };
});

import {
  BacklogTokenError,
  refreshBacklogToken,
  verifyBacklogToken,
} from './backlogOAuthClient.js';

const config: BacklogOAuthConfig = {
  clientId: 'cid',
  clientSecret: 'csecret',
  backlogDomain: 'example.backlog.com',
  serverBaseUrl: 'https://mcp.example.com',
};

const user = { id: 42, userId: 'user42', name: 'Test User' };
const rejected = () =>
  new BacklogTokenError('Backlog token verification failed (401)', 401);

describe('createBearerAuthMiddleware', () => {
  let store: TokenStore;
  let app: Hono;

  const seed = (
    mcpToken: string,
    backlogAccessToken: string,
    backlogExpiresIn = 3600_000
  ) => {
    const grantId = store.createGrant(
      'c1',
      {
        access_token: backlogAccessToken,
        token_type: 'bearer',
        expires_in: 3600,
        refresh_token: `${backlogAccessToken}-refresh`,
      },
      Date.now() + backlogExpiresIn
    );
    store.storeMcpToken(mcpToken, {
      grantId,
      clientId: 'c1',
      expiresAt: Date.now() + 3600_000,
    });
    return grantId;
  };

  const call = (token: string, target: Hono = app) =>
    target.request('/mcp', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
    });

  beforeEach(() => {
    store = createTokenStore();
    app = new Hono();
    app.use('/mcp', createBearerAuthMiddleware(store, config, '/mcp'));
    app.post('/mcp', (c) => c.json({ token: getCurrentAccessToken() }));
    vi.mocked(verifyBacklogToken).mockResolvedValue(user);
  });

  it('returns 401 when Authorization header is missing', async () => {
    const res = await app.request('/mcp', { method: 'POST' });
    expect(res.status).toBe(401);
    const body = await res.json();
    expect(body.error).toBe('invalid_token');
    expect(res.headers.get('www-authenticate')).toContain('resource_metadata');
  });

  it('returns 401 for non-Bearer auth', async () => {
    const res = await app.request('/mcp', {
      method: 'POST',
      headers: { Authorization: 'Basic abc123' },
    });
    expect(res.status).toBe(401);
  });

  it('returns 401 for unknown MCP token', async () => {
    const res = await call('unknown-mcp-token');
    expect(res.status).toBe(401);
    const body = await res.json();
    expect(body.error_description).toContain('Unknown or expired');
  });

  it('runs the request with the Backlog token of the grant', async () => {
    seed('mcp-token', 'bl-token');

    const res = await call('mcp-token');

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ token: 'bl-token' });
    expect(verifyBacklogToken).toHaveBeenCalledWith(
      'example.backlog.com',
      'bl-token'
    );
  });

  it('verifies a Backlog token only once within the cache window', async () => {
    seed('mcp-token', 'bl-token');

    await call('mcp-token');
    await call('mcp-token');

    expect(verifyBacklogToken).toHaveBeenCalledTimes(1);
  });

  describe('when the Backlog token is about to expire', () => {
    beforeEach(() => {
      vi.mocked(refreshBacklogToken).mockResolvedValue({
        access_token: 'bl-fresh',
        token_type: 'bearer',
        expires_in: 3600,
        refresh_token: 'bl-fresh-refresh',
      });
    });

    it('refreshes it on the server and keeps the MCP token working', async () => {
      const grantId = seed('mcp-token', 'bl-old', 60_000);

      const res = await call('mcp-token');

      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ token: 'bl-fresh' });
      expect(refreshBacklogToken).toHaveBeenCalledWith(
        config,
        'bl-old-refresh'
      );
      expect(store.getGrant(grantId)).toMatchObject({
        backlogAccessToken: 'bl-fresh',
        backlogRefreshToken: 'bl-fresh-refresh',
      });
    });

    // Backlog rotates the refresh token: a second refresh would spend one already used.
    it('refreshes once for concurrent requests on the same grant', async () => {
      const grantId = seed('mcp-a', 'bl-old', 60_000);
      store.storeMcpToken('mcp-b', {
        grantId,
        clientId: 'c1',
        expiresAt: Date.now() + 3600_000,
      });

      const responses = await Promise.all([call('mcp-a'), call('mcp-b')]);

      expect(responses.map((r) => r.status)).toEqual([200, 200]);
      expect(refreshBacklogToken).toHaveBeenCalledTimes(1);
    });

    it('keeps the stored refresh token when Backlog omits it', async () => {
      vi.mocked(refreshBacklogToken).mockResolvedValueOnce({
        access_token: 'bl-fresh',
        token_type: 'bearer',
        expires_in: 3600,
        refresh_token: '',
      });
      const grantId = seed('mcp-token', 'bl-old', 60_000);

      await call('mcp-token');

      expect(store.getGrant(grantId)?.backlogRefreshToken).toBe(
        'bl-old-refresh'
      );
    });

    it('answers 401 and drops the grant when Backlog disowns it', async () => {
      vi.mocked(refreshBacklogToken).mockRejectedValueOnce(
        new BacklogTokenError('refresh failed (400)', 400, 'invalid_grant')
      );
      const grantId = seed('mcp-token', 'bl-old', 60_000);

      const res = await call('mcp-token');

      expect(res.status).toBe(401);
      expect(store.getGrant(grantId)).toBeUndefined();
    });

    it('answers 503 and keeps the grant when Backlog cannot be reached', async () => {
      vi.mocked(refreshBacklogToken).mockRejectedValueOnce(
        new BacklogTokenError('Could not reach Backlog')
      );
      const grantId = seed('mcp-token', 'bl-old', 60_000);

      const res = await call('mcp-token');

      expect(res.status).toBe(503);
      expect(store.getMcpToken('mcp-token')).toBeDefined();
      expect(store.getGrant(grantId)?.backlogRefreshToken).toBe(
        'bl-old-refresh'
      );
    });
  });

  it('refreshes and retries once when Backlog rejects a token before its expiry', async () => {
    seed('mcp-token', 'bl-revoked');
    vi.mocked(verifyBacklogToken)
      .mockRejectedValueOnce(rejected())
      .mockResolvedValueOnce(user);
    vi.mocked(refreshBacklogToken).mockResolvedValueOnce({
      access_token: 'bl-fresh',
      token_type: 'bearer',
      expires_in: 3600,
      refresh_token: 'bl-fresh-refresh',
    });

    const res = await call('mcp-token');

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ token: 'bl-fresh' });
  });

  it('returns 401 and revokes the MCP token when a fresh token is rejected too', async () => {
    seed('mcp-token', 'bl-bad');
    vi.mocked(verifyBacklogToken).mockRejectedValue(rejected());
    vi.mocked(refreshBacklogToken).mockResolvedValueOnce({
      access_token: 'bl-also-bad',
      token_type: 'bearer',
      expires_in: 3600,
      refresh_token: 'r',
    });

    const res = await call('mcp-token');

    expect(res.status).toBe(401);
    expect((await res.json()).error).toBe('invalid_token');
    expect(store.getMcpToken('mcp-token')).toBeUndefined();
  });

  // A Backlog outage is not a rejected token: a 401 would send every client through
  // a re-authorization that fails just the same, costing them their stored token.
  it('returns 503 and keeps the token when Backlog cannot be reached', async () => {
    seed('mcp-token', 'bl-token');
    vi.mocked(verifyBacklogToken).mockRejectedValue(
      new BacklogTokenError('Could not reach Backlog to verify the token')
    );

    const res = await call('mcp-token');

    expect(res.status).toBe(503);
    expect((await res.json()).error).toBe('temporarily_unavailable');
    expect(res.headers.get('retry-after')).toBe('30');
    expect(store.getMcpToken('mcp-token')).toBeDefined();
  });

  // Anything that is not a `BacklogTokenError` carries no status at all, so it
  // cannot be read as a rejection either.
  it('returns 503 for a verification failure of unknown shape', async () => {
    seed('mcp-token', 'bl-token');
    vi.mocked(verifyBacklogToken).mockRejectedValue(new Error('invalid'));

    const res = await call('mcp-token');

    expect(res.status).toBe(503);
    expect(store.getMcpToken('mcp-token')).toBeDefined();
  });

  // Regression for a Backlog 401 arriving as tool output over transport 200:
  // the client sees a healthy connection and is never told to re-authenticate.
  describe('when a downstream Backlog call reports an auth error', () => {
    let failing: Hono;
    let grantId: string;

    beforeEach(() => {
      failing = new Hono();
      failing.use('/mcp', createBearerAuthMiddleware(store, config, '/mcp'));
      failing.post('/mcp', (c) => {
        reportBacklogAuthError();
        return c.json({ ok: true });
      });
      grantId = seed('mcp-token-live', 'bl-token-live');
    });

    it('replaces the tool result with 401 and WWW-Authenticate', async () => {
      const res = await call('mcp-token-live', failing);

      expect(res.status).toBe(401);
      expect(res.headers.get('www-authenticate')).toContain(
        'resource_metadata'
      );
      const body = await res.json();
      expect(body.error).toBe('invalid_token');
    });

    // The revocation, not the rewritten response, is what makes this
    // recoverable: a response that upgraded to SSE has already been sent.
    it('answers the next request on the same token with 401', async () => {
      await call('mcp-token-live', failing);
      const res = await call('mcp-token-live');

      expect(res.status).toBe(401);
      const body = await res.json();
      expect(body.error_description).toContain('Unknown or expired');
    });

    it('has the grant refresh its Backlog token on next use', async () => {
      await call('mcp-token-live', failing);

      expect(store.getGrant(grantId)?.backlogAccessTokenExpiresAt).toBe(0);
    });

    it('leaves a request that reported nothing untouched', async () => {
      const res = await call('mcp-token-live');

      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ token: 'bl-token-live' });
      expect(store.getMcpToken('mcp-token-live')).toBeDefined();
    });
  });
});
