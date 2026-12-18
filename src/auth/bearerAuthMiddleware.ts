import type { MiddlewareHandler } from 'hono';
import type { AuthInfo } from '@modelcontextprotocol/server';
import type { BacklogOAuthConfig } from './backlogOAuthConfig.js';
import { isTokenRejected, verifyBacklogToken } from './backlogOAuthClient.js';
import {
  hasBacklogAuthErrorBeenReported,
  runWithAccessToken,
} from './backlogAuthContext.js';
import { createBacklogGrantTokens } from './backlogGrantTokens.js';
import type { TokenStore } from './tokenStore.js';
import { logger } from '../utils/logger.js';

const CACHE_TTL_MS = 5 * 60 * 1000;

type Verification = AuthInfo | 'rejected' | 'unavailable';

export function createBearerAuthMiddleware(
  store: TokenStore,
  config: BacklogOAuthConfig,
  mcpPath: string
): MiddlewareHandler {
  const prmPath = mcpPath === '/' ? '' : mcpPath;
  const resourceMetadataUrl = `${config.serverBaseUrl}/.well-known/oauth-protected-resource${prmPath}`;
  const grantTokens = createBacklogGrantTokens(store, config);
  const verified = new Map<string, { authInfo: AuthInfo; expiresAt: number }>();

  const wwwAuthenticate = (description?: string): string =>
    description
      ? `Bearer error="invalid_token", error_description="${description}", resource_metadata="${resourceMetadataUrl}"`
      : `Bearer resource_metadata="${resourceMetadataUrl}"`;

  const verify = async (accessToken: string): Promise<Verification> => {
    const now = Date.now();
    const cached = verified.get(accessToken);
    if (cached && now < cached.expiresAt) return cached.authInfo;

    try {
      const user = await verifyBacklogToken(config.backlogDomain, accessToken);
      const authInfo: AuthInfo = {
        token: accessToken,
        clientId: String(user.id),
        scopes: [],
        expiresAt: Math.floor(now / 1000) + CACHE_TTL_MS / 1000,
      };
      for (const [key, entry] of verified) {
        if (now >= entry.expiresAt) verified.delete(key);
      }
      verified.set(accessToken, { authInfo, expiresAt: now + CACHE_TTL_MS });
      return authInfo;
    } catch (err) {
      // Only a Backlog rejection means re-authenticate; see `isTokenRejected`.
      if (isTokenRejected(err)) return 'rejected';
      logger.error({ err }, 'Could not verify the bearer token with Backlog');
      return 'unavailable';
    }
  };

  return async (c, next) => {
    const unauthorized = (description: string, header = description) => {
      c.header('WWW-Authenticate', wwwAuthenticate(header));
      return c.json(
        { error: 'invalid_token', error_description: description },
        401
      );
    };
    const unavailable = () => {
      c.header('Retry-After', '30');
      return c.json(
        {
          error: 'temporarily_unavailable',
          error_description: 'Could not verify the token with Backlog',
        },
        503
      );
    };

    const authHeader = c.req.header('authorization');

    if (!authHeader) {
      c.header('WWW-Authenticate', wwwAuthenticate());
      return c.json(
        {
          error: 'invalid_token',
          error_description: 'Missing Authorization header',
        },
        401
      );
    }

    const [type, mcpToken] = authHeader.split(' ');
    if (type?.toLowerCase() !== 'bearer' || !mcpToken) {
      return unauthorized(
        'Expected Bearer token',
        'Invalid Authorization header format'
      );
    }

    const tokenEntry = store.getMcpToken(mcpToken);
    if (!tokenEntry) {
      return unauthorized('Unknown or expired token');
    }
    const { grantId, clientId } = tokenEntry;

    let backlog = await grantTokens.getAccessToken(grantId);
    let authInfo: Verification = 'rejected';
    if (backlog.status === 'ok') {
      authInfo = await verify(backlog.accessToken);
      // Backlog can reject a token before its stated expiry; one refresh recovers that here
      // instead of costing the client a round trip.
      if (authInfo === 'rejected' && !backlog.refreshed) {
        backlog = await grantTokens.getAccessToken(grantId, {
          forceRefresh: true,
        });
        if (backlog.status === 'ok')
          authInfo = await verify(backlog.accessToken);
      }
    }

    if (backlog.status === 'unavailable' || authInfo === 'unavailable') {
      return unavailable();
    }
    if (backlog.status === 'gone' || authInfo === 'rejected') {
      // Drop the spent token so the next request fails `getMcpToken` and the
      // client refreshes instead of replaying a credential that cannot work.
      logger.warn(
        { clientId },
        'Backlog rejected the stored access token during verification; revoking the MCP token'
      );
      store.revokeMcpToken(mcpToken);
      return unauthorized('Token verification failed');
    }

    const accessToken = backlog.accessToken;
    c.set('authInfo', authInfo);

    // A Backlog rejection is an auth event, not a tool failure: revoke so the
    // client re-authenticates. Done on report, not after `next()` settles,
    // because an SSE response resolves before its handler has run.
    const onAuthError = () => {
      logger.warn(
        { clientId },
        'Backlog rejected the stored access token; revoking the MCP token'
      );
      verified.delete(accessToken);
      store.expireGrantBacklogToken(grantId);
      store.revokeMcpToken(mcpToken);
    };

    await runWithAccessToken(
      accessToken,
      async () => {
        await next();
        // Read inside the context: `next()` resolving is not the end of the
        // async scope, but it is the point at which the response is decided.
        if (hasBacklogAuthErrorBeenReported()) {
          c.res = unauthorized('Backlog rejected the access token');
        }
      },
      onAuthError
    );
  };
}
