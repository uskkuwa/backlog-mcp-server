import type { BacklogOAuthConfig } from './backlogOAuthConfig.js';
import { isGrantGone, refreshBacklogToken } from './backlogOAuthClient.js';
import type { TokenStore } from './tokenStore.js';
import { logger } from '../utils/logger.js';

const REFRESH_MARGIN_MS = 5 * 60 * 1000;

export type GrantAccessToken =
  | { status: 'ok'; accessToken: string; refreshed: boolean }
  | { status: 'gone' }
  | { status: 'unavailable' };

export type BacklogGrantTokens = ReturnType<typeof createBacklogGrantTokens>;

export function createBacklogGrantTokens(
  store: TokenStore,
  config: BacklogOAuthConfig
) {
  const inFlight = new Map<string, Promise<GrantAccessToken>>();

  const refresh = async (grantId: string): Promise<GrantAccessToken> => {
    const grant = store.getGrant(grantId);
    if (!grant) return { status: 'gone' };

    try {
      const tokens = await refreshBacklogToken(
        config,
        grant.backlogRefreshToken
      );
      store.updateGrantBacklogTokens(
        grantId,
        tokens.access_token,
        // Backlog may keep the refresh token unchanged and omit it from the response.
        tokens.refresh_token || grant.backlogRefreshToken,
        Date.now() + tokens.expires_in * 1000
      );
      return {
        status: 'ok',
        accessToken: tokens.access_token,
        refreshed: true,
      };
    } catch (err) {
      if (isGrantGone(err)) {
        logger.warn(
          { err, clientId: grant.clientId },
          'Backlog no longer recognizes the refresh grant; the client must authorize again'
        );
        store.deleteGrant(grantId);
        return { status: 'gone' };
      }
      logger.error({ err }, 'Failed to refresh Backlog token');
      return { status: 'unavailable' };
    }
  };

  return {
    // Single-flight per grant: Backlog rotates the refresh token, so a second concurrent
    // refresh would present a token that the first one has already spent.
    async getAccessToken(
      grantId: string,
      { forceRefresh = false } = {}
    ): Promise<GrantAccessToken> {
      const pending = inFlight.get(grantId);
      if (pending) return pending;

      const grant = store.getGrant(grantId);
      if (!grant) return { status: 'gone' };
      if (
        !forceRefresh &&
        grant.backlogAccessTokenExpiresAt - Date.now() > REFRESH_MARGIN_MS
      ) {
        return {
          status: 'ok',
          accessToken: grant.backlogAccessToken,
          refreshed: false,
        };
      }

      const task = refresh(grantId).finally(() => inFlight.delete(grantId));
      inFlight.set(grantId, task);
      return task;
    },
  };
}
