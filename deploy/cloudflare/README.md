# Cloudflare Containers deployment

Hosts the OAuth-mode HTTP server on Cloudflare Containers (needs the Workers Paid plan).

1. `npm install`
2. Set `vars` in `wrangler.jsonc` (`BACKLOG_DOMAIN`, `PUBLIC_HOSTNAME`, `MCP_SERVER_BASE_URL`).
3. `npx wrangler secret put BACKLOG_OAUTH_CLIENT_ID` and `BACKLOG_OAUTH_CLIENT_SECRET`.
4. `npx wrangler deploy`
5. Register `<MCP_SERVER_BASE_URL>/callback` as the Backlog application's redirect URI.
6. Add `<MCP_SERVER_BASE_URL>/mcp` in claude.ai as a custom connector.

Registrations and tokens are kept in memory, so every container restart (including redeploys) requires reconnecting.
