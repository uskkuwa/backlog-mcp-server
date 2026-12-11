# Cloudflare Containers deployment

Hosts the OAuth-mode HTTP server on Cloudflare Containers (needs the Workers Paid plan).

0. Pull the official image and push it to Cloudflare's registry (Docker Hub rate limits make building from the Dockerfile unreliable; external registries such as ghcr.io must be configured before Wrangler pulls from them):
   `docker pull ghcr.io/nulab/backlog-mcp-server:v0.24.3 && docker tag ghcr.io/nulab/backlog-mcp-server:v0.24.3 backlog-mcp:v0.24.3 && npx wrangler containers push backlog-mcp:v0.24.3`
   then set `containers[0].image` in `wrangler.jsonc` to the printed `registry.cloudflare.com/...` URL.
1. `npm install`
2. Set `vars` in `wrangler.jsonc` (`BACKLOG_DOMAIN`, `PUBLIC_HOSTNAME`, `MCP_SERVER_BASE_URL`).
3. `npx wrangler secret put BACKLOG_OAUTH_CLIENT_ID` and `BACKLOG_OAUTH_CLIENT_SECRET`.
4. `npx wrangler deploy`
5. Register `<MCP_SERVER_BASE_URL>/callback` as the Backlog application's redirect URI.
6. Add `<MCP_SERVER_BASE_URL>/mcp` in claude.ai as a custom connector.

Registrations and tokens are kept in memory, so every container restart (including redeploys) requires reconnecting.
