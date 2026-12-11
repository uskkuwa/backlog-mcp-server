import { Container, getContainer } from '@cloudflare/containers';

interface Env {
  BACKLOG_MCP: DurableObjectNamespace<BacklogMcp>;
  BACKLOG_DOMAIN: string;
  PUBLIC_HOSTNAME: string;
  MCP_SERVER_BASE_URL: string;
  BACKLOG_OAUTH_CLIENT_ID: string;
  BACKLOG_OAUTH_CLIENT_SECRET: string;
}

const PORT = 3333;

export class BacklogMcp extends Container<Env> {
  defaultPort = PORT;
  // OAuth clients and tokens live in process memory: an idle stop logs everyone out, so this trades reconnecting for cost.
  sleepAfter = '1h';

  constructor(ctx: DurableObjectState<{}>, env: Env) {
    super(ctx, env);
    const vars: Record<string, string | undefined> = {
      MCP_TRANSPORT: 'http',
      MCP_HTTP_HOST: '0.0.0.0',
      MCP_HTTP_PORT: String(PORT),
      MCP_HTTP_ALLOWED_HOSTS: env.PUBLIC_HOSTNAME,
      BACKLOG_DOMAIN: env.BACKLOG_DOMAIN,
      MCP_SERVER_BASE_URL: env.MCP_SERVER_BASE_URL,
      BACKLOG_OAUTH_CLIENT_ID: env.BACKLOG_OAUTH_CLIENT_ID,
      BACKLOG_OAUTH_CLIENT_SECRET: env.BACKLOG_OAUTH_CLIENT_SECRET,
    };
    this.envVars = Object.fromEntries(
      Object.entries(vars).filter(([, v]) => v !== undefined)
    ) as Record<string, string>;
  }
}

export default {
  // One fixed instance: OAuth state is per-process, so requests must never fan out.
  fetch(request: Request, env: Env): Promise<Response> {
    return getContainer(env.BACKLOG_MCP, 'singleton').fetch(request);
  },
};
