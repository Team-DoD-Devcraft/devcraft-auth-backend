import { readFileSync } from 'node:fs';
import { get } from 'node:https';

const request = get({
  hostname: '127.0.0.1',
  servername: 'auth',
  port: Number(process.env.PORT ?? 5006),
  path: '/api/auth/ready',
  ca: readFileSync(process.env.AUTH_CA_FILE ?? '/run/secrets/auth_ca'),
  rejectUnauthorized: true,
  signal: AbortSignal.timeout(4000),
}, async response => {
  if (response.statusCode !== 200) process.exit(1);

  try {
    const body = await new Response(response).json();
    process.exit(body?.status === 'ready' ? 0 : 1);
  } catch {
    process.exit(1);
  }
});

request.on('error', () => process.exit(1));
