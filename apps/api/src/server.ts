import { buildApp } from './app.js';
import { env } from './config/env.js';
import { closePools } from './db/pool.js';

const app = buildApp();

const server = app.listen(env.PORT, () => {
  console.log(`SecureLab API em http://localhost:${env.PORT} (${env.NODE_ENV})`);
  if (env.LAB_VULN_ENABLED) console.warn('⚠️  Rotas VULNERÁVEIS ativas em /api/vuln — use só com dados falsos.');
});

function shutdown() {
  server.close(() => {
    void closePools().finally(() => process.exit(0));
  });
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
