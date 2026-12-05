// Sobe a API com PostgreSQL em memória (PGlite): não precisa de Docker.
// Os dados somem ao reiniciar, o que é ótimo para um laboratório.
import { env } from '../src/config/env.js';
import { LAB_ACCOUNTS } from '../src/db/seed-lab.js';
import { createMemoryLab } from './memory-lab.js';

const lab = await createMemoryLab();
await lab.reset();

const server = lab.app().listen(env.PORT, () => {
  console.log(`SecureLab API (banco em memória) em http://localhost:${env.PORT}`);
  console.log(`Contas do lab: ${Object.values(LAB_ACCOUNTS).map((a) => a.email).join(', ')}`);
});

function shutdown() {
  server.close(() => {
    void lab.close().finally(() => process.exit(0));
  });
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
