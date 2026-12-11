import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    // Cada arquivo sobe dois PostgreSQL em memória (PGlite); com coverage, isso passa de 10 s em máquina lenta.
    hookTimeout: 30_000,
    env: {
      NODE_ENV: 'test',
      JWT_SECRET: 'segredo-de-teste-com-pelo-menos-32-caracteres',
      LAB_VULN_ENABLED: 'true',
    },
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
      exclude: ['src/server.ts', 'src/db/migrate.ts'],
    },
  },
});
