import { readdir, readFile } from 'node:fs/promises';
import { PGlite } from '@electric-sql/pglite';
import { buildApp } from '../src/app.js';
import { seedLab } from '../src/db/seed-lab.js';
import type { Db } from '../src/db/types.js';
import type { LabMode } from '../src/lib/lab-mode.js';

const MIGRATIONS_DIR = new URL('../src/db/migrations/', import.meta.url);

export interface MemoryDb extends Db {
  pglite: PGlite;
}

/** PostgreSQL de verdade, rodando em WebAssembly na memória: sem Docker, ideal para CI. */
async function createMemoryDb(): Promise<MemoryDb> {
  const pglite = new PGlite();
  const files = (await readdir(MIGRATIONS_DIR)).filter((f) => f.endsWith('.sql')).sort();
  for (const file of files) {
    await pglite.exec(await readFile(new URL(file, MIGRATIONS_DIR), 'utf8'));
  }
  return {
    pglite,
    query: async (text, params) => pglite.query(text, params as unknown[] | undefined),
  } as MemoryDb;
}

export interface MemoryLab {
  db: Record<LabMode, MemoryDb>;
  /** Apaga tudo e recria as contas do lab nos dois bancos. */
  reset(): Promise<void>;
  /** Uma app nova (rate limits zerados) usando os mesmos bancos. */
  app(): ReturnType<typeof buildApp>;
  close(): Promise<void>;
}

export async function createMemoryLab(): Promise<MemoryLab> {
  const db = { vuln: await createMemoryDb(), secure: await createMemoryDb() };
  return {
    db,
    async reset() {
      for (const mode of ['vuln', 'secure'] as const) {
        await db[mode].pglite.exec(
          'TRUNCATE users, vault_items, refresh_tokens, security_events, audit_log RESTART IDENTITY CASCADE',
        );
        await seedLab(db[mode], mode);
      }
    },
    app: () => buildApp({ db }),
    async close() {
      await Promise.all([db.vuln.pglite.close(), db.secure.pglite.close()]);
    },
  };
}
