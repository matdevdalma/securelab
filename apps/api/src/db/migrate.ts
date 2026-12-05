import { readdir, readFile } from 'node:fs/promises';
import { closePools, getPool } from './pool.js';
import { LAB_MODES } from '../lib/lab-mode.js';

const MIGRATIONS_DIR = new URL('./migrations/', import.meta.url);

/** Aplica, em ordem, os arquivos .sql ainda não aplicados, nos dois bancos. */
async function migrate(): Promise<void> {
  const files = (await readdir(MIGRATIONS_DIR)).filter((f) => f.endsWith('.sql')).sort();

  for (const mode of LAB_MODES) {
    const client = await getPool(mode).connect();
    try {
      await client.query(
        `CREATE TABLE IF NOT EXISTS _migrations (
           name TEXT PRIMARY KEY,
           applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
         )`,
      );
      const { rows } = await client.query<{ name: string }>('SELECT name FROM _migrations');
      const applied = new Set(rows.map((r) => r.name));

      for (const file of files) {
        if (applied.has(file)) continue;
        const sql = await readFile(new URL(file, MIGRATIONS_DIR), 'utf8');
        await client.query('BEGIN');
        try {
          await client.query(sql);
          await client.query('INSERT INTO _migrations (name) VALUES ($1)', [file]);
          await client.query('COMMIT');
          console.log(`[${mode}] aplicada: ${file}`);
        } catch (err) {
          await client.query('ROLLBACK');
          throw err;
        }
      }
      console.log(`[${mode}] banco atualizado`);
    } finally {
      client.release();
    }
  }
}

migrate()
  .catch((err: unknown) => {
    console.error('Falha na migração:', err);
    process.exitCode = 1;
  })
  .finally(closePools);
