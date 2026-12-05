import pg from 'pg';
import { env } from '../config/env.js';
import type { LabMode } from '../lib/lab-mode.js';

const pools: Partial<Record<LabMode, pg.Pool>> = {};

/**
 * Cada modo tem seu próprio banco. O modo vulnerável NUNCA toca o banco seguro,
 * então um SQL injection no lab não alcança dados reais nem o log de eventos.
 * Os pools são criados sob demanda para a API subir (e os testes rodarem) sem banco.
 */
export function getPool(mode: LabMode): pg.Pool {
  const existing = pools[mode];
  if (existing) return existing;

  const pool = new pg.Pool({
    connectionString: mode === 'secure' ? env.DATABASE_URL_SECURE : env.DATABASE_URL_VULN,
    max: 10,
  });
  pools[mode] = pool;
  return pool;
}

export async function closePools(): Promise<void> {
  await Promise.all(Object.values(pools).map((p) => p?.end()));
  for (const key of Object.keys(pools) as LabMode[]) delete pools[key];
}
