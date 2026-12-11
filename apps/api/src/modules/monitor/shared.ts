import type { Db } from '../../db/types.js';
import type { LabMode } from '../../lib/lab-mode.js';
import { describeEvent } from './catalog.js';

export interface EventRow {
  id: number;
  mode: LabMode;
  module: string;
  type: string;
  outcome: 'allowed' | 'blocked' | 'exploited';
  ip: string | null;
  user_agent: string | null;
  detail: Record<string, unknown>;
  created_at: Date;
}

export interface EventFilters {
  limit: number;
  /** Só um modo, ou os dois quando ausente. */
  mode?: LabMode;
  module?: string;
  outcome?: string;
}

/**
 * Lê os eventos mais recentes. Os filtros viram parâmetros ($1, $2...), nunca texto colado no SQL:
 * este banco é o seguro, e nada que venha do modo vulnerável pode alcançá-lo.
 */
export async function queryEvents(db: Db, f: EventFilters): Promise<EventRow[]> {
  const where: string[] = [];
  const params: unknown[] = [];
  for (const [column, value] of [
    ['mode', f.mode],
    ['module', f.module],
    ['outcome', f.outcome],
  ] as const) {
    if (value === undefined) continue;
    params.push(value);
    where.push(`${column} = $${params.length}`);
  }
  params.push(f.limit);
  const { rows } = await db.query<EventRow>(
    `SELECT id, mode, module, type, outcome, ip, user_agent, detail, created_at
     FROM security_events
     ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
     ORDER BY id DESC LIMIT $${params.length}`,
    params,
  );
  return rows;
}

export interface EventStats {
  total: number;
  byOutcome: Record<string, number>;
  byModule: Record<string, number>;
}

export async function queryStats(db: Db, mode?: LabMode): Promise<EventStats> {
  const { rows } = await db.query<{ module: string; outcome: string; n: number }>(
    `SELECT module, outcome, count(*)::int AS n FROM security_events
     ${mode ? 'WHERE mode = $1' : ''} GROUP BY module, outcome`,
    mode ? [mode] : [],
  );
  const stats: EventStats = { total: 0, byOutcome: { allowed: 0, blocked: 0, exploited: 0 }, byModule: {} };
  for (const r of rows) {
    stats.total += r.n;
    stats.byOutcome[r.outcome] = (stats.byOutcome[r.outcome] ?? 0) + r.n;
    stats.byModule[r.module] = (stats.byModule[r.module] ?? 0) + r.n;
  }
  return stats;
}

/** Junta o título e a explicação do catálogo a cada evento. */
export function withExplanation<T extends { type: string }>(row: T) {
  return { ...row, ...describeEvent(row.type) };
}
