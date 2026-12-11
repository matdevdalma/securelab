// 🔒 VERSÃO CORRIGIDA
//
// Defesas deste arquivo, na mesma ordem das falhas de vuln.ts:
//  1. Logs expostos  → exige login e a permissão events:read (papéis manager e admin).
//                      E mesmo quem pode ler vê dados mínimos: e-mail e IP mascarados.
//  2. XSS pelo log   → a API devolve os valores como dados (JSON) e o painel os insere como texto.
//  3. Falsificação   → a exportação é JSON Lines: cada evento é um JSON.stringify numa linha,
//                      e uma quebra de linha dentro de um valor vira "\n", não uma linha nova.
import { Router } from 'express';
import { z } from 'zod';
import { validate } from '../../lib/validate.js';
import { LAB_MODES } from '../../lib/lab-mode.js';
import { requirePermission } from '../admin/permissions.js';
import { requireSecureUser } from '../auth/guards.js';
import type { ModuleContext } from '../types.js';
import { type EventRow, queryEvents, queryStats, withExplanation } from './shared.js';

const filtersSchema = z.object({
  limit: z.coerce.number().int().min(1).max(500).default(100),
  mode: z.enum(LAB_MODES).optional(),
  module: z.string().regex(/^[a-z]{1,20}$/, 'Módulo inválido').optional(),
  outcome: z.enum(['allowed', 'blocked', 'exploited']).optional(),
});

const EMAIL = /^([^@\s])[^@\s]*(@[^@\s]+)$/;

/** ana@exemplo.com → a***@exemplo.com. Textos que não são e-mail passam como estão (e viram texto na tela). */
export function maskEmail(value: string): string {
  return value.replace(EMAIL, '$1***$2');
}

/** 203.0.113.42 → 203.0.113.x; IPv6 perde o último bloco. Dá para ver padrões sem identificar a pessoa. */
export function maskIp(ip: string | null): string | null {
  if (!ip) return ip;
  if (/\d+\.\d+\.\d+\.\d+$/.test(ip)) return ip.replace(/\.\d+$/, '.x');
  return ip.replace(/:[0-9a-f]*$/i, ':x');
}

function maskDetail(detail: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(detail).map(([key, value]) => [key, typeof value === 'string' ? maskEmail(value) : value]),
  );
}

function present(e: EventRow) {
  return withExplanation({ ...e, ip: maskIp(e.ip), detail: maskDetail(e.detail) });
}

export function buildMonitorSecureRouter({ db, events }: ModuleContext): Router {
  const router = Router();
  router.use(requireSecureUser(db, events), requirePermission('events:read', events));

  // A Central do modo seguro vê os dois modos: é o painel de quem defende o lab inteiro.
  router.get('/events', async (req, res) => {
    const filters = validate(filtersSchema, req.query);
    res.json((await queryEvents(db, filters)).map(present));
  });

  router.get('/stats', async (_req, res) => {
    res.json(await queryStats(db));
  });

  router.get('/events.log', async (req, res) => {
    const filters = validate(filtersSchema, req.query);
    const rows = (await queryEvents(db, filters)).reverse();
    const lines = rows.map((e) => {
      const { id, mode, module, type, outcome, ip, detail, created_at } = present(e);
      return JSON.stringify({ time: created_at, id, mode, module, type, outcome, ip, detail });
    });
    res.type('application/x-ndjson').send(lines.join('\n') + '\n');
  });

  return router;
}
