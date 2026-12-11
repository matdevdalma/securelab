// 🔓 VERSÃO VULNERÁVEL — de propósito. Não copie este código para projetos reais.
//
// Falhas deste arquivo (cada uma tem um teste em tests/monitor.test.ts):
//  1. Logs expostos: as rotas não pedem login. Qualquer pessoa lê e-mails, IPs e navegadores de quem usou o lab.
//  2. XSS pelo log: os detalhes vão crus para o painel, que os insere com innerHTML (veja o front-end).
//     Um "e-mail" como <img onerror=...> num login falho vira script no navegador do analista.
//  3. Falsificação de log: a exportação em texto cola os valores como vieram. Uma quebra de linha
//     dentro do e-mail cria uma linha falsa, que parece um evento de verdade.
//
// Isolamento: este router lê o banco de eventos (o seguro), mas só eventos do modo vulnerável
// e só com queries parametrizadas. A falha aqui é de exposição, não de injeção.
import { Router } from 'express';
import type { ModuleContext } from '../types.js';
import { queryEvents, queryStats, withExplanation } from './shared.js';

const limitOf = (value: unknown) => Math.min(Math.max(Number(value) || 100, 1), 500);

export function buildMonitorVulnRouter({ eventsDb }: ModuleContext): Router {
  const router = Router();

  // ❌ nenhuma checagem de login ou permissão em nenhuma rota

  router.get('/events', async (req, res) => {
    const rows = await queryEvents(eventsDb, { mode: 'vuln', limit: limitOf(req.query.limit) });
    // ❌ devolve tudo: IP completo, navegador e o e-mail digitado, do jeito que chegou
    res.json(rows.map(withExplanation));
  });

  router.get('/stats', async (_req, res) => {
    res.json(await queryStats(eventsDb, 'vuln'));
  });

  router.get('/events.log', async (req, res) => {
    const rows = await queryEvents(eventsDb, { mode: 'vuln', limit: limitOf(req.query.limit) });
    // ❌ texto montado com os valores crus: "\n" dentro de um valor começa uma linha nova
    const lines = rows.reverse().map((e) => {
      const detail = Object.entries(e.detail)
        .map(([key, value]) => `${key}=${String(value)}`)
        .join(' ');
      return `${e.created_at.toISOString()} [${e.module}] ${e.type} ${e.outcome} ${detail} ip=${e.ip ?? '-'}`;
    });
    res.type('text/plain').send(lines.join('\n') + '\n');
  });

  return router;
}
