// 🔓 VERSÃO VULNERÁVEL — de propósito. Não copie este código para projetos reais.
//
// Falhas deste arquivo (cada uma tem um teste em tests/vault.test.ts):
//  1. IDOR: GET/DELETE /items/:id buscam só pelo id, sem conferir o dono.
//     Basta trocar o número na URL para ler (ou apagar) o cofre de outra pessoa.
//  2. Texto puro: o segredo vai para o banco do jeito que chegou.
//  3. XSS armazenado: o nome do item é aceito como veio (com HTML) e o
//     front-end do modo vulnerável o insere na página como HTML.
import { Router } from 'express';
import { HttpError } from '../../lib/http-error.js';
import { currentUser, requireVulnUser } from '../auth/guards.js';
import type { ModuleContext } from '../types.js';

interface ItemRow {
  id: number;
  user_id: number;
  label: string;
  secret: string;
}

export function buildVaultVulnRouter({ db, events }: ModuleContext): Router {
  const router = Router();
  router.use(requireVulnUser());

  router.get('/items', async (_req, res) => {
    const { rows } = await db.query('SELECT id, label FROM vault_items WHERE user_id = $1 ORDER BY id', [
      currentUser(res).id,
    ]);
    res.json(rows);
  });

  router.post('/items', async (req, res) => {
    const { label, secret } = (req.body ?? {}) as { label?: string; secret?: string };
    // ❌ sem validação, e o segredo vai em texto puro
    const { rows } = await db.query<ItemRow>(
      'INSERT INTO vault_items (user_id, label, secret) VALUES ($1, $2, $3) RETURNING id, label',
      [currentUser(res).id, label ?? '', secret ?? ''],
    );
    if (label && /<[a-z!/]/i.test(label)) {
      await events(req, { type: 'xss_payload_stored', outcome: 'exploited', detail: { itemId: rows[0]?.id } });
    }
    res.status(201).json(rows[0]);
  });

  router.get('/items/:id', async (req, res) => {
    // ❌ IDOR: não filtra por user_id
    const { rows } = await db.query<ItemRow>('SELECT * FROM vault_items WHERE id = $1', [Number(req.params.id)]);
    const item = rows[0];
    if (!item) throw new HttpError(404, 'Item não encontrado', 'not_found');

    if (item.user_id !== currentUser(res).id) {
      await events(req, {
        type: 'idor_read',
        outcome: 'exploited',
        detail: { itemId: item.id, owner: item.user_id, reader: currentUser(res).id },
      });
    }
    res.json(item);
  });

  router.delete('/items/:id', async (req, res) => {
    // ❌ IDOR também na remoção
    const { rows } = await db.query<ItemRow>('DELETE FROM vault_items WHERE id = $1 RETURNING user_id', [
      Number(req.params.id),
    ]);
    if (!rows[0]) throw new HttpError(404, 'Item não encontrado', 'not_found');
    if (rows[0].user_id !== currentUser(res).id) {
      await events(req, { type: 'idor_delete', outcome: 'exploited', detail: { itemId: Number(req.params.id) } });
    }
    res.status(204).end();
  });

  return router;
}
