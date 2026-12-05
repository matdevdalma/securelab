// 🔓 VERSÃO VULNERÁVEL — de propósito. Não copie este código para projetos reais.
//
// Falhas deste arquivo (cada uma tem um teste em tests/admin.test.ts):
//  1. Mass assignment: PATCH /profile grava qualquer coluna enviada, inclusive "role".
//  2. Autorização ausente: POST /users/:id/role só confere se a pessoa está logada.
//  3. Papel forjado: GET /users confia no "role" de dentro do token (assinado com "secret").
//  + nenhuma ação administrativa é registrada (não há log de auditoria).
import { Router } from 'express';
import { HttpError } from '../../lib/http-error.js';
import { currentUser, requireVulnUser } from '../auth/guards.js';
import type { ModuleContext } from '../types.js';

/** Colunas que o "model" de usuário aceita, como um ORM faria com user.update(req.body). */
const USER_COLUMNS = new Set(['email', 'display_name', 'role']);

export function buildAdminVulnRouter({ db, events }: ModuleContext): Router {
  const router = Router();
  router.use(requireVulnUser());

  router.get('/profile', async (_req, res) => {
    const { rows } = await db.query('SELECT id, email, display_name, role FROM users WHERE id = $1', [
      currentUser(res).id,
    ]);
    res.json(rows[0]);
  });

  router.patch('/profile', async (req, res) => {
    // ❌ mass assignment: copia todos os campos do corpo que existem na tabela
    const entries = Object.entries((req.body ?? {}) as Record<string, unknown>).filter(([key]) =>
      USER_COLUMNS.has(key),
    );
    if (entries.length === 0) throw new HttpError(400, 'Nada para atualizar', 'validation_error');

    const sets = entries.map(([key], i) => `${key} = $${i + 2}`).join(', ');
    const { rows } = await db.query(
      `UPDATE users SET ${sets} WHERE id = $1 RETURNING id, email, display_name, role`,
      [currentUser(res).id, ...entries.map(([, value]) => value)],
    );

    if (entries.some(([key]) => key === 'role')) {
      await events(req, { type: 'mass_assignment', outcome: 'exploited', detail: { userId: currentUser(res).id } });
    }
    res.json(rows[0]);
  });

  router.get('/users', async (req, res) => {
    const user = currentUser(res);
    // ❌ o papel vem do token, que o atacante consegue forjar
    if (user.role !== 'admin') throw new HttpError(403, 'Apenas administradores', 'forbidden');

    const real = await db.query<{ role: string }>('SELECT role FROM users WHERE id = $1', [user.id]);
    if (real.rows[0]?.role !== 'admin') {
      await events(req, { type: 'jwt_forged_role', outcome: 'exploited', detail: { userId: user.id } });
    }

    const { rows } = await db.query('SELECT id, email, display_name, role, created_at FROM users ORDER BY id');
    res.json(rows);
  });

  router.post('/users/:id/role', async (req, res) => {
    // ❌ autorização ausente: qualquer pessoa logada muda o papel de qualquer conta
    const { role } = (req.body ?? {}) as { role?: string };
    // (só para o log: o papel real de quem está agindo, lido ANTES da mudança)
    const actor = await db.query<{ role: string }>('SELECT role FROM users WHERE id = $1', [currentUser(res).id]);
    const actorRole = actor.rows[0]?.role;
    const { rows } = await db.query('UPDATE users SET role = $2 WHERE id = $1 RETURNING id, email, role', [
      Number(req.params.id),
      role,
    ]);
    if (!rows[0]) throw new HttpError(404, 'Usuário não encontrado', 'not_found');

    if (actorRole !== 'admin') {
      await events(req, {
        type: 'missing_authorization',
        outcome: 'exploited',
        detail: { actor: currentUser(res).id, target: Number(req.params.id), role },
      });
    }
    res.json(rows[0]);
  });

  return router;
}
