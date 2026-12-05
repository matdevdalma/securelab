// 🔒 VERSÃO CORRIGIDA
//
// Defesas deste arquivo, na mesma ordem das falhas de vuln.ts:
//  1. Mass assignment     → allowlist: z.strictObject aceita só display_name; qualquer outro campo dá 400.
//  2. Autorização ausente → cada rota exige uma PERMISSÃO (RBAC), checada no servidor.
//  3. Papel forjado       → o papel vem do banco a cada requisição (requireSecureUser), nunca do token.
//  + toda ação administrativa vai para o audit_log, que o banco impede de alterar ou apagar.
import type { Request, RequestHandler } from 'express';
import { Router } from 'express';
import { z } from 'zod';
import { HttpError } from '../../lib/http-error.js';
import { validate } from '../../lib/validate.js';
import { currentUser, requireSecureUser } from '../auth/guards.js';
import type { ModuleContext } from '../types.js';
import { can, ROLES, type Permission } from './permissions.js';

const profileSchema = z.strictObject({
  display_name: z.string().trim().min(1, 'Informe um nome').max(60, 'Nome com no máximo 60 caracteres'),
});

const roleSchema = z.strictObject({ role: z.enum(ROLES, 'Papel inválido') });
const idParam = z.coerce.number().int().positive();

export function buildAdminSecureRouter({ db, events }: ModuleContext): Router {
  const router = Router();
  router.use(requireSecureUser(db, events));

  const requirePermission =
    (permission: Permission): RequestHandler =>
    async (req, res, next) => {
      const user = currentUser(res);
      if (!can(user.role, permission)) {
        await events(req, { type: 'access_denied', outcome: 'blocked', detail: { userId: user.id, permission } });
        throw new HttpError(403, 'Você não tem permissão para isso', 'forbidden');
      }
      next();
    };

  async function audit(req: Request, actorId: number, action: string, targetId: number | null, detail = {}) {
    await db.query('INSERT INTO audit_log (actor_id, action, target_id, detail, ip) VALUES ($1, $2, $3, $4, $5)', [
      actorId,
      action,
      targetId,
      JSON.stringify(detail),
      req.ip ?? null,
    ]);
  }

  router.get('/profile', async (_req, res) => {
    const { rows } = await db.query('SELECT id, email, display_name, role FROM users WHERE id = $1', [
      currentUser(res).id,
    ]);
    res.json(rows[0]);
  });

  router.patch('/profile', async (req, res) => {
    const body: unknown = req.body;
    if (body && typeof body === 'object' && 'role' in body) {
      await events(req, { type: 'mass_assignment', outcome: 'blocked', detail: { userId: currentUser(res).id } });
    }
    const input = validate(profileSchema, body);
    const { rows } = await db.query(
      'UPDATE users SET display_name = $2 WHERE id = $1 RETURNING id, email, display_name, role',
      [currentUser(res).id, input.display_name],
    );
    res.json(rows[0]);
  });

  router.get('/users', requirePermission('users:read'), async (req, res) => {
    const { rows } = await db.query('SELECT id, email, display_name, role, created_at FROM users ORDER BY id');
    await audit(req, currentUser(res).id, 'users.list', null);
    res.json(rows);
  });

  router.post('/users/:id/role', requirePermission('users:manage'), async (req, res) => {
    const targetId = idParam.safeParse(req.params.id);
    if (!targetId.success) throw new HttpError(404, 'Usuário não encontrado', 'not_found');
    const { role } = validate(roleSchema, req.body);
    const actor = currentUser(res);

    // Admin não muda o próprio papel: evita se trancar fora e exige um segundo admin para rebaixar alguém.
    if (targetId.data === actor.id) throw new HttpError(400, 'Você não pode mudar o próprio papel', 'self_change');

    const before = await db.query<{ role: string }>('SELECT role FROM users WHERE id = $1', [targetId.data]);
    if (!before.rows[0]) throw new HttpError(404, 'Usuário não encontrado', 'not_found');

    const { rows } = await db.query('UPDATE users SET role = $2 WHERE id = $1 RETURNING id, email, role', [
      targetId.data,
      role,
    ]);
    await audit(req, actor.id, 'user.role_changed', targetId.data, { from: before.rows[0].role, to: role });
    res.json(rows[0]);
  });

  router.get('/audit', requirePermission('audit:read'), async (_req, res) => {
    const { rows } = await db.query(
      `SELECT a.id, a.action, a.target_id, a.detail, a.ip, a.created_at, u.email AS actor_email
       FROM audit_log a LEFT JOIN users u ON u.id = a.actor_id
       ORDER BY a.id DESC LIMIT 100`,
    );
    res.json(rows);
  });

  return router;
}
