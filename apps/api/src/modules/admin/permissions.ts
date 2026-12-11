// RBAC: cada papel tem uma lista de permissões; as rotas pedem permissões, nunca papéis.
// Assim, criar um papel novo (ex.: "suporte") é mexer só nesta tabela.
import type { RequestHandler } from 'express';
import { HttpError } from '../../lib/http-error.js';
import type { EventRecorder } from '../../lib/security-events.js';
import { currentUser } from '../auth/guards.js';

export const PERMISSIONS = ['users:read', 'users:manage', 'audit:read', 'events:read'] as const;
export type Permission = (typeof PERMISSIONS)[number];

export const ROLES = ['user', 'manager', 'admin'] as const;
export type Role = (typeof ROLES)[number];

export const ROLE_PERMISSIONS: Record<Role, readonly Permission[]> = {
  user: [],
  manager: ['users:read', 'events:read'],
  admin: ['users:read', 'users:manage', 'audit:read', 'events:read'],
};

export function can(role: string, permission: Permission): boolean {
  return (ROLE_PERMISSIONS as Record<string, readonly Permission[] | undefined>)[role]?.includes(permission) ?? false;
}

/**
 * Middleware de autorização: exige uma permissão do papel de quem está logado.
 * Precisa vir depois de requireSecureUser, que carrega o papel do banco.
 */
export function requirePermission(permission: Permission, events: EventRecorder): RequestHandler {
  return async (req, res, next) => {
    const user = currentUser(res);
    if (!can(user.role, permission)) {
      await events(req, { type: 'access_denied', outcome: 'blocked', detail: { userId: user.id, permission } });
      throw new HttpError(403, 'Você não tem permissão para isso', 'forbidden');
    }
    next();
  };
}
