// Middlewares de "quem está logado", usados por todos os módulos que exigem login.
import type { RequestHandler, Response } from 'express';
import { jwtVerify } from 'jose';
import type { Db } from '../../db/types.js';
import { HttpError } from '../../lib/http-error.js';
import type { EventRecorder } from '../../lib/security-events.js';
import { WEAK_JWT_SECRET } from '../../lib/weak-crypto.js';
import { verifyAccessToken } from './tokens.js';

export interface AuthUser {
  id: number;
  email: string;
  role: string;
}

export function currentUser(res: Response): AuthUser {
  return res.locals.user as AuthUser;
}

const bearer = (header: string | undefined) => header?.match(/^Bearer (\S+)$/)?.[1];
const weakKey = new TextEncoder().encode(WEAK_JWT_SECRET);

/**
 * 🔓 Vulnerável: confia em tudo o que está no token (inclusive o papel),
 * e o token é assinado com o segredo fraco "secret".
 */
export function requireVulnUser(): RequestHandler {
  return async (req, res, next) => {
    const token = bearer(req.get('authorization'));
    if (!token) throw new HttpError(401, 'Token ausente', 'unauthorized');
    try {
      const { payload } = await jwtVerify(token, weakKey);
      const id = Number(payload.sub);
      if (!Number.isSafeInteger(id)) throw new Error('sub inválido');
      res.locals.user = { id, email: String(payload.email), role: String(payload.role) } satisfies AuthUser;
    } catch {
      throw new HttpError(401, 'Token inválido', 'unauthorized');
    }
    next();
  };
}

/**
 * 🔒 Seguro: valida o token (assinatura, emissor, validade) e carrega o usuário do banco.
 * O papel vem sempre do banco: forjar ou reaproveitar um token antigo não muda permissões.
 */
export function requireSecureUser(db: Db, events: EventRecorder): RequestHandler {
  return async (req, res, next) => {
    const token = bearer(req.get('authorization'));
    if (!token) throw new HttpError(401, 'Não autenticado', 'unauthorized');

    let userId: number;
    try {
      userId = await verifyAccessToken(token);
    } catch {
      await events(req, { type: 'invalid_token', outcome: 'blocked' });
      throw new HttpError(401, 'Não autenticado', 'unauthorized');
    }

    const { rows } = await db.query<AuthUser>('SELECT id, email, role FROM users WHERE id = $1', [userId]);
    if (!rows[0]) throw new HttpError(401, 'Não autenticado', 'unauthorized');
    res.locals.user = rows[0];
    next();
  };
}
