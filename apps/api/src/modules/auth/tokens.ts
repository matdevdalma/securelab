// 🔒 Tokens do modo seguro.
//  - Access token: JWT HS256 de 15 min, só com o id do usuário (papel é sempre lido do banco).
//  - Refresh token: valor aleatório opaco, guardado como hash, em cookie httpOnly.
//    Cada uso gera um novo e invalida o anterior (rotação). Se um token já usado
//    aparecer de novo, alguém o roubou: a família inteira é revogada (detecção de reuso).
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { CookieOptions } from 'express';
import { jwtVerify, SignJWT } from 'jose';
import { env } from '../../config/env.js';
import type { Db } from '../../db/types.js';

const key = new TextEncoder().encode(env.JWT_SECRET);
const ISSUER = 'securelab';
const AUDIENCE = 'securelab:secure';
const ACCESS_TTL = '15m';
const REFRESH_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export const REFRESH_COOKIE = 'securelab_rt';

export function refreshCookieOptions(): CookieOptions {
  return {
    httpOnly: true, // JavaScript da página não lê → XSS não rouba o refresh token
    secure: env.NODE_ENV === 'production', // só via HTTPS em produção
    sameSite: 'strict', // não vai em requisições de outros sites → sem CSRF no /refresh
    path: '/api/secure/auth', // só é enviado para as rotas de auth
    maxAge: REFRESH_TTL_MS,
  };
}

export function signAccessToken(userId: number): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setSubject(String(userId))
    .setIssuer(ISSUER)
    .setAudience(AUDIENCE)
    .setIssuedAt()
    .setExpirationTime(ACCESS_TTL)
    .sign(key);
}

/** Devolve o id do usuário ou lança se o token for inválido, expirado ou de outro emissor. */
export async function verifyAccessToken(token: string): Promise<number> {
  const { payload } = await jwtVerify(token, key, {
    algorithms: ['HS256'], // nunca aceita "none" nem troca de algoritmo
    issuer: ISSUER,
    audience: AUDIENCE,
  });
  const id = Number(payload.sub);
  if (!Number.isSafeInteger(id)) throw new Error('sub inválido');
  return id;
}

const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');

export async function issueRefreshToken(db: Db, userId: number, family: string = randomUUID()): Promise<string> {
  const token = randomBytes(32).toString('base64url');
  await db.query(
    'INSERT INTO refresh_tokens (user_id, token_hash, family, expires_at) VALUES ($1, $2, $3, $4)',
    [userId, sha256(token), family, new Date(Date.now() + REFRESH_TTL_MS)],
  );
  return token;
}

export type RotateResult =
  | { status: 'ok'; userId: number; token: string }
  | { status: 'reused'; userId: number }
  | { status: 'invalid' };

export async function rotateRefreshToken(db: Db, token: string): Promise<RotateResult> {
  const hash = sha256(token);

  // Revoga e lê numa única instrução: duas renovações simultâneas com o mesmo token
  // não conseguem ambas passar.
  const { rows } = await db.query<{ user_id: number; family: string }>(
    `UPDATE refresh_tokens SET revoked_at = now()
     WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > now()
     RETURNING user_id, family`,
    [hash],
  );
  const current = rows[0];
  if (current) {
    const next = await issueRefreshToken(db, current.user_id, current.family);
    return { status: 'ok', userId: current.user_id, token: next };
  }

  const { rows: old } = await db.query<{ user_id: number; family: string; revoked: boolean }>(
    'SELECT user_id, family, revoked_at IS NOT NULL AS revoked FROM refresh_tokens WHERE token_hash = $1',
    [hash],
  );
  const used = old[0];
  if (used?.revoked) {
    await revokeFamily(db, used.family);
    return { status: 'reused', userId: used.user_id };
  }
  return { status: 'invalid' };
}

async function revokeFamily(db: Db, family: string): Promise<void> {
  await db.query('UPDATE refresh_tokens SET revoked_at = now() WHERE family = $1 AND revoked_at IS NULL', [family]);
}

export async function revokeFamilyOf(db: Db, token: string): Promise<void> {
  await db.query(
    `UPDATE refresh_tokens SET revoked_at = now()
     WHERE revoked_at IS NULL AND family = (SELECT family FROM refresh_tokens WHERE token_hash = $1)`,
    [sha256(token)],
  );
}
