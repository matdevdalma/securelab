// 🔒 VERSÃO CORRIGIDA
//
// Defesas deste arquivo, na mesma ordem das falhas de vuln.ts:
//  1. SQL injection     → só queries parametrizadas ($1, $2) + validação com zod.
//  2. Força bruta       → rate limit por IP + bloqueio da conta após 5 falhas seguidas.
//  3. Enumeração        → mesma mensagem e mesmo tempo para "não existe" e "senha errada".
//  4. Hash fraco        → argon2id com salt; política de senha (12+ caracteres, fora da lista de comuns).
//  5. JWT               → segredo forte do ambiente, 15 min de validade, papel lido do banco;
//                         sessão longa via refresh token rotativo em cookie httpOnly.
import type { Request } from 'express';
import { Router } from 'express';
import { rateLimit } from 'express-rate-limit';
import { z } from 'zod';
import { HttpError } from '../../lib/http-error.js';
import {
  COMMON_PASSWORDS,
  getDummyHash,
  hashPassword,
  PASSWORD_MAX_LENGTH,
  PASSWORD_MIN_LENGTH,
  verifyPassword,
} from '../../lib/password.js';
import { validate } from '../../lib/validate.js';
import type { ModuleContext } from '../types.js';
import { currentUser, requireSecureUser } from './guards.js';
import {
  REFRESH_COOKIE,
  refreshCookieOptions,
  revokeFamilyOf,
  rotateRefreshToken,
  signAccessToken,
  issueRefreshToken,
} from './tokens.js';

export const MAX_FAILED_LOGINS = 5;
export const LOCK_MINUTES = 15;
export const LOGIN_RATE_LIMIT = 20; // por IP a cada 15 min

const email = z.string().trim().toLowerCase().max(254).pipe(z.email('E-mail inválido'));

// strictObject recusa campos extras (ex.: "role"), o que fecha a porta para mass assignment.
const registerSchema = z.strictObject({
  email,
  password: z
    .string()
    .min(PASSWORD_MIN_LENGTH, `A senha precisa ter pelo menos ${PASSWORD_MIN_LENGTH} caracteres`)
    .max(PASSWORD_MAX_LENGTH, `A senha pode ter no máximo ${PASSWORD_MAX_LENGTH} caracteres`)
    .refine((p) => !COMMON_PASSWORDS.has(p.toLowerCase()), 'Essa senha é muito comum, escolha outra'),
});

const loginSchema = z.strictObject({
  email,
  password: z.string().min(1, 'Informe a senha').max(PASSWORD_MAX_LENGTH),
});

const INVALID_CREDENTIALS = new HttpError(401, 'E-mail ou senha inválidos', 'invalid_credentials');
const TOO_MANY_ATTEMPTS = { error: 'too_many_requests', message: 'Muitas tentativas. Tente novamente mais tarde.' };

interface UserRow {
  id: number;
  email: string;
  role: string;
  password_hash: string;
  locked: boolean;
}

export function buildAuthSecureRouter({ db, events }: ModuleContext): Router {
  const router = Router();

  // Limites em memória, criados por instância da app. Com várias instâncias em produção,
  // o próximo passo seria um store compartilhado (Redis).
  const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: LOGIN_RATE_LIMIT,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    handler: async (req, res) => {
      await events(req, { type: 'rate_limited', outcome: 'blocked', detail: { route: 'login' } });
      res.status(429).json(TOO_MANY_ATTEMPTS);
    },
  });

  const registerLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    limit: 10,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    handler: (_req, res) => {
      res.status(429).json(TOO_MANY_ATTEMPTS);
    },
  });

  const requireAuth = requireSecureUser(db, events);

  router.post('/register', registerLimiter, async (req, res) => {
    const input = validate(registerSchema, req.body);

    // Trade-off conhecido: dizer "já cadastrado" ainda permite enumerar pelo cadastro.
    // A correção completa exige confirmação por e-mail (resposta sempre igual + link no e-mail);
    // por enquanto o rate limit acima limita a escala dessa enumeração.
    const existing = await db.query('SELECT 1 FROM users WHERE email = $1', [input.email]);
    if (existing.rows.length > 0) throw new HttpError(409, 'E-mail já cadastrado', 'email_taken');

    const passwordHash = await hashPassword(input.password);
    try {
      const { rows } = await db.query<{ id: number; email: string }>(
        'INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id, email',
        [input.email, passwordHash],
      );
      res.status(201).json(rows[0]);
    } catch (err) {
      // corrida: duas requisições com o mesmo e-mail ao mesmo tempo
      if ((err as { code?: string }).code === '23505') throw new HttpError(409, 'E-mail já cadastrado', 'email_taken');
      throw err;
    }
  });

  router.post('/login', loginLimiter, async (req, res) => {
    // Um "e-mail" que não é e-mail (HTML, quebra de linha, SQL) vai para o log como evidência.
    // Ele é guardado só como dado: quem lê o log (a Central) precisa tratá-lo como texto não confiável.
    const rawEmail: unknown = (req.body as { email?: unknown } | undefined)?.email;
    if (typeof rawEmail === 'string' && !email.safeParse(rawEmail).success) {
      await events(req, { type: 'invalid_login_input', outcome: 'blocked', detail: { email: rawEmail.slice(0, 200) } });
    }
    const input = validate(loginSchema, req.body);

    const { rows } = await db.query<UserRow>(
      `SELECT id, email, role, password_hash,
              (locked_until IS NOT NULL AND locked_until > now()) AS locked
       FROM users WHERE email = $1`,
      [input.email],
    );
    const user = rows[0];

    if (user?.locked) {
      await events(req, { type: 'account_locked', outcome: 'blocked', detail: { userId: user.id } });
      res.status(429).json(TOO_MANY_ATTEMPTS);
      return;
    }

    // Sempre roda o argon2, mesmo sem usuário: o tempo de resposta não entrega se o e-mail existe.
    const valid = await verifyPassword(user?.password_hash ?? (await getDummyHash()), input.password);

    if (!user || !valid) {
      if (user) {
        await db.query(
          `UPDATE users
           SET failed_logins = failed_logins + 1,
               locked_until = CASE WHEN failed_logins + 1 >= $2
                                   THEN now() + ($3::int * interval '1 minute')
                                   ELSE locked_until END
           WHERE id = $1`,
          [user.id, MAX_FAILED_LOGINS, LOCK_MINUTES],
        );
      }
      await events(req, { type: 'login_failed', outcome: 'blocked', detail: { email: input.email } });
      throw INVALID_CREDENTIALS;
    }

    await db.query('UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = $1', [user.id]);
    await events(req, { type: 'login_success', outcome: 'allowed', detail: { userId: user.id } });

    res.cookie(REFRESH_COOKIE, await issueRefreshToken(db, user.id), refreshCookieOptions());
    res.json({
      accessToken: await signAccessToken(user.id),
      user: { id: user.id, email: user.email, role: user.role },
    });
  });

  router.post('/refresh', async (req, res) => {
    const token = readRefreshCookie(req);
    if (!token) throw new HttpError(401, 'Sessão expirada', 'unauthorized');

    const result = await rotateRefreshToken(db, token);
    if (result.status !== 'ok') {
      res.clearCookie(REFRESH_COOKIE, refreshCookieOptions());
      if (result.status === 'reused') {
        await events(req, { type: 'refresh_token_reuse', outcome: 'blocked', detail: { userId: result.userId } });
      }
      throw new HttpError(401, 'Sessão expirada', 'unauthorized');
    }

    res.cookie(REFRESH_COOKIE, result.token, refreshCookieOptions());
    res.json({ accessToken: await signAccessToken(result.userId) });
  });

  router.post('/logout', async (req, res) => {
    const token = readRefreshCookie(req);
    if (token) await revokeFamilyOf(db, token);
    res.clearCookie(REFRESH_COOKIE, refreshCookieOptions());
    res.status(204).end();
  });

  router.get('/me', requireAuth, (_req, res) => {
    // O papel vem do banco a cada requisição (requireSecureUser): rebaixar um admin vale na hora.
    res.json(currentUser(res));
  });

  return router;
}

function readRefreshCookie(req: Request): string | undefined {
  const value: unknown = req.cookies?.[REFRESH_COOKIE];
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}
