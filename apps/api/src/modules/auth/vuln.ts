// 🔓 VERSÃO VULNERÁVEL — de propósito. Não copie este código para projetos reais.
//
// Falhas deste arquivo (cada uma tem um teste em tests/auth.test.ts que a explora):
//  1. SQL injection: as queries são montadas concatenando o texto do usuário.
//  2. Força bruta: não há limite de tentativas nem bloqueio de conta.
//  3. Enumeração de usuários: "e-mail não cadastrado" ≠ "senha incorreta".
//  4. Hash fraco: senha guardada como MD5 sem salt.
//  5. JWT com segredo fraco ("secret") e papel (role) confiado direto do token.
//  + sem validação de entrada e sem política de senha.
import { Router } from 'express';
import { SignJWT } from 'jose';
import { HttpError } from '../../lib/http-error.js';
import { md5Hex, WEAK_JWT_SECRET } from '../../lib/weak-crypto.js';
import type { ModuleContext } from '../types.js';
import { currentUser, requireVulnUser } from './guards.js';

const key = new TextEncoder().encode(WEAK_JWT_SECRET);

/** ❌ segredo fraco, validade longa e o papel vai dentro do token. Também usado pelo login social vulnerável. */
export function signVulnToken(user: { id: number; email: string; role: string }): Promise<string> {
  return new SignJWT({ email: user.email, role: user.role })
    .setProtectedHeader({ alg: 'HS256' })
    .setSubject(String(user.id))
    .setIssuedAt()
    .setExpirationTime('7d')
    .sign(key);
}

interface Credentials {
  email?: string;
  password?: string;
}

/** Heurística só para o log de eventos: marca entradas com cara de SQL injection. */
function looksLikeSqli(value: string): boolean {
  return /['";]|--|\/\*|\bor\b\s+\d/i.test(value);
}

export function buildAuthVulnRouter({ db, events }: ModuleContext): Router {
  const router = Router();

  router.post('/register', async (req, res) => {
    const { email = '', password = '' } = (req.body ?? {}) as Credentials;

    // ❌ concatenação de string em SQL
    const existing = await db.query(`SELECT id FROM users WHERE email = '${email}'`);
    if (existing.rows.length > 0) throw new HttpError(409, 'E-mail já cadastrado', 'email_taken');

    // ❌ MD5 sem salt e nenhuma política de senha ("123" é aceita)
    const { rows } = await db.query<{ id: number; email: string }>(
      `INSERT INTO users (email, password_hash) VALUES ('${email}', '${md5Hex(password)}') RETURNING id, email`,
    );
    res.status(201).json(rows[0]);
  });

  router.post('/login', async (req, res) => {
    const { email = '', password = '' } = (req.body ?? {}) as Credentials;

    // ❌ SQL injection: com email = "admin@securelab.dev' --" o resto da query vira comentário
    //    e a checagem de senha simplesmente some.
    const { rows } = await db.query<{ id: number; email: string; role: string }>(
      `SELECT id, email, role FROM users WHERE email = '${email}' AND password_hash = '${md5Hex(password)}'`,
    );
    const user = rows[0];

    if (!user) {
      // ❌ mensagens diferentes revelam quais e-mails existem
      const exists = await db.query(`SELECT 1 FROM users WHERE email = '${email}'`);
      await events(req, { type: 'login_failed', outcome: 'allowed', detail: { email } });
      if (exists.rows.length === 0) throw new HttpError(404, 'E-mail não cadastrado', 'user_not_found');
      throw new HttpError(401, 'Senha incorreta', 'wrong_password');
    }

    const injected = looksLikeSqli(email);
    await events(req, {
      type: injected ? 'sqli_login_bypass' : 'login_success',
      outcome: injected ? 'exploited' : 'allowed',
      detail: { email, loggedInAs: user.email },
    });

    const accessToken = await signVulnToken(user);

    res.json({ accessToken, user });
  });

  router.get('/me', requireVulnUser(), async (req, res) => {
    const user = currentUser(res);
    // ❌ devolve o papel que veio no token: quem descobrir o segredo forja "role":"admin".
    //    (A consulta abaixo serve só para o log perceber a forja; a resposta ignora o banco.)
    const real = await db.query<{ role: string }>('SELECT role FROM users WHERE id = $1', [user.id]);
    if (real.rows[0]?.role !== user.role) {
      await events(req, {
        type: 'jwt_forged_role',
        outcome: 'exploited',
        detail: { sub: user.id, claimedRole: user.role, realRole: real.rows[0]?.role ?? null },
      });
    }
    res.json(user);
  });

  return router;
}
