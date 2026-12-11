// 🔒 VERSÃO CORRIGIDA
//
// Defesas deste arquivo, na mesma ordem das falhas de vuln.ts:
//  1. state     → valor aleatório guardado num cookie httpOnly deste navegador. O callback só aceita
//                 o código se o state voltar igual: um link preparado pelo atacante não tem o cookie.
//  2. PKCE      → o code_verifier fica no mesmo cookie e só o SHA-256 dele (code_challenge) vai ao provedor.
//                 Um código interceptado não serve sem o verifier, que nunca passa pela URL.
//  3. redirect  → o cadastro no provedor tem um único endereço, comparado por igualdade exata.
//  + a sessão volta como cookie httpOnly (refresh token), nunca na URL.
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import type { CookieOptions, Request } from 'express';
import { Router } from 'express';
import { env } from '../../config/env.js';
import { OAuthError, type LabIdProvider } from '../../provider/labid.js';
import { issueRefreshToken, REFRESH_COOKIE, refreshCookieOptions, signAccessToken } from '../auth/tokens.js';
import type { ModuleContext } from '../types.js';
import { authorizeUrl, fail, findOrCreateUser, identify, queryText, wantsJson } from './shared.js';

export const OAUTH_COOKIE = 'securelab_oauth';
/** Quem entra pelo LabID não tem senha local: este valor nunca é um hash argon2 válido. */
const NO_PASSWORD = '!oauth-sem-senha-local';

function oauthCookieOptions(): CookieOptions {
  return {
    httpOnly: true,
    secure: env.NODE_ENV === 'production',
    // "lax", não "strict": o callback chega por um redirecionamento vindo do provedor (outro site),
    // e o cookie precisa ir junto nessa navegação.
    sameSite: 'lax',
    path: '/api/secure/oauth',
    maxAge: 10 * 60 * 1000,
  };
}

const random = () => randomBytes(32).toString('base64url');

function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

function readTransaction(req: Request): { state: string; verifier: string } | undefined {
  const value: unknown = req.cookies?.[OAUTH_COOKIE];
  if (typeof value !== 'string') return undefined;
  const [state, verifier] = value.split('.');
  return state && verifier ? { state, verifier } : undefined;
}

export function buildOAuthSecureRouter({ db, events }: ModuleContext, labid: LabIdProvider): Router {
  const router = Router();

  router.post('/start', (_req, res) => {
    const state = random();
    const verifier = random();
    const challenge = createHash('sha256').update(verifier).digest('base64url');

    res.cookie(OAUTH_COOKIE, `${state}.${verifier}`, oauthCookieOptions());
    res.json({ authorizeUrl: authorizeUrl('secure', { state, code_challenge: challenge, code_challenge_method: 'S256' }) });
  });

  router.get('/callback', async (req, res) => {
    const transaction = readTransaction(req);
    res.clearCookie(OAUTH_COOKIE, oauthCookieOptions()); // uso único, dê certo ou não

    const state = queryText(req.query.state);
    if (!transaction || !state || !safeEqual(state, transaction.state)) {
      await events(req, { type: 'oauth_state_mismatch', outcome: 'blocked', detail: { hasCookie: Boolean(transaction) } });
      return fail(req, res, 400, 'state_mismatch', 'Este login não foi iniciado neste navegador');
    }

    const code = queryText(req.query.code);
    if (!code) return fail(req, res, 400, 'missing_code', 'O provedor não devolveu um código');

    let account;
    try {
      account = await identify(labid, req, 'secure', code, transaction.verifier);
    } catch (err) {
      if (err instanceof OAuthError) return fail(req, res, 400, err.code, err.message);
      throw err;
    }

    const user = await findOrCreateUser(db, account, NO_PASSWORD);
    await events(req, { type: 'oauth_login', outcome: 'allowed', detail: { userId: user.id } });

    res.cookie(REFRESH_COOKIE, await issueRefreshToken(db, user.id), refreshCookieOptions());
    if (wantsJson(req)) return void res.json({ accessToken: await signAccessToken(user.id), user });
    // O site pega o access token chamando /auth/refresh, que lê o cookie: nada sensível na URL.
    res.redirect(303, `${env.PUBLIC_URL}/#/oauth?mode=secure&login=ok`);
  });

  return router;
}
