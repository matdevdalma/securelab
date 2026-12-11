// 🔓 VERSÃO VULNERÁVEL — de propósito. Não copie este código para projetos reais.
//
// Falhas deste arquivo e do cadastro do cliente no provedor (cada uma tem um teste em tests/oauth.test.ts):
//  1. Sem state: o callback aceita qualquer código. Um link com o código DO ATACANTE loga a vítima
//     na conta do atacante (CSRF no login); o que ela salvar depois vai parar com ele.
//  2. Sem PKCE: o código não fica preso a quem iniciou o login. Quem interceptar o código
//     (log de proxy, histórico, Referer, app maliciosa) troca por um token no lugar da vítima.
//  3. redirect_uri frouxo: o cadastro no provedor aceita qualquer endereço que COMECE com o do site
//     (ver OAUTH_CLIENTS em provider/labid.ts), então o código pode ser entregue a outro domínio.
//  + o token de sessão volta na URL (#/oauth?token=...), onde fica no histórico do navegador.
import { randomBytes } from 'node:crypto';
import { Router } from 'express';
import { env } from '../../config/env.js';
import { md5Hex } from '../../lib/weak-crypto.js';
import { OAuthError, type LabIdProvider } from '../../provider/labid.js';
import { signVulnToken } from '../auth/vuln.js';
import type { ModuleContext } from '../types.js';
import { authorizeUrl, fail, findOrCreateUser, identify, queryText, wantsJson } from './shared.js';

export function buildOAuthVulnRouter({ db, events }: ModuleContext, labid: LabIdProvider): Router {
  const router = Router();

  router.post('/start', (_req, res) => {
    // ❌ sem state e sem code_challenge
    res.json({ authorizeUrl: authorizeUrl('vuln') });
  });

  router.get('/callback', async (req, res) => {
    const code = queryText(req.query.code);
    if (!code) return fail(req, res, 400, 'missing_code', 'O provedor não devolveu um código');

    // ❌ não confere state: não há como saber se foi ESTE navegador que pediu o login
    let account;
    try {
      account = await identify(labid, req, 'vuln', code);
    } catch (err) {
      if (err instanceof OAuthError) return fail(req, res, 400, err.code, err.message);
      throw err;
    }

    const user = await findOrCreateUser(db, account, md5Hex(randomBytes(16).toString('hex')));
    await events(req, { type: 'oauth_login', outcome: 'allowed', detail: { email: user.email } });
    const accessToken = await signVulnToken(user);

    if (wantsJson(req)) return void res.json({ accessToken, user });
    // ❌ token na URL: fica no histórico e pode vazar pelo Referer
    res.redirect(303, `${env.PUBLIC_URL}/#/oauth?${new URLSearchParams({ mode: 'vuln', token: accessToken })}`);
  });

  return router;
}
