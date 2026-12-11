import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createMemoryLab, type MemoryLab } from '../scripts/memory-lab.js';
import { env } from '../src/config/env.js';

let lab: MemoryLab;
let app: ReturnType<MemoryLab['app']>;

beforeAll(async () => {
  lab = await createMemoryLab();
});

beforeEach(async () => {
  await lab.reset();
  app = lab.app();
});

afterAll(async () => {
  await lab.close();
});

type Mode = 'vuln' | 'secure';
/** Cada agent é um navegador diferente, com os próprios cookies. */
type Browser = ReturnType<typeof request.agent>;

async function eventTypes(): Promise<string[]> {
  const { rows } = await lab.db.secure.query<{ type: string }>('SELECT type FROM security_events ORDER BY id');
  return rows.map((r) => r.type);
}

/** Clica em "Entrar com LabID": devolve os parâmetros que o site mandou para o provedor. */
async function start(browser: Browser, mode: Mode): Promise<Record<string, string>> {
  const res = await browser.post(`/api/${mode}/oauth/start`);
  expect(res.status).toBe(200);
  return Object.fromEntries(new URLSearchParams(String(res.body.authorizeUrl).split('?')[1]));
}

/** Clica em "Autorizar" na tela do LabID, logado como `account`. */
function authorize(params: Record<string, string>, account: 'ana' | 'atacante') {
  return request(app).post('/api/provider/authorize').send({ ...params, account });
}

/** Abre o link de retorno (callback) no navegador indicado. */
function openCallback(browser: Browser, redirect: string) {
  const url = new URL(redirect);
  return browser.get(url.pathname + url.search).set('Accept', 'application/json');
}

/** Fluxo completo de login, no mesmo navegador. */
async function fullLogin(browser: Browser, mode: Mode, account: 'ana' | 'atacante') {
  const auth = await authorize(await start(browser, mode), account);
  expect(auth.status).toBe(200);
  return openCallback(browser, auth.body.redirect);
}

// ───────────────────────────────────────────────────────────────────────────────
describe('fluxo normal de login social', () => {
  it.each<Mode>(['vuln', 'secure'])('%s: entrar com LabID cria a conta no lab e abre a sessão', async (mode) => {
    const res = await fullLogin(request.agent(app), mode, 'ana');
    expect(res.status).toBe(200);
    expect(res.body.user.email).toBe('ana@labid.dev');
    expect(res.body.accessToken).toBeTruthy();

    // Segunda vez: mesma conta, não duplica.
    const again = await fullLogin(request.agent(app), mode, 'ana');
    expect(again.body.user.id).toBe(res.body.user.id);
  });

  it('🔒 seguro: o site pede state e PKCE (S256); o vulnerável não', async () => {
    const secure = await start(request.agent(app), 'secure');
    expect(secure).toMatchObject({ client_id: 'securelab-secure', code_challenge_method: 'S256' });
    expect(secure.state).toHaveLength(43);
    expect(secure.code_challenge).toHaveLength(43);

    const vuln = await start(request.agent(app), 'vuln');
    expect(vuln.state).toBeUndefined();
    expect(vuln.code_challenge).toBeUndefined();
  });

  it('🔒 seguro: no navegador, a sessão volta em cookie httpOnly, não na URL', async () => {
    const browser = request.agent(app);
    const auth = await authorize(await start(browser, 'secure'), 'ana');
    const url = new URL(auth.body.redirect);
    const res = await browser.get(url.pathname + url.search).set('Accept', 'text/html');
    expect(res.status).toBe(303);
    expect(res.headers.location).toBe(`${env.PUBLIC_URL}/#/oauth?mode=secure&login=ok`);
    expect(String(res.headers['set-cookie'])).toMatch(/securelab_rt=.+HttpOnly/);

    const refresh = await browser.post('/api/secure/auth/refresh');
    expect(refresh.status).toBe(200);
  });

  it('🔓 vulnerável: no navegador, o token de sessão volta na URL', async () => {
    const browser = request.agent(app);
    const auth = await authorize(await start(browser, 'vuln'), 'ana');
    const url = new URL(auth.body.redirect);
    const res = await browser.get(url.pathname + url.search);
    expect(res.status).toBe(303);
    expect(res.headers.location).toMatch(/#\/oauth\?mode=vuln&token=ey/);
  });

  it('quem entra pelo LabID não consegue logar com senha', async () => {
    await fullLogin(request.agent(app), 'secure', 'ana');
    const res = await request(app)
      .post('/api/secure/auth/login')
      .send({ email: 'ana@labid.dev', password: '!oauth-sem-senha-local' });
    expect(res.status).toBe(401);
  });
});

// ───────────────────────────────────────────────────────────────────────────────
describe('Ataque: CSRF no login (sem state)', () => {
  // O atacante começa o login com a conta DELE e para antes do callback.
  // O link de callback, com o código dele, vai para a vítima (e-mail, imagem escondida, etc.).
  async function poisonedLink(mode: Mode): Promise<string> {
    const auth = await authorize(await start(request.agent(app), mode), 'atacante');
    return auth.body.redirect as string;
  }

  it('🔓 vulnerável: a vítima abre o link e fica logada na conta do atacante', async () => {
    const victim = request.agent(app);
    const res = await openCallback(victim, await poisonedLink('vuln'));
    expect(res.status).toBe(200);
    expect(res.body.user.email).toBe('atacante@labid.dev');
  });

  it('🔒 seguro: o navegador da vítima não tem o cookie com o state, e o login é recusado', async () => {
    const victim = request.agent(app);
    const res = await openCallback(victim, await poisonedLink('secure'));
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('state_mismatch');
    expect(await eventTypes()).toContain('oauth_state_mismatch');
  });

  it('🔒 seguro: nem uma vítima no meio do próprio login cai (o state dela é outro)', async () => {
    const victim = request.agent(app);
    await start(victim, 'secure'); // a vítima tem um cookie, mas com o state DELA
    const res = await openCallback(victim, await poisonedLink('secure'));
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('state_mismatch');
  });

  it('🔒 seguro: o cookie vale uma vez só', async () => {
    const browser = request.agent(app);
    const auth = await authorize(await start(browser, 'secure'), 'ana');
    expect((await openCallback(browser, auth.body.redirect)).status).toBe(200);
    expect((await openCallback(browser, auth.body.redirect)).status).toBe(400);
  });
});

// ───────────────────────────────────────────────────────────────────────────────
describe('Ataque: código interceptado (sem PKCE)', () => {
  // A vítima faz login normalmente, mas o código da URL de retorno vaza
  // (log de proxy, histórico, Referer, app maliciosa registrada no mesmo esquema de URL).
  async function stolenCode(mode: Mode) {
    const params = await start(request.agent(app), mode);
    const auth = await authorize(params, 'ana');
    return { code: new URL(auth.body.redirect).searchParams.get('code')!, params };
  }

  // O atacante troca o código direto no provedor, como o servidor do app faria.
  const redeem = (code: string, params: Record<string, string>) =>
    request(app).post('/api/provider/token').type('form').send({
      grant_type: 'authorization_code',
      code,
      client_id: params.client_id,
      redirect_uri: params.redirect_uri,
    });

  it('🔓 vulnerável: o atacante troca o código roubado por um token da Ana', async () => {
    const { code, params } = await stolenCode('vuln');
    const token = await redeem(code, params);
    expect(token.status).toBe(200);

    const me = await request(app).get('/api/provider/userinfo').set('Authorization', `Bearer ${token.body.access_token}`);
    expect(me.body.email).toBe('ana@labid.dev');
  });

  it('🔒 seguro: sem o code_verifier, o provedor recusa o código', async () => {
    const { code, params } = await stolenCode('secure');
    const token = await redeem(code, params);
    expect(token.status).toBe(400);
    expect(token.body.error).toBe('invalid_grant');
    expect(await eventTypes()).toContain('oauth_pkce_failed');
  });

  it('🔒 seguro: um verifier chutado também não serve, e queima o código', async () => {
    const { code, params } = await stolenCode('secure');
    const guess = await request(app)
      .post('/api/provider/token')
      .send({ grant_type: 'authorization_code', code, client_id: params.client_id, redirect_uri: params.redirect_uri, code_verifier: 'chute' });
    expect(guess.status).toBe(400);
    const again = await redeem(code, params);
    expect(again.status).toBe(400);
    expect(await eventTypes()).toContain('oauth_code_reuse');
  });

  it('🔒 seguro: o provedor recusa iniciar o login do cliente seguro sem PKCE', async () => {
    const { code_challenge: _c, code_challenge_method: _m, ...withoutPkce } = await start(request.agent(app), 'secure');
    const res = await authorize(withoutPkce, 'ana');
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('invalid_request');
  });
});

// ───────────────────────────────────────────────────────────────────────────────
describe('Ataque: redirect_uri frouxo', () => {
  // "Começa com http://localhost:5173", mas o host de verdade é atacante.dev (o resto vira usuário:senha).
  const EVIL = `${env.PUBLIC_URL}@atacante.dev/roubar`;

  it('🔓 vulnerável: o provedor entrega o código da Ana para atacante.dev', async () => {
    const params = await start(request.agent(app), 'vuln');
    const res = await authorize({ ...params, redirect_uri: EVIL }, 'ana');
    expect(res.status).toBe(200);
    const target = new URL(res.body.redirect);
    expect(target.hostname).toBe('atacante.dev');
    expect(target.searchParams.get('code')).toBeTruthy();
    expect(await eventTypes()).toContain('oauth_redirect_uri_loose');
  });

  it('🔒 seguro: endereço diferente do cadastrado é recusado, sem redirecionar', async () => {
    const params = await start(request.agent(app), 'secure');
    const res = await authorize({ ...params, redirect_uri: EVIL }, 'ana');
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('invalid_redirect_uri');
    expect(res.body.redirect).toBeUndefined();
    expect(await eventTypes()).toContain('oauth_redirect_uri_rejected');
  });

  it.each(['javascript:alert(1)', 'nao-e-url', ''])('recusa redirect_uri inválido: %s', async (uri) => {
    const params = await start(request.agent(app), 'vuln');
    const res = await authorize({ ...params, redirect_uri: uri }, 'ana');
    expect(res.status).toBe(400);
  });
});

// ───────────────────────────────────────────────────────────────────────────────
describe('provedor LabID', () => {
  it('mostra os dados públicos do aplicativo para a tela de consentimento', async () => {
    const res = await request(app).get('/api/provider/clients/securelab-secure');
    expect(res.body).toEqual({ id: 'securelab-secure', name: 'SecureLab (seguro)', requirePkce: true });
    expect((await request(app).get('/api/provider/clients/nao-existe')).status).toBe(404);
  });

  it('recusa conta desconhecida, grant errado e token inválido', async () => {
    const params = await start(request.agent(app), 'vuln');
    expect((await authorize(params, 'ninguem' as 'ana')).status).toBe(400);
    expect((await request(app).post('/api/provider/token').send({ grant_type: 'password' })).body.error).toBe(
      'unsupported_grant_type',
    );
    expect((await request(app).get('/api/provider/userinfo').set('Authorization', 'Bearer x')).status).toBe(401);
  });

  it('o callback sem código volta com erro', async () => {
    const res = await request(app).get('/api/vuln/oauth/callback').set('Accept', 'application/json');
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('missing_code');
  });
});
