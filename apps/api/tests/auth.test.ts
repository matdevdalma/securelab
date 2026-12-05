import { createHmac, createHash } from 'node:crypto';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { LAB_ACCOUNTS } from '../src/db/seed-lab.js';
import { LOGIN_RATE_LIMIT, MAX_FAILED_LOGINS } from '../src/modules/auth/secure.js';
import { createMemoryLab, type MemoryLab } from '../scripts/memory-lab.js';

/** Wordlist do atacante: as senhas mais comuns. A da vítima está lá pela 19ª posição. */
const PASSWORD_WORDLIST = [
  '123456', 'password', '12345678', 'qwerty', '123456789', '12345', '1234', '111111', '1234567',
  'dragon', '123123', 'baseball', 'abc123', 'football', 'monkey', 'letmein', 'shadow', 'master',
  'sunshine', '666666',
];
const JWT_SECRET_WORDLIST = ['123456', 'password', 'changeme', 'jwt', 'secret', 'supersecret', 'key'];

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

const login = (mode: string, email: string, password: string) =>
  request(app).post(`/api/${mode}/auth/login`).send({ email, password });

async function eventTypes(): Promise<string[]> {
  const { rows } = await lab.db.secure.query<{ type: string }>('SELECT type FROM security_events ORDER BY id');
  return rows.map((r) => r.type);
}

// ───────────────────────────────────────────────────────────────────────────────
describe('Ataque: SQL injection no login', () => {
  const payload = { email: `${LAB_ACCOUNTS.admin.email}' --`, password: 'qualquer-coisa' };

  it('🔓 vulnerável: entra como admin sem saber a senha', async () => {
    const res = await login('vuln', payload.email, payload.password);
    expect(res.status).toBe(200);
    expect(res.body.user).toMatchObject({ email: LAB_ACCOUNTS.admin.email, role: 'admin' });
    expect(await eventTypes()).toContain('sqli_login_bypass');
  });

  it('🔒 seguro: a entrada é rejeitada e ninguém é autenticado', async () => {
    const res = await login('secure', payload.email, payload.password);
    expect(res.status).toBe(400);
    expect(res.body.accessToken).toBeUndefined();
  });

  it('🔒 seguro: mesmo com e-mail válido, aspas na senha não alteram a query', async () => {
    const res = await login('secure', LAB_ACCOUNTS.admin.email, "' OR '1'='1");
    expect(res.status).toBe(401);
  });
});

// ───────────────────────────────────────────────────────────────────────────────
describe('Ataque: força bruta de senha', () => {
  async function bruteForce(mode: string) {
    const statuses: number[] = [];
    for (const guess of PASSWORD_WORDLIST) {
      const res = await login(mode, LAB_ACCOUNTS.victim.email, guess);
      statuses.push(res.status);
      if (res.status === 200) return { found: guess, statuses };
    }
    return { found: null, statuses };
  }

  it('🔓 vulnerável: testa a wordlist inteira sem bloqueio e descobre a senha', async () => {
    const result = await bruteForce('vuln');
    expect(result.found).toBe(LAB_ACCOUNTS.victim.password);
    expect(result.statuses).not.toContain(429);
  });

  it(`🔒 seguro: a conta trava após ${MAX_FAILED_LOGINS} erros, mesmo quando a senha certa chega depois`, async () => {
    const result = await bruteForce('secure');
    expect(result.found).toBeNull();
    expect(result.statuses.slice(0, MAX_FAILED_LOGINS)).toEqual(Array(MAX_FAILED_LOGINS).fill(401));
    expect(result.statuses[MAX_FAILED_LOGINS]).toBe(429);
    expect(await eventTypes()).toContain('account_locked');
  });

  it(`🔒 seguro: o IP é limitado a ${LOGIN_RATE_LIMIT} tentativas, mesmo trocando de e-mail`, async () => {
    for (let i = 0; i < LOGIN_RATE_LIMIT; i++) {
      await login('secure', `alvo${i}@exemplo.com`, 'chute');
    }
    const res = await login('secure', 'outro@exemplo.com', 'chute');
    expect(res.status).toBe(429);
    expect(res.headers['ratelimit-policy']).toBeDefined();
  });
});

// ───────────────────────────────────────────────────────────────────────────────
describe('Ataque: enumeração de usuários', () => {
  it('🔓 vulnerável: a resposta muda se o e-mail existe', async () => {
    const exists = await login('vuln', LAB_ACCOUNTS.victim.email, 'senha-errada');
    const missing = await login('vuln', 'ninguem@exemplo.com', 'senha-errada');
    expect(exists.body.message).not.toBe(missing.body.message);
    expect(exists.status).not.toBe(missing.status);
  });

  it('🔒 seguro: resposta idêntica para e-mail existente e inexistente', async () => {
    const exists = await login('secure', LAB_ACCOUNTS.victim.email, 'senha-errada');
    const missing = await login('secure', 'ninguem@exemplo.com', 'senha-errada');
    expect(exists.status).toBe(401);
    expect(missing.status).toBe(401);
    expect(exists.body).toEqual(missing.body);
  });
});

// ───────────────────────────────────────────────────────────────────────────────
describe('Ataque: hash de senha fraco', () => {
  /** "Rainbow table" de bolso: MD5 de senhas comuns → senha. */
  const md5Table = new Map(PASSWORD_WORDLIST.map((p) => [createHash('md5').update(p).digest('hex'), p]));

  async function storedHash(mode: 'vuln' | 'secure') {
    const { rows } = await lab.db[mode].query<{ password_hash: string }>(
      'SELECT password_hash FROM users WHERE email = $1',
      [LAB_ACCOUNTS.victim.email],
    );
    return rows[0]!.password_hash;
  }

  it('🔓 vulnerável: com o banco vazado, a senha sai de uma tabela pronta de MD5', async () => {
    expect(md5Table.get(await storedHash('vuln'))).toBe(LAB_ACCOUNTS.victim.password);
  });

  it('🔒 seguro: argon2id com salt; a mesma tabela não acha nada', async () => {
    const hash = await storedHash('secure');
    expect(hash).toMatch(/^\$argon2id\$/);
    expect(md5Table.get(hash)).toBeUndefined();
  });

  it('🔒 seguro: senhas iguais geram hashes diferentes (salt)', async () => {
    const password = 'uma-senha-bem-longa-42';
    await request(app).post('/api/secure/auth/register').send({ email: 'a@exemplo.com', password });
    await request(app).post('/api/secure/auth/register').send({ email: 'b@exemplo.com', password });
    const { rows } = await lab.db.secure.query<{ password_hash: string }>(
      "SELECT password_hash FROM users WHERE email IN ('a@exemplo.com', 'b@exemplo.com')",
    );
    expect(rows).toHaveLength(2);
    expect(rows[0]!.password_hash).not.toBe(rows[1]!.password_hash);
  });
});

// ───────────────────────────────────────────────────────────────────────────────
describe('Ataque: JWT com segredo fraco', () => {
  const b64url = (value: string | Buffer) => Buffer.from(value).toString('base64url');

  /** Testa cada segredo da wordlist até a assinatura bater. */
  function crackSecret(token: string): string | null {
    const [header, payload, signature] = token.split('.');
    for (const secret of JWT_SECRET_WORDLIST) {
      const sig = createHmac('sha256', secret).update(`${header}.${payload}`).digest('base64url');
      if (sig === signature) return secret;
    }
    return null;
  }

  function forge(token: string, secret: string, changes: Record<string, unknown>): string {
    const [header, payload] = token.split('.');
    const claims = { ...JSON.parse(Buffer.from(payload!, 'base64url').toString()), ...changes };
    const body = `${header}.${b64url(JSON.stringify(claims))}`;
    return `${body}.${createHmac('sha256', secret).update(body).digest('base64url')}`;
  }

  async function tokenFor(mode: string) {
    const email = `atacante-${mode}@exemplo.com`;
    const password = 'senha-do-atacante-123';
    await request(app).post(`/api/${mode}/auth/register`).send({ email, password });
    const res = await login(mode, email, password);
    return res.body.accessToken as string;
  }

  it('🔓 vulnerável: descobre o segredo, forja role=admin e a API aceita', async () => {
    const token = await tokenFor('vuln');
    const secret = crackSecret(token);
    expect(secret).toBe('secret');

    const forged = forge(token, secret!, { role: 'admin' });
    const me = await request(app).get('/api/vuln/auth/me').set('Authorization', `Bearer ${forged}`);
    expect(me.status).toBe(200);
    expect(me.body.role).toBe('admin');
    expect(await eventTypes()).toContain('jwt_forged_role');
  });

  it('🔒 seguro: o segredo não está em wordlist nenhuma', async () => {
    expect(crackSecret(await tokenFor('secure'))).toBeNull();
  });

  it('🔒 seguro: token forjado com segredo chutado é recusado', async () => {
    const forged = forge(await tokenFor('secure'), 'secret', { role: 'admin' });
    const me = await request(app).get('/api/secure/auth/me').set('Authorization', `Bearer ${forged}`);
    expect(me.status).toBe(401);
  });

  it('🔒 seguro: token com alg "none" é recusado', async () => {
    const token = await tokenFor('secure');
    const [, payload] = token.split('.');
    const unsigned = `${b64url(JSON.stringify({ alg: 'none', typ: 'JWT' }))}.${payload}.`;
    const me = await request(app).get('/api/secure/auth/me').set('Authorization', `Bearer ${unsigned}`);
    expect(me.status).toBe(401);
  });

  it('🔒 seguro: o papel vem do banco, não do token', async () => {
    const me = await request(app).get('/api/secure/auth/me').set('Authorization', `Bearer ${await tokenFor('secure')}`);
    expect(me.body.role).toBe('user');
  });
});

// ───────────────────────────────────────────────────────────────────────────────
describe('Fluxo seguro: cadastro, política de senha e sessão', () => {
  it('recusa senha curta, senha comum e campos extras (mass assignment)', async () => {
    const reg = (body: object) => request(app).post('/api/secure/auth/register').send(body);
    expect((await reg({ email: 'x@exemplo.com', password: 'curta' })).status).toBe(400);
    const common = await reg({ email: 'x@exemplo.com', password: 'qwertyuiop12' });
    expect(common.status).toBe(400);
    expect(common.body.message).toMatch(/muito comum/);
    expect((await reg({ email: 'x@exemplo.com', password: 'uma-senha-forte-42', role: 'admin' })).status).toBe(400);
  });

  it('normaliza o e-mail e recusa duplicado', async () => {
    const reg = (email: string) =>
      request(app).post('/api/secure/auth/register').send({ email, password: 'uma-senha-forte-42' });
    expect((await reg('  Pessoa@Exemplo.com ')).body.email).toBe('pessoa@exemplo.com');
    expect((await reg('pessoa@exemplo.com')).status).toBe(409);
  });

  it('login devolve access token e grava o refresh token em cookie httpOnly', async () => {
    await request(app).post('/api/secure/auth/register').send({ email: 'c@exemplo.com', password: 'uma-senha-forte-42' });
    const res = await login('secure', 'c@exemplo.com', 'uma-senha-forte-42');
    expect(res.status).toBe(200);
    expect(res.body.accessToken).toBeTypeOf('string');
    const cookie = String(res.headers['set-cookie']);
    expect(cookie).toMatch(/securelab_rt=/);
    expect(cookie).toMatch(/HttpOnly/);
    expect(cookie).toMatch(/SameSite=Strict/);
    expect(cookie).toMatch(/Path=\/api\/secure\/auth/);
  });

  it('refresh rotaciona o token; reusar o antigo derruba a sessão inteira', async () => {
    await request(app).post('/api/secure/auth/register').send({ email: 'd@exemplo.com', password: 'uma-senha-forte-42' });
    const victim = request.agent(app); // o navegador da vítima, que guarda cookies
    const loginRes = await victim
      .post('/api/secure/auth/login')
      .send({ email: 'd@exemplo.com', password: 'uma-senha-forte-42' });

    // um atacante copia o refresh token (ex.: de um backup ou de um proxy)
    const stolenCookie = String(loginRes.headers['set-cookie']).split(';')[0]!;

    // a vítima renova normalmente: recebe um token novo e o antigo é revogado
    expect((await victim.post('/api/secure/auth/refresh')).status).toBe(200);

    // o atacante tenta usar o token roubado, que já foi usado → reuso detectado
    const replay = await request(app).post('/api/secure/auth/refresh').set('Cookie', stolenCookie);
    expect(replay.status).toBe(401);
    expect(await eventTypes()).toContain('refresh_token_reuse');

    // a família inteira foi revogada: até o token novo da vítima para de valer (precisa logar de novo)
    expect((await victim.post('/api/secure/auth/refresh')).status).toBe(401);
  });

  it('logout revoga a sessão', async () => {
    await request(app).post('/api/secure/auth/register').send({ email: 'e@exemplo.com', password: 'uma-senha-forte-42' });
    const agent = request.agent(app);
    await agent.post('/api/secure/auth/login').send({ email: 'e@exemplo.com', password: 'uma-senha-forte-42' });
    expect((await agent.post('/api/secure/auth/logout')).status).toBe(204);
    expect((await agent.post('/api/secure/auth/refresh')).status).toBe(401);
  });

  it('/me exige token', async () => {
    expect((await request(app).get('/api/secure/auth/me')).status).toBe(401);
    expect((await request(app).get('/api/secure/auth/me').set('Authorization', 'Bearer lixo')).status).toBe(401);
  });
});
