import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { buildApp } from '../src/app.js';

const app = buildApp();

describe('estrutura do lab', () => {
  it('responde ao health check', async () => {
    const res = await request(app).get('/api/health');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ status: 'ok' });
  });

  it('lista os módulos com o status de cada um', async () => {
    const res = await request(app).get('/api/modules');
    expect(res.status).toBe(200);
    const status = Object.fromEntries(res.body.modules.map((m: { id: string; status: string }) => [m.id, m.status]));
    expect(status).toEqual({ auth: 'ready', vault: 'ready', admin: 'ready', monitor: 'ready', oauth: 'ready' });
  });

  it.each(['auth', 'vault', 'admin', 'monitor', 'oauth'])('monta o módulo %s nos dois modos', async (id) => {
    for (const mode of ['vuln', 'secure']) {
      const res = await request(app).get(`/api/${mode}/${id}/me-nao-existe`);
      expect([401, 404]).toContain(res.status);
      expect(res.headers['x-lab-mode']).toBe(mode);
    }
  });

  it('devolve 404 em JSON para rota desconhecida', async () => {
    const res = await request(app).get('/api/nao-existe');
    expect(res.status).toBe(404);
    expect(res.body.error).toBe('not_found');
  });

  it('rejeita JSON malformado sem vazar detalhes internos', async () => {
    const res = await request(app)
      .post('/api/secure/auth/login')
      .set('Content-Type', 'application/json')
      .send('{"email":');
    expect(res.status).toBe(400);
    expect(res.body).toEqual({ error: 'invalid_json', message: 'Corpo JSON inválido' });
  });
});

describe('headers de segurança (primeira diferença vulnerável × seguro)', () => {
  it('modo seguro envia os headers do helmet', async () => {
    const res = await request(app).get('/api/secure/vault/items');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['content-security-policy']).toBeDefined();
    expect(res.headers['x-powered-by']).toBeUndefined();
  });

  it('modo vulnerável não envia os headers e expõe o X-Powered-By', async () => {
    const res = await request(app).get('/api/vuln/vault/items');
    expect(res.headers['x-content-type-options']).toBeUndefined();
    expect(res.headers['content-security-policy']).toBeUndefined();
    expect(res.headers['x-powered-by']).toBe('Express');
  });
});
