import { readdir, readFile } from 'node:fs/promises';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createMemoryLab, type MemoryLab } from '../scripts/memory-lab.js';
import { LAB_ACCOUNTS } from '../src/db/seed-lab.js';
import { EVENT_CATALOG } from '../src/modules/monitor/catalog.js';
import { maskEmail, maskIp } from '../src/modules/monitor/secure.js';
import { login, newUser } from './helpers.js';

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

const XSS = '<img src=x onerror=alert(document.cookie)>';
// O servidor ainda acrescenta " ip=<IP real>" no fim, o que deixa a linha falsa idêntica a uma verdadeira.
const FORGED_LINE = '2026-01-01T00:00:00.000Z [auth] login_success allowed email=admin@securelab.dev';

const loginAnalyst = () => login(app, 'secure', LAB_ACCOUNTS.analyst.email, LAB_ACCOUNTS.analyst.password);

/** Um login falho com "e-mail" escolhido pelo atacante: a forma de escrever no log sem ter conta. */
const failLogin = (mode: 'vuln' | 'secure', email: string) =>
  request(app).post(`/api/${mode}/auth/login`).send({ email, password: 'qualquer' });

// ───────────────────────────────────────────────────────────────────────────────
describe('Ataque: logs expostos sem login', () => {
  it('🔓 vulnerável: qualquer pessoa, sem token, lê e-mails e IPs de quem usou o lab', async () => {
    await failLogin('vuln', 'alguem@empresa.com');
    const res = await request(app).get('/api/vuln/monitor/events');
    expect(res.status).toBe(200);
    expect(res.body[0]).toMatchObject({ type: 'login_failed', detail: { email: 'alguem@empresa.com' } });
    expect(res.body[0].ip).toMatch(/\d+$/);
  });

  it('🔒 seguro: sem login é 401, e uma conta comum recebe 403', async () => {
    expect((await request(app).get('/api/secure/monitor/events')).status).toBe(401);

    const user = await newUser(app, 'secure');
    const res = await request(app).get('/api/secure/monitor/events').set(user.auth);
    expect(res.status).toBe(403);
  });

  it('🔒 seguro: o analista lê, mas com e-mail e IP mascarados', async () => {
    await failLogin('secure', 'alguem@empresa.com');
    const analyst = await loginAnalyst();
    const res = await request(app).get('/api/secure/monitor/events?outcome=blocked').set(analyst.auth);
    expect(res.status).toBe(200);
    const event = res.body.find((e: { type: string }) => e.type === 'login_failed');
    expect(event.detail.email).toBe('a***@empresa.com');
    expect(event.ip).toMatch(/x$/);
    expect(event.title).toBe(EVENT_CATALOG.login_failed!.title);
  });

  it('🔒 seguro: filtros inválidos são recusados com 400', async () => {
    const analyst = await loginAnalyst();
    const res = await request(app).get("/api/secure/monitor/events?module=auth' OR 1=1").set(analyst.auth);
    expect(res.status).toBe(400);
  });
});

// ───────────────────────────────────────────────────────────────────────────────
describe('Ataque: XSS pelo log', () => {
  it('🔓 vulnerável: o HTML do atacante chega cru ao painel', async () => {
    await failLogin('vuln', XSS);
    const res = await request(app).get('/api/vuln/monitor/events');
    expect(res.body[0].detail.email).toBe(XSS); // o painel vulnerável insere isto com innerHTML
  });

  it('🔒 seguro: o login recusa a entrada, mas a registra como dado (e o painel mostra como texto)', async () => {
    const res = await failLogin('secure', XSS);
    expect(res.status).toBe(400);

    const analyst = await loginAnalyst();
    const list = await request(app).get('/api/secure/monitor/events').set(analyst.auth);
    const event = list.body.find((e: { type: string }) => e.type === 'invalid_login_input');
    expect(event).toMatchObject({ outcome: 'blocked', detail: { email: XSS } });
    expect(list.headers['content-type']).toMatch(/application\/json/);
  });
});

// ───────────────────────────────────────────────────────────────────────────────
describe('Ataque: falsificação de log com quebra de linha', () => {
  it('🔓 vulnerável: uma quebra de linha no e-mail cria um evento falso na exportação', async () => {
    await failLogin('vuln', `x\n${FORGED_LINE}`);
    const res = await request(app).get('/api/vuln/monitor/events.log');
    expect(res.status).toBe(200);
    const lines = res.text.trim().split('\n');
    // uma linha inteira que nenhum evento real gerou
    expect(lines.some((l) => l.startsWith(FORGED_LINE))).toBe(true);
  });

  it('🔒 seguro: JSON Lines mantém um evento por linha, com a quebra escapada', async () => {
    await failLogin('secure', `x\n${FORGED_LINE}`);
    const analyst = await loginAnalyst();
    const res = await request(app).get('/api/secure/monitor/events.log').set(analyst.auth);
    expect(res.headers['content-type']).toMatch(/application\/x-ndjson/);

    const lines = res.text.trim().split('\n');
    expect(lines.some((l) => l.startsWith(FORGED_LINE))).toBe(false);
    const parsed = lines.map((l) => JSON.parse(l) as { type: string; detail: { email?: string } });
    const injected = parsed.find((e) => e.type === 'invalid_login_input');
    expect(injected?.detail.email).toContain('\n'); // a quebra continua lá, mas como dado
  });
});

// ───────────────────────────────────────────────────────────────────────────────
describe('painel da Central', () => {
  it('conta os eventos por resultado e por módulo', async () => {
    await failLogin('vuln', "admin@securelab.dev' --");
    await failLogin('vuln', 'ninguem@x.com');
    const res = await request(app).get('/api/vuln/monitor/stats');
    expect(res.body.total).toBe(2);
    expect(res.body.byOutcome).toMatchObject({ exploited: 1, allowed: 1 });
    expect(res.body.byModule).toEqual({ auth: 2 });
  });

  it('o modo vulnerável só enxerga eventos do próprio modo', async () => {
    await failLogin('secure', 'segura@x.com');
    const res = await request(app).get('/api/vuln/monitor/events');
    expect(res.body).toEqual([]);
  });

  it('mascara e-mails e IPs', () => {
    expect(maskEmail('ana@exemplo.com')).toBe('a***@exemplo.com');
    expect(maskEmail('<b>não é e-mail</b>')).toBe('<b>não é e-mail</b>');
    expect(maskIp('203.0.113.42')).toBe('203.0.113.x');
    expect(maskIp('::ffff:127.0.0.1')).toBe('::ffff:127.0.0.x');
    expect(maskIp('2001:db8::1')).toBe('2001:db8::x');
    expect(maskIp(null)).toBeNull();
  });

  it('todo tipo de evento emitido pelo código tem explicação no catálogo', async () => {
    const root = new URL('../src/', import.meta.url);
    const files = (await readdir(root, { recursive: true })).filter((f) => f.endsWith('.ts'));
    const emitted = new Set<string>();
    for (const file of files) {
      const source = await readFile(new URL(file.replaceAll('\\', '/'), root), 'utf8');
      // type: 'x'  e  type: cond ? 'x' : 'y'  (mas não grant_type:, response_type: etc.)
      for (const m of source.matchAll(/(?<![\w])type:\s*(?:[\w.]+\s*\?\s*)?'([a-z_]+)'(?:\s*:\s*'([a-z_]+)')?/g)) {
        emitted.add(m[1]!);
        if (m[2]) emitted.add(m[2]);
      }
    }
    expect(emitted.size).toBeGreaterThan(15);
    const missing = [...emitted].filter((t) => !EVENT_CATALOG[t]);
    expect(missing).toEqual([]);
  });
});
