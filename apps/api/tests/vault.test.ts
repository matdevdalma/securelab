import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createMemoryLab, type MemoryLab } from '../scripts/memory-lab.js';
import { LAB_ACCOUNTS, VICTIM_VAULT } from '../src/db/seed-lab.js';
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

async function victimItemIds(mode: 'vuln' | 'secure'): Promise<number[]> {
  const { rows } = await lab.db[mode].query<{ id: number }>(
    'SELECT v.id FROM vault_items v JOIN users u ON u.id = v.user_id WHERE u.email = $1 ORDER BY v.id',
    [LAB_ACCOUNTS.victim.email],
  );
  return rows.map((r) => r.id);
}

async function eventTypes(): Promise<string[]> {
  const { rows } = await lab.db.secure.query<{ type: string }>('SELECT type FROM security_events ORDER BY id');
  return rows.map((r) => r.type);
}

describe('Cofre: uso normal', () => {
  it.each(['vuln', 'secure'] as const)('%s: o dono cria, lista, abre e apaga os próprios itens', async (mode) => {
    const me = await newUser(app, mode);
    const created = await request(app)
      .post(`/api/${mode}/vault/items`)
      .set(me.auth)
      .send({ label: 'Netflix', secret: 'minha-senha-de-streaming' });
    expect(created.status).toBe(201);

    const list = await request(app).get(`/api/${mode}/vault/items`).set(me.auth);
    expect(list.body).toEqual([{ id: created.body.id, label: 'Netflix' }]);

    const item = await request(app).get(`/api/${mode}/vault/items/${created.body.id}`).set(me.auth);
    expect(item.body.secret).toBe('minha-senha-de-streaming');

    expect((await request(app).delete(`/api/${mode}/vault/items/${created.body.id}`).set(me.auth)).status).toBe(204);
  });

  it.each(['vuln', 'secure'] as const)('%s: exige login', async (mode) => {
    expect((await request(app).get(`/api/${mode}/vault/items`)).status).toBe(401);
  });
});

// ───────────────────────────────────────────────────────────────────────────────
describe('Ataque: IDOR (ler o cofre de outra pessoa)', () => {
  it('🔓 vulnerável: trocando o id na URL, o atacante lê o segredo da vítima', async () => {
    const attacker = await newUser(app, 'vuln');
    const [victimItem] = await victimItemIds('vuln');

    const res = await request(app).get(`/api/vuln/vault/items/${victimItem}`).set(attacker.auth);
    expect(res.status).toBe(200);
    expect(res.body.secret).toBe(VICTIM_VAULT[0].secret);
    expect(await eventTypes()).toContain('idor_read');
  });

  it('🔓 vulnerável: e também consegue apagar o item da vítima', async () => {
    const attacker = await newUser(app, 'vuln');
    const [victimItem] = await victimItemIds('vuln');
    expect((await request(app).delete(`/api/vuln/vault/items/${victimItem}`).set(attacker.auth)).status).toBe(204);
    expect(await victimItemIds('vuln')).toHaveLength(VICTIM_VAULT.length - 1);
  });

  it('🔒 seguro: o item de outra pessoa responde 404, igual a um id inexistente', async () => {
    const attacker = await newUser(app, 'secure');
    const [victimItem] = await victimItemIds('secure');

    const other = await request(app).get(`/api/secure/vault/items/${victimItem}`).set(attacker.auth);
    const missing = await request(app).get('/api/secure/vault/items/99999').set(attacker.auth);
    expect(other.status).toBe(404);
    expect(other.body).toEqual(missing.body);
    expect(await eventTypes()).toContain('idor_attempt');
  });

  it('🔒 seguro: não consegue apagar o item da vítima', async () => {
    const attacker = await newUser(app, 'secure');
    const [victimItem] = await victimItemIds('secure');
    expect((await request(app).delete(`/api/secure/vault/items/${victimItem}`).set(attacker.auth)).status).toBe(404);
    expect(await victimItemIds('secure')).toHaveLength(VICTIM_VAULT.length);
  });

  it('🔒 seguro: a própria vítima continua abrindo os seus itens', async () => {
    const victim = await login(app, 'secure', LAB_ACCOUNTS.victim.email, LAB_ACCOUNTS.victim.password);
    const [itemId] = await victimItemIds('secure');
    const res = await request(app).get(`/api/secure/vault/items/${itemId}`).set(victim.auth);
    expect(res.body.secret).toBe(VICTIM_VAULT[0].secret);
  });
});

// ───────────────────────────────────────────────────────────────────────────────
describe('Ataque: segredos em texto puro (banco vazado)', () => {
  async function storedSecrets(mode: 'vuln' | 'secure') {
    const { rows } = await lab.db[mode].query<{ secret: string }>('SELECT secret FROM vault_items ORDER BY id');
    return rows.map((r) => r.secret);
  }

  it('🔓 vulnerável: quem lê o banco lê as senhas', async () => {
    expect(await storedSecrets('vuln')).toEqual(VICTIM_VAULT.map((i) => i.secret));
  });

  it('🔒 seguro: no banco só existe texto cifrado (AES-256-GCM)', async () => {
    for (const stored of await storedSecrets('secure')) {
      expect(stored).toMatch(/^v1:/);
      for (const item of VICTIM_VAULT) expect(stored).not.toContain(item.secret);
    }
  });

  it('🔒 seguro: o mesmo segredo cifrado duas vezes gera textos diferentes (IV aleatório)', async () => {
    const me = await newUser(app, 'secure');
    for (const label of ['A', 'B']) {
      await request(app).post('/api/secure/vault/items').set(me.auth).send({ label, secret: 'igual' });
    }
    const { rows } = await lab.db.secure.query<{ secret: string }>(
      'SELECT secret FROM vault_items WHERE user_id = $1',
      [me.id],
    );
    expect(rows[0]!.secret).not.toBe(rows[1]!.secret);
  });

  it('🔒 seguro: copiar o texto cifrado da vítima para a conta do atacante não decifra (AAD)', async () => {
    const attacker = await newUser(app, 'secure');
    const created = await request(app)
      .post('/api/secure/vault/items')
      .set(attacker.auth)
      .send({ label: 'roubado', secret: 'qualquer' });

    // o atacante, com acesso de escrita ao banco, cola o texto cifrado da vítima no próprio item
    await lab.db.secure.query(
      `UPDATE vault_items SET secret = (SELECT secret FROM vault_items WHERE id = $2) WHERE id = $1`,
      [created.body.id, (await victimItemIds('secure'))[0]],
    );

    const res = await request(app).get(`/api/secure/vault/items/${created.body.id}`).set(attacker.auth);
    expect(res.status).toBe(422);
    expect(JSON.stringify(res.body)).not.toContain(VICTIM_VAULT[0].secret);
    expect(await eventTypes()).toContain('vault_tampering');
  });
});

// ───────────────────────────────────────────────────────────────────────────────
describe('Ataque: XSS armazenado no nome do item', () => {
  const payload = '<img src=x onerror="alert(document.cookie)">';

  it('🔓 vulnerável: o HTML é guardado e devolvido como veio', async () => {
    const me = await newUser(app, 'vuln');
    await request(app).post('/api/vuln/vault/items').set(me.auth).send({ label: payload, secret: 'x' });
    const list = await request(app).get('/api/vuln/vault/items').set(me.auth);
    expect(list.body[0].label).toBe(payload);
    expect(await eventTypes()).toContain('xss_payload_stored');
  });

  it('🔒 seguro: nome com < ou > é recusado (a defesa principal fica no front-end)', async () => {
    const me = await newUser(app, 'secure');
    const res = await request(app).post('/api/secure/vault/items').set(me.auth).send({ label: payload, secret: 'x' });
    expect(res.status).toBe(400);
  });

  it('🔒 seguro: campos extras são recusados (ex.: tentar gravar no cofre de outro user_id)', async () => {
    const me = await newUser(app, 'secure');
    const res = await request(app)
      .post('/api/secure/vault/items')
      .set(me.auth)
      .send({ label: 'ok', secret: 'x', user_id: 1 });
    expect(res.status).toBe(400);
  });
});
