import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createMemoryLab, type MemoryLab } from '../scripts/memory-lab.js';
import { LAB_ACCOUNTS } from '../src/db/seed-lab.js';
import { WEAK_JWT_SECRET } from '../src/lib/weak-crypto.js';
import { forgeToken, login, newUser } from './helpers.js';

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

async function roleInDb(mode: 'vuln' | 'secure', id: number): Promise<string | undefined> {
  const { rows } = await lab.db[mode].query<{ role: string }>('SELECT role FROM users WHERE id = $1', [id]);
  return rows[0]?.role;
}

async function eventTypes(): Promise<string[]> {
  const { rows } = await lab.db.secure.query<{ type: string }>('SELECT type FROM security_events ORDER BY id');
  return rows.map((r) => r.type);
}

const loginAdmin = (mode: 'vuln' | 'secure') =>
  login(app, mode, LAB_ACCOUNTS.admin.email, LAB_ACCOUNTS.admin.password);

// ───────────────────────────────────────────────────────────────────────────────
describe('Ataque: mass assignment no perfil', () => {
  it('🔓 vulnerável: mandar "role":"admin" junto com o nome promove a conta', async () => {
    const attacker = await newUser(app, 'vuln');
    const res = await request(app)
      .patch('/api/vuln/admin/profile')
      .set(attacker.auth)
      .send({ display_name: 'Inocente', role: 'admin' });
    expect(res.status).toBe(200);
    expect(await roleInDb('vuln', attacker.id)).toBe('admin');
    expect(await eventTypes()).toContain('mass_assignment');
  });

  it('🔒 seguro: o campo extra é recusado e o papel não muda', async () => {
    const attacker = await newUser(app, 'secure');
    const res = await request(app)
      .patch('/api/secure/admin/profile')
      .set(attacker.auth)
      .send({ display_name: 'Inocente', role: 'admin' });
    expect(res.status).toBe(400);
    expect(await roleInDb('secure', attacker.id)).toBe('user');
    expect(await eventTypes()).toContain('mass_assignment');
  });

  it('🔒 seguro: editar só o nome funciona', async () => {
    const me = await newUser(app, 'secure');
    const res = await request(app).patch('/api/secure/admin/profile').set(me.auth).send({ display_name: '  Ana  ' });
    expect(res.body).toMatchObject({ display_name: 'Ana', role: 'user' });
  });
});

// ───────────────────────────────────────────────────────────────────────────────
describe('Ataque: rota de admin sem checagem de permissão', () => {
  it('🔓 vulnerável: uma conta comum se promove a admin', async () => {
    const attacker = await newUser(app, 'vuln');
    const res = await request(app)
      .post(`/api/vuln/admin/users/${attacker.id}/role`)
      .set(attacker.auth)
      .send({ role: 'admin' });
    expect(res.status).toBe(200);
    expect(await roleInDb('vuln', attacker.id)).toBe('admin');
    expect(await eventTypes()).toContain('missing_authorization');
  });

  it('🔒 seguro: conta comum recebe 403', async () => {
    const attacker = await newUser(app, 'secure');
    const res = await request(app)
      .post(`/api/secure/admin/users/${attacker.id}/role`)
      .set(attacker.auth)
      .send({ role: 'admin' });
    expect(res.status).toBe(403);
    expect(await roleInDb('secure', attacker.id)).toBe('user');
    expect(await eventTypes()).toContain('access_denied');
  });

  it('🔒 seguro: admin muda o papel de outra conta e a ação vai para a auditoria', async () => {
    const admin = await loginAdmin('secure');
    const target = await newUser(app, 'secure');
    const res = await request(app)
      .post(`/api/secure/admin/users/${target.id}/role`)
      .set(admin.auth)
      .send({ role: 'manager' });
    expect(res.status).toBe(200);
    expect(await roleInDb('secure', target.id)).toBe('manager');

    const audit = await request(app).get('/api/secure/admin/audit').set(admin.auth);
    expect(audit.body[0]).toMatchObject({
      action: 'user.role_changed',
      target_id: target.id,
      actor_email: LAB_ACCOUNTS.admin.email,
      detail: { from: 'user', to: 'manager' },
    });
  });

  it('🔒 seguro: admin não pode mudar o próprio papel', async () => {
    const admin = await loginAdmin('secure');
    const res = await request(app)
      .post(`/api/secure/admin/users/${admin.id}/role`)
      .set(admin.auth)
      .send({ role: 'user' });
    expect(res.status).toBe(400);
  });

  it('🔒 seguro: papel inválido é recusado', async () => {
    const admin = await loginAdmin('secure');
    const target = await newUser(app, 'secure');
    const res = await request(app)
      .post(`/api/secure/admin/users/${target.id}/role`)
      .set(admin.auth)
      .send({ role: 'superadmin' });
    expect(res.status).toBe(400);
  });
});

// ───────────────────────────────────────────────────────────────────────────────
describe('Ataque: papel forjado no token', () => {
  it('🔓 vulnerável: token reassinado com "secret" e role=admin lista todos os usuários', async () => {
    const attacker = await newUser(app, 'vuln');
    const forged = forgeToken(attacker.token, WEAK_JWT_SECRET, { role: 'admin' });
    const res = await request(app).get('/api/vuln/admin/users').set('Authorization', `Bearer ${forged}`);
    expect(res.status).toBe(200);
    expect(res.body.map((u: { email: string }) => u.email)).toContain(LAB_ACCOUNTS.victim.email);
    expect(await eventTypes()).toContain('jwt_forged_role');
  });

  it('🔒 seguro: token forjado é recusado na assinatura', async () => {
    const attacker = await newUser(app, 'secure');
    const forged = forgeToken(attacker.token, WEAK_JWT_SECRET, { role: 'admin' });
    expect((await request(app).get('/api/secure/admin/users').set('Authorization', `Bearer ${forged}`)).status).toBe(
      401,
    );
  });

  it('🔒 seguro: o papel vem do banco: promover ou rebaixar vale na próxima requisição', async () => {
    const me = await newUser(app, 'secure');
    expect((await request(app).get('/api/secure/admin/users').set(me.auth)).status).toBe(403);

    await lab.db.secure.query("UPDATE users SET role = 'manager' WHERE id = $1", [me.id]);
    expect((await request(app).get('/api/secure/admin/users').set(me.auth)).status).toBe(200); // mesmo token

    await lab.db.secure.query("UPDATE users SET role = 'user' WHERE id = $1", [me.id]);
    expect((await request(app).get('/api/secure/admin/users').set(me.auth)).status).toBe(403);
  });
});

// ───────────────────────────────────────────────────────────────────────────────
describe('RBAC e auditoria (modo seguro)', () => {
  it('manager pode listar usuários, mas não mudar papéis nem ver a auditoria', async () => {
    const manager = await newUser(app, 'secure');
    await lab.db.secure.query("UPDATE users SET role = 'manager' WHERE id = $1", [manager.id]);

    expect((await request(app).get('/api/secure/admin/users').set(manager.auth)).status).toBe(200);
    expect(
      (await request(app).post('/api/secure/admin/users/1/role').set(manager.auth).send({ role: 'user' })).status,
    ).toBe(403);
    expect((await request(app).get('/api/secure/admin/audit').set(manager.auth)).status).toBe(403);
  });

  it('o log de auditoria não pode ser alterado nem apagado, nem pela própria app', async () => {
    const admin = await loginAdmin('secure');
    await request(app).get('/api/secure/admin/users').set(admin.auth);

    await expect(lab.db.secure.query("UPDATE audit_log SET action = 'nada'")).rejects.toThrow(/somente inserção/);
    await expect(lab.db.secure.query('DELETE FROM audit_log')).rejects.toThrow(/somente inserção/);
  });
});
