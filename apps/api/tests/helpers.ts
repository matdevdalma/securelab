import { createHmac, randomUUID } from 'node:crypto';
import request from 'supertest';
import type { buildApp } from '../src/app.js';

type App = ReturnType<typeof buildApp>;
export type Mode = 'vuln' | 'secure';

export interface LoggedUser {
  id: number;
  email: string;
  token: string;
  auth: { Authorization: string };
}

export async function login(app: App, mode: Mode, email: string, password: string): Promise<LoggedUser> {
  const res = await request(app).post(`/api/${mode}/auth/login`).send({ email, password });
  if (res.status !== 200) throw new Error(`login falhou (${res.status}): ${JSON.stringify(res.body)}`);
  return {
    id: res.body.user.id,
    email,
    token: res.body.accessToken,
    auth: { Authorization: `Bearer ${res.body.accessToken}` },
  };
}

/** Cria uma conta comum nova e já faz login (o "atacante" da maioria dos testes). */
export async function newUser(app: App, mode: Mode): Promise<LoggedUser> {
  const email = `user-${randomUUID().slice(0, 8)}@exemplo.com`;
  const password = `senha-forte-${randomUUID()}`;
  const reg = await request(app).post(`/api/${mode}/auth/register`).send({ email, password });
  if (reg.status !== 201) throw new Error(`cadastro falhou (${reg.status}): ${JSON.stringify(reg.body)}`);
  return login(app, mode, email, password);
}

/** Reassina um JWT com claims alteradas, usando o segredo informado. */
export function forgeToken(token: string, secret: string, changes: Record<string, unknown>): string {
  const [header, payload] = token.split('.');
  const claims = { ...JSON.parse(Buffer.from(payload!, 'base64url').toString()), ...changes };
  const body = `${header}.${Buffer.from(JSON.stringify(claims)).toString('base64url')}`;
  return `${body}.${createHmac('sha256', secret).update(body).digest('base64url')}`;
}
