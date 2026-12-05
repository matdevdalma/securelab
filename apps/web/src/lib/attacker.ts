import { call } from './api';
import type { LabMode } from './lab-mode';

export interface Attacker {
  id: number;
  email: string;
  token: string;
}

/**
 * Cria uma conta comum nova e faz login: o ponto de partida da maioria dos ataques,
 * que começam com "sou um usuário qualquer, o que mais consigo fazer?".
 */
export async function newAttacker(mode: LabMode, log?: (line: string) => void): Promise<Attacker> {
  const email = `atacante-${crypto.randomUUID().slice(0, 8)}@exemplo.com`;
  const password = crypto.randomUUID();
  await call(mode, '/auth/register', { body: { email, password } });
  const res = await call<{ accessToken?: string; user?: { id: number }; message?: string }>(mode, '/auth/login', {
    body: { email, password },
  });
  if (!res.body.accessToken || !res.body.user) {
    throw new Error(res.body.message ?? `não foi possível criar a conta do atacante (${res.status})`);
  }
  log?.(`conta comum criada para o ataque: ${email} (id ${res.body.user.id})`);
  return { id: res.body.user.id, email, token: res.body.accessToken };
}
