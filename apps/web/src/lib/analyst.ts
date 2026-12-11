import { call } from './api';
import type { Session, SessionUser } from './session';

/**
 * Conta de demonstração da Central de monitoramento (papel manager, que pode ler eventos).
 * A senha é pública de propósito: é a mesma de apps/api/src/db/seed-lab.ts.
 */
export const ANALYST = { email: 'analista@securelab.dev', password: 'analista-do-lab-2026' };

/** Entra como analista no modo seguro (só ele precisa de login para ver os eventos). */
export async function loginAnalyst(): Promise<Session> {
  const res = await call<{ accessToken?: string; user?: SessionUser; message?: string }>('secure', '/auth/login', {
    body: ANALYST,
  });
  if (!res.body.accessToken || !res.body.user) {
    throw new Error(res.body.message ?? `não foi possível entrar como analista (${res.status})`);
  }
  return { token: res.body.accessToken, user: res.body.user };
}
