import type { Request, Response } from 'express';
import { env } from '../../config/env.js';
import type { Db } from '../../db/types.js';
import type { LabMode } from '../../lib/lab-mode.js';
import { callbackUri, type LabIdAccount, type LabIdProvider, OAuthError } from '../../provider/labid.js';

export interface LabUser {
  id: number;
  email: string;
  role: string;
}

/** Parâmetros que levam o navegador à tela do provedor. Cada versão acrescenta (ou não) state e PKCE. */
export function authorizeUrl(mode: LabMode, extra: Record<string, string> = {}): string {
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: `securelab-${mode}`,
    redirect_uri: callbackUri(mode),
    scope: 'openid email',
    ...extra,
  });
  // A tela do LabID é uma página do próprio site (#/labid); num provedor real, outro domínio.
  return `${env.PUBLIC_URL}/#/labid?${params}`;
}

/**
 * O que o servidor do app faz no callback: troca o código pelo token e pergunta ao provedor quem é a pessoa.
 * (Num provedor real, seriam dois fetch para https://provedor/token e /userinfo.)
 */
export async function identify(
  labid: LabIdProvider,
  req: Request,
  mode: LabMode,
  code: string,
  codeVerifier?: string,
): Promise<LabIdAccount> {
  const token = await labid.exchange(req, {
    grant_type: 'authorization_code',
    code,
    client_id: `securelab-${mode}`,
    redirect_uri: callbackUri(mode),
    code_verifier: codeVerifier,
  });
  const account = labid.userinfo(token.access_token);
  if (!account) throw new OAuthError('invalid_token', 'O provedor não devolveu a identidade', 401);
  return account;
}

/**
 * Acha a conta do lab com o e-mail do provedor, ou cria uma.
 * passwordHash: valor que nunca bate com senha nenhuma; quem entra pelo LabID não tem senha local.
 */
export async function findOrCreateUser(db: Db, account: LabIdAccount, passwordHash: string): Promise<LabUser> {
  const { rows } = await db.query<LabUser>(
    `INSERT INTO users (email, password_hash, display_name) VALUES ($1, $2, $3)
     ON CONFLICT (email) DO UPDATE SET display_name = COALESCE(users.display_name, EXCLUDED.display_name)
     RETURNING id, email, role`,
    [account.email, passwordHash, account.name],
  );
  return rows[0]!;
}

/** O callback é aberto pelo navegador (redireciona de volta ao site) ou por scripts/testes (JSON). */
export function wantsJson(req: Request): boolean {
  return req.accepts(['html', 'json']) === 'json';
}

export function fail(req: Request, res: Response, status: number, error: string, message: string): void {
  if (wantsJson(req)) {
    res.status(status).json({ error, message });
    return;
  }
  res.redirect(303, `${env.PUBLIC_URL}/#/oauth?${new URLSearchParams({ error, message })}`);
}

export const queryText = (v: unknown) => (typeof v === 'string' && v.length > 0 && v.length <= 512 ? v : undefined);
