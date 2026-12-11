// LabID: um provedor de identidade de mentira, no papel do Google ou do GitHub.
// Assim o login social roda sem conta, sem chave e dentro do CI.
//
// O provedor em si segue as regras (RFC 6749 + PKCE do RFC 7636): código de uso único,
// válido por 1 minuto, preso ao cliente e ao redirect_uri. As falhas do módulo OAuth estão
// no CLIENTE (o SecureLab) e no CADASTRO que cada cliente fez aqui (ver OAUTH_CLIENTS).
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import type { Request } from 'express';
import { env } from '../config/env.js';
import type { Db } from '../db/types.js';
import type { LabMode } from '../lib/lab-mode.js';
import { createEventRecorder, type EventRecorder } from '../lib/security-events.js';

/** As pessoas que "têm conta no LabID". Na vida real, seria quem já está logado no Google. */
export const LABID_ACCOUNTS = {
  ana: { sub: 'labid-1001', email: 'ana@labid.dev', name: 'Ana (vítima)' },
  atacante: { sub: 'labid-6666', email: 'atacante@labid.dev', name: 'Atacante' },
} as const;

export type LabIdAccountId = keyof typeof LABID_ACCOUNTS;
export type LabIdAccount = (typeof LABID_ACCOUNTS)[LabIdAccountId];

export const callbackUri = (mode: LabMode) => `${env.PUBLIC_URL}/api/${mode}/oauth/callback`;

interface OAuthClient {
  id: string;
  name: string;
  mode: LabMode;
  /** 'exact' = igual ao cadastrado; 'loose' = passou só pela regra frouxa; false = recusado. */
  checkRedirect: (uri: string) => 'exact' | 'loose' | false;
  requirePkce: boolean;
}

/**
 * Como cada versão do SecureLab se cadastrou no provedor.
 * Os dois são clientes públicos (sem client_secret), como um app mobile ou SPA:
 * por isso, sem PKCE, um código roubado vale tanto quanto um código legítimo.
 */
export const OAUTH_CLIENTS: Record<string, OAuthClient> = {
  'securelab-vuln': {
    id: 'securelab-vuln',
    name: 'SecureLab (vulnerável)',
    mode: 'vuln',
    // ❌ cadastro frouxo: "qualquer endereço que comece com o do site".
    //    http://localhost:5173@atacante.dev/ começa assim, mas o host é atacante.dev.
    checkRedirect: (uri) => (uri === callbackUri('vuln') ? 'exact' : uri.startsWith(env.PUBLIC_URL) ? 'loose' : false),
    requirePkce: false,
  },
  'securelab-secure': {
    id: 'securelab-secure',
    name: 'SecureLab (seguro)',
    mode: 'secure',
    // ✅ comparação exata com o único endereço cadastrado
    checkRedirect: (uri) => (uri === callbackUri('secure') ? 'exact' : false),
    requirePkce: true,
  },
};

export class OAuthError extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly status = 400,
  ) {
    super(message);
  }
}

export interface AuthorizeInput {
  client_id: string;
  redirect_uri: string;
  state?: string;
  code_challenge?: string;
  code_challenge_method?: string;
  account: string;
}

export interface TokenInput {
  grant_type?: string;
  code?: string;
  client_id?: string;
  redirect_uri?: string;
  code_verifier?: string;
}

interface IssuedCode {
  clientId: string;
  redirectUri: string;
  account: LabIdAccountId;
  challenge?: string;
  expiresAt: number;
  used: boolean;
}

const CODE_TTL_MS = 60_000;
const TOKEN_TTL_MS = 10 * 60_000;

const s256 = (verifier: string) => createHash('sha256').update(verifier).digest('base64url');

function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

export interface LabIdProvider {
  /** O "Autorizar" da tela de consentimento: devolve para onde o navegador deve ir, com o código. */
  authorize(req: Request, input: AuthorizeInput): Promise<{ redirect: string }>;
  /** Troca o código pelo access token (o que o servidor do app faz depois do callback). */
  exchange(req: Request, input: TokenInput): Promise<{ access_token: string; token_type: 'Bearer'; expires_in: number }>;
  userinfo(accessToken: string): LabIdAccount | null;
}

/** Um provedor por app: códigos e tokens ficam em memória e somem ao reiniciar. */
export function createLabId(eventsDb: Db): LabIdProvider {
  const codes = new Map<string, IssuedCode>();
  const tokens = new Map<string, { account: LabIdAccountId; expiresAt: number }>();
  const recorders: Partial<Record<LabMode, EventRecorder>> = {};
  const eventsFor = (client: OAuthClient) => (recorders[client.mode] ??= createEventRecorder(eventsDb, client.mode, 'oauth'));

  return {
    async authorize(req, input) {
      const client = OAUTH_CLIENTS[input.client_id];
      if (!client) throw new OAuthError('invalid_client', 'Aplicativo desconhecido');

      // Endereço de retorno inválido: NÃO redireciona (seria entregar o código a quem pediu).
      let target: URL;
      try {
        target = new URL(input.redirect_uri);
        if (!['http:', 'https:'].includes(target.protocol)) throw new Error('protocolo');
      } catch {
        throw new OAuthError('invalid_redirect_uri', 'redirect_uri inválido');
      }
      const match = client.checkRedirect(input.redirect_uri);
      if (!match) {
        await eventsFor(client)(req, {
          type: 'oauth_redirect_uri_rejected',
          outcome: 'blocked',
          detail: { redirectUri: input.redirect_uri.slice(0, 200) },
        });
        throw new OAuthError('invalid_redirect_uri', 'redirect_uri diferente do cadastrado para este aplicativo');
      }
      if (match === 'loose') {
        await eventsFor(client)(req, {
          type: 'oauth_redirect_uri_loose',
          outcome: 'exploited',
          detail: { redirectUri: input.redirect_uri.slice(0, 200), host: target.host },
        });
      }

      if (input.code_challenge !== undefined && input.code_challenge_method !== 'S256') {
        throw new OAuthError('invalid_request', 'Só aceitamos code_challenge_method=S256');
      }
      if (client.requirePkce && !input.code_challenge) {
        throw new OAuthError('invalid_request', 'Este aplicativo exige PKCE (code_challenge)');
      }
      if (!Object.hasOwn(LABID_ACCOUNTS, input.account)) throw new OAuthError('access_denied', 'Conta LabID inválida');

      const code = randomBytes(24).toString('base64url');
      codes.set(code, {
        clientId: client.id,
        redirectUri: input.redirect_uri,
        account: input.account as LabIdAccountId,
        challenge: input.code_challenge,
        expiresAt: Date.now() + CODE_TTL_MS,
        used: false,
      });

      target.searchParams.set('code', code);
      if (input.state !== undefined) target.searchParams.set('state', input.state);
      return { redirect: target.toString() };
    },

    async exchange(req, input) {
      if (input.grant_type !== 'authorization_code') {
        throw new OAuthError('unsupported_grant_type', 'Use grant_type=authorization_code');
      }
      const client = OAUTH_CLIENTS[input.client_id ?? ''];
      if (!client) throw new OAuthError('invalid_client', 'Aplicativo desconhecido', 401);

      const issued = codes.get(input.code ?? '');
      const invalid = new OAuthError('invalid_grant', 'Código inválido, expirado ou já usado');
      if (!issued || issued.clientId !== client.id || issued.expiresAt < Date.now()) throw invalid;

      if (issued.used) {
        await eventsFor(client)(req, { type: 'oauth_code_reuse', outcome: 'blocked', detail: { account: issued.account } });
        throw invalid;
      }
      // Qualquer tentativa queima o código: um atacante não tem várias chances de adivinhar o verifier.
      issued.used = true;

      if (issued.redirectUri !== input.redirect_uri) throw invalid;

      if (issued.challenge) {
        const verifier = input.code_verifier ?? '';
        if (!verifier || !safeEqual(s256(verifier), issued.challenge)) {
          await eventsFor(client)(req, { type: 'oauth_pkce_failed', outcome: 'blocked', detail: { account: issued.account } });
          throw new OAuthError('invalid_grant', 'code_verifier ausente ou errado (PKCE)');
        }
      }

      const accessToken = randomBytes(32).toString('base64url');
      tokens.set(accessToken, { account: issued.account, expiresAt: Date.now() + TOKEN_TTL_MS });
      return { access_token: accessToken, token_type: 'Bearer', expires_in: TOKEN_TTL_MS / 1000 };
    },

    userinfo(accessToken) {
      const entry = tokens.get(accessToken);
      if (!entry || entry.expiresAt < Date.now()) return null;
      return LABID_ACCOUNTS[entry.account];
    },
  };
}
