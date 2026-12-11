import { randomBytes } from 'node:crypto';
import { hashPassword } from '../lib/password.js';
import type { LabMode } from '../lib/lab-mode.js';
import { encryptSecret } from '../lib/vault-crypto.js';
import { md5Hex } from '../lib/weak-crypto.js';
import type { Db } from './types.js';

/** Contas fixas que os ataques do lab usam como alvo. Todas falsas. */
export const LAB_ACCOUNTS = {
  /** Senha aleatória a cada seed: a única forma de entrar é atacando. */
  admin: {
    email: 'admin@securelab.dev',
    displayName: 'Admin do Lab',
    role: 'admin',
    password: randomBytes(18).toString('base64url'),
  },
  /**
   * Conta "antiga", de antes da política de senha, com uma senha que está em toda wordlist.
   * No modo vulnerável a força bruta acha a senha; no seguro, a conta trava antes.
   */
  victim: { email: 'vitima@securelab.dev', displayName: 'Vítima', role: 'user', password: 'sunshine' },
  /**
   * Conta de demonstração da Central de monitoramento (papel manager, que pode ler eventos).
   * A senha é pública de propósito: é a "chave" que o site oferece para quem quer ver o painel.
   */
  analyst: {
    email: 'analista@securelab.dev',
    displayName: 'Analista de segurança',
    role: 'manager',
    password: 'analista-do-lab-2026',
  },
} as const;

/** Itens do cofre da vítima: o alvo do ataque de IDOR. Tudo falso. */
export const VICTIM_VAULT = [
  { label: 'Internet banking', secret: 'agencia 0001 / senha-falsa-do-banco' },
  { label: 'E-mail pessoal', secret: 'senha-falsa-do-email-2026' },
] as const;

const argonCache = new Map<string, Promise<string>>();

function hashFor(mode: LabMode, password: string): Promise<string> {
  if (mode === 'vuln') return Promise.resolve(md5Hex(password));
  let hash = argonCache.get(password);
  if (!hash) {
    hash = hashPassword(password);
    argonCache.set(password, hash);
  }
  return hash;
}

/** Cria (ou restaura) as contas e o cofre da vítima no banco do modo indicado. */
export async function seedLab(db: Db, mode: LabMode): Promise<void> {
  const ids: Record<string, number> = {};

  for (const [key, account] of Object.entries(LAB_ACCOUNTS)) {
    const { rows } = await db.query<{ id: number }>(
      `INSERT INTO users (email, password_hash, role, display_name) VALUES ($1, $2, $3, $4)
       ON CONFLICT (email) DO UPDATE
       SET password_hash = EXCLUDED.password_hash, role = EXCLUDED.role, display_name = EXCLUDED.display_name,
           failed_logins = 0, locked_until = NULL
       RETURNING id`,
      [account.email, await hashFor(mode, account.password), account.role, account.displayName],
    );
    ids[key] = rows[0]!.id;
  }

  const victimId = ids.victim!;
  await db.query('DELETE FROM vault_items WHERE user_id = $1', [victimId]);
  for (const item of VICTIM_VAULT) {
    // modo vulnerável guarda em texto puro; o seguro, cifrado e preso ao dono
    const secret = mode === 'secure' ? encryptSecret(item.secret, victimId) : item.secret;
    await db.query('INSERT INTO vault_items (user_id, label, secret) VALUES ($1, $2, $3)', [
      victimId,
      item.label,
      secret,
    ]);
  }
}
