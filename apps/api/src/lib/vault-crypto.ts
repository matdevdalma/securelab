// 🔒 Criptografia do cofre (modo seguro): AES-256-GCM.
//  - GCM cifra E autentica: se alguém mexer no texto cifrado, a decifragem falha.
//  - IV aleatório de 12 bytes por item: o mesmo segredo cifrado duas vezes gera textos diferentes.
//  - AAD ("dados associados") = id do dono: o texto cifrado fica preso ao usuário.
//    Copiar a linha de uma vítima para a conta do atacante não decifra.
//  - Prefixo "v1:" permite trocar de chave/algoritmo no futuro sem perder os dados antigos.
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { env } from '../config/env.js';

const KEY = Buffer.from(env.VAULT_KEY, 'base64');
const VERSION = 'v1';

const aad = (userId: number) => Buffer.from(`vault:user:${userId}`);

export function encryptSecret(plaintext: string, userId: number): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', KEY, iv);
  cipher.setAAD(aad(userId));
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${VERSION}:${Buffer.concat([iv, tag, ciphertext]).toString('base64')}`;
}

/** Lança se o texto foi alterado, se a chave é outra ou se o item não pertence a este usuário. */
export function decryptSecret(stored: string, userId: number): string {
  const [version, payload] = stored.split(':');
  if (version !== VERSION || !payload) throw new Error('formato de segredo desconhecido');
  const raw = Buffer.from(payload, 'base64');
  const decipher = createDecipheriv('aes-256-gcm', KEY, raw.subarray(0, 12));
  decipher.setAAD(aad(userId));
  decipher.setAuthTag(raw.subarray(12, 28));
  return Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString('utf8');
}
