// 🔓 Criptografia FRACA, usada só pelo modo vulnerável. Não use em projetos reais.
import { createHash } from 'node:crypto';

/**
 * MD5 sem salt: rápido demais (bilhões por segundo em GPU) e igual para senhas iguais,
 * então qualquer tabela pronta de hashes "descobre" senhas comuns na hora.
 */
export function md5Hex(value: string): string {
  return createHash('md5').update(value).digest('hex');
}

/** Segredo de JWT curto e óbvio: aparece em qualquer wordlist de ataque. */
export const WEAK_JWT_SECRET = 'secret';
