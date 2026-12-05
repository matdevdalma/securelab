import argon2 from 'argon2';

/**
 * Hash de senha do modo seguro: argon2id (vencedor da Password Hashing Competition,
 * recomendado pela OWASP). Salt aleatório e parâmetros ficam embutidos no próprio hash.
 */
export function hashPassword(password: string): Promise<string> {
  return argon2.hash(password, { type: argon2.argon2id });
}

export async function verifyPassword(hash: string, password: string): Promise<boolean> {
  try {
    return await argon2.verify(hash, password);
  } catch {
    return false; // hash malformado nunca autentica
  }
}

let dummyHash: Promise<string> | undefined;

/**
 * Hash de uma senha qualquer, para gastar o mesmo tempo quando o e-mail não existe.
 * Sem isso, "usuário não existe" responde mais rápido que "senha errada" e o tempo
 * de resposta entrega quais e-mails estão cadastrados (enumeração por timing).
 */
export function getDummyHash(): Promise<string> {
  dummyHash ??= hashPassword('senha-falsa-so-para-igualar-o-tempo');
  return dummyHash;
}

/** Amostra das senhas mais usadas em vazamentos. A política do modo seguro recusa todas. */
export const COMMON_PASSWORDS = new Set([
  '123456', '123456789', '12345678', '12345', '1234567', '1234567890', 'password', 'password1',
  'qwerty', 'qwerty123', 'abc123', '111111', '123123', '000000', 'iloveyou', 'admin', 'admin123',
  'letmein', 'welcome', 'monkey', 'dragon', 'football', 'baseball', 'sunshine', 'master', 'shadow',
  'senha', 'senha123', 'mudar123', 'brasil', 'flamengo', 'corinthians', 'palmeiras',
  'password123', 'senhasenha12', 'qwertyuiop12', '123456789012',
]);

export const PASSWORD_MIN_LENGTH = 12;
export const PASSWORD_MAX_LENGTH = 128; // limite superior evita DoS com senhas gigantes no argon2
