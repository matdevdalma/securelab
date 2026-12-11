import { z } from 'zod';

// Carrega o .env da raiz do monorepo (se existir). Variáveis já definidas não são sobrescritas.
try {
  process.loadEnvFile(new URL('../../../../.env', import.meta.url));
} catch {
  // sem .env: segue com as variáveis do ambiente
}

const DEV_JWT_SECRET = 'dev-only-secret-nao-use-em-producao-0000';
const DEV_VAULT_KEY = Buffer.from('dev-only-vault-key-32-bytes-!!!!').toString('base64');

const schema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
    PORT: z.coerce.number().int().positive().default(3333),
    DATABASE_URL_SECURE: z
      .string()
      .url()
      .default('postgres://securelab:securelab@localhost:5432/securelab_secure'),
    DATABASE_URL_VULN: z
      .string()
      .url()
      .default('postgres://vulnlab:vulnlab@localhost:5433/securelab_vuln'),
    JWT_SECRET: z.string().min(32, 'JWT_SECRET precisa ter pelo menos 32 caracteres').default(DEV_JWT_SECRET),
    // Chave AES-256 do cofre: 32 bytes em base64.
    VAULT_KEY: z
      .string()
      .refine((v) => Buffer.from(v, 'base64').length === 32, 'VAULT_KEY precisa ser 32 bytes em base64')
      .default(DEV_VAULT_KEY),
    // Endereço público do site (front-end). O OAuth usa para montar o redirect_uri e voltar ao site.
    PUBLIC_URL: z.string().url().default('http://localhost:5173').transform((u) => u.replace(/\/+$/, '')),
    LAB_VULN_ENABLED: z
      .enum(['true', 'false'])
      .default('true')
      .transform((v) => v === 'true'),
  })
  .refine((e) => e.NODE_ENV !== 'production' || e.JWT_SECRET !== DEV_JWT_SECRET, {
    message: 'Defina um JWT_SECRET real em produção',
    path: ['JWT_SECRET'],
  })
  .refine((e) => e.NODE_ENV !== 'production' || e.VAULT_KEY !== DEV_VAULT_KEY, {
    message: 'Defina uma VAULT_KEY real em produção',
    path: ['VAULT_KEY'],
  });

const parsed = schema.safeParse(process.env);

if (!parsed.success) {
  console.error('Variáveis de ambiente inválidas:', z.treeifyError(parsed.error));
  process.exit(1);
}

export const env = parsed.data;
export type Env = typeof env;
