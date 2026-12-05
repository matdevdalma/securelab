import type { LabModule } from '../types.js';
import { buildVaultSecureRouter } from './secure.js';
import { buildVaultVulnRouter } from './vuln.js';

export const vaultModule: LabModule = {
  id: 'vault',
  name: 'Cofre de senhas',
  description: 'Guarda senhas do usuário com criptografia e acesso restrito ao dono.',
  phase: 1,
  status: 'ready',
  attacks: [
    { id: 'idor', name: 'IDOR: ler o cofre de outro usuário', owasp: 'A01 Broken Access Control' },
    { id: 'stored-xss', name: 'XSS armazenado no nome do item', owasp: 'A03 Injection' },
    { id: 'plaintext', name: 'Segredos em texto puro no banco', owasp: 'A02 Cryptographic Failures' },
  ],
  buildRouter: (ctx) => (ctx.mode === 'secure' ? buildVaultSecureRouter(ctx) : buildVaultVulnRouter(ctx)),
};
