import type { LabModule } from '../types.js';
import { buildAuthSecureRouter } from './secure.js';
import { buildAuthVulnRouter } from './vuln.js';

export const authModule: LabModule = {
  id: 'auth',
  name: 'Cadastro e login',
  description: 'Cadastro, login, tokens e proteção contra força bruta.',
  phase: 1,
  status: 'ready',
  attacks: [
    { id: 'sqli-login', name: 'SQL injection no login', owasp: 'A03 Injection' },
    { id: 'brute-force', name: 'Força bruta de senha', owasp: 'A07 Identification and Authentication Failures' },
    { id: 'user-enum', name: 'Enumeração de usuários', owasp: 'A07 Identification and Authentication Failures' },
    { id: 'jwt-weak-secret', name: 'JWT com segredo fraco', owasp: 'A02 Cryptographic Failures' },
    { id: 'weak-hash', name: 'Hash de senha fraco (MD5)', owasp: 'A02 Cryptographic Failures' },
  ],
  buildRouter: (ctx) => (ctx.mode === 'secure' ? buildAuthSecureRouter(ctx) : buildAuthVulnRouter(ctx)),
};
