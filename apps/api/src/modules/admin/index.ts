import type { LabModule } from '../types.js';
import { buildAdminSecureRouter } from './secure.js';
import { buildAdminVulnRouter } from './vuln.js';

export const adminModule: LabModule = {
  id: 'admin',
  name: 'Painel admin',
  description: 'Papéis e permissões (RBAC), perfil do usuário e log de auditoria.',
  phase: 1,
  status: 'ready',
  attacks: [
    { id: 'mass-assignment', name: 'Mass assignment: virar admin editando o perfil', owasp: 'A01 Broken Access Control' },
    { id: 'missing-authz', name: 'Rota de admin sem checagem de permissão', owasp: 'A01 Broken Access Control' },
    { id: 'forged-role', name: 'Papel forjado no token', owasp: 'A08 Software and Data Integrity Failures' },
  ],
  buildRouter: (ctx) => (ctx.mode === 'secure' ? buildAdminSecureRouter(ctx) : buildAdminVulnRouter(ctx)),
};
