import { adminModule } from './admin/index.js';
import { authModule } from './auth/index.js';
import type { LabModule } from './types.js';
import { vaultModule } from './vault/index.js';

/** Fonte única dos módulos do lab: as rotas e a vitrine do front-end saem daqui. */
export const labModules: LabModule[] = [
  authModule,
  vaultModule,
  adminModule,
  {
    id: 'monitor',
    name: 'Central de monitoramento',
    description: 'Todos os ataques do lab registrados, com uma IA explicando cada um.',
    phase: 2,
    status: 'planned',
    attacks: [],
  },
  {
    id: 'oauth',
    name: 'Login social',
    description: 'Login com Google/GitHub via OAuth2 + PKCE e gestão de sessões.',
    phase: 3,
    status: 'planned',
    attacks: [
      { id: 'oauth-csrf', name: 'CSRF no login sem parâmetro state', owasp: 'A01 Broken Access Control' },
    ],
  },
];
