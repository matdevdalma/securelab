import { adminModule } from './admin/index.js';
import { authModule } from './auth/index.js';
import { monitorModule } from './monitor/index.js';
import { oauthModule } from './oauth/index.js';
import type { LabModule } from './types.js';
import { vaultModule } from './vault/index.js';

/** Fonte única dos módulos do lab: as rotas e a vitrine do front-end saem daqui. */
export const labModules: LabModule[] = [
  authModule,
  vaultModule,
  adminModule,
  monitorModule,
  oauthModule,
];
