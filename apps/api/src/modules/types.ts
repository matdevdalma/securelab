import type { Router } from 'express';
import type { Db } from '../db/types.js';
import type { LabMode } from '../lib/lab-mode.js';
import type { EventRecorder } from '../lib/security-events.js';
import type { LabIdProvider } from '../provider/labid.js';

export interface LabAttack {
  id: string;
  name: string;
  /** Categoria do OWASP Top 10 (2021), ex.: "A07 Identification and Authentication Failures" */
  owasp: string;
}

/** O que cada router de módulo recebe: o modo, o banco DAQUELE modo e o registrador de eventos. */
export interface ModuleContext {
  mode: LabMode;
  db: Db;
  events: EventRecorder;
  /**
   * Banco onde ficam os eventos de segurança (sempre o seguro). Só a Central de monitoramento lê dele,
   * e sempre com queries parametrizadas: nenhuma falha do modo vulnerável chega a este banco.
   */
  eventsDb: Db;
  /** O provedor de login social (LabID). Só o módulo OAuth usa. */
  identityProvider: LabIdProvider;
}

export type ModuleStatus = 'ready' | 'building' | 'planned';

export interface LabModule {
  id: string;
  name: string;
  description: string;
  /** Fase do roadmap: 1 = MVP, 2 = monitoramento, 3 = OAuth */
  phase: 1 | 2 | 3;
  status: ModuleStatus;
  attacks: LabAttack[];
  /** Ausente enquanto o módulo só está planejado. Chamado uma vez por modo a cada buildApp(). */
  buildRouter?: (ctx: ModuleContext) => Router;
}
