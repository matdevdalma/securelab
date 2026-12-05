import type { Request } from 'express';
import type { Db } from '../db/types.js';
import type { LabMode } from './lab-mode.js';

export type EventOutcome = 'allowed' | 'blocked' | 'exploited';

export interface SecurityEvent {
  type: string;
  outcome: EventOutcome;
  detail?: Record<string, unknown>;
}

export type EventRecorder = (req: Request, event: SecurityEvent) => Promise<void>;

/**
 * Cria um registrador de eventos para um módulo/modo. Os eventos vão SEMPRE para o banco
 * seguro (mesmo os ataques feitos no modo vulnerável), para a Central de monitoramento
 * ver tudo num só lugar. Nunca derruba a requisição: se o banco falhar, só avisa no console.
 */
export function createEventRecorder(secureDb: Db, mode: LabMode, module: string): EventRecorder {
  return async (req, event) => {
    try {
      await secureDb.query(
        `INSERT INTO security_events (mode, module, type, outcome, ip, user_agent, detail)
         VALUES ($1, $2, $3, $4, $5, $6, $7)`,
        [
          mode,
          module,
          event.type,
          event.outcome,
          req.ip ?? null,
          req.get('user-agent')?.slice(0, 300) ?? null,
          JSON.stringify(event.detail ?? {}),
        ],
      );
    } catch (err) {
      console.warn('[security-events] não foi possível registrar o evento:', (err as Error).message);
    }
  };
}
