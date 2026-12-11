import { Router } from 'express';
import helmet from 'helmet';
import type { Db } from '../db/types.js';
import type { LabMode } from '../lib/lab-mode.js';
import { createEventRecorder } from '../lib/security-events.js';
import { labModules } from '../modules/index.js';
import type { LabIdProvider } from '../provider/labid.js';

/**
 * Monta /api/<mode>/<módulo> para todos os módulos que têm router.
 * Só o modo seguro recebe os headers de proteção do helmet; a ausência deles
 * no modo vulnerável já é uma das falhas demonstradas.
 */
export function buildLabRouter(mode: LabMode, db: Record<LabMode, Db>, identityProvider: LabIdProvider): Router {
  const router = Router();

  if (mode === 'secure') router.use(helmet());

  router.use((_req, res, next) => {
    res.setHeader('X-Lab-Mode', mode);
    next();
  });

  for (const mod of labModules) {
    if (!mod.buildRouter) continue;
    const ctx = {
      mode,
      db: db[mode],
      events: createEventRecorder(db.secure, mode, mod.id),
      eventsDb: db.secure,
      identityProvider,
    };
    router.use(`/${mod.id}`, mod.buildRouter(ctx));
  }

  return router;
}
