import { Router } from 'express';
import type { ModuleContext } from '../modules/types.js';

/** Router provisório para módulos ainda em construção. */
export function placeholderRouter(moduleId: string) {
  return ({ mode }: ModuleContext): Router => {
    const router = Router();
    router.get('/', (_req, res) => {
      res.json({ module: moduleId, mode, status: 'em_construcao' });
    });
    return router;
  };
}
