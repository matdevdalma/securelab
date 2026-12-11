import cookieParser from 'cookie-parser';
import express from 'express';
import { env } from './config/env.js';
import { getPool } from './db/pool.js';
import type { Db } from './db/types.js';
import type { LabMode } from './lib/lab-mode.js';
import { errorHandler, notFound } from './middleware/error-handler.js';
import { labModules } from './modules/index.js';
import { createLabId } from './provider/labid.js';
import { buildProviderRouter } from './provider/routes.js';
import { buildLabRouter } from './routes/lab.js';

export interface AppDeps {
  /** Um banco por modo. Em produção, os pools do pg; nos testes, PostgreSQL em memória. */
  db: Record<LabMode, Db>;
}

export function buildApp(deps: AppDeps = { db: { secure: getPool('secure'), vuln: getPool('vuln') } }) {
  const app = express();

  app.use(express.json({ limit: '100kb' }));
  app.use(cookieParser());

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok' });
  });

  /** Vitrine para o front-end: lista os módulos e os ataques de cada um. */
  app.get('/api/modules', (_req, res) => {
    res.json({
      vulnEnabled: env.LAB_VULN_ENABLED,
      modules: labModules.map(({ buildRouter: _router, ...meta }) => meta),
    });
  });

  // Provedor de login social de mentira (LabID), no papel do Google/GitHub.
  const labid = createLabId(deps.db.secure);
  app.use('/api/provider', buildProviderRouter(labid));

  app.use('/api/secure', buildLabRouter('secure', deps.db, labid));
  if (env.LAB_VULN_ENABLED) app.use('/api/vuln', buildLabRouter('vuln', deps.db, labid));

  app.use(notFound);
  app.use(errorHandler);

  return app;
}
