import type { LabModule } from '../types.js';
import { buildMonitorSecureRouter } from './secure.js';
import { buildMonitorVulnRouter } from './vuln.js';

export const monitorModule: LabModule = {
  id: 'monitor',
  name: 'Central de monitoramento',
  description: 'Todos os ataques do lab registrados num painel, com a explicação de cada evento.',
  phase: 2,
  status: 'ready',
  attacks: [
    { id: 'logs-exposed', name: 'Logs expostos sem login', owasp: 'A01 Broken Access Control' },
    { id: 'log-xss', name: 'XSS pelo log: script no painel do analista', owasp: 'A03 Injection' },
    { id: 'log-forging', name: 'Falsificação de log com quebra de linha', owasp: 'A09 Security Logging and Monitoring Failures' },
  ],
  buildRouter: (ctx) => (ctx.mode === 'secure' ? buildMonitorSecureRouter(ctx) : buildMonitorVulnRouter(ctx)),
};
