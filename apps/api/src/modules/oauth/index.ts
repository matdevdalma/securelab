import type { LabModule } from '../types.js';
import { buildOAuthSecureRouter } from './secure.js';
import { buildOAuthVulnRouter } from './vuln.js';

export const oauthModule: LabModule = {
  id: 'oauth',
  name: 'Login social (OAuth2)',
  description: 'Entrar com uma conta de fora (o provedor LabID) via OAuth2: state, PKCE e redirect_uri.',
  phase: 3,
  status: 'ready',
  attacks: [
    { id: 'oauth-csrf', name: 'CSRF no login: sem o parâmetro state', owasp: 'A01 Broken Access Control' },
    { id: 'oauth-code-theft', name: 'Código interceptado: sem PKCE', owasp: 'A07 Identification and Authentication Failures' },
    { id: 'oauth-redirect', name: 'redirect_uri frouxo: código entregue a outro site', owasp: 'A05 Security Misconfiguration' },
  ],
  buildRouter: (ctx) =>
    ctx.mode === 'secure' ? buildOAuthSecureRouter(ctx, ctx.identityProvider) : buildOAuthVulnRouter(ctx, ctx.identityProvider),
};
