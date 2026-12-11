// Rotas HTTP do LabID, montadas em /api/provider. Na vida real estariam em outro domínio
// (accounts.google.com, github.com); aqui ficam na mesma API para o lab rodar sozinho.
import express, { Router, type ErrorRequestHandler } from 'express';
import helmet from 'helmet';
import { type LabIdProvider, OAUTH_CLIENTS, OAuthError } from './labid.js';

const text = (v: unknown) => (typeof v === 'string' ? v : undefined);

export function buildProviderRouter(labid: LabIdProvider): Router {
  const router = Router();
  router.use(helmet());
  // O /token do OAuth usa formulário (application/x-www-form-urlencoded); JSON também é aceito.
  router.use(express.urlencoded({ extended: false, limit: '10kb' }));

  /** Dados públicos do aplicativo, para a tela de consentimento ("SecureLab quer acessar..."). */
  router.get('/clients/:id', (req, res) => {
    const client = OAUTH_CLIENTS[req.params.id];
    if (!client) throw new OAuthError('invalid_client', 'Aplicativo desconhecido', 404);
    res.json({ id: client.id, name: client.name, requirePkce: client.requirePkce });
  });

  router.post('/authorize', async (req, res) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    res.json(
      await labid.authorize(req, {
        client_id: text(b.client_id) ?? '',
        redirect_uri: text(b.redirect_uri) ?? '',
        state: text(b.state),
        code_challenge: text(b.code_challenge),
        code_challenge_method: text(b.code_challenge_method),
        account: text(b.account) ?? '',
      }),
    );
  });

  router.post('/token', async (req, res) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    res.set('Cache-Control', 'no-store'); // tokens nunca ficam em cache (RFC 6749, 5.1)
    res.json(
      await labid.exchange(req, {
        grant_type: text(b.grant_type),
        code: text(b.code),
        client_id: text(b.client_id),
        redirect_uri: text(b.redirect_uri),
        code_verifier: text(b.code_verifier),
      }),
    );
  });

  router.get('/userinfo', (req, res) => {
    const token = req.get('authorization')?.match(/^Bearer (\S+)$/)?.[1];
    const account = token ? labid.userinfo(token) : null;
    if (!account) throw new OAuthError('invalid_token', 'Token do LabID inválido ou expirado', 401);
    res.json(account);
  });

  // Erros no formato do OAuth ({ error, error_description }), mais "message" como no resto da API.
  const oauthErrors: ErrorRequestHandler = (err, _req, res, next) => {
    if (!(err instanceof OAuthError)) return next(err);
    res.status(err.status).json({ error: err.code, error_description: err.message, message: err.message });
  };
  router.use(oauthErrors);

  return router;
}
