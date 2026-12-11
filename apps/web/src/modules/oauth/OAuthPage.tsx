import { useEffect, useState } from 'react';
import { ModulePage } from '../../components/ModulePage';
import { call, type LabModuleInfo } from '../../lib/api';
import { useLabMode, type LabMode } from '../../lib/lab-mode';
import { useSession, type SessionUser } from '../../lib/session';
import { oauthAttacks, startLogin } from './attacks';

/** O que voltou do provedor, lido do endereço (#/oauth?...). */
interface Outcome {
  kind: 'ok' | 'error';
  text: string;
  /** No modo vulnerável o token veio na URL: mostramos isso como parte da lição. */
  leakedToken?: string;
}

// O retorno é processado uma única vez por endereço. No modo seguro isso importa: /auth/refresh
// gira o refresh token, e usar o mesmo duas vezes conta como roubo e derruba a sessão.
let handledHash = '';

function OAuthPlayground({ outcome }: { outcome: Outcome | null }) {
  const { mode } = useLabMode();
  const { session, setSession } = useSession(mode);
  const [error, setError] = useState<string | null>(null);

  async function enter() {
    setError(null);
    try {
      const { authorizeUrl } = await startLogin(mode);
      window.location.href = authorizeUrl; // vai para a tela do LabID
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <section className="panel">
      <h2>Entrar com o LabID</h2>
      <p className="small muted">
        O LabID é um provedor de identidade de mentira, no papel de Google ou GitHub. O site pede a ele quem é você,
        e você escolhe a conta na tela de consentimento.
      </p>

      {outcome && <p className={outcome.kind === 'ok' ? 'small t-secure' : 'error small'}>{outcome.text}</p>}
      {outcome?.leakedToken && (
        <p className="small">
          🔓 O access token chegou <strong>na URL</strong>: fica no histórico, em logs e no Referer. Começo dele:{' '}
          <code>{outcome.leakedToken.slice(0, 24)}…</code>
        </p>
      )}

      {session ? (
        <p className="who">
          Logado como <strong>{session.user.email}</strong> <span className="muted">({session.user.role})</span>
          <button type="button" className="link" onClick={() => setSession(null)}>
            Sair
          </button>
        </p>
      ) : (
        <div className="row">
          <button type="button" className="btn btn-primary" onClick={enter}>
            Entrar com LabID
          </button>
        </div>
      )}
      {error && <p className="error small">{error}</p>}
      <p className="small muted">
        {mode === 'vuln'
          ? 'Modo vulnerável: sem state, sem PKCE, redirect_uri conferido só pelo começo, e o token volta na URL.'
          : 'Modo seguro: state e PKCE num cookie httpOnly, redirect_uri exato, e a sessão volta como cookie.'}
      </p>
    </section>
  );
}

export function OAuthPage({ module }: { module: LabModuleInfo }) {
  const { setMode } = useLabMode();
  const vuln = useSession('vuln');
  const secure = useSession('secure');
  const [outcome, setOutcome] = useState<Outcome | null>(null);

  useEffect(() => {
    const hash = window.location.hash;
    const query = new URLSearchParams(hash.split('?')[1] ?? '');
    if (![...query].length || hash === handledHash) return;
    handledHash = hash;
    // Tira o código/token da barra de endereço assim que possível.
    history.replaceState(null, '', '#/oauth');

    const mode = query.get('mode') as LabMode | null;
    if (mode === 'vuln' || mode === 'secure') setMode(mode);

    const error = query.get('error');
    if (error) {
      setOutcome({ kind: 'error', text: `Login recusado (${error}): ${query.get('message') ?? ''}` });
      return;
    }

    async function finish(m: LabMode, token: string, leaked?: string) {
      const me = await call<SessionUser>(m, '/auth/me', { token });
      if (!me.ok) throw new Error(`/auth/me respondeu ${me.status}`);
      (m === 'vuln' ? vuln : secure).setSession({ token, user: me.body });
      setOutcome({ kind: 'ok', text: `Login pelo LabID concluído: ${me.body.email}.`, leakedToken: leaked });
    }

    const run = async () => {
      if (mode === 'vuln') {
        const token = query.get('token');
        if (!token) throw new Error('o retorno não trouxe token');
        await finish('vuln', token, token);
      } else if (mode === 'secure' && query.get('login') === 'ok') {
        // O token não veio na URL: o servidor deixou um cookie httpOnly, e /auth/refresh troca por um access token.
        const res = await call<{ accessToken?: string; message?: string }>('secure', '/auth/refresh', { method: 'POST' });
        if (!res.ok || !res.body.accessToken) throw new Error(res.body.message ?? `/auth/refresh respondeu ${res.status}`);
        await finish('secure', res.body.accessToken);
      }
    };
    run().catch((err: Error) => setOutcome({ kind: 'error', text: err.message }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <ModulePage
      module={module}
      intro="Login social: o site não guarda sua senha, pergunta a um provedor (aqui, o LabID) quem é você. O fluxo tem três pontos frágeis: o state, o PKCE e o endereço de retorno."
      playground={<OAuthPlayground outcome={outcome} />}
      attacks={oauthAttacks}
    />
  );
}
