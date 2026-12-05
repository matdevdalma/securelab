import { useState, type FormEvent } from 'react';
import { call, type ApiResult } from '../../lib/api';
import { useLabMode } from '../../lib/lab-mode';
import { decodePayload } from '../../lib/jwt';
import { useSession } from '../../lib/session';

export function AuthPlayground() {
  const { mode } = useLabMode();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  // Sessão compartilhada com os outros módulos, só em memória (veja lib/session.tsx).
  const { session, setSession } = useSession(mode);
  const [last, setLast] = useState<{ label: string; result: ApiResult } | null>(null);
  const [busy, setBusy] = useState(false);

  async function run(label: string, action: () => Promise<ApiResult>) {
    setBusy(true);
    try {
      const result = await action();
      setLast({ label, result });
      return result;
    } finally {
      setBusy(false);
    }
  }

  async function register(e: FormEvent) {
    e.preventDefault();
    await run('POST /register', () => call(mode, '/auth/register', { body: { email, password } }));
  }

  async function login() {
    const res = await run('POST /login', () => call(mode, '/auth/login', { body: { email, password } }));
    if (res.ok && res.body?.accessToken) setSession({ token: res.body.accessToken, user: res.body.user });
  }

  async function refresh() {
    const res = await run('POST /refresh', () => call(mode, '/auth/refresh', { method: 'POST' }));
    if (res.ok && res.body?.accessToken && session) setSession({ ...session, token: res.body.accessToken });
    if (!res.ok) setSession(null);
  }

  async function logout() {
    if (mode === 'secure') await run('POST /logout', () => call(mode, '/auth/logout', { method: 'POST' }));
    setSession(null);
  }

  return (
    <section className="panel">
      <h2>Experimente</h2>
      <p className="muted small">
        {mode === 'vuln'
          ? 'Aqui qualquer senha é aceita, até "123". Use dados falsos.'
          : 'Senha com 12+ caracteres e fora da lista de senhas comuns.'}
      </p>

      <form className="form" onSubmit={register}>
        <label>
          E-mail
          <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="off" required />
        </label>
        <label>
          Senha
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="new-password"
            required
          />
        </label>
        <div className="row">
          <button type="submit" className="btn" disabled={busy}>
            Cadastrar
          </button>
          <button type="button" className="btn btn-primary" disabled={busy} onClick={login}>
            Entrar
          </button>
        </div>
      </form>

      {session && (
        <div className="session">
          <p>
            Logado como <strong>{session.user.email}</strong>
          </p>
          <p className="small muted">Conteúdo do access token (qualquer um consegue ler; ele é só assinado):</p>
          <pre>{JSON.stringify(decodePayload(session.token), null, 2)}</pre>
          <div className="row">
            <button type="button" className="btn" disabled={busy} onClick={() => run('GET /me', () => call(mode, '/auth/me', { token: session.token }))}>
              Consultar /me
            </button>
            {mode === 'secure' && (
              <button type="button" className="btn" disabled={busy} onClick={refresh}>
                Renovar sessão
              </button>
            )}
            <button type="button" className="btn" disabled={busy} onClick={logout}>
              Sair
            </button>
          </div>
        </div>
      )}

      {last && (
        <div className="response">
          <p className="small muted">
            {last.label} → <strong className={last.result.ok ? 't-secure' : 't-vuln'}>{last.result.status}</strong>
          </p>
          <pre>{JSON.stringify(last.result.body, null, 2)}</pre>
        </div>
      )}
    </section>
  );
}
