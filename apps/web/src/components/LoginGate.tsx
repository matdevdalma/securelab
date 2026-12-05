import { useState, type FormEvent, type ReactNode } from 'react';
import { call } from '../lib/api';
import type { LabMode } from '../lib/lab-mode';
import { useSession, type SessionUser } from '../lib/session';

interface Props {
  mode: LabMode;
  /** O que aparece depois do login. */
  children: ReactNode;
}

/** Login compacto para as páginas que exigem estar logado. A sessão é a mesma da página de login. */
export function LoginGate({ mode, children }: Props) {
  const { session, setSession } = useSession(mode);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent, registerFirst: boolean) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (registerFirst) {
        const reg = await call<{ message?: string }>(mode, '/auth/register', { body: { email, password } });
        if (!reg.ok) return setError(reg.body.message ?? `Erro ${reg.status}`);
      }
      const res = await call<{ accessToken?: string; user?: SessionUser; message?: string }>(mode, '/auth/login', {
        body: { email, password },
      });
      if (res.body.accessToken && res.body.user) setSession({ token: res.body.accessToken, user: res.body.user });
      else setError(res.body.message ?? `Erro ${res.status}`);
    } finally {
      setBusy(false);
    }
  }

  if (session) {
    return (
      <>
        <p className="who">
          Logado como <strong>{session.user.email}</strong> <span className="muted">({session.user.role})</span>
          <button type="button" className="link" onClick={() => setSession(null)}>
            Sair
          </button>
        </p>
        {children}
      </>
    );
  }

  return (
    <form className="form" onSubmit={(e) => submit(e, false)}>
      <p className="small muted">Entre ou crie uma conta de teste para usar este módulo.</p>
      <label>
        E-mail
        <input id={`gate-email-${mode}`} type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
      </label>
      <label>
        Senha
        <input
          id={`gate-password-${mode}`}
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoComplete="new-password"
          required
        />
      </label>
      {error && <p className="error small">{error}</p>}
      <div className="row">
        <button type="submit" className="btn btn-primary" disabled={busy}>
          Entrar
        </button>
        <button type="button" className="btn" disabled={busy} onClick={(e) => submit(e, true)}>
          Criar conta e entrar
        </button>
      </div>
    </form>
  );
}
