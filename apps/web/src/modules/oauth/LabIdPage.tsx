import { useEffect, useState } from 'react';

interface Client {
  id: string;
  name: string;
  requirePkce: boolean;
}

const ACCOUNTS = [
  { id: 'ana', label: 'Ana', email: 'ana@labid.dev' },
  { id: 'atacante', label: 'Atacante', email: 'atacante@labid.dev' },
] as const;

/**
 * A tela de consentimento do provedor (#/labid?client_id=...&redirect_uri=...).
 * Na vida real seria accounts.google.com; aqui fica no mesmo site para o lab rodar sozinho.
 */
export function LabIdPage() {
  const params = Object.fromEntries(new URLSearchParams(window.location.hash.split('?')[1] ?? ''));
  const [client, setClient] = useState<Client | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    fetch(`/api/provider/clients/${encodeURIComponent(params.client_id ?? '')}`)
      .then(async (res) => {
        const body = await res.json();
        if (!res.ok) throw new Error(body.message ?? `status ${res.status}`);
        setClient(body as Client);
      })
      .catch((err: Error) => setError(err.message));
  }, [params.client_id]);

  async function authorize(account: string) {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch('/api/provider/authorize', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...params, account }),
      });
      const body = (await res.json()) as { redirect?: string; message?: string };
      if (!body.redirect) throw new Error(body.message ?? `status ${res.status}`);
      window.location.href = body.redirect; // volta para o site, com o código
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  }

  return (
    <section className="panel labid">
      <p className="muted small">LabID · provedor de identidade do laboratório</p>
      <h1>{client ? `${client.name} quer saber quem é você` : 'Entrar com LabID'}</h1>
      <p className="small">
        Ele vai receber seu <strong>e-mail</strong> ({params.scope ?? 'openid email'}) e o resultado volta para:
      </p>
      <p className="small">
        <code>{params.redirect_uri ?? '(sem redirect_uri)'}</code>
      </p>
      <p className="small muted">
        state: {params.state ? 'presente' : 'ausente'} · PKCE: {params.code_challenge ? params.code_challenge_method : 'ausente'}
      </p>

      <h2>Escolha a conta</h2>
      <div className="row">
        {ACCOUNTS.map((a) => (
          <button key={a.id} type="button" className="btn" disabled={busy || !client} onClick={() => authorize(a.id)}>
            {a.label} <span className="muted">({a.email})</span>
          </button>
        ))}
      </div>
      {error && <p className="error small">{error}</p>}
      <p className="small">
        <a href="#/oauth">Cancelar e voltar</a>
      </p>
    </section>
  );
}
