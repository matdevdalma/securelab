import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { LoginGate } from '../../components/LoginGate';
import { ModulePage } from '../../components/ModulePage';
import { UntrustedText } from '../../components/UntrustedText';
import { call, type LabModuleInfo } from '../../lib/api';
import { useLabMode, type LabMode } from '../../lib/lab-mode';
import { useSession } from '../../lib/session';
import { vaultAttacks } from './attacks';

interface Item {
  id: number;
  label: string;
}

function Vault({ mode, token }: { mode: LabMode; token: string }) {
  const [items, setItems] = useState<Item[]>([]);
  const [opened, setOpened] = useState<Record<number, string>>({});
  const [label, setLabel] = useState('');
  const [secret, setSecret] = useState('');
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    const res = await call<Item[]>(mode, '/vault/items', { token });
    if (res.ok) setItems(res.body);
  }, [mode, token]);

  useEffect(() => {
    void load();
  }, [load]);

  async function add(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const res = await call<{ message?: string }>(mode, '/vault/items', { token, body: { label, secret } });
    if (!res.ok) return setError(res.body.message ?? `Erro ${res.status}`);
    setLabel('');
    setSecret('');
    await load();
  }

  async function toggle(id: number) {
    if (opened[id] !== undefined) {
      const { [id]: _closed, ...rest } = opened;
      return setOpened(rest);
    }
    const res = await call<{ secret?: string; message?: string }>(mode, `/vault/items/${id}`, { token });
    setOpened({ ...opened, [id]: res.ok ? (res.body.secret ?? '') : `(${res.body.message ?? res.status})` });
  }

  async function remove(id: number) {
    await call(mode, `/vault/items/${id}`, { token, method: 'DELETE' });
    await load();
  }

  return (
    <>
      <ul className="vault-list">
        {items.length === 0 && <li className="muted small">Cofre vazio. Adicione um item abaixo.</li>}
        {items.map((item) => (
          <li key={item.id}>
            <div className="vault-row">
              <span className="vault-label">
                <span className="muted small">#{item.id}</span> <UntrustedText mode={mode} value={item.label} />
              </span>
              <span className="row">
                <button type="button" className="btn btn-sm" onClick={() => toggle(item.id)}>
                  {opened[item.id] !== undefined ? 'Esconder' : 'Ver senha'}
                </button>
                <button type="button" className="btn btn-sm" onClick={() => remove(item.id)} aria-label="Apagar item">
                  Apagar
                </button>
              </span>
            </div>
            {opened[item.id] !== undefined && <code className="vault-secret">{opened[item.id]}</code>}
          </li>
        ))}
      </ul>

      <form className="form" onSubmit={add}>
        <label>
          Nome do item
          <input id={`vault-label-${mode}`} value={label} onChange={(e) => setLabel(e.target.value)} required />
        </label>
        <label>
          Senha a guardar
          <input id={`vault-secret-${mode}`} value={secret} onChange={(e) => setSecret(e.target.value)} required />
        </label>
        {error && <p className="error small">{error}</p>}
        <button type="submit" className="btn btn-primary">
          Guardar no cofre
        </button>
      </form>
    </>
  );
}

function VaultPlayground() {
  const { mode } = useLabMode();
  const { session } = useSession(mode);
  return (
    <section className="panel">
      <h2>Meu cofre</h2>
      <LoginGate mode={mode}>{session && <Vault mode={mode} token={session.token} />}</LoginGate>
    </section>
  );
}

export function VaultPage({ module }: { module: LabModuleInfo }) {
  return (
    <ModulePage
      module={module}
      intro={
        <>
          Cada pessoa guarda as próprias senhas. A <code>vitima@securelab.dev</code> já tem itens no cofre; o atacante é
          uma conta comum que tenta ler o que não é dela.
        </>
      }
      playground={<VaultPlayground />}
      attacks={vaultAttacks}
    />
  );
}
