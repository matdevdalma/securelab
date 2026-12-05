import { useEffect, useState, type FormEvent } from 'react';
import { LoginGate } from '../../components/LoginGate';
import { ModulePage } from '../../components/ModulePage';
import { call, type LabModuleInfo } from '../../lib/api';
import { useLabMode, type LabMode } from '../../lib/lab-mode';
import { useSession } from '../../lib/session';
import { adminAttacks } from './attacks';

interface UserRow {
  id: number;
  email: string;
  display_name: string | null;
  role: string;
}

interface AuditRow {
  id: number;
  action: string;
  actor_email: string | null;
  target_id: number | null;
  detail: Record<string, unknown>;
  created_at: string;
}

const ROLES = ['user', 'manager', 'admin'];

function Admin({ mode, token }: { mode: LabMode; token: string }) {
  const [name, setName] = useState('');
  const [profileMsg, setProfileMsg] = useState<string | null>(null);
  const [users, setUsers] = useState<UserRow[] | null>(null);
  const [audit, setAudit] = useState<AuditRow[] | null>(null);
  const [denied, setDenied] = useState<string | null>(null);

  useEffect(() => {
    void call<{ display_name?: string }>(mode, '/admin/profile', { token }).then((r) =>
      setName(r.body.display_name ?? ''),
    );
  }, [mode, token]);

  async function saveProfile(e: FormEvent) {
    e.preventDefault();
    const res = await call<{ message?: string }>(mode, '/admin/profile', {
      method: 'PATCH',
      token,
      body: { display_name: name },
    });
    setProfileMsg(res.ok ? 'Perfil salvo.' : (res.body.message ?? `Erro ${res.status}`));
  }

  async function loadUsers() {
    const res = await call<UserRow[] & { message?: string }>(mode, '/admin/users', { token });
    if (res.ok) {
      setUsers(res.body);
      setDenied(null);
    } else {
      setUsers(null);
      setDenied(`${res.status}: ${res.body.message ?? 'acesso negado'}`);
    }
    if (mode === 'secure') {
      const a = await call<AuditRow[]>(mode, '/admin/audit', { token });
      setAudit(a.ok ? a.body : null);
    }
  }

  async function changeRole(id: number, role: string) {
    const res = await call<{ message?: string }>(mode, `/admin/users/${id}/role`, { token, body: { role } });
    if (!res.ok) setDenied(`${res.status}: ${res.body.message ?? 'erro'}`);
    await loadUsers();
  }

  return (
    <>
      <form className="form" onSubmit={saveProfile}>
        <label>
          Nome de exibição
          <input id={`admin-name-${mode}`} value={name} onChange={(e) => setName(e.target.value)} required />
        </label>
        <div className="row">
          <button type="submit" className="btn">
            Salvar perfil
          </button>
          {profileMsg && <span className="small muted">{profileMsg}</span>}
        </div>
      </form>

      <div className="session">
        <div className="row">
          <button type="button" className="btn btn-primary" onClick={loadUsers}>
            Abrir painel de usuários
          </button>
        </div>
        {denied && <p className="error small">{denied}</p>}
        {users && (
          <div className="scroll">
            <table className="table">
              <thead>
                <tr>
                  <th>E-mail</th>
                  <th>Papel</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id}>
                    <td>{u.email}</td>
                    <td>
                      <select
                        id={`role-${mode}-${u.id}`}
                        value={u.role}
                        onChange={(e) => changeRole(u.id, e.target.value)}
                        aria-label={`Papel de ${u.email}`}
                      >
                        {ROLES.map((r) => (
                          <option key={r}>{r}</option>
                        ))}
                      </select>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {mode === 'secure' && audit && (
          <>
            <h3 className="small">Log de auditoria (somente inserção)</h3>
            <ul className="audit">
              {audit.slice(0, 8).map((a) => (
                <li key={a.id} className="small">
                  <strong>{a.action}</strong> por {a.actor_email ?? '?'}
                  {a.target_id ? ` → usuário #${a.target_id}` : ''}{' '}
                  {Object.keys(a.detail).length > 0 && <code>{JSON.stringify(a.detail)}</code>}
                </li>
              ))}
            </ul>
          </>
        )}
        {mode === 'vuln' && users && <p className="small muted">Modo vulnerável: nenhuma ação é registrada.</p>}
      </div>
    </>
  );
}

function AdminPlayground() {
  const { mode } = useLabMode();
  const { session } = useSession(mode);
  return (
    <section className="panel">
      <h2>Perfil e painel</h2>
      <LoginGate mode={mode}>{session && <Admin mode={mode} token={session.token} />}</LoginGate>
    </section>
  );
}

export function AdminPage({ module }: { module: LabModuleInfo }) {
  return (
    <ModulePage
      module={module}
      intro="Papéis: user (nada), manager (vê usuários) e admin (vê, muda papéis e lê a auditoria). Uma conta nova é sempre user: os ataques tentam passar disso."
      playground={<AdminPlayground />}
      attacks={adminAttacks}
    />
  );
}
