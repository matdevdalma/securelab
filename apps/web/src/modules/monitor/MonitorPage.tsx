import { useState } from 'react';
import { ModulePage } from '../../components/ModulePage';
import { UntrustedText } from '../../components/UntrustedText';
import { loginAnalyst } from '../../lib/analyst';
import { call, type LabModuleInfo } from '../../lib/api';
import { useLabMode } from '../../lib/lab-mode';
import { useSession } from '../../lib/session';
import { monitorAttacks } from './attacks';

interface EventRow {
  id: number;
  mode: string;
  module: string;
  type: string;
  outcome: 'allowed' | 'blocked' | 'exploited';
  ip: string | null;
  detail: Record<string, unknown>;
  created_at: string;
  title?: string;
  explanation?: string;
}

interface Stats {
  total: number;
  byOutcome: Record<string, number>;
  byModule: Record<string, number>;
}

const OUTCOME_LABEL: Record<EventRow['outcome'], string> = {
  allowed: 'permitido',
  blocked: 'bloqueado',
  exploited: 'explorado',
};

/** "email=ana@x.com userId=3": os detalhes do evento numa linha. */
const detailText = (detail: Record<string, unknown>) =>
  Object.entries(detail)
    .map(([k, v]) => `${k}=${typeof v === 'string' ? v : JSON.stringify(v)}`)
    .join(' ');

function MonitorPlayground() {
  const { mode } = useLabMode();
  const { session, setSession } = useSession('secure');
  const [events, setEvents] = useState<EventRow[] | null>(null);
  const [stats, setStats] = useState<Stats | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // O modo seguro precisa do analista; o vulnerável lê sem login nenhum.
  const token = mode === 'secure' ? session?.token : undefined;
  const canRead = mode === 'vuln' || session?.user.role === 'manager' || session?.user.role === 'admin';

  async function enterAsAnalyst() {
    setError(null);
    try {
      setSession(await loginAnalyst());
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function load() {
    setBusy(true);
    setError(null);
    try {
      const [list, numbers] = await Promise.all([
        call<EventRow[] & { message?: string }>(mode, '/monitor/events?limit=30', { token }),
        call<Stats & { message?: string }>(mode, '/monitor/stats', { token }),
      ]);
      if (!list.ok) {
        setEvents(null);
        setStats(null);
        setError(`${list.status}: ${list.body.message ?? 'sem acesso'}`);
        return;
      }
      setEvents(list.body);
      setStats(numbers.ok ? numbers.body : null);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel">
      <h2>Painel da Central</h2>
      {mode === 'secure' &&
        (session ? (
          <p className="who">
            Logado como <strong>{session.user.email}</strong> <span className="muted">({session.user.role})</span>
            <button type="button" className="link" onClick={() => setSession(null)}>
              Sair
            </button>
          </p>
        ) : (
          <p className="small muted">
            No modo seguro, só quem tem a permissão events:read lê os eventos. Use a conta de demonstração do analista.
          </p>
        ))}

      <div className="row">
        {mode === 'secure' && !session && (
          <button type="button" className="btn" onClick={enterAsAnalyst}>
            Entrar como analista
          </button>
        )}
        <button type="button" className="btn btn-primary" onClick={load} disabled={busy || !canRead}>
          {busy ? 'Carregando…' : 'Atualizar eventos'}
        </button>
      </div>
      {mode === 'secure' && session && !canRead && (
        <p className="small muted">Esta conta é comum: o painel vai responder 403. Saia e entre como analista.</p>
      )}
      {error && <p className="error small">{error}</p>}

      {stats && (
        <p className="small">
          <strong>{stats.total}</strong> eventos · {stats.byOutcome.exploited ?? 0} explorados ·{' '}
          {stats.byOutcome.blocked ?? 0} bloqueados · {stats.byOutcome.allowed ?? 0} permitidos
        </p>
      )}

      {events && events.length === 0 && (
        <p className="small muted">Nenhum evento ainda. Rode um ataque ao lado e atualize.</p>
      )}
      {events && events.length > 0 && (
        <ul className="audit">
          {events.map((e) => (
            <li key={e.id} className="small">
              <strong>{e.title ?? e.type}</strong> <span className="muted">· {e.module} · {OUTCOME_LABEL[e.outcome]}</span>
              <br />
              {/* 🔓 vuln: innerHTML (o XSS do log acontece aqui) · 🔒 secure: textContent */}
              <UntrustedText mode={mode} value={detailText(e.detail)} />
              {e.ip && <span className="muted"> · ip {e.ip}</span>}
              {e.explanation && <p className="muted">{e.explanation}</p>}
            </li>
          ))}
        </ul>
      )}
      {mode === 'vuln' && events && (
        <p className="small muted">Modo vulnerável: estes dados chegaram sem login nenhum.</p>
      )}
    </section>
  );
}

export function MonitorPage({ module }: { module: LabModuleInfo }) {
  return (
    <ModulePage
      module={module}
      intro="Todo ataque do lab vira um evento de segurança. A Central mostra esses eventos e explica cada um. Ela também pode ser atacada: quem lê o log, o que o painel faz com o texto do log e se dá para escrever uma linha falsa."
      playground={<MonitorPlayground />}
      attacks={monitorAttacks}
    />
  );
}
