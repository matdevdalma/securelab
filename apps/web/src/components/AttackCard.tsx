import { useEffect, useRef, useState } from 'react';
import type { LabMode } from '../lib/lab-mode';

export type Verdict = 'exploited' | 'blocked';

export interface AttackOutcome {
  verdict: Verdict;
  summary: string;
}

export type AttackRunner = (mode: LabMode, log: (line: string) => void) => Promise<AttackOutcome>;

interface Props {
  name: string;
  owasp: string;
  mode: LabMode;
  explanation: string;
  run?: AttackRunner;
  /** Texto quando o ataque não roda no navegador (ex.: exige acesso ao banco). */
  offlineNote?: string;
}

export function AttackCard({ name, owasp, mode, explanation, run, offlineNote }: Props) {
  const [running, setRunning] = useState(false);
  const [lines, setLines] = useState<string[]>([]);
  const [outcome, setOutcome] = useState<AttackOutcome | null>(null);
  const logRef = useRef<HTMLPreElement>(null);

  // Mantém a última linha do registro à vista enquanto o ataque roda.
  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [lines]);

  async function execute() {
    if (!run) return;
    setRunning(true);
    setLines([]);
    setOutcome(null);
    try {
      setOutcome(await run(mode, (line) => setLines((prev) => [...prev, line])));
    } catch (err) {
      setLines((prev) => [...prev, `Erro: ${(err as Error).message}`]);
    } finally {
      setRunning(false);
    }
  }

  return (
    <article className="attack-card">
      <header>
        <div>
          <h3>{name}</h3>
          <small className="muted">{owasp}</small>
        </div>
        {run ? (
          <button type="button" className="btn btn-attack" onClick={execute} disabled={running}>
            {running ? 'Atacando…' : 'Executar ataque'}
          </button>
        ) : (
          <span className="badge">Coberto por teste</span>
        )}
      </header>

      <p>{explanation}</p>
      {!run && offlineNote && <p className="muted small">{offlineNote}</p>}

      {lines.length > 0 && (
        <pre className="attack-log" aria-live="polite" ref={logRef}>
          {lines.join('\n')}
        </pre>
      )}

      {outcome && (
        <p className={`verdict verdict-${outcome.verdict}`} role="status">
          {outcome.verdict === 'exploited' ? '💥 Explorado: ' : '🛡️ Bloqueado: '}
          {outcome.summary}
        </p>
      )}
    </article>
  );
}
