import type { ReactNode } from 'react';
import type { LabModuleInfo } from '../lib/api';
import type { LabMode } from '../lib/lab-mode';
import { useLabMode } from '../lib/lab-mode';
import { AttackCard, type AttackRunner } from './AttackCard';

export interface AttackScript {
  explain: Record<LabMode, string>;
  run?: AttackRunner;
  offlineNote?: string;
}

interface Props {
  module: LabModuleInfo;
  intro: ReactNode;
  /** Painel da esquerda: a funcionalidade em si, para experimentar. */
  playground: ReactNode;
  attacks: Record<string, AttackScript>;
}

/** Moldura comum das páginas de módulo: experimente à esquerda, ataques à direita. */
export function ModulePage({ module, intro, playground, attacks }: Props) {
  const { mode } = useLabMode();

  return (
    <>
      <a href="#/" className="back">
        ← Todos os módulos
      </a>
      <header className="page-header">
        <h1>{module.name}</h1>
        <p className="muted">{intro}</p>
      </header>

      {/* key={mode}: ao trocar de modo, resultados e formulários voltam ao estado inicial */}
      <div className="lab-layout" key={mode}>
        {playground}

        <section className="attack-list">
          <h2>Ataques</h2>
          {module.attacks.map((attack) => {
            const script = attacks[attack.id];
            if (!script) return null;
            return (
              <AttackCard
                key={attack.id}
                name={attack.name}
                owasp={attack.owasp}
                mode={mode}
                explanation={script.explain[mode]}
                run={script.run}
                offlineNote={script.offlineNote}
              />
            );
          })}
        </section>
      </div>
    </>
  );
}
