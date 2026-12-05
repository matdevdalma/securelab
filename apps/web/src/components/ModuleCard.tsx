import type { LabModuleInfo } from '../lib/api';

const STATUS_LABEL: Record<LabModuleInfo['status'], string> = {
  ready: 'Disponível',
  building: 'Em construção',
  planned: 'Planejado',
};

export function ModuleCard({ module }: { module: LabModuleInfo }) {
  const ready = module.status === 'ready';

  return (
    <article className={`module-card${ready ? ' is-ready' : ' is-planned'}`}>
      <header>
        <h2>{module.name}</h2>
        <span className={`phase status-${module.status}`}>
          {STATUS_LABEL[module.status]} · Fase {module.phase}
        </span>
      </header>
      <p>{module.description}</p>
      {module.attacks.length > 0 && (
        <ul className="attacks">
          {module.attacks.map((attack) => (
            <li key={attack.id}>
              <span>{attack.name}</span>
              <small>{attack.owasp}</small>
            </li>
          ))}
        </ul>
      )}
      {ready && (
        <a className="btn btn-primary card-cta" href={`#/${module.id}`}>
          Abrir laboratório →
        </a>
      )}
    </article>
  );
}
