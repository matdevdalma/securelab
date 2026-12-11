import { useEffect, useState, type ComponentType } from 'react';
import { ModeToggle } from './components/ModeToggle';
import { ModuleCard } from './components/ModuleCard';
import { fetchModules, type LabModuleInfo, type ModulesResponse } from './lib/api';
import { useLabMode } from './lib/lab-mode';
import { useHashRoute } from './lib/router';
import { AdminPage } from './modules/admin/AdminPage';
import { AuthPage } from './modules/auth/AuthPage';
import { MonitorPage } from './modules/monitor/MonitorPage';
import { LabIdPage } from './modules/oauth/LabIdPage';
import { OAuthPage } from './modules/oauth/OAuthPage';
import { VaultPage } from './modules/vault/VaultPage';

/** Páginas dos módulos prontos, pelo id que vem da API. */
const MODULE_PAGES: Record<string, ComponentType<{ module: LabModuleInfo }>> = {
  auth: AuthPage,
  vault: VaultPage,
  admin: AdminPage,
  monitor: MonitorPage,
  oauth: OAuthPage,
};

export function App() {
  const { mode, setMode } = useLabMode();
  const route = useHashRoute();
  const [data, setData] = useState<ModulesResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    fetchModules(controller.signal)
      .then(setData)
      .catch((err: Error) => {
        if (err.name !== 'AbortError') setError(err.message);
      });
    return () => controller.abort();
  }, []);

  // Se o servidor desligou o modo vulnerável, volta para o seguro.
  useEffect(() => {
    if (data && !data.vulnEnabled && mode === 'vuln') setMode('secure');
  }, [data, mode, setMode]);

  // O que vem depois do "?" são parâmetros (#/oauth?mode=...), não parte do id.
  const moduleId = (route.split('?')[0] ?? '').replace(/^\//, '');
  const isLabId = moduleId === 'labid';
  const current = data?.modules.find((m) => m.id === moduleId && m.status === 'ready');
  const Page = current ? MODULE_PAGES[current.id] : undefined;

  return (
    <>
      <header className="topbar">
        <a href="#/" className="brand">
          <span className="logo" aria-hidden>
            ◆
          </span>{' '}
          SecureLab
        </a>
        <ModeToggle vulnEnabled={data?.vulnEnabled ?? true} />
      </header>

      {mode === 'vuln' && (
        <div className="vuln-banner" role="alert">
          Modo vulnerável ativo: tudo aqui é inseguro de propósito. Use apenas dados falsos, nunca uma senha real.
        </div>
      )}

      <main>
        {error && <p className="error">Não foi possível falar com a API: {error}</p>}
        {!data && !error && <p className="muted">Carregando módulos…</p>}

        {isLabId && <LabIdPage />}

        {data && current && Page && <Page module={current} />}

        {data && !Page && !isLabId && (
          <>
            <section className="hero">
              <h1>Ataque. Veja quebrar. Veja a correção.</h1>
              <p>
                Cada funcionalidade deste site existe em duas versões. Na{' '}
                <strong className="t-vuln">vulnerável</strong>, os ataques funcionam; na{' '}
                <strong className="t-secure">segura</strong>, as mesmas tentativas são bloqueadas. E cada ataque é
                coberto por um teste automatizado.
              </p>
            </section>
            <section className="module-grid">
              {data.modules.map((m) => (
                <ModuleCard key={m.id} module={m} />
              ))}
            </section>
          </>
        )}
      </main>
    </>
  );
}
