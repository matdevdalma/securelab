import { useLabMode } from '../lib/lab-mode';

export function ModeToggle({ vulnEnabled }: { vulnEnabled: boolean }) {
  const { mode, setMode } = useLabMode();

  return (
    <div className="mode-toggle" role="radiogroup" aria-label="Modo do laboratório">
      <button
        type="button"
        role="radio"
        aria-checked={mode === 'vuln'}
        className="mode-option vuln"
        disabled={!vulnEnabled}
        title={vulnEnabled ? undefined : 'Modo vulnerável desligado neste servidor'}
        onClick={() => setMode('vuln')}
      >
        🔓 Vulnerável
      </button>
      <button
        type="button"
        role="radio"
        aria-checked={mode === 'secure'}
        className="mode-option secure"
        onClick={() => setMode('secure')}
      >
        🔒 Seguro
      </button>
    </div>
  );
}
