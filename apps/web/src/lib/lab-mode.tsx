import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';

export type LabMode = 'vuln' | 'secure';

interface LabModeContextValue {
  mode: LabMode;
  setMode: (mode: LabMode) => void;
}

const LabModeContext = createContext<LabModeContextValue | null>(null);
const STORAGE_KEY = 'securelab:mode';

export function LabModeProvider({ children }: { children: ReactNode }) {
  const [mode, setMode] = useState<LabMode>(() =>
    localStorage.getItem(STORAGE_KEY) === 'vuln' ? 'vuln' : 'secure',
  );

  useEffect(() => {
    localStorage.setItem(STORAGE_KEY, mode);
    document.documentElement.dataset.mode = mode;
  }, [mode]);

  return <LabModeContext.Provider value={{ mode, setMode }}>{children}</LabModeContext.Provider>;
}

export function useLabMode(): LabModeContextValue {
  const ctx = useContext(LabModeContext);
  if (!ctx) throw new Error('useLabMode precisa estar dentro de <LabModeProvider>');
  return ctx;
}
