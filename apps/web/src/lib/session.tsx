import { createContext, useContext, useState, type ReactNode } from 'react';
import type { LabMode } from './lab-mode';

export interface SessionUser {
  id: number;
  email: string;
  role: string;
}

export interface Session {
  token: string;
  user: SessionUser;
}

interface SessionContextValue {
  sessions: Partial<Record<LabMode, Session>>;
  setSession: (mode: LabMode, session: Session | null) => void;
}

const SessionContext = createContext<SessionContextValue | null>(null);

/**
 * Uma sessão por modo, só em memória: o access token não vai para o localStorage,
 * onde qualquer script injetado (XSS) conseguiria lê-lo. Recarregar a página desloga.
 */
export function SessionProvider({ children }: { children: ReactNode }) {
  const [sessions, setSessions] = useState<Partial<Record<LabMode, Session>>>({});

  const setSession = (mode: LabMode, session: Session | null) =>
    setSessions((prev) => {
      const next = { ...prev };
      if (session) next[mode] = session;
      else delete next[mode];
      return next;
    });

  return <SessionContext.Provider value={{ sessions, setSession }}>{children}</SessionContext.Provider>;
}

export function useSession(mode: LabMode) {
  const ctx = useContext(SessionContext);
  if (!ctx) throw new Error('useSession precisa estar dentro de <SessionProvider>');
  return {
    session: ctx.sessions[mode] ?? null,
    setSession: (s: Session | null) => ctx.setSession(mode, s),
  };
}
