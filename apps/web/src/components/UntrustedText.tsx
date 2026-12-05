import { useEffect, useRef } from 'react';
import type { LabMode } from '../lib/lab-mode';
import { renderUntrusted } from '../lib/untrusted';

/** Mostra um texto não confiável do jeito de cada modo (veja renderUntrusted). */
export function UntrustedText({ mode, value }: { mode: LabMode; value: string }) {
  const ref = useRef<HTMLSpanElement>(null);
  useEffect(() => {
    if (ref.current) renderUntrusted(mode, value, ref.current);
  }, [mode, value]);
  return <span ref={ref} />;
}
