import type { LabMode } from './lab-mode';

/**
 * Insere um texto vindo do usuário (ou do servidor) num elemento da página.
 *  🔓 vuln:   innerHTML: o texto vira HTML, e um <img onerror=...> executa JavaScript (XSS).
 *  🔒 secure: textContent: o texto é sempre só texto; "<img>" aparece literalmente na tela.
 * (Em JSX, {texto} já faz o equivalente seguro; o perigo é dangerouslySetInnerHTML.)
 */
export function renderUntrusted(mode: LabMode, value: string, el: HTMLElement): void {
  if (mode === 'vuln') el.innerHTML = value;
  else el.textContent = value;
}
