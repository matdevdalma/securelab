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

declare global {
  interface Window {
    __securelabXss?: number;
  }
}

/** HTML que, se for inserido como HTML, executa um JavaScript inofensivo (só incrementa um contador). */
export const XSS_PAYLOAD = '<img src="x" onerror="window.__securelabXss=(window.__securelabXss||0)+1">';

/**
 * Exibe os textos do jeito do modo (num elemento escondido) e conta quantos scripts rodaram.
 * É assim que os ataques de XSS do lab provam, no próprio navegador, se o payload executou.
 */
export async function scriptsRunWhileRendering(mode: LabMode, values: string[]): Promise<number> {
  const before = window.__securelabXss ?? 0;
  const sandbox = document.createElement('div');
  sandbox.hidden = true;
  document.body.append(sandbox);
  for (const value of values) renderUntrusted(mode, value, sandbox.appendChild(document.createElement('span')));
  await new Promise((r) => setTimeout(r, 400)); // o onerror da imagem dispara de forma assíncrona
  sandbox.remove();
  return (window.__securelabXss ?? 0) - before;
}
