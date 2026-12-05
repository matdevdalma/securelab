import type { AttackScript } from '../../components/ModulePage';
import { call } from '../../lib/api';
import { newAttacker } from '../../lib/attacker';
import { renderUntrusted } from '../../lib/untrusted';

declare global {
  interface Window {
    __securelabXss?: number;
  }
}

/** HTML que, se for inserido como HTML, executa um JavaScript inofensivo (só incrementa um contador). */
const XSS_PAYLOAD = '<img src="x" onerror="window.__securelabXss=(window.__securelabXss||0)+1">';

export const vaultAttacks: Record<string, AttackScript> = {
  idor: {
    explain: {
      vuln: 'A rota GET /items/:id busca o item só pelo número. Um usuário qualquer troca o id na URL e lê o cofre de outra pessoa.',
      secure: 'Toda consulta filtra por id e pelo dono (user_id do token). Item de outra pessoa responde 404, igual a um id que não existe.',
    },
    run: async (mode, log) => {
      const attacker = await newAttacker(mode, log);
      const found: string[] = [];
      for (let id = 1; id <= 12; id++) {
        const res = await call<{ label?: string; secret?: string; user_id?: number }>(mode, `/vault/items/${id}`, {
          token: attacker.token,
        });
        log(`GET /vault/items/${id} → ${res.status}${res.ok ? `  ${res.body.label}: "${res.body.secret}"` : ''}`);
        if (res.ok && res.body.label) found.push(`${res.body.label} (dono id ${res.body.user_id ?? '?'})`);
      }
      return found.length
        ? { verdict: 'exploited', summary: `${found.length} item(ns) de outras pessoas lidos: ${found.join(', ')}.` }
        : { verdict: 'blocked', summary: 'nenhum item de outra pessoa foi aberto.' };
    },
  },

  'stored-xss': {
    explain: {
      vuln: 'O nome do item é guardado com o HTML que veio e esta página o insere como HTML (innerHTML). Um <img onerror> vira JavaScript rodando no navegador de quem abrir o cofre.',
      secure: 'A página insere o nome como texto (textContent; em JSX, {texto}), então o HTML aparece literalmente. O servidor ainda recusa < e > no nome, como camada extra.',
    },
    run: async (mode, log) => {
      const attacker = await newAttacker(mode, log);
      log(`POST /vault/items  label = ${XSS_PAYLOAD}`);
      const created = await call<{ id?: number; message?: string }>(mode, '/vault/items', {
        token: attacker.token,
        body: { label: XSS_PAYLOAD, secret: 'qualquer' },
      });
      log(`← ${created.status} ${JSON.stringify(created.body)}`);
      if (!created.ok) return { verdict: 'blocked', summary: `o servidor recusou o nome: ${created.body.message ?? created.status}` };

      // Mostra o nome do jeito que a lista do cofre mostra, e vê se algum script rodou.
      const list = await call<{ label: string }[]>(mode, '/vault/items', { token: attacker.token });
      const before = window.__securelabXss ?? 0;
      const sandbox = document.createElement('div');
      sandbox.hidden = true;
      document.body.append(sandbox);
      for (const item of list.body) renderUntrusted(mode, item.label, sandbox.appendChild(document.createElement('span')));
      await new Promise((r) => setTimeout(r, 400));
      sandbox.remove();

      const ran = (window.__securelabXss ?? 0) - before;
      log(`scripts executados ao exibir a lista: ${ran}`);
      return ran > 0
        ? { verdict: 'exploited', summary: 'o HTML do nome virou JavaScript executando na página. Poderia roubar dados ou agir como a vítima.' }
        : { verdict: 'blocked', summary: 'o nome apareceu como texto; nenhum script rodou.' };
    },
  },

  plaintext: {
    explain: {
      vuln: 'Os segredos vão para o banco do jeito que chegaram. Quem tiver uma cópia do banco (backup vazado, SQL injection) lê todas as senhas.',
      secure: 'Os segredos são cifrados com AES-256-GCM antes de chegar ao banco, com IV aleatório e presos ao dono (AAD). No banco só existe texto cifrado.',
    },
    offlineNote: 'Este ataque precisa do banco vazado, então não roda pelo navegador. Ele é demonstrado em apps/api/tests/vault.test.ts.',
  },
};
