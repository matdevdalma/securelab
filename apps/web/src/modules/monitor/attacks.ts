import type { AttackScript } from '../../components/ModulePage';
import { loginAnalyst } from '../../lib/analyst';
import { call } from '../../lib/api';
import type { LabMode } from '../../lib/lab-mode';
import { scriptsRunWhileRendering, XSS_PAYLOAD } from '../../lib/untrusted';

interface EventRow {
  type: string;
  ip: string | null;
  detail: Record<string, unknown>;
}

/** Um login falho com o "e-mail" que o atacante escolher: o jeito de escrever no log sem ter conta. */
async function failLogin(mode: LabMode, email: string, log: (l: string) => void) {
  log(`POST /auth/login ${JSON.stringify({ email, password: 'qualquer' })}`);
  const res = await call<{ message?: string }>(mode, '/auth/login', { body: { email, password: 'qualquer' } });
  log(`← ${res.status} ${res.body.message ?? ''}`);
}

/** No modo seguro só o analista lê os eventos; no vulnerável, ninguém precisa de login. */
async function readerToken(mode: LabMode, log: (l: string) => void): Promise<string | undefined> {
  if (mode === 'vuln') {
    log('lendo os eventos SEM login (nenhum token)');
    return undefined;
  }
  const analyst = await loginAnalyst();
  log(`o analista entra para ler os eventos (${analyst.user.email}, papel ${analyst.user.role})`);
  return analyst.token;
}

// O servidor ainda acrescenta " ip=<IP real>" no fim, e a linha falsa fica idêntica a uma verdadeira.
const FORGED_LINE = '2026-01-01T00:00:00.000Z [auth] login_success allowed email=admin@securelab.dev';

export const monitorAttacks: Record<string, AttackScript> = {
  'logs-exposed': {
    explain: {
      vuln: 'As rotas da Central não pedem login. Qualquer pessoa na internet lê o e-mail, o IP e o navegador de quem usou o lab.',
      secure: 'Ler eventos exige login e a permissão events:read (papéis manager e admin). E mesmo quem pode ler vê o e-mail e o IP mascarados (a***@empresa.com, 203.0.113.x).',
    },
    run: async (mode, log) => {
      await failLogin(mode, 'alguem@empresa.com', log);
      log('GET /monitor/events (sem token)');
      const res = await call<EventRow[] & { message?: string }>(mode, '/monitor/events');
      if (!res.ok) {
        log(`← ${res.status} ${res.body.message ?? ''}`);
        return { verdict: 'blocked', summary: `sem login, a Central respondeu ${res.status}.` };
      }
      const first = res.body[0];
      log(`← 200: ${res.body.length} eventos; o último: ${JSON.stringify({ email: first?.detail.email, ip: first?.ip })}`);
      return { verdict: 'exploited', summary: 'sem login nenhum, os eventos vieram com e-mail e IP completos.' };
    },
  },

  'log-xss': {
    explain: {
      vuln: 'O detalhe do evento vai cru para o painel, que o insere com innerHTML. Um "e-mail" como <img onerror=...> num login falho vira JavaScript no navegador do analista.',
      secure: 'O login recusa a entrada, mas a registra como dado. A API devolve JSON e o painel insere o texto com textContent: a tag aparece na tela, sem executar.',
    },
    run: async (mode, log) => {
      await failLogin(mode, XSS_PAYLOAD, log);
      const token = await readerToken(mode, log);
      const res = await call<EventRow[]>(mode, '/monitor/events', { token });
      const emails = (res.ok ? res.body : [])
        .map((e) => e.detail.email)
        .filter((v): v is string => typeof v === 'string');
      const ran = await scriptsRunWhileRendering(mode, emails);
      log(`scripts executados ao exibir o painel: ${ran}`);
      return ran > 0
        ? { verdict: 'exploited', summary: 'o "e-mail" virou JavaScript rodando no painel do analista.' }
        : { verdict: 'blocked', summary: 'o HTML apareceu como texto no painel; nenhum script rodou.' };
    },
  },

  'log-forging': {
    explain: {
      vuln: 'A exportação em texto cola os valores como vieram. Uma quebra de linha dentro do e-mail começa uma linha nova, que parece um login bem-sucedido do admin.',
      secure: 'A exportação é JSON Lines: cada evento é um JSON.stringify numa linha, e a quebra de linha dentro de um valor vira "\\n", não uma linha nova.',
    },
    run: async (mode, log) => {
      await failLogin(mode, `x\n${FORGED_LINE}`, log);
      const token = await readerToken(mode, log);
      log('GET /monitor/events.log (a exportação do log)');
      const res = await call<string>(mode, '/monitor/events.log', { token });
      const text = typeof res.body === 'string' ? res.body : JSON.stringify(res.body);
      const lines = text.trim().split('\n');
      const forged = lines.find((l) => l.startsWith(FORGED_LINE));
      log(`← ${res.status}: ${lines.length} linhas`);
      if (forged) log(`linha falsa: ${forged}`);
      return forged
        ? { verdict: 'exploited', summary: 'o log ganhou um "login do admin" que nunca aconteceu.' }
        : { verdict: 'blocked', summary: 'cada evento ficou numa linha só; a quebra de linha virou dado.' };
    },
  },
};
