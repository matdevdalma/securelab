# SecureLab

[![CI](https://github.com/matdevdalma/securelab/actions/workflows/ci.yml/badge.svg)](https://github.com/matdevdalma/securelab/actions/workflows/ci.yml)

Laboratório de segurança web em que cada funcionalidade existe em **duas versões**:

- 🔓 **Vulnerável**: escrita com falhas reais e comuns, que você pode explorar pelo próprio site.
- 🔒 **Segura**: a mesma funcionalidade, corrigida.

Cada ataque tem um **teste automatizado** que o executa contra as duas versões: ele precisa funcionar na vulnerável e ser bloqueado na segura.

![Tela inicial do SecureLab: os cinco módulos e seus ataques, com o seletor Vulnerável / Seguro](docs/home.png)

### O mesmo ataque, nas duas versões

| | 🔓 Vulnerável | 🔒 Seguro |
|---|---|---|
| **IDOR**: uma conta comum tenta ler o cofre de outra pessoa trocando o id na URL | ![IDOR no modo vulnerável: dois itens da vítima lidos](docs/idor-vuln.png) | ![IDOR no modo seguro: todas as respostas 404](docs/idor-secure.png) |
| **Papel forjado**: o atacante descobre o segredo do JWT e assina um token de admin | ![Papel forjado no modo vulnerável: lista de usuários obtida](docs/forged-role-vuln.png) | ![Papel forjado no modo seguro: token recusado com 401](docs/forged-role-secure.png) |
| **CSRF no login (OAuth2)**: o atacante manda à vítima o link de retorno da conta dele | ![CSRF no OAuth no modo vulnerável: a vítima fica logada na conta do atacante](docs/oauth-csrf-vuln.png) | ![CSRF no OAuth no modo seguro: state não bate, 400](docs/oauth-csrf-secure.png) |
| **XSS pelo log**: um "e-mail" com HTML num login falho chega ao painel do analista | ![XSS pelo log no modo vulnerável: o script roda no painel](docs/log-xss-vuln.png) | ![XSS pelo log no modo seguro: o HTML aparece como texto](docs/log-xss-secure.png) |

> ⚠️ O modo vulnerável é inseguro de propósito. Ele roda num banco separado e descartável, só com dados falsos. Nunca digite uma senha real nele.

## Módulos

| Módulo | Status | Ataques demonstrados |
|---|---|---|
| Cadastro e login | ✅ Fase 1 | SQL injection, força bruta, enumeração de usuários, hash MD5, JWT com segredo fraco |
| Cofre de senhas | ✅ Fase 1 | IDOR, segredos em texto puro, XSS armazenado |
| Painel admin | ✅ Fase 1 | Mass assignment, rota sem autorização, papel forjado no token |
| Central de monitoramento | ✅ Fase 2 | Log de todos os ataques com explicação de cada evento; log exposto, XSS pelo log, log forging |
| Login social (OAuth2) | ✅ Fase 3 | CSRF sem `state`, código interceptado sem PKCE, `redirect_uri` frouxo |
| Headers HTTP | ✅ | Modo seguro com `helmet`; o vulnerável expõe `X-Powered-By` e não envia CSP |

## Stack

- **API:** Node.js 24, TypeScript, Express 5, PostgreSQL (`pg` com SQL puro), Zod
- **Web:** React 19, Vite
- **Segurança:** argon2id, JWT (jose), express-rate-limit, helmet
- **Testes:** Vitest + Supertest + PGlite (PostgreSQL em memória, sem Docker no CI)
- **Infra:** Docker Compose (dois bancos isolados), GitHub Actions

## Arquitetura

```
apps/
  api/
    src/
      modules/<módulo>/
        vuln.ts      ← versão vulnerável
        secure.ts    ← versão corrigida
        index.ts     ← metadados (nome, ataques, categoria OWASP)
      routes/lab.ts  ← monta /api/vuln/<módulo> e /api/secure/<módulo>
      db/            ← pools separados por modo + migrações SQL
      lib/security-events.ts ← log de eventos de segurança
    tests/
  web/               ← site com o seletor Vulnerável / Seguro
```

Os dois modos usam **bancos diferentes**: um SQL injection no modo vulnerável não alcança os dados nem o log do modo seguro.

## Módulo: Cadastro e login

| Ataque | 🔓 Vulnerável ([vuln.ts](apps/api/src/modules/auth/vuln.ts)) | 🔒 Seguro ([secure.ts](apps/api/src/modules/auth/secure.ts)) |
|---|---|---|
| SQL injection | Query montada concatenando texto: `admin@securelab.dev' --` entra sem senha | Queries parametrizadas + validação com Zod |
| Força bruta | Tentativas ilimitadas | Conta bloqueada após 5 erros + rate limit de 20 tentativas/15 min por IP |
| Enumeração de usuários | "E-mail não cadastrado" ≠ "Senha incorreta" | Mesma mensagem e mesmo tempo de resposta (argon2 roda mesmo sem usuário) |
| Hash fraco | MD5 sem salt | argon2id + política de senha (12+ caracteres, fora da lista de comuns) |
| JWT | Segredo `secret`, validade de 7 dias, papel dentro do token | Segredo forte, 15 min, papel lido do banco; refresh token rotativo em cookie `httpOnly` com detecção de reuso |

Cada linha tem testes em [tests/auth.test.ts](apps/api/tests/auth.test.ts) que executam o ataque nas duas versões.

## Módulo: Cofre de senhas

| Ataque | 🔓 Vulnerável ([vuln.ts](apps/api/src/modules/vault/vuln.ts)) | 🔒 Seguro ([secure.ts](apps/api/src/modules/vault/secure.ts)) |
|---|---|---|
| IDOR | `GET /items/:id` não confere o dono: trocar o número lê (ou apaga) o cofre de outra pessoa | Toda consulta filtra por `id` **e** `user_id`; item alheio responde 404, igual a um inexistente |
| Texto puro | Segredo gravado como veio | AES-256-GCM com IV aleatório, preso ao dono pelo AAD ([vault-crypto.ts](apps/api/src/lib/vault-crypto.ts)) |
| XSS armazenado | Nome do item inserido na página com `innerHTML` | Inserido como texto (`textContent`); o servidor ainda recusa `<` e `>` |

Testes: [tests/vault.test.ts](apps/api/tests/vault.test.ts).

## Módulo: Painel admin

| Ataque | 🔓 Vulnerável ([vuln.ts](apps/api/src/modules/admin/vuln.ts)) | 🔒 Seguro ([secure.ts](apps/api/src/modules/admin/secure.ts)) |
|---|---|---|
| Mass assignment | `PATCH /profile` grava qualquer coluna enviada, inclusive `role` | Allowlist com `z.strictObject`: só `display_name` |
| Autorização ausente | Mudar papel só exige estar logado | RBAC com permissões ([permissions.ts](apps/api/src/modules/admin/permissions.ts)): `user`, `manager`, `admin` |
| Papel forjado | O papel vem de dentro do token | O papel vem do banco a cada requisição |
| Auditoria | Nenhuma ação registrada | `audit_log` somente inserção, garantido por trigger no PostgreSQL |

Testes: [tests/admin.test.ts](apps/api/tests/admin.test.ts).

## Módulo: Central de monitoramento

Todo ataque do lab vira um evento de segurança. A Central lista os eventos e explica cada um com um catálogo escrito à mão ([catalog.ts](apps/api/src/modules/monitor/catalog.ts)): sem custo e sem serviço externo, e um teste garante que todo evento emitido tem explicação. A própria Central também é atacável:

| Ataque | 🔓 Vulnerável ([vuln.ts](apps/api/src/modules/monitor/vuln.ts)) | 🔒 Seguro ([secure.ts](apps/api/src/modules/monitor/secure.ts)) |
|---|---|---|
| Log exposto | `GET /events` responde sem login, com e-mail e IP completos | Exige a permissão `events:read` (analista, `manager` ou `admin`); e-mail e IP mascarados |
| XSS pelo log | Um "e-mail" com `<img onerror>` num login falho é desenhado com `innerHTML` no painel do analista | O servidor barra a entrada e o painel desenha o detalhe como texto (`textContent`) |
| Log forging | `/events.log` em texto puro: uma quebra de linha no e-mail cria uma linha falsa ("login do admin") | Exportação em JSON Lines: cada evento é uma linha, e a quebra de linha vira dado |

Para ver o modo seguro, entre com a conta de demonstração `analista@securelab.dev` (botão na própria página). Testes: [tests/monitor.test.ts](apps/api/tests/monitor.test.ts).

## Módulo: Login social (OAuth2)

O lab traz o próprio provedor de identidade, o **LabID** ([provider/](apps/api/src/provider)), com tela de consentimento e as contas `ana` (vítima) e `atacante`. Assim o fluxo inteiro roda sem Google nem GitHub.

| Ataque | 🔓 Vulnerável ([vuln.ts](apps/api/src/modules/oauth/vuln.ts)) | 🔒 Seguro ([secure.ts](apps/api/src/modules/oauth/secure.ts)) |
|---|---|---|
| CSRF no login | Sem `state`: o link de retorno do atacante loga a vítima na conta dele | `state` aleatório num cookie `httpOnly`, comparado em tempo constante |
| Código interceptado | Sem PKCE: um código vazado vira token da vítima | PKCE S256: sem o `code_verifier` o provedor recusa e queima o código |
| `redirect_uri` frouxo | Aceita qualquer endereço que comece com o do site (`http://site@atacante.dev`) | Igualdade exata com o endereço cadastrado |
| Token na URL | O access token volta no endereço (`#/oauth?token=...`) | A sessão volta como cookie `httpOnly`; o site troca por um access token em `/auth/refresh` |

Testes: [tests/oauth.test.ts](apps/api/tests/oauth.test.ts).

## Como rodar

**Jeito rápido (sem Docker):** a API usa PostgreSQL em memória ([PGlite](https://pglite.dev)), e os dados somem ao reiniciar.

```bash
npm install
npm run dev:lite     # API em :3333 e site em http://localhost:5173
```

**Com PostgreSQL de verdade** (pré-requisito: Docker):

```bash
npm install
cp .env.example .env
npm run db:up        # sobe os dois PostgreSQL
npm run db:migrate   # cria as tabelas nos dois bancos
npm run db:seed      # cria as contas-alvo do lab
npm run dev
```

Outros comandos:

```bash
npm test             # testes da API
npm run typecheck
npm run build
npm run db:reset     # apaga e recria os bancos
```
