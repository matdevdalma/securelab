// Explicação de cada tipo de evento que o lab registra.
// A ideia original era gerar a explicação com IA; um catálogo escrito à mão faz o mesmo papel,
// sem custo e sem depender de serviço externo. Um teste garante que todo evento emitido está aqui.

export interface EventInfo {
  /** Nome curto para a tabela. */
  title: string;
  /** O que aconteceu e por que importa, em uma ou duas frases. */
  explanation: string;
}

export const EVENT_CATALOG: Record<string, EventInfo> = {
  // ── Cadastro e login
  login_success: {
    title: 'Login com sucesso',
    explanation: 'Alguém entrou com e-mail e senha corretos. Sozinho é normal; muitos seguidos de IPs diferentes podem indicar senhas vazadas sendo testadas.',
  },
  login_failed: {
    title: 'Login recusado',
    explanation: 'Senha errada ou e-mail inexistente. Uma sequência deles para a mesma conta é o sinal clássico de força bruta.',
  },
  invalid_login_input: {
    title: 'Entrada inválida no login',
    explanation: 'O login recebeu algo que não é um e-mail (HTML, quebras de linha, SQL). A validação barrou, e o valor foi guardado só como dado, para análise.',
  },
  sqli_login_bypass: {
    title: 'SQL injection no login',
    explanation: 'O e-mail tinha aspas ou comentário SQL, e a query montada com concatenação deixou entrar sem senha. A correção é usar queries parametrizadas.',
  },
  account_locked: {
    title: 'Conta bloqueada',
    explanation: 'A conta errou a senha 5 vezes seguidas e ficou travada por 15 minutos. É isso que torna a força bruta inviável.',
  },
  rate_limited: {
    title: 'Limite de tentativas',
    explanation: 'O mesmo IP passou de 20 tentativas de login em 15 minutos e passou a receber 429.',
  },
  invalid_token: {
    title: 'Token inválido',
    explanation: 'Chegou um JWT com assinatura errada, vencido ou de outro emissor. Pode ser um token forjado ou só uma sessão expirada.',
  },
  refresh_token_reuse: {
    title: 'Reuso de refresh token',
    explanation: 'Um refresh token já usado apareceu de novo: sinal de que foi copiado. A sessão inteira (família de tokens) foi revogada.',
  },
  jwt_forged_role: {
    title: 'Papel forjado no token',
    explanation: 'O token dizia um papel diferente do que está no banco. Só acontece quando alguém descobre o segredo e assina o próprio token.',
  },

  // ── Cofre de senhas
  idor_read: {
    title: 'IDOR: leitura de item alheio',
    explanation: 'Uma conta leu um item do cofre de outra pessoa só trocando o número na URL, porque a rota não conferia o dono.',
  },
  idor_delete: {
    title: 'IDOR: exclusão de item alheio',
    explanation: 'Uma conta apagou um item que não era dela trocando o id. Mesma falha do IDOR de leitura, com estrago maior.',
  },
  idor_attempt: {
    title: 'Tentativa de IDOR barrada',
    explanation: 'Uma conta pediu um item que não é dela. A consulta filtra por dono e respondeu 404, igual a um item inexistente.',
  },
  xss_payload_stored: {
    title: 'XSS armazenado',
    explanation: 'Um nome com HTML foi salvo como veio. Quem abrir a lista com innerHTML executa o script do atacante.',
  },
  vault_tampering: {
    title: 'Cofre adulterado',
    explanation: 'Um segredo cifrado não passou na verificação do AES-GCM: foi alterado no banco ou copiado para outro dono.',
  },

  // ── Painel admin
  mass_assignment: {
    title: 'Mass assignment',
    explanation: 'Alguém mandou o campo "role" ao editar o próprio perfil, tentando se promover. A allowlist do modo seguro recusa campos extras.',
  },
  missing_authorization: {
    title: 'Rota sem autorização',
    explanation: 'Uma conta sem permissão mudou o papel de alguém, porque a rota só conferia se havia login, e não a permissão.',
  },
  access_denied: {
    title: 'Acesso negado',
    explanation: 'Uma conta tentou usar uma função que o papel dela não permite (RBAC) e recebeu 403.',
  },

  // ── Login social (OAuth)
  oauth_login: {
    title: 'Login social',
    explanation: 'Alguém entrou pelo provedor LabID. O SecureLab trocou o código pelo e-mail da pessoa e abriu a sessão.',
  },
  oauth_state_mismatch: {
    title: 'OAuth sem state válido',
    explanation: 'O retorno do provedor chegou sem o state que este navegador gerou. É o sinal de um link de login preparado por outra pessoa (CSRF no login).',
  },
  oauth_pkce_failed: {
    title: 'Código OAuth sem PKCE',
    explanation: 'Alguém tentou trocar um código de autorização sem o code_verifier certo. Só quem iniciou o login tem o verifier, então um código roubado não serve.',
  },
  oauth_code_reuse: {
    title: 'Código OAuth reutilizado',
    explanation: 'Um código de autorização já usado foi apresentado de novo. Códigos valem uma vez só, por 1 minuto.',
  },
  oauth_redirect_uri_loose: {
    title: 'Código enviado a outro site',
    explanation: 'O cadastro do app no provedor aceita qualquer endereço que comece com o do site, e o código foi entregue a um domínio do atacante.',
  },
  oauth_redirect_uri_rejected: {
    title: 'redirect_uri recusado',
    explanation: 'O pedido de login trazia um endereço de retorno diferente do cadastrado. O provedor recusou sem redirecionar.',
  },
};

/** Para um tipo que ainda não está no catálogo: mostra o próprio nome em vez de quebrar a tela. */
export function describeEvent(type: string): EventInfo {
  return EVENT_CATALOG[type] ?? { title: type, explanation: 'Evento sem descrição no catálogo.' };
}
