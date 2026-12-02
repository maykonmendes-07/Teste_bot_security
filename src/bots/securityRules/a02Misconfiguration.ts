import { createAuthenticatedContext } from '../../core/auth.js';
import { sanitizeHeaders } from '../../core/sanitizer.js';
import { buildFinding } from '../botUtils.js';
import type { SecurityRuleContext } from './types.js';

/** Analisa diretivas fracas comuns em cabeçalhos Content-Security-Policy existentes. */
export function analyzeCspHeader(csp: string): string[] {
  const issues: string[] = [];
  const lower = csp.toLowerCase();
  if (!lower.trim()) return issues;

  if (lower.includes("'unsafe-inline'")) {
    issues.push("permite 'unsafe-inline' (execução de scripts/estilos inline)");
  }
  if (lower.includes("'unsafe-eval'")) {
    issues.push("permite 'unsafe-eval' (avaliação dinâmica eval)");
  }
  if (/(?:^|;\s*)(?:default-src|script-src)\s+[^;]*\*/.test(lower)) {
    issues.push('usa wildcard (*) em default-src ou script-src');
  }
  return issues;
}

export async function runA02MisconfigurationRules(ruleCtx: SecurityRuleContext): Promise<void> {
  const { ctx, findings } = ruleCtx;
  const { config, browser, sharedState } = ctx;

  const unauthContext = await browser.newContext({ ignoreHTTPSErrors: true });
  try {
    const res = await unauthContext.request.get(config.baseUrl, { timeout: 10000 });
    const headers = res.headers();
    const sanitized = sanitizeHeaders(headers);
    const csp = headers['content-security-policy'] || '';

    if (!csp) {
      findings.push(
        buildFinding({
          bot: 'security',
          category: 'Proteção da Página',
          owasp2025: 'A02:2025',
          ruleId: 'SEC-A02-NO-CSP',
          severity: 'MEDIUM',
          title: 'O site não bloqueia scripts não autorizados na página',
          technicalTitle: 'Ausência do header Content-Security-Policy (CSP)',
          description:
            'Falta uma regra de segurança no servidor que diga ao navegador quais scripts e arquivos são confiáveis, deixando a página menos protegida contra alterações indevidas.',
          technicalDetails: `A resposta de ${config.baseUrl} não define o cabeçalho Content-Security-Policy.`,
          attackerImpact:
            'Se existir qualquer ponto onde um texto malicioso seja exibido sem filtro, o navegador executa scripts invasores livremente e pode roubar dados da tela.',
          url: config.baseUrl,
          recommendation:
            'Pedir à equipe técnica para configurar uma política de segurança (Content-Security-Policy) liberando apenas origens confiáveis.',
          evidence: { headers: sanitized },
        }),
      );
    } else {
      const weakDirectives = analyzeCspHeader(csp);
      if (weakDirectives.length > 0) {
        findings.push(
          buildFinding({
            bot: 'security',
            category: 'Proteção da Página',
            owasp2025: 'A02:2025',
            ruleId: 'SEC-A02-WEAK-CSP',
            severity: 'MEDIUM',
            title: 'A regra de proteção de scripts (CSP) está permissiva demais',
            technicalTitle: `Content-Security-Policy permissiva (${weakDirectives.join('; ')})`,
            description:
              'Embora o cabeçalho Content-Security-Policy esteja configurado, ele libera exceções que enfraquecem a proteção contra scripts injetados.',
            technicalDetails: `Diretivas fracas em ${config.baseUrl}: ${weakDirectives.join('; ')}.`,
            attackerImpact:
              'Com permissões amplas como unsafe-inline, unsafe-eval ou curinga (*), scripts não previstos ainda podem rodar no navegador do usuário.',
            url: config.baseUrl,
            recommendation:
              "Remover 'unsafe-inline', 'unsafe-eval' e '*' de script-src/default-src usando nonces ou hashes quando necessário.",
            evidence: { weakDirectives, csp },
          }),
        );
      }
    }

    if (!headers['x-content-type-options'] || headers['x-content-type-options'].toLowerCase() !== 'nosniff') {
      findings.push(
        buildFinding({
          bot: 'security',
          category: 'Proteção de Arquivos',
          owasp2025: 'A02:2025',
          ruleId: 'SEC-A02-NO-NOSNIFF',
          severity: 'LOW',
          title: 'O navegador pode interpretar arquivos do site de forma incorreta',
          technicalTitle: 'Ausência do header X-Content-Type-Options: nosniff',
          description:
            'Sem essa trava, alguns navegadores tentam adivinhar o tipo de um arquivo enviado pelo servidor em vez de seguir exatamente o formato informado.',
          technicalDetails: `O servidor não enviou "X-Content-Type-Options: nosniff" em ${config.baseUrl}.`,
          attackerImpact:
            'Se usuários puderem enviar arquivos (ex.: imagens ou anexos), um invasor pode tentar fazer o navegador abrir um arquivo comum como se fosse código executável.',
          url: config.baseUrl,
          recommendation: 'Adicionar o cabeçalho de proteção "X-Content-Type-Options: nosniff" nas respostas do servidor.',
          evidence: { headers: sanitized },
        }),
      );
    }

    if (!headers['x-frame-options'] && !csp.toLowerCase().includes('frame-ancestors')) {
      findings.push(
        buildFinding({
          bot: 'security',
          category: 'Proteção Contra Golpes',
          owasp2025: 'A02:2025',
          ruleId: 'SEC-A02-NO-FRAME-PROTECT',
          severity: 'MEDIUM',
          title: 'A página pode ser aberta escondida dentro de outro site (risco de golpe de clique)',
          technicalTitle: 'Ausência de proteção contra Clickjacking (X-Frame-Options / frame-ancestors)',
          description:
            'Outro site malicioso poderia colocar esta tela dentro de uma janela invisível por cima de outro botão para enganar o usuário na hora do clique.',
          technicalDetails: `Não há header X-Frame-Options nem diretiva CSP frame-ancestors em ${config.baseUrl}.`,
          attackerImpact:
            'Um invasor cria um site falso atraindo o usuário para clicar em um botão inocente (como "Ganhe um prêmio"), enquanto por baixo o clique aciona um botão real do seu sistema.',
          url: config.baseUrl,
          recommendation: 'Bloquear a abertura da página em quadros externos configurando X-Frame-Options ou CSP frame-ancestors.',
          evidence: { headers: sanitized },
        }),
      );
    }

    if (!headers['referrer-policy']) {
      findings.push(
        buildFinding({
          bot: 'security',
          category: 'Privacidade',
          owasp2025: 'A02:2025',
          ruleId: 'SEC-A02-NO-REFERRER-POLICY',
          severity: 'LOW',
          title: 'O site pode vazar o endereço da página atual ao abrir links externos',
          technicalTitle: 'Ausência do header Referrer-Policy',
          description:
            'Quando o usuário clica em um link para outro site, o navegador pode enviar junto o endereço interno da tela em que ele estava.',
          technicalDetails: `A aplicação não configura o cabeçalho Referrer-Policy em ${config.baseUrl}.`,
          attackerImpact:
            'Se o endereço da página contiver códigos de pedido, tokens ou identificadores internos, sites externos clicados pelo usuário passam a enxergar esses dados.',
          url: config.baseUrl,
          recommendation: 'Configurar Referrer-Policy (ex.: strict-origin-when-cross-origin) para limitar o envio de endereços internos.',
          evidence: { headers: sanitized },
        }),
      );
    }

    if (!headers['permissions-policy']) {
      findings.push(
        buildFinding({
          bot: 'security',
          category: 'Permissões do Navegador',
          owasp2025: 'A02:2025',
          ruleId: 'SEC-A02-NO-PERMISSIONS-POLICY',
          severity: 'LOW',
          title: 'O site não restringe recursos extras do navegador (câmera, microfone, localização)',
          technicalTitle: 'Ausência do header Permissions-Policy',
          description:
            'Falta um cabeçalho avisando o navegador que o sistema não precisa de câmera, microfone ou geolocalização ligados por scripts de terceiros.',
          technicalDetails: `A resposta de ${config.baseUrl} não define Permissions-Policy.`,
          attackerImpact:
            'Em caso de script indesejado ou iframe embutido na página, não há bloqueio explícito impedindo pedidos de acesso a câmera, microfone ou localização.',
          url: config.baseUrl,
          recommendation:
            'Configurar o header Permissions-Policy (ex.: camera=(), microphone=(), geolocation=()) nas respostas HTML.',
          evidence: { headers: sanitized },
        }),
      );
    }

    if (headers['x-powered-by'] || (headers['server'] && /\d/.test(headers['server']))) {
      findings.push(
        buildFinding({
          bot: 'security',
          category: 'Exposição de Informações',
          owasp2025: 'A02:2025',
          ruleId: 'SEC-A02-SERVER-BANNER',
          severity: 'LOW',
          title: 'O servidor está revelando qual tecnologia e versão ele usa',
          technicalTitle: 'Headers expõem tecnologia/versão do servidor (X-Powered-By / Server)',
          description:
            'As respostas do sistema mostram detalhes da tecnologia interna do servidor, o que ajuda curiosos ou atacantes a saberem exatamente onde procurar falhas conhecidas.',
          technicalDetails: `x-powered-by="${headers['x-powered-by'] ?? ''}", server="${headers['server'] ?? ''}"`,
          attackerImpact:
            'Sabendo exatamente qual framework e versão estão rodando, um invasor pode buscar vulnerabilidades públicas específicas daquela versão.',
          url: config.baseUrl,
          recommendation: 'Ocultar o cabeçalho X-Powered-By e remover números de versão do cabeçalho Server.',
          evidence: {
            xPoweredBy: headers['x-powered-by'] ?? null,
            server: headers['server'] ?? null,
          },
        }),
      );
    }

    try {
      const traceRes = await unauthContext.request.fetch(config.baseUrl, {
        method: 'TRACE',
        timeout: 5000,
      });
      if (traceRes.status() === 200) {
        findings.push(
          buildFinding({
            bot: 'security',
            category: 'Configuração do Servidor',
            owasp2025: 'A02:2025',
            ruleId: 'SEC-A02-TRACE-ENABLED',
            severity: 'MEDIUM',
            title: 'O servidor deixou ativado um modo antigo de diagnóstico (método TRACE)',
            technicalTitle: 'Método HTTP TRACE habilitado (HTTP 200)',
            description:
              'O servidor responde a requisições de diagnóstico TRACE repetindo tudo o que foi enviado na chamada.',
            technicalDetails: `TRACE ${config.baseUrl} retornou HTTP 200.`,
            attackerImpact:
              'Em cenários combinados com outras falhas no navegador, esse eco pode ajudar a expor cabeçalhos enviados na requisição.',
            url: config.baseUrl,
            recommendation: 'Desabilitar o método HTTP TRACE no servidor web ou proxy reverso.',
            evidence: { method: 'TRACE', status: traceRes.status() },
          }),
        );
      }
    } catch {
      // ignore if server closes connection on TRACE
    }
  } finally {
    await unauthContext.close().catch(() => undefined);
  }

  // Authenticated Cache-Control Hygiene Check
  if (config.auth?.enabled && config.auth.profiles.length > 0) {
    const authCtx = await createAuthenticatedContext(browser, config, undefined, {
      cache: sharedState.authStateCache,
    });
    try {
      const checkPath = config.bots.security.protectedRoutes[0]?.path || config.routes[0] || '/';
      const checkUrl = new URL(checkPath, config.baseUrl).toString();
      const authRes = await authCtx.request.get(checkUrl, { timeout: 8000 });
      const cc = (authRes.headers()['cache-control'] || '').toLowerCase();
      const hasNoStore = cc.includes('no-store');
      const hasPrivateNoCache = cc.includes('private') && cc.includes('no-cache');

      if (!hasNoStore && !hasPrivateNoCache) {
        findings.push(
          buildFinding({
            bot: 'security',
            category: 'Privacidade em Tela Logada',
            owasp2025: 'A02:2025',
            ruleId: 'SEC-A02-AUTH-CACHE-CONTROL',
            severity: 'LOW',
            title: 'Telas logadas podem ficar salvas no cache do navegador ou computador compartilhado',
            technicalTitle: 'Cache-Control sem diretiva no-store (ou private, no-cache) em rota autenticada',
            description:
              'Ao abrir uma tela após o login, o servidor não pediu ao navegador para evitar guardar uma cópia temporária da página em cache.',
            technicalDetails: `GET ${checkUrl} autenticado retornou Cache-Control="${authRes.headers()['cache-control'] ?? '(ausente)'}".`,
            attackerImpact:
              'Em computadores compartilhados, outra pessoa pode usar o botão Voltar ou inspecionar o histórico em cache e ver informações exibidas na sessão anterior.',
            url: checkUrl,
            recommendation:
              'Enviar "Cache-Control: no-store, private" em páginas e APIs que exibem dados autenticados.',
            evidence: { cacheControl: authRes.headers()['cache-control'] ?? null },
          }),
        );
      }
    } catch {
      // ignore
    } finally {
      await authCtx.close().catch(() => undefined);
    }
  }
}
