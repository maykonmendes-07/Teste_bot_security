import { sanitizeText } from '../../core/sanitizer.js';
import { buildFinding } from '../botUtils.js';
import type { SecurityRuleContext } from './types.js';

const STACK_TRACE_REGEX =
  /(\bat\s+[A-Za-z0-9_$.<>]+\s+\([^)]+:\d+:\d+\)|node_modules[\\/]|Traceback \(most recent call last\):|SQLSTATE\[)/;

export async function runA10ExceptionalConditionsRules(ruleCtx: SecurityRuleContext): Promise<void> {
  const { ctx, findings } = ruleCtx;
  const { config, browser, sharedState } = ctx;

  const unauthCtx = await browser.newContext({ ignoreHTTPSErrors: true });
  try {
    // 1. Check graceful 404 handling vs 5xx / stack trace exposure
    const notFoundProbeUrl = new URL('/__bot_qa_route_check_404__', config.baseUrl).toString();
    try {
      const res = await unauthCtx.request.get(notFoundProbeUrl, { timeout: 6000 });
      const status = res.status();
      const body = sanitizeText((await res.text().catch(() => '')).slice(0, 800));
      if (status >= 500 || STACK_TRACE_REGEX.test(body)) {
        findings.push(
          buildFinding({
            bot: 'security',
            category: 'Tratamento de Erros',
            owasp2025: 'A10:2025',
            ruleId: 'SEC-A10-BAD-404-HANDLING',
            severity: status >= 500 ? 'HIGH' : 'MEDIUM',
            title: 'Ao acessar um endereço que não existe, o sistema quebrou em vez de mostrar "Página não encontrada"',
            technicalTitle: `Rota inexistente retornou HTTP ${status} ou expôs erro técnico`,
            description:
              'Quando alguém digita uma rota desconhecida, o servidor deveria responder apenas com um aviso simples de "não encontrado" (404), sem gerar erro interno.',
            technicalDetails: `GET ${notFoundProbeUrl} retornou HTTP ${status}.`,
            attackerImpact:
              'Falhas não tratadas em rotas inexistentes podem derrubar processos ou vazar informações da estrutura interna do servidor.',
            url: notFoundProbeUrl,
            recommendation:
              'Configurar uma rota padrão de fallback 404 amigável no servidor sem lançar exceções.',
            evidence: { status, preview: body.slice(0, 300) },
          }),
        );
      }
    } catch {
      // ignore timeout on probe
    }

    // 2. If API endpoints were discovered, verify nonexistent API path also fails gracefully (not 5xx)
    const hasApiPrefix = sharedState.siteGraph.apiEndpoints.some((ep) => ep.pathname.startsWith('/api'));
    if (hasApiPrefix) {
      const apiProbeUrl = new URL('/api/__bot_qa_check__', config.baseUrl).toString();
      try {
        const apiRes = await unauthCtx.request.get(apiProbeUrl, { timeout: 6000 });
        const status = apiRes.status();
        const body = sanitizeText((await apiRes.text().catch(() => '')).slice(0, 800));
        if (status >= 500 || STACK_TRACE_REGEX.test(body)) {
          findings.push(
            buildFinding({
              bot: 'security',
              category: 'Tratamento de Erros na API',
              owasp2025: 'A10:2025',
              ruleId: 'SEC-A10-API-UNHANDLED-ERROR',
              severity: 'MEDIUM',
              title: 'Rota de API inexistente gerou falha interna no servidor',
              technicalTitle: `API desconhecida retornou HTTP ${status} em vez de 404/401 limpo`,
              description:
                'Uma chamada para um endereço de API inexistente fez o servidor retornar erro 500 ou detalhes técnicos em vez de 404 padronizado.',
              technicalDetails: `GET ${apiProbeUrl} retornou HTTP ${status}.`,
              attackerImpact:
                'Tratamentos de exceção ausentes facilitam enumeração de rotas e podem causar instabilidade sob erros inesperados.',
              url: apiProbeUrl,
              recommendation: 'Tratar rotas inexistentes da API com resposta JSON padronizada HTTP 404 (ou 401/403).',
              evidence: { status, preview: body.slice(0, 300) },
            }),
          );
        }
      } catch {
        // ignore
      }
    }
  } finally {
    await unauthCtx.close().catch(() => undefined);
  }
}
