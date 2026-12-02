import { buildFinding } from '../botUtils.js';
import type { SecurityRuleContext } from './types.js';

const CORRELATION_HEADER_KEYS = [
  'x-request-id',
  'x-correlation-id',
  'traceparent',
  'x-trace-id',
  'x-amzn-trace-id',
  'cf-ray',
];

/** Verifica se o conjunto de headers inclui algum identificador padrão de correlação/rastreamento. */
export function hasCorrelationHeader(headers: Record<string, string>): boolean {
  for (const key of Object.keys(headers)) {
    if (CORRELATION_HEADER_KEYS.includes(key.toLowerCase())) {
      return Boolean(headers[key]?.trim());
    }
  }
  return false;
}

export async function runA09LoggingAlertingRules(ruleCtx: SecurityRuleContext): Promise<void> {
  const { ctx, baseUrlObj, findings, notes } = ruleCtx;
  const { config, sharedState } = ctx;
  const baseOrigin = baseUrlObj.origin;

  const sameOriginResponses = sharedState.capturedResponses.filter((r) => {
    try {
      return new URL(r.url).origin === baseOrigin;
    } catch {
      return false;
    }
  });

  if (sameOriginResponses.length === 0) {
    notes.push('A09 Logs & Alertas: nenhuma resposta da mesma origem capturada para avaliar rastreabilidade.');
    return;
  }

  const anyCorrelationHeader = sameOriginResponses.some((r) => hasCorrelationHeader(r.headers));
  if (!anyCorrelationHeader) {
    findings.push(
      buildFinding({
        bot: 'security',
        category: 'Rastreabilidade e Logs',
        owasp2025: 'A09:2025',
        ruleId: 'SEC-A09-NO-CORRELATION-ID',
        severity: 'LOW',
        title: 'As respostas do servidor não informam um código único de rastreio para investigar falhas',
        technicalTitle: 'Ausência de header de correlação (X-Request-Id / X-Correlation-Id / traceparent)',
        description:
          'Nenhuma resposta da aplicação trouxe um código identificador da requisição (Request ID), dificultando ligar um problema visto pelo usuário ao registro nos logs internos.',
        technicalDetails: `Inspecionadas ${sameOriginResponses.length} resposta(s) de ${baseOrigin} sem headers X-Request-Id, X-Correlation-Id ou traceparent.`,
        attackerImpact:
          'Durante uma tentativa de invasão ou erro grave, a equipe demora mais para reconstruir exatamente o que aconteceu e cruzar eventos entre proxy, backend e banco.',
        url: config.baseUrl,
        recommendation:
          'Gerar e devolver um header X-Request-Id (UUID) em todas as respostas HTTP e gravar o mesmo ID nos logs estruturados do servidor.',
        evidence: { inspectedResponses: sameOriginResponses.length },
      }),
    );
  }

  const errorResponsesWithoutTrace = sameOriginResponses.filter((r) => {
    if (r.status !== 401 && r.status !== 403 && r.status < 500) return false;
    if (hasCorrelationHeader(r.headers)) return false;
    const snippet = (r.bodySnippet || '').toLowerCase();
    return !/(request[_-]?id|correlation[_-]?id|trace[_-]?id)/.test(snippet);
  });

  if (errorResponsesWithoutTrace.length > 0) {
    const sample = errorResponsesWithoutTrace[0];
    findings.push(
      buildFinding({
        bot: 'security',
        category: 'Registro de Incidentes',
        owasp2025: 'A09:2025',
        ruleId: 'SEC-A09-ERROR-NO-TRACE',
        severity: 'INFO',
        title: 'Mensagens de erro e acesso negado não incluem protocolo de rastreio',
        technicalTitle: `Respostas de erro (${sample.status}) sem identificador de rastreio nos logs/headers`,
        description:
          'Quando ocorre um erro interno ou bloqueio de acesso, devolver um protocolo único ajuda suporte e segurança a localizar o evento exato nos logs sem expor detalhes técnicos.',
        technicalDetails: `${errorResponsesWithoutTrace.length} resposta(s) 401/403/5xx sem requestId/traceId (ex.: HTTP ${sample.status} em ${sample.url}).`,
        attackerImpact:
          'Sem correlação nos eventos de falha ou acesso negado, alertas de varredura ou abuso ficam mais difíceis de auditar.',
        url: sample.url,
        recommendation:
          'Registrar eventos 401/403/5xx com usuário, rota e X-Request-Id no servidor, devolvendo apenas esse código ao cliente.',
        evidence: { sampleStatus: sample.status, sampleUrl: sample.url, count: errorResponsesWithoutTrace.length },
      }),
    );
  }
}
