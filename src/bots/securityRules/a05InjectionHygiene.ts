import { createAuthenticatedContext } from '../../core/auth.js';
import { isHostAllowed } from '../../core/guardrail.js';
import { sanitizeText } from '../../core/sanitizer.js';
import { buildFinding } from '../botUtils.js';
import type { SecurityRuleContext } from './types.js';

const DB_PARSER_ERROR_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'SQLSTATE Error', regex: /SQLSTATE\[[0-9A-Z]+\]/i },
  { label: 'MySQL Syntax Error', regex: /You have an error in your SQL syntax/i },
  { label: 'PostgreSQL Syntax Error', regex: /syntax error at or near\s+"|PG::SyntaxError/i },
  { label: 'SQLite Error', regex: /SQLITE_ERROR|SQLite3::SQLException/i },
  { label: 'Oracle ORA Error', regex: /\bORA-\d{5}\b/ },
  { label: 'Mongo/ORM Error', regex: /\b(MongoServerError|SequelizeDatabaseError|PrismaClientKnownRequestError)\b/ },
];

/** Detecta mensagens técnicas de erro de banco de dados ou parser em respostas HTTP. */
export function detectDatabaseOrParserError(bodySnippet: string): string | null {
  if (!bodySnippet) return null;
  for (const pattern of DB_PARSER_ERROR_PATTERNS) {
    if (pattern.regex.test(bodySnippet)) {
      return pattern.label;
    }
  }
  return null;
}

export async function runA05InjectionHygieneRules(ruleCtx: SecurityRuleContext): Promise<void> {
  const { ctx, findings, notes } = ruleCtx;
  const { config, browser, sharedState } = ctx;

  // 1. Passive inspection of already captured responses for DB / parser errors triggered by benign QA inputs
  const reportedUrls = new Set<string>();
  for (const record of sharedState.capturedResponses) {
    if (!record.bodySnippet) continue;
    const matchLabel = detectDatabaseOrParserError(record.bodySnippet);
    if (matchLabel && !reportedUrls.has(`${record.url}::${matchLabel}`)) {
      reportedUrls.add(`${record.url}::${matchLabel}`);
      findings.push(
        buildFinding({
          bot: 'security',
          category: 'Validação de Entrada e Banco',
          owasp2025: 'A05:2025',
          ruleId: 'SEC-A05-DB-PARSER-ERROR',
          severity: 'HIGH',
          title: 'Entradas comuns causaram erro de sintaxe ou falha direta no banco de dados',
          technicalTitle: `Erro de banco/parser exposto (${matchLabel})`,
          description:
            'Durante testes com textos comuns do dia a dia, o banco de dados ou interpretador retornou erro de sintaxe, sinal de que os dados precisam ser validados e parametrizados.',
          technicalDetails: `HTTP ${record.status} em ${record.url} exibiu erro compatível com "${matchLabel}".`,
          attackerImpact:
            'Quando valores digitados pelo usuário interferem na sintaxe de consultas ao banco, atacantes podem tentar manipular consultas e acessar registros indevidos.',
          url: record.url,
          recommendation:
            'Usar exclusivamente consultas parametrizadas (prepared statements / ORM seguro), validar tipos de entrada e nunca exibir erros do banco na tela.',
          evidence: {
            status: record.status,
            pattern: matchLabel,
            snippet: sanitizeText(record.bodySnippet.slice(0, 400)),
          },
        }),
      );
    }
  }

  // 2. Benign HTML Markup Escaping Check on GET query-parameterized endpoints (pure harmless marker, NO scripts)
  const baseOrigin = new URL(config.baseUrl).origin;
  const searchCandidates = Array.from(
    new Set([
      ...sharedState.siteGraph.apiEndpoints
        .filter((ep) => ep.method === 'GET' && ep.queryParams.length > 0 && ep.contentType.includes('text/html'))
        .map((ep) => ({ url: ep.url, param: ep.queryParams[0] })),
      ...Object.entries(sharedState.siteGraph.queryParamsByUrl).map(([url, params]) => ({
        url,
        param: params[0],
      })),
    ]),
  ).filter((item) => Boolean(item.param));

  if (searchCandidates.length > 0) {
    const checkCtx = await createAuthenticatedContext(browser, config, undefined, {
      cache: sharedState.authStateCache,
    });
    const benignMarker = '[BOT-QA] <b>teste</b>';
    try {
      for (const candidate of searchCandidates.slice(0, 3)) {
        let probeUrl: URL;
        try {
          probeUrl = new URL(candidate.url);
        } catch {
          continue;
        }
        if (probeUrl.origin !== baseOrigin || !isHostAllowed(probeUrl.hostname, config.allowedHosts)) {
          continue;
        }
        probeUrl.searchParams.set(candidate.param, benignMarker);
        const res = await checkCtx.request.get(probeUrl.toString(), { timeout: 5000 }).catch(() => null);
        if (!res) continue;
        const ct = (res.headers()['content-type'] || '').toLowerCase();
        if (!ct.includes('text/html')) continue;
        const html = await res.text().catch(() => '');
        if (html.includes(benignMarker)) {
          findings.push(
            buildFinding({
              bot: 'security',
              category: 'Escapamento de Texto na Tela',
              owasp2025: 'A05:2025',
              ruleId: 'SEC-A05-UNESCAPED-MARKUP',
              severity: 'HIGH',
              title: `O sistema exibiu tags HTML digitadas sem proteção no parâmetro "${candidate.param}"`,
              technicalTitle: `Reflexão HTML sem escape no parâmetro GET "${candidate.param}"`,
              description:
                'Ao receber um texto inofensivo com marcação HTML, a página devolveu a marcação interpretada no HTML em vez de transformá-la em texto comum.',
              technicalDetails: `GET ${probeUrl.origin}${probeUrl.pathname}?${candidate.param}=... refletiu "${benignMarker}" sem codificação HTML.`,
              attackerImpact:
                'Se qualquer usuário conseguir enviar tags HTML que a tela não transforma em texto simples, um invasor pode tentar injetar conteúdo falso ou scripts na página (XSS).',
              url: `${probeUrl.origin}${probeUrl.pathname}`,
              recommendation:
                'Sempre aplicar escape HTML automático nos templates/componentes antes de exibir qualquer parâmetro vindo do usuário.',
              evidence: { parameter: candidate.param, benignMarker },
            }),
          );
          break;
        }
      }
    } finally {
      await checkCtx.close().catch(() => undefined);
    }
  }

  notes.push('A05 Higiene contra Injeção: análise passiva e marcação benigna concluídas.');
}
