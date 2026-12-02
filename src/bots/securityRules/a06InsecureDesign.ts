import { sanitizeText } from '../../core/sanitizer.js';
import { buildFinding } from '../botUtils.js';
import type { SecurityRuleContext } from './types.js';

const SENSITIVE_PATHS = ['/.env', '/.git/HEAD', '/swagger.json', '/openapi.json', '/actuator/env'] as const;

/** Verifica assinatura real do conteúdo para evitar falsos positivos de rotas fallback SPA. */
export function detectSensitiveFileExposure(
  pathname: string,
  status: number,
  contentType: string,
  bodySnippet: string,
): string | null {
  if (status < 200 || status >= 300 || !bodySnippet) return null;
  const ct = contentType.toLowerCase();
  const trimmed = bodySnippet.trim();

  if (pathname === '/.env') {
    if (!ct.includes('text/html') && /^[A-Z0-9_]{3,}=[^\r\n]*/m.test(trimmed)) {
      return 'Arquivo de variáveis de ambiente (.env) exposto';
    }
    return null;
  }

  if (pathname === '/.git/HEAD') {
    if (!ct.includes('text/html') && /^ref:\s+refs\//i.test(trimmed)) {
      return 'Metadados de repositório Git (.git/HEAD) expostos';
    }
    return null;
  }

  if (pathname === '/swagger.json' || pathname === '/openapi.json') {
    if (
      (ct.includes('application/json') || trimmed.startsWith('{')) &&
      (trimmed.includes('"openapi"') || trimmed.includes('"swagger"')) &&
      trimmed.includes('"paths"')
    ) {
      return 'Documentação interna OpenAPI/Swagger publicada';
    }
    return null;
  }

  if (pathname === '/actuator/env') {
    if (
      (ct.includes('application/json') || trimmed.startsWith('{')) &&
      trimmed.includes('"propertySources"')
    ) {
      return 'Endpoint Spring Actuator (/actuator/env) exposto';
    }
    return null;
  }

  return null;
}

export async function runA06InsecureDesignRules(ruleCtx: SecurityRuleContext): Promise<void> {
  const { ctx, findings, notes } = ruleCtx;
  const { config, browser } = ctx;

  const unauthCtx = await browser.newContext({ ignoreHTTPSErrors: true });
  try {
    // 1. Sensitive config / docs files exposure check (read-only GET with strict signature match)
    for (const relPath of SENSITIVE_PATHS) {
      const targetUrl = new URL(relPath, config.baseUrl).toString();
      try {
        const res = await unauthCtx.request.get(targetUrl, { timeout: 5000 });
        const status = res.status();
        if (status < 200 || status >= 300) continue;
        const ct = res.headers()['content-type'] || '';
        const body = sanitizeText((await res.text().catch(() => '')).slice(0, 1500));
        const exposureTitle = detectSensitiveFileExposure(relPath, status, ct, body);

        if (exposureTitle) {
          const isDoc = relPath === '/swagger.json' || relPath === '/openapi.json';
          findings.push(
            buildFinding({
              bot: 'security',
              category: isDoc ? 'Documentação Exposta' : 'Arquivos Internos Expostos',
              owasp2025: 'A06:2025',
              ruleId: 'SEC-A06-SENSITIVE-FILE-EXPOSED',
              severity: isDoc ? 'MEDIUM' : 'CRITICAL',
              title: isDoc
                ? `A documentação completa das rotas da API (${relPath}) está aberta para qualquer visitante`
                : `Um arquivo interno confidencial (${relPath}) está acessível pela internet`,
              technicalTitle: `${exposureTitle} (HTTP ${status} em ${relPath})`,
              description: isDoc
                ? 'Qualquer pessoa consegue baixar a lista detalhada de todos os endereços internos de API do sistema sem estar autenticada.'
                : 'Arquivos internos de configuração ou controle de versão foram publicados junto com o site e podem ser baixados diretamente.',
              technicalDetails: `GET ${targetUrl} retornou HTTP ${status} (${ct}) com assinatura válida de "${relPath}".`,
              attackerImpact: isDoc
                ? 'O invasor ganha um mapa pronto com todas as rotas e parâmetros da API para tentar explorar falhas de acesso.'
                : 'Pode revelar senhas de banco, chaves de API, segredos de assinatura ou código-fonte do projeto.',
              url: targetUrl,
              recommendation: isDoc
                ? 'Restringir o Swagger/OpenAPI para acesso autenticado ou desabilitá-lo fora de ambientes internos protegidos.'
                : `Bloquear imediatamente o acesso HTTP a ${relPath} no servidor web e remover o arquivo da pasta pública (e rotacionar eventuais chaves expostas).`,
              evidence: { path: relPath, status, contentType: ct },
            }),
          );
        }
      } catch {
        // ignore unreachable optional paths
      }
    }

    // 2. Login Design / Rate Limit Headers Hygiene
    if (config.auth?.enabled) {
      const loginUrl = new URL(config.auth.loginPath, config.baseUrl).toString();
      try {
        const loginRes = await unauthCtx.request.get(loginUrl, { timeout: 6000 });
        const h = loginRes.headers();
        const hasRateLimitHeader = Boolean(
          h['x-ratelimit-limit'] || h['ratelimit-limit'] || h['x-ratelimit-remaining'] || h['retry-after'],
        );
        if (!hasRateLimitHeader) {
          findings.push(
            buildFinding({
              bot: 'security',
              category: 'Design de Autenticação',
              owasp2025: 'A06:2025',
              ruleId: 'SEC-A06-LOGIN-DESIGN-HYGIENE',
              severity: 'LOW',
              title: 'A tela de login não sinaliza limite automático contra tentativas repetidas de senha',
              technicalTitle: 'Ausência de cabeçalhos de Rate Limit observáveis no endpoint de login',
              description:
                'Não foi possível observar cabeçalhos indicando limitação de tentativas na página de entrada do sistema.',
              technicalDetails: `GET ${loginUrl} não expôs headers X-RateLimit-Limit / RateLimit-Limit (observação passiva — sem disparo de tentativas).`,
              attackerImpact:
                'Se não houver bloqueio ou atraso progressivo no servidor após erros seguidos, robôs podem tentar adivinhar senhas fracas em massa.',
              url: loginUrl,
              recommendation:
                'Garantir rate limiting por IP/conta no backend de login (ex.: bloqueio temporário após 5 tentativas falhas) e retornar cabeçalhos informativos quando aplicável.',
              evidence: { loginPath: config.auth.loginPath, status: loginRes.status() },
            }),
          );
        }
      } catch {
        // ignore unreachable login path
      }
    }
  } finally {
    await unauthCtx.close().catch(() => undefined);
  }

  notes.push('A06 Design Inseguro: checagem de arquivos sensíveis e higiene de login concluída.');
}
