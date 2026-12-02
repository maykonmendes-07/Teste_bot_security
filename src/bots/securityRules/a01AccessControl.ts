import { createAuthenticatedContext } from '../../core/auth.js';
import { isHostAllowed } from '../../core/guardrail.js';
import { sanitizeText } from '../../core/sanitizer.js';
import { buildFinding, captureScreenshot } from '../botUtils.js';
import { looksLikeLoginScreen, type SecurityRuleContext } from './types.js';

const SENSITIVE_REDIRECT_URL_PARAM_NAMES = new Set([
  'url',
  'uri',
  'redirect',
  'redirect_uri',
  'redirect_url',
  'next',
  'returnurl',
  'return_url',
  'callback',
  'webhook',
  'target',
  'dest',
  'destination',
  'goto',
  'fetch_url',
]);

const SENSITIVE_API_KEYWORDS = [
  '/admin',
  '/users',
  '/usuarios',
  '/config',
  '/settings',
  '/internal',
  '/audit',
  '/private',
  '/roles',
  '/permissions',
];

const PUBLIC_API_KEYWORDS = ['/status', '/health', '/public', '/buscar', '/search'];

/** Identifica nomes de parâmetros que sugerem superfície de Open Redirect ou SSRF. */
export function findSensitiveRedirectOrUrlParams(paramNames: string[]): string[] {
  const matched = new Set<string>();
  for (const name of paramNames) {
    const normalized = name.trim().toLowerCase();
    if (SENSITIVE_REDIRECT_URL_PARAM_NAMES.has(normalized)) {
      matched.add(name);
    }
  }
  return Array.from(matched);
}

export async function runA01AccessControlRules(ruleCtx: SecurityRuleContext): Promise<void> {
  const { ctx, findings, notes } = ruleCtx;
  const { config, browser, screenshotsDir, sharedState } = ctx;
  const secConfig = config.bots.security;

  const unauthContext = await browser.newContext({ ignoreHTTPSErrors: true });
  try {
    // 1. CORS Audit (configured paths + discovered APIs)
    const discoveredApiPaths = sharedState.siteGraph.apiEndpoints
      .filter((ep) => ep.method === 'GET')
      .slice(0, 6)
      .map((ep) => ep.pathname);
    const corsPaths = Array.from(new Set(['/', ...secConfig.apiCheckPaths, ...discoveredApiPaths]));
    const untrustedOrigin = 'https://untrusted-audit.example';

    for (const checkPath of corsPaths) {
      const checkUrl = new URL(checkPath, config.baseUrl).toString();
      try {
        const corsRes = await unauthContext.request.get(checkUrl, {
          headers: { Origin: untrustedOrigin },
          timeout: 8000,
        });
        const ch = corsRes.headers();
        const acao = ch['access-control-allow-origin'];
        const acac = (ch['access-control-allow-credentials'] || '').toLowerCase() === 'true';

        if (acao === untrustedOrigin && acac) {
          findings.push(
            buildFinding({
              bot: 'security',
              category: 'Acesso Entre Sites',
              owasp2025: 'A01:2025',
              ruleId: 'SEC-A01-CORS-REFLECT',
              severity: 'HIGH',
              title: 'Outros sites podem tentar ler dados privados deste sistema',
              technicalTitle: 'CORS reflete origem arbitrária com Access-Control-Allow-Credentials: true',
              description:
                'O servidor aceitou pedidos vindos de um site desconhecido junto com a sessão do usuário, o que pode permitir leitura indevida de dados por outros sites.',
              technicalDetails: `Endpoint ${checkUrl} respondeu Access-Control-Allow-Origin="${acao}" e Allow-Credentials="${ch['access-control-allow-credentials']}" para Origin="${untrustedOrigin}".`,
              attackerImpact:
                'Um invasor atrai o usuário logado para outro site qualquer na internet; de lá, esse site faz chamadas para sua API usando a sessão aberta e lê os dados privados.',
              url: checkUrl,
              recommendation:
                'Liberar o acesso cross-origin (CORS) apenas para endereços oficiais da sua empresa em vez de aceitar qualquer origem.',
              evidence: {
                testedOrigin: untrustedOrigin,
                accessControlAllowOrigin: acao,
                accessControlAllowCredentials: ch['access-control-allow-credentials'],
              },
            }),
          );
        } else if (acao === '*' && acac) {
          findings.push(
            buildFinding({
              bot: 'security',
              category: 'Acesso Entre Sites',
              owasp2025: 'A01:2025',
              ruleId: 'SEC-A01-CORS-WILDCARD',
              severity: 'MEDIUM',
              title: 'Configuração aberta demais para acesso de outros sites',
              technicalTitle: 'CORS permissivo com wildcard (*) e Allow-Credentials',
              description:
                'O sistema está configurado para aceitar chamadas de qualquer endereço externo junto com credenciais.',
              technicalDetails: `Endpoint ${checkUrl} retornou Access-Control-Allow-Origin: * combinado com Allow-Credentials.`,
              attackerImpact:
                'Sites terceiros podem tentar consultar endpoints da API sem bloqueio de origem configurado no servidor.',
              url: checkUrl,
              recommendation: 'Restringir origens permitidas no CORS apenas aos domínios autorizados.',
              evidence: {
                accessControlAllowOrigin: acao,
                accessControlAllowCredentials: ch['access-control-allow-credentials'],
              },
            }),
          );
        }
      } catch {
        // ignore unreachable optional paths
      }
    }

    // 2. Unauthenticated access to protectedRoutes
    for (const rule of secConfig.protectedRoutes) {
      const protectedUrl = new URL(rule.path, config.baseUrl).toString();
      const page = await unauthContext.newPage();
      try {
        const navRes = await page.goto(protectedUrl, { waitUntil: 'domcontentloaded', timeout: 10000 });
        const finalUrl = page.url();
        const status = navRes?.status() ?? 0;
        const bodyHtml = await page.content().catch(() => '');
        const bodyText = await page.evaluate(() => document.body?.innerText || '').catch(() => '');

        const redirectedToLogin = looksLikeLoginScreen(finalUrl, bodyHtml, config.auth?.loginPath);
        const deniedByIndicator = (rule.deniedContentIndicators ?? []).some((ind) =>
          bodyText.toLowerCase().includes(ind.toLowerCase()),
        );

        if (status >= 200 && status < 300 && !redirectedToLogin && !deniedByIndicator) {
          const screenshotPath = await captureScreenshot(page, screenshotsDir, `sec-unauth-${rule.path}`);
          findings.push(
            buildFinding({
              bot: 'security',
              category: 'Controle de Acesso',
              owasp2025: 'A01:2025',
              ruleId: 'SEC-A01-UNAUTH-ROUTE',
              severity: 'CRITICAL',
              title: `Uma página restrita abriu sem pedir login (${rule.path})`,
              technicalTitle: `Rota protegida acessível sem autenticação (HTTP ${status} em ${rule.path})`,
              description:
                'Qualquer pessoa sem usuário nem senha conseguiu abrir esta tela diretamente pelo endereço.',
              technicalDetails: `GET ${protectedUrl} retornou HTTP ${status} sem redirecionar para login (${finalUrl}).`,
              attackerImpact:
                'Um invasor nem precisa descobrir senha alguma: basta digitar o endereço direto dessa página para ver informações restritas ou realizar ações administrativas.',
              url: protectedUrl,
              recommendation:
                'Exigir que o usuário esteja logado no servidor antes de carregar esta página e redirecionar visitantes para a tela de login.',
              steps: [`Abrir sessão anônima limpa`, `Acessar ${protectedUrl}`],
              evidence: { status, finalUrl, preview: sanitizeText(bodyText.slice(0, 300)) },
              screenshot: screenshotPath,
            }),
          );
        }
      } finally {
        await page.close().catch(() => undefined);
      }
    }

    // 3. Automatic API Access Control Matrix on sensitive GET APIs from SiteKnowledgeGraph
    const sensitiveGetApis = sharedState.siteGraph.apiEndpoints
      .filter((ep) => {
        if (ep.method !== 'GET') return false;
        const lower = ep.pathname.toLowerCase();
        if (PUBLIC_API_KEYWORDS.some((pub) => lower.includes(pub))) return false;
        return SENSITIVE_API_KEYWORDS.some((kw) => lower.includes(kw));
      })
      .slice(0, 8);

    const nonAdminProfiles =
      config.auth?.enabled && config.auth.profiles.some((p) => p.role.toLowerCase() === 'admin')
        ? config.auth.profiles.filter((p) => p.role.toLowerCase() !== 'admin')
        : [];

    for (const apiEp of sensitiveGetApis) {
      let apiUrlObj: URL;
      try {
        apiUrlObj = new URL(apiEp.url);
      } catch {
        continue;
      }
      if (!isHostAllowed(apiUrlObj.hostname, config.allowedHosts)) continue;

      try {
        const unauthRes = await unauthContext.request.get(apiEp.url, { timeout: 6000 });
        const unauthStatus = unauthRes.status();
        const unauthBody = sanitizeText((await unauthRes.text().catch(() => '')).slice(0, 300));
        const ct = (unauthRes.headers()['content-type'] || '').toLowerCase();
        if (
          unauthStatus >= 200 &&
          unauthStatus < 300 &&
          ct.includes('application/json') &&
          !looksLikeLoginScreen(unauthRes.url(), unauthBody, config.auth?.loginPath)
        ) {
          findings.push(
            buildFinding({
              bot: 'security',
              category: 'Controle de Acesso na API',
              owasp2025: 'A01:2025',
              ruleId: 'SEC-A01-API-UNAUTH',
              severity: 'CRITICAL',
              title: `Um endereço de dados restritos respondeu sem exigir login (${apiEp.pathname})`,
              technicalTitle: `API sensível (${apiEp.pathname}) acessível sem autenticação (HTTP ${unauthStatus})`,
              description:
                'Uma rota interna de API usada pela tela administrativa retornou dados JSON diretamente mesmo sem nenhum usuário logado.',
              technicalDetails: `GET ${apiEp.url} sem cookies retornou HTTP ${unauthStatus} (${ct}).`,
              attackerImpact:
                'Qualquer pessoa na internet ou na rede interna pode chamar esse endereço de API e extrair dados administrativos sem ter conta no sistema.',
              url: apiEp.url,
              recommendation:
                'Validar token/sessão e permissão no servidor (middleware de autenticação e autorização) em todos os endpoints de API.',
              evidence: { status: unauthStatus, pathname: apiEp.pathname, preview: unauthBody },
            }),
          );
          continue;
        }
      } catch {
        // ignore unreachable
      }

      for (const lowProfile of nonAdminProfiles) {
        const lowCtx = await createAuthenticatedContext(browser, config, lowProfile.role, {
          cache: sharedState.authStateCache,
        });
        try {
          const roleRes = await lowCtx.request.get(apiEp.url, { timeout: 6000 });
          const roleStatus = roleRes.status();
          const ct = (roleRes.headers()['content-type'] || '').toLowerCase();
          const roleBody = sanitizeText((await roleRes.text().catch(() => '')).slice(0, 300));
          if (roleStatus >= 200 && roleStatus < 300 && ct.includes('application/json')) {
            findings.push(
              buildFinding({
                bot: 'security',
                category: 'Permissões na API',
                owasp2025: 'A01:2025',
                ruleId: 'SEC-A01-API-RBAC',
                severity: 'HIGH',
                title: `Usuário comum conseguiu consultar API administrativa (${apiEp.pathname})`,
                technicalTitle: `RBAC na API: perfil "${lowProfile.role}" acessou ${apiEp.pathname} (HTTP ${roleStatus})`,
                description: `Uma conta comum ("${lowProfile.role}") recebeu resposta válida desta API administrativa em vez de ter o acesso bloqueado.`,
                technicalDetails: `GET ${apiEp.url} como perfil "${lowProfile.role}" retornou HTTP ${roleStatus}.`,
                attackerImpact:
                  'Um usuário comum ou uma conta básica comprometida pode consultar diretamente os dados restritos dessa API.',
                url: apiEp.url,
                recommendation:
                  'Aplicar validação de perfil/role no backend antes de retornar dados de APIs administrativas.',
                evidence: { role: lowProfile.role, status: roleStatus, pathname: apiEp.pathname, preview: roleBody },
              }),
            );
          }
        } catch {
          // ignore
        } finally {
          await lowCtx.close().catch(() => undefined);
        }
      }
    }
  } finally {
    await unauthContext.close().catch(() => undefined);
  }

  // 4. RBAC check for non-allowed roles on protectedRoutes
  if (config.auth?.enabled && config.auth.profiles.length > 0) {
    for (const rule of secConfig.protectedRoutes) {
      if (!rule.allowedRoles || rule.allowedRoles.length === 0) continue;

      const disallowedProfiles = config.auth.profiles.filter(
        (p) => !rule.allowedRoles!.some((allowed) => allowed.toLowerCase() === p.role.toLowerCase()),
      );

      for (const profile of disallowedProfiles) {
        const roleCtx = await createAuthenticatedContext(browser, config, profile.role, {
          cache: sharedState.authStateCache,
        });
        const page = await roleCtx.newPage();
        const protectedUrl = new URL(rule.path, config.baseUrl).toString();
        try {
          const navRes = await page.goto(protectedUrl, { waitUntil: 'domcontentloaded', timeout: 10000 });
          const finalUrl = page.url();
          const status = navRes?.status() ?? 0;
          const bodyHtml = await page.content().catch(() => '');
          const bodyText = await page.evaluate(() => document.body?.innerText || '').catch(() => '');

          const redirectedToLogin = looksLikeLoginScreen(finalUrl, bodyHtml, config.auth.loginPath);
          const deniedByIndicator = (rule.deniedContentIndicators ?? ['acesso negado', 'forbidden', 'não autorizado']).some(
            (ind) => bodyText.toLowerCase().includes(ind.toLowerCase()),
          );

          if (status >= 200 && status < 300 && !redirectedToLogin && !deniedByIndicator) {
            const screenshotPath = await captureScreenshot(
              page,
              screenshotsDir,
              `sec-rbac-${profile.role}-${rule.path}`,
            );
            findings.push(
              buildFinding({
                bot: 'security',
                category: 'Permissões de Usuário',
                owasp2025: 'A01:2025',
                ruleId: 'SEC-A01-RBAC-ROUTE',
                severity: 'CRITICAL',
                title: `Um usuário comum conseguiu abrir uma tela restrita (${rule.path})`,
                technicalTitle: `Controle de acesso (RBAC): perfil "${profile.role}" acessou ${rule.path} (HTTP ${status})`,
                description: `Uma conta com perfil "${profile.role}" — que não deveria ter permissão — conseguiu abrir esta área restrita normalmente.`,
                technicalDetails: `Perfil "${profile.role}" (fora de allowedRoles=[${rule.allowedRoles.join(', ')}]) recebeu HTTP ${status} em ${protectedUrl}.`,
                attackerImpact:
                  'Qualquer usuário comum cadastrado (ou uma conta básica comprometida) pode acessar telas administrativas e alterar configurações ou dados de outros usuários.',
                url: protectedUrl,
                recommendation:
                  'Verificar no servidor se o usuário logado realmente possui permissão de administrador antes de abrir esta tela.',
                steps: [
                  `Autenticar com perfil "${profile.role}"`,
                  `Navegar para ${protectedUrl}`,
                ],
                evidence: {
                  testedRole: profile.role,
                  allowedRoles: rule.allowedRoles,
                  status,
                  finalUrl,
                  preview: sanitizeText(bodyText.slice(0, 300)),
                },
                screenshot: screenshotPath,
              }),
            );
          }
        } finally {
          await page.close().catch(() => undefined);
          await roleCtx.close().catch(() => undefined);
        }
      }
    }
  }

  // 5. Passive SSRF / Open Redirect surface check on discovered URL params & form fields
  const redirectSurfaceHits: Array<{ location: string; params: string[] }> = [];
  for (const [pageUrl, paramNames] of Object.entries(sharedState.siteGraph.queryParamsByUrl)) {
    const matched = findSensitiveRedirectOrUrlParams(paramNames);
    if (matched.length > 0) {
      redirectSurfaceHits.push({ location: pageUrl, params: matched });
    }
  }
  for (const ep of sharedState.siteGraph.apiEndpoints) {
    const matched = findSensitiveRedirectOrUrlParams(ep.queryParams);
    if (matched.length > 0) {
      redirectSurfaceHits.push({ location: ep.url, params: matched });
    }
  }
  for (const form of sharedState.siteGraph.forms) {
    const matched = findSensitiveRedirectOrUrlParams(form.fields.map((f) => f.name).filter(Boolean));
    if (matched.length > 0) {
      redirectSurfaceHits.push({ location: form.pageUrl, params: matched });
    }
  }

  if (redirectSurfaceHits.length > 0) {
    const first = redirectSurfaceHits[0];
    const uniqueParams = Array.from(new Set(redirectSurfaceHits.flatMap((h) => h.params)));
    findings.push(
      buildFinding({
        bot: 'security',
        category: 'Superfície de Redirecionamento / SSRF',
        owasp2025: 'A01:2025',
        ruleId: 'SEC-A01-REDIRECT-SSRF-SURFACE',
        severity: 'LOW',
        title: `O sistema recebe endereços por parâmetro (${uniqueParams.join(', ')}) e precisa validar destinos permitidos`,
        technicalTitle: `Parâmetro(s) de URL/redirecionamento detectado(s): ${uniqueParams.join(', ')}`,
        description:
          'Foram encontrados parâmetros que indicam destino ou URL de retorno. Sem validação rigorosa no servidor, esse padrão pode levar usuários a sites externos (Open Redirect) ou induzir o servidor a buscar endereços internos (SSRF).',
        technicalDetails: `Superfície passiva detectada em ${redirectSurfaceHits.length} ponto(s), iniciando em ${first.location} com parâmetro(s): ${uniqueParams.join(', ')}.`,
        attackerImpact:
          'Se o servidor aceitar qualquer endereço nesse parâmetro, golpistas podem usar um link oficial do seu domínio para redirecionar vítimas para páginas falsas ou tentar sondar serviços internos.',
        url: first.location,
        recommendation:
          'Validar no servidor usando uma lista fixa (allowlist) de caminhos/domínios autorizados antes de redirecionar ou fazer requisições externas.',
        evidence: { hits: redirectSurfaceHits.slice(0, 5) },
      }),
    );
  } else {
    notes.push('Superfície SSRF/Redirect: nenhum parâmetro típico de URL/destino detectado.');
  }
}
