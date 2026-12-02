import { createAuthenticatedContext } from './auth.js';
import { isHostAllowed, isPathDenied } from './guardrail.js';
import { sanitizeHeaders, sanitizeText } from './sanitizer.js';
import { recordTrafficExchange } from './trafficRecorder.js';
import type {
  BotExecutionContext,
  DiscoveredApiEndpoint,
  DiscoveredField,
  DiscoveredForm,
  Finding,
  Owasp2025Category,
  OwaspCategorySummary,
  SemanticFieldType,
  Severity,
  SiteKnowledgeGraph,
} from '../types.js';

export const OWASP_2025_IDS: readonly Owasp2025Category[] = [
  'A01:2025',
  'A02:2025',
  'A03:2025',
  'A04:2025',
  'A05:2025',
  'A06:2025',
  'A07:2025',
  'A08:2025',
  'A09:2025',
  'A10:2025',
] as const;

export const OWASP_2025_CATALOG: Record<
  Owasp2025Category,
  { id: Owasp2025Category; code: string; namePt: string; shortDescPt: string }
> = {
  'A01:2025': {
    id: 'A01:2025',
    code: 'A01',
    namePt: 'Quebra de Controle de Acesso',
    shortDescPt: 'Permissões, RBAC, CORS, CSRF e superfície SSRF',
  },
  'A02:2025': {
    id: 'A02:2025',
    code: 'A02',
    namePt: 'Falhas de Configuração de Segurança',
    shortDescPt: 'Headers, CSP, Permissions-Policy, Cache-Control e métodos',
  },
  'A03:2025': {
    id: 'A03:2025',
    code: 'A03',
    namePt: 'Cadeia de Suprimentos de Software',
    shortDescPt: 'Dependências, scripts externos e componentes de terceiros',
  },
  'A04:2025': {
    id: 'A04:2025',
    code: 'A04',
    namePt: 'Falhas Criptográficas',
    shortDescPt: 'HTTPS, certificado TLS, HSTS, Secure e segredos expostos',
  },
  'A05:2025': {
    id: 'A05:2025',
    code: 'A05',
    namePt: 'Injeção',
    shortDescPt: 'Saneamento e validação segura de entradas do usuário',
  },
  'A06:2025': {
    id: 'A06:2025',
    code: 'A06',
    namePt: 'Design Inseguro',
    shortDescPt: 'Controles preventivos de arquitetura e fluxos críticos',
  },
  'A07:2025': {
    id: 'A07:2025',
    code: 'A07',
    namePt: 'Falhas de Autenticação',
    shortDescPt: 'Sessão, cookies HttpOnly/SameSite, fixação e logout',
  },
  'A08:2025': {
    id: 'A08:2025',
    code: 'A08',
    namePt: 'Integridade de Software e Dados',
    shortDescPt: 'Verificação SRI e integridade de ativos externos',
  },
  'A09:2025': {
    id: 'A09:2025',
    code: 'A09',
    namePt: 'Registro e Alertas de Segurança',
    shortDescPt: 'Visibilidade de incidentes, logs e rastreabilidade',
  },
  'A10:2025': {
    id: 'A10:2025',
    code: 'A10',
    namePt: 'Condições Excepcionais',
    shortDescPt: 'Erros 5xx, stack traces, exceções JS e resiliência sob carga',
  },
};

const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
};

const SEVERITY_PENALTY: Record<Severity, number> = {
  CRITICAL: 20,
  HIGH: 10,
  MEDIUM: 4,
  LOW: 1,
  INFO: 0,
};

/** Cria um grafo inicial vazio compartilhado entre os bots da execução. */
export function createEmptySiteGraph(): SiteKnowledgeGraph {
  return {
    pages: [],
    apiEndpoints: [],
    forms: [],
    queryParamsByUrl: {},
    externalScripts: [],
  };
}

/** Classifica semanticamente um campo de formulário a partir de seus atributos e rótulos. */
export function classifyFieldSemantics(meta: {
  type?: string;
  name?: string;
  id?: string;
  placeholder?: string;
  label?: string;
  ariaLabel?: string;
  tagName?: string;
}): SemanticFieldType {
  const type = (meta.type || '').toLowerCase().trim();
  const tagName = (meta.tagName || '').toLowerCase().trim();
  const hint = [meta.name, meta.id, meta.placeholder, meta.label, meta.ariaLabel]
    .filter(Boolean)
    .join(' ')
    .toLowerCase();
  const normalized = hint.replace(/[_-]+/g, ' ');

  if (type === 'password' || /\b(senha|password|passwd|pass)\b/.test(normalized)) {
    return 'password';
  }
  if (type === 'email' || /\b(e mail|email|correio)\b/.test(normalized)) {
    return 'email';
  }
  if (/\b(cpf|cnpj|documento)\b/.test(normalized)) {
    return 'cpf_cnpj';
  }
  if (type === 'tel' || /\b(telefone|celular|fone|whatsapp|phone|tel)\b/.test(normalized)) {
    return 'phone';
  }
  if (/\b(valor|preco|preço|price|currency|salario|salário|montante|total)\b/.test(normalized)) {
    return 'currency';
  }
  if (type === 'date' || type === 'datetime-local' || /\b(data|nascimento|dt|date)\b/.test(normalized)) {
    return 'date';
  }
  if (type === 'url' || /\b(url|uri|site|website|redirect|callback|webhook|link)\b/.test(normalized)) {
    return 'url';
  }
  if (type === 'search' || /\b(busca|buscar|pesquisa|pesquisar|search|filtro|query)\b/.test(normalized)) {
    return 'search';
  }
  if (type === 'number' || /\b(idade|qtd|quantidade|numero|número|count|amount)\b/.test(normalized)) {
    return 'number';
  }
  if (
    tagName === 'textarea' ||
    /\b(observacao|observação|observacoes|observações|descricao|descrição|mensagem|comentario|comentário|notes)\b/.test(
      normalized,
    )
  ) {
    return 'textarea';
  }
  return 'text';
}

/** Extrai apenas os nomes de query params (nunca os valores) de uma URL. */
export function extractQueryParamNames(urlStr: string): string[] {
  try {
    const parsed = new URL(urlStr);
    const names = new Set<string>();
    parsed.searchParams.forEach((_val, key) => {
      if (key) names.add(key);
    });
    return Array.from(names);
  } catch {
    return [];
  }
}

/** Registra uma URL visitada/descoberta e seus nomes de parâmetros no grafo. */
export function recordDiscoveredUrl(graph: SiteKnowledgeGraph, urlStr: string): void {
  try {
    const parsed = new URL(urlStr);
    parsed.hash = '';
    const cleanUrl = `${parsed.origin}${parsed.pathname}`;
    if (!graph.pages.includes(cleanUrl)) {
      graph.pages.push(cleanUrl);
    }
    const paramNames = extractQueryParamNames(urlStr);
    if (paramNames.length > 0) {
      const existing = new Set(graph.queryParamsByUrl[cleanUrl] ?? []);
      for (const p of paramNames) existing.add(p);
      graph.queryParamsByUrl[cleanUrl] = Array.from(existing);
    }
  } catch {
    // ignore malformed URL
  }
}

/** Registra um endpoint de API (XHR/fetch/JSON) no grafo deduplicando por método + pathname. */
export function recordDiscoveredApi(graph: SiteKnowledgeGraph, entry: DiscoveredApiEndpoint): void {
  const method = entry.method.toUpperCase();
  const existing = graph.apiEndpoints.find(
    (item) => item.method.toUpperCase() === method && item.pathname === entry.pathname,
  );
  if (existing) {
    const mergedParams = new Set([...existing.queryParams, ...entry.queryParams]);
    existing.queryParams = Array.from(mergedParams);
    if (entry.status > 0) existing.status = entry.status;
    if (entry.contentType) existing.contentType = entry.contentType;
    if (entry.authContext === 'authenticated') existing.authContext = 'authenticated';
    return;
  }
  graph.apiEndpoints.push({
    ...entry,
    method,
    queryParams: Array.from(new Set(entry.queryParams)),
  });
}

function recordDiscoveredForm(graph: SiteKnowledgeGraph, form: DiscoveredForm): void {
  const exists = graph.forms.some(
    (f) => f.pageUrl === form.pageUrl && f.action === form.action && f.method === form.method,
  );
  if (!exists) {
    graph.forms.push(form);
  }
}

/** Calcula Score de Maturidade (0-100) e resumo agregado para as 10 categorias OWASP Top 10:2025. */
export function computeOwaspAndMaturity(findings: Finding[]): {
  maturityScore: number;
  owaspSummary: Record<Owasp2025Category, OwaspCategorySummary>;
} {
  const owaspSummary = {} as Record<Owasp2025Category, OwaspCategorySummary>;
  for (const id of OWASP_2025_IDS) {
    owaspSummary[id] = { count: 0, maxSeverity: null };
  }

  let penalty = 0;
  for (const f of findings) {
    penalty += SEVERITY_PENALTY[f.severity] ?? 0;
    if (f.owasp2025 && owaspSummary[f.owasp2025]) {
      const slot = owaspSummary[f.owasp2025];
      slot.count++;
      if (!slot.maxSeverity || SEVERITY_RANK[f.severity] > SEVERITY_RANK[slot.maxSeverity]) {
        slot.maxSeverity = f.severity;
      }
    }
  }

  const maturityScore = Math.max(0, Math.min(100, 100 - penalty));
  return { maturityScore, owaspSummary };
}

function isRouteExcludedSimple(urlStr: string, excludeRoutes: string[], denyPatterns?: string[]): boolean {
  if (isPathDenied(urlStr, denyPatterns)) return true;
  try {
    const parsed = new URL(urlStr);
    const targetPath = parsed.pathname;
    return excludeRoutes.some((excluded) => {
      const clean = excluded.trim();
      if (!clean) return false;
      return targetPath === clean || targetPath.startsWith(clean.endsWith('/') ? clean : `${clean}/`);
    });
  } catch {
    return false;
  }
}

/** Fase 0 de descoberta leve: mapeia páginas, APIs XHR/fetch, parâmetros, formulários e scripts externos. */
export async function runDiscoveryPhase(
  ctx: BotExecutionContext,
): Promise<{ pagesDiscovered: number; apisDiscovered: number; formsDiscovered: number }> {
  const { browser, config, sharedState } = ctx;
  const graph = sharedState.siteGraph;
  const baseOrigin = new URL(config.baseUrl).origin;
  const maxDiscoveryPages = Math.min(8, Math.max(config.routes.length, 4));
  const isAuthenticatedRun = Boolean(config.auth?.enabled && config.auth.profiles.length > 0);

  const queue: string[] = [];
  const visited = new Set<string>();
  const queued = new Set<string>();

  for (const route of config.routes) {
    try {
      const abs = new URL(route, config.baseUrl).toString();
      if (!queued.has(abs) && !isRouteExcludedSimple(abs, config.excludeRoutes, config.denyPatterns)) {
        queued.add(abs);
        queue.push(abs);
      }
    } catch {
      // ignore invalid route
    }
  }

  const context = await createAuthenticatedContext(browser, config, undefined, {
    cache: sharedState.authStateCache,
  });

  try {
    while (queue.length > 0 && visited.size < maxDiscoveryPages) {
      if (ctx.signal?.aborted) break;
      const targetUrl = queue.shift()!;
      if (visited.has(targetUrl) || isRouteExcludedSimple(targetUrl, config.excludeRoutes, config.denyPatterns)) {
        continue;
      }

      let parsedTarget: URL;
      try {
        parsedTarget = new URL(targetUrl);
      } catch {
        continue;
      }
      if (parsedTarget.origin !== baseOrigin || !isHostAllowed(parsedTarget.hostname, config.allowedHosts)) {
        continue;
      }

      visited.add(targetUrl);
      if (!sharedState.discoveredUrls.includes(targetUrl)) {
        sharedState.discoveredUrls.push(targetUrl);
      }
      recordDiscoveredUrl(graph, targetUrl);

      const page = await context.newPage();
      const onResponse = async (response: import('playwright').Response) => {
        const resUrl = response.url();
        let parsedRes: URL;
        try {
          parsedRes = new URL(resUrl);
        } catch {
          return;
        }
        if (parsedRes.origin !== baseOrigin) return;

        const req = response.request();
        const resourceType = req.resourceType();
        const contentType = (response.headers()['content-type'] || '').toLowerCase();
        const isApiLike =
          resourceType === 'xhr' ||
          resourceType === 'fetch' ||
          contentType.includes('application/json');

        recordDiscoveredUrl(graph, resUrl);
        sharedState.noiseGovernor?.recordResponseStatus(response.status());

        if (isApiLike) {
          recordDiscoveredApi(graph, {
            url: `${parsedRes.origin}${parsedRes.pathname}`,
            pathname: parsedRes.pathname,
            method: req.method().toUpperCase(),
            status: response.status(),
            contentType,
            queryParams: extractQueryParamNames(resUrl),
            authContext: isAuthenticatedRun ? 'authenticated' : 'unauthenticated',
          });
        }

        if (
          response.status() >= 500 ||
          contentType.includes('text/html') ||
          contentType.includes('application/json')
        ) {
          let bodySnippet: string | undefined;
          try {
            bodySnippet = sanitizeText((await response.text()).slice(0, 2000));
          } catch {
            // ignore
          }
          const respHeaders = sanitizeHeaders(response.headers());
          sharedState.capturedResponses.push({
            url: resUrl,
            status: response.status(),
            headers: respHeaders,
            bodySnippet,
            isDocument: resourceType === 'document',
          });
          recordTrafficExchange(sharedState.trafficExchanges, {
            method: req.method().toUpperCase(),
            url: resUrl,
            status: response.status(),
            responseHeaders: respHeaders,
            bodySnippet,
          });
        }
      };

      page.on('response', onResponse);
      try {
        await sharedState.noiseGovernor?.beforeRequest(ctx.signal);
        await page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 12000 });
        await page.waitForLoadState('networkidle', { timeout: 2500 }).catch(() => undefined);

        const domSnapshot = await page.evaluate(() => {
          const links = Array.from(document.querySelectorAll('a[href]')).map(
            (a) => a.getAttribute('href') || '',
          );

          const externalScripts: string[] = [];
          document.querySelectorAll('script[src]').forEach((s) => {
            const src = s.getAttribute('src') || '';
            try {
              const resolved = new URL(src, window.location.href);
              if (resolved.origin !== window.location.origin) {
                externalScripts.push(resolved.toString());
              }
            } catch {
              // ignore
            }
          });

          const forms = Array.from(document.querySelectorAll('form')).map((form) => {
            const action = form.getAttribute('action') || window.location.pathname;
            const method = (form.getAttribute('method') || 'GET').toUpperCase();
            const hasCsrfField = Array.from(form.querySelectorAll('input[type="hidden"]')).some((inp) =>
              /(csrf|xsrf|_token|authenticity_token)/i.test(inp.getAttribute('name') || ''),
            );
            const rawFields = Array.from(form.querySelectorAll('input, textarea, select')).map((el) => {
              const tagName = el.tagName.toLowerCase();
              const inputEl = el as HTMLInputElement;
              const type = tagName === 'input' ? (inputEl.type || 'text').toLowerCase() : tagName;
              let labelText = '';
              if (el.id) {
                const lbl = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
                if (lbl) labelText = (lbl.textContent || '').trim();
              }
              if (!labelText) {
                const parentLabel = el.closest('label');
                if (parentLabel) labelText = (parentLabel.textContent || '').trim();
              }
              return {
                tagName,
                name: el.getAttribute('name') || '',
                id: el.id || '',
                type,
                placeholder: el.getAttribute('placeholder') || '',
                ariaLabel: el.getAttribute('aria-label') || '',
                label: labelText,
                required: el.hasAttribute('required'),
              };
            });
            return { action, method, hasCsrfField, rawFields };
          });

          return { links, externalScripts, forms };
        });

        for (const scriptUrl of domSnapshot.externalScripts) {
          if (!graph.externalScripts.includes(scriptUrl)) {
            graph.externalScripts.push(scriptUrl);
          }
        }

        for (const formMeta of domSnapshot.forms) {
          const fields: DiscoveredField[] = formMeta.rawFields.map((rf) => ({
            name: rf.name,
            id: rf.id,
            type: rf.type,
            label: rf.label || rf.placeholder || rf.ariaLabel || rf.name || rf.id,
            semanticType: classifyFieldSemantics(rf),
            required: rf.required,
          }));
          let actionUrl = formMeta.action;
          try {
            actionUrl = new URL(formMeta.action, page.url()).pathname;
          } catch {
            // keep raw action
          }
          recordDiscoveredForm(graph, {
            pageUrl: `${parsedTarget.origin}${parsedTarget.pathname}`,
            action: actionUrl,
            method: formMeta.method,
            hasCsrfField: formMeta.hasCsrfField,
            fields,
          });
        }

        for (const href of domSnapshot.links) {
          if (
            !href ||
            href.startsWith('#') ||
            href.startsWith('javascript:') ||
            href.startsWith('mailto:')
          ) {
            continue;
          }
          try {
            const resolved = new URL(href, page.url());
            resolved.hash = '';
            const fullWithQuery = resolved.toString();
            if (
              resolved.origin === baseOrigin &&
              isHostAllowed(resolved.hostname, config.allowedHosts) &&
              !isRouteExcludedSimple(fullWithQuery, config.excludeRoutes)
            ) {
              recordDiscoveredUrl(graph, fullWithQuery);
              if (!queued.has(fullWithQuery) && !visited.has(fullWithQuery)) {
                queued.add(fullWithQuery);
                queue.push(fullWithQuery);
              }
            }
          } catch {
            // ignore malformed href
          }
        }
      } catch {
        // ignore unreachable optional discovery routes
      } finally {
        page.off('response', onResponse);
        await page.close().catch(() => undefined);
      }
    }
  } finally {
    await context.close().catch(() => undefined);
  }

  return {
    pagesDiscovered: graph.pages.length,
    apisDiscovered: graph.apiEndpoints.length,
    formsDiscovered: graph.forms.length,
  };
}
