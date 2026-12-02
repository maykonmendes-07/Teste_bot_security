import { createAuthenticatedContext } from '../../core/auth.js';
import { isHostAllowed } from '../../core/guardrail.js';
import { buildFinding } from '../botUtils.js';
import type { SecurityRuleContext } from './types.js';

export interface OutdatedLibraryHit {
  url: string;
  library: string;
  version: string;
  reason: string;
}

function parseSemverTuple(ver: string): [number, number, number] | null {
  const parts = ver.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length < 2 || parts.some((n) => Number.isNaN(n))) return null;
  return [parts[0] ?? 0, parts[1] ?? 0, parts[2] ?? 0];
}

function isVersionBelow(ver: string, target: [number, number, number]): boolean {
  const parsed = parseSemverTuple(ver);
  if (!parsed) return false;
  for (let i = 0; i < 3; i++) {
    if (parsed[i] < target[i]) return true;
    if (parsed[i] > target[i]) return false;
  }
  return false;
}

/** Identifica bibliotecas JavaScript front-end notoriamente antigas a partir de URLs de scripts. */
export function detectOutdatedFrontendLibraries(scriptUrls: string[]): OutdatedLibraryHit[] {
  const hits: OutdatedLibraryHit[] = [];
  const seen = new Set<string>();

  for (const rawUrl of scriptUrls) {
    if (!rawUrl || seen.has(rawUrl)) continue;
    const lower = rawUrl.toLowerCase();

    const jqMatch = lower.match(/jquery(?:[./_-]|@)(\d+\.\d+(?:\.\d+)?)/);
    if (jqMatch && isVersionBelow(jqMatch[1], [3, 5, 0])) {
      seen.add(rawUrl);
      hits.push({
        url: rawUrl,
        library: 'jQuery',
        version: jqMatch[1],
        reason: 'versões anteriores a 3.5.0 possuem falhas conhecidas de manipulação HTML',
      });
      continue;
    }

    const bsMatch = lower.match(/bootstrap(?:[./_-]|@)(\d+\.\d+(?:\.\d+)?)/);
    if (bsMatch && isVersionBelow(bsMatch[1], [4, 3, 1])) {
      seen.add(rawUrl);
      hits.push({
        url: rawUrl,
        library: 'Bootstrap JS',
        version: bsMatch[1],
        reason: 'versões antigas anteriores a 4.3.1 têm histórico de vulnerabilidades em tooltips/popovers',
      });
      continue;
    }

    const ngMatch = lower.match(/angular(?:\.js)?[./_-]?(\d+\.\d+(?:\.\d+)?)/);
    if (ngMatch && parseSemverTuple(ngMatch[1])?.[0] === 1) {
      seen.add(rawUrl);
      hits.push({
        url: rawUrl,
        library: 'AngularJS 1.x',
        version: ngMatch[1],
        reason: 'AngularJS 1.x atingiu fim de ciclo de suporte (EOL) e não recebe correções',
      });
      continue;
    }

    const lodashMatch = lower.match(/lodash(?:[./_-]|@)(\d+\.\d+(?:\.\d+)?)/);
    if (lodashMatch && isVersionBelow(lodashMatch[1], [4, 17, 21])) {
      seen.add(rawUrl);
      hits.push({
        url: rawUrl,
        library: 'Lodash',
        version: lodashMatch[1],
        reason: 'versões anteriores a 4.17.21 possuem falhas conhecidas de prototype pollution',
      });
      continue;
    }

    const momentMatch = lower.match(/moment(?:\.min)?\.js|moment(?:[./_-]|@)(\d+\.\d+(?:\.\d+)?)/);
    if (momentMatch) {
      seen.add(rawUrl);
      hits.push({
        url: rawUrl,
        library: 'Moment.js',
        version: momentMatch[1] || 'legado',
        reason: 'biblioteca em modo de manutenção legado sem novas evoluções recomendadas',
      });
    }
  }

  return hits;
}

/** Decodifica apenas o cabeçalho público Base64URL de um JWT observado passivamente. */
export function inspectJwtAlgorithm(rawValue: string): {
  isJwt: boolean;
  alg?: string;
  insecureAlg: boolean;
} {
  const trimmed = rawValue.trim();
  const parts = trimmed.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1]) {
    return { isJwt: false, insecureAlg: false };
  }

  try {
    const b64 = parts[0].replace(/-/g, '+').replace(/_/g, '/');
    const padded = b64.padEnd(Math.ceil(b64.length / 4) * 4, '=');
    const jsonText = Buffer.from(padded, 'base64').toString('utf-8');
    const header = JSON.parse(jsonText) as Record<string, unknown>;
    if (!header || typeof header !== 'object') {
      return { isJwt: false, insecureAlg: false };
    }
    const alg = typeof header.alg === 'string' ? header.alg : '';
    const hasTypOrAlg = typeof header.typ === 'string' || typeof header.alg === 'string';
    if (!hasTypOrAlg) {
      return { isJwt: false, insecureAlg: false };
    }
    const normalized = alg.trim().toLowerCase();
    return {
      isJwt: true,
      alg: alg || '(vazio)',
      insecureAlg: normalized === 'none' || normalized === '',
    };
  } catch {
    return { isJwt: false, insecureAlg: false };
  }
}

export async function runA03A08SupplyChainIntegrityRules(ruleCtx: SecurityRuleContext): Promise<void> {
  const { ctx, baseUrlObj, findings, notes } = ruleCtx;
  const { config, browser, sharedState } = ctx;
  const baseOrigin = baseUrlObj.origin;

  const inspectCtx = await createAuthenticatedContext(browser, config, undefined, {
    cache: sharedState.authStateCache,
  });

  const collectedScripts = new Set<string>(sharedState.siteGraph.externalScripts);
  const sameOriginScripts = new Set<string>();
  const externalCssWithoutSri = new Set<string>();

  try {
    for (const r of sharedState.capturedResponses) {
      if (/\.m?js(\?|$)/i.test(r.url)) {
        collectedScripts.add(r.url);
      }
    }

    const pagesToInspect = Array.from(
      new Set([config.baseUrl, ...sharedState.discoveredUrls.slice(0, 4)]),
    );

    for (const pageUrl of pagesToInspect) {
      const page = await inspectCtx.newPage();
      try {
        await page.goto(pageUrl, { waitUntil: 'domcontentloaded', timeout: 10000 });
        const assets = await page.evaluate(() => {
          const scripts: Array<{ url: string; sameOrigin: boolean }> = [];
          document.querySelectorAll('script[src]').forEach((s) => {
            const raw = s.getAttribute('src') || '';
            try {
              const resolved = new URL(raw, window.location.href);
              scripts.push({
                url: resolved.toString(),
                sameOrigin: resolved.origin === window.location.origin,
              });
            } catch {
              // ignore
            }
          });

          const cssNoSri: string[] = [];
          document.querySelectorAll('link[rel~="stylesheet"][href]').forEach((l) => {
            const raw = l.getAttribute('href') || '';
            try {
              const resolved = new URL(raw, window.location.href);
              if (resolved.origin !== window.location.origin && !l.getAttribute('integrity')) {
                cssNoSri.push(resolved.toString());
              }
            } catch {
              // ignore
            }
          });

          const storageTokens: string[] = [];
          const stores: Storage[] = [window.localStorage, window.sessionStorage];
          for (const store of stores) {
            for (let i = 0; i < store.length; i++) {
              const k = store.key(i);
              if (!k) continue;
              const v = store.getItem(k) || '';
              if (v.split('.').length === 3) storageTokens.push(v);
            }
          }

          return { scripts, cssNoSri, storageTokens };
        });

        for (const s of assets.scripts) {
          collectedScripts.add(s.url);
          if (s.sameOrigin && /\.m?js(\?|$)/i.test(s.url.split('?')[0])) {
            sameOriginScripts.add(s.url.split('?')[0]);
          }
        }
        for (const cssUrl of assets.cssNoSri) {
          externalCssWithoutSri.add(cssUrl);
        }
        for (const tok of assets.storageTokens) {
          const jwtCheck = inspectJwtAlgorithm(tok);
          if (jwtCheck.isJwt && jwtCheck.insecureAlg) {
            findings.push(
              buildFinding({
                bot: 'security',
                category: 'Integridade de Token',
                owasp2025: 'A08:2025',
                ruleId: 'SEC-A08-JWT-ALG-NONE',
                severity: 'CRITICAL',
                title: 'O token de autenticação do usuário não possui assinatura criptográfica válida (alg: none)',
                technicalTitle: `JWT com algoritmo inseguro detectado (alg="${jwtCheck.alg}")`,
                description:
                  'Um token de sessão guardado no navegador declara algoritmo "none" ou vazio, o que significa ausência de verificação de assinatura.',
                technicalDetails: `JWT observado em ${pageUrl} possui header alg="${jwtCheck.alg}".`,
                attackerImpact:
                  'Se o servidor aceitar tokens sem assinatura, qualquer pessoa pode modificar os dados do usuário dentro do token e se passar por administrador.',
                url: pageUrl,
                recommendation:
                  'Rejeitar tokens com alg="none" e exigir algoritmos assinados explícitos (ex.: HS256 ou RS256) na validação do backend.',
                evidence: { alg: jwtCheck.alg },
              }),
            );
          }
        }
      } catch {
        // ignore unreachable page
      } finally {
        await page.close().catch(() => undefined);
      }
    }

    // Check cookies for alg: none JWTs too
    const cookies = await inspectCtx.cookies().catch(() => []);
    for (const cookie of cookies) {
      const jwtCheck = inspectJwtAlgorithm(cookie.value);
      if (jwtCheck.isJwt && jwtCheck.insecureAlg) {
        findings.push(
          buildFinding({
            bot: 'security',
            category: 'Integridade de Token',
            owasp2025: 'A08:2025',
            ruleId: 'SEC-A08-JWT-ALG-NONE',
            severity: 'CRITICAL',
            title: `O cookie "${cookie.name}" usa um token sem assinatura criptográfica válida`,
            technicalTitle: `JWT em cookie "${cookie.name}" com algoritmo inseguro (alg="${jwtCheck.alg}")`,
            description:
              'O token de autenticação enviado no cookie não usa algoritmo assinado seguro.',
            technicalDetails: `Cookie "${cookie.name}" possui header JWT alg="${jwtCheck.alg}".`,
            attackerImpact:
              'Um atacante pode alterar o conteúdo do token sem precisar conhecer a chave secreta do servidor.',
            url: config.baseUrl,
            recommendation:
              'Exigir assinatura criptográfica forte (RS256/HS256) e validar explicitamente o algoritmo permitido no backend.',
            evidence: { cookieName: cookie.name, alg: jwtCheck.alg },
          }),
        );
      }
    }

    // 1. Outdated JS Libraries (A03:2025)
    const outdatedHits = detectOutdatedFrontendLibraries(Array.from(collectedScripts));
    for (const hit of outdatedHits.slice(0, 5)) {
      findings.push(
        buildFinding({
          bot: 'security',
          category: 'Bibliotecas Desatualizadas',
          owasp2025: 'A03:2025',
          ruleId: 'SEC-A03-OUTDATED-JS-LIB',
          severity: hit.library === 'Moment.js' ? 'LOW' : 'MEDIUM',
          title: `O sistema carrega uma biblioteca antiga (${hit.library} ${hit.version})`,
          technicalTitle: `Dependência front-end desatualizada: ${hit.library} ${hit.version}`,
          description: `A página utiliza ${hit.library} na versão ${hit.version}, sendo que ${hit.reason}.`,
          technicalDetails: `Script identificado: ${hit.url}`,
          attackerImpact:
            'Atacantes pesquisam versões antigas de bibliotecas populares para explorar falhas públicas já documentadas na internet.',
          url: hit.url,
          recommendation: `Atualizar ${hit.library} para a versão estável mais recente com suporte ativo de segurança.`,
          evidence: { library: hit.library, version: hit.version, scriptUrl: hit.url },
        }),
      );
    }

    // 2. Public Source Maps Exposure (A03:2025)
    for (const jsUrl of Array.from(sameOriginScripts).slice(0, 5)) {
      let parsedJs: URL;
      try {
        parsedJs = new URL(jsUrl);
      } catch {
        continue;
      }
      if (parsedJs.origin !== baseOrigin || !isHostAllowed(parsedJs.hostname, config.allowedHosts)) {
        continue;
      }
      const mapUrl = `${jsUrl}.map`;
      try {
        const mapRes = await inspectCtx.request.get(mapUrl, { timeout: 5000 });
        if (mapRes.status() === 200) {
          const ct = (mapRes.headers()['content-type'] || '').toLowerCase();
          const text = await mapRes.text().catch(() => '');
          if (
            !ct.includes('text/html') &&
            (text.includes('"mappings"') || text.includes('"sources"'))
          ) {
            findings.push(
              buildFinding({
                bot: 'security',
                category: 'Código-Fonte Exposto',
                owasp2025: 'A03:2025',
                ruleId: 'SEC-A03-SOURCEMAP-EXPOSED',
                severity: 'LOW',
                title: 'Arquivos de mapeamento (Source Map) expõem o código-fonte original no navegador',
                technicalTitle: `Source Map acessível publicamente (${parsedJs.pathname}.map)`,
                description:
                  'O servidor disponibiliza arquivos ".js.map", permitindo reconstruir facilmente o código original e comentários internos do front-end.',
                technicalDetails: `GET ${mapUrl} retornou HTTP 200 contendo estrutura de Source Map.`,
                attackerImpact:
                  'Facilita a engenharia reversa do aplicativo para encontrar rotas escondidas, validações e regras internas do sistema.',
                url: mapUrl,
                recommendation:
                  'Desabilitar a publicação de arquivos *.map no servidor público ou restringi-los apenas a ferramentas internas de monitoramento.',
                evidence: { scriptUrl: jsUrl, mapUrl, status: mapRes.status() },
              }),
            );
          }
        }
      } catch {
        // ignore unreachable source map
      }
    }

    // 3. External Stylesheets without SRI (A08:2025)
    if (externalCssWithoutSri.size > 0) {
      const list = Array.from(externalCssWithoutSri).slice(0, 5);
      findings.push(
        buildFinding({
          bot: 'security',
          category: 'Integridade de Estilos Externos',
          owasp2025: 'A08:2025',
          ruleId: 'SEC-A08-CSS-NO-SRI',
          severity: 'LOW',
          title: 'Folhas de estilo externas carregam sem verificação de integridade (SRI)',
          technicalTitle: 'Stylesheets externos sem atributo Subresource Integrity (integrity)',
          description:
            'A página puxa arquivos CSS de outros domínios sem assinatura criptográfica de integridade.',
          technicalDetails: `Stylesheets sem integrity: ${list.join(', ')}`,
          attackerImpact:
            'Se o servidor terceiro ou CDN for comprometido, estilos adulterados podem alterar botões ou tentar capturar informações exibidas na tela.',
          url: config.baseUrl,
          recommendation:
            'Adicionar integrity="sha384-..." e crossorigin="anonymous" nos links CSS externos ou hospedá-los no próprio domínio.',
          evidence: { stylesheetsWithoutSri: list },
        }),
      );
    }

    notes.push(`Supply Chain & Integridade: ${collectedScripts.size} script(s) inventariado(s).`);
  } finally {
    await inspectCtx.close().catch(() => undefined);
  }
}
