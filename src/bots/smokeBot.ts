import { createAuthenticatedContext } from '../core/auth.js';
import { isHostAllowed } from '../core/guardrail.js';
import { sanitizeHeaders, sanitizeText } from '../core/sanitizer.js';
import { extractQueryParamNames, recordDiscoveredApi, recordDiscoveredUrl } from '../core/siteGraph.js';
import { recordTrafficExchange } from '../core/trafficRecorder.js';
import type { BotExecutionContext, BotRunResult, Finding } from '../types.js';
import { buildFinding, captureScreenshot, isDestructiveText, isRouteExcluded } from './botUtils.js';

export async function runSmokeBot(ctx: BotExecutionContext): Promise<BotRunResult> {
  const startedAt = Date.now();
  const findings: Finding[] = [];
  const notes: string[] = [];
  const { config, browser, screenshotsDir, sharedState } = ctx;
  const smokeConfig = config.bots.smoke;

  const baseOrigin = new URL(config.baseUrl).origin;
  const queue: string[] = config.routes.map((route) => new URL(route, config.baseUrl).toString());
  const visited = new Set<string>();
  const queued = new Set<string>(queue);

  const context = await createAuthenticatedContext(browser, config, undefined, {
    cache: sharedState.authStateCache,
  });

  try {
    while (queue.length > 0 && visited.size < smokeConfig.maxPages) {
      if (ctx.signal?.aborted) break;
      const targetUrl = queue.shift()!;
      if (visited.has(targetUrl) || isRouteExcluded(targetUrl, config.excludeRoutes, config.denyPatterns)) {
        continue;
      }

      const parsedTarget = new URL(targetUrl);
      if (parsedTarget.origin !== baseOrigin || !isHostAllowed(parsedTarget.hostname, config.allowedHosts)) {
        continue;
      }

      visited.add(targetUrl);
      if (!sharedState.discoveredUrls.includes(targetUrl)) {
        sharedState.discoveredUrls.push(targetUrl);
      }

      const page = await context.newPage();
      const pageFindings: Finding[] = [];

      const onPageError = (err: Error) => {
        pageFindings.push(
          buildFinding({
            bot: 'smoke',
            category: 'Erro na Tela',
            owasp2025: 'A10:2025',
            ruleId: 'SMOKE-A10-PAGEERROR',
            severity: 'HIGH',
            title: 'A página apresentou um erro interno ao funcionar',
            technicalTitle: 'Exceção JavaScript não tratada (pageerror)',
            description:
              'Durante a abertura ou uso desta tela, aconteceu uma falha inesperada que pode fazer botões ou recursos pararem de responder.',
            technicalDetails: err.message,
            url: targetUrl,
            recommendation:
              'Pedir à equipe de desenvolvimento para verificar o erro no código da tela e adicionar tratamento adequado.',
            steps: [`Acessar ${targetUrl}`, 'Observar exceção não tratada no runtime JS'],
            evidence: { errorMessage: err.message, stack: err.stack?.slice(0, 800) },
          }),
        );
      };

      const onConsole = (msg: { type: () => string; text: () => string }) => {
        if (msg.type() === 'error') {
          const text = msg.text();
          // Playwright also emits generic console errors for 404/500 network resources; keep concise
          pageFindings.push(
            buildFinding({
              bot: 'smoke',
              category: 'Erro Interno',
              severity: 'MEDIUM',
              title: 'A tela registrou um erro nos bastidores do navegador',
              technicalTitle: 'Erro registrado no console do navegador (console.error)',
              description:
                'Mesmo que a página pareça aberta, o navegador registrou uma falha nos bastidores que pode prejudicar alguma função da tela.',
              technicalDetails: text.slice(0, 600),
              url: targetUrl,
              recommendation:
                'Pedir ao time técnico para abrir o console do navegador nesta tela e corrigir o erro registrado.',
              steps: [`Abrir ${targetUrl}`, 'Inspecionar aba Console do DevTools'],
              evidence: { consoleText: text.slice(0, 600) },
            }),
          );
        }
      };

      const onResponse = async (response: import('playwright').Response) => {
        const resUrl = response.url();
        const status = response.status();
        let resOrigin = '';
        try {
          resOrigin = new URL(resUrl).origin;
        } catch {
          return;
        }

        const headers = sanitizeHeaders(response.headers());
        let bodySnippet: string | undefined;
        const contentType = response.headers()['content-type'] ?? '';
        const req = response.request();
        const resourceType = req.resourceType();
        const shouldInspectBody =
          resOrigin === baseOrigin &&
          (status >= 500 || contentType.includes('text/html') || contentType.includes('application/json'));

        if (shouldInspectBody) {
          try {
            const text = await response.text();
            bodySnippet = sanitizeText(text.slice(0, 2000));
          } catch {
            // ignore unreadable body (e.g. redirects)
          }
        }

        if (resOrigin === baseOrigin) {
          recordDiscoveredUrl(sharedState.siteGraph, resUrl);
          sharedState.noiseGovernor?.recordResponseStatus(status);
          if (
            resourceType === 'xhr' ||
            resourceType === 'fetch' ||
            contentType.toLowerCase().includes('application/json')
          ) {
            const parsedResUrl = new URL(resUrl);
            recordDiscoveredApi(sharedState.siteGraph, {
              url: `${parsedResUrl.origin}${parsedResUrl.pathname}`,
              pathname: parsedResUrl.pathname,
              method: req.method().toUpperCase(),
              status,
              contentType: contentType.toLowerCase(),
              queryParams: extractQueryParamNames(resUrl),
              authContext:
                config.auth?.enabled && config.auth.profiles.length > 0 ? 'authenticated' : 'unauthenticated',
            });
          }
          recordTrafficExchange(sharedState.trafficExchanges, {
            method: req.method().toUpperCase(),
            url: resUrl,
            status,
            responseHeaders: headers,
            bodySnippet,
          });
        }

        sharedState.capturedResponses.push({
          url: resUrl,
          status,
          headers,
          bodySnippet,
          isDocument: resourceType === 'document',
        });

        if (resOrigin !== baseOrigin) {
          return;
        }

        if (status >= 500) {
          pageFindings.push(
            buildFinding({
              bot: 'smoke',
              category: 'Falha do Sistema',
              owasp2025: 'A10:2025',
              ruleId: 'SMOKE-A10-HTTP5XX',
              severity: 'CRITICAL',
              title: 'O servidor falhou ao responder a uma ação da página',
              technicalTitle: `Resposta HTTP ${status} no servidor (erro 5xx)`,
              description:
                'O sistema teve um erro interno no servidor ao tentar carregar informações desta tela.',
              technicalDetails: `Endpoint ${resUrl} retornou status ${status}.`,
              url: targetUrl,
              recommendation:
                'Analisar os logs do servidor nesta rota para corrigir o erro interno e retornar uma mensagem amigável.',
              steps: [`Navegar para ${targetUrl}`, `Aguardar requisição para ${resUrl}`],
              evidence: { requestUrl: resUrl, status, bodySnippet: bodySnippet?.slice(0, 600) },
            }),
          );
        } else if (status === 404) {
          pageFindings.push(
            buildFinding({
              bot: 'smoke',
              category: 'Arquivo/Página Faltando',
              severity: 'MEDIUM',
              title: 'Um arquivo ou endereço usado pela página não foi encontrado',
              technicalTitle: 'Recurso ou rota retornou HTTP 404',
              description:
                'A página tentou buscar uma imagem, script ou endereço que não existe no servidor.',
              technicalDetails: `Requisição para ${resUrl} retornou HTTP 404.`,
              url: targetUrl,
              recommendation:
                'Corrigir o caminho do arquivo/link quebrado ou remover a referência da página.',
              steps: [`Navegar para ${targetUrl}`, `Verificar aba Network para ${resUrl}`],
              evidence: { requestUrl: resUrl, status },
            }),
          );
        }
      };

      const onRequestFailed = (request: import('playwright').Request) => {
        const reqUrl = request.url();
        try {
          if (new URL(reqUrl).origin !== baseOrigin) return;
        } catch {
          return;
        }

        const failureText = request.failure()?.errorText ?? 'Falha de rede desconhecida';
        // Ignore aborted navigations triggered by fast redirects
        if (failureText.includes('ERR_ABORTED')) return;

        pageFindings.push(
          buildFinding({
            bot: 'smoke',
            category: 'Falha de Conexão',
            severity: 'MEDIUM',
            title: 'A página não conseguiu completar uma conexão com o servidor',
            technicalTitle: 'Requisição de rede abortada ou com falha (requestfailed)',
            description:
              'Uma chamada feita pela página falhou ou caiu antes de receber resposta do servidor.',
            technicalDetails: `Falha ao requisitar ${reqUrl}: ${failureText}`,
            url: targetUrl,
            recommendation: 'Verificar se o serviço está no ar ou se houve bloqueio/timeout na rede de homologação.',
            steps: [`Navegar para ${targetUrl}`],
            evidence: { requestUrl: reqUrl, errorText: failureText },
          }),
        );
      };

      page.on('pageerror', onPageError);
      page.on('console', onConsole);
      page.on('response', onResponse);
      page.on('requestfailed', onRequestFailed);

      try {
        await sharedState.noiseGovernor?.beforeRequest(ctx.signal);
        const navStart = Date.now();
        await page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 15000 });
        await page.waitForLoadState('networkidle', { timeout: 5000 }).catch(() => undefined);
        const elapsedMs = Date.now() - navStart;

        if (elapsedMs > smokeConfig.slowThresholdMs) {
          pageFindings.push(
            buildFinding({
              bot: 'smoke',
              category: 'Lentidão',
              severity: 'LOW',
              title: `A página demorou demais para abrir (${(elapsedMs / 1000).toFixed(1)}s)`,
              technicalTitle: `Carregamento lento acima do limite (${elapsedMs} ms > ${smokeConfig.slowThresholdMs} ms)`,
              description: `Esta tela levou cerca de ${(elapsedMs / 1000).toFixed(1)} segundos para carregar, acima do tempo ideal configurado para o sistema.`,
              technicalDetails: `Tempo medido: ${elapsedMs} ms em ${targetUrl} (limite configurado: ${smokeConfig.slowThresholdMs} ms).`,
              url: targetUrl,
              recommendation:
                'Avaliar consultas lentas no banco, imagens pesadas ou carregamento excessivo ao abrir esta tela.',
              steps: [`Medir tempo de carregamento de ${targetUrl}`],
              evidence: { elapsedMs, thresholdMs: smokeConfig.slowThresholdMs },
            }),
          );
        }

        // Check broken images
        const brokenImages = await page.evaluate(() => {
          const imgs = Array.from(document.querySelectorAll('img'));
          return imgs
            .filter((img) => img.complete && img.naturalWidth === 0)
            .map((img) => img.getAttribute('src') || '(sem src)');
        });

        for (const brokenSrc of brokenImages) {
          pageFindings.push(
            buildFinding({
              bot: 'smoke',
              category: 'Visual / Imagens',
              severity: 'LOW',
              title: 'Uma imagem da tela não carregou (aparece quebrada)',
              technicalTitle: `Elemento <img> quebrado (naturalWidth === 0): ${brokenSrc}`,
              description:
                'Existe uma imagem nesta página que não aparece para o usuário porque o arquivo não foi carregado.',
              technicalDetails: `Elemento <img src="${brokenSrc}"> não carregou.`,
              url: targetUrl,
              recommendation: 'Verificar se o arquivo da imagem existe no servidor ou corrigir o endereço da imagem.',
              steps: [`Abrir ${targetUrl}`, `Inspecionar imagem "${brokenSrc}"`],
              evidence: { brokenSrc },
            }),
          );
        }

        // Check visible unhandled error text & horizontal overflow
        const domHealth = await page.evaluate(() => {
          const text = document.body?.innerText || '';
          const errMatch = text.match(
            /(Internal Server Error|502 Bad Gateway|503 Service Unavailable|Cannot read properties of (?:undefined|null)|Uncaught (?:TypeError|ReferenceError)[^\n]{0,120})/i,
          );
          const overflow = document.documentElement.scrollWidth > window.innerWidth + 16;
          return {
            visibleError: errMatch ? errMatch[0].slice(0, 200) : null,
            overflow,
            scrollWidth: document.documentElement.scrollWidth,
            innerWidth: window.innerWidth,
          };
        });

        if (domHealth.visibleError) {
          pageFindings.push(
            buildFinding({
              bot: 'smoke',
              category: 'Erro na Tela',
              owasp2025: 'A10:2025',
              ruleId: 'SMOKE-A10-VISIBLE-ERROR',
              severity: 'HIGH',
              title: 'A página exibiu uma mensagem de erro inesperada na tela',
              technicalTitle: 'Texto de erro visível no DOM',
              description:
                'O usuário vê uma mensagem técnica ou aviso de erro grave diretamente na tela em vez do conteúdo esperado.',
              technicalDetails: `Trecho detectado no texto visível: "${domHealth.visibleError}"`,
              url: targetUrl,
              recommendation:
                'Tratar a falha antes de renderizar a página e mostrar uma mensagem amigável ao usuário.',
              steps: [`Abrir ${targetUrl}`, 'Verificar mensagens de erro exibidas na tela'],
              evidence: { visibleError: domHealth.visibleError },
            }),
          );
        }

        if (domHealth.overflow) {
          pageFindings.push(
            buildFinding({
              bot: 'smoke',
              category: 'Visual / Layout',
              severity: 'LOW',
              title: 'O layout da página está estourando a largura da tela',
              technicalTitle: 'Overflow horizontal detectado (scrollWidth > innerWidth)',
              description:
                'Algum bloco ou tabela está largo demais para a janela, criando barra de rolagem lateral indesejada.',
              technicalDetails: `scrollWidth=${domHealth.scrollWidth}px > innerWidth=${domHealth.innerWidth}px`,
              url: targetUrl,
              recommendation:
                'Ajustar o CSS responsivo (largura máxima / quebra de linha / overflow-x) para caber na tela.',
              steps: [`Abrir ${targetUrl}`, 'Observar rolagem horizontal na janela'],
              evidence: { scrollWidth: domHealth.scrollWidth, innerWidth: domHealth.innerWidth },
            }),
          );
        }

        const collectInternalLinks = async () => {
          const discoveredLinks = await page.evaluate(() => {
            return Array.from(document.querySelectorAll('a[href]')).map((a) => ({
              href: a.getAttribute('href') || '',
              text: (a.textContent || '').trim(),
            }));
          });

          for (const link of discoveredLinks) {
            if (!link.href || link.href.startsWith('#') || link.href.startsWith('javascript:') || link.href.startsWith('mailto:')) {
              continue;
            }
            if (isDestructiveText(link.text, config.bots.chaos.destructiveDenyKeywords)) {
              continue;
            }
            try {
              const resolved = new URL(link.href, page.url());
              resolved.hash = '';
              const resolvedStr = resolved.toString();
              if (
                resolved.origin === baseOrigin &&
                isHostAllowed(resolved.hostname, config.allowedHosts) &&
                !isRouteExcluded(resolvedStr, config.excludeRoutes) &&
                !queued.has(resolvedStr) &&
                !visited.has(resolvedStr)
              ) {
                queued.add(resolvedStr);
                queue.push(resolvedStr);
              }
            } catch {
              // ignore malformed href
            }
          }
        };

        await collectInternalLinks();

        // SPA Tab Discovery: briefly activate up to 6 safe visible tabs to catch lazy errors/links
        const tabs = page.locator('[role="tab"]');
        const tabCount = Math.min(await tabs.count(), 6);
        for (let tIdx = 0; tIdx < tabCount; tIdx++) {
          const tab = tabs.nth(tIdx);
          if (!(await tab.isVisible().catch(() => false))) continue;
          const tabText = ((await tab.innerText().catch(() => '')) || '').trim();
          if (isDestructiveText(tabText, config.bots.chaos.destructiveDenyKeywords)) continue;
          await tab.click({ timeout: 3000 }).catch(() => undefined);
          await page.waitForTimeout(300);
          const currentHost = new URL(page.url()).hostname;
          if (new URL(page.url()).origin === baseOrigin && isHostAllowed(currentHost, config.allowedHosts)) {
            await collectInternalLinks();
          }
        }

        if (pageFindings.length > 0) {
          const screenshotPath = await captureScreenshot(
            page,
            screenshotsDir,
            `smoke-${parsedTarget.pathname || 'root'}`,
          );
          for (const f of pageFindings) {
            f.screenshot = screenshotPath;
            findings.push(f);
          }
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        const screenshotPath = await captureScreenshot(page, screenshotsDir, 'smoke-nav-error');
        findings.push(
          buildFinding({
            bot: 'smoke',
            category: 'Navegação',
            severity: 'HIGH',
            title: 'Não foi possível abrir esta página do sistema',
            technicalTitle: 'Falha de navegação/timeout ao acessar rota',
            description:
              'O navegador não conseguiu abrir esta página dentro do tempo limite ou recebeu um erro de acesso.',
            technicalDetails: message,
            url: targetUrl,
            recommendation: 'Verificar se o endereço está correto e se a página está no ar no ambiente de homologação.',
            steps: [`Acessar ${targetUrl}`],
            evidence: { error: message },
            screenshot: screenshotPath,
          }),
        );
      } finally {
        page.off('pageerror', onPageError);
        page.off('console', onConsole);
        page.off('response', onResponse);
        page.off('requestfailed', onRequestFailed);
        await page.close().catch(() => undefined);
      }
    }

    notes.push(`Páginas visitadas pelo Smoke Bot: ${visited.size}`);
  } finally {
    await context.close().catch(() => undefined);
  }

  return {
    bot: 'smoke',
    status: 'completed',
    durationMs: Date.now() - startedAt,
    findings,
    notes,
  };
}
