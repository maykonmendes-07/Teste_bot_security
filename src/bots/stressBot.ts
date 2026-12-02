import { performance } from 'node:perf_hooks';
import { createAuthenticatedContext } from '../core/auth.js';
import { assertAllowedTarget, isHostAllowed } from '../core/guardrail.js';
import type { BotExecutionContext, BotRunResult, Finding } from '../types.js';
import { buildFinding, captureScreenshot, isRouteExcluded } from './botUtils.js';

export interface StressCounts {
  ok: number;
  clientErr: number;
  serverErr: number;
  timeouts: number;
}

export interface StressMetrics {
  total: number;
  rps: number;
  minMs: number;
  avgMs: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  maxMs: number;
  errorRatePct: number;
  firstHalfAvgMs: number;
  secondHalfAvgMs: number;
  degradationPct: number;
}

export function calculatePercentile(sortedValues: number[], percentile: number): number {
  if (sortedValues.length === 0) return 0;
  const clamped = Math.max(0, Math.min(100, percentile));
  const index = Math.ceil((clamped / 100) * sortedValues.length) - 1;
  return Math.round(sortedValues[Math.max(0, index)] * 10) / 10;
}

export function computeStressMetrics(
  latenciesMs: number[],
  counts: StressCounts,
  durationMs: number,
): StressMetrics {
  const total = counts.ok + counts.clientErr + counts.serverErr + counts.timeouts;
  const sorted = [...latenciesMs].sort((a, b) => a - b);
  const sum = latenciesMs.reduce((acc, v) => acc + v, 0);

  const avgMs = latenciesMs.length > 0 ? Math.round((sum / latenciesMs.length) * 10) / 10 : 0;
  const minMs = sorted.length > 0 ? Math.round(sorted[0] * 10) / 10 : 0;
  const maxMs = sorted.length > 0 ? Math.round(sorted[sorted.length - 1] * 10) / 10 : 0;
  const p50Ms = calculatePercentile(sorted, 50);
  const p95Ms = calculatePercentile(sorted, 95);
  const p99Ms = calculatePercentile(sorted, 99);

  const secs = Math.max(durationMs / 1000, 0.001);
  const rps = Math.round((total / secs) * 10) / 10;

  // Error rate focuses on server failures (5xx) and timeouts/network failures
  const failedTotal = counts.serverErr + counts.timeouts;
  const errorRatePct = total > 0 ? Math.round((failedTotal / total) * 1000) / 10 : 0;

  let firstHalfAvgMs = avgMs;
  let secondHalfAvgMs = avgMs;
  let degradationPct = 0;

  if (latenciesMs.length >= 6) {
    const mid = Math.floor(latenciesMs.length / 2);
    const first = latenciesMs.slice(0, mid);
    const second = latenciesMs.slice(mid);
    firstHalfAvgMs = Math.round((first.reduce((a, b) => a + b, 0) / first.length) * 10) / 10;
    secondHalfAvgMs = Math.round((second.reduce((a, b) => a + b, 0) / second.length) * 10) / 10;
    if (firstHalfAvgMs > 0) {
      degradationPct = Math.round(((secondHalfAvgMs - firstHalfAvgMs) / firstHalfAvgMs) * 1000) / 10;
    }
  }

  return {
    total,
    rps,
    minMs,
    avgMs,
    p50Ms,
    p95Ms,
    p99Ms,
    maxMs,
    errorRatePct,
    firstHalfAvgMs,
    secondHalfAvgMs,
    degradationPct,
  };
}

export async function runStressBot(ctx: BotExecutionContext): Promise<BotRunResult> {
  const startedAt = Date.now();
  const findings: Finding[] = [];
  const notes: string[] = [];
  const { config, browser, screenshotsDir } = ctx;

  // Enforce staging guardrail before generating any load
  assertAllowedTarget(config.baseUrl, config.allowedHosts);

  const stressCfg = config.bots.stress;
  const virtualUsers = Math.max(1, Math.min(50, stressCfg.virtualUsers));
  const durationSeconds = Math.max(1, Math.min(60, stressCfg.durationSeconds));
  const maxRequests = Math.max(1, Math.min(2000, stressCfg.maxRequests));
  const requestTimeoutMs = Math.max(500, Math.min(30000, stressCfg.requestTimeoutMs));
  const concurrentBrowserTabs = Math.max(1, Math.min(5, stressCfg.concurrentBrowserTabs));

  const baseOrigin = new URL(config.baseUrl).origin;
  const discoveredApiRoutes =
    !stressCfg.routes || stressCfg.routes.length === 0
      ? ctx.sharedState.siteGraph.apiEndpoints
          .filter((ep) => ep.method === 'GET')
          .slice(0, 3)
          .map((ep) => ep.pathname)
      : [];
  const rawRoutes =
    stressCfg.routes && stressCfg.routes.length > 0
      ? stressCfg.routes
      : [...config.routes, ...discoveredApiRoutes];
  const targetUrls = Array.from(
    new Set(
      rawRoutes
        .map((r) => new URL(r, config.baseUrl).toString())
        .filter((u) => {
          if (isRouteExcluded(u, config.excludeRoutes, config.denyPatterns)) return false;
          const parsed = new URL(u);
          return parsed.origin === baseOrigin && isHostAllowed(parsed.hostname, config.allowedHosts);
        }),
    ),
  );

  if (targetUrls.length === 0) {
    targetUrls.push(new URL('/', config.baseUrl).toString());
  }

  // Extract session cookie header in memory if authentication is enabled
  let cookieHeader = '';
  if (config.auth?.enabled && config.auth.profiles.length > 0) {
    const authCtx = await createAuthenticatedContext(browser, config, undefined, {
      cache: ctx.sharedState.authStateCache,
    });
    try {
      const cookies = await authCtx.cookies();
      cookieHeader = cookies.map((c) => `${c.name}=${c.value}`).join('; ');
    } finally {
      await authCtx.close().catch(() => undefined);
    }
  }

  // Phase 1: Concurrent HTTP Load Pool with Circuit Breaker
  const latenciesMs: number[] = [];
  const routeStats = new Map<string, { latencies: number[]; errors: number }>();
  for (const u of targetUrls) {
    routeStats.set(u, { latencies: [], errors: 0 });
  }
  const counts: StressCounts = { ok: 0, clientErr: 0, serverErr: 0, timeouts: 0 };
  const sampleErrors: string[] = [];
  let issued = 0;
  let completed = 0;
  let circuitBreakerTripped = false;

  const phase1Start = performance.now();
  const deadline = Date.now() + durationSeconds * 1000;
  const minCircuitSamples = Math.max(20, virtualUsers * 2);

  const worker = async () => {
    while (true) {
      if (circuitBreakerTripped || Date.now() >= deadline) {
        break;
      }
      const reqIndex = issued++;
      if (reqIndex >= maxRequests) {
        break;
      }

      const targetUrl = targetUrls[reqIndex % targetUrls.length];
      const rStat = routeStats.get(targetUrl);
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), requestTimeoutMs);
      const t0 = performance.now();

      try {
        const res = await fetch(targetUrl, {
          method: 'GET',
          headers: cookieHeader ? { Cookie: cookieHeader } : undefined,
          signal: controller.signal,
        });
        const elapsed = performance.now() - t0;
        latenciesMs.push(elapsed);
        rStat?.latencies.push(elapsed);

        if (res.status >= 500) {
          counts.serverErr++;
          if (rStat) rStat.errors++;
          if (sampleErrors.length < 5) {
            sampleErrors.push(`HTTP ${res.status} em ${targetUrl}`);
          }
        } else if (res.status >= 400) {
          counts.clientErr++;
        } else {
          counts.ok++;
        }
        // Drain body cleanly to free socket
        await res.arrayBuffer().catch(() => undefined);
      } catch (err) {
        const elapsed = performance.now() - t0;
        latenciesMs.push(elapsed);
        rStat?.latencies.push(elapsed);
        counts.timeouts++;
        if (rStat) rStat.errors++;
        if (sampleErrors.length < 5) {
          const msg = err instanceof Error ? err.message : String(err);
          sampleErrors.push(`Timeout/falha em ${targetUrl}: ${msg}`);
        }
      } finally {
        clearTimeout(timer);
        completed++;
        if (
          !circuitBreakerTripped &&
          completed >= minCircuitSamples &&
          (counts.serverErr + counts.timeouts) / completed >= 0.6
        ) {
          circuitBreakerTripped = true;
        }
      }
    }
  };

  await Promise.all(Array.from({ length: virtualUsers }, () => worker()));
  const phase1DurationMs = Math.max(1, Math.round(performance.now() - phase1Start));
  const metrics = computeStressMetrics(latenciesMs, counts, phase1DurationMs);

  const routeBreakdown: Record<
    string,
    { requests: number; errors: number; avgMs: number; p95Ms: number }
  > = {};
  for (const [u, st] of routeStats.entries()) {
    const sortedRoute = [...st.latencies].sort((a, b) => a - b);
    const sumRoute = st.latencies.reduce((acc, v) => acc + v, 0);
    const avgRoute = st.latencies.length > 0 ? Math.round((sumRoute / st.latencies.length) * 10) / 10 : 0;
    const p95Route = calculatePercentile(sortedRoute, 95);
    let label = u;
    try {
      label = new URL(u).pathname;
    } catch {
      // keep u
    }
    routeBreakdown[label] = {
      requests: st.latencies.length,
      errors: st.errors,
      avgMs: avgRoute,
      p95Ms: p95Route,
    };
  }

  // Phase 2: Concurrent Browser Tabs Render Check
  const tabErrors: string[] = [];
  let tabScreenshot: string | undefined;
  const tabCtx = await createAuthenticatedContext(browser, config, undefined, {
    cache: ctx.sharedState.authStateCache,
  });
  try {
    const primaryTabUrl = targetUrls[0];
    const pages = await Promise.all(
      Array.from({ length: concurrentBrowserTabs }, () => tabCtx.newPage()),
    );

    await Promise.all(
      pages.map(async (page, idx) => {
        const onPageError = (err: Error) => {
          tabErrors.push(`Aba #${idx + 1}: erro JS (${err.message})`);
        };
        const onResponse = (res: import('playwright').Response) => {
          if (res.status() >= 500) {
            tabErrors.push(`Aba #${idx + 1}: HTTP ${res.status()} em ${res.url()}`);
          }
        };
        page.on('pageerror', onPageError);
        page.on('response', onResponse);
        try {
          await page.goto(primaryTabUrl, { waitUntil: 'domcontentloaded', timeout: 12000 });
          await page.waitForLoadState('networkidle', { timeout: 3000 }).catch(() => undefined);
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          tabErrors.push(`Aba #${idx + 1}: falha ao carregar (${msg})`);
        } finally {
          page.off('pageerror', onPageError);
          page.off('response', onResponse);
        }
      }),
    );

    if (tabErrors.length > 0 && pages[0]) {
      tabScreenshot = await captureScreenshot(pages[0], screenshotsDir, 'stress-tabs');
    }

    await Promise.all(pages.map((p) => p.close().catch(() => undefined)));
  } finally {
    await tabCtx.close().catch(() => undefined);
  }

  // Findings generation (plain language + stable technicalTitle)
  if (circuitBreakerTripped || metrics.errorRatePct > stressCfg.errorRateThresholdPct) {
    findings.push(
      buildFinding({
        bot: 'stress',
        category: 'Estabilidade sob Carga',
        owasp2025: 'A10:2025',
        ruleId: 'STRESS-A10-ERROR-RATE',
        severity: 'CRITICAL',
        title: `O sistema apresentou falhas sob carga com vários usuários ao mesmo tempo (${metrics.errorRatePct}% de erros)`,
        technicalTitle: 'Taxa de erro sob carga acima do limite permitido',
        description: circuitBreakerTripped
          ? `Com ${virtualUsers} usuários simultâneos, a taxa de falha subiu tanto (${metrics.errorRatePct}%) que o bot ativou a trava de proteção e interrompeu o teste para não derrubar o ambiente.`
          : `Com ${virtualUsers} usuários acessando ao mesmo tempo, ${metrics.errorRatePct}% das tentativas falharam (erro 500/503 ou timeout), acima do limite de ${stressCfg.errorRateThresholdPct}%.`,
        technicalDetails: `VUs=${virtualUsers}, total=${metrics.total}, ok=${counts.ok}, 5xx=${counts.serverErr}, timeouts=${counts.timeouts}, errorRate=${metrics.errorRatePct}%, circuitBreaker=${circuitBreakerTripped}`,
        url: targetUrls[0],
        recommendation:
          'Revisar pool de conexões com o banco, limites de memória/CPU do servidor, rate limiting e filas para evitar queda quando vários usuários acessam juntos.',
        steps: [
          `Simular ${virtualUsers} usuários simultâneos por ${durationSeconds}s nas rotas: ${targetUrls.join(', ')}`,
          `Observar taxa de erros (${counts.serverErr} erros 5xx e ${counts.timeouts} timeouts)`,
        ],
        evidence: {
          virtualUsers,
          durationMs: phase1DurationMs,
          circuitBreakerTripped,
          counts,
          metrics,
          sampleErrors,
        },
      }),
    );
  }

  if (metrics.p95Ms > stressCfg.p95ThresholdMs) {
    findings.push(
      buildFinding({
        bot: 'stress',
        category: 'Desempenho sob Carga',
        severity: 'HIGH',
        title: `O sistema ficou lento quando vários usuários acessaram juntos (95% levaram até ${(metrics.p95Ms / 1000).toFixed(2)}s)`,
        technicalTitle: 'Latência P95 sob carga acima do limite configurado',
        description: `Durante o teste com ${virtualUsers} usuários ao mesmo tempo, quase todos os acessos (P95) chegaram a levar ${metrics.p95Ms} ms, ultrapassando o limite ideal de ${stressCfg.p95ThresholdMs} ms.`,
        technicalDetails: `P50=${metrics.p50Ms}ms, P95=${metrics.p95Ms}ms (limite=${stressCfg.p95ThresholdMs}ms), P99=${metrics.p99Ms}ms, max=${metrics.maxMs}ms`,
        url: targetUrls[0],
        recommendation:
          'Otimizar consultas lentas no banco de dados, adicionar cache em rotas muito acessadas e revisar gargalos de processamento no backend.',
        steps: [
          `Executar ${virtualUsers} acessos simultâneos`,
          `Medir tempo de resposta P95 (${metrics.p95Ms} ms vs limite ${stressCfg.p95ThresholdMs} ms)`,
        ],
        evidence: { metrics, p95ThresholdMs: stressCfg.p95ThresholdMs, routes: targetUrls, routeBreakdown },
      }),
    );
  }

  if (
    metrics.total >= 20 &&
    metrics.degradationPct >= 50 &&
    metrics.secondHalfAvgMs - metrics.firstHalfAvgMs >= 150
  ) {
    findings.push(
      buildFinding({
        bot: 'stress',
        category: 'Degradação Progressiva',
        severity: 'MEDIUM',
        title: 'O sistema foi ficando cada vez mais lento durante o teste de estresse',
        technicalTitle: 'Degradação progressiva de latência durante carga contínua',
        description: `No início do teste o tempo médio era ${metrics.firstHalfAvgMs} ms, mas na segunda metade subiu para ${metrics.secondHalfAvgMs} ms (+${metrics.degradationPct}%), indicando possível acúmulo de tarefas ou falta de recursos.`,
        technicalDetails: `firstHalfAvg=${metrics.firstHalfAvgMs}ms -> secondHalfAvg=${metrics.secondHalfAvgMs}ms (+${metrics.degradationPct}%)`,
        url: targetUrls[0],
        recommendation:
          'Investigar vazamento de memória, conexões não fechadas ou filas acumuladas sob uso contínuo.',
        evidence: {
          firstHalfAvgMs: metrics.firstHalfAvgMs,
          secondHalfAvgMs: metrics.secondHalfAvgMs,
          degradationPct: metrics.degradationPct,
        },
      }),
    );
  }

  if (tabErrors.length > 0) {
    findings.push(
      buildFinding({
        bot: 'stress',
        category: 'Navegador Simultâneo',
        owasp2025: 'A10:2025',
        ruleId: 'STRESS-A10-CONCURRENT-TABS',
        severity: 'HIGH',
        title: `Abrir ${concurrentBrowserTabs} abas ao mesmo tempo causou erros na página`,
        technicalTitle: 'Falha ao renderizar abas simultâneas no navegador',
        description:
          'Ao simular várias abas abrindo a mesma tela exatamente juntas, ocorreram erros de servidor ou falhas na interface.',
        technicalDetails: tabErrors.slice(0, 5).join(' | '),
        url: targetUrls[0],
        recommendation:
          'Verificar bloqueios de sessão concorrente, limites de requisições simultâneas por usuário e erros no carregamento inicial da página.',
        steps: [`Abrir ${concurrentBrowserTabs} abas simultaneamente em ${targetUrls[0]}`],
        evidence: { concurrentBrowserTabs, tabErrors: tabErrors.slice(0, 10) },
        screenshot: tabScreenshot,
      }),
    );
  }

  // Always record a clear benchmark summary card
  findings.push(
    buildFinding({
      bot: 'stress',
      category: 'Resumo de Carga',
      severity: 'INFO',
      title: `Resumo do teste de estresse: ${metrics.total} acessos em ${(phase1DurationMs / 1000).toFixed(1)}s (${metrics.rps} req/s)`,
      technicalTitle: 'Métricas consolidadas do teste de carga',
      description:
        counts.serverErr + counts.timeouts === 0 && metrics.p95Ms <= stressCfg.p95ThresholdMs
          ? `O sistema suportou bem ${virtualUsers} usuários simultâneos (${metrics.total} requisições), com tempo típico de ${metrics.p50Ms} ms e sem falhas.`
          : `Foram realizados ${metrics.total} acessos com ${virtualUsers} usuários simultâneos: tempo típico ${metrics.p50Ms} ms, 95% até ${metrics.p95Ms} ms, ${counts.serverErr} erro(s) de servidor e ${counts.timeouts} timeout(s).`,
      technicalDetails: `VUs=${virtualUsers} | Req=${metrics.total} | RPS=${metrics.rps} | P50=${metrics.p50Ms}ms | P95=${metrics.p95Ms}ms | P99=${metrics.p99Ms}ms | Erros=${metrics.errorRatePct}% | Abas=${concurrentBrowserTabs}`,
      url: targetUrls[0],
      recommendation:
        'Acompanhe estas métricas a cada versão em homologação para detectar se uma mudança deixou o sistema mais lento ou instável.',
      evidence: {
        virtualUsers,
        durationSeconds,
        maxRequests,
        concurrentBrowserTabs,
        durationMs: phase1DurationMs,
        circuitBreakerTripped,
        counts,
        metrics,
        routes: targetUrls,
        routeBreakdown,
      },
    }),
  );

  notes.push(
    `VUs: ${virtualUsers} | Requisições: ${metrics.total} | RPS: ${metrics.rps} | P95: ${metrics.p95Ms} ms | Erros: ${metrics.errorRatePct}% | Abas: ${concurrentBrowserTabs}`,
  );
  if (circuitBreakerTripped) {
    notes.push('Circuit breaker ativado: carga interrompida antecipadamente por alta taxa de erro (>= 60%).');
  }

  return {
    bot: 'stress',
    status: 'completed',
    durationMs: Date.now() - startedAt,
    findings,
    notes,
  };
}
