import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright';
import { runChaosBot } from '../bots/chaosBot.js';
import { runSecurityBot } from '../bots/securityBot.js';
import { runSmokeBot } from '../bots/smokeBot.js';
import { runStressBot } from '../bots/stressBot.js';
import { runZapBaseline } from '../bots/zapRunner.js';
import { applyDiffAgainstPrevious } from '../reporting/diffHelper.js';
import { generateHtmlReport } from '../reporting/htmlReporter.js';
import { generateMarkdownReport } from '../reporting/markdownReporter.js';
import type {
  BotExecutionContext,
  BotName,
  BotRunResult,
  CliOptions,
  Finding,
  RunReport,
  RunSummary,
  Severity,
  TargetConfig,
} from '../types.js';
import { assertAllowedTarget } from './guardrail.js';
import { correlateAndDeduplicateFindings } from './correlator.js';
import { createEmptyExplorationGraph, recordExplorationNode, summarizeExplorationGraph } from './explorationGraph.js';
import { createNoiseGovernor } from './noiseGovernor.js';
import { sanitizeEvidence, sanitizeText } from './sanitizer.js';
import { computeOwaspAndMaturity, createEmptySiteGraph, runDiscoveryPhase } from './siteGraph.js';
import { findBestExchangeIdForFinding } from './trafficRecorder.js';

function formatRunFolderName(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}-${pad(
    date.getHours(),
  )}${pad(date.getMinutes())}${pad(date.getSeconds())}`;
}

function sanitizeFindingRecord(finding: Finding): Finding {
  return {
    ...finding,
    title: sanitizeText(finding.title),
    technicalTitle: finding.technicalTitle ? sanitizeText(finding.technicalTitle) : undefined,
    description: sanitizeText(finding.description),
    technicalDetails: finding.technicalDetails ? sanitizeText(finding.technicalDetails) : undefined,
    attackerImpact: finding.attackerImpact ? sanitizeText(finding.attackerImpact) : undefined,
    url: sanitizeText(finding.url),
    evidence: finding.evidence ? sanitizeEvidence(finding.evidence) : undefined,
  };
}

function computeSummary(
  findings: Finding[],
  fixedCount: number,
  deduplicatedCount: number = 0,
): RunSummary {
  const bySeverity: Record<Severity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFO: 0,
  };
  const byBot: Record<BotName, number> = {
    smoke: 0,
    chaos: 0,
    security: 0,
    stress: 0,
    zap: 0,
  };

  let newCount = 0;
  let persistentCount = 0;
  let baselineCount = 0;

  for (const f of findings) {
    bySeverity[f.severity]++;
    byBot[f.bot]++;
    if (f.diffStatus === 'NEW') newCount++;
    else if (f.diffStatus === 'PERSISTENT') persistentCount++;
    else baselineCount++;
  }

  let overallStatus: RunSummary['overallStatus'] = 'APROVADO';
  if (bySeverity.CRITICAL > 0 || bySeverity.HIGH > 0) {
    overallStatus = 'REPROVADO';
  } else if (bySeverity.MEDIUM > 0) {
    overallStatus = 'ATENÇÃO';
  }

  const { maturityScore, owaspSummary } = computeOwaspAndMaturity(findings);

  return {
    total: findings.length,
    bySeverity,
    byBot,
    newCount,
    persistentCount,
    baselineCount,
    fixedCount,
    deduplicatedCount,
    overallStatus,
    maturityScore,
    owaspSummary,
  };
}

async function runBotSafely(
  botName: BotName,
  fn: (ctx: BotExecutionContext) => Promise<BotRunResult>,
  ctx: BotExecutionContext,
): Promise<BotRunResult> {
  const started = Date.now();
  try {
    return await fn(ctx);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      bot: botName,
      status: 'error',
      durationMs: Date.now() - started,
      findings: [],
      notes: [`Erro inesperado durante execução de ${botName}: ${message}`],
    };
  }
}

export interface OrchestratorHooks {
  onLog?: (message: string) => void;
  signal?: AbortSignal;
  requestApproval?: (req: {
    stepId: string;
    bot: BotName;
    title: string;
    details: string;
  }) => Promise<'approve' | 'skip'>;
}

export async function runSuite(
  config: TargetConfig,
  options: CliOptions,
  hooks?: OrchestratorHooks,
): Promise<{ report: RunReport; outputDir: string }> {
  const log = (msg: string) => {
    if (hooks?.onLog) {
      hooks.onLog(msg);
    } else {
      console.log(msg);
    }
  };

  // 1. Mandatory Staging Allowlist Guardrail before launching browser
  assertAllowedTarget(config.baseUrl, config.allowedHosts);

  const startedDate = new Date();
  const runId = formatRunFolderName(startedDate);
  const systemReportsRoot = options.outDir
    ? path.resolve(options.outDir)
    : path.resolve(process.cwd(), 'reports', config.systemId);
  const outputDir = path.join(systemReportsRoot, runId);
  const screenshotsDir = path.join(outputDir, 'screenshots');
  fs.mkdirSync(screenshotsDir, { recursive: true });

  const requestedBots = options.bots && options.bots.length > 0 ? new Set(options.bots) : null;
  const shouldRun = (bot: BotName, enabledInConfig: boolean) =>
    requestedBots ? requestedBots.has(bot) : enabledInConfig;

  log(`Iniciando navegador Chromium (headless=${options.headless})...`);
  const browser = await chromium.launch({ headless: options.headless });
  const botResults: BotRunResult[] = [];

  let discoverySummary = {
    pagesCount: 0,
    apisCount: 0,
    formsCount: 0,
    externalScriptsCount: 0,
  };

  const ctx: BotExecutionContext = {
    browser,
    config,
    outputDir,
    screenshotsDir,
    sharedState: {
      discoveredUrls: [],
      capturedResponses: [],
      siteGraph: createEmptySiteGraph(),
      explorationGraph: createEmptyExplorationGraph(),
      trafficExchanges: [],
      noiseGovernor: createNoiseGovernor(config.trafficPolicy),
      authStateCache: new Map(),
    },
    signal: hooks?.signal,
  };

  try {
    const needsDiscovery =
      shouldRun('smoke', config.bots.smoke.enabled) ||
      shouldRun('chaos', config.bots.chaos.enabled) ||
      shouldRun('security', config.bots.security.enabled) ||
      shouldRun('stress', config.bots.stress.enabled);

    if (needsDiscovery && !hooks?.signal?.aborted) {
      const discStart = Date.now();
      log('▶ Fase 0: Mapeando páginas, APIs e formulários (SiteKnowledgeGraph)...');
      try {
        const stats = await runDiscoveryPhase(ctx);
        recordExplorationNode(ctx.sharedState.explorationGraph, {
          phase: 'discovery',
          target: config.baseUrl,
          action: 'Mapeamento inicial (SiteKnowledgeGraph)',
          status: 'executed',
          durationMs: Date.now() - discStart,
          findingsCount: 0,
        });
        log(
          `✔ Mapa do sistema: ${stats.pagesDiscovered} página(s), ${stats.apisDiscovered} API(s), ${stats.formsDiscovered} formulário(s)`,
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        recordExplorationNode(ctx.sharedState.explorationGraph, {
          phase: 'discovery',
          target: config.baseUrl,
          action: 'Mapeamento inicial (SiteKnowledgeGraph)',
          status: 'error',
          durationMs: Date.now() - discStart,
          findingsCount: 0,
          reason: msg,
        });
        log(`⚠ Aviso na descoberta inicial: ${msg}`);
      }
    }

    const botSteps: Array<{
      bot: BotName;
      enabled: boolean;
      label: string;
      requiresApproval: boolean;
      approvalTitle: string;
      runner: (bCtx: BotExecutionContext) => Promise<BotRunResult>;
    }> = [
      {
        bot: 'smoke',
        enabled: config.bots.smoke.enabled,
        label: '▶ Executando Bot 1 (Smoke & Saúde Técnica)...',
        requiresApproval: false,
        approvalTitle: '',
        runner: runSmokeBot,
      },
      {
        bot: 'chaos',
        enabled: config.bots.chaos.enabled,
        label: '▶ Executando Bot 2 (Caos / Usuário Destrutivo)...',
        requiresApproval: true,
        approvalTitle: 'Aprovar execução do Bot de Caos (envio de formulários benignos e cliques seguros)?',
        runner: runChaosBot,
      },
      {
        bot: 'security',
        enabled: config.bots.security.enabled,
        label: '▶ Executando Bot 3 (Segurança Defensiva / AppSec)...',
        requiresApproval: false,
        approvalTitle: '',
        runner: runSecurityBot,
      },
      {
        bot: 'stress',
        enabled: config.bots.stress.enabled,
        label: '▶ Executando Bot 4 (Estresse & Carga)...',
        requiresApproval: true,
        approvalTitle: 'Aprovar execução do Bot de Estresse (carga controlada no ambiente de homologação)?',
        runner: runStressBot,
      },
      {
        bot: 'zap',
        enabled: config.bots.security.zap?.enabled ?? false,
        label: '▶ Executando OWASP ZAP Baseline (Docker)...',
        requiresApproval: false,
        approvalTitle: '',
        runner: runZapBaseline,
      },
    ];

    for (const step of botSteps) {
      if (!shouldRun(step.bot, step.enabled)) continue;

      if (hooks?.signal?.aborted) {
        recordExplorationNode(ctx.sharedState.explorationGraph, {
          phase: step.bot,
          target: config.baseUrl,
          action: `Execução do bot ${step.bot}`,
          status: 'cancelled',
          durationMs: 0,
          findingsCount: 0,
          reason: 'Execução interrompida pelo operador',
        });
        botResults.push({
          bot: step.bot,
          status: 'skipped',
          durationMs: 0,
          findings: [],
          notes: ['Execução cancelada antes desta etapa.'],
        });
        log(`⏹ Bot ${step.bot} cancelado antes de iniciar.`);
        continue;
      }

      if (step.requiresApproval && hooks?.requestApproval) {
        log(`⏸ Aguardando aprovação humana para iniciar Bot ${step.bot}...`);
        const decision = await hooks.requestApproval({
          stepId: `approve-${step.bot}-${Date.now()}`,
          bot: step.bot,
          title: step.approvalTitle,
          details: `Alvo: ${config.baseUrl} | Rotas mapeadas: ${ctx.sharedState.siteGraph.pages.length}`,
        });
        if (decision === 'skip' || hooks.signal?.aborted) {
          const cancelled = Boolean(hooks.signal?.aborted);
          recordExplorationNode(ctx.sharedState.explorationGraph, {
            phase: step.bot,
            target: config.baseUrl,
            action: `Execução do bot ${step.bot}`,
            status: cancelled ? 'cancelled' : 'skipped',
            durationMs: 0,
            findingsCount: 0,
            reason: cancelled ? 'Cancelado pelo operador' : 'Pulado pelo operador (Human-in-the-Loop)',
          });
          botResults.push({
            bot: step.bot,
            status: 'skipped',
            durationMs: 0,
            findings: [],
            notes: [cancelled ? 'Cancelado pelo operador.' : 'Etapa pulada pelo operador.'],
          });
          log(`⏭ Bot ${step.bot} ${cancelled ? 'cancelado' : 'pulado pelo operador'}.`);
          continue;
        }
      }

      log(step.label);
      const res = await runBotSafely(step.bot, step.runner, ctx);
      botResults.push(res);
      recordExplorationNode(ctx.sharedState.explorationGraph, {
        phase: step.bot,
        target: config.baseUrl,
        action: `Execução do bot ${step.bot}`,
        status: res.status === 'error' ? 'error' : res.status === 'skipped' ? 'skipped' : 'executed',
        durationMs: res.durationMs,
        findingsCount: res.findings.length,
        findingIds: res.findings.map((f) => f.id),
        reason: res.notes?.join(' | '),
      });
      log(`✔ Bot ${step.bot} finalizado (${res.status}): ${res.findings.length} achado(s) (${res.durationMs} ms)`);
    }

    discoverySummary = {
      pagesCount: ctx.sharedState.siteGraph.pages.length,
      apisCount: ctx.sharedState.siteGraph.apiEndpoints.length,
      formsCount: ctx.sharedState.siteGraph.forms.length,
      externalScriptsCount: ctx.sharedState.siteGraph.externalScripts.length,
    };
  } finally {
    await browser.close().catch(() => undefined);
  }

  const finishedDate = new Date();
  const sanitizedFindings = botResults.flatMap((res) => res.findings.map(sanitizeFindingRecord));
  const correlatedResult = correlateAndDeduplicateFindings(sanitizedFindings);
  const anchoredFindings = correlatedResult.findings.map((f) => ({
    ...f,
    exchangeId: findBestExchangeIdForFinding(f, ctx.sharedState.trafficExchanges),
  }));
  const latestPath = path.join(systemReportsRoot, 'latest.json');
  const diffResult = applyDiffAgainstPrevious(anchoredFindings, latestPath);

  const summary = computeSummary(
    diffResult.findings,
    diffResult.fixedFindings.length,
    correlatedResult.deduplicatedCount,
  );
  const explorationSummary = summarizeExplorationGraph(
    ctx.sharedState.explorationGraph,
    ctx.sharedState.trafficExchanges.length,
  );

  const report: RunReport = {
    runId,
    systemId: config.systemId,
    systemName: config.systemName,
    baseUrl: config.baseUrl,
    startedAt: startedDate.toISOString(),
    finishedAt: finishedDate.toISOString(),
    durationMs: finishedDate.getTime() - startedDate.getTime(),
    discovery: discoverySummary,
    explorationSummary,
    bots: botResults,
    summary,
    findings: diffResult.findings,
    fixedFindings: diffResult.fixedFindings,
  };

  fs.writeFileSync(path.join(outputDir, 'report.json'), JSON.stringify(report, null, 2), 'utf-8');
  fs.writeFileSync(
    path.join(outputDir, 'graph.json'),
    JSON.stringify(
      {
        runId,
        systemId: config.systemId,
        siteGraph: ctx.sharedState.siteGraph,
        explorationGraph: ctx.sharedState.explorationGraph,
        noiseGovernor: ctx.sharedState.noiseGovernor?.getStats(),
        exchangesCount: ctx.sharedState.trafficExchanges.length,
        trafficExchanges: ctx.sharedState.trafficExchanges.slice(0, 100),
      },
      null,
      2,
    ),
    'utf-8',
  );
  fs.writeFileSync(path.join(outputDir, 'report.html'), generateHtmlReport(report), 'utf-8');
  fs.writeFileSync(path.join(outputDir, 'report.md'), generateMarkdownReport(report), 'utf-8');
  fs.writeFileSync(latestPath, JSON.stringify(report, null, 2), 'utf-8');

  return { report, outputDir };
}
