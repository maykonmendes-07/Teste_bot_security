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
import { sanitizeEvidence, sanitizeText } from './sanitizer.js';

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

function computeSummary(findings: Finding[], fixedCount: number): RunSummary {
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

  return {
    total: findings.length,
    bySeverity,
    byBot,
    newCount,
    persistentCount,
    baselineCount,
    fixedCount,
    overallStatus,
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

  try {
    const ctx: BotExecutionContext = {
      browser,
      config,
      outputDir,
      screenshotsDir,
      sharedState: {
        discoveredUrls: [],
        capturedResponses: [],
      },
    };

    if (shouldRun('smoke', config.bots.smoke.enabled)) {
      log('▶ Executando Bot 1 (Smoke & Saúde Técnica)...');
      const res = await runBotSafely('smoke', runSmokeBot, ctx);
      botResults.push(res);
      log(`✔ Bot smoke finalizado: ${res.findings.length} achado(s) (${res.durationMs} ms)`);
    }

    if (shouldRun('chaos', config.bots.chaos.enabled)) {
      log('▶ Executando Bot 2 (Caos / Usuário Destrutivo)...');
      const res = await runBotSafely('chaos', runChaosBot, ctx);
      botResults.push(res);
      log(`✔ Bot chaos finalizado: ${res.findings.length} achado(s) (${res.durationMs} ms)`);
    }

    if (shouldRun('security', config.bots.security.enabled)) {
      log('▶ Executando Bot 3 (Segurança Defensiva / AppSec)...');
      const res = await runBotSafely('security', runSecurityBot, ctx);
      botResults.push(res);
      log(`✔ Bot security finalizado: ${res.findings.length} achado(s) (${res.durationMs} ms)`);
    }

    if (shouldRun('stress', config.bots.stress.enabled)) {
      log('▶ Executando Bot 4 (Estresse & Carga)...');
      const res = await runBotSafely('stress', runStressBot, ctx);
      botResults.push(res);
      log(`✔ Bot stress finalizado: ${res.findings.length} achado(s) (${res.durationMs} ms)`);
    }

    if (shouldRun('zap', config.bots.security.zap?.enabled ?? false)) {
      log('▶ Executando OWASP ZAP Baseline (Docker)...');
      const res = await runBotSafely('zap', runZapBaseline, ctx);
      botResults.push(res);
      log(`✔ Bot zap finalizado (${res.status}): ${res.findings.length} achado(s) (${res.durationMs} ms)`);
    }
  } finally {
    await browser.close().catch(() => undefined);
  }

  const finishedDate = new Date();
  const sanitizedFindings = botResults.flatMap((res) => res.findings.map(sanitizeFindingRecord));
  const latestPath = path.join(systemReportsRoot, 'latest.json');
  const diffResult = applyDiffAgainstPrevious(sanitizedFindings, latestPath);

  const summary = computeSummary(diffResult.findings, diffResult.fixedFindings.length);

  const report: RunReport = {
    runId,
    systemId: config.systemId,
    systemName: config.systemName,
    baseUrl: config.baseUrl,
    startedAt: startedDate.toISOString(),
    finishedAt: finishedDate.toISOString(),
    durationMs: finishedDate.getTime() - startedDate.getTime(),
    bots: botResults,
    summary,
    findings: diffResult.findings,
    fixedFindings: diffResult.fixedFindings,
  };

  fs.writeFileSync(path.join(outputDir, 'report.json'), JSON.stringify(report, null, 2), 'utf-8');
  fs.writeFileSync(path.join(outputDir, 'report.html'), generateHtmlReport(report), 'utf-8');
  fs.writeFileSync(path.join(outputDir, 'report.md'), generateMarkdownReport(report), 'utf-8');
  fs.writeFileSync(latestPath, JSON.stringify(report, null, 2), 'utf-8');

  return { report, outputDir };
}
