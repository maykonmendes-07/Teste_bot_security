import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import type { BotExecutionContext, BotRunResult, Finding, Severity } from '../types.js';
import { buildFinding } from './botUtils.js';

const execFileAsync = promisify(execFile);

interface ZapAlert {
  alert?: string;
  name?: string;
  riskcode?: string;
  desc?: string;
  solution?: string;
  instances?: Array<{ uri?: string }>;
}

interface ZapReportJson {
  site?: Array<{
    '@name'?: string;
    alerts?: ZapAlert[];
  }>;
}

function mapZapRiskToSeverity(riskcode?: string): Severity {
  switch (riskcode) {
    case '3':
      return 'HIGH';
    case '2':
      return 'MEDIUM';
    case '1':
      return 'LOW';
    default:
      return 'INFO';
  }
}

function stripHtmlTags(input: string): string {
  return input.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
}

export function isValidDockerImage(image: string): boolean {
  const trimmed = image.trim();
  if (!trimmed || trimmed.startsWith('-') || trimmed.includes('..')) {
    return false;
  }
  return /^[a-z0-9][a-z0-9._/:@-]{1,180}$/i.test(trimmed);
}

function rewriteLocalhostForDocker(targetUrl: string): string {
  const parsed = new URL(targetUrl);
  if (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1') {
    parsed.hostname = 'host.docker.internal';
  }
  return parsed.toString();
}

export async function runZapBaseline(ctx: BotExecutionContext): Promise<BotRunResult> {
  const startedAt = Date.now();
  const findings: Finding[] = [];
  const notes: string[] = [];
  const zapConfig = ctx.config.bots.security.zap;

  if (!zapConfig?.enabled) {
    return {
      bot: 'zap',
      status: 'skipped',
      durationMs: Date.now() - startedAt,
      findings: [],
      notes: ['OWASP ZAP desabilitado na configuração (bots.security.zap.enabled = false).'],
    };
  }

  try {
    await execFileAsync('docker', ['info'], { timeout: 10000 });
  } catch {
    notes.push('Docker daemon não está disponível/rodando; varredura OWASP ZAP ignorada com segurança.');
    return {
      bot: 'zap',
      status: 'skipped',
      durationMs: Date.now() - startedAt,
      findings: [
        buildFinding({
          bot: 'zap',
          category: 'Verificação Extra (OWASP ZAP)',
          severity: 'INFO',
          title: 'A verificação extra de segurança não pôde rodar (Docker desligado)',
          technicalTitle: 'Varredura OWASP ZAP não executada (Docker daemon indisponível)',
          description:
            'A opção de análise profunda com OWASP ZAP estava marcada, mas o programa Docker não estava aberto neste computador.',
          technicalDetails: 'Comando "docker info" falhou ou não respondeu dentro de 10s.',
          url: ctx.config.baseUrl,
          recommendation: 'Abrir o Docker Desktop/serviço Docker se quiser incluir esta verificação extra no próximo teste.',
        }),
      ],
      notes,
    };
  }

  const dockerImage = (zapConfig.dockerImage || 'ghcr.io/zaproxy/zaproxy:stable').trim();
  if (!isValidDockerImage(dockerImage)) {
    notes.push(`Nome de imagem Docker inválido para o OWASP ZAP: "${dockerImage}".`);
    return {
      bot: 'zap',
      status: 'error',
      durationMs: Date.now() - startedAt,
      findings,
      notes,
    };
  }
  const dockerTarget = rewriteLocalhostForDocker(ctx.config.baseUrl);
  const timeoutMs = zapConfig.timeoutMs ?? 180000;
  const absOutDir = path.resolve(ctx.outputDir);
  const zapJsonPath = path.join(absOutDir, 'zap-report.json');

  try {
    // ZAP baseline returns exit code 1 or 2 when warnings/alerts exist, which is expected
    await execFileAsync(
      'docker',
      [
        'run',
        '--rm',
        '-v',
        `${absOutDir}:/zap/wrk/:rw`,
        dockerImage,
        'zap-baseline.py',
        '-t',
        dockerTarget,
        '-J',
        'zap-report.json',
      ],
      { timeout: timeoutMs },
    ).catch((err: unknown) => {
      const code = (err as { code?: number }).code;
      if (code !== 1 && code !== 2) {
        throw err;
      }
    });

    if (fs.existsSync(zapJsonPath)) {
      const parsed = JSON.parse(fs.readFileSync(zapJsonPath, 'utf-8')) as ZapReportJson;
      for (const site of parsed.site ?? []) {
        for (const alert of site.alerts ?? []) {
          const uri = alert.instances?.[0]?.uri || ctx.config.baseUrl;
          const alertName = alert.alert || alert.name || 'OWASP ZAP';
          findings.push(
            buildFinding({
              bot: 'zap',
              category: 'Segurança Avançada (OWASP ZAP)',
              severity: mapZapRiskToSeverity(alert.riskcode),
              title: `Alerta de segurança detectado automaticamente: ${alertName}`,
              technicalTitle: `OWASP ZAP Baseline (riskcode=${alert.riskcode ?? '0'}): ${alertName}`,
              description: stripHtmlTags(alert.desc || 'Possível ponto de atenção encontrado pela varredura automática de segurança.'),
              technicalDetails: `Alert="${alertName}", riskcode=${alert.riskcode ?? '0'}, instâncias=${alert.instances?.length ?? 0}`,
              url: uri,
              recommendation: stripHtmlTags(
                alert.solution || 'Encaminhar este alerta para análise da equipe de desenvolvimento.',
              ),
              evidence: { riskcode: alert.riskcode, instancesCount: alert.instances?.length ?? 0 },
            }),
          );
        }
      }
      notes.push(`Relatório OWASP ZAP processado: ${findings.length} alerta(s).`);
    } else {
      notes.push('Execução do OWASP ZAP finalizou sem gerar zap-report.json.');
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    notes.push(`Falha ao executar OWASP ZAP via Docker: ${message}`);
    return {
      bot: 'zap',
      status: 'error',
      durationMs: Date.now() - startedAt,
      findings,
      notes,
    };
  }

  return {
    bot: 'zap',
    status: 'completed',
    durationMs: Date.now() - startedAt,
    findings,
    notes,
  };
}
