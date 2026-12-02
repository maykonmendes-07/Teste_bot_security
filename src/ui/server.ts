import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import yaml from 'js-yaml';
import { chromium } from 'playwright';
import { z } from 'zod';
import { assertAllowedTarget } from '../core/guardrail.js';
import { runSuite } from '../core/orchestrator.js';
import { REPORT_PRINT_LIGHT_CSS } from '../reporting/htmlReporter.js';
import type { BotName, RunReport, RunSummary, TargetConfig } from '../types.js';

const SYSTEM_ID_REGEX = /^[a-z0-9][a-z0-9_-]{0,49}$/;

export function normalizeAllowedHosts(hosts: string[]): string[] {
  return hosts
    .map((raw) => {
      const trimmed = raw.trim().toLowerCase();
      if (!trimmed) return '';
      if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
        try {
          return new URL(trimmed).hostname.toLowerCase();
        } catch {
          return trimmed;
        }
      }
      return trimmed.replace(/\/.*$/, '').replace(/:\d+$/, '');
    })
    .filter(Boolean);
}

const DEFAULT_DENY_KEYWORDS = [
  'excluir',
  'deletar',
  'apagar',
  'delete',
  'remove',
  'cancelar conta',
  'pagar',
  'finalizar compra',
  'logout',
  'sair',
];

const AuthPayloadSchema = z.object({
  enabled: z.boolean().default(false),
  loginPath: z.string().default('/login'),
  usernameSelector: z.string().default('input[name="email"], input[name="username"]'),
  passwordSelector: z.string().default('input[type="password"]'),
  submitSelector: z.string().default('button[type="submit"], input[type="submit"]'),
  successUrlIncludes: z.string().optional(),
  adminUsername: z.string().optional(),
  adminPassword: z.string().optional(),
  userUsername: z.string().optional(),
  userPassword: z.string().optional(),
});

const StressPayloadSchema = z.object({
  virtualUsers: z.number().int().min(1).max(50).default(8),
  durationSeconds: z.number().int().min(1).max(60).default(6),
  maxRequests: z.number().int().min(10).max(2000).default(120),
});

const UiConfigPayloadSchema = z.object({
  systemId: z.string().min(1),
  systemName: z.string().min(1),
  baseUrl: z.string().url(),
  allowedHosts: z.array(z.string().min(1)).min(1),
  routes: z.array(z.string()).default(['/']),
  excludeRoutes: z.array(z.string()).default(['/logout']),
  protectedRoutes: z.array(z.string()).default([]),
  bots: z
    .array(z.enum(['smoke', 'chaos', 'security', 'stress', 'zap']))
    .default(['smoke', 'chaos', 'security', 'stress']),
  headed: z.boolean().default(false),
  approvalMode: z.enum(['auto', 'ask-before-heavy']).default('auto'),
  stress: StressPayloadSchema.optional(),
  auth: AuthPayloadSchema.optional(),
});

const RetestPayloadSchema = z.object({
  systemId: z.string().min(1),
  systemName: z.string().optional(),
  baseUrl: z.string().url(),
  allowedHosts: z.array(z.string().min(1)).min(1),
  targetPath: z.string().default('/'),
  bot: z.enum(['smoke', 'chaos', 'security', 'stress']),
  headed: z.boolean().default(false),
  auth: AuthPayloadSchema.optional(),
});

type UiConfigPayload = z.infer<typeof UiConfigPayloadSchema>;

interface PendingApprovalState {
  stepId: string;
  bot: BotName;
  title: string;
  details: string;
  resolve: (decision: 'approve' | 'skip') => void;
}

interface RunJob {
  jobId: string;
  systemId: string;
  status: 'running' | 'waiting_approval' | 'completed' | 'cancelled' | 'failed';
  logs: string[];
  reportUrl?: string;
  summary?: RunSummary;
  error?: string;
  abortController: AbortController;
  pendingApproval?: PendingApprovalState;
  subscribers: Set<http.ServerResponse>;
}

export function sanitizeSystemId(raw: string): string {
  const normalized = raw.trim().toLowerCase();
  if (!SYSTEM_ID_REGEX.test(normalized)) {
    throw new Error(
      `Identificador de sistema inválido "${raw}". Use apenas letras minúsculas, números, "-" ou "_" (iniciando por letra/número, máx. 50 caracteres).`,
    );
  }
  return normalized;
}

export function resolveSafeSubpath(rootDir: string, ...segments: string[]): string {
  const resolvedRoot = path.resolve(rootDir);
  const joined = path.resolve(resolvedRoot, ...segments);
  const rootPrefix = resolvedRoot.endsWith(path.sep) ? resolvedRoot : `${resolvedRoot}${path.sep}`;
  if (!joined.startsWith(rootPrefix)) {
    throw new Error('Caminho fora do diretório permitido.');
  }
  return joined;
}

const DEFAULT_SECURITY_HEADERS: Record<string, string> = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
};

const UI_CSP_HEADER =
  "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'; base-uri 'self'";

const REPORT_CSP_HEADER =
  "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'self'";

export function isAllowedLocalHost(hostHeader: string | undefined): boolean {
  if (!hostHeader) return false;
  const trimmed = hostHeader.trim().toLowerCase();
  if (/^(127\.0\.0\.1|localhost)(:\d{1,5})?$/.test(trimmed)) {
    return true;
  }
  if (/^\[::1\](:\d{1,5})?$/.test(trimmed)) {
    return true;
  }
  return false;
}

export function isAllowedLocalOrigin(originHeader: string | undefined): boolean {
  if (!originHeader) return true;
  try {
    const parsed = new URL(originHeader);
    return (
      parsed.protocol === 'http:' &&
      (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost' || parsed.hostname === '::1')
    );
  } catch {
    return false;
  }
}

function sendJson(res: http.ServerResponse, statusCode: number, data: unknown): void {
  res.writeHead(statusCode, {
    ...DEFAULT_SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
  });
  res.end(JSON.stringify(data));
}

function readJsonBody(req: http.IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    let raw = '';
    let settled = false;
    req.on('data', (chunk) => {
      if (settled) return;
      raw += chunk;
      if (raw.length > 1024 * 1024) {
        settled = true;
        req.destroy();
        reject(new Error('Corpo da requisição excede 1 MB.'));
      }
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error('JSON inválido no corpo da requisição.'));
      }
    });
    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

function contentTypeForExtension(filePath: string): string {
  const ext = path.extname(filePath).toLowerCase();
  switch (ext) {
    case '.html':
      return 'text/html; charset=utf-8';
    case '.css':
      return 'text/css; charset=utf-8';
    case '.js':
      return 'text/javascript; charset=utf-8';
    case '.json':
      return 'application/json; charset=utf-8';
    case '.md':
      return 'text/markdown; charset=utf-8';
    case '.png':
      return 'image/png';
    default:
      return 'application/octet-stream';
  }
}

function isEnvPlaceholder(val: string | undefined): boolean {
  return Boolean(val && /^\$\{[A-Za-z0-9_]+(?::-.*)?\}$/.test(val.trim()));
}

function buildYamlObjectFromPayload(payload: UiConfigPayload, safeId: string): Record<string, unknown> {
  const envPrefix = safeId.replace(/[^a-z0-9]/gi, '_').toUpperCase();
  const selectedBots = new Set<BotName>(payload.bots);

  const yamlObj: Record<string, unknown> = {
    systemId: safeId,
    systemName: payload.systemName.trim(),
    baseUrl: payload.baseUrl.trim(),
    allowedHosts: payload.allowedHosts.map((h) => h.trim()).filter(Boolean),
    routes: payload.routes.map((r) => r.trim()).filter(Boolean),
    excludeRoutes: payload.excludeRoutes.map((r) => r.trim()).filter(Boolean),
  };

  if (payload.auth?.enabled) {
    const profiles: Array<{ role: string; username: string; password: string }> = [];
    const adminUser = payload.auth.adminUsername?.trim();
    profiles.push({
      role: 'admin',
      username: isEnvPlaceholder(adminUser) ? adminUser! : `\${${envPrefix}_ADMIN_USER}`,
      password: `\${${envPrefix}_ADMIN_PASS}`,
    });

    const userUser = payload.auth.userUsername?.trim();
    if (userUser || payload.auth.userPassword) {
      profiles.push({
        role: 'user',
        username: isEnvPlaceholder(userUser) ? userUser! : `\${${envPrefix}_USER_EMAIL}`,
        password: `\${${envPrefix}_USER_PASS}`,
      });
    }

    yamlObj.auth = {
      enabled: true,
      loginPath: payload.auth.loginPath || '/login',
      usernameSelector: payload.auth.usernameSelector || 'input[name="email"], input[name="username"]',
      passwordSelector: payload.auth.passwordSelector || 'input[type="password"]',
      submitSelector: payload.auth.submitSelector || 'button[type="submit"], input[type="submit"]',
      ...(payload.auth.successUrlIncludes?.trim()
        ? { successUrlIncludes: payload.auth.successUrlIncludes.trim() }
        : {}),
      profiles,
    };
  }

  yamlObj.bots = {
    smoke: { enabled: selectedBots.has('smoke'), maxPages: 25, slowThresholdMs: 4000 },
    chaos: {
      enabled: selectedBots.has('chaos'),
      maxForms: 15,
      maxRandomClicks: 25,
      destructiveDenyKeywords: DEFAULT_DENY_KEYWORDS,
    },
    security: {
      enabled: selectedBots.has('security'),
      protectedRoutes: payload.protectedRoutes
        .map((p) => p.trim())
        .filter(Boolean)
        .map((p) => ({
          path: p,
          allowedRoles: ['admin'],
          deniedContentIndicators: ['acesso negado', 'não autorizado', 'forbidden'],
        })),
      apiCheckPaths: [],
      zap: {
        enabled: selectedBots.has('zap'),
      },
    },
    stress: {
      enabled: selectedBots.has('stress'),
      virtualUsers: payload.stress?.virtualUsers ?? 8,
      durationSeconds: payload.stress?.durationSeconds ?? 6,
      maxRequests: payload.stress?.maxRequests ?? 120,
      requestTimeoutMs: 5000,
      p95ThresholdMs: 1500,
      errorRateThresholdPct: 5,
      concurrentBrowserTabs: 3,
    },
  };

  return yamlObj;
}

function buildTargetConfigForRun(payload: UiConfigPayload, safeId: string): TargetConfig {
  const selectedBots = new Set<BotName>(payload.bots);
  const profiles: Array<{ role: string; username: string; password: string }> = [];

  if (payload.auth?.enabled) {
    if (payload.auth.adminUsername?.trim() && payload.auth.adminPassword) {
      profiles.push({
        role: 'admin',
        username: payload.auth.adminUsername.trim(),
        password: payload.auth.adminPassword,
      });
    }
    if (payload.auth.userUsername?.trim() && payload.auth.userPassword) {
      profiles.push({
        role: 'user',
        username: payload.auth.userUsername.trim(),
        password: payload.auth.userPassword,
      });
    }
  }

  return {
    systemId: safeId,
    systemName: payload.systemName.trim(),
    baseUrl: payload.baseUrl.trim(),
    allowedHosts: payload.allowedHosts.map((h) => h.trim()).filter(Boolean),
    routes: payload.routes.map((r) => r.trim()).filter(Boolean),
    excludeRoutes: payload.excludeRoutes.map((r) => r.trim()).filter(Boolean),
    auth: payload.auth?.enabled
      ? {
          enabled: profiles.length > 0,
          loginPath: payload.auth.loginPath || '/login',
          usernameSelector: payload.auth.usernameSelector || 'input[name="email"], input[name="username"]',
          passwordSelector: payload.auth.passwordSelector || 'input[type="password"]',
          submitSelector: payload.auth.submitSelector || 'button[type="submit"], input[type="submit"]',
          successUrlIncludes: payload.auth.successUrlIncludes?.trim() || undefined,
          profiles,
        }
      : undefined,
    bots: {
      smoke: { enabled: selectedBots.has('smoke'), maxPages: 25, slowThresholdMs: 4000 },
      chaos: {
        enabled: selectedBots.has('chaos'),
        maxForms: 15,
        maxRandomClicks: 25,
        destructiveDenyKeywords: DEFAULT_DENY_KEYWORDS,
      },
      security: {
        enabled: selectedBots.has('security'),
        protectedRoutes: payload.protectedRoutes
          .map((p) => p.trim())
          .filter(Boolean)
          .map((p) => ({
            path: p,
            allowedRoles: ['admin'],
            deniedContentIndicators: ['acesso negado', 'não autorizado', 'forbidden'],
          })),
        apiCheckPaths: [],
        zap: { enabled: selectedBots.has('zap') },
      },
      stress: {
        enabled: selectedBots.has('stress'),
        virtualUsers: payload.stress?.virtualUsers ?? 8,
        durationSeconds: payload.stress?.durationSeconds ?? 6,
        maxRequests: payload.stress?.maxRequests ?? 120,
        requestTimeoutMs: 5000,
        p95ThresholdMs: 1500,
        errorRateThresholdPct: 5,
        concurrentBrowserTabs: 3,
      },
    },
  };
}

function listRawConfigs(configsDir: string): Array<Record<string, unknown>> {
  if (!fs.existsSync(configsDir)) {
    return [];
  }

  const entries = fs
    .readdirSync(configsDir)
    .filter((f) => f.endsWith('.yaml') || f.endsWith('.yml'))
    .sort();

  const list: Array<Record<string, unknown>> = [];
  for (const file of entries) {
    try {
      const raw = yaml.load(fs.readFileSync(path.join(configsDir, file), 'utf-8')) as Record<string, unknown>;
      if (!raw || typeof raw !== 'object') continue;

      const authRaw = raw.auth as Record<string, unknown> | undefined;
      const profilesRaw = Array.isArray(authRaw?.profiles)
        ? (authRaw.profiles as Array<Record<string, unknown>>)
        : [];
      const adminProfile = profilesRaw.find((p) => p.role === 'admin') ?? profilesRaw[0];
      const userProfile = profilesRaw.find((p) => p.role === 'user');

      list.push({
        file,
        systemId: raw.systemId,
        systemName: raw.systemName,
        baseUrl: raw.baseUrl,
        allowedHosts: Array.isArray(raw.allowedHosts) ? raw.allowedHosts : [],
        routes: Array.isArray(raw.routes) ? raw.routes : ['/'],
        excludeRoutes: Array.isArray(raw.excludeRoutes) ? raw.excludeRoutes : [],
        bots: raw.bots,
        auth: authRaw
          ? {
              enabled: Boolean(authRaw.enabled),
              loginPath: authRaw.loginPath || '/login',
              usernameSelector: authRaw.usernameSelector || '',
              passwordSelector: authRaw.passwordSelector || '',
              submitSelector: authRaw.submitSelector || '',
              successUrlIncludes: authRaw.successUrlIncludes || '',
              // Never expose actual secrets; only pass placeholder or non-secret label
              adminUsername: typeof adminProfile?.username === 'string' ? adminProfile.username : '',
              userUsername: typeof userProfile?.username === 'string' ? userProfile.username : '',
            }
          : { enabled: false },
      });
    } catch {
      // ignore malformed YAML file in listing
    }
  }
  return list;
}

function listReportsHistory(reportsDir: string): Array<Record<string, unknown>> {
  if (!fs.existsSync(reportsDir)) {
    return [];
  }

  const items: Array<Record<string, unknown>> = [];
  for (const sysEntry of fs.readdirSync(reportsDir, { withFileTypes: true })) {
    if (!sysEntry.isDirectory()) continue;
    const sysPath = path.join(reportsDir, sysEntry.name);
    for (const runEntry of fs.readdirSync(sysPath, { withFileTypes: true })) {
      if (!runEntry.isDirectory()) continue;
      const reportJsonPath = path.join(sysPath, runEntry.name, 'report.json');
      if (!fs.existsSync(reportJsonPath)) continue;
      try {
        const parsed = JSON.parse(fs.readFileSync(reportJsonPath, 'utf-8')) as RunReport;
        items.push({
          systemId: parsed.systemId,
          systemName: parsed.systemName,
          runId: parsed.runId,
          startedAt: parsed.startedAt,
          overallStatus: parsed.summary?.overallStatus,
          summary: parsed.summary,
          reportUrl: `/reports/${encodeURIComponent(sysEntry.name)}/${encodeURIComponent(runEntry.name)}/report.html`,
        });
      } catch {
        // ignore corrupted report.json
      }
    }
  }

  items.sort((a, b) => String(b.startedAt || '').localeCompare(String(a.startedAt || '')));
  return items;
}

export interface UiServerOptions {
  baseDir?: string;
}

export function createUiServer(options?: UiServerOptions): http.Server {
  const rootDir = options?.baseDir ? path.resolve(options.baseDir) : process.cwd();
  const configsDir = path.join(rootDir, 'configs');
  const reportsDir = path.join(rootDir, 'reports');
  const publicDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), 'public');

  const jobs = new Map<string, RunJob>();

  const emitSse = (res: http.ServerResponse, event: string, data: unknown) => {
    res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
  };

  const appendJobLog = (job: RunJob, line: string) => {
    job.logs.push(line);
    for (const sub of job.subscribers) {
      emitSse(sub, 'log', { line });
    }
  };

  return http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
    const pathname = reqUrl.pathname;
    const method = req.method || 'GET';

    try {
      if (!isAllowedLocalHost(req.headers.host)) {
        sendJson(res, 403, { error: 'Host não permitido.' });
        return;
      }

      if (pathname.startsWith('/api/') && !isAllowedLocalOrigin(req.headers.origin)) {
        sendJson(res, 403, { error: 'Origem cross-site bloqueada por segurança.' });
        return;
      }

      if (method === 'POST' && pathname.startsWith('/api/')) {
        const contentType = (req.headers['content-type'] || '').toLowerCase();
        if (!contentType.includes('application/json')) {
          sendJson(res, 415, { error: 'Content-Type deve ser application/json.' });
          return;
        }
      }

      if (method === 'GET' && pathname === '/favicon.ico') {
        res.writeHead(204, DEFAULT_SECURITY_HEADERS);
        res.end();
        return;
      }

      // Static UI files
      if (method === 'GET' && (pathname === '/' || pathname === '/styles.css' || pathname === '/app.js')) {
        const fileName = pathname === '/' ? 'index.html' : pathname.slice(1);
        const filePath = resolveSafeSubpath(publicDir, fileName);
        if (!fs.existsSync(filePath)) {
          res.writeHead(404, DEFAULT_SECURITY_HEADERS);
          res.end('Not Found');
          return;
        }
        res.writeHead(200, {
          ...DEFAULT_SECURITY_HEADERS,
          'Content-Security-Policy': UI_CSP_HEADER,
          'Content-Type': contentTypeForExtension(filePath),
          'Cache-Control': 'no-store',
        });
        res.end(fs.readFileSync(filePath));
        return;
      }

      // API: List configs
      if (method === 'GET' && pathname === '/api/configs') {
        sendJson(res, 200, listRawConfigs(configsDir));
        return;
      }

      // API: Save YAML config (without plaintext passwords)
      if (method === 'POST' && pathname === '/api/configs') {
        const rawBody = await readJsonBody(req);
        const parsed = UiConfigPayloadSchema.safeParse(rawBody);
        if (!parsed.success) {
          sendJson(res, 400, {
            error: parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; '),
          });
          return;
        }

        const safeId = sanitizeSystemId(parsed.data.systemId);
        const normalizedHosts = normalizeAllowedHosts(parsed.data.allowedHosts);
        assertAllowedTarget(parsed.data.baseUrl, normalizedHosts);

        const normalizedPayload = { ...parsed.data, allowedHosts: normalizedHosts };

        fs.mkdirSync(configsDir, { recursive: true });
        const targetFile = resolveSafeSubpath(configsDir, `${safeId}.yaml`);
        const yamlObj = buildYamlObjectFromPayload(normalizedPayload, safeId);
        const yamlContent = yaml.dump(yamlObj, { noRefs: true, lineWidth: 110 });
        fs.writeFileSync(targetFile, yamlContent, 'utf-8');

        sendJson(res, 200, {
          savedFile: `configs/${safeId}.yaml`,
          message:
            'Configuração salva com sucesso! Por segurança, senhas nunca são gravadas em texto puro no YAML (use variáveis no .env ou informe na hora de executar).',
        });
        return;
      }

      // API: Start a new run job (or targeted defensive retest)
      const launchBackgroundJob = (
        targetConfig: TargetConfig,
        botsToRun: BotName[],
        headless: boolean,
        approvalMode: 'auto' | 'ask-before-heavy',
        initialLog: string,
      ): string => {
        const jobId = `job-${Date.now()}`;
        const job: RunJob = {
          jobId,
          systemId: targetConfig.systemId,
          status: 'running',
          logs: [initialLog],
          abortController: new AbortController(),
          subscribers: new Set(),
        };
        jobs.set(jobId, job);

        void (async () => {
          try {
            const { report, outputDir } = await runSuite(
              targetConfig,
              {
                configPath: '<ui>',
                bots: botsToRun,
                headless,
                outDir: path.join(reportsDir, targetConfig.systemId),
                failOnHigh: false,
              },
              {
                onLog: (msg) => appendJobLog(job, msg),
                signal: job.abortController.signal,
                requestApproval:
                  approvalMode === 'ask-before-heavy'
                    ? (reqApproval) =>
                        new Promise<'approve' | 'skip'>((resolve) => {
                          if (job.abortController.signal.aborted) {
                            resolve('skip');
                            return;
                          }
                          job.status = 'waiting_approval';
                          job.pendingApproval = { ...reqApproval, resolve };
                          for (const sub of job.subscribers) {
                            emitSse(sub, 'approval_required', reqApproval);
                          }
                        })
                    : undefined,
              },
            );

            const runFolder = path.basename(outputDir);
            job.status = job.abortController.signal.aborted ? 'cancelled' : 'completed';
            job.summary = report.summary;
            job.reportUrl = `/reports/${encodeURIComponent(targetConfig.systemId)}/${encodeURIComponent(runFolder)}/report.html`;
            appendJobLog(
              job,
              job.status === 'cancelled'
                ? `⏹ Execução cancelada pelo operador. Relatório parcial salvo (${report.summary.total} achado(s)).`
                : `🏁 Concluído! Status: ${report.summary.overallStatus} | Total: ${report.summary.total} achado(s).`,
            );
            for (const sub of job.subscribers) {
              emitSse(sub, 'done', {
                status: job.status,
                summary: job.summary,
                reportUrl: job.reportUrl,
              });
              sub.end();
            }
            job.subscribers.clear();
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            job.status = job.abortController.signal.aborted ? 'cancelled' : 'failed';
            job.error = msg;
            appendJobLog(job, `❌ Erro na execução: ${msg}`);
            for (const sub of job.subscribers) {
              emitSse(sub, 'done', { status: job.status, error: job.error });
              sub.end();
            }
            job.subscribers.clear();
          }
        })();

        return jobId;
      };

      const findActiveJob = () =>
        Array.from(jobs.values()).find((j) => j.status === 'running' || j.status === 'waiting_approval');

      if (method === 'POST' && pathname === '/api/run') {
        const runningJob = findActiveJob();
        if (runningJob) {
          sendJson(res, 409, {
            error: `Já existe uma execução em andamento (${runningJob.jobId}). Aguarde concluir.`,
          });
          return;
        }

        const rawBody = await readJsonBody(req);
        const parsed = UiConfigPayloadSchema.safeParse(rawBody);
        if (!parsed.success) {
          sendJson(res, 400, {
            error: parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; '),
          });
          return;
        }

        const safeId = sanitizeSystemId(parsed.data.systemId);
        const normalizedHosts = normalizeAllowedHosts(parsed.data.allowedHosts);
        assertAllowedTarget(parsed.data.baseUrl, normalizedHosts);

        const normalizedPayload = { ...parsed.data, allowedHosts: normalizedHosts };
        const targetConfig = buildTargetConfigForRun(normalizedPayload, safeId);
        const jobId = launchBackgroundJob(
          targetConfig,
          parsed.data.bots,
          !parsed.data.headed,
          parsed.data.approvalMode,
          `Iniciando execução para "${targetConfig.systemName}" (${targetConfig.baseUrl})...`,
        );

        sendJson(res, 202, { jobId });
        return;
      }

      // API: Targeted single-route defensive retest
      if (method === 'POST' && pathname === '/api/retest') {
        const runningJob = findActiveJob();
        if (runningJob) {
          sendJson(res, 409, {
            error: `Já existe uma execução em andamento (${runningJob.jobId}). Aguarde concluir.`,
          });
          return;
        }

        const rawBody = await readJsonBody(req);
        const parsed = RetestPayloadSchema.safeParse(rawBody);
        if (!parsed.success) {
          sendJson(res, 400, {
            error: parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; '),
          });
          return;
        }

        const safeId = sanitizeSystemId(parsed.data.systemId);
        const normalizedHosts = normalizeAllowedHosts(parsed.data.allowedHosts);
        assertAllowedTarget(parsed.data.baseUrl, normalizedHosts);

        const targetConfig = buildTargetConfigForRun(
          {
            systemId: safeId,
            systemName: parsed.data.systemName || safeId,
            baseUrl: parsed.data.baseUrl,
            allowedHosts: normalizedHosts,
            routes: [parsed.data.targetPath || '/'],
            excludeRoutes: ['/logout'],
            protectedRoutes: parsed.data.targetPath ? [parsed.data.targetPath] : [],
            bots: [parsed.data.bot],
            headed: parsed.data.headed,
            approvalMode: 'auto',
            auth: parsed.data.auth,
          },
          safeId,
        );

        const jobId = launchBackgroundJob(
          targetConfig,
          [parsed.data.bot],
          !parsed.data.headed,
          'auto',
          `Iniciando reteste defensivo (${parsed.data.bot}) em "${parsed.data.targetPath}" (${targetConfig.baseUrl})...`,
        );

        sendJson(res, 202, { jobId });
        return;
      }

      // API: Cancel active run job
      const cancelMatch = pathname.match(/^\/api\/runs\/([^/]+)\/cancel$/);
      if (method === 'POST' && cancelMatch) {
        const job = jobs.get(decodeURIComponent(cancelMatch[1]));
        if (!job) {
          sendJson(res, 404, { error: 'Execução não encontrada.' });
          return;
        }
        job.abortController.abort();
        if (job.pendingApproval) {
          const resolveFn = job.pendingApproval.resolve;
          job.pendingApproval = undefined;
          resolveFn('skip');
        }
        appendJobLog(job, '⏹ Solicitação de cancelamento recebida. Finalizando etapa atual...');
        sendJson(res, 200, { ok: true, status: 'cancelling' });
        return;
      }

      // API: Human-in-the-Loop approval decision
      const decisionMatch = pathname.match(/^\/api\/runs\/([^/]+)\/decision$/);
      if (method === 'POST' && decisionMatch) {
        const job = jobs.get(decodeURIComponent(decisionMatch[1]));
        if (!job) {
          sendJson(res, 404, { error: 'Execução não encontrada.' });
          return;
        }
        if (!job.pendingApproval) {
          sendJson(res, 409, { error: 'Nenhuma aprovação pendente para esta execução.' });
          return;
        }
        const rawBody = await readJsonBody(req);
        const decisionParsed = z.object({ action: z.enum(['approve', 'skip']) }).safeParse(rawBody);
        if (!decisionParsed.success) {
          sendJson(res, 400, { error: 'Informe action: "approve" ou "skip".' });
          return;
        }
        const pending = job.pendingApproval;
        job.pendingApproval = undefined;
        job.status = 'running';
        pending.resolve(decisionParsed.data.action);
        for (const sub of job.subscribers) {
          emitSse(sub, 'approval_resolved', { stepId: pending.stepId, action: decisionParsed.data.action });
        }
        sendJson(res, 200, { ok: true, action: decisionParsed.data.action });
        return;
      }

      // API: Job status snapshot
      const runMatch = pathname.match(/^\/api\/runs\/([^/]+)$/);
      if (method === 'GET' && runMatch) {
        const job = jobs.get(decodeURIComponent(runMatch[1]));
        if (!job) {
          sendJson(res, 404, { error: 'Execução não encontrada.' });
          return;
        }
        sendJson(res, 200, {
          jobId: job.jobId,
          systemId: job.systemId,
          status: job.status,
          logs: job.logs,
          reportUrl: job.reportUrl,
          summary: job.summary,
          error: job.error,
          pendingApproval: job.pendingApproval
            ? {
                stepId: job.pendingApproval.stepId,
                bot: job.pendingApproval.bot,
                title: job.pendingApproval.title,
                details: job.pendingApproval.details,
              }
            : null,
        });
        return;
      }

      // API: Job SSE stream
      const streamMatch = pathname.match(/^\/api\/runs\/([^/]+)\/stream$/);
      if (method === 'GET' && streamMatch) {
        const job = jobs.get(decodeURIComponent(streamMatch[1]));
        if (!job) {
          sendJson(res, 404, { error: 'Execução não encontrada.' });
          return;
        }

        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });

        for (const line of job.logs) {
          emitSse(res, 'log', { line });
        }

        if (job.status !== 'running' && job.status !== 'waiting_approval') {
          emitSse(res, 'done', {
            status: job.status,
            summary: job.summary,
            reportUrl: job.reportUrl,
            error: job.error,
          });
          res.end();
          return;
        }

        if (job.pendingApproval) {
          emitSse(res, 'approval_required', {
            stepId: job.pendingApproval.stepId,
            bot: job.pendingApproval.bot,
            title: job.pendingApproval.title,
            details: job.pendingApproval.details,
          });
        }

        job.subscribers.add(res);
        req.on('close', () => {
          job.subscribers.delete(res);
        });
        return;
      }

      // API: Reports history
      if (method === 'GET' && pathname === '/api/reports') {
        sendJson(res, 200, listReportsHistory(reportsDir));
        return;
      }

      // Static generated report artifacts under /reports/*
      if (method === 'GET' && pathname.startsWith('/reports/')) {
        const relSegments = pathname
          .slice('/reports/'.length)
          .split('/')
          .filter(Boolean)
          .map((s) => decodeURIComponent(s));

        if (relSegments.some((s) => s === '.' || s === '..')) {
          res.writeHead(403, { ...DEFAULT_SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
          res.end('Acesso negado.');
          return;
        }

        // On-demand PDF export via Playwright
        if (relSegments.length === 3 && relSegments[2].toLowerCase() === 'report.pdf') {
          const [sysSeg, runSeg] = relSegments;
          const htmlPath = resolveSafeSubpath(reportsDir, sysSeg, runSeg, 'report.html');
          if (!fs.existsSync(htmlPath)) {
            res.writeHead(404, { ...DEFAULT_SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
            res.end('Relatório HTML não encontrado para exportar PDF.');
            return;
          }

          const localPort = req.socket.localPort || Number(process.env.UI_PORT || 4180);
          const allowedFilterVals = new Set([
            'ALL',
            'CRITICAL',
            'HIGH',
            'MEDIUM',
            'LOW',
            'INFO',
            'smoke',
            'chaos',
            'security',
            'stress',
            'zap',
            'NEW',
            'PERSISTENT',
            'BASELINE',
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
          ]);
          const pdfQs = new URLSearchParams({ expand: '1' });
          for (const key of ['sev', 'bot', 'diff', 'owasp'] as const) {
            const v = reqUrl.searchParams.get(key);
            if (v && allowedFilterVals.has(v)) pdfQs.set(key, v);
          }

          const targetHtmlUrl = `http://127.0.0.1:${localPort}/reports/${encodeURIComponent(
            sysSeg,
          )}/${encodeURIComponent(runSeg)}/report.html?${pdfQs.toString()}`;

          const pdfBrowser = await chromium.launch({ headless: true });
          try {
            const pdfPage = await pdfBrowser.newPage();
            await pdfPage.goto(targetHtmlUrl, { waitUntil: 'networkidle', timeout: 15000 });
            await pdfPage.addStyleTag({ content: REPORT_PRINT_LIGHT_CSS });
            await pdfPage.evaluate(() => {
              document.querySelectorAll('.finding-card').forEach((card) => {
                if ((card as HTMLElement).style.display !== 'none') {
                  (card as HTMLDetailsElement).open = true;
                }
              });
            });
            await pdfPage.emulateMedia({ media: 'print' });
            const pdfBuffer = await pdfPage.pdf({
              format: 'A4',
              printBackground: true,
              margin: { top: '12mm', right: '12mm', bottom: '12mm', left: '12mm' },
            });
            const safeSys = sysSeg.replace(/[^a-zA-Z0-9_-]/g, '_');
            const safeRun = runSeg.replace(/[^a-zA-Z0-9_-]/g, '_');
            res.writeHead(200, {
              ...DEFAULT_SECURITY_HEADERS,
              'Content-Type': 'application/pdf',
              'Content-Disposition': `attachment; filename="relatorio-${safeSys}-${safeRun}.pdf"`,
            });
            res.end(pdfBuffer);
          } finally {
            await pdfBrowser.close().catch(() => undefined);
          }
          return;
        }

        const targetPath = resolveSafeSubpath(reportsDir, ...relSegments);
        const allowedExts = new Set(['.html', '.md', '.json', '.png']);
        if (!allowedExts.has(path.extname(targetPath).toLowerCase()) || !fs.existsSync(targetPath)) {
          res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
          res.end('Arquivo não encontrado.');
          return;
        }

        const ext = path.extname(targetPath).toLowerCase();
        if (ext === '.html') {
          let html = fs.readFileSync(targetPath, 'utf-8');
          if (!html.includes('id="exportPdfBtn"')) {
            const pdfWidget = `
<style>
  .legacy-pdf-bar { position: fixed; top: 16px; right: 16px; z-index: 9999; }
  .legacy-pdf-btn { background: #2563eb; color: #fff; border: 1px solid #3b82f6; border-radius: 8px; padding: 9px 15px; font-weight: 600; cursor: pointer; font-family: inherit; box-shadow: 0 4px 12px rgba(0,0,0,0.35); }
  .legacy-pdf-btn:hover { background: #1d4ed8; }
  .legacy-pdf-btn:disabled { opacity: 0.65; cursor: wait; }
  ${REPORT_PRINT_LIGHT_CSS}
</style>
<div class="legacy-pdf-bar">
  <button type="button" id="exportPdfBtn" class="legacy-pdf-btn" onclick="exportLegacyPdf()">Exportar PDF</button>
</div>
<script>
  (function() {
    var p = new URLSearchParams(window.location.search);
    if (p.get('expand') === '1') {
      document.querySelectorAll('.finding-card').forEach(function(c) { c.open = true; });
    }
  })();
  async function exportLegacyPdf() {
    var btn = document.getElementById('exportPdfBtn');
    if (btn) { btn.disabled = true; btn.textContent = 'Gerando PDF...'; }
    try {
      var pdfUrl = window.location.pathname.replace(/report\\.html$/i, 'report.pdf');
      var res = await fetch(pdfUrl);
      if (!res.ok) throw new Error('PDF error');
      var blob = await res.blob();
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url;
      a.download = 'relatorio.pdf';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(function() { URL.revokeObjectURL(url); }, 10000);
    } catch (e) {
      document.querySelectorAll('.finding-card').forEach(function(c) { c.open = true; });
      window.print();
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = 'Exportar PDF'; }
    }
  }
</script>`;
            html = /<\/body>/i.test(html) ? html.replace(/<\/body>/i, `${pdfWidget}\n</body>`) : `${html}\n${pdfWidget}`;
          }
          res.writeHead(200, {
            ...DEFAULT_SECURITY_HEADERS,
            'Content-Security-Policy': REPORT_CSP_HEADER,
            'Content-Type': contentTypeForExtension(targetPath),
            'Cache-Control': 'no-store',
          });
          res.end(html, 'utf-8');
          return;
        }

        res.writeHead(200, {
          ...DEFAULT_SECURITY_HEADERS,
          'Content-Security-Policy': REPORT_CSP_HEADER,
          'Content-Type': contentTypeForExtension(targetPath),
        });
        res.end(fs.readFileSync(targetPath));
        return;
      }

      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      sendJson(res, 400, { error: msg });
    }
  });
}

function openBrowserUrl(url: string): void {
  let command: string;
  let args: string[];

  if (process.platform === 'win32') {
    command = 'cmd';
    args = ['/c', 'start', '', url];
  } else if (process.platform === 'darwin') {
    command = 'open';
    args = [url];
  } else {
    command = 'xdg-open';
    args = [url];
  }

  const child = spawn(command, args, { detached: true, stdio: 'ignore' });
  child.on('error', () => {
    console.log(`Abra manualmente no navegador: ${url}`);
  });
  child.unref();
}

const isDirectExecution =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectExecution) {
  const port = Number(process.env.UI_PORT || 4180);
  const shouldOpen = process.argv.includes('--open');
  const server = createUiServer();

  server.listen(port, '127.0.0.1', () => {
    const url = `http://127.0.0.1:${port}`;
    console.log(`\nPainel Visual QA & Segurança disponível em: ${url}`);
    console.log('Pressione Ctrl+C para encerrar.\n');
    if (shouldOpen) {
      openBrowserUrl(url);
    }
  });
}
