import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import yaml from 'js-yaml';
import { z } from 'zod';
import type { TargetConfig } from '../types.js';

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

const AuthProfileSchema = z.object({
  role: z.string().min(1),
  username: z.string().min(1),
  password: z.string().min(1),
});

const AuthSchema = z.object({
  enabled: z.boolean().default(true),
  loginPath: z.string().default('/login'),
  logoutPath: z.string().optional(),
  usernameSelector: z.string().default('input[name="username"], input[name="email"]'),
  passwordSelector: z.string().default('input[type="password"]'),
  submitSelector: z.string().default('button[type="submit"], input[type="submit"]'),
  successUrlIncludes: z.string().optional(),
  profiles: z.array(AuthProfileSchema).default([]),
});

const ProtectedRouteSchema = z.object({
  path: z.string().min(1),
  allowedRoles: z.array(z.string()).optional(),
  deniedContentIndicators: z.array(z.string()).optional(),
});

const TrafficPolicySchema = z.object({
  maxRequestsPerSecond: z.number().positive().max(100).optional(),
  jitterMs: z.number().int().nonnegative().max(2000).optional(),
  backoffOn429Or503: z.boolean().optional(),
  maxTotalRequestsPerRun: z.number().int().positive().max(10000).optional(),
});

const TargetConfigSchema = z.object({
  systemId: z.string().min(1),
  systemName: z.string().min(1),
  baseUrl: z.string().url(),
  allowedHosts: z.array(z.string().min(1)).min(1),
  routes: z.array(z.string()).default(['/']),
  excludeRoutes: z.array(z.string()).default([]),
  denyPatterns: z.array(z.string()).default([]),
  failOnHigh: z.boolean().optional(),
  trafficPolicy: TrafficPolicySchema.optional(),
  auth: AuthSchema.optional(),
  bots: z
    .object({
      smoke: z
        .object({
          enabled: z.boolean().default(true),
          maxPages: z.number().int().positive().default(25),
          slowThresholdMs: z.number().int().positive().default(4000),
        })
        .default({ enabled: true, maxPages: 25, slowThresholdMs: 4000 }),
      chaos: z
        .object({
          enabled: z.boolean().default(true),
          maxForms: z.number().int().positive().default(15),
          maxRandomClicks: z.number().int().nonnegative().default(25),
          destructiveDenyKeywords: z.array(z.string()).default(DEFAULT_DENY_KEYWORDS),
        })
        .default({
          enabled: true,
          maxForms: 15,
          maxRandomClicks: 25,
          destructiveDenyKeywords: DEFAULT_DENY_KEYWORDS,
        }),
      security: z
        .object({
          enabled: z.boolean().default(true),
          protectedRoutes: z.array(ProtectedRouteSchema).default([]),
          apiCheckPaths: z.array(z.string()).default([]),
          zap: z
            .object({
              enabled: z.boolean().default(false),
              dockerImage: z.string().optional(),
              timeoutMs: z.number().int().positive().optional(),
            })
            .default({ enabled: false }),
        })
        .default({
          enabled: true,
          protectedRoutes: [],
          apiCheckPaths: [],
          zap: { enabled: false },
        }),
      stress: z
        .object({
          enabled: z.boolean().default(true),
          virtualUsers: z.number().int().min(1).max(50).default(8),
          durationSeconds: z.number().int().min(1).max(60).default(6),
          maxRequests: z.number().int().min(1).max(2000).default(120),
          requestTimeoutMs: z.number().int().min(500).max(30000).default(5000),
          p95ThresholdMs: z.number().int().min(50).max(30000).default(1500),
          errorRateThresholdPct: z.number().min(0).max(100).default(5),
          concurrentBrowserTabs: z.number().int().min(1).max(5).default(3),
          routes: z.array(z.string()).optional(),
        })
        .default({
          enabled: true,
          virtualUsers: 8,
          durationSeconds: 6,
          maxRequests: 120,
          requestTimeoutMs: 5000,
          p95ThresholdMs: 1500,
          errorRateThresholdPct: 5,
          concurrentBrowserTabs: 3,
        }),
    })
    .default({
      smoke: { enabled: true, maxPages: 25, slowThresholdMs: 4000 },
      chaos: {
        enabled: true,
        maxForms: 15,
        maxRandomClicks: 25,
        destructiveDenyKeywords: DEFAULT_DENY_KEYWORDS,
      },
      security: {
        enabled: true,
        protectedRoutes: [],
        apiCheckPaths: [],
        zap: { enabled: false },
      },
      stress: {
        enabled: true,
        virtualUsers: 8,
        durationSeconds: 6,
        maxRequests: 120,
        requestTimeoutMs: 5000,
        p95ThresholdMs: 1500,
        errorRateThresholdPct: 5,
        concurrentBrowserTabs: 3,
      },
    }),
});

export function interpolateEnvVars(value: unknown, env: NodeJS.ProcessEnv = process.env): unknown {
  if (typeof value === 'string') {
    return value.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-(.*?))?\}/g, (_match, varName: string, fallback?: string) => {
      const resolved = env[varName];
      if (resolved !== undefined && resolved !== '') {
        return resolved;
      }
      if (fallback !== undefined) {
        return fallback;
      }
      throw new Error(`Variável de ambiente "${varName}" não definida para interpolação na configuração.`);
    });
  }

  if (Array.isArray(value)) {
    return value.map((item) => interpolateEnvVars(item, env));
  }

  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = interpolateEnvVars(v, env);
    }
    return out;
  }

  return value;
}

export function loadTargetConfig(configPath: string, envPath?: string): TargetConfig {
  dotenv.config({ path: envPath ? path.resolve(envPath) : path.resolve(process.cwd(), '.env') });

  const resolvedPath = path.resolve(configPath);
  if (!fs.existsSync(resolvedPath)) {
    throw new Error(`Arquivo de configuração não encontrado: ${resolvedPath}`);
  }

  const rawYaml = fs.readFileSync(resolvedPath, 'utf-8');
  const parsedYaml = yaml.load(rawYaml);
  const interpolated = interpolateEnvVars(parsedYaml, process.env);

  const result = TargetConfigSchema.safeParse(interpolated);
  if (!result.success) {
    const issues = result.error.issues
      .map((issue) => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
      .join('; ');
    throw new Error(`Configuração YAML inválida (${resolvedPath}): ${issues}`);
  }

  return result.data;
}
