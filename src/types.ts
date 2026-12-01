import type { Browser } from 'playwright';

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export type BotName = 'smoke' | 'chaos' | 'security' | 'stress' | 'zap';

export type DiffStatus = 'NEW' | 'PERSISTENT' | 'BASELINE';

export interface Finding {
  id: string;
  fingerprint: string;
  bot: BotName;
  category: string;
  severity: Severity;
  title: string;
  technicalTitle?: string;
  description: string;
  technicalDetails?: string;
  attackerImpact?: string;
  url: string;
  recommendation: string;
  steps?: string[];
  evidence?: Record<string, unknown>;
  screenshot?: string;
  diffStatus?: DiffStatus;
  timestamp: string;
}

export interface AuthProfile {
  role: string;
  username: string;
  password: string;
}

export interface AuthConfig {
  enabled: boolean;
  loginPath: string;
  usernameSelector: string;
  passwordSelector: string;
  submitSelector: string;
  successUrlIncludes?: string;
  profiles: AuthProfile[];
}

export interface ProtectedRouteRule {
  path: string;
  allowedRoles?: string[];
  deniedContentIndicators?: string[];
}

export interface SmokeBotConfig {
  enabled: boolean;
  maxPages: number;
  slowThresholdMs: number;
}

export interface ChaosBotConfig {
  enabled: boolean;
  maxForms: number;
  maxRandomClicks: number;
  destructiveDenyKeywords: string[];
}

export interface ZapConfig {
  enabled: boolean;
  dockerImage?: string;
  timeoutMs?: number;
}

export interface SecurityBotConfig {
  enabled: boolean;
  protectedRoutes: ProtectedRouteRule[];
  apiCheckPaths: string[];
  zap: ZapConfig;
}

export interface StressBotConfig {
  enabled: boolean;
  virtualUsers: number;
  durationSeconds: number;
  maxRequests: number;
  requestTimeoutMs: number;
  p95ThresholdMs: number;
  errorRateThresholdPct: number;
  concurrentBrowserTabs: number;
  routes?: string[];
}

export interface TargetConfig {
  systemId: string;
  systemName: string;
  baseUrl: string;
  allowedHosts: string[];
  routes: string[];
  excludeRoutes: string[];
  failOnHigh?: boolean;
  auth?: AuthConfig;
  bots: {
    smoke: SmokeBotConfig;
    chaos: ChaosBotConfig;
    security: SecurityBotConfig;
    stress: StressBotConfig;
  };
}

export interface CapturedResponseRecord {
  url: string;
  status: number;
  headers: Record<string, string>;
  bodySnippet?: string;
  isDocument?: boolean;
}

export interface SharedBotState {
  discoveredUrls: string[];
  capturedResponses: CapturedResponseRecord[];
}

export interface BotExecutionContext {
  browser: Browser;
  config: TargetConfig;
  outputDir: string;
  screenshotsDir: string;
  sharedState: SharedBotState;
}

export interface BotRunResult {
  bot: BotName;
  status: 'completed' | 'skipped' | 'error';
  durationMs: number;
  findings: Finding[];
  notes?: string[];
}

export interface RunSummary {
  total: number;
  bySeverity: Record<Severity, number>;
  byBot: Record<BotName, number>;
  newCount: number;
  persistentCount: number;
  baselineCount: number;
  fixedCount: number;
  overallStatus: 'APROVADO' | 'ATENÇÃO' | 'REPROVADO';
}

export interface FixedFindingSummary {
  fingerprint: string;
  bot: BotName;
  category: string;
  severity: Severity;
  title: string;
  url: string;
}

export interface RunReport {
  runId: string;
  systemId: string;
  systemName: string;
  baseUrl: string;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  bots: BotRunResult[];
  summary: RunSummary;
  findings: Finding[];
  fixedFindings: FixedFindingSummary[];
}

export interface CliOptions {
  configPath: string;
  bots?: BotName[];
  headless: boolean;
  outDir?: string;
  failOnHigh: boolean;
}
