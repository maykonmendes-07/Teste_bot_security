import type { Browser, BrowserContext } from 'playwright';

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export type BotName = 'smoke' | 'chaos' | 'security' | 'stress' | 'zap';

export type DiffStatus = 'NEW' | 'PERSISTENT' | 'BASELINE';

export type Owasp2025Category =
  | 'A01:2025'
  | 'A02:2025'
  | 'A03:2025'
  | 'A04:2025'
  | 'A05:2025'
  | 'A06:2025'
  | 'A07:2025'
  | 'A08:2025'
  | 'A09:2025'
  | 'A10:2025';

export type SemanticFieldType =
  | 'email'
  | 'cpf_cnpj'
  | 'phone'
  | 'currency'
  | 'date'
  | 'number'
  | 'search'
  | 'password'
  | 'url'
  | 'textarea'
  | 'text';

export interface DiscoveredField {
  name: string;
  id: string;
  type: string;
  label: string;
  semanticType: SemanticFieldType;
  required: boolean;
}

export interface DiscoveredForm {
  pageUrl: string;
  action: string;
  method: string;
  hasCsrfField: boolean;
  fields: DiscoveredField[];
}

export interface DiscoveredApiEndpoint {
  url: string;
  pathname: string;
  method: string;
  status: number;
  contentType: string;
  queryParams: string[];
  authContext: 'authenticated' | 'unauthenticated';
}

export interface SiteKnowledgeGraph {
  pages: string[];
  apiEndpoints: DiscoveredApiEndpoint[];
  forms: DiscoveredForm[];
  queryParamsByUrl: Record<string, string[]>;
  externalScripts: string[];
}

export interface OwaspCategorySummary {
  count: number;
  maxSeverity: Severity | null;
}

export interface TrafficExchangeRecord {
  exchangeId: string;
  method: string;
  url: string;
  status: number;
  durationMs?: number;
  requestHeaders?: Record<string, string>;
  responseHeaders: Record<string, string>;
  bodySnippet?: string;
  timestamp: string;
}

export interface ExplorationNode {
  nodeId: string;
  phase: 'discovery' | BotName;
  target: string;
  action: string;
  status: 'executed' | 'skipped' | 'blocked' | 'cancelled' | 'error';
  durationMs: number;
  findingsCount: number;
  findingIds?: string[];
  reason?: string;
  timestamp: string;
}

export interface ExplorationGraph {
  nodes: ExplorationNode[];
}

export interface TrafficPolicyConfig {
  maxRequestsPerSecond?: number;
  jitterMs?: number;
  backoffOn429Or503?: boolean;
  maxTotalRequestsPerRun?: number;
}

export interface NoiseGovernorHandle {
  beforeRequest(signal?: AbortSignal): Promise<void>;
  recordResponseStatus(status: number): void;
  getStats(): { totalRequests: number; backoffHits: number; currentBackoffMs: number };
}

export interface Finding {
  id: string;
  fingerprint: string;
  bot: BotName;
  category: string;
  owasp2025?: Owasp2025Category;
  ruleId?: string;
  exchangeId?: string;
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
  logoutPath?: string;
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
  denyPatterns?: string[];
  failOnHigh?: boolean;
  trafficPolicy?: TrafficPolicyConfig;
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
  siteGraph: SiteKnowledgeGraph;
  explorationGraph: ExplorationGraph;
  trafficExchanges: TrafficExchangeRecord[];
  noiseGovernor?: NoiseGovernorHandle;
  authStateCache?: Map<string, Awaited<ReturnType<BrowserContext['storageState']>>>;
}

export interface BotExecutionContext {
  browser: Browser;
  config: TargetConfig;
  outputDir: string;
  screenshotsDir: string;
  sharedState: SharedBotState;
  signal?: AbortSignal;
}

export interface BotRunResult {
  bot: BotName;
  status: 'completed' | 'skipped' | 'error';
  durationMs: number;
  findings: Finding[];
  notes?: string[];
}

export interface DiscoverySummary {
  pagesCount: number;
  apisCount: number;
  formsCount: number;
  externalScriptsCount: number;
}

export interface ExplorationSummary {
  totalSteps: number;
  executed: number;
  skipped: number;
  blocked: number;
  errors: number;
  recordedExchanges: number;
}

export interface RunSummary {
  total: number;
  bySeverity: Record<Severity, number>;
  byBot: Record<BotName, number>;
  newCount: number;
  persistentCount: number;
  baselineCount: number;
  fixedCount: number;
  deduplicatedCount?: number;
  overallStatus: 'APROVADO' | 'ATENÇÃO' | 'REPROVADO';
  maturityScore?: number;
  owaspSummary?: Record<Owasp2025Category, OwaspCategorySummary>;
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
  discovery?: DiscoverySummary;
  explorationSummary?: ExplorationSummary;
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
