import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { findSensitiveRedirectOrUrlParams } from '../src/bots/securityRules/a01AccessControl.js';
import { analyzeCspHeader } from '../src/bots/securityRules/a02Misconfiguration.js';
import { detectOutdatedFrontendLibraries, inspectJwtAlgorithm } from '../src/bots/securityRules/a03a08SupplyChainIntegrity.js';
import { evaluateTlsCertStatus, findSensitiveQueryParams } from '../src/bots/securityRules/a04Crypto.js';
import { detectDatabaseOrParserError } from '../src/bots/securityRules/a05InjectionHygiene.js';
import { detectSensitiveFileExposure } from '../src/bots/securityRules/a06InsecureDesign.js';
import { hasCorrelationHeader } from '../src/bots/securityRules/a09LoggingAlerting.js';
import { calculatePercentile, computeStressMetrics } from '../src/bots/stressBot.js';
import { isValidDockerImage } from '../src/bots/zapRunner.js';
import { interpolateEnvVars, loadTargetConfig } from '../src/core/config.js';
import { correlateAndDeduplicateFindings } from '../src/core/correlator.js';
import {
  createEmptyExplorationGraph,
  recordExplorationNode,
  summarizeExplorationGraph,
} from '../src/core/explorationGraph.js';
import { assertAllowedTarget, isHostAllowed, isPathDenied } from '../src/core/guardrail.js';
import { createNoiseGovernor } from '../src/core/noiseGovernor.js';
import { sanitizeEvidence, sanitizeHeaders, sanitizeText } from '../src/core/sanitizer.js';
import { classifyFieldSemantics, computeOwaspAndMaturity } from '../src/core/siteGraph.js';
import { findBestExchangeIdForFinding, recordTrafficExchange } from '../src/core/trafficRecorder.js';
import { applyDiffAgainstPrevious, computeFingerprint } from '../src/reporting/diffHelper.js';
import { generateHtmlReport } from '../src/reporting/htmlReporter.js';
import { generateMarkdownReport } from '../src/reporting/markdownReporter.js';
import type { Finding, RunReport } from '../src/types.js';

test('guardrail: permite hosts de homologação válidos e bloqueia wildcards amplos ou produção', () => {
  assert.equal(isHostAllowed('localhost', ['localhost', '127.0.0.1']), true);
  assert.equal(isHostAllowed('127.0.0.1', ['localhost', '127.0.0.1']), true);
  assert.equal(isHostAllowed('app.homolog.empresa.com', ['*.homolog.empresa.com']), true);
  assert.equal(isHostAllowed('evil.com', ['localhost', '*.homolog.empresa.com']), false);

  assert.throws(() => assertAllowedTarget('https://app.com', ['*']), /proibido/i);
  assert.throws(
    () => assertAllowedTarget('https://prod.homolog.empresa.com', ['*.homolog.empresa.com']),
    /produção/i,
  );
  assert.throws(
    () => assertAllowedTarget('https://outro.dominio.com', ['localhost']),
    /não está na lista/i,
  );
  assert.doesNotThrow(() => assertAllowedTarget('http://127.0.0.1:4173', ['127.0.0.1']));
});

test('sanitizer: mascara headers sensíveis, tokens Bearer, JWTs e senhas em query/evidências', () => {
  const maskedHeaders = sanitizeHeaders({
    Authorization: 'Bearer super-secret-token-123',
    Cookie: 'session_id=abc123',
    'Set-Cookie': 'session_id=abc123; HttpOnly',
    'X-Api-Key': 'key-999',
    'Content-Type': 'application/json',
  });

  assert.equal(maskedHeaders.Authorization, '[REDACTED]');
  assert.equal(maskedHeaders.Cookie, '[REDACTED]');
  assert.equal(maskedHeaders['Set-Cookie'], '[REDACTED]');
  assert.equal(maskedHeaders['X-Api-Key'], '[REDACTED]');
  assert.equal(maskedHeaders['Content-Type'], 'application/json');

  const rawText =
    'Token Bearer abc.def.ghi e Basic dXNlcjpwYXNz e JWT eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature e url https://x.local?senha=123456&access_token=xyz123&refresh_token=rfr456&ok=1';
  const cleanedText = sanitizeText(rawText);
  assert.equal(cleanedText.includes('abc.def.ghi'), false);
  assert.equal(cleanedText.includes('dXNlcjpwYXNz'), false);
  assert.equal(cleanedText.includes('eyJhbGciOiJIUzI1NiJ9'), false);
  assert.equal(cleanedText.includes('123456'), false);
  assert.equal(cleanedText.includes('xyz123'), false);
  assert.equal(cleanedText.includes('rfr456'), false);
  assert.equal(cleanedText.includes('ok=1'), true);

  assert.equal(isValidDockerImage('ghcr.io/zaproxy/zaproxy:stable'), true);
  assert.equal(isValidDockerImage('--privileged'), false);
  assert.equal(isValidDockerImage('evil..img'), false);

  const evidence = sanitizeEvidence({
    password: 'mySecretPassword',
    headers: { cookie: 'secret=1', host: 'localhost' },
  });
  assert.equal(evidence.password, '[REDACTED]');
  assert.equal((evidence.headers as Record<string, string>).cookie, '[REDACTED]');
});

test('config: interpola variáveis de ambiente e valida YAML', () => {
  const interpolated = interpolateEnvVars(
    { user: '${TEST_BOT_USER}', pass: '${TEST_BOT_PASS:-fallback}' },
    { TEST_BOT_USER: 'qa_bot' },
  ) as Record<string, string>;

  assert.equal(interpolated.user, 'qa_bot');
  assert.equal(interpolated.pass, 'fallback');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-bot-cfg-'));
  const yamlPath = path.join(tmpDir, 'test.yaml');
  fs.writeFileSync(
    yamlPath,
    `
systemId: sys-test
systemName: Sistema Teste
baseUrl: http://localhost:3000
allowedHosts:
  - localhost
`,
    'utf-8',
  );

  try {
    const cfg = loadTargetConfig(yamlPath);
    assert.equal(cfg.systemId, 'sys-test');
    assert.equal(cfg.bots.smoke.enabled, true);
    assert.equal(cfg.bots.chaos.enabled, true);
    assert.equal(cfg.bots.security.enabled, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('diffHelper: marca BASELINE na primeira execução e NEW/PERSISTENT/fixedFindings nas seguintes', () => {
  const f1: Finding = {
    id: '1',
    fingerprint: '',
    bot: 'smoke',
    category: '404',
    severity: 'MEDIUM',
    title: 'Logo quebrado',
    description: '404',
    url: 'http://localhost:4173/a',
    recommendation: 'Corrigir',
    timestamp: new Date().toISOString(),
  };
  const f2: Finding = { ...f1, id: '2', title: 'Erro JS', url: 'http://localhost:4173/b' };

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-bot-diff-'));
  const prevPath = path.join(tmpDir, 'latest.json');

  try {
    // 1st run (no previous file)
    const first = applyDiffAgainstPrevious([f1, f2], prevPath);
    assert.equal(first.hasPreviousRun, false);
    assert.equal(first.findings.every((f) => f.diffStatus === 'BASELINE'), true);

    const prevReport: RunReport = {
      runId: 'run-1',
      systemId: 'sys',
      systemName: 'Sys',
      baseUrl: 'http://localhost:4173',
      startedAt: '',
      finishedAt: '',
      durationMs: 100,
      bots: [],
      summary: {
        total: 2,
        bySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 2, LOW: 0, INFO: 0 },
        byBot: { smoke: 2, chaos: 0, security: 0, stress: 0, zap: 0 },
        newCount: 0,
        persistentCount: 0,
        baselineCount: 2,
        fixedCount: 0,
        overallStatus: 'ATENÇÃO',
      },
      findings: first.findings,
      fixedFindings: [],
    };
    fs.writeFileSync(prevPath, JSON.stringify(prevReport), 'utf-8');

    // 2nd run: f1 persists, f2 is fixed, f3 is new
    const f3: Finding = { ...f1, id: '3', title: 'Header ausente', bot: 'security' };
    const second = applyDiffAgainstPrevious([f1, f3], prevPath);

    assert.equal(second.hasPreviousRun, true);
    const fp1 = computeFingerprint(f1);
    const fp3 = computeFingerprint(f3);

    assert.equal(second.findings.find((f) => f.fingerprint === fp1)?.diffStatus, 'PERSISTENT');
    assert.equal(second.findings.find((f) => f.fingerprint === fp3)?.diffStatus, 'NEW');
    assert.equal(second.fixedFindings.length, 1);
    assert.equal(second.fixedFindings[0].title, 'Erro JS');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('htmlReporter e markdownReporter: exibem título simples, subtítulo técnico menor e risco conceitual com escape HTML', () => {
  const report: RunReport = {
    runId: 'run-html',
    systemId: 'sys-demo',
    systemName: 'Sistema Demo',
    baseUrl: 'http://localhost:4173',
    startedAt: '2026-11-30T11:30:00.000Z',
    finishedAt: '2026-11-30T11:30:05.000Z',
    durationMs: 5000,
    bots: [],
    summary: {
      total: 1,
      bySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 1, LOW: 0, INFO: 0 },
      byBot: { smoke: 0, chaos: 0, security: 1, stress: 0, zap: 0 },
      newCount: 0,
      persistentCount: 0,
      baselineCount: 1,
      fixedCount: 0,
      overallStatus: 'ATENÇÃO',
    },
    findings: [
      {
        id: 'f-1',
        fingerprint: 'abc123',
        bot: 'security',
        category: 'Proteção da Página',
        owasp2025: 'A02:2025',
        ruleId: 'SEC-A02-NO-CSP',
        severity: 'MEDIUM',
        title: 'O site não bloqueia scripts não autorizados na página',
        technicalTitle: 'Ausência do header Content-Security-Policy <CSP>',
        description: 'Falta uma regra no servidor.',
        attackerImpact: 'Um atacante pode executar <script> se houver falha na tela.',
        technicalDetails: 'Header <script> ausente na resposta.',
        url: 'http://localhost:4173/',
        recommendation: 'Configurar CSP.',
        diffStatus: 'BASELINE',
        timestamp: '2026-11-30T11:30:01.000Z',
      },
    ],
    fixedFindings: [],
  };

  const html = generateHtmlReport(report);
  assert.equal(html.includes('class="finding-title">O site não bloqueia scripts não autorizados na página</span>'), true);
  assert.equal(html.includes('class="finding-tech-subtitle">Técnico: Ausência do header Content-Security-Policy &lt;CSP&gt;</span>'), true);
  assert.equal(html.includes('class="impact-box"'), true);
  assert.equal(html.includes('Um atacante pode executar &lt;script&gt; se houver falha na tela.'), true);
  assert.equal(html.includes('class="tech-box"'), true);
  assert.equal(html.includes('Header &lt;script&gt; ausente na resposta.'), true);
  assert.equal(html.includes('Header <script> ausente na resposta.'), false);
  assert.equal(html.includes('id="exportPdfBtn"'), true);
  assert.equal(html.includes('function exportPdf()'), true);
  assert.equal(html.includes('@media print'), true);
  assert.equal(html.includes('background: #ffffff !important;'), true);
  assert.equal(html.includes('.diff-BASELINE { background: #e0f2fe !important; color: #075985 !important; }'), true);
  assert.equal(html.includes('Score de Maturidade'), true);
  assert.equal(html.includes('Matriz de Cobertura OWASP Top 10:2025'), true);
  assert.equal(html.includes('id="filter-owasp"'), true);
  assert.equal(html.includes('.owasp-card {'), true);
  assert.equal(html.includes('class="badge owasp-badge">A02:2025</span>'), true);

  const md = generateMarkdownReport(report);
  assert.equal(md.includes('**Como um invasor poderia aproveitar:**'), true);
  assert.equal(md.includes('## Matriz OWASP Top 10:2025'), true);
  assert.equal(md.includes('**Score de Maturidade:**'), true);
});

test('siteGraph & securityRules helpers: semântica de campos, maturidade/OWASP 2025, CSP, TLS e parâmetros sensíveis', () => {
  assert.equal(classifyFieldSemantics({ name: 'cpf_usuario', type: 'text' }), 'cpf_cnpj');
  assert.equal(classifyFieldSemantics({ placeholder: 'Seu WhatsApp', type: 'text' }), 'phone');
  assert.equal(classifyFieldSemantics({ label: 'Valor da Compra', type: 'text' }), 'currency');
  assert.equal(classifyFieldSemantics({ type: 'email', name: 'contato' }), 'email');
  assert.equal(classifyFieldSemantics({ name: 'data_nascimento', type: 'text' }), 'date');
  assert.equal(classifyFieldSemantics({ name: 'redirect_url', type: 'text' }), 'url');
  assert.equal(classifyFieldSemantics({ type: 'search', id: 'q' }), 'search');
  assert.equal(classifyFieldSemantics({ type: 'password', name: 'pass' }), 'password');
  assert.equal(classifyFieldSemantics({ tagName: 'textarea', name: 'observacoes' }), 'textarea');

  const sampleFindings: Finding[] = [
    {
      id: '1',
      fingerprint: 'a',
      bot: 'security',
      category: 'Acesso',
      owasp2025: 'A01:2025',
      severity: 'CRITICAL',
      title: 'Critico',
      description: 'Desc',
      url: 'http://localhost/',
      recommendation: 'Fix',
      timestamp: '',
    },
    {
      id: '2',
      fingerprint: 'b',
      bot: 'security',
      category: 'Config',
      owasp2025: 'A02:2025',
      severity: 'MEDIUM',
      title: 'Medio',
      description: 'Desc',
      url: 'http://localhost/',
      recommendation: 'Fix',
      timestamp: '',
    },
  ];
  const { maturityScore, owaspSummary } = computeOwaspAndMaturity(sampleFindings);
  assert.equal(maturityScore, 76);
  assert.equal(owaspSummary['A01:2025'].count, 1);
  assert.equal(owaspSummary['A01:2025'].maxSeverity, 'CRITICAL');
  assert.equal(owaspSummary['A02:2025'].count, 1);
  assert.equal(owaspSummary['A02:2025'].maxSeverity, 'MEDIUM');
  assert.equal(owaspSummary['A04:2025'].count, 0);
  assert.equal(owaspSummary['A04:2025'].maxSeverity, null);

  assert.equal(analyzeCspHeader("default-src 'self'; script-src 'self' 'unsafe-inline' *").length >= 2, true);
  assert.equal(analyzeCspHeader("default-src 'self'; script-src 'self'; object-src 'none'").length, 0);

  const now = Date.UTC(2026, 11, 1);
  assert.equal(evaluateTlsCertStatus('2026-11-01T00:00:00Z', true, undefined, now).issue, 'expired');
  assert.equal(evaluateTlsCertStatus('2026-12-10T00:00:00Z', true, undefined, now).issue, 'expiring_soon');
  assert.equal(evaluateTlsCertStatus('2027-06-01T00:00:00Z', false, 'DEPTH_ZERO_SELF_SIGNED_CERT', now).issue, 'untrusted');
  assert.equal(evaluateTlsCertStatus('2027-06-01T00:00:00Z', true, undefined, now).issue, null);

  assert.deepEqual(findSensitiveRedirectOrUrlParams(['page', 'redirect', 'callback', 'nome']), ['redirect', 'callback']);
  const queryHits = findSensitiveQueryParams([
    'https://homolog.local/auth?token=abc&ok=1',
    'https://homolog.local/busca?q=teste',
  ]);
  assert.equal(queryHits.length, 1);
  assert.deepEqual(queryHits[0].params, ['token']);
});

test('Fases 3 e 4 helpers: bibliotecas antigas, JWT alg:none, SQL error, arquivos sensíveis, correlação e deduplicação', () => {
  const outdated = detectOutdatedFrontendLibraries([
    'https://cdn.example/jquery-3.4.1.min.js',
    'https://cdn.example/bootstrap-3.3.7.min.js',
    'https://cdn.example/lodash-4.17.15.js',
    'https://cdn.example/jquery-3.7.1.min.js',
  ]);
  assert.equal(outdated.length, 3);
  assert.equal(outdated.some((h) => h.library === 'jQuery' && h.version === '3.4.1'), true);
  assert.equal(outdated.some((h) => h.version === '3.7.1'), false);

  const b64None = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
  const b64Hs = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const b64Payload = Buffer.from(JSON.stringify({ sub: '1' })).toString('base64url');
  assert.equal(inspectJwtAlgorithm(`${b64None}.${b64Payload}.sig`).insecureAlg, true);
  assert.equal(inspectJwtAlgorithm(`${b64Hs}.${b64Payload}.sig`).insecureAlg, false);
  assert.equal(inspectJwtAlgorithm('not-a-jwt').isJwt, false);

  assert.ok(detectDatabaseOrParserError('SQLSTATE[42000]: Syntax error near "x"'));
  assert.ok(detectDatabaseOrParserError('PG::SyntaxError: ERROR'));
  assert.equal(detectDatabaseOrParserError('Cadastro salvo com sucesso'), null);

  assert.ok(detectSensitiveFileExposure('/.env', 200, 'text/plain', 'DB_PASS=secret\nAPP_ENV=homolog'));
  assert.equal(detectSensitiveFileExposure('/.env', 200, 'text/html', '<html><body>SPA</body></html>'), null);
  assert.ok(detectSensitiveFileExposure('/.git/HEAD', 200, 'text/plain', 'ref: refs/heads/main'));
  assert.equal(detectSensitiveFileExposure('/.git/HEAD', 200, 'text/html', '<!DOCTYPE html>'), null);

  assert.equal(hasCorrelationHeader({ 'x-request-id': 'req-123' }), true);
  assert.equal(hasCorrelationHeader({ 'content-type': 'application/json' }), false);

  const dupA: Finding = {
    id: '1',
    fingerprint: '',
    bot: 'security',
    category: 'Erro',
    ruleId: 'SEC-A10-STACK-TRACE',
    severity: 'HIGH',
    title: 'Stack trace',
    description: 'd',
    url: 'http://localhost:4173/cadastro/',
    recommendation: 'r',
    timestamp: '',
  };
  const dupB: Finding = { ...dupA, id: '2', screenshot: 'screenshots/err.png' };
  const err500: Finding = {
    ...dupA,
    id: '3',
    bot: 'chaos',
    category: 'Formulários',
    ruleId: 'CHAOS-A10-FORM-5XX',
    severity: 'CRITICAL',
    title: 'Falha 500',
    url: 'http://localhost:4173/cadastro',
  };

  const correlated = correlateAndDeduplicateFindings([dupA, dupB, err500]);
  assert.equal(correlated.deduplicatedCount, 1);
  assert.equal(correlated.findings.length, 2);
  const keptStack = correlated.findings.find((f) => f.ruleId === 'SEC-A10-STACK-TRACE');
  assert.equal(keptStack?.screenshot, 'screenshots/err.png');
  assert.equal((keptStack?.evidence?.relatedRules as string[])?.includes('CHAOS-A10-FORM-5XX'), true);
});

test('Fases A, B e C helpers: Dual-Graph, TrafficRecorder sanitizado, NoiseGovernor e Guardrail reforçado', async () => {
  // Guardrail blocks broad public TLD wildcards while allowing explicit homolog wildcards
  assert.throws(() => assertAllowedTarget('https://portal.gov.br', ['*.gov.br']), /proibido/i);
  assert.throws(() => assertAllowedTarget('https://app.com.br', ['*.com.br']), /proibido/i);
  assert.equal(isHostAllowed('app.homolog.empresa.com.br', ['*.homolog.empresa.com.br']), true);
  assert.equal(isPathDenied('http://localhost:4173/admin/export-all', ['/admin/*']), true);
  assert.equal(isPathDenied('http://localhost:4173/cadastro', ['/admin/*']), false);

  // ExplorationGraph & TrafficRecorder sanitizado + anchor lookup
  const expGraph = createEmptyExplorationGraph();
  recordExplorationNode(expGraph, {
    phase: 'smoke',
    target: 'http://localhost:4173',
    action: 'Smoke test',
    status: 'executed',
    durationMs: 120,
    findingsCount: 1,
  });
  recordExplorationNode(expGraph, {
    phase: 'chaos',
    target: 'http://localhost:4173',
    action: 'Chaos test',
    status: 'skipped',
    durationMs: 0,
    findingsCount: 0,
    reason: 'Pulado pelo operador',
  });

  const exchanges: import('../src/types.js').TrafficExchangeRecord[] = [];
  const exId = recordTrafficExchange(exchanges, {
    method: 'POST',
    url: 'http://localhost:4173/cadastro?senha=secret123',
    status: 500,
    requestHeaders: { Cookie: 'session_id=xyz' },
    responseHeaders: { 'content-type': 'text/plain', 'set-cookie': 'a=b' },
    bodySnippet: 'Erro com Bearer abc.def.ghi',
  });
  assert.equal(exId, 'ex-0001');
  assert.equal(exchanges[0].url.includes('secret123'), false);
  assert.equal(exchanges[0].requestHeaders?.Cookie, '[REDACTED]');
  assert.equal(exchanges[0].bodySnippet?.includes('abc.def.ghi'), false);

  const summary = summarizeExplorationGraph(expGraph, exchanges.length);
  assert.equal(summary.totalSteps, 2);
  assert.equal(summary.executed, 1);
  assert.equal(summary.skipped, 1);
  assert.equal(summary.recordedExchanges, 1);

  const matchedAnchor = findBestExchangeIdForFinding(
    {
      id: 'f1',
      fingerprint: '',
      bot: 'chaos',
      category: 'Formulários',
      ruleId: 'CHAOS-A10-FORM-5XX',
      severity: 'CRITICAL',
      title: 'Falha 500',
      description: 'd',
      url: 'http://localhost:4173/cadastro',
      recommendation: 'r',
      timestamp: '',
    },
    exchanges,
  );
  assert.equal(matchedAnchor, 'ex-0001');

  // NoiseGovernor: backoff on 429/503, maxTotalRequestsPerRun & AbortSignal
  const gov = createNoiseGovernor({ maxTotalRequestsPerRun: 2, backoffOn429Or503: true });
  await gov.beforeRequest();
  gov.recordResponseStatus(429);
  assert.equal(gov.getStats().backoffHits, 1);
  assert.equal(gov.getStats().currentBackoffMs, 200);
  await gov.beforeRequest();
  await assert.rejects(() => gov.beforeRequest(), /Limite máximo/i);

  const abortCtrl = new AbortController();
  abortCtrl.abort();
  await assert.rejects(() => gov.beforeRequest(abortCtrl.signal), /cancelada/i);
});

test('stressBot helpers: calcula percentis, taxa de erro, degradação e rejeita limites acima do teto', () => {
  assert.equal(calculatePercentile([10, 20, 30, 40, 50, 60, 70, 80, 90, 100], 50), 50);
  assert.equal(calculatePercentile([10, 20, 30, 40, 50, 60, 70, 80, 90, 100], 95), 100);
  assert.equal(calculatePercentile([], 95), 0);

  const metrics = computeStressMetrics(
    [100, 100, 100, 300, 300, 300],
    { ok: 5, clientErr: 0, serverErr: 1, timeouts: 0 },
    2000,
  );
  assert.equal(metrics.total, 6);
  assert.equal(metrics.rps, 3);
  assert.equal(metrics.firstHalfAvgMs, 100);
  assert.equal(metrics.secondHalfAvgMs, 300);
  assert.equal(metrics.degradationPct, 200);
  assert.equal(metrics.errorRatePct, 16.7);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-bot-stress-cfg-'));
  const yamlPath = path.join(tmpDir, 'unsafe-stress.yaml');
  fs.writeFileSync(
    yamlPath,
    `
systemId: sys-stress
systemName: Teste Teto Estresse
baseUrl: http://localhost:3000
allowedHosts:
  - localhost
bots:
  stress:
    enabled: true
    virtualUsers: 500
`,
    'utf-8',
  );

  try {
    assert.throws(() => loadTargetConfig(yamlPath), /Configuração YAML inválida/i);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
