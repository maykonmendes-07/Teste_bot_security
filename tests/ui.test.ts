import assert from 'node:assert/strict';
import fs from 'node:fs';
import type http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  createUiServer,
  isAllowedLocalHost,
  isAllowedLocalOrigin,
  normalizeAllowedHosts,
  resolveSafeSubpath,
  sanitizeSystemId,
} from '../src/ui/server.js';

test('ui helpers: sanitizeSystemId, normalizeAllowedHosts, host/origin e resolveSafeSubpath', () => {
  assert.equal(sanitizeSystemId('Meu-Sistema_1'), 'meu-sistema_1');
  assert.throws(() => sanitizeSystemId('../evil'), /inválido/i);
  assert.throws(() => sanitizeSystemId('com espaco'), /inválido/i);
  assert.throws(() => sanitizeSystemId(''), /inválido/i);

  assert.deepEqual(
    normalizeAllowedHosts(['https://App.Homolog.Empresa.com:8443/login', '*.homolog.empresa.com']),
    ['app.homolog.empresa.com', '*.homolog.empresa.com'],
  );

  assert.equal(isAllowedLocalHost('127.0.0.1:4180'), true);
  assert.equal(isAllowedLocalHost('localhost:4180'), true);
  assert.equal(isAllowedLocalHost('evil.example:4180'), false);
  assert.equal(isAllowedLocalOrigin('http://127.0.0.1:4180'), true);
  assert.equal(isAllowedLocalOrigin('https://evil.example'), false);

  const safe = resolveSafeSubpath('c:/app/reports', 'demo-local', 'report.html');
  assert.equal(safe.endsWith('report.html'), true);
  assert.throws(() => resolveSafeSubpath('c:/app/reports', '..', '..', 'etc', 'passwd'), /fora do diretório/i);
});

test('ui server: serve interface, favicon, pattern /v válido, configs/relatórios e guardrail', async () => {
  const server: http.Server = createUiServer({ baseDir: process.cwd() });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });

  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const homeRes = await fetch(`${baseUrl}/`);
    assert.equal(homeRes.status, 200);
    assert.equal(homeRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(homeRes.headers.get('x-content-type-options'), 'nosniff');
    assert.ok(homeRes.headers.get('content-security-policy')?.includes("frame-ancestors 'none'"));
    const homeHtml = await homeRes.text();
    assert.equal(homeHtml.includes('<meta name="color-scheme" content="light dark"'), true);
    assert.equal(homeHtml.includes('<link rel="icon"'), true);
    assert.equal(homeHtml.includes('id="matrixCanvas"'), true);
    assert.equal(homeHtml.includes('id="openReportPdfLink"'), true);

    const patternMatch = homeHtml.match(/id="systemId"[^>]*pattern="([^"]+)"/);
    assert.ok(patternMatch, 'Campo systemId deve possuir atributo pattern');
    assert.doesNotThrow(() => new RegExp(`^(?:${patternMatch[1]})$`, 'v'));

    const favRes = await fetch(`${baseUrl}/favicon.ico`);
    assert.equal(favRes.status, 204);

    const cfgRes = await fetch(`${baseUrl}/api/configs`);
    assert.equal(cfgRes.status, 200);
    const configs = (await cfgRes.json()) as Array<{ systemId: string }>;
    assert.equal(Array.isArray(configs), true);
    assert.equal(configs.some((c) => c.systemId === 'demo-local'), true);

    const repRes = await fetch(`${baseUrl}/api/reports`);
    assert.equal(repRes.status, 200);
    const reports = (await repRes.json()) as unknown[];
    assert.equal(Array.isArray(reports), true);

    const blockedRun = await fetch(`${baseUrl}/api/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        systemId: 'prod-check',
        systemName: 'Teste Bloqueado',
        baseUrl: 'https://prod.empresa.com',
        allowedHosts: ['*.homolog.empresa.com'],
        bots: ['smoke'],
      }),
    });
    assert.equal(blockedRun.status, 400);
    const blockedJson = (await blockedRun.json()) as { error: string };
    assert.match(blockedJson.error, /Guardrail|produção/i);

    const crossOriginRun = await fetch(`${baseUrl}/api/run`, {
      method: 'POST',
      headers: {
        Origin: 'https://evil.example',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ systemId: 'x', systemName: 'x', baseUrl: 'http://127.0.0.1:4173', allowedHosts: ['127.0.0.1'] }),
    });
    assert.equal(crossOriginRun.status, 403);

    const wrongCtRun = await fetch(`${baseUrl}/api/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain' },
      body: 'raw',
    });
    assert.equal(wrongCtRun.status, 415);

    const traversalRes = await fetch(`${baseUrl}/reports/..%2F..%2Fpackage.json`);
    assert.equal(traversalRes.status >= 400 && traversalRes.status < 500, true);

    const blockedRetest = await fetch(`${baseUrl}/api/retest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        systemId: 'prod-retest',
        baseUrl: 'https://prod.empresa.com',
        allowedHosts: ['*.homolog.empresa.com'],
        targetPath: '/',
        bot: 'smoke',
      }),
    });
    assert.equal(blockedRetest.status, 400);

    const missingCancel = await fetch(`${baseUrl}/api/runs/inexistente/cancel`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(missingCancel.status, 404);

    const missingDecision = await fetch(`${baseUrl}/api/runs/inexistente/decision`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'approve' }),
    });
    assert.equal(missingDecision.status, 404);

    const crossOriginCancel = await fetch(`${baseUrl}/api/runs/inexistente/cancel`, {
      method: 'POST',
      headers: { Origin: 'https://evil.example', 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(crossOriginCancel.status, 403);
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
});

test('ui server: aceita bot stress e normaliza URL colada em allowedHosts', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qa-ui-save-'));
  const server: http.Server = createUiServer({ baseDir: tmpDir });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });

  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const saveRes = await fetch(`${baseUrl}/api/configs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        systemId: 'portal-homolog',
        systemName: 'Portal Homolog',
        baseUrl: 'http://127.0.0.1:4173',
        allowedHosts: ['http://127.0.0.1:4173/'],
        bots: ['smoke', 'stress'],
        stress: { virtualUsers: 10, durationSeconds: 5, maxRequests: 100 },
        auth: {
          enabled: true,
          adminUsername: 'alice@empresa.com',
          adminPassword: 'superSecretPassword',
        },
      }),
    });
    assert.equal(saveRes.status, 200);
    const saved = (await saveRes.json()) as { savedFile: string };
    assert.equal(saved.savedFile, 'configs/portal-homolog.yaml');

    const savedYaml = fs.readFileSync(path.join(tmpDir, saved.savedFile), 'utf-8');
    assert.equal(savedYaml.includes('${PORTAL_HOMOLOG_ADMIN_USER}'), true);
    assert.equal(savedYaml.includes('alice@empresa.com'), false);
    assert.equal(savedYaml.includes('superSecretPassword'), false);

    // Verify on-demand PDF export endpoint and /api/reports maturityScore exposure
    const pdfReportDir = path.join(tmpDir, 'reports', 'pdf-test', 'run-1');
    fs.mkdirSync(pdfReportDir, { recursive: true });
    fs.writeFileSync(
      path.join(pdfReportDir, 'report.html'),
      '<!DOCTYPE html><html><body><h1>Relatório Teste PDF</h1></body></html>',
      'utf-8',
    );
    fs.writeFileSync(
      path.join(pdfReportDir, 'report.json'),
      JSON.stringify({
        systemId: 'pdf-test',
        systemName: 'PDF Test',
        runId: 'run-1',
        startedAt: '2026-12-02T12:00:00.000Z',
        summary: { overallStatus: 'ATENÇÃO', maturityScore: 84, total: 1 },
      }),
      'utf-8',
    );
    const reportsWithScoreRes = await fetch(`${baseUrl}/api/reports`);
    assert.equal(reportsWithScoreRes.status, 200);
    const reportsWithScore = (await reportsWithScoreRes.json()) as Array<{
      systemId: string;
      summary?: { maturityScore?: number };
    }>;
    assert.equal(reportsWithScore.find((r) => r.systemId === 'pdf-test')?.summary?.maturityScore, 84);
    const legacyHtmlRes = await fetch(`${baseUrl}/reports/pdf-test/run-1/report.html`);
    assert.equal(legacyHtmlRes.status, 200);
    const legacyHtml = await legacyHtmlRes.text();
    assert.equal(legacyHtml.includes('id="exportPdfBtn"'), true);

    const pdfRes = await fetch(`${baseUrl}/reports/pdf-test/run-1/report.pdf?owasp=A01:2025`);
    assert.equal(pdfRes.status, 200);
    assert.equal(pdfRes.headers.get('content-type'), 'application/pdf');
    assert.match(pdfRes.headers.get('content-disposition') || '', /attachment; filename="relatorio-pdf-test-run-1\.pdf"/);
    const pdfBytes = Buffer.from(await pdfRes.arrayBuffer());
    assert.equal(pdfBytes.subarray(0, 5).toString('ascii'), '%PDF-');
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
