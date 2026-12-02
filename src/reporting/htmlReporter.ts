import { OWASP_2025_CATALOG, OWASP_2025_IDS, computeOwaspAndMaturity } from '../core/siteGraph.js';
import type { Finding, Owasp2025Category, RunReport, Severity } from '../types.js';

function escapeHtml(value: unknown): string {
  const str = String(value ?? '');
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const SEVERITY_ORDER: Record<Severity, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  INFO: 4,
};

const SEVERITY_LABEL_PT: Record<Severity, string> = {
  CRITICAL: 'Crítica',
  HIGH: 'Alta',
  MEDIUM: 'Média',
  LOW: 'Baixa',
  INFO: 'Info',
};

const BOT_LABEL_PT: Record<string, string> = {
  smoke: 'Smoke',
  chaos: 'Caos',
  security: 'Segurança',
  stress: 'Estresse',
  zap: 'OWASP ZAP',
};

const DIFF_LABEL_PT: Record<string, string> = {
  BASELINE: '1ª execução',
  NEW: 'Nova falha',
  PERSISTENT: 'Continua aberta',
};

export const REPORT_PRINT_LIGHT_CSS = `
@page { size: A4; margin: 12mm; }
@media print {
  :root {
    --bg: #ffffff !important;
    --card: #ffffff !important;
    --border: #cbd5e1 !important;
    --text: #0f172a !important;
    --muted: #334155 !important;
    --crit: #b91c1c !important;
    --high: #c2410c !important;
    --med: #a16207 !important;
    --low: #0369a1 !important;
    --info: #334155 !important;
    --ok: #15803d !important;
  }
  * {
    print-color-adjust: exact !important;
    -webkit-print-color-adjust: exact !important;
  }
  html, body {
    background: #ffffff !important;
    color: #0f172a !important;
    padding: 0 !important;
  }
  .filters, .btn-export-pdf, .legacy-pdf-bar { display: none !important; }
  header, .panel, .stat-card, .finding-card {
    background: #ffffff !important;
    color: #0f172a !important;
    border-color: #cbd5e1 !important;
  }
  header, .stat-card, .finding-card {
    break-inside: avoid;
    page-break-inside: avoid;
  }
  .meta, .stat-label, .finding-tech-subtitle, .finding-cat, th {
    color: #334155 !important;
  }
  .finding-title, h1, h2, td, .finding-body, .finding-body p, .finding-body li {
    color: #0f172a !important;
  }
  .stat-value { color: #0f172a !important; }
  .impact-box {
    background: #fffbeb !important;
    color: #78350f !important;
    border-left-color: #d97706 !important;
  }
  .tech-box, .tech-box-title {
    background: #f8fafc !important;
    color: #1e293b !important;
    border-color: #cbd5e1 !important;
  }
  pre, code {
    background: #f1f5f9 !important;
    color: #0f172a !important;
    border: 1px solid #cbd5e1 !important;
    white-space: pre-wrap !important;
    word-break: break-word !important;
  }
  .thumb {
    background: #ffffff !important;
    border-color: #cbd5e1 !important;
  }
  .bot-badge { background: #e2e8f0 !important; color: #0f172a !important; }
  .diff-NEW { background: #fee2e2 !important; color: #991b1b !important; }
  .diff-PERSISTENT { background: #e2e8f0 !important; color: #334155 !important; }
  .diff-BASELINE { background: #e0f2fe !important; color: #075985 !important; }
  .sev-badge-CRITICAL { background: #fee2e2 !important; color: #991b1b !important; }
  .sev-badge-HIGH { background: #ffedd5 !important; color: #9a3412 !important; }
  .sev-badge-MEDIUM { background: #fef9c3 !important; color: #854d0e !important; }
  .sev-badge-LOW { background: #e0f2fe !important; color: #075985 !important; }
  .sev-badge-INFO { background: #f1f5f9 !important; color: #334155 !important; }
  .status-ok { background: #dcfce7 !important; color: #166534 !important; border-color: #16a34a !important; }
  .status-warn { background: #fef9c3 !important; color: #854d0e !important; border-color: #ca8a04 !important; }
  .status-fail { background: #fee2e2 !important; color: #991b1b !important; border-color: #dc2626 !important; }
  .owasp-card {
    background: #ffffff !important;
    color: #0f172a !important;
    border-color: #cbd5e1 !important;
    break-inside: avoid;
    page-break-inside: avoid;
  }
  .owasp-code { color: #1e293b !important; }
  .owasp-name { color: #0f172a !important; }
  .owasp-desc { color: #475569 !important; }
  .owasp-card-ok { background: #f0fdf4 !important; border-color: #86efac !important; }
  .owasp-card-warn { background: #fefce8 !important; border-color: #fde047 !important; }
  .owasp-card-fail { background: #fef2f2 !important; border-color: #fca5a5 !important; }
  .owasp-badge { background: #ede9fe !important; color: #5b21b6 !important; border: 1px solid #c4b5fd !important; }
  .score-ok { color: #15803d !important; }
  .score-warn { color: #a16207 !important; }
  .score-fail { color: #b91c1c !important; }
}
`;

function renderFindingCard(f: Finding): string {
  const diffKey = f.diffStatus || 'BASELINE';
  const botLabel = BOT_LABEL_PT[f.bot] || f.bot;
  const diffLabel = DIFF_LABEL_PT[diffKey] || diffKey;

  const techSubtitleHtml = f.technicalTitle
    ? `<span class="finding-tech-subtitle">Técnico: ${escapeHtml(f.technicalTitle)}</span>`
    : '';

  const stepsHtml =
    f.steps && f.steps.length > 0
      ? `<div class="block"><strong>Como foi encontrado:</strong><ol>${f.steps
          .map((s) => `<li>${escapeHtml(s)}</li>`)
          .join('')}</ol></div>`
      : '';

  const screenshotHtml = f.screenshot
    ? `<div class="block"><strong>Imagem da tela no momento do erro:</strong><br/><a href="${escapeHtml(
        f.screenshot,
      )}" target="_blank" rel="noopener"><img class="thumb" src="${escapeHtml(
        f.screenshot,
      )}" alt="Evidência ${escapeHtml(f.title)}" /></a></div>`
    : '';

  const evidenceHtml = f.evidence
    ? `<pre>${escapeHtml(JSON.stringify(f.evidence, null, 2))}</pre>`
    : '';

  const techTitleLine = f.technicalTitle
    ? `<div><strong>Nome técnico:</strong> <code>${escapeHtml(f.technicalTitle)}</code></div>`
    : '';

  const techDetailsLine = f.technicalDetails
    ? `<div><strong>Detalhe técnico:</strong> ${escapeHtml(f.technicalDetails)}</div>`
    : '';

  const impactHtml = f.attackerImpact
    ? `<div class="impact-box"><strong>Como um invasor poderia aproveitar (risco conceitual):</strong><div>${escapeHtml(
        f.attackerImpact,
      )}</div></div>`
    : '';

  const owaspBadgeHtml = f.owasp2025
    ? `<span class="badge owasp-badge">${escapeHtml(f.owasp2025)}</span>`
    : '';

  const ruleIdLine = f.ruleId
    ? `<div><strong>Regra:</strong> <code>${escapeHtml(f.ruleId)}</code></div>`
    : '';

  const exchangeLine = f.exchangeId
    ? `<div><strong>Âncora HTTP:</strong> <code>${escapeHtml(f.exchangeId)}</code> (registrada em <code>graph.json</code>)</div>`
    : '';

  return `
    <details class="finding-card sev-${escapeHtml(f.severity)}" data-severity="${escapeHtml(
      f.severity,
    )}" data-bot="${escapeHtml(f.bot)}" data-diff="${escapeHtml(diffKey)}" data-owasp="${escapeHtml(
      f.owasp2025 || 'NONE',
    )}">
      <summary class="finding-summary">
        <span class="badge sev-badge-${escapeHtml(f.severity)}">${escapeHtml(
          SEVERITY_LABEL_PT[f.severity],
        )}</span>
        <span class="badge bot-badge">${escapeHtml(botLabel)}</span>
        ${owaspBadgeHtml}
        <span class="badge diff-badge diff-${escapeHtml(diffKey)}">${escapeHtml(diffLabel)}</span>
        <div class="finding-titles">
          <span class="finding-title">${escapeHtml(f.title)}</span>
          ${techSubtitleHtml}
        </div>
        <span class="finding-cat">${escapeHtml(f.category)}</span>
      </summary>
      <div class="finding-body">
        <p><strong>O que isso significa:</strong> ${escapeHtml(f.description)}</p>
        ${impactHtml}
        <p><strong>Como resolver:</strong> ${escapeHtml(f.recommendation)}</p>
        ${stepsHtml}
        ${screenshotHtml}
        <div class="tech-box">
          <div class="tech-box-title">Detalhes técnicos (para a equipe de desenvolvimento)</div>
          ${ruleIdLine}
          ${exchangeLine}
          ${techTitleLine}
          ${techDetailsLine}
          <div><strong>Endereço (URL):</strong> <code>${escapeHtml(f.url)}</code></div>
          ${evidenceHtml}
        </div>
      </div>
    </details>
  `;
}

export function generateHtmlReport(report: RunReport): string {
  const sortedFindings = [...report.findings].sort(
    (a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity],
  );

  const computed = computeOwaspAndMaturity(report.findings);
  const maturityScore = report.summary.maturityScore ?? computed.maturityScore;
  const owaspSummary = report.summary.owaspSummary ?? computed.owaspSummary;
  const scoreClass =
    maturityScore >= 80 ? 'score-ok' : maturityScore >= 50 ? 'score-warn' : 'score-fail';

  const statusClass =
    report.summary.overallStatus === 'APROVADO'
      ? 'status-ok'
      : report.summary.overallStatus === 'ATENÇÃO'
        ? 'status-warn'
        : 'status-fail';

  const owaspCardsHtml = OWASP_2025_IDS.map((id: Owasp2025Category) => {
    const meta = OWASP_2025_CATALOG[id];
    const slot = owaspSummary[id] ?? { count: 0, maxSeverity: null };
    const cardState =
      slot.count === 0
        ? 'owasp-card-ok'
        : slot.maxSeverity === 'CRITICAL' || slot.maxSeverity === 'HIGH'
          ? 'owasp-card-fail'
          : 'owasp-card-warn';
    const badgeText =
      slot.count === 0
        ? 'OK (0)'
        : `${slot.count} (${SEVERITY_LABEL_PT[slot.maxSeverity || 'INFO']})`;

    return `<button type="button" class="owasp-card ${cardState}" onclick="filterByOwasp('${escapeHtml(id)}')" title="${escapeHtml(meta.shortDescPt)}">
      <div class="owasp-card-top">
        <span class="owasp-code">${escapeHtml(id)}</span>
        <span class="owasp-count">${escapeHtml(badgeText)}</span>
      </div>
      <div class="owasp-name">${escapeHtml(meta.namePt)}</div>
      <div class="owasp-desc">${escapeHtml(meta.shortDescPt)}</div>
    </button>`;
  }).join('\n');

  const owaspFilterOptions = OWASP_2025_IDS.map(
    (id) => `<option value="${escapeHtml(id)}">${escapeHtml(id)} — ${escapeHtml(OWASP_2025_CATALOG[id].namePt)}</option>`,
  ).join('');

  const fixedSection =
    report.fixedFindings.length > 0
      ? `<section class="panel">
          <h2>Falhas Corrigidas desde a Última Execução (${report.fixedFindings.length})</h2>
          <ul>
            ${report.fixedFindings
              .map(
                (fx) =>
                  `<li><strong>[${escapeHtml(fx.severity)}]</strong> ${escapeHtml(
                    fx.title,
                  )} — <code>${escapeHtml(fx.url)}</code> (${escapeHtml(fx.bot)})</li>`,
              )
              .join('')}
          </ul>
        </section>`
      : '';

  const botsTableRows = report.bots
    .map(
      (b) => `<tr>
        <td><strong>${escapeHtml(b.bot.toUpperCase())}</strong></td>
        <td>${escapeHtml(b.status)}</td>
        <td>${escapeHtml(b.findings.length)}</td>
        <td>${escapeHtml(b.durationMs)} ms</td>
        <td>${escapeHtml((b.notes || []).join(' | ') || '-')}</td>
      </tr>`,
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Relatório QA & Segurança — ${escapeHtml(report.systemName)}</title>
  <style>
    :root {
      --bg: #0f172a;
      --card: #1e293b;
      --border: #334155;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --crit: #ef4444;
      --high: #f97316;
      --med: #eab308;
      --low: #38bdf8;
      --info: #94a3b8;
      --ok: #22c55e;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      padding: 24px;
    }
    .container { max-width: 1180px; margin: 0 auto; }
    header {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px 24px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 16px;
      margin-bottom: 20px;
    }
    h1 { margin: 0 0 6px; font-size: 1.45rem; }
    h2 { margin: 0 0 12px; font-size: 1.15rem; }
    .meta { color: var(--muted); font-size: 0.9rem; }
    .header-actions {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }
    .status-pill {
      padding: 8px 16px;
      border-radius: 999px;
      font-weight: 700;
      font-size: 0.95rem;
      letter-spacing: 0.04em;
    }
    .btn-export-pdf {
      background: #2563eb;
      color: #ffffff;
      border: 1px solid #3b82f6;
      border-radius: 8px;
      padding: 8px 14px;
      font-weight: 600;
      font-size: 0.9rem;
      cursor: pointer;
    }
    .btn-export-pdf:hover { background: #1d4ed8; }
    .btn-export-pdf:disabled { opacity: 0.65; cursor: wait; }
    .status-ok { background: rgba(34, 197, 94, 0.2); color: #4ade80; border: 1px solid #22c55e; }
    .status-warn { background: rgba(234, 179, 8, 0.2); color: #facc15; border: 1px solid #eab308; }
    .status-fail { background: rgba(239, 68, 68, 0.2); color: #f87171; border: 1px solid #ef4444; }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 12px;
      margin-bottom: 20px;
    }
    .stat-card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px 16px;
    }
    .stat-label { color: var(--muted); font-size: 0.8rem; text-transform: uppercase; }
    .stat-value { font-size: 1.6rem; font-weight: 700; margin-top: 4px; }
    .panel {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 18px 20px;
      margin-bottom: 20px;
    }
    table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
    th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-weight: 600; }
    .filters {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-bottom: 16px;
      align-items: center;
    }
    select, button.filter-btn {
      background: #0f172a;
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 7px 12px;
      font-size: 0.88rem;
      cursor: pointer;
    }
    .finding-card {
      background: var(--card);
      border: 1px solid var(--border);
      border-left-width: 5px;
      border-radius: 10px;
      margin-bottom: 12px;
      overflow: hidden;
    }
    .sev-CRITICAL { border-left-color: var(--crit); }
    .sev-HIGH { border-left-color: var(--high); }
    .sev-MEDIUM { border-left-color: var(--med); }
    .sev-LOW { border-left-color: var(--low); }
    .sev-INFO { border-left-color: var(--info); }
    .finding-summary {
      padding: 13px 16px;
      cursor: pointer;
      display: flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 10px;
      list-style: none;
    }
    .finding-titles {
      flex: 1;
      min-width: 240px;
      display: flex;
      flex-direction: column;
      gap: 2px;
    }
    .finding-title { font-weight: 600; font-size: 0.98rem; }
    .finding-tech-subtitle {
      font-size: 0.76rem;
      color: var(--muted);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      line-height: 1.3;
    }
    .finding-cat { color: var(--muted); font-size: 0.85rem; }
    .badge {
      padding: 2px 8px;
      border-radius: 6px;
      font-size: 0.75rem;
      font-weight: 700;
      text-transform: uppercase;
    }
    .sev-badge-CRITICAL { background: rgba(239, 68, 68, 0.2); color: #fca5a5; }
    .sev-badge-HIGH { background: rgba(249, 115, 22, 0.2); color: #fdba74; }
    .sev-badge-MEDIUM { background: rgba(234, 179, 8, 0.2); color: #fde047; }
    .sev-badge-LOW { background: rgba(56, 189, 248, 0.2); color: #7dd3fc; }
    .sev-badge-INFO { background: rgba(148, 163, 184, 0.2); color: #cbd5e1; }
    .bot-badge { background: #334155; color: #e2e8f0; }
    .owasp-badge { background: rgba(139, 92, 246, 0.22); color: #ddd6fe; border: 1px solid rgba(167, 139, 250, 0.4); }
    .diff-NEW { background: rgba(239, 68, 68, 0.18); color: #fda4af; }
    .diff-PERSISTENT { background: rgba(148, 163, 184, 0.18); color: #cbd5e1; }
    .diff-BASELINE { background: rgba(56, 189, 248, 0.18); color: #7dd3fc; }
    .score-ok { color: var(--ok); }
    .score-warn { color: var(--med); }
    .score-fail { color: var(--crit); }
    .owasp-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(205px, 1fr));
      gap: 10px;
    }
    .owasp-card {
      text-align: left;
      background: #0f172a;
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 10px 12px;
      cursor: pointer;
      display: flex;
      flex-direction: column;
      gap: 4px;
      transition: border-color 0.15s ease;
    }
    .owasp-card:hover { border-color: #60a5fa; }
    .owasp-card-ok { border-left: 4px solid var(--ok); }
    .owasp-card-warn { border-left: 4px solid var(--med); background: rgba(234, 179, 8, 0.08); }
    .owasp-card-fail { border-left: 4px solid var(--crit); background: rgba(239, 68, 68, 0.08); }
    .owasp-card-top { display: flex; justify-content: space-between; align-items: center; gap: 6px; font-size: 0.78rem; }
    .owasp-code { font-weight: 700; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; color: #93c5fd; }
    .owasp-count { font-weight: 700; font-size: 0.74rem; }
    .owasp-name { font-weight: 600; font-size: 0.86rem; line-height: 1.25; }
    .owasp-desc { font-size: 0.74rem; color: var(--muted); line-height: 1.3; }
    .finding-body {
      padding: 12px 16px 16px;
      border-top: 1px solid var(--border);
      font-size: 0.94rem;
    }
    .impact-box {
      margin: 10px 0 12px;
      padding: 10px 12px;
      border-left: 4px solid #f59e0b;
      border-radius: 6px;
      background: rgba(245, 158, 11, 0.12);
      color: #fde68a;
      font-size: 0.9rem;
      display: flex;
      flex-direction: column;
      gap: 4px;
    }
    .tech-box {
      margin-top: 14px;
      padding: 10px 12px;
      border: 1px dashed var(--border);
      border-radius: 8px;
      background: rgba(15, 23, 42, 0.45);
      font-size: 0.8rem;
      color: var(--muted);
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .tech-box-title {
      font-size: 0.76rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      font-weight: 700;
      color: var(--muted);
    }
    .block { margin-top: 12px; }
    pre {
      background: #020617;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px;
      overflow-x: auto;
      font-size: 0.82rem;
      color: #cbd5e1;
    }
    code { background: #0f172a; padding: 2px 6px; border-radius: 4px; font-size: 0.85em; }
    .thumb {
      margin-top: 6px;
      max-width: 420px;
      max-height: 240px;
      border-radius: 8px;
      border: 1px solid var(--border);
      object-fit: contain;
      background: #020617;
    }
    ${REPORT_PRINT_LIGHT_CSS}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>Relatório de Testes Automatizados & Segurança</h1>
        <div class="meta">
          Sistema: <strong>${escapeHtml(report.systemName)}</strong> (${escapeHtml(report.systemId)}) |
          Alvo: <code>${escapeHtml(report.baseUrl)}</code><br/>
          Execução: ${escapeHtml(report.startedAt)} | Duração total: ${escapeHtml(report.durationMs)} ms${
            report.discovery
              ? `<br/>Mapa do sistema: <strong>${escapeHtml(report.discovery.pagesCount)}</strong> página(s) · <strong>${escapeHtml(
                  report.discovery.apisCount,
                )}</strong> API(s) · <strong>${escapeHtml(report.discovery.formsCount)}</strong> formulário(s) · <strong>${escapeHtml(
                  report.discovery.externalScriptsCount,
                )}</strong> script(s) externo(s)`
              : ''
          }${
            report.summary.deduplicatedCount
              ? ` | Duplicados consolidados: <strong>${escapeHtml(report.summary.deduplicatedCount)}</strong>`
              : ''
          }
        </div>
      </div>
      <div class="header-actions">
        <div class="status-pill ${statusClass}">${escapeHtml(report.summary.overallStatus)}</div>
        <button type="button" id="exportPdfBtn" class="btn-export-pdf" onclick="exportPdf()">Exportar PDF</button>
      </div>
    </header>

    <div class="grid">
      <div class="stat-card"><div class="stat-label">Score de Maturidade</div><div class="stat-value ${scoreClass}">${escapeHtml(maturityScore)}<span style="font-size:0.9rem;color:var(--muted)">/100</span></div></div>
      <div class="stat-card"><div class="stat-label">Total de Achados</div><div class="stat-value">${escapeHtml(report.summary.total)}</div></div>
      <div class="stat-card"><div class="stat-label">Críticas</div><div class="stat-value" style="color:var(--crit)">${escapeHtml(report.summary.bySeverity.CRITICAL)}</div></div>
      <div class="stat-card"><div class="stat-label">Altas</div><div class="stat-value" style="color:var(--high)">${escapeHtml(report.summary.bySeverity.HIGH)}</div></div>
      <div class="stat-card"><div class="stat-label">Médias</div><div class="stat-value" style="color:var(--med)">${escapeHtml(report.summary.bySeverity.MEDIUM)}</div></div>
      <div class="stat-card"><div class="stat-label">Baixas / Info</div><div class="stat-value" style="color:var(--low)">${escapeHtml(report.summary.bySeverity.LOW + report.summary.bySeverity.INFO)}</div></div>
      <div class="stat-card"><div class="stat-label">Novas / Corrigidas</div><div class="stat-value">${escapeHtml(report.summary.newCount)} / ${escapeHtml(report.summary.fixedCount)}</div></div>
    </div>

    <section class="panel">
      <h2>Matriz de Cobertura OWASP Top 10:2025</h2>
      <div class="owasp-grid">
        ${owaspCardsHtml}
      </div>
    </section>

    <section class="panel">
      <h2>Resumo por Bot Especialista</h2>
      <table>
        <thead>
          <tr><th>Bot</th><th>Status</th><th>Achados</th><th>Duração</th><th>Observações</th></tr>
        </thead>
        <tbody>${botsTableRows}</tbody>
      </table>
    </section>

    ${
      report.explorationSummary
        ? `<section class="panel">
            <h2>Cobertura de Execução (Dual-Graph)</h2>
            <p class="meta">
              Etapas planejadas: <strong>${escapeHtml(report.explorationSummary.totalSteps)}</strong> |
              Executadas: <strong>${escapeHtml(report.explorationSummary.executed)}</strong> |
              Puladas/Canceladas: <strong>${escapeHtml(report.explorationSummary.skipped)}</strong> |
              Erros: <strong>${escapeHtml(report.explorationSummary.errors)}</strong> |
              Transações HTTP sanitizadas ancoradas: <strong>${escapeHtml(
                report.explorationSummary.recordedExchanges,
              )}</strong>
            </p>
          </section>`
        : ''
    }

    ${fixedSection}

    <section class="panel">
      <h2>Falhas e Alertas Encontrados (${sortedFindings.length})</h2>
      <div class="filters">
        <label>Severidade:
          <select id="filter-severity">
            <option value="ALL">Todas</option>
            <option value="CRITICAL">Crítica</option>
            <option value="HIGH">Alta</option>
            <option value="MEDIUM">Média</option>
            <option value="LOW">Baixa</option>
            <option value="INFO">Info</option>
          </select>
        </label>
        <label>Bot:
          <select id="filter-bot">
            <option value="ALL">Todos</option>
            <option value="smoke">Smoke</option>
            <option value="chaos">Chaos</option>
            <option value="security">Security</option>
            <option value="stress">Estresse (Carga)</option>
            <option value="zap">OWASP ZAP</option>
          </select>
        </label>
        <label>Regressão:
          <select id="filter-diff">
            <option value="ALL">Todas</option>
            <option value="NEW">Novas (NEW)</option>
            <option value="PERSISTENT">Persistentes (PERSISTENT)</option>
            <option value="BASELINE">Baseline</option>
          </select>
        </label>
        <label>OWASP 2025:
          <select id="filter-owasp">
            <option value="ALL">Todas</option>
            ${owaspFilterOptions}
          </select>
        </label>
        <button class="filter-btn" type="button" onclick="resetFilters()">Limpar filtros</button>
      </div>

      <div id="findings-list">
        ${
          sortedFindings.length > 0
            ? sortedFindings.map(renderFindingCard).join('\n')
            : '<p style="color:var(--ok)">Nenhuma falha detectada nesta execução.</p>'
        }
      </div>
    </section>
  </div>

  <script>
    const sevEl = document.getElementById('filter-severity');
    const botEl = document.getElementById('filter-bot');
    const diffEl = document.getElementById('filter-diff');
    const owaspEl = document.getElementById('filter-owasp');

    function applyFilters() {
      const s = sevEl.value;
      const b = botEl.value;
      const d = diffEl.value;
      const o = owaspEl.value;
      document.querySelectorAll('.finding-card').forEach((card) => {
        const matchS = s === 'ALL' || card.dataset.severity === s;
        const matchB = b === 'ALL' || card.dataset.bot === b;
        const matchD = d === 'ALL' || card.dataset.diff === d;
        const matchO = o === 'ALL' || card.dataset.owasp === o;
        card.style.display = matchS && matchB && matchD && matchO ? '' : 'none';
      });
    }

    function filterByOwasp(code) {
      if (!owaspEl) return;
      owaspEl.value = owaspEl.value === code ? 'ALL' : code;
      applyFilters();
      const listEl = document.getElementById('findings-list');
      if (listEl) listEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    function resetFilters() {
      sevEl.value = 'ALL';
      botEl.value = 'ALL';
      diffEl.value = 'ALL';
      owaspEl.value = 'ALL';
      applyFilters();
    }

    sevEl.addEventListener('change', applyFilters);
    botEl.addEventListener('change', applyFilters);
    diffEl.addEventListener('change', applyFilters);
    owaspEl.addEventListener('change', applyFilters);

    (function initFromQuery() {
      const params = new URLSearchParams(window.location.search);
      if (params.get('sev')) sevEl.value = params.get('sev');
      if (params.get('bot')) botEl.value = params.get('bot');
      if (params.get('diff')) diffEl.value = params.get('diff');
      if (params.get('owasp')) owaspEl.value = params.get('owasp');
      applyFilters();
      if (params.get('expand') === '1') {
        document.querySelectorAll('.finding-card').forEach((card) => {
          if (card.style.display !== 'none') card.open = true;
        });
      }
    })();

    function printViaBrowser() {
      const cards = Array.from(document.querySelectorAll('.finding-card'));
      const prevOpen = cards.map((c) => c.open);
      cards.forEach((c) => {
        if (c.style.display !== 'none') c.open = true;
      });
      const restore = () => {
        cards.forEach((c, i) => { c.open = prevOpen[i]; });
        window.removeEventListener('afterprint', restore);
      };
      window.addEventListener('afterprint', restore);
      window.print();
    }

    async function exportPdf() {
      const btn = document.getElementById('exportPdfBtn');
      const isHttp = window.location.protocol === 'http:' || window.location.protocol === 'https:';
      if (!isHttp) {
        printViaBrowser();
        return;
      }

      if (btn) {
        btn.disabled = true;
        btn.textContent = 'Gerando PDF...';
      }

      try {
        const qs = new URLSearchParams({
          sev: sevEl.value,
          bot: botEl.value,
          diff: diffEl.value,
          owasp: owaspEl.value,
        });
        const pdfUrl = window.location.pathname.replace(/report\.html$/i, 'report.pdf') + '?' + qs.toString();
        const res = await fetch(pdfUrl);
        if (!res.ok) throw new Error('Falha ao gerar PDF no servidor.');
        const blob = await res.blob();
        const objectUrl = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = objectUrl;
        a.download = 'relatorio-${escapeHtml(report.systemId)}-${escapeHtml(report.runId)}.pdf';
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(objectUrl), 10000);
      } catch {
        printViaBrowser();
      } finally {
        if (btn) {
          btn.disabled = false;
          btn.textContent = 'Exportar PDF';
        }
      }
    }
  </script>
</body>
</html>
`;
}
