import type { RunReport, Severity } from '../types.js';

const SEVERITY_ORDER: Record<Severity, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  INFO: 4,
};

export function generateMarkdownReport(report: RunReport): string {
  const lines: string[] = [];

  lines.push(`# Relatório de QA & Segurança — ${report.systemName}`);
  lines.push('');
  lines.push(`- **ID do Sistema:** \`${report.systemId}\``);
  lines.push(`- **URL Alvo:** ${report.baseUrl}`);
  lines.push(`- **Status Geral:** **${report.summary.overallStatus}**`);
  lines.push(`- **Execução:** ${report.startedAt} (${report.durationMs} ms)`);
  lines.push('');
  lines.push('## Resumo Executivo');
  lines.push('');
  lines.push('| Severidade | Quantidade |');
  lines.push('| :--- | ---: |');
  lines.push(`| Crítica | ${report.summary.bySeverity.CRITICAL} |`);
  lines.push(`| Alta | ${report.summary.bySeverity.HIGH} |`);
  lines.push(`| Média | ${report.summary.bySeverity.MEDIUM} |`);
  lines.push(`| Baixa | ${report.summary.bySeverity.LOW} |`);
  lines.push(`| Info | ${report.summary.bySeverity.INFO} |`);
  lines.push(`| **Total** | **${report.summary.total}** |`);
  lines.push('');
  lines.push(
    `Regressões: **${report.summary.newCount} nova(s)** | **${report.summary.persistentCount} persistente(s)** | **${report.summary.fixedCount} corrigida(s)**`,
  );
  lines.push('');
  lines.push('## Execução por Bot');
  lines.push('');
  lines.push('| Bot | Status | Achados | Duração | Notas |');
  lines.push('| :--- | :--- | ---: | ---: | :--- |');
  for (const bot of report.bots) {
    lines.push(
      `| ${bot.bot} | ${bot.status} | ${bot.findings.length} | ${bot.durationMs} ms | ${(bot.notes || []).join('; ') || '-'} |`,
    );
  }

  if (report.fixedFindings.length > 0) {
    lines.push('');
    lines.push('## Falhas Corrigidas desde a Execução Anterior');
    lines.push('');
    for (const fixed of report.fixedFindings) {
      lines.push(`- [${fixed.severity}] **${fixed.title}** (\`${fixed.url}\`, bot: ${fixed.bot})`);
    }
  }

  lines.push('');
  lines.push('## Achados Detalhados');
  lines.push('');

  const sorted = [...report.findings].sort(
    (a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity],
  );

  if (sorted.length === 0) {
    lines.push('Nenhuma falha encontrada nesta execução.');
  } else {
    for (const f of sorted) {
      lines.push(`### [${f.severity}] ${f.title}`);
      if (f.technicalTitle) {
        lines.push(`> _Detalhe técnico: ${f.technicalTitle}_`);
      }
      lines.push(`- **Bot:** ${f.bot} | **Categoria:** ${f.category} | **Status:** ${f.diffStatus ?? 'BASELINE'}`);
      lines.push(`- **O que isso significa:** ${f.description}`);
      if (f.attackerImpact) {
        lines.push(`- **Como um invasor poderia aproveitar:** ${f.attackerImpact}`);
      }
      lines.push(`- **Como resolver:** ${f.recommendation}`);
      lines.push(`- **URL:** \`${f.url}\``);
      if (f.technicalDetails) {
        lines.push(`- **Informação técnica:** ${f.technicalDetails}`);
      }
      if (f.steps && f.steps.length > 0) {
        lines.push(`- **Como foi encontrado:** ${f.steps.join(' -> ')}`);
      }
      if (f.screenshot) {
        lines.push(`- **Screenshot:** \`${f.screenshot}\``);
      }
      lines.push('');
    }
  }

  return lines.join('\n');
}
