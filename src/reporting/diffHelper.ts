import crypto from 'node:crypto';
import fs from 'node:fs';
import type { Finding, FixedFindingSummary, RunReport } from '../types.js';

function normalizeUrlPath(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    return parsed.pathname || '/';
  } catch {
    return rawUrl;
  }
}

export function computeFingerprint(
  finding: Pick<Finding, 'bot' | 'category' | 'title' | 'technicalTitle' | 'url'>,
): string {
  const baseTitle = (finding.technicalTitle || finding.title).replace(/\d+\s*ms/gi, '<N>ms');
  const normalized = `${finding.bot}|${finding.category}|${baseTitle}|${normalizeUrlPath(finding.url)}`;
  return crypto.createHash('sha256').update(normalized).digest('hex').slice(0, 16);
}

export function deduplicateFindings(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const unique: Finding[] = [];

  for (const finding of findings) {
    const fp = finding.fingerprint || computeFingerprint(finding);
    const enriched: Finding = { ...finding, fingerprint: fp };
    if (!seen.has(fp)) {
      seen.add(fp);
      unique.push(enriched);
    }
  }

  return unique;
}

export function applyDiffAgainstPrevious(
  currentFindings: Finding[],
  previousReportPath: string,
): {
  findings: Finding[];
  fixedFindings: FixedFindingSummary[];
  hasPreviousRun: boolean;
} {
  const withFingerprints = deduplicateFindings(currentFindings);

  if (!fs.existsSync(previousReportPath)) {
    return {
      findings: withFingerprints.map((f) => ({ ...f, diffStatus: 'BASELINE' })),
      fixedFindings: [],
      hasPreviousRun: false,
    };
  }

  let previousReport: RunReport | null = null;
  try {
    previousReport = JSON.parse(fs.readFileSync(previousReportPath, 'utf-8')) as RunReport;
  } catch {
    return {
      findings: withFingerprints.map((f) => ({ ...f, diffStatus: 'BASELINE' })),
      fixedFindings: [],
      hasPreviousRun: false,
    };
  }

  const prevFingerprints = new Set((previousReport.findings ?? []).map((f) => f.fingerprint));
  const currentFingerprints = new Set(withFingerprints.map((f) => f.fingerprint));

  const diffedFindings: Finding[] = withFingerprints.map((f) => ({
    ...f,
    diffStatus: prevFingerprints.has(f.fingerprint) ? 'PERSISTENT' : 'NEW',
  }));

  const fixedFindings: FixedFindingSummary[] = (previousReport.findings ?? [])
    .filter((prev) => !currentFingerprints.has(prev.fingerprint))
    .map((prev) => ({
      fingerprint: prev.fingerprint,
      bot: prev.bot,
      category: prev.category,
      severity: prev.severity,
      title: prev.title,
      url: prev.url,
    }));

  return {
    findings: diffedFindings,
    fixedFindings,
    hasPreviousRun: true,
  };
}
