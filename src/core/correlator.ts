import type { Finding } from '../types.js';

function normalizeUrlForCorrelation(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    parsed.hash = '';
    const cleanPath = parsed.pathname.replace(/\/+$/, '') || '/';
    return `${parsed.origin}${cleanPath}`;
  } catch {
    return rawUrl.trim();
  }
}

function richnessScore(f: Finding): number {
  let score = 0;
  if (f.screenshot) score += 10;
  if (f.steps && f.steps.length > 0) score += 4;
  if (f.technicalDetails) score += 2;
  if (f.evidence) score += Object.keys(f.evidence).length;
  return score;
}

/**
 * Deduplica achados repetidos na mesma execução (preservando o mais rico),
 * mescla erros de console idênticos já reportados pelo Smoke Bot na mesma URL
 * e correlaciona achados complementares (ex.: HTTP 5xx + stack trace / erro de banco).
 */
export function correlateAndDeduplicateFindings(input: Finding[]): {
  findings: Finding[];
  deduplicatedCount: number;
} {
  const deduped: Finding[] = [];
  const exactIndexMap = new Map<string, number>();
  let deduplicatedCount = 0;

  // 1. Exact intra-run deduplication keeping the richest record
  for (const item of input) {
    const normUrl = normalizeUrlForCorrelation(item.url);
    const key = [
      item.bot,
      item.ruleId || item.category,
      normUrl,
      item.technicalTitle || item.title,
      item.technicalDetails || '',
    ].join('::');

    const existingIdx = exactIndexMap.get(key);
    if (existingIdx !== undefined) {
      deduplicatedCount++;
      if (richnessScore(item) > richnessScore(deduped[existingIdx])) {
        deduped[existingIdx] = item;
      }
      continue;
    }

    exactIndexMap.set(key, deduped.length);
    deduped.push(item);
  }

  // 2. Suppress identical console.error duplicates reported by chaos when smoke already logged them for the same URL + message
  const smokeConsoleKeys = new Map<string, number>();
  for (let i = 0; i < deduped.length; i++) {
    const f = deduped[i];
    if (f.bot === 'smoke' && f.category === 'Erro Interno') {
      const msg = String(f.technicalDetails || f.evidence?.consoleText || '').trim();
      if (msg) {
        smokeConsoleKeys.set(`${normalizeUrlForCorrelation(f.url)}::${msg}`, i);
      }
    }
  }

  const afterCrossBot: Finding[] = [];
  for (const f of deduped) {
    if (f.bot === 'chaos' && f.category === 'Navegação (F5 / Voltar)' && f.evidence?.kind === 'console') {
      const msg = String(f.technicalDetails || f.evidence?.message || '').trim();
      const smokeIdx = smokeConsoleKeys.get(`${normalizeUrlForCorrelation(f.url)}::${msg}`);
      if (smokeIdx !== undefined) {
        deduplicatedCount++;
        const smokeFinding = deduped[smokeIdx];
        smokeFinding.evidence = {
          ...(smokeFinding.evidence ?? {}),
          alsoObservedInChaosReload: true,
        };
        continue;
      }
    }
    afterCrossBot.push(f);
  }

  // 3. Correlate related findings on the same normalized URL
  const rulesByUrl = new Map<string, Set<string>>();
  for (const f of afterCrossBot) {
    const normUrl = normalizeUrlForCorrelation(f.url);
    const label = f.ruleId || `${f.bot}:${f.category}`;
    if (!rulesByUrl.has(normUrl)) {
      rulesByUrl.set(normUrl, new Set());
    }
    rulesByUrl.get(normUrl)!.add(label);
  }

  const correlated = afterCrossBot.map((f) => {
    const normUrl = normalizeUrlForCorrelation(f.url);
    const selfLabel = f.ruleId || `${f.bot}:${f.category}`;
    const siblings = Array.from(rulesByUrl.get(normUrl) ?? []).filter((lbl) => lbl !== selfLabel);
    if (siblings.length > 0 && f.severity !== 'INFO') {
      return {
        ...f,
        evidence: {
          ...(f.evidence ?? {}),
          relatedRules: siblings.slice(0, 6),
        },
      };
    }
    return f;
  });

  return { findings: correlated, deduplicatedCount };
}
