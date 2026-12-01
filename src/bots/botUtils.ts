import fs from 'node:fs';
import path from 'node:path';
import type { Page } from 'playwright';
import type { BotName, Finding, Severity } from '../types.js';
import { sanitizeText } from '../core/sanitizer.js';

export function buildFinding(params: {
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
}): Finding {
  return {
    id: `${params.bot}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    fingerprint: '',
    bot: params.bot,
    category: params.category,
    severity: params.severity,
    title: params.title,
    technicalTitle: params.technicalTitle ? sanitizeText(params.technicalTitle) : undefined,
    description: sanitizeText(params.description),
    technicalDetails: params.technicalDetails ? sanitizeText(params.technicalDetails) : undefined,
    attackerImpact: params.attackerImpact ? sanitizeText(params.attackerImpact) : undefined,
    url: sanitizeText(params.url),
    recommendation: params.recommendation,
    steps: params.steps,
    evidence: params.evidence,
    screenshot: params.screenshot,
    timestamp: new Date().toISOString(),
  };
}

export async function captureScreenshot(
  page: Page,
  screenshotsDir: string,
  prefix: string,
): Promise<string | undefined> {
  try {
    fs.mkdirSync(screenshotsDir, { recursive: true });
    const safePrefix = prefix.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 40);
    const filename = `${safePrefix}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}.png`;
    const fullPath = path.join(screenshotsDir, filename);
    await page.screenshot({ path: fullPath, fullPage: true, timeout: 5000 });
    return `screenshots/${filename}`;
  } catch {
    return undefined;
  }
}

export function isDestructiveText(text: string, denyKeywords: string[]): boolean {
  const normalized = text.trim().toLowerCase();
  if (!normalized) {
    return false;
  }
  return denyKeywords.some((kw) => normalized.includes(kw.toLowerCase()));
}

export function isRouteExcluded(urlStr: string, excludeRoutes: string[]): boolean {
  try {
    const parsed = new URL(urlStr);
    const targetPath = parsed.pathname;
    return excludeRoutes.some((excluded) => {
      const clean = excluded.trim();
      if (!clean) return false;
      return targetPath === clean || targetPath.startsWith(clean.endsWith('/') ? clean : `${clean}/`);
    });
  } catch {
    return false;
  }
}
