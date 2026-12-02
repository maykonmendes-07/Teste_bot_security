import { sanitizeHeaders, sanitizeText } from './sanitizer.js';
import type { Finding, TrafficExchangeRecord } from '../types.js';

function normalizeUrlForAnchor(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    parsed.hash = '';
    const cleanPath = parsed.pathname.replace(/\/+$/, '') || '/';
    return `${parsed.origin}${cleanPath}`;
  } catch {
    return rawUrl.trim();
  }
}

/**
 * Registra uma transação HTTP sanitizada em memória (sem segredos/cookies) e retorna seu exchangeId.
 */
export function recordTrafficExchange(
  exchanges: TrafficExchangeRecord[],
  entry: Omit<TrafficExchangeRecord, 'exchangeId' | 'timestamp'>,
  maxEntries: number = 200,
): string {
  const nextIndex = exchanges.length + 1;
  const exchangeId = `ex-${String(nextIndex).padStart(4, '0')}`;
  const record: TrafficExchangeRecord = {
    exchangeId,
    method: (entry.method || 'GET').toUpperCase(),
    url: sanitizeText(entry.url),
    status: entry.status,
    durationMs: entry.durationMs,
    requestHeaders: entry.requestHeaders ? sanitizeHeaders(entry.requestHeaders) : undefined,
    responseHeaders: sanitizeHeaders(entry.responseHeaders),
    bodySnippet: entry.bodySnippet ? sanitizeText(entry.bodySnippet.slice(0, 1200)) : undefined,
    timestamp: new Date().toISOString(),
  };

  if (exchanges.length >= maxEntries) {
    exchanges.shift();
  }
  exchanges.push(record);
  return exchangeId;
}

/**
 * Associa um achado à transação HTTP gravada mais representativa para Evidence Anchoring.
 */
export function findBestExchangeIdForFinding(
  finding: Finding,
  exchanges: TrafficExchangeRecord[],
): string | undefined {
  if (finding.exchangeId) return finding.exchangeId;
  if (!exchanges.length) return undefined;

  const targetNorm = normalizeUrlForAnchor(finding.url);
  const candidates = exchanges.filter((ex) => normalizeUrlForAnchor(ex.url) === targetNorm);
  const pool = candidates.length > 0 ? candidates : [];
  if (pool.length === 0) return undefined;

  const prefers5xx =
    finding.severity === 'CRITICAL' ||
    finding.ruleId?.includes('5XX') ||
    finding.ruleId?.includes('STACK-TRACE') ||
    finding.ruleId?.includes('DB-PARSER');

  if (prefers5xx) {
    const errEx = pool.find((ex) => ex.status >= 500);
    if (errEx) return errEx.exchangeId;
  }

  const okEx = pool.find((ex) => ex.status >= 200 && ex.status < 400);
  return (okEx ?? pool[0]).exchangeId;
}
