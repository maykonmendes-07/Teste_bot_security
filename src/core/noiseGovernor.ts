import type { NoiseGovernorHandle, TrafficPolicyConfig } from '../types.js';

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    timer.unref?.();
  });
}

/**
 * Controla cadência, jitter, orçamento máximo de requisições e backoff em 429/503
 * para proteger ambientes de homologação sensíveis.
 * Sem `trafficPolicy` explícito, não adiciona atrasos artificiais (exceto se receber 429/503).
 */
export function createNoiseGovernor(policy?: TrafficPolicyConfig): NoiseGovernorHandle {
  const maxRps =
    policy?.maxRequestsPerSecond && policy.maxRequestsPerSecond > 0
      ? policy.maxRequestsPerSecond
      : undefined;
  const minIntervalMs = maxRps ? Math.ceil(1000 / maxRps) : 0;
  const jitterMs = policy?.jitterMs && policy.jitterMs > 0 ? Math.min(2000, policy.jitterMs) : 0;
  const backoffEnabled = policy?.backoffOn429Or503 ?? true;
  const maxTotal =
    policy?.maxTotalRequestsPerRun && policy.maxTotalRequestsPerRun > 0
      ? policy.maxTotalRequestsPerRun
      : undefined;

  let totalRequests = 0;
  let backoffHits = 0;
  let currentBackoffMs = 0;
  let lastRequestAt = 0;

  return {
    async beforeRequest(signal?: AbortSignal): Promise<void> {
      if (signal?.aborted) {
        throw new Error('Execução cancelada pelo operador.');
      }

      if (maxTotal !== undefined && totalRequests >= maxTotal) {
        throw new Error(
          `Limite máximo de requisições da política de tráfego atingido (${maxTotal}).`,
        );
      }

      let waitMs = 0;
      if (minIntervalMs > 0 && lastRequestAt > 0) {
        const elapsed = Date.now() - lastRequestAt;
        if (elapsed < minIntervalMs) {
          waitMs = Math.max(waitMs, minIntervalMs - elapsed);
        }
      }
      if (currentBackoffMs > 0) {
        waitMs = Math.max(waitMs, currentBackoffMs);
      }
      if (jitterMs > 0) {
        waitMs += Math.floor(Math.random() * jitterMs);
      }

      if (waitMs > 0) {
        await sleep(waitMs);
        if (signal?.aborted) {
          throw new Error('Execução cancelada pelo operador.');
        }
      }

      lastRequestAt = Date.now();
      totalRequests++;
    },

    recordResponseStatus(status: number): void {
      if (!backoffEnabled) return;
      if (status === 429 || status === 503) {
        backoffHits++;
        currentBackoffMs = currentBackoffMs === 0 ? 200 : Math.min(2000, currentBackoffMs * 2);
      } else if (status >= 200 && status < 400 && currentBackoffMs > 0) {
        currentBackoffMs = currentBackoffMs <= 100 ? 0 : Math.floor(currentBackoffMs / 2);
      }
    },

    getStats() {
      return {
        totalRequests,
        backoffHits,
        currentBackoffMs,
      };
    },
  };
}
