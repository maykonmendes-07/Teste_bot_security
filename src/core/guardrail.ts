const PROD_PREFIX_REGEX = /^(prod|producao|production)\./i;

function normalizePattern(pattern: string): string {
  return pattern.trim().toLowerCase();
}

export function validateAllowedHostsList(allowedHosts: string[]): void {
  if (!Array.isArray(allowedHosts) || allowedHosts.length === 0) {
    throw new Error(
      'Guardrail de segurança: "allowedHosts" deve conter ao menos um host de homologação explícito.',
    );
  }

  for (const raw of allowedHosts) {
    const pattern = normalizePattern(raw);
    if (!pattern) {
      throw new Error('Guardrail de segurança: "allowedHosts" contém uma entrada vazia.');
    }
    if (pattern === '*' || pattern === '*.*') {
      throw new Error(
        `Guardrail de segurança: wildcard amplo "${raw}" é proibido em "allowedHosts". Especifique domínios de homologação explícitos (ex.: "*.homolog.empresa.com" ou "localhost").`,
      );
    }
  }
}

export function isHostAllowed(hostname: string, allowedHosts: string[]): boolean {
  validateAllowedHostsList(allowedHosts);

  const normalizedHost = hostname.trim().toLowerCase();
  if (!normalizedHost) {
    return false;
  }

  const isProdLooking = PROD_PREFIX_REGEX.test(normalizedHost);

  for (const rawPattern of allowedHosts) {
    const pattern = normalizePattern(rawPattern);

    if (pattern.startsWith('*.')) {
      const suffix = pattern.slice(1); // e.g. ".homolog.empresa.com"
      if (isProdLooking) {
        // Production-looking hostnames can never be matched via wildcard
        continue;
      }
      if (normalizedHost.endsWith(suffix) && normalizedHost.length > suffix.length) {
        return true;
      }
      continue;
    }

    // Exact match
    if (normalizedHost === pattern) {
      if (isProdLooking) {
        // Reject production-looking hostnames unless they explicitly match,
        // wait: plan states "Rejects production-looking hostnames (prod.*, producao.*, production.*) unless explicitly matching an exact hostname (never via wildcard)."
        return true;
      }
      return true;
    }
  }

  return false;
}

export function assertAllowedTarget(targetUrl: string, allowedHosts: string[]): URL {
  validateAllowedHostsList(allowedHosts);

  let parsed: URL;
  try {
    parsed = new URL(targetUrl);
  } catch {
    throw new Error(`Guardrail de segurança: URL alvo inválida "${targetUrl}".`);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(
      `Guardrail de segurança: protocolo "${parsed.protocol}" não permitido. Utilize apenas http: ou https:.`,
    );
  }

  const hostname = parsed.hostname.toLowerCase();

  if (PROD_PREFIX_REGEX.test(hostname)) {
    const hasExactMatch = allowedHosts.some(
      (entry) => normalizePattern(entry) === hostname,
    );
    if (!hasExactMatch) {
      throw new Error(
        `Guardrail de segurança: host "${hostname}" parece ser de produção e não possui correspondência exata em "allowedHosts". Execução abortada.`,
      );
    }
  }

  if (!isHostAllowed(hostname, allowedHosts)) {
    throw new Error(
      `Guardrail de segurança: o host "${hostname}" não está na lista de homologação permitida (${allowedHosts.join(', ')}). Execução abortada.`,
    );
  }

  return parsed;
}
