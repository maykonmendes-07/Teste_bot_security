const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
  'proxy-authorization',
]);

export function sanitizeText(input: string): string {
  if (!input) {
    return input;
  }

  let output = input;

  // Redact Bearer and Basic auth tokens
  output = output.replace(/Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, 'Bearer [REDACTED]');
  output = output.replace(/Basic\s+[A-Za-z0-9+/=]{6,}/gi, 'Basic [REDACTED]');

  // Redact JWT-like strings (eyJ...)
  output = output.replace(/\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b/g, '[REDACTED_JWT]');

  // Redact password/senha/token query parameters or key=value pairs
  output = output.replace(
    /([?&](?:password|passwd|pwd|senha|token|access_token|refresh_token|id_token|secret|client_secret|api_key|apikey)=)([^&\s]+)/gi,
    '$1[REDACTED]',
  );

  // Redact JSON-like password/senha fields
  output = output.replace(
    /("(?:password|passwd|pwd|senha|token|access_token|refresh_token|id_token|secret|client_secret)"\s*:\s*")([^"]*)(")/gi,
    '$1[REDACTED]$3',
  );

  return output;
}

export function sanitizeHeaders(headers: Record<string, string>): Record<string, string> {
  const sanitized: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (SENSITIVE_HEADER_NAMES.has(key.toLowerCase())) {
      sanitized[key] = '[REDACTED]';
    } else {
      sanitized[key] = sanitizeText(value);
    }
  }
  return sanitized;
}

function sanitizeValue(value: unknown, keyHint?: string): unknown {
  if (keyHint && SENSITIVE_HEADER_NAMES.has(keyHint.toLowerCase())) {
    return '[REDACTED]';
  }
  if (
    keyHint &&
    /^(password|passwd|pwd|senha|secret|client_secret|clientSecret|token|access_token|accessToken|refresh_token|refreshToken|id_token|idToken|apiKey|api_key)$/i.test(
      keyHint,
    )
  ) {
    return '[REDACTED]';
  }

  if (typeof value === 'string') {
    return sanitizeText(value);
  }

  if (Array.isArray(value)) {
    return value.map((item) => sanitizeValue(item));
  }

  if (value !== null && typeof value === 'object') {
    const result: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (k.toLowerCase() === 'headers' && v !== null && typeof v === 'object' && !Array.isArray(v)) {
        const stringHeaders: Record<string, string> = {};
        for (const [hk, hv] of Object.entries(v as Record<string, unknown>)) {
          stringHeaders[hk] = typeof hv === 'string' ? hv : String(hv);
        }
        result[k] = sanitizeHeaders(stringHeaders);
      } else {
        result[k] = sanitizeValue(v, k);
      }
    }
    return result;
  }

  return value;
}

export function sanitizeEvidence(evidence: Record<string, unknown>): Record<string, unknown> {
  return sanitizeValue(evidence) as Record<string, unknown>;
}
