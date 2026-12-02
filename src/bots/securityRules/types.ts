import type { BotExecutionContext, Finding } from '../../types.js';

export const SESSION_COOKIE_NAME_REGEX =
  /(session|sess|sid|auth|token|jwt|jsessionid|phpsessid|connect\.sid)/i;

export interface SecurityRuleContext {
  ctx: BotExecutionContext;
  baseUrlObj: URL;
  isHttps: boolean;
  isLocalhost: boolean;
  findings: Finding[];
  notes: string[];
}

export function looksLikeLoginScreen(url: string, bodyText: string, loginPath?: string): boolean {
  if (loginPath && url.toLowerCase().includes(loginPath.toLowerCase())) {
    return true;
  }
  const lower = bodyText.toLowerCase();
  return lower.includes('type="password"') || (lower.includes('login') && lower.includes('senha'));
}
