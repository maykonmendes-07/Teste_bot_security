import type { BotExecutionContext, BotRunResult, Finding } from '../types.js';
import { runA01AccessControlRules } from './securityRules/a01AccessControl.js';
import { runA02MisconfigurationRules } from './securityRules/a02Misconfiguration.js';
import { runA03A08SupplyChainIntegrityRules } from './securityRules/a03a08SupplyChainIntegrity.js';
import { runA04CryptoRules } from './securityRules/a04Crypto.js';
import { runA05InjectionHygieneRules } from './securityRules/a05InjectionHygiene.js';
import { runA06InsecureDesignRules } from './securityRules/a06InsecureDesign.js';
import { runA07AuthSessionRules } from './securityRules/a07AuthSession.js';
import { runA09LoggingAlertingRules } from './securityRules/a09LoggingAlerting.js';
import { runA10ExceptionalConditionsRules } from './securityRules/a10ExceptionalConditions.js';
import { runDomAndLeakageRules } from './securityRules/domAndLeakageRules.js';
import type { SecurityRuleContext } from './securityRules/types.js';

export async function runSecurityBot(ctx: BotExecutionContext): Promise<BotRunResult> {
  const startedAt = Date.now();
  const findings: Finding[] = [];
  const notes: string[] = [];
  const baseUrlObj = new URL(ctx.config.baseUrl);
  const isHttps = baseUrlObj.protocol === 'https:';
  const isLocalhost = baseUrlObj.hostname === 'localhost' || baseUrlObj.hostname === '127.0.0.1';

  const ruleCtx: SecurityRuleContext = {
    ctx,
    baseUrlObj,
    isHttps,
    isLocalhost,
    findings,
    notes,
  };

  await runA02MisconfigurationRules(ruleCtx);
  await runA01AccessControlRules(ruleCtx);
  await runA04CryptoRules(ruleCtx);
  await runA07AuthSessionRules(ruleCtx);
  await runA03A08SupplyChainIntegrityRules(ruleCtx);
  await runA05InjectionHygieneRules(ruleCtx);
  await runA06InsecureDesignRules(ruleCtx);
  await runA09LoggingAlertingRules(ruleCtx);
  await runA10ExceptionalConditionsRules(ruleCtx);
  await runDomAndLeakageRules(ruleCtx);

  notes.push(
    `SiteKnowledgeGraph: ${ctx.sharedState.siteGraph.pages.length} página(s), ${ctx.sharedState.siteGraph.apiEndpoints.length} API(s), ${ctx.sharedState.siteGraph.forms.length} formulário(s)`,
  );

  return {
    bot: 'security',
    status: 'completed',
    durationMs: Date.now() - startedAt,
    findings,
    notes,
  };
}
