import { createAuthenticatedContext, resolveAuthProfile } from '../../core/auth.js';
import { sanitizeText } from '../../core/sanitizer.js';
import { buildFinding } from '../botUtils.js';
import { looksLikeLoginScreen, SESSION_COOKIE_NAME_REGEX, type SecurityRuleContext } from './types.js';

export async function runA07AuthSessionRules(ruleCtx: SecurityRuleContext): Promise<void> {
  const { ctx, findings, notes } = ruleCtx;
  const { config, browser, sharedState } = ctx;

  if (!config.auth?.enabled || config.auth.profiles.length === 0) {
    notes.push('A07 Sessão/Autenticação: autenticação não habilitada na configuração.');
    return;
  }

  // 1. Cookie HttpOnly and SameSite Audit
  const primaryContext = await createAuthenticatedContext(browser, config, undefined, {
    cache: sharedState.authStateCache,
  });
  try {
    const cookies = await primaryContext.cookies();
    for (const cookie of cookies) {
      const isSessionCookie = SESSION_COOKIE_NAME_REGEX.test(cookie.name);
      if (!cookie.httpOnly) {
        findings.push(
          buildFinding({
            bot: 'security',
            category: 'Sessão e Cookies',
            owasp2025: 'A07:2025',
            ruleId: 'SEC-A07-COOKIE-NO-HTTPONLY',
            severity: isSessionCookie ? 'HIGH' : 'MEDIUM',
            title: 'O dado de sessão do usuário pode ser lido por scripts na página',
            technicalTitle: `Cookie "${cookie.name}" sem flag HttpOnly`,
            description:
              'A chave que identifica o usuário logado fica visível para scripts rodando no navegador, facilitando o roubo da sessão caso haja alguma falha na tela.',
            technicalDetails: `Cookie "${cookie.name}" (domain=${cookie.domain}) está com httpOnly=false.`,
            attackerImpact:
              'Se um atacante conseguir executar qualquer JavaScript malicioso na página (ou via extensão comprometida), ele lê esse cookie e assume a conta do usuário sem precisar da senha.',
            url: config.baseUrl,
            recommendation:
              'Ativar a proteção HttpOnly nos cookies de sessão e login para que scripts não consigam lê-los.',
            evidence: {
              cookieName: cookie.name,
              domain: cookie.domain,
              httpOnly: cookie.httpOnly,
              secure: cookie.secure,
              sameSite: cookie.sameSite,
            },
          }),
        );
      }

      if (cookie.sameSite === 'None' && !cookie.secure) {
        findings.push(
          buildFinding({
            bot: 'security',
            category: 'Sessão e Cookies',
            owasp2025: 'A07:2025',
            ruleId: 'SEC-A07-COOKIE-SAMESITE-NONE',
            severity: 'MEDIUM',
            title: 'Configuração insegura no compartilhamento do cookie de sessão',
            technicalTitle: `Cookie "${cookie.name}" usa SameSite=None sem Secure`,
            description:
              'O cookie está liberado para envio entre sites diferentes sem exigir conexão criptografada.',
            technicalDetails: `Cookie "${cookie.name}" combina sameSite="${cookie.sameSite}" com secure=${cookie.secure}.`,
            attackerImpact:
              'Outros sites podem disparar ações automáticas usando a sessão do usuário enquanto o tráfego não estiver restrito a HTTPS.',
            url: config.baseUrl,
            recommendation:
              'Usar SameSite=Lax ou Strict (ou exigir Secure=true se precisar de SameSite=None).',
            evidence: { cookieName: cookie.name, sameSite: cookie.sameSite, secure: cookie.secure },
          }),
        );
      }
    }
  } finally {
    await primaryContext.close().catch(() => undefined);
  }

  // 2. Session Fixation Check (fresh uncached context comparing pre-login vs post-login cookies)
  const fixationProfile = resolveAuthProfile(config);
  if (fixationProfile) {
    const freshCtx = await browser.newContext({ ignoreHTTPSErrors: true });
    const page = await freshCtx.newPage();
    const loginUrl = new URL(config.auth.loginPath, config.baseUrl).toString();
    try {
      await page.goto(loginUrl, { waitUntil: 'domcontentloaded', timeout: 12000 });
      const preCookies = await freshCtx.cookies();
      const preSessionCookies = preCookies.filter(
        (c) => SESSION_COOKIE_NAME_REGEX.test(c.name) && c.value.length > 0,
      );

      if (preSessionCookies.length > 0) {
        await page.locator(config.auth.usernameSelector).first().fill(fixationProfile.username, { timeout: 5000 });
        await page.locator(config.auth.passwordSelector).first().fill(fixationProfile.password, { timeout: 5000 });
        await Promise.all([
          page.waitForNavigation({ waitUntil: 'domcontentloaded', timeout: 8000 }).catch(() => undefined),
          page.locator(config.auth.submitSelector).first().click({ timeout: 5000 }),
        ]);

        const postCookies = await freshCtx.cookies();
        const fixedNames: string[] = [];
        for (const pre of preSessionCookies) {
          const match = postCookies.find((p) => p.name === pre.name && p.value === pre.value);
          if (match) {
            fixedNames.push(pre.name);
          }
        }

        if (fixedNames.length > 0) {
          findings.push(
            buildFinding({
              bot: 'security',
              category: 'Autenticação e Sessão',
              owasp2025: 'A07:2025',
              ruleId: 'SEC-A07-SESSION-FIXATION',
              severity: 'HIGH',
              title: 'O sistema reutilizou o mesmo código de sessão após o usuário fazer login',
              technicalTitle: `Possível Session Fixation: cookie(s) ${fixedNames.join(', ')} não foram regenerados no login`,
              description:
                'Antes mesmo de digitar a senha, o servidor entregou um identificador de sessão que continuou idêntico depois que o usuário se autenticou.',
              technicalDetails: `Cookie(s) [${fixedNames.join(', ')}] mantiveram valor idêntico antes e após POST de login em ${loginUrl}.`,
              attackerImpact:
                'Se um invasor conseguir fixar um código de sessão conhecido antes do login da vítima, ele passa a ter acesso à conta assim que ela entrar.',
              url: loginUrl,
              recommendation:
                'Gerar um novo ID de sessão no servidor toda vez que um login for concluído com sucesso.',
              evidence: { reusedCookieNames: fixedNames },
            }),
          );
        }
      }
    } catch {
      // ignore if custom login flow didn't match standard selectors
    } finally {
      await page.close().catch(() => undefined);
      await freshCtx.close().catch(() => undefined);
    }
  }

  // 3. Post-Logout Session Invalidation Check (when logoutPath + protectedRoutes are configured)
  const logoutPath = config.auth.logoutPath?.trim();
  const protectedRule = config.bots.security.protectedRoutes[0];
  if (logoutPath && protectedRule) {
    const targetRole = protectedRule.allowedRoles?.[0];
    const logoutCtx = await createAuthenticatedContext(browser, config, targetRole, { fresh: true });
    try {
      const preLogoutCookies = await logoutCtx.cookies();
      if (preLogoutCookies.length > 0) {
        const oldCookieHeader = preLogoutCookies.map((c) => `${c.name}=${c.value}`).join('; ');
        const logoutUrl = new URL(logoutPath, config.baseUrl).toString();
        const protectedUrl = new URL(protectedRule.path, config.baseUrl).toString();

        // Execute logout in the authenticated context
        const logoutRes = await logoutCtx.request.get(logoutUrl, { timeout: 8000 });
        if (logoutRes.status() === 405) {
          await logoutCtx.request.post(logoutUrl, { timeout: 8000 }).catch(() => undefined);
        }

        // Probe protected route in a clean context carrying ONLY the captured pre-logout Cookie header
        const replayRes = await browser.newContext({ ignoreHTTPSErrors: true });
        try {
          const checkRes = await replayRes.request.get(protectedUrl, {
            headers: { Cookie: oldCookieHeader },
            timeout: 8000,
          });
          const status = checkRes.status();
          const bodyText = sanitizeText((await checkRes.text().catch(() => '')).slice(0, 600));
          const finalUrl = checkRes.url();

          const redirectedToLogin = looksLikeLoginScreen(finalUrl, bodyText, config.auth.loginPath);
          const deniedByIndicator = (
            protectedRule.deniedContentIndicators ?? ['acesso negado', 'forbidden', 'não autorizado']
          ).some((ind) => bodyText.toLowerCase().includes(ind.toLowerCase()));

          if (status >= 200 && status < 300 && !redirectedToLogin && !deniedByIndicator) {
            findings.push(
              buildFinding({
                bot: 'security',
                category: 'Encerramento de Sessão',
                owasp2025: 'A07:2025',
                ruleId: 'SEC-A07-LOGOUT-NOT-INVALIDATED',
                severity: 'HIGH',
                title: 'Mesmo após clicar em Sair (logout), o cookie antigo continuou dando acesso ao sistema',
                technicalTitle: `Sessão não invalidada no servidor após logout (${logoutPath} -> HTTP ${status} em ${protectedRule.path})`,
                description:
                  'Quando o usuário faz logout, o navegador apaga o cookie da tela, mas o servidor continua aceitando aquela chave antiga se ela for reapresentada.',
                technicalDetails: `Após chamar ${logoutUrl}, replay da rota ${protectedUrl} com o Cookie anterior retornou HTTP ${status}.`,
                attackerImpact:
                  'Se alguém copiou o token ou cookie antes de o usuário clicar em Sair (por exemplo, em um computador compartilhado), continua entrando normalmente na conta mesmo depois do logout.',
                url: logoutUrl,
                recommendation:
                  'Invalidar/revogar o token ou registro da sessão no servidor durante o logout, além de limpar o cookie no navegador.',
                steps: [
                  'Fazer login e capturar o cookie de sessão',
                  `Acessar ${logoutUrl} para encerrar a sessão`,
                  `Reenviar requisição para ${protectedUrl} usando o cookie antigo`,
                ],
                evidence: {
                  logoutPath,
                  testedProtectedPath: protectedRule.path,
                  replayStatus: status,
                },
              }),
            );
          }
        } finally {
          await replayRes.close().catch(() => undefined);
        }
      }
    } catch {
      // ignore unreachable logout endpoint
    } finally {
      await logoutCtx.close().catch(() => undefined);
    }
  }
}
