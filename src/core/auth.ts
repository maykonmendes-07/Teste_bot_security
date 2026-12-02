import type { Browser, BrowserContext } from 'playwright';
import type { AuthProfile, TargetConfig } from '../types.js';

export type AuthStateCache = Map<string, Awaited<ReturnType<BrowserContext['storageState']>>>;

export function resolveAuthProfile(config: TargetConfig, roleName?: string): AuthProfile | undefined {
  if (!config.auth?.enabled || !config.auth.profiles.length) {
    return undefined;
  }

  if (roleName) {
    return config.auth.profiles.find(
      (profile) => profile.role.toLowerCase() === roleName.toLowerCase(),
    );
  }

  return config.auth.profiles[0];
}

export async function createAuthenticatedContext(
  browser: Browser,
  config: TargetConfig,
  roleName?: string,
  options?: { cache?: AuthStateCache; fresh?: boolean },
): Promise<BrowserContext> {
  const profile = resolveAuthProfile(config, roleName);
  if (!profile || !config.auth?.enabled) {
    return browser.newContext({
      viewport: { width: 1366, height: 768 },
      ignoreHTTPSErrors: true,
    });
  }

  const cacheKey = `${config.baseUrl}::${profile.role.toLowerCase()}`;
  const cachedState = !options?.fresh ? options?.cache?.get(cacheKey) : undefined;
  if (cachedState) {
    return browser.newContext({
      viewport: { width: 1366, height: 768 },
      ignoreHTTPSErrors: true,
      storageState: cachedState,
    });
  }

  const context = await browser.newContext({
    viewport: { width: 1366, height: 768 },
    ignoreHTTPSErrors: true,
  });

  const page = await context.newPage();
  const loginUrl = new URL(config.auth.loginPath, config.baseUrl).toString();

  try {
    await page.goto(loginUrl, { waitUntil: 'domcontentloaded', timeout: 15000 });
    await page.locator(config.auth.usernameSelector).first().fill(profile.username, { timeout: 5000 });
    await page.locator(config.auth.passwordSelector).first().fill(profile.password, { timeout: 5000 });

    await Promise.all([
      page
        .waitForNavigation({ waitUntil: 'domcontentloaded', timeout: 8000 })
        .catch(() => undefined),
      page.locator(config.auth.submitSelector).first().click({ timeout: 5000 }),
    ]);

    if (config.auth.successUrlIncludes) {
      await page
        .waitForURL((url) => url.toString().includes(config.auth!.successUrlIncludes!), {
          timeout: 5000,
        })
        .catch(() => undefined);
    } else {
      await page.waitForLoadState('networkidle', { timeout: 4000 }).catch(() => undefined);
    }
  } finally {
    await page.close().catch(() => undefined);
  }

  if (options?.cache && !options?.fresh) {
    try {
      const state = await context.storageState();
      options.cache.set(cacheKey, state);
    } catch {
      // ignore cache save failure
    }
  }

  return context;
}
