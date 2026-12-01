import type { Page } from 'playwright';
import { createAuthenticatedContext } from '../core/auth.js';
import { sanitizeHeaders, sanitizeText } from '../core/sanitizer.js';
import type { BotExecutionContext, BotRunResult, Finding } from '../types.js';
import { buildFinding, captureScreenshot, isDestructiveText, isRouteExcluded } from './botUtils.js';

const BENIGN_BOUNDARY_VALUES = {
  empty: '',
  whitespace: '     ',
  longText: `[BOT-QA] ${'A'.repeat(350)}`,
  emojiText: '[BOT-QA] Teste 😀🔥🚀🎉👍💻🇧🇷👨‍👩‍👧‍👦',
  accentSymbols: '[BOT-QA] João Ação Çãõ — R$ 1.250,00 (100%)',
  negativeNumber: '-999999',
  invalidEmail: 'usuario-invalido',
  invalidDate: '9999-13-45',
  validText: '[BOT-QA] Teste Automatizado',
  validEmail: 'bot.qa@homolog.local',
  validNumber: '25',
  validDate: '2026-11-30',
};

interface ScenarioListeners {
  errors: Array<{ kind: 'pageerror' | 'console' | '5xx'; message: string; url: string; bodySnippet?: string; status?: number }>;
  detach: () => void;
}

function attachScenarioListeners(
  page: Page,
  baseOrigin: string,
  sharedResponses: BotExecutionContext['sharedState']['capturedResponses'],
): ScenarioListeners {
  const errors: ScenarioListeners['errors'] = [];

  const onPageError = (err: Error) => {
    errors.push({ kind: 'pageerror', message: err.message, url: page.url() });
  };

  const onConsole = (msg: { type: () => string; text: () => string }) => {
    if (msg.type() === 'error') {
      const text = msg.text();
      if (!text.includes('status of 500')) {
        errors.push({ kind: 'console', message: text, url: page.url() });
      }
    }
  };

  const onResponse = async (response: import('playwright').Response) => {
    const resUrl = response.url();
    const status = response.status();
    let resOrigin = '';
    try {
      resOrigin = new URL(resUrl).origin;
    } catch {
      return;
    }
    if (resOrigin !== baseOrigin) return;

    let bodySnippet: string | undefined;
    const ct = response.headers()['content-type'] ?? '';
    if (status >= 500 || ct.includes('text/html') || ct.includes('application/json')) {
      try {
        bodySnippet = sanitizeText((await response.text()).slice(0, 2000));
      } catch {
        // ignore
      }
    }

    sharedResponses.push({
      url: resUrl,
      status,
      headers: sanitizeHeaders(response.headers()),
      bodySnippet,
      isDocument: response.request().resourceType() === 'document',
    });

    if (status >= 500) {
      errors.push({
        kind: '5xx',
        message: `HTTP ${status} em ${resUrl}`,
        url: resUrl,
        status,
        bodySnippet,
      });
    }
  };

  page.on('pageerror', onPageError);
  page.on('console', onConsole);
  page.on('response', onResponse);

  return {
    errors,
    detach: () => {
      page.off('pageerror', onPageError);
      page.off('console', onConsole);
      page.off('response', onResponse);
    },
  };
}

async function isPageBlank(page: Page): Promise<boolean> {
  try {
    const textLen = await page.evaluate(() => (document.body?.innerText || '').trim().length);
    return textLen === 0;
  } catch {
    return false;
  }
}

async function fillFormInputs(
  page: Page,
  formIndex: number,
  mode: 'empty' | 'emoji' | 'longText' | 'boundary' | 'valid',
): Promise<boolean> {
  return page.evaluate(
    ({ idx, fillMode, values }) => {
      const forms = Array.from(document.querySelectorAll('form'));
      const form = forms[idx];
      if (!form) return false;

      const inputs = Array.from(form.querySelectorAll('input, textarea, select')) as Array<
        HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement
      >;

      let touched = false;
      for (const el of inputs) {
        if ((el as HTMLInputElement).disabled || (el as HTMLInputElement).readOnly) continue;
        const tag = el.tagName.toLowerCase();
        const type = tag === 'input' ? ((el as HTMLInputElement).type || 'text').toLowerCase() : tag;

        if (['hidden', 'submit', 'button', 'reset', 'file'].includes(type)) continue;

        if (tag === 'select') {
          const selectEl = el as HTMLSelectElement;
          if (selectEl.options.length > 0) {
            selectEl.selectedIndex = fillMode === 'empty' ? 0 : Math.min(1, selectEl.options.length - 1);
            selectEl.dispatchEvent(new Event('change', { bubbles: true }));
            touched = true;
          }
          continue;
        }

        if (type === 'checkbox' || type === 'radio') {
          (el as HTMLInputElement).checked = fillMode !== 'empty';
          el.dispatchEvent(new Event('change', { bubbles: true }));
          touched = true;
          continue;
        }

        let nextVal = '';
        if (fillMode === 'empty') {
          nextVal = '';
        } else if (fillMode === 'emoji') {
          if (type === 'email') nextVal = values.validEmail;
          else if (type === 'number') nextVal = values.validNumber;
          else if (type === 'date') nextVal = values.validDate;
          else nextVal = values.emojiText;
        } else if (fillMode === 'longText') {
          if (type === 'email') nextVal = values.validEmail;
          else if (type === 'number') nextVal = values.validNumber;
          else if (type === 'date') nextVal = values.validDate;
          else nextVal = values.longText;
        } else if (fillMode === 'boundary') {
          if (type === 'email') nextVal = values.invalidEmail;
          else if (type === 'number') nextVal = values.negativeNumber;
          else if (type === 'date') nextVal = values.invalidDate;
          else nextVal = values.whitespace;
        } else {
          if (type === 'email') nextVal = values.validEmail;
          else if (type === 'number') nextVal = values.validNumber;
          else if (type === 'date') nextVal = values.validDate;
          else nextVal = values.validText;
        }

        el.value = nextVal;
        el.dispatchEvent(new Event('input', { bubbles: true }));
        el.dispatchEvent(new Event('change', { bubbles: true }));
        touched = true;
      }

      return touched;
    },
    { idx: formIndex, fillMode: mode, values: BENIGN_BOUNDARY_VALUES },
  );
}

async function getSafeSubmitLocator(page: Page, formIndex: number, denyKeywords: string[]) {
  const form = page.locator('form').nth(formIndex);
  const submitCandidates = form.locator('button[type="submit"], input[type="submit"], button:not([type])');
  const count = await submitCandidates.count();

  for (let i = 0; i < count; i++) {
    const candidate = submitCandidates.nth(i);
    if (!(await candidate.isVisible().catch(() => false))) continue;
    const label =
      (await candidate.innerText().catch(() => '')) ||
      (await candidate.getAttribute('value').catch(() => '')) ||
      '';
    if (!isDestructiveText(label, denyKeywords)) {
      return { locator: candidate, label: label.trim() || 'submit' };
    }
  }
  return null;
}

export async function runChaosBot(ctx: BotExecutionContext): Promise<BotRunResult> {
  const startedAt = Date.now();
  const findings: Finding[] = [];
  const notes: string[] = [];
  const { config, browser, screenshotsDir, sharedState } = ctx;
  const chaosConfig = config.bots.chaos;
  const baseOrigin = new URL(config.baseUrl).origin;

  const candidateUrls = Array.from(
    new Set([
      ...sharedState.discoveredUrls,
      ...config.routes.map((r) => new URL(r, config.baseUrl).toString()),
    ]),
  ).filter((u) => !isRouteExcluded(u, config.excludeRoutes));

  const context = await createAuthenticatedContext(browser, config);

  try {
    let formsTested = 0;
    let totalClicksPerformed = 0;
    let standaloneTested = 0;

    for (const targetUrl of candidateUrls) {
      if (formsTested >= chaosConfig.maxForms && totalClicksPerformed >= chaosConfig.maxRandomClicks) {
        break;
      }

      const page = await context.newPage();
      try {
        await page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 15000 });
        await page.waitForLoadState('networkidle', { timeout: 3000 }).catch(() => undefined);

        const formCount = await page.locator('form').count();

        // 1. Form Chaos Scenarios (only benign QA boundary inputs)
        for (let fIdx = 0; fIdx < formCount && formsTested < chaosConfig.maxForms; fIdx++) {
          const submitInfo = await getSafeSubmitLocator(page, fIdx, chaosConfig.destructiveDenyKeywords);
          if (!submitInfo) {
            continue;
          }

          formsTested++;

          const scenarios: Array<{
            name: string;
            plainLabel: string;
            mode: 'empty' | 'emoji' | 'longText' | 'boundary' | 'valid';
            doubleClick?: boolean;
          }> = [
            {
              name: 'Envio de formulário com campos vazios',
              plainLabel: 'Enviar o formulário vazio',
              mode: 'empty',
            },
            {
              name: 'Envio de formulário com emoticons e caracteres especiais',
              plainLabel: 'Enviar o formulário com emoticons',
              mode: 'emoji',
            },
            {
              name: 'Envio de formulário com texto muito longo (350+ caracteres)',
              plainLabel: 'Enviar o formulário com texto muito longo',
              mode: 'longText',
            },
            {
              name: 'Envio de formulário com valores extremos/borda (espaços, número negativo, e-mail inválido)',
              plainLabel: 'Preencher o formulário com valores extremos ou inválidos',
              mode: 'boundary',
            },
            {
              name: 'Duplo clique rápido no botão de envio',
              plainLabel: 'Clicar duas vezes rápido no botão de enviar',
              mode: 'valid',
              doubleClick: true,
            },
          ];

          for (const scenario of scenarios) {
            await page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 12000 });
            const listeners = attachScenarioListeners(page, baseOrigin, sharedState.capturedResponses);

            try {
              const filled = await fillFormInputs(page, fIdx, scenario.mode);
              if (!filled && scenario.mode !== 'empty') {
                continue;
              }

              const submitBtn = await getSafeSubmitLocator(page, fIdx, chaosConfig.destructiveDenyKeywords);
              if (!submitBtn) continue;

              if (scenario.doubleClick) {
                await submitBtn.locator.click({ timeout: 5000 }).catch(() => undefined);
                await page.waitForTimeout(50);
                await submitBtn.locator.click({ timeout: 2000 }).catch(() => undefined);
              } else {
                await Promise.all([
                  page.waitForNavigation({ waitUntil: 'domcontentloaded', timeout: 4000 }).catch(() => undefined),
                  submitBtn.locator.click({ timeout: 5000 }),
                ]);
              }

              await page.waitForLoadState('networkidle', { timeout: 2500 }).catch(() => undefined);

              const blank = await isPageBlank(page);
              if (listeners.errors.length > 0 || blank) {
                const screenshotPath = await captureScreenshot(
                  page,
                  screenshotsDir,
                  `chaos-form-${scenario.mode}`,
                );

                for (const err of listeners.errors) {
                  findings.push(
                    buildFinding({
                      bot: 'chaos',
                      category: 'Formulários',
                      severity: err.kind === '5xx' ? 'CRITICAL' : err.kind === 'pageerror' ? 'HIGH' : 'MEDIUM',
                      title:
                        err.kind === '5xx'
                          ? `${scenario.plainLabel} causou uma falha grave no servidor`
                          : `${scenario.plainLabel} causou um erro na tela`,
                      technicalTitle: `${scenario.name} -> ${err.kind === '5xx' ? 'HTTP 5xx' : err.kind}`,
                      description:
                        err.kind === '5xx'
                          ? `Quando um usuário tenta "${scenario.plainLabel.toLowerCase()}" nesta tela, o sistema trava com erro interno em vez de mostrar um aviso educado pedindo correção.`
                          : `Quando um usuário tenta "${scenario.plainLabel.toLowerCase()}", ocorre um erro interno no navegador.`,
                      technicalDetails: err.message,
                      url: targetUrl,
                      recommendation:
                        'Mostrar uma mensagem clara de validação para o usuário (ex.: "Preencha o campo obrigatório") e impedir múltiplos envios simultâneos no botão.',
                      steps: [
                        `Acessar ${targetUrl}`,
                        `Executar cenário "${scenario.plainLabel}" no formulário #${fIdx + 1}`,
                        `Acionar botão "${submitBtn.label}"`,
                      ],
                      evidence: {
                        scenario: scenario.name,
                        kind: err.kind,
                        message: err.message,
                        bodySnippet: err.bodySnippet?.slice(0, 600),
                      },
                      screenshot: screenshotPath,
                    }),
                  );
                }

                if (blank) {
                  findings.push(
                    buildFinding({
                      bot: 'chaos',
                      category: 'Tela Quebrada',
                      severity: 'HIGH',
                      title: 'A tela ficou totalmente em branco após o envio do formulário',
                      technicalTitle: `Renderização vazia (innerText.length === 0) após ${scenario.name}`,
                      description: `Depois de "${scenario.plainLabel.toLowerCase()}", a página parou de exibir qualquer conteúdo para o usuário.`,
                      url: targetUrl,
                      recommendation: 'Garantir uma tela de aviso amigável caso ocorra falha no envio do formulário.',
                      steps: [`Acessar ${targetUrl}`, `Executar "${scenario.plainLabel}"`],
                      screenshot: screenshotPath,
                    }),
                  );
                }
              }
            } finally {
              listeners.detach();
            }
          }
        }

        // 2. Navigation Resilience (reload / back / forward)
        {
          const listeners = attachScenarioListeners(page, baseOrigin, sharedState.capturedResponses);
          try {
            await page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 12000 });
            await page.reload({ waitUntil: 'domcontentloaded', timeout: 10000 }).catch(() => undefined);
            await page.goBack({ waitUntil: 'domcontentloaded', timeout: 5000 }).catch(() => undefined);
            await page.goForward({ waitUntil: 'domcontentloaded', timeout: 5000 }).catch(() => undefined);

            if (listeners.errors.length > 0) {
              const screenshotPath = await captureScreenshot(page, screenshotsDir, 'chaos-navigation');
              for (const err of listeners.errors) {
                findings.push(
                  buildFinding({
                    bot: 'chaos',
                    category: 'Navegação (F5 / Voltar)',
                    severity: err.kind === '5xx' ? 'HIGH' : 'MEDIUM',
                    title: 'Atualizar a página (F5) ou clicar em Voltar causou um erro',
                    technicalTitle: `Erro durante reload() / goBack() / goForward() (${err.kind})`,
                    description:
                      'Quando o usuário recarrega esta tela ou usa os botões Voltar/Avançar do navegador, a página registra um erro.',
                    technicalDetails: err.message,
                    url: targetUrl,
                    recommendation: 'Garantir que a página carregue seus dados normalmente mesmo após o usuário apertar F5 ou voltar.',
                    steps: [`Acessar ${targetUrl}`, 'Executar reload(), goBack() e goForward()'],
                    evidence: { kind: err.kind, message: err.message },
                    screenshot: screenshotPath,
                  }),
                );
              }
            }
          } finally {
            listeners.detach();
          }
        }

        // 3. Safe Exploratory Clicks (skipping destructive buttons)
        if (totalClicksPerformed < chaosConfig.maxRandomClicks) {
          await page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 12000 });
          const buttons = page.locator('button, [role="button"]');
          const btnCount = await buttons.count();

          for (let i = 0; i < btnCount && totalClicksPerformed < chaosConfig.maxRandomClicks; i++) {
            const btn = buttons.nth(i);
            const visible = await btn.isVisible().catch(() => false);
            const disabled = await btn.isDisabled().catch(() => true);
            if (!visible || disabled) continue;

            const label = ((await btn.innerText().catch(() => '')) || '').trim();
            if (isDestructiveText(label, chaosConfig.destructiveDenyKeywords)) {
              notes.push(`Botão destrutivo ignorado com segurança: "${label}" em ${targetUrl}`);
              continue;
            }

            // Skip submit buttons already covered by form chaos
            const typeAttr = (await btn.getAttribute('type').catch(() => '')) || '';
            if (typeAttr.toLowerCase() === 'submit') continue;

            totalClicksPerformed++;
            const listeners = attachScenarioListeners(page, baseOrigin, sharedState.capturedResponses);
            try {
              await btn.click({ timeout: 4000 }).catch(() => undefined);
              await page.waitForTimeout(250);
              const blank = await isPageBlank(page);

              if (listeners.errors.length > 0 || blank) {
                const screenshotPath = await captureScreenshot(page, screenshotsDir, 'chaos-click');
                for (const err of listeners.errors) {
                  findings.push(
                    buildFinding({
                      bot: 'chaos',
                      category: 'Cliques na Tela',
                      severity: err.kind === '5xx' ? 'HIGH' : 'MEDIUM',
                      title: `Clicar no botão "${label || 'sem texto'}" causou um erro na tela`,
                      technicalTitle: `Falha no clique exploratório em botão (${err.kind})`,
                      description: `Ao clicar no botão "${label || 'sem texto'}", o sistema apresentou um erro inesperado.`,
                      technicalDetails: err.message,
                      url: targetUrl,
                      recommendation: 'Revisar a ação desse botão com a equipe técnica para tratar corretamente o clique do usuário.',
                      steps: [`Acessar ${targetUrl}`, `Clicar em "${label || '(sem rótulo)'}"`],
                      evidence: { buttonLabel: label, kind: err.kind, message: err.message },
                      screenshot: screenshotPath,
                    }),
                  );
                }
              }
            } finally {
              listeners.detach();
            }
          }
        }
        // 4. Standalone Text Boxes / Search / Textarea / ContentEditable outside <form>
        await page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 12000 });
        const standaloneMetadata = await page.evaluate(() => {
          const nodes = Array.from(
            document.querySelectorAll(
              'input:not([type="hidden"]):not([type="checkbox"]):not([type="radio"]):not([type="submit"]):not([type="button"]):not([type="file"]):not([type="password"]), textarea, [contenteditable="true"]',
            ),
          ) as HTMLElement[];

          const items: Array<{ index: number; label: string }> = [];
          nodes.forEach((el, idx) => {
            if (el.closest('form')) return;
            const style = window.getComputedStyle(el);
            if (style.display === 'none' || style.visibility === 'hidden') return;
            if ((el as HTMLInputElement).disabled || (el as HTMLInputElement).readOnly) return;
            const label =
              el.getAttribute('aria-label') ||
              el.getAttribute('placeholder') ||
              el.getAttribute('name') ||
              el.id ||
              `caixa #${idx + 1}`;
            items.push({ index: idx, label });
          });
          return items.slice(0, 8);
        });

        const standaloneLocator = page.locator(
          'input:not([type="hidden"]):not([type="checkbox"]):not([type="radio"]):not([type="submit"]):not([type="button"]):not([type="file"]):not([type="password"]), textarea, [contenteditable="true"]',
        );

        const textBoxScenarios: Array<{
          key: string;
          plainLabel: string;
          value: string;
        }> = [
          {
            key: 'emoji',
            plainLabel: 'Digitar emoticons',
            value: BENIGN_BOUNDARY_VALUES.emojiText,
          },
          {
            key: 'long',
            plainLabel: 'Digitar texto muito longo',
            value: BENIGN_BOUNDARY_VALUES.longText,
          },
          {
            key: 'spaces',
            plainLabel: 'Digitar apenas espaços',
            value: BENIGN_BOUNDARY_VALUES.whitespace,
          },
        ];

        for (const item of standaloneMetadata) {
          standaloneTested++;
          for (const tbScenario of textBoxScenarios) {
            await page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 12000 });
            const el = standaloneLocator.nth(item.index);
            if (!(await el.isVisible().catch(() => false))) continue;

            const listeners = attachScenarioListeners(page, baseOrigin, sharedState.capturedResponses);
            try {
              await el.click({ timeout: 3000 }).catch(() => undefined);
              await el.fill(tbScenario.value, { timeout: 3000 }).catch(() => undefined);
              await el.press('Enter', { timeout: 2000 }).catch(() => undefined);

              // Also check if there's a safe nearby button in the same parent/container
              const nearbyBtn = el.locator('xpath=ancestor-or-self::*[position()<=2]//button[1]');
              if ((await nearbyBtn.count().catch(() => 0)) > 0) {
                const btnVisible = await nearbyBtn.first().isVisible().catch(() => false);
                const btnText = ((await nearbyBtn.first().innerText().catch(() => '')) || '').trim();
                if (btnVisible && !isDestructiveText(btnText, chaosConfig.destructiveDenyKeywords)) {
                  await nearbyBtn.first().click({ timeout: 3000 }).catch(() => undefined);
                }
              }

              await page.waitForTimeout(350);
              const blank = await isPageBlank(page);

              if (listeners.errors.length > 0 || blank) {
                const screenshotPath = await captureScreenshot(
                  page,
                  screenshotsDir,
                  `chaos-textbox-${tbScenario.key}`,
                );
                for (const err of listeners.errors) {
                  findings.push(
                    buildFinding({
                      bot: 'chaos',
                      category: 'Caixas de Texto',
                      severity: err.kind === '5xx' ? 'CRITICAL' : err.kind === 'pageerror' ? 'HIGH' : 'MEDIUM',
                      title:
                        err.kind === '5xx'
                          ? `${tbScenario.plainLabel} no campo "${item.label}" causou uma falha grave no servidor`
                          : `${tbScenario.plainLabel} no campo "${item.label}" causou um erro na tela`,
                      technicalTitle: `Entrada "${tbScenario.key}" em campo avulso "${item.label}" -> ${err.kind === '5xx' ? 'HTTP 5xx' : err.kind}`,
                      description: `Ao "${tbScenario.plainLabel.toLowerCase()}" na caixa de texto "${item.label}", o sistema apresentou erro em vez de tratar ou recusar o texto de forma amigável.`,
                      technicalDetails: err.message,
                      url: targetUrl,
                      recommendation:
                        'Aceitar textos Unicode/emoticons (UTF-8mb4 no banco) ou validar o campo mostrando uma mensagem educada ao usuário.',
                      steps: [
                        `Acessar ${targetUrl}`,
                        `Preencher o campo "${item.label}" (${tbScenario.plainLabel.toLowerCase()})`,
                        'Pressionar Enter ou clicar no botão próximo ao campo',
                      ],
                      evidence: {
                        fieldLabel: item.label,
                        scenario: tbScenario.key,
                        kind: err.kind,
                        message: err.message,
                        bodySnippet: err.bodySnippet?.slice(0, 600),
                      },
                      screenshot: screenshotPath,
                    }),
                  );
                }

                if (blank) {
                  findings.push(
                    buildFinding({
                      bot: 'chaos',
                      category: 'Caixas de Texto',
                      severity: 'HIGH',
                      title: `A tela ficou em branco após ${tbScenario.plainLabel.toLowerCase()} em "${item.label}"`,
                      technicalTitle: `Tela vazia após entrada "${tbScenario.key}" no campo "${item.label}"`,
                      description: `O conteúdo da página sumiu após digitar no campo "${item.label}".`,
                      url: targetUrl,
                      recommendation: 'Adicionar tratamento de erro na UI para evitar tela branca ao digitar valores inesperados.',
                      steps: [`Acessar ${targetUrl}`, `Digitar no campo "${item.label}"`],
                      screenshot: screenshotPath,
                    }),
                  );
                }
              }
            } finally {
              listeners.detach();
            }
          }
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        notes.push(`Aviso no Chaos Bot em ${targetUrl}: ${msg}`);
      } finally {
        await page.close().catch(() => undefined);
      }
    }

    notes.push(
      `Formulários testados: ${formsTested} | Caixas de texto avulsas: ${standaloneTested} | Cliques exploratórios seguros: ${totalClicksPerformed}`,
    );
  } finally {
    await context.close().catch(() => undefined);
  }

  return {
    bot: 'chaos',
    status: 'completed',
    durationMs: Date.now() - startedAt,
    findings,
    notes,
  };
}
