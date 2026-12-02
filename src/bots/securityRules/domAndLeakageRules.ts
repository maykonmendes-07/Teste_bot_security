import { createAuthenticatedContext } from '../../core/auth.js';
import { sanitizeText } from '../../core/sanitizer.js';
import { buildFinding } from '../botUtils.js';
import { SESSION_COOKIE_NAME_REGEX, type SecurityRuleContext } from './types.js';

const STACK_TRACE_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'Node.js Stack Trace', regex: /\bat\s+[A-Za-z0-9_$.<>]+\s+\([^)]+:\d+:\d+\)/ },
  { label: 'Caminho node_modules exposto', regex: /node_modules[\\/][a-zA-Z0-9_@.-]+/ },
  { label: 'Python Traceback', regex: /Traceback \(most recent call last\):/ },
  { label: 'Erro SQL / PDO', regex: /SQLSTATE\[[0-9A-Z]+\]/ },
  { label: 'Java Exception', regex: /Exception in thread\s+"[^"]+"/ },
  { label: '.NET Exception', regex: /System\.(NullReferenceException|InvalidOperationException|SqlException)/ },
];

export async function runDomAndLeakageRules(ruleCtx: SecurityRuleContext): Promise<void> {
  const { ctx, findings, notes } = ruleCtx;
  const { config, browser, sharedState } = ctx;

  // 1. Stack-trace / Debug Leakage Audit across collected responses (A10:2025)
  const reportedLeaks = new Set<string>();
  for (const record of sharedState.capturedResponses) {
    if (!record.bodySnippet) continue;
    for (const pattern of STACK_TRACE_PATTERNS) {
      if (pattern.regex.test(record.bodySnippet)) {
        const dedupKey = `${record.url}::${pattern.label}`;
        if (reportedLeaks.has(dedupKey)) continue;
        reportedLeaks.add(dedupKey);

        findings.push(
          buildFinding({
            bot: 'security',
            category: 'Exposição de Informações',
            owasp2025: 'A10:2025',
            ruleId: 'SEC-A10-STACK-TRACE',
            severity: 'HIGH',
            title: 'O sistema mostrou mensagens técnicas internas de erro para o usuário',
            technicalTitle: `Vazamento de stack trace/debug (${pattern.label})`,
            description:
              'Quando ocorreu um erro, a tela exibiu caminhos internos de pastas ou detalhes do código-fonte do servidor, o que ajuda invasores a entender como o sistema foi construído.',
            technicalDetails: `HTTP ${record.status} em ${record.url} correspondeu ao padrão "${pattern.label}".`,
            attackerImpact:
              'Com os nomes de arquivos, bibliotecas e trechos de banco exibidos no erro, um atacante descobre exatamente qual tecnologia e ponto do sistema tentar explorar.',
            url: record.url,
            recommendation:
              'Mostrar apenas uma mensagem simples para o usuário (ex.: "Erro ao processar, tente novamente") e guardar os detalhes técnicos somente nos logs internos do servidor.',
            evidence: {
              status: record.status,
              pattern: pattern.label,
              snippet: sanitizeText(record.bodySnippet.slice(0, 500)),
            },
          }),
        );
      }
    }
  }

  // 2. Browser Storage, Anti-CSRF Hygiene, Mixed Content, SRI & target=_blank checks
  const inspectCtx = await createAuthenticatedContext(browser, config, undefined, {
    cache: sharedState.authStateCache,
  });
  try {
    const pagesToInspect = Array.from(
      new Set([config.baseUrl, ...sharedState.discoveredUrls.slice(0, 5)]),
    );

    const hasLaxOrStrictSessionCookie = (await inspectCtx.cookies()).some(
      (c) => SESSION_COOKIE_NAME_REGEX.test(c.name) && (c.sameSite === 'Lax' || c.sameSite === 'Strict'),
    );

    let storageReported = false;
    let mixedReported = false;
    let sriReported = false;
    let blankTargetReported = false;
    let csrfReported = false;

    for (const inspectUrl of pagesToInspect) {
      const page = await inspectCtx.newPage();
      try {
        await page.goto(inspectUrl, { waitUntil: 'domcontentloaded', timeout: 10000 });
        await page.waitForTimeout(250);

        const audit = await page.evaluate(() => {
          const sensitiveKeyRegex = /(token|jwt|auth|session|password|senha|secret|apikey|api_key)/i;
          const jwtRegex = /^eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}$/;

          const exposedStorageKeys: string[] = [];
          const storages: Array<[string, Storage]> = [
            ['localStorage', window.localStorage],
            ['sessionStorage', window.sessionStorage],
          ];
          for (const [prefix, storage] of storages) {
            for (let i = 0; i < storage.length; i++) {
              const key = storage.key(i);
              if (!key) continue;
              const val = storage.getItem(key) || '';
              if (sensitiveKeyRegex.test(key) || jwtRegex.test(val.trim())) {
                exposedStorageKeys.push(`${prefix}:${key}`);
              }
            }
          }

          const mixedUrls: string[] = [];
          if (window.location.protocol === 'https:') {
            document.querySelectorAll('script[src], img[src], link[href], form[action]').forEach((el) => {
              const raw =
                el.getAttribute('src') || el.getAttribute('href') || el.getAttribute('action') || '';
              if (raw.trim().toLowerCase().startsWith('http://')) {
                mixedUrls.push(raw.trim());
              }
            });
          }

          const scriptsWithoutSri: string[] = [];
          document.querySelectorAll('script[src]').forEach((s) => {
            const src = s.getAttribute('src') || '';
            try {
              const resolved = new URL(src, window.location.href);
              if (resolved.origin !== window.location.origin && !s.getAttribute('integrity')) {
                scriptsWithoutSri.push(resolved.toString());
              }
            } catch {
              // ignore
            }
          });

          const unsafeBlankLinks: string[] = [];
          document.querySelectorAll('a[target="_blank"]').forEach((a) => {
            const rel = (a.getAttribute('rel') || '').toLowerCase();
            if (!rel.includes('noopener')) {
              unsafeBlankLinks.push(a.getAttribute('href') || '(sem href)');
            }
          });

          const postFormsWithoutCsrf: number[] = [];
          document.querySelectorAll('form').forEach((f, idx) => {
            const method = (f.getAttribute('method') || 'get').toLowerCase();
            if (method !== 'post') return;
            const hasCsrf = Array.from(f.querySelectorAll('input[type="hidden"]')).some((inp) =>
              /(csrf|xsrf|_token|authenticity_token)/i.test(inp.getAttribute('name') || ''),
            );
            if (!hasCsrf) {
              postFormsWithoutCsrf.push(idx + 1);
            }
          });

          return {
            exposedStorageKeys,
            mixedUrls: mixedUrls.slice(0, 5),
            scriptsWithoutSri: scriptsWithoutSri.slice(0, 5),
            unsafeBlankLinks: unsafeBlankLinks.slice(0, 5),
            postFormsWithoutCsrf,
          };
        });

        if (!storageReported && audit.exposedStorageKeys.length > 0) {
          storageReported = true;
          findings.push(
            buildFinding({
              bot: 'security',
              category: 'Sessão e Armazenamento',
              owasp2025: 'A07:2025',
              ruleId: 'SEC-A07-STORAGE-TOKEN',
              severity: 'HIGH',
              title: 'Dados de acesso do usuário estão guardados em área acessível do navegador',
              technicalTitle: `Possível token/segredo armazenado em localStorage/sessionStorage (${audit.exposedStorageKeys.join(', ')})`,
              description:
                'O sistema guardou chaves de autenticação na memória comum do navegador (localStorage/sessionStorage) em vez de usar apenas cookies protegidos.',
              technicalDetails: `Chaves detectadas em ${inspectUrl}: ${audit.exposedStorageKeys.join(', ')} (valores omitidos por segurança).`,
              attackerImpact:
                'Diferente de um cookie HttpOnly, qualquer código JavaScript rodando na página consegue ler o localStorage/sessionStorage e copiar o token do usuário.',
              url: inspectUrl,
              recommendation:
                'Preferir cookies HttpOnly + Secure + SameSite para guardar sessões em vez de localStorage/sessionStorage.',
              evidence: { storageKeys: audit.exposedStorageKeys },
            }),
          );
        }

        if (!mixedReported && audit.mixedUrls.length > 0) {
          mixedReported = true;
          findings.push(
            buildFinding({
              bot: 'security',
              category: 'Conexão Segura',
              owasp2025: 'A04:2025',
              ruleId: 'SEC-A04-MIXED-CONTENT',
              severity: 'MEDIUM',
              title: 'Página segura carrega arquivos sem criptografia (Mixed Content)',
              technicalTitle: 'Mixed Content detectado em página HTTPS',
              description:
                'A página principal usa HTTPS, mas puxa scripts, imagens ou formulários de endereços HTTP comuns sem criptografia.',
              technicalDetails: `Recursos HTTP em ${inspectUrl}: ${audit.mixedUrls.join(', ')}`,
              attackerImpact:
                'Um invasor na mesma rede pode interceptar ou alterar esses arquivos não criptografados enquanto são carregados na tela segura.',
              url: inspectUrl,
              recommendation: 'Atualizar todos os links internos/externos de imagens, scripts e formulários para https://.',
              evidence: { mixedUrls: audit.mixedUrls },
            }),
          );
        }

        if (!sriReported && audit.scriptsWithoutSri.length > 0) {
          sriReported = true;
          findings.push(
            buildFinding({
              bot: 'security',
              category: 'Scripts Externos',
              owasp2025: 'A08:2025',
              ruleId: 'SEC-A08-NO-SRI',
              severity: 'LOW',
              title: 'O site carrega códigos de terceiros sem verificação de integridade',
              technicalTitle: 'Scripts externos sem atributo Subresource Integrity (SRI)',
              description:
                'A tela importa scripts de outros sites sem uma assinatura de conferência (integrity) para garantir que o arquivo não foi adulterado.',
              technicalDetails: `Scripts sem integrity em ${inspectUrl}: ${audit.scriptsWithoutSri.join(', ')}`,
              attackerImpact:
                'Se o servidor externo ou CDN de terceiros for invadido, o código alterado passa a rodar diretamente dentro do seu sistema.',
              url: inspectUrl,
              recommendation:
                'Adicionar o atributo integrity="sha384-..." e crossorigin="anonymous" nos scripts externos ou hospedá-los localmente.',
              evidence: { scriptsWithoutSri: audit.scriptsWithoutSri },
            }),
          );
        }

        if (!blankTargetReported && audit.unsafeBlankLinks.length > 0) {
          blankTargetReported = true;
          findings.push(
            buildFinding({
              bot: 'security',
              category: 'Links Externos',
              owasp2025: 'A02:2025',
              ruleId: 'SEC-A02-UNSAFE-BLANK-TARGET',
              severity: 'LOW',
              title: 'Links que abrem em nova aba não isolam a página atual',
              technicalTitle: 'Links com target="_blank" sem rel="noopener"',
              description:
                'Alguns links que abrem em nova guia não possuem a trava de isolamento (rel="noopener") recomendada.',
              technicalDetails: `Links afetados em ${inspectUrl}: ${audit.unsafeBlankLinks.join(', ')}`,
              attackerImpact:
                'Em navegadores mais antigos, a página externa aberta na nova aba pode interagir com a janela de origem.',
              url: inspectUrl,
              recommendation: 'Adicionar rel="noopener noreferrer" em todos os links com target="_blank".',
              evidence: { links: audit.unsafeBlankLinks },
            }),
          );
        }

        if (!csrfReported && audit.postFormsWithoutCsrf.length > 0 && !hasLaxOrStrictSessionCookie) {
          csrfReported = true;
          findings.push(
            buildFinding({
              bot: 'security',
              category: 'Proteção de Formulários',
              owasp2025: 'A01:2025',
              ruleId: 'SEC-A01-CSRF-HYGIENE',
              severity: 'MEDIUM',
              title: 'Formulário de envio pode estar sem proteção contra ações forjadas (CSRF)',
              technicalTitle:
                'Formulário POST sem token anti-CSRF aparente e sem cookie SameSite=Lax/Strict',
              description:
                'O formulário envia dados via POST sem um código oculto de verificação (token CSRF) e a sessão não está protegida por cookie SameSite restritivo.',
              technicalDetails: `Formulário(s) #${audit.postFormsWithoutCsrf.join(', #')} em ${inspectUrl}.`,
              attackerImpact:
                'Outro site visitado pelo usuário logado pode tentar enviar esse formulário escondido em nome dele sem que ele perceba.',
              url: inspectUrl,
              recommendation:
                'Incluir token anti-CSRF validado no servidor e configurar cookies de sessão com SameSite=Lax ou Strict.',
              evidence: { formIndices: audit.postFormsWithoutCsrf },
            }),
          );
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        notes.push(`Aviso ao inspecionar ${inspectUrl}: ${msg}`);
      } finally {
        await page.close().catch(() => undefined);
      }
    }
  } finally {
    await inspectCtx.close().catch(() => undefined);
  }

  notes.push(`Respostas inspecionadas para vazamento de stack trace: ${sharedState.capturedResponses.length}`);
}
