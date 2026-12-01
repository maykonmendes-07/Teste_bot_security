import { createAuthenticatedContext } from '../core/auth.js';
import { sanitizeHeaders, sanitizeText } from '../core/sanitizer.js';
import type { BotExecutionContext, BotRunResult, Finding } from '../types.js';
import { buildFinding, captureScreenshot } from './botUtils.js';

const STACK_TRACE_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'Node.js Stack Trace', regex: /\bat\s+[A-Za-z0-9_$.<>]+\s+\([^)]+:\d+:\d+\)/ },
  { label: 'Caminho node_modules exposto', regex: /node_modules[\\/][a-zA-Z0-9_@.-]+/ },
  { label: 'Python Traceback', regex: /Traceback \(most recent call last\):/ },
  { label: 'Erro SQL / PDO', regex: /SQLSTATE\[[0-9A-Z]+\]/ },
  { label: 'Java Exception', regex: /Exception in thread\s+"[^"]+"/ },
  { label: '.NET Exception', regex: /System\.(NullReferenceException|InvalidOperationException|SqlException)/ },
];

const SESSION_COOKIE_NAME_REGEX = /(session|sess|sid|auth|token|jwt|jsessionid|phpsessid|connect\.sid)/i;

function looksLikeLoginScreen(url: string, bodyText: string, loginPath?: string): boolean {
  if (loginPath && url.toLowerCase().includes(loginPath.toLowerCase())) {
    return true;
  }
  const lower = bodyText.toLowerCase();
  return lower.includes('type="password"') || (lower.includes('login') && lower.includes('senha'));
}

export async function runSecurityBot(ctx: BotExecutionContext): Promise<BotRunResult> {
  const startedAt = Date.now();
  const findings: Finding[] = [];
  const notes: string[] = [];
  const { config, browser, screenshotsDir, sharedState } = ctx;
  const secConfig = config.bots.security;
  const baseUrlObj = new URL(config.baseUrl);
  const isHttps = baseUrlObj.protocol === 'https:';
  const isLocalhost = baseUrlObj.hostname === 'localhost' || baseUrlObj.hostname === '127.0.0.1';

  // A. Insecure HTTP Transport for Login
  if (!isHttps && !isLocalhost && config.auth?.enabled) {
    findings.push(
      buildFinding({
        bot: 'security',
        category: 'Conexão Segura',
        severity: 'HIGH',
        title: 'O sistema pede login sem conexão criptografada HTTPS',
        technicalTitle: 'Autenticação trafegando sobre HTTP não criptografado',
        description:
          'A página de login não usa cadeado HTTPS, fazendo com que usuário e senha viajem em texto aberto pela rede.',
        technicalDetails: `baseUrl="${config.baseUrl}" usa protocolo HTTP com autenticação habilitada.`,
        attackerImpact:
          'Alguém conectado na mesma rede (Wi-Fi compartilhado ou roteador intermediário) pode interceptar as senhas digitadas no login.',
        url: config.baseUrl,
        recommendation: 'Publicar o ambiente de homologação atrás de HTTPS válido antes de usar credenciais reais ou compartilhadas.',
      }),
    );
  }

  // 1. Audit HTTP Security Headers on baseUrl (and document responses collected)
  const unauthContext = await browser.newContext({ ignoreHTTPSErrors: true });
  try {
    const res = await unauthContext.request.get(config.baseUrl, { timeout: 10000 });
    const headers = res.headers();
    const sanitized = sanitizeHeaders(headers);

    if (!headers['content-security-policy']) {
      findings.push(
        buildFinding({
          bot: 'security',
          category: 'Proteção da Página',
          severity: 'MEDIUM',
          title: 'O site não bloqueia scripts não autorizados na página',
          technicalTitle: 'Ausência do header Content-Security-Policy (CSP)',
          description:
            'Falta uma regra de segurança no servidor que diga ao navegador quais scripts e arquivos são confiáveis, deixando a página menos protegida contra alterações indevidas.',
          technicalDetails: `A resposta de ${config.baseUrl} não define o cabeçalho Content-Security-Policy.`,
          attackerImpact:
            'Se existir qualquer ponto onde um texto malicioso seja exibido sem filtro, o navegador executa scripts invasores livremente e pode roubar dados da tela.',
          url: config.baseUrl,
          recommendation:
            'Pedir à equipe técnica para configurar uma política de segurança (Content-Security-Policy) liberando apenas origens confiáveis.',
          evidence: { headers: sanitized },
        }),
      );
    }

    if (!headers['x-content-type-options'] || headers['x-content-type-options'].toLowerCase() !== 'nosniff') {
      findings.push(
        buildFinding({
          bot: 'security',
          category: 'Proteção de Arquivos',
          severity: 'LOW',
          title: 'O navegador pode interpretar arquivos do site de forma incorreta',
          technicalTitle: 'Ausência do header X-Content-Type-Options: nosniff',
          description:
            'Sem essa trava, alguns navegadores tentam adivinhar o tipo de um arquivo enviado pelo servidor em vez de seguir exatamente o formato informado.',
          technicalDetails: `O servidor não enviou "X-Content-Type-Options: nosniff" em ${config.baseUrl}.`,
          attackerImpact:
            'Se usuários puderem enviar arquivos (ex.: imagens ou anexos), um invasor pode tentar fazer o navegador abrir um arquivo comum como se fosse código executável.',
          url: config.baseUrl,
          recommendation: 'Adicionar o cabeçalho de proteção "X-Content-Type-Options: nosniff" nas respostas do servidor.',
          evidence: { headers: sanitized },
        }),
      );
    }

    const csp = headers['content-security-policy'] || '';
    if (!headers['x-frame-options'] && !csp.toLowerCase().includes('frame-ancestors')) {
      findings.push(
        buildFinding({
          bot: 'security',
          category: 'Proteção Contra Golpes',
          severity: 'MEDIUM',
          title: 'A página pode ser aberta escondida dentro de outro site (risco de golpe de clique)',
          technicalTitle: 'Ausência de proteção contra Clickjacking (X-Frame-Options / frame-ancestors)',
          description:
            'Outro site malicioso poderia colocar esta tela dentro de uma janela invisível por cima de outro botão para enganar o usuário na hora do clique.',
          technicalDetails: `Não há header X-Frame-Options nem diretiva CSP frame-ancestors em ${config.baseUrl}.`,
          attackerImpact:
            'Um invasor cria um site falso atraindo o usuário para clicar em um botão inocente (como "Ganhe um prêmio"), enquanto por baixo o clique aciona um botão real do seu sistema.',
          url: config.baseUrl,
          recommendation: 'Bloquear a abertura da página em quadros externos configurando X-Frame-Options ou CSP frame-ancestors.',
          evidence: { headers: sanitized },
        }),
      );
    }

    if (!headers['referrer-policy']) {
      findings.push(
        buildFinding({
          bot: 'security',
          category: 'Privacidade',
          severity: 'LOW',
          title: 'O site pode vazar o endereço da página atual ao abrir links externos',
          technicalTitle: 'Ausência do header Referrer-Policy',
          description:
            'Quando o usuário clica em um link para outro site, o navegador pode enviar junto o endereço interno da tela em que ele estava.',
          technicalDetails: `A aplicação não configura o cabeçalho Referrer-Policy em ${config.baseUrl}.`,
          attackerImpact:
            'Se o endereço da página contiver códigos de pedido, tokens ou identificadores internos, sites externos clicados pelo usuário passam a enxergar esses dados.',
          url: config.baseUrl,
          recommendation: 'Configurar Referrer-Policy (ex.: strict-origin-when-cross-origin) para limitar o envio de endereços internos.',
          evidence: { headers: sanitized },
        }),
      );
    }

    if (isHttps && !headers['strict-transport-security']) {
      findings.push(
        buildFinding({
          bot: 'security',
          category: 'Conexão Segura',
          severity: 'MEDIUM',
          title: 'O site não obriga o navegador a usar sempre conexão segura (cadeado HTTPS)',
          technicalTitle: 'Ausência de Strict-Transport-Security (HSTS) em ambiente HTTPS',
          description:
            'Mesmo usando endereço seguro (HTTPS), o servidor não avisa o navegador para sempre exigir conexão criptografada nas próximas visitas.',
          technicalDetails: `A URL HTTPS ${config.baseUrl} não retornou o cabeçalho Strict-Transport-Security.`,
          attackerImpact:
            'Em redes públicas, um atacante pode tentar rebaixar a primeira visita do usuário de HTTPS para HTTP comum para observar o tráfego.',
          url: config.baseUrl,
          recommendation: 'Habilitar HSTS (Strict-Transport-Security) no servidor ou proxy HTTPS.',
          evidence: { headers: sanitized },
        }),
      );
    }

    if (headers['x-powered-by'] || (headers['server'] && /\d/.test(headers['server']))) {
      findings.push(
        buildFinding({
          bot: 'security',
          category: 'Exposição de Informações',
          severity: 'LOW',
          title: 'O servidor está revelando qual tecnologia e versão ele usa',
          technicalTitle: 'Headers expõem tecnologia/versão do servidor (X-Powered-By / Server)',
          description:
            'As respostas do sistema mostram detalhes da tecnologia interna do servidor, o que ajuda curiosos ou atacantes a saberem exatamente onde procurar falhas conhecidas.',
          technicalDetails: `x-powered-by="${headers['x-powered-by'] ?? ''}", server="${headers['server'] ?? ''}"`,
          attackerImpact:
            'Sabendo exatamente qual framework e versão estão rodando, um invasor pode buscar vulnerabilidades públicas específicas daquela versão.',
          url: config.baseUrl,
          recommendation: 'Ocultar o cabeçalho X-Powered-By e remover números de versão do cabeçalho Server.',
          evidence: {
            xPoweredBy: headers['x-powered-by'] ?? null,
            server: headers['server'] ?? null,
          },
        }),
      );
    }

    // F. HTTP TRACE Method Hygiene Check
    try {
      const traceRes = await unauthContext.request.fetch(config.baseUrl, {
        method: 'TRACE',
        timeout: 5000,
      });
      if (traceRes.status() === 200) {
        findings.push(
          buildFinding({
            bot: 'security',
            category: 'Configuração do Servidor',
            severity: 'MEDIUM',
            title: 'O servidor deixou ativado um modo antigo de diagnóstico (método TRACE)',
            technicalTitle: 'Método HTTP TRACE habilitado (HTTP 200)',
            description:
              'O servidor responde a requisições de diagnóstico TRACE repetindo tudo o que foi enviado na chamada.',
            technicalDetails: `TRACE ${config.baseUrl} retornou HTTP 200.`,
            attackerImpact:
              'Em cenários combinados com outras falhas no navegador, esse eco pode ajudar a expor cabeçalhos enviados na requisição.',
            url: config.baseUrl,
            recommendation: 'Desabilitar o método HTTP TRACE no servidor web ou proxy reverso.',
            evidence: { method: 'TRACE', status: traceRes.status() },
          }),
        );
      }
    } catch {
      // ignore if server closes connection on TRACE
    }

    // 2. CORS Audit
    const corsPaths = Array.from(new Set(['/', ...secConfig.apiCheckPaths]));
    const untrustedOrigin = 'https://untrusted-audit.example';

    for (const checkPath of corsPaths) {
      const checkUrl = new URL(checkPath, config.baseUrl).toString();
      try {
        const corsRes = await unauthContext.request.get(checkUrl, {
          headers: { Origin: untrustedOrigin },
          timeout: 8000,
        });
        const ch = corsRes.headers();
        const acao = ch['access-control-allow-origin'];
        const acac = (ch['access-control-allow-credentials'] || '').toLowerCase() === 'true';

        if (acao === untrustedOrigin && acac) {
          findings.push(
            buildFinding({
              bot: 'security',
              category: 'Acesso Entre Sites',
              severity: 'HIGH',
              title: 'Outros sites podem tentar ler dados privados deste sistema',
              technicalTitle: 'CORS reflete origem arbitrária com Access-Control-Allow-Credentials: true',
              description:
                'O servidor aceitou pedidos vindos de um site desconhecido junto com a sessão do usuário, o que pode permitir leitura indevida de dados por outros sites.',
              technicalDetails: `Endpoint ${checkUrl} respondeu Access-Control-Allow-Origin="${acao}" e Allow-Credentials="${ch['access-control-allow-credentials']}" para Origin="${untrustedOrigin}".`,
              attackerImpact:
                'Um invasor atrai o usuário logado para outro site qualquer na internet; de lá, esse site faz chamadas para sua API usando a sessão aberta e lê os dados privados.',
              url: checkUrl,
              recommendation:
                'Liberar o acesso cross-origin (CORS) apenas para endereços oficiais da sua empresa em vez de aceitar qualquer origem.',
              evidence: {
                testedOrigin: untrustedOrigin,
                accessControlAllowOrigin: acao,
                accessControlAllowCredentials: ch['access-control-allow-credentials'],
              },
            }),
          );
        } else if (acao === '*' && acac) {
          findings.push(
            buildFinding({
              bot: 'security',
              category: 'Acesso Entre Sites',
              severity: 'MEDIUM',
              title: 'Configuração aberta demais para acesso de outros sites',
              technicalTitle: 'CORS permissivo com wildcard (*) e Allow-Credentials',
              description:
                'O sistema está configurado para aceitar chamadas de qualquer endereço externo junto com credenciais.',
              technicalDetails: `Endpoint ${checkUrl} retornou Access-Control-Allow-Origin: * combinado com Allow-Credentials.`,
              attackerImpact:
                'Sites terceiros podem tentar consultar endpoints da API sem bloqueio de origem configurado no servidor.',
              url: checkUrl,
              recommendation: 'Restringir origens permitidas no CORS apenas aos domínios autorizados.',
              evidence: { accessControlAllowOrigin: acao, accessControlAllowCredentials: ch['access-control-allow-credentials'] },
            }),
          );
        }
      } catch {
        // ignore unreachable optional apiCheckPaths
      }
    }

    // 3. Unauthenticated access to protectedRoutes
    for (const rule of secConfig.protectedRoutes) {
      const protectedUrl = new URL(rule.path, config.baseUrl).toString();
      const page = await unauthContext.newPage();
      try {
        const navRes = await page.goto(protectedUrl, { waitUntil: 'domcontentloaded', timeout: 10000 });
        const finalUrl = page.url();
        const status = navRes?.status() ?? 0;
        const bodyHtml = await page.content().catch(() => '');
        const bodyText = await page.evaluate(() => document.body?.innerText || '').catch(() => '');

        const redirectedToLogin = looksLikeLoginScreen(finalUrl, bodyHtml, config.auth?.loginPath);
        const deniedByIndicator = (rule.deniedContentIndicators ?? []).some((ind) =>
          bodyText.toLowerCase().includes(ind.toLowerCase()),
        );

        if (status >= 200 && status < 300 && !redirectedToLogin && !deniedByIndicator) {
          const screenshotPath = await captureScreenshot(page, screenshotsDir, `sec-unauth-${rule.path}`);
          findings.push(
            buildFinding({
              bot: 'security',
              category: 'Controle de Acesso',
              severity: 'CRITICAL',
              title: `Uma página restrita abriu sem pedir login (${rule.path})`,
              technicalTitle: `Rota protegida acessível sem autenticação (HTTP ${status} em ${rule.path})`,
              description:
                'Qualquer pessoa sem usuário nem senha conseguiu abrir esta tela diretamente pelo endereço.',
              technicalDetails: `GET ${protectedUrl} retornou HTTP ${status} sem redirecionar para login (${finalUrl}).`,
              attackerImpact:
                'Um invasor nem precisa descobrir senha alguma: basta digitar o endereço direto dessa página para ver informações restritas ou realizar ações administrativas.',
              url: protectedUrl,
              recommendation:
                'Exigir que o usuário esteja logado no servidor antes de carregar esta página e redirecionar visitantes para a tela de login.',
              steps: [`Abrir sessão anônima limpa`, `Acessar ${protectedUrl}`],
              evidence: { status, finalUrl, preview: sanitizeText(bodyText.slice(0, 300)) },
              screenshot: screenshotPath,
            }),
          );
        }
      } finally {
        await page.close().catch(() => undefined);
      }
    }
  } finally {
    await unauthContext.close().catch(() => undefined);
  }

  // 4. Cookie Security Audit & RBAC Checks with Authenticated Profiles
  if (config.auth?.enabled && config.auth.profiles.length > 0) {
    const primaryContext = await createAuthenticatedContext(browser, config);
    try {
      const cookies = await primaryContext.cookies();
      for (const cookie of cookies) {
        const isSessionCookie = SESSION_COOKIE_NAME_REGEX.test(cookie.name);
        if (!cookie.httpOnly) {
          findings.push(
            buildFinding({
              bot: 'security',
              category: 'Sessão e Cookies',
              severity: isSessionCookie ? 'HIGH' : 'MEDIUM',
              title: 'O dado de sessão do usuário pode ser lido por scripts na página',
              technicalTitle: `Cookie "${cookie.name}" sem flag HttpOnly`,
              description:
                'A chave que identifica o usuário logado fica visível para scripts rodando no navegador, facilitando o roubo da sessão caso haja alguma falha na tela.',
              technicalDetails: `Cookie "${cookie.name}" (domain=${cookie.domain}) está com httpOnly=false.`,
              attackerImpact:
                'Se um atacante conseguir executar qualquer JavaScript malicioso na página (ou via extensão comprometida), ele lê esse cookie e assume a conta do usuário sem precisar da senha.',
              url: config.baseUrl,
              recommendation: 'Ativar a proteção HttpOnly nos cookies de sessão e login para que scripts não consigam lê-los.',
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

        if (isHttps && !cookie.secure) {
          findings.push(
            buildFinding({
              bot: 'security',
              category: 'Sessão e Cookies',
              severity: 'HIGH',
              title: 'O dado de sessão pode trafegar fora de conexão criptografada',
              technicalTitle: `Cookie "${cookie.name}" sem flag Secure em HTTPS`,
              description:
                'Mesmo o site usando conexão segura (HTTPS), esse cookie não está travado para viajar somente por conexão protegida.',
              technicalDetails: `Cookie "${cookie.name}" em HTTPS possui secure=false.`,
              attackerImpact:
                'Se o usuário acessar qualquer link HTTP antigo do mesmo domínio em uma rede pública, o cookie de sessão pode vazar em texto aberto.',
              url: config.baseUrl,
              recommendation: 'Ativar a opção Secure=true em todos os cookies de autenticação em ambiente HTTPS.',
              evidence: { cookieName: cookie.name, secure: cookie.secure, sameSite: cookie.sameSite },
            }),
          );
        }

        if (cookie.sameSite === 'None' && !cookie.secure) {
          findings.push(
            buildFinding({
              bot: 'security',
              category: 'Sessão e Cookies',
              severity: 'MEDIUM',
              title: 'Configuração insegura no compartilhamento do cookie de sessão',
              technicalTitle: `Cookie "${cookie.name}" usa SameSite=None sem Secure`,
              description:
                'O cookie está liberado para envio entre sites diferentes sem exigir conexão criptografada.',
              technicalDetails: `Cookie "${cookie.name}" combina sameSite="${cookie.sameSite}" com secure=${cookie.secure}.`,
              attackerImpact:
                'Outros sites podem disparar ações automáticas usando a sessão do usuário enquanto o tráfego não estiver restrito a HTTPS.',
              url: config.baseUrl,
              recommendation: 'Usar SameSite=Lax ou Strict (ou exigir Secure=true se precisar de SameSite=None).',
              evidence: { cookieName: cookie.name, sameSite: cookie.sameSite, secure: cookie.secure },
            }),
          );
        }
      }
    } finally {
      await primaryContext.close().catch(() => undefined);
    }

    // RBAC check for non-allowed roles
    for (const rule of secConfig.protectedRoutes) {
      if (!rule.allowedRoles || rule.allowedRoles.length === 0) continue;

      const disallowedProfiles = config.auth.profiles.filter(
        (p) => !rule.allowedRoles!.some((allowed) => allowed.toLowerCase() === p.role.toLowerCase()),
      );

      for (const profile of disallowedProfiles) {
        const roleCtx = await createAuthenticatedContext(browser, config, profile.role);
        const page = await roleCtx.newPage();
        const protectedUrl = new URL(rule.path, config.baseUrl).toString();
        try {
          const navRes = await page.goto(protectedUrl, { waitUntil: 'domcontentloaded', timeout: 10000 });
          const finalUrl = page.url();
          const status = navRes?.status() ?? 0;
          const bodyHtml = await page.content().catch(() => '');
          const bodyText = await page.evaluate(() => document.body?.innerText || '').catch(() => '');

          const redirectedToLogin = looksLikeLoginScreen(finalUrl, bodyHtml, config.auth.loginPath);
          const deniedByIndicator = (rule.deniedContentIndicators ?? ['acesso negado', 'forbidden', 'não autorizado']).some(
            (ind) => bodyText.toLowerCase().includes(ind.toLowerCase()),
          );

          if (status >= 200 && status < 300 && !redirectedToLogin && !deniedByIndicator) {
            const screenshotPath = await captureScreenshot(
              page,
              screenshotsDir,
              `sec-rbac-${profile.role}-${rule.path}`,
            );
            findings.push(
              buildFinding({
                bot: 'security',
                category: 'Permissões de Usuário',
                severity: 'CRITICAL',
                title: `Um usuário comum conseguiu abrir uma tela restrita (${rule.path})`,
                technicalTitle: `Controle de acesso (RBAC): perfil "${profile.role}" acessou ${rule.path} (HTTP ${status})`,
                description: `Uma conta com perfil "${profile.role}" — que não deveria ter permissão — conseguiu abrir esta área restrita normalmente.`,
                technicalDetails: `Perfil "${profile.role}" (fora de allowedRoles=[${rule.allowedRoles.join(', ')}]) recebeu HTTP ${status} em ${protectedUrl}.`,
                attackerImpact:
                  'Qualquer usuário comum cadastrado (ou uma conta básica comprometida) pode acessar telas administrativas e alterar configurações ou dados de outros usuários.',
                url: protectedUrl,
                recommendation:
                  'Verificar no servidor se o usuário logado realmente possui permissão de administrador antes de abrir esta tela.',
                steps: [
                  `Autenticar com perfil "${profile.role}"`,
                  `Navegar para ${protectedUrl}`,
                ],
                evidence: {
                  testedRole: profile.role,
                  allowedRoles: rule.allowedRoles,
                  status,
                  finalUrl,
                  preview: sanitizeText(bodyText.slice(0, 300)),
                },
                screenshot: screenshotPath,
              }),
            );
          }
        } finally {
          await page.close().catch(() => undefined);
          await roleCtx.close().catch(() => undefined);
        }
      }
    }
  }

  // 5. Stack-trace / Debug Leakage Audit across collected responses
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

    // D. Passive Sensitive Field Exposure in JSON Responses
    const jsonSensitiveMatch = record.bodySnippet.match(
      /"(password|passwordHash|senha|privateKey|secretKey|secret|apiKey|api_key)"\s*:/i,
    );
    if (jsonSensitiveMatch) {
      const dedupKey = `${record.url}::json-sensitive::${jsonSensitiveMatch[1].toLowerCase()}`;
      if (!reportedLeaks.has(dedupKey)) {
        reportedLeaks.add(dedupKey);
        findings.push(
          buildFinding({
            bot: 'security',
            category: 'Exposição de Dados na API',
            severity: 'HIGH',
            title: 'O servidor enviou campos sensíveis (como senha ou chave) nas respostas da API',
            technicalTitle: `Chave sensível detectada em resposta JSON ("${jsonSensitiveMatch[1]}")`,
            description:
              'Uma resposta de dados da aplicação incluiu um campo que parece guardar senha ou chave secreta.',
            technicalDetails: `Endpoint ${record.url} (HTTP ${record.status}) retornou a propriedade JSON "${jsonSensitiveMatch[1]}".`,
            attackerImpact:
              'Qualquer pessoa que inspecionar o tráfego da tela (ou um usuário com acesso parcial) pode visualizar senhas, hashes ou chaves privadas retornadas pela API.',
            url: record.url,
            recommendation:
              'Remover campos sensíveis (senha, hash, segredo, chave de API) dos objetos enviados pelo backend antes de responder ao frontend.',
            evidence: { status: record.status, exposedKey: jsonSensitiveMatch[1] },
          }),
        );
      }
    }
  }

  // 6. Browser Storage, Anti-CSRF Hygiene, Mixed Content, SRI & target=_blank checks on visited pages
  const inspectCtx = await createAuthenticatedContext(browser, config);
  try {
    const pagesToInspect = Array.from(
      new Set([
        config.baseUrl,
        ...sharedState.discoveredUrls.slice(0, 5),
      ]),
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
              severity: 'LOW',
              title: 'O site carrega códigos de terceiros sem verificação de integridade',
              technicalTitle: 'Scripts externos sem atributo Subresource Integrity (SRI)',
              description:
                'A tela importa scripts de outros sites sem uma assinatura de conferência (integrity) para garantir que o arquivo não foi adulterado.',
              technicalDetails: `Scripts sem integrity em ${inspectUrl}: ${audit.scriptsWithoutSri.join(', ')}`,
              attackerImpact:
                'Se o servidor externo ou CDN de terceiros for invadido, o código alterado passa a rodar diretamente dentro do seu sistema.',
              url: inspectUrl,
              recommendation: 'Adicionar o atributo integrity="sha384-..." e crossorigin="anonymous" nos scripts externos ou hospedá-los localmente.',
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
              severity: 'MEDIUM',
              title: 'Formulário de envio pode estar sem proteção contra ações forjadas (CSRF)',
              technicalTitle: `Formulário POST sem token anti-CSRF aparente e sem cookie SameSite=Lax/Strict`,
              description:
                'O formulário envia dados via POST sem um código oculto de verificação (token CSRF) e a sessão não está protegida por cookie SameSite restritivo.',
              technicalDetails: `Formulário(s) #${audit.postFormsWithoutCsrf.join(', #')} em ${inspectUrl}.`,
              attackerImpact:
                'Outro site visitado pelo usuário logado pode tentar enviar esse formulário escondido em nome dele sem que ele perceba.',
              url: inspectUrl,
              recommendation: 'Incluir token anti-CSRF validado no servidor e configurar cookies de sessão com SameSite=Lax ou Strict.',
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

  return {
    bot: 'security',
    status: 'completed',
    durationMs: Date.now() - startedAt,
    findings,
    notes,
  };
}
